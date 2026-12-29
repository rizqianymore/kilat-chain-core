use serde::{Deserialize, Serialize};

use crate::crypto::{sha256_bytes, sha256_hex, verify_signature, Address, Keypair};
use crate::error::{ChainError, ChainResult};
use crate::state::State;
use crate::tx::Transaction;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockHeader {
    pub height: u64,
    pub prev_hash: String,
    pub tx_root: String,
    /// RFC 6962 Merkle root over the account table *after* this block is
    /// applied (including the subsidy). Light clients can verify balances
    /// against it without downloading the chain.
    pub state_root: String,
    pub timestamp: u64,
    pub proposer: Address,
}

impl BlockHeader {
    pub fn hash(&self) -> ChainResult<String> {
        let bytes =
            serde_json::to_vec(self).map_err(|e| ChainError::Serialization(e.to_string()))?;
        Ok(sha256_hex(&bytes))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Block {
    pub header: BlockHeader,
    pub hash: String,
    #[serde(default)]
    pub signature: String,
    pub transactions: Vec<Transaction>,
}

impl Block {
    /// Computes a domain-separated binary Merkle root following RFC 6962:
    /// - Leaf hash:     `SHA-256(0x00 || tx_hash_hex)`
    /// - Internal node: `SHA-256(0x01 || left_hash || right_hash)`
    /// - Odd nodes are promoted without duplication (mitigates CVE-2012-2459).
    pub fn compute_tx_root(transactions: &[Transaction]) -> ChainResult<String> {
        if transactions.is_empty() {
            return Ok(sha256_hex(b""));
        }
        let mut level: Vec<[u8; 32]> = transactions
            .iter()
            .map(|tx| {
                let hash_hex = tx.hash()?;
                let mut buf = Vec::with_capacity(1 + hash_hex.len());
                buf.push(0x00);
                buf.extend_from_slice(hash_hex.as_bytes());
                Ok(sha256_bytes(&buf))
            })
            .collect::<ChainResult<Vec<_>>>()?;

        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let (pairs, rem) = level.as_chunks::<2>();
            for pair in pairs {
                let mut buf = [0u8; 65];
                buf[0] = 0x01;
                buf[1..33].copy_from_slice(&pair[0]);
                buf[33..65].copy_from_slice(&pair[1]);
                next.push(sha256_bytes(&buf));
            }
            if let Some(odd) = rem.first() {
                next.push(*odd);
            }
            level = next;
        }
        Ok(hex::encode(level[0]))
    }

    pub fn new(
        height: u64,
        prev_hash: String,
        state_root: String,
        timestamp: u64,
        proposer: Address,
        transactions: Vec<Transaction>,
    ) -> ChainResult<Self> {
        let tx_root = Self::compute_tx_root(&transactions)?;
        let header = BlockHeader {
            height,
            prev_hash,
            tx_root,
            state_root,
            timestamp,
            proposer,
        };
        let hash = header.hash()?;
        Ok(Self {
            header,
            hash,
            signature: String::new(),
            transactions,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        height: u64,
        prev_hash: String,
        state_root: String,
        timestamp: u64,
        validator: &Keypair,
        transactions: Vec<Transaction>,
    ) -> ChainResult<Self> {
        let mut block = Self::new(
            height,
            prev_hash,
            state_root,
            timestamp,
            validator.address(),
            transactions,
        )?;
        let sig = validator.sign(block.hash.as_bytes());
        block.signature = hex::encode(sig);
        Ok(block)
    }

    pub fn genesis(timestamp: u64, proposer: Address, state_root: String) -> ChainResult<Self> {
        Self::new(
            0,
            "0".repeat(64),
            state_root,
            timestamp,
            proposer,
            Vec::new(),
        )
    }

    /// Verifies that `state` (the post-state of this block) matches the
    /// authenticated `state_root` in the header.
    pub fn verify_state_root(&self, state: &State) -> ChainResult<()> {
        let expected = state.compute_state_root();
        if self.header.state_root != expected {
            return Err(ChainError::InvalidStateRoot {
                expected,
                actual: self.header.state_root.clone(),
            });
        }
        Ok(())
    }

    pub fn verify_signature(&self) -> ChainResult<()> {
        if self.header.height == 0 {
            return Ok(());
        }
        let pubkey = self.header.proposer.to_bytes()?;
        let sig_vec = hex::decode(&self.signature).map_err(|_| ChainError::InvalidSignature)?;
        let sig: [u8; 64] = sig_vec
            .try_into()
            .map_err(|_| ChainError::InvalidSignature)?;
        verify_signature(&pubkey, self.hash.as_bytes(), &sig)
    }

    pub fn verify_integrity(&self, prev: Option<&Block>) -> ChainResult<()> {
        if self.transactions.len() > crate::MAX_TXS_PER_BLOCK {
            return Err(ChainError::BlockTooLarge {
                max: crate::MAX_TXS_PER_BLOCK,
            });
        }
        let expected_tx_root = Self::compute_tx_root(&self.transactions)?;
        if self.header.tx_root != expected_tx_root {
            return Err(ChainError::InvalidTxRoot);
        }
        let expected_hash = self.header.hash()?;
        if self.hash != expected_hash {
            return Err(ChainError::InvalidBlockHash);
        }
        if let Some(prev_block) = prev {
            if self.header.height != prev_block.header.height + 1 {
                return Err(ChainError::InvalidBlockHeight {
                    expected: prev_block.header.height + 1,
                    actual: self.header.height,
                });
            }
            if self.header.prev_hash != prev_block.hash {
                return Err(ChainError::InvalidPrevHash);
            }
            if self.header.timestamp < prev_block.header.timestamp {
                return Err(ChainError::InvalidTimestamp {
                    previous: prev_block.header.timestamp,
                    actual: self.header.timestamp,
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_state_root() -> String {
        State::new().compute_state_root()
    }

    #[test]
    fn signed_block_verifies_and_detects_tampering() {
        let validator = Keypair::from_secret_bytes(&[1u8; 32]);
        let genesis = Block::genesis(100, validator.address(), empty_state_root()).unwrap();
        let b1 = Block::new_signed(
            1,
            genesis.hash.clone(),
            empty_state_root(),
            105,
            &validator,
            Vec::new(),
        )
        .unwrap();

        assert!(b1.verify_integrity(Some(&genesis)).is_ok());
        assert!(b1.verify_signature().is_ok());

        let mut bad_sig = b1.clone();
        bad_sig.signature = hex::encode([0u8; 64]);
        assert_eq!(
            bad_sig.verify_signature(),
            Err(ChainError::InvalidSignature)
        );

        let mut bad_prev = b1.clone();
        bad_prev.header.prev_hash = "f".repeat(64);
        bad_prev.hash = bad_prev.header.hash().unwrap();
        assert_eq!(
            bad_prev.verify_integrity(Some(&genesis)),
            Err(ChainError::InvalidPrevHash)
        );
    }

    #[test]
    fn timestamp_must_not_move_backwards() {
        let validator = Keypair::from_secret_bytes(&[2u8; 32]);
        let genesis = Block::genesis(1_000, validator.address(), empty_state_root()).unwrap();
        let old = Block::new_signed(
            1,
            genesis.hash.clone(),
            empty_state_root(),
            999,
            &validator,
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            old.verify_integrity(Some(&genesis)),
            Err(ChainError::InvalidTimestamp {
                previous: 1_000,
                actual: 999
            })
        );
    }

    #[test]
    fn tx_root_changes_with_transactions() {
        let kp = Keypair::from_secret_bytes(&[3u8; 32]);
        let to = Keypair::from_secret_bytes(&[4u8; 32]).address();
        let tx = Transaction::new_signed(&kp, "c".into(), to, 5, 0, 0, 1).unwrap();
        let empty = Block::compute_tx_root(&[]).unwrap();
        let one = Block::compute_tx_root(std::slice::from_ref(&tx)).unwrap();
        let two = Block::compute_tx_root(&[tx.clone(), tx.clone()]).unwrap();
        assert_ne!(empty, one);
        assert_ne!(one, two);
        assert_eq!(Block::compute_tx_root(&[tx.clone(), tx]).unwrap(), two);
    }

    #[test]
    fn unsigned_block_fails_signature_check() {
        let kp = Keypair::from_secret_bytes(&[5u8; 32]);
        let block = Block::new(
            1,
            "0".repeat(64),
            empty_state_root(),
            10,
            kp.address(),
            Vec::new(),
        )
        .unwrap();
        assert_eq!(block.verify_signature(), Err(ChainError::InvalidSignature));
    }

    #[test]
    fn rfc6962_merkle_root_prevents_cve_2012_2459_duplication() {
        let kp = Keypair::from_secret_bytes(&[6u8; 32]);
        let to = Keypair::from_secret_bytes(&[7u8; 32]).address();
        let a = Transaction::new_signed(&kp, "c".into(), to.clone(), 1, 0, 0, 1).unwrap();
        let b = Transaction::new_signed(&kp, "c".into(), to.clone(), 2, 0, 1, 2).unwrap();
        let c = Transaction::new_signed(&kp, "c".into(), to, 3, 0, 2, 3).unwrap();

        let root_abc = Block::compute_tx_root(&[a.clone(), b.clone(), c.clone()]).unwrap();
        let root_abcc = Block::compute_tx_root(&[a, b, c.clone(), c]).unwrap();
        assert_ne!(root_abc, root_abcc);
    }

    #[test]
    fn state_root_is_bound_into_the_header_hash() {
        let validator = Keypair::from_secret_bytes(&[8u8; 32]);
        let root = empty_state_root();
        let block =
            Block::new_signed(1, "0".repeat(64), root.clone(), 10, &validator, Vec::new()).unwrap();
        assert_eq!(block.header.state_root, root);

        let mut tampered = block.clone();
        tampered.header.state_root = "f".repeat(64);
        tampered.hash = tampered.header.hash().unwrap();
        // The header hash changed, so the proposer signature no longer matches.
        assert_eq!(
            tampered.verify_signature(),
            Err(ChainError::InvalidSignature)
        );
        assert!(tampered.verify_state_root(&State::new()).is_err());
        assert!(block.verify_state_root(&State::new()).is_ok());
    }
}
