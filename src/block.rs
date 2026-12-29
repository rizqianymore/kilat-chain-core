use serde::{Deserialize, Serialize};

use crate::crypto::{sha256_hex, verify_signature, Address, Keypair};
use crate::error::{ChainError, ChainResult};
use crate::tx::Transaction;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockHeader {
    pub height: u64,
    pub prev_hash: String,
    pub tx_root: String,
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
    /// Computes a binary Merkle root. Leaves are the SHA-256 transaction hashes,
    /// parents hash their two concatenated hex children (Bitcoin-style, with the
    /// odd leaf duplicated at each level).
    pub fn compute_tx_root(transactions: &[Transaction]) -> ChainResult<String> {
        if transactions.is_empty() {
            return Ok(sha256_hex(b""));
        }
        let mut level: Vec<String> = transactions
            .iter()
            .map(|tx| tx.hash())
            .collect::<ChainResult<Vec<_>>>()?;
        while level.len() > 1 {
            if level.len() % 2 == 1 {
                let last = level.last().cloned().unwrap_or_default();
                level.push(last);
            }
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.as_chunks::<2>().0 {
                let mut combined = String::with_capacity(pair[0].len() + pair[1].len());
                combined.push_str(&pair[0]);
                combined.push_str(&pair[1]);
                next.push(sha256_hex(combined.as_bytes()));
            }
            level = next;
        }
        Ok(level.remove(0))
    }

    pub fn new(
        height: u64,
        prev_hash: String,
        timestamp: u64,
        proposer: Address,
        transactions: Vec<Transaction>,
    ) -> ChainResult<Self> {
        let tx_root = Self::compute_tx_root(&transactions)?;
        let header = BlockHeader {
            height,
            prev_hash,
            tx_root,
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

    pub fn new_signed(
        height: u64,
        prev_hash: String,
        timestamp: u64,
        validator: &Keypair,
        transactions: Vec<Transaction>,
    ) -> ChainResult<Self> {
        let mut block = Self::new(
            height,
            prev_hash,
            timestamp,
            validator.address(),
            transactions,
        )?;
        let sig = validator.sign(block.hash.as_bytes());
        block.signature = hex::encode(sig);
        Ok(block)
    }

    pub fn genesis(timestamp: u64, proposer: Address) -> ChainResult<Self> {
        Self::new(0, "0".repeat(64), timestamp, proposer, Vec::new())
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

    #[test]
    fn signed_block_verifies_and_detects_tampering() {
        let validator = Keypair::from_secret_bytes(&[1u8; 32]);
        let genesis = Block::genesis(100, validator.address()).unwrap();
        let b1 = Block::new_signed(1, genesis.hash.clone(), 105, &validator, Vec::new()).unwrap();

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
        let genesis = Block::genesis(1_000, validator.address()).unwrap();
        let old = Block::new_signed(1, genesis.hash.clone(), 999, &validator, Vec::new()).unwrap();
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
        let block = Block::new(1, "0".repeat(64), 10, kp.address(), Vec::new()).unwrap();
        assert_eq!(block.verify_signature(), Err(ChainError::InvalidSignature));
    }
}
