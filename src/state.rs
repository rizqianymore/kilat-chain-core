use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::crypto::{sha256_bytes, sha256_hex, Address};
use crate::error::{ChainError, ChainResult};
use crate::tx::Transaction;
use crate::{block_reward, MAX_SUPPLY};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Account {
    pub balance: u64,
    pub nonce: u64,
}

/// Merkle inclusion proof for one account against a block's `state_root`.
/// `siblings[i]` is the sibling at level `i`; `None` marks a level where the
/// node was promoted unchanged (odd node count).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StateProof {
    pub address: String,
    pub balance: u64,
    pub nonce: u64,
    pub leaf_index: usize,
    pub siblings: Vec<Option<String>>,
}

fn account_leaf(addr: &str, account: &Account) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + addr.len() + 16);
    buf.push(0x00);
    buf.extend_from_slice(addr.as_bytes());
    buf.extend_from_slice(&account.balance.to_le_bytes());
    buf.extend_from_slice(&account.nonce.to_le_bytes());
    sha256_bytes(&buf)
}

fn combine_nodes(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(&left);
    buf[33..65].copy_from_slice(&right);
    sha256_bytes(&buf)
}

/// Verifies a `StateProof` against a `state_root` published in a block header.
pub fn verify_state_proof(root: &str, proof: &StateProof) -> ChainResult<()> {
    let address = Address::from_hex(&proof.address)?;
    let mut node = account_leaf(
        address.as_str(),
        &Account {
            balance: proof.balance,
            nonce: proof.nonce,
        },
    );
    let mut index = proof.leaf_index;
    for sibling in &proof.siblings {
        if let Some(sibling_hex) = sibling {
            let sibling: [u8; 32] = hex::decode(sibling_hex)
                .map_err(|_| ChainError::InvalidStateRoot {
                    expected: root.to_string(),
                    actual: sibling_hex.clone(),
                })?
                .try_into()
                .map_err(|_| ChainError::InvalidStateRoot {
                    expected: root.to_string(),
                    actual: sibling_hex.clone(),
                })?;
            node = if index.is_multiple_of(2) {
                combine_nodes(node, sibling)
            } else {
                combine_nodes(sibling, node)
            };
        }
        index /= 2;
    }
    let computed = hex::encode(node);
    if computed != root {
        return Err(ChainError::InvalidStateRoot {
            expected: root.to_string(),
            actual: computed,
        });
    }
    Ok(())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    pub accounts: BTreeMap<String, Account>,
    /// Total minted supply (never decreases: fees are recycled to the proposer).
    #[serde(default)]
    pub total_supply: u64,
    /// Accounts touched since the last durable write. Not serialized and not
    /// compared; used by storage to persist only the delta.
    #[serde(skip)]
    pub dirty: BTreeSet<String>,
}

impl State {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_alloc(alloc: BTreeMap<String, u64>) -> Self {
        let mut state = Self::new();
        for (addr, balance) in alloc {
            let key = addr.trim().to_ascii_lowercase();
            state.total_supply = state.total_supply.saturating_add(balance);
            state
                .accounts
                .insert(key.clone(), Account { balance, nonce: 0 });
            state.dirty.insert(key);
        }
        state
    }

    /// Recomputes `total_supply` for states loaded from older on-disk formats
    /// that predate the field.
    pub fn reconcile_supply(&mut self) {
        if self.total_supply == 0 {
            self.total_supply = self
                .accounts
                .values()
                .fold(0u64, |acc, acct| acc.saturating_add(acct.balance));
        }
    }

    pub fn get_account(&self, addr: &Address) -> Account {
        self.accounts
            .get(addr.as_str())
            .cloned()
            .unwrap_or_default()
    }

    pub fn get_balance(&self, addr: &Address) -> u64 {
        self.get_account(addr).balance
    }

    pub fn get_nonce(&self, addr: &Address) -> u64 {
        self.get_account(addr).nonce
    }

    pub fn dirty_keys(&self) -> &BTreeSet<String> {
        &self.dirty
    }

    pub fn mark_clean(&mut self) {
        self.dirty.clear();
    }

    /// Computes a deterministic RFC 6962 domain-separated Merkle root over all
    /// accounts (sorted by `address` because `accounts` is a `BTreeMap`).
    pub fn compute_state_root(&self) -> String {
        if self.accounts.is_empty() {
            return sha256_hex(b"");
        }
        let mut level: Vec<[u8; 32]> = self
            .accounts
            .iter()
            .map(|(addr, acct)| account_leaf(addr, acct))
            .collect();
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let (pairs, rem) = level.as_chunks::<2>();
            for pair in pairs {
                next.push(combine_nodes(pair[0], pair[1]));
            }
            if let Some(odd) = rem.first() {
                next.push(*odd);
            }
            level = next;
        }
        hex::encode(level[0])
    }

    /// Builds a Merkle inclusion proof for `addr` against `compute_state_root`.
    pub fn state_proof(&self, addr: &Address) -> Option<StateProof> {
        let index = self.accounts.keys().position(|key| key == addr.as_str())?;
        let account = self.accounts.get(addr.as_str())?.clone();
        let mut level: Vec<[u8; 32]> = self
            .accounts
            .iter()
            .map(|(key, acct)| account_leaf(key, acct))
            .collect();
        let mut idx = index;
        let mut siblings = Vec::new();

        while level.len() > 1 {
            let sibling = if idx % 2 == 1 {
                level.get(idx - 1).copied()
            } else {
                level.get(idx + 1).copied()
            };
            siblings.push(sibling.map(hex::encode));

            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let (pairs, rem) = level.as_chunks::<2>();
            for pair in pairs {
                next.push(combine_nodes(pair[0], pair[1]));
            }
            if let Some(odd) = rem.first() {
                next.push(*odd);
            }
            level = next;
            idx /= 2;
        }

        Some(StateProof {
            address: addr.to_string(),
            balance: account.balance,
            nonce: account.nonce,
            leaf_index: index,
            siblings,
        })
    }

    fn credit(&mut self, addr: &Address, amount: u64, allow_overflow: bool) -> ChainResult<()> {
        let key = addr.as_str().to_string();
        let mut acct = self.get_account(addr);
        acct.balance = if allow_overflow {
            acct.balance.saturating_add(amount)
        } else {
            acct.balance
                .checked_add(amount)
                .ok_or(ChainError::Overflow)?
        };
        self.accounts.insert(key.clone(), acct);
        self.dirty.insert(key);
        Ok(())
    }

    /// Credits the BTC-style block subsidy (with halving) to the proposer,
    /// hard-capped at `MAX_SUPPLY` across the whole chain.
    pub fn apply_block_reward(&mut self, height: u64, proposer: &Address) -> ChainResult<()> {
        let scheduled = block_reward(height);
        if scheduled == 0 {
            return Ok(());
        }
        let room = MAX_SUPPLY.saturating_sub(self.total_supply);
        let reward = scheduled.min(room);
        if reward == 0 {
            return Ok(());
        }
        self.credit(proposer, reward, false)?;
        self.total_supply = self
            .total_supply
            .checked_add(reward)
            .ok_or(ChainError::Overflow)?;
        Ok(())
    }

    /// Atomically validates and applies a transaction to the state.
    /// Mutations only happen after every check has passed.
    pub fn apply_tx(
        &mut self,
        tx: &Transaction,
        proposer: &Address,
        chain_id: &str,
        block_timestamp: u64,
    ) -> ChainResult<()> {
        if tx.chain_id != chain_id {
            return Err(ChainError::InvalidChainId {
                expected: chain_id.to_string(),
                actual: tx.chain_id.clone(),
            });
        }
        if tx.amount == 0 {
            return Err(ChainError::ZeroAmount);
        }
        if tx.unlock_time > 0 && block_timestamp < tx.unlock_time {
            return Err(ChainError::TxLocked {
                unlock_time: tx.unlock_time,
                current: block_timestamp,
            });
        }
        tx.verify_signature()?;

        let sender = self.get_account(&tx.from);
        if tx.nonce != sender.nonce {
            return Err(ChainError::InvalidNonce {
                expected: sender.nonce,
                actual: tx.nonce,
            });
        }

        let total_cost = tx.amount.checked_add(tx.fee).ok_or(ChainError::Overflow)?;
        if sender.balance < total_cost {
            return Err(ChainError::InsufficientBalance {
                needed: total_cost,
                available: sender.balance,
            });
        }

        // Overflow pre-checks, so a rejected transfer cannot leave the state half-applied.
        let recipient = self.get_account(&tx.to);
        recipient
            .balance
            .checked_add(tx.amount)
            .ok_or(ChainError::Overflow)?;
        if tx.fee > 0 {
            let proposer_acct = self.get_account(proposer);
            proposer_acct
                .balance
                .checked_add(tx.fee)
                .ok_or(ChainError::Overflow)?;
        }

        let sender_key = tx.from.as_str().to_string();
        let mut new_sender = sender;
        new_sender.balance -= total_cost;
        new_sender.nonce = new_sender.nonce.saturating_add(1);
        self.accounts.insert(sender_key.clone(), new_sender);
        self.dirty.insert(sender_key);

        self.credit(&tx.to, tx.amount, false)?;
        if tx.fee > 0 {
            self.credit(proposer, tx.fee, false)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keypair;

    fn funded_state(alice: &Keypair, balance: u64) -> State {
        let mut alloc = BTreeMap::new();
        alloc.insert(alice.address().to_string(), balance);
        State::with_alloc(alloc)
    }

    #[test]
    fn apply_tx_transfers_and_credits_fee() {
        let alice = Keypair::from_secret_bytes(&[10u8; 32]);
        let bob = Keypair::from_secret_bytes(&[11u8; 32]);
        let validator = Keypair::from_secret_bytes(&[12u8; 32]);
        let mut state = funded_state(&alice, 1_000);

        let tx =
            Transaction::new_signed(&alice, "kilat".into(), bob.address(), 400, 5, 0, 1).unwrap();
        state
            .apply_tx(&tx, &validator.address(), "kilat", 1_000)
            .unwrap();

        assert_eq!(state.get_balance(&alice.address()), 595);
        assert_eq!(state.get_nonce(&alice.address()), 1);
        assert_eq!(state.get_balance(&bob.address()), 400);
        assert_eq!(state.get_balance(&validator.address()), 5);
        assert_eq!(state.total_supply, 1_000);
    }

    #[test]
    fn apply_tx_rejects_bad_nonce_and_insufficient_balance() {
        let alice = Keypair::from_secret_bytes(&[10u8; 32]);
        let bob = Keypair::from_secret_bytes(&[11u8; 32]);
        let validator = Keypair::from_secret_bytes(&[12u8; 32]);
        let mut state = funded_state(&alice, 100);

        let bad_nonce =
            Transaction::new_signed(&alice, "kilat".into(), bob.address(), 10, 1, 2, 1).unwrap();
        assert_eq!(
            state.apply_tx(&bad_nonce, &validator.address(), "kilat", 1_000),
            Err(ChainError::InvalidNonce {
                expected: 0,
                actual: 2
            })
        );

        let too_much =
            Transaction::new_signed(&alice, "kilat".into(), bob.address(), 100, 1, 0, 1).unwrap();
        assert_eq!(
            state.apply_tx(&too_much, &validator.address(), "kilat", 1_000),
            Err(ChainError::InsufficientBalance {
                needed: 101,
                available: 100
            })
        );
    }

    #[test]
    fn apply_tx_rejects_tampered_signature() {
        let alice = Keypair::from_secret_bytes(&[10u8; 32]);
        let bob = Keypair::from_secret_bytes(&[11u8; 32]);
        let validator = Keypair::from_secret_bytes(&[12u8; 32]);
        let mut state = funded_state(&alice, 1_000);

        let mut tx =
            Transaction::new_signed(&alice, "kilat".into(), bob.address(), 10, 1, 0, 1).unwrap();
        tx.amount = 999;
        assert_eq!(
            state.apply_tx(&tx, &validator.address(), "kilat", 1_000),
            Err(ChainError::InvalidSignature)
        );
    }

    #[test]
    fn apply_tx_rejects_foreign_chain_id() {
        let alice = Keypair::from_secret_bytes(&[10u8; 32]);
        let bob = Keypair::from_secret_bytes(&[11u8; 32]);
        let validator = Keypair::from_secret_bytes(&[12u8; 32]);
        let mut state = funded_state(&alice, 1_000);

        let tx = Transaction::new_signed(&alice, "other-chain".into(), bob.address(), 10, 1, 0, 1)
            .unwrap();
        assert_eq!(
            state.apply_tx(&tx, &validator.address(), "kilat", 1_000),
            Err(ChainError::InvalidChainId {
                expected: "kilat".into(),
                actual: "other-chain".into()
            })
        );
    }

    #[test]
    fn invalid_tx_leaves_state_untouched() {
        let alice = Keypair::from_secret_bytes(&[10u8; 32]);
        let bob = Keypair::from_secret_bytes(&[11u8; 32]);
        let validator = Keypair::from_secret_bytes(&[12u8; 32]);
        let mut state = funded_state(&alice, 1_000);
        let before = state.clone();

        let too_much =
            Transaction::new_signed(&alice, "kilat".into(), bob.address(), 1_000, 1, 0, 1).unwrap();
        assert!(state
            .apply_tx(&too_much, &validator.address(), "kilat", 1_000)
            .is_err());
        assert_eq!(state.accounts, before.accounts);
        assert_eq!(state.total_supply, before.total_supply);
    }

    #[test]
    fn block_reward_is_capped_at_max_supply() {
        let mut state = State::new();
        state.total_supply = MAX_SUPPLY - 1;
        let proposer = Keypair::from_secret_bytes(&[13u8; 32]).address();
        state.apply_block_reward(1, &proposer).unwrap();
        assert_eq!(state.get_balance(&proposer), 1);
        assert_eq!(state.total_supply, MAX_SUPPLY);

        state.apply_block_reward(2, &proposer).unwrap();
        assert_eq!(state.get_balance(&proposer), 1);
        assert_eq!(state.total_supply, MAX_SUPPLY);
    }

    #[test]
    fn time_locked_tx_is_rejected_until_unlock_time() {
        let alice = Keypair::from_secret_bytes(&[15u8; 32]);
        let bob = Keypair::from_secret_bytes(&[16u8; 32]);
        let validator = Keypair::from_secret_bytes(&[17u8; 32]);
        let mut state = funded_state(&alice, 1_000);

        let tx = crate::tx::TxBuilder::new(&alice, "kilat", bob.address(), 100, 1, 0, 100)
            .with_unlock_time(1_500)
            .sign_ed25519(&alice)
            .unwrap();

        assert_eq!(
            state.apply_tx(&tx, &validator.address(), "kilat", 1_400),
            Err(ChainError::TxLocked {
                unlock_time: 1_500,
                current: 1_400
            })
        );
        assert_eq!(state.get_balance(&bob.address()), 0);

        state
            .apply_tx(&tx, &validator.address(), "kilat", 1_500)
            .unwrap();
        assert_eq!(state.get_balance(&bob.address()), 100);
        assert_eq!(state.get_nonce(&alice.address()), 1);
    }

    #[test]
    fn state_proof_verifies_for_every_account() {
        let keys: Vec<Keypair> = (0..5u8)
            .map(|i| Keypair::from_secret_bytes(&[60 + i; 32]))
            .collect();
        let mut alloc = BTreeMap::new();
        for (i, kp) in keys.iter().enumerate() {
            alloc.insert(kp.address().to_string(), (i as u64 + 1) * 1_000);
        }
        let state = State::with_alloc(alloc);
        let root = state.compute_state_root();

        for kp in &keys {
            let proof = state.state_proof(&kp.address()).unwrap();
            assert_eq!(proof.balance, state.get_balance(&kp.address()));
            verify_state_proof(&root, &proof).unwrap();

            // A tampered proof cannot reach the same root.
            let mut tampered = proof.clone();
            tampered.balance = tampered.balance.saturating_add(1);
            assert!(verify_state_proof(&root, &tampered).is_err());
        }

        assert!(state.state_proof(&keys[0].address()).is_some());
        assert!(State::new().state_proof(&keys[0].address()).is_none());
    }

    #[test]
    fn dirty_set_tracks_mutations_and_can_be_cleared() {
        let alice = Keypair::from_secret_bytes(&[10u8; 32]);
        let mut state = funded_state(&alice, 10);
        assert_eq!(state.dirty.len(), 1);
        state.mark_clean();
        assert!(state.dirty.is_empty());

        let mut alloc = BTreeMap::new();
        alloc.insert(alice.address().to_string(), 10);
        let mut fresh = State::with_alloc(alloc);
        fresh.mark_clean();
        fresh
            .apply_block_reward(1, &Keypair::from_secret_bytes(&[14u8; 32]).address())
            .unwrap();
        assert_eq!(fresh.dirty.len(), 1);
        assert_eq!(fresh.total_supply, 10 + block_reward(1));
    }
}
