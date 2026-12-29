use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::crypto::Address;
use crate::error::{ChainError, ChainResult};
use crate::tx::Transaction;
use crate::{block_reward, MAX_SUPPLY};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Account {
    pub balance: u64,
    pub nonce: u64,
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
        state.apply_tx(&tx, &validator.address(), "kilat").unwrap();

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
            state.apply_tx(&bad_nonce, &validator.address(), "kilat"),
            Err(ChainError::InvalidNonce {
                expected: 0,
                actual: 2
            })
        );

        let too_much =
            Transaction::new_signed(&alice, "kilat".into(), bob.address(), 100, 1, 0, 1).unwrap();
        assert_eq!(
            state.apply_tx(&too_much, &validator.address(), "kilat"),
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
            state.apply_tx(&tx, &validator.address(), "kilat"),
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
            state.apply_tx(&tx, &validator.address(), "kilat"),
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
            .apply_tx(&too_much, &validator.address(), "kilat")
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
