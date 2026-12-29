use crate::block::Block;
use crate::crypto::Address;
use crate::error::{ChainError, ChainResult};

/// Round-robin Proof of Authority (PoA) consensus.
///
/// The proposer for a block at `height` is `validators[height % n]`, so every
/// validator signs exactly one block per round. Genesis (height 0) is exempt.
#[derive(Debug, Clone)]
pub struct PoAConsensus {
    validators: Vec<Address>,
}

impl PoAConsensus {
    pub fn new(validators: Vec<Address>) -> ChainResult<Self> {
        if validators.is_empty() {
            return Err(ChainError::NoValidators);
        }
        Ok(Self { validators })
    }

    pub fn expected_proposer(&self, height: u64) -> &Address {
        let idx = (height as usize) % self.validators.len();
        &self.validators[idx]
    }

    pub fn is_validator(&self, addr: &Address) -> bool {
        self.validators.iter().any(|v| v == addr)
    }

    pub fn verify_proposer(&self, block: &Block) -> ChainResult<()> {
        let expected = self.expected_proposer(block.header.height);
        if &block.header.proposer != expected {
            return Err(ChainError::UnauthorizedProposer(
                block.header.proposer.to_string(),
            ));
        }
        block.verify_signature()?;
        Ok(())
    }

    pub fn validators(&self) -> &[Address] {
        &self.validators
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keypair;
    use crate::state::State;

    fn setup(n: usize) -> (Vec<Keypair>, PoAConsensus) {
        let keys: Vec<Keypair> = (0..n)
            .map(|i| Keypair::from_secret_bytes(&[(i as u8) + 1; 32]))
            .collect();
        let consensus = PoAConsensus::new(keys.iter().map(|k| k.address()).collect()).unwrap();
        (keys, consensus)
    }

    #[test]
    fn rotation_is_round_robin() {
        let (keys, consensus) = setup(3);
        for height in 0..9u64 {
            assert_eq!(
                consensus.expected_proposer(height),
                &keys[(height % 3) as usize].address()
            );
        }
    }

    #[test]
    fn rejects_empty_validator_set() {
        assert_eq!(
            PoAConsensus::new(Vec::new()).unwrap_err(),
            ChainError::NoValidators
        );
    }

    #[test]
    fn rejects_out_of_turn_proposer() {
        let (keys, consensus) = setup(2);
        let wrong = Block::new_signed(
            1,
            "0".repeat(64),
            State::new().compute_state_root(),
            1,
            &keys[0],
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            consensus.verify_proposer(&wrong),
            Err(ChainError::UnauthorizedProposer(
                keys[0].address().to_string()
            ))
        );
        let right = Block::new_signed(
            1,
            "0".repeat(64),
            State::new().compute_state_root(),
            1,
            &keys[1],
            Vec::new(),
        )
        .unwrap();
        assert!(consensus.verify_proposer(&right).is_ok());
    }
}
