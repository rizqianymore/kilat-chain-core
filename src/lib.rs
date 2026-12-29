pub mod bech32m;
pub mod block;
pub mod consensus;
pub mod crypto;
pub mod error;
pub mod pow;
pub mod pq;
pub mod state;
pub mod tx;

pub const COIN_TICKER: &str = "KLT";
pub const COIN_DECIMALS: u8 = 8;
pub const MAX_SUPPLY: u64 = 21_000_000 * 100_000_000;
pub const INITIAL_BLOCK_REWARD: u64 = 50 * 100_000_000;
pub const HALVING_INTERVAL: u64 = 210_000;
pub const MAX_TXS_PER_BLOCK: usize = 1_000;

pub fn block_reward(height: u64) -> u64 {
    let halvings = height / HALVING_INTERVAL;
    if halvings >= 64 {
        return 0;
    }
    INITIAL_BLOCK_REWARD >> halvings
}

/// Formats raw base units into a human-readable string with thousands separators
/// and fixed `COIN_DECIMALS` decimal places (e.g. `10,000.00000000`).
pub fn format_amount(raw: u64) -> String {
    let scale = 10u64.pow(COIN_DECIMALS as u32);
    let whole = raw / scale;
    let frac = raw % scale;

    let whole_str = whole.to_string();
    let mut with_commas = String::with_capacity(whole_str.len() + whole_str.len() / 3);
    for (i, ch) in whole_str.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            with_commas.push(',');
        }
        with_commas.push(ch);
    }
    let whole_formatted: String = with_commas.chars().rev().collect();
    format!(
        "{whole_formatted}.{frac:0width$}",
        width = COIN_DECIMALS as usize
    )
}

/// Parses a decimal KLT amount string (e.g. `"1.5"`, `"100"`, `"10,000.25"`)
/// into raw base units using `COIN_DECIMALS`.
pub fn parse_amount(input: &str) -> ChainResult<u64> {
    let cleaned = input.trim().replace(',', "");
    if cleaned.is_empty() {
        return Err(ChainError::Serialization("empty amount".into()));
    }
    let mut parts = cleaned.split('.');
    let whole_str = parts.next().unwrap_or("0");
    let frac_str = parts.next().unwrap_or("");
    if parts.next().is_some() {
        return Err(ChainError::Serialization("invalid decimal format".into()));
    }
    if frac_str.len() > COIN_DECIMALS as usize {
        return Err(ChainError::Serialization(format!(
            "too many decimal places (max {COIN_DECIMALS})"
        )));
    }
    let whole: u64 = if whole_str.is_empty() {
        0
    } else {
        whole_str
            .parse()
            .map_err(|_| ChainError::Serialization("invalid integer part".into()))?
    };
    let scale = 10u64.pow(COIN_DECIMALS as u32);
    let padded_frac = format!("{frac_str:0<width$}", width = COIN_DECIMALS as usize);
    let frac: u64 = padded_frac
        .parse()
        .map_err(|_| ChainError::Serialization("invalid fractional part".into()))?;
    whole
        .checked_mul(scale)
        .and_then(|v| v.checked_add(frac))
        .ok_or(ChainError::Overflow)
}

pub use block::{Block, BlockHeader};
pub use consensus::PoAConsensus;
pub use crypto::{ct_eq, Address, Keypair, PublicKeyBytes, SignatureBytes};
pub use error::{ChainError, ChainResult};
pub use state::{verify_state_proof, Account, State, StateProof};
pub use tx::{MultisigPolicy, Transaction, TxBuilder};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_amount_adds_commas_and_decimals() {
        assert_eq!(format_amount(0), "0.00000000");
        assert_eq!(format_amount(1_000_000_000_000), "10,000.00000000");
        assert_eq!(format_amount(123_456_789), "1.23456789");
    }

    #[test]
    fn parse_amount_handles_valid_and_invalid_inputs() {
        assert_eq!(parse_amount("0").unwrap(), 0);
        assert_eq!(parse_amount("1.5").unwrap(), 150_000_000);
        assert_eq!(parse_amount("10,000.00000001").unwrap(), 1_000_000_000_001);
        assert!(parse_amount("1.123456789").is_err());
        assert!(parse_amount("1.2.3").is_err());
    }

    #[test]
    fn block_reward_halves_correctly() {
        assert_eq!(block_reward(0), INITIAL_BLOCK_REWARD);
        assert_eq!(block_reward(HALVING_INTERVAL), INITIAL_BLOCK_REWARD / 2);
        assert_eq!(block_reward(HALVING_INTERVAL * 64), 0);
    }
}
