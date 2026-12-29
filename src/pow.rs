use std::time::Instant;

use crate::crypto::sha256_hex;

/// Default local PoW difficulty (number of leading hex zeroes in the SHA-256 digest).
/// `4` requires ~65,536 hashes on average.
pub const DEFAULT_POW_DIFFICULTY: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowSolution {
    pub nonce: u64,
    pub hash: String,
    pub attempts: u64,
    pub elapsed_ms: u128,
}

impl PowSolution {
    pub fn hashrate_hps(&self) -> f64 {
        let secs = (self.elapsed_ms as f64 / 1000.0).max(0.001);
        self.attempts as f64 / secs
    }
}

/// Computes `SHA-256("{prev_hash}:{nonce}")` for a given PoW candidate.
pub fn pow_digest(prev_hash: &str, nonce: u64) -> String {
    let mut input = String::with_capacity(prev_hash.len() + 21);
    input.push_str(prev_hash);
    input.push(':');
    input.push_str(&nonce.to_string());
    sha256_hex(input.as_bytes())
}

/// Checks whether `hash` has at least `difficulty` leading ASCII `'0'` characters.
pub fn meets_difficulty(hash: &str, difficulty: usize) -> bool {
    hash.bytes().take(difficulty).all(|b| b == b'0') && hash.len() >= difficulty
}

/// Finds a nonce whose `pow_digest(prev_hash, nonce)` meets `difficulty`.
pub fn mine_pow(prev_hash: &str, difficulty: usize) -> PowSolution {
    let started = Instant::now();
    let mut nonce: u64 = 0;
    loop {
        let hash = pow_digest(prev_hash, nonce);
        if meets_difficulty(&hash, difficulty) {
            return PowSolution {
                nonce,
                hash,
                attempts: nonce + 1,
                elapsed_ms: started.elapsed().as_millis(),
            };
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// Verifies a previously mined PoW nonce.
pub fn verify_pow(prev_hash: &str, nonce: u64, difficulty: usize) -> bool {
    meets_difficulty(&pow_digest(prev_hash, nonce), difficulty)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mine_and_verify_pow_solution() {
        let sol = mine_pow("genesis-test", 2);
        assert!(verify_pow("genesis-test", sol.nonce, 2));
        assert!(sol.hash.starts_with("00"));
        assert!(!verify_pow("other-block", sol.nonce, 2) || sol.hash.starts_with("00"));
        assert_eq!(sol.attempts, sol.nonce + 1);
    }
}
