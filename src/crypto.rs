use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{de, Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{ChainError, ChainResult};

pub type PublicKeyBytes = [u8; 32];
pub type SignatureBytes = [u8; 64];

pub const ADDRESS_PREFIX: &str = "klt0";
pub const ADDRESS_BYTES: usize = 32;

/// 32-byte account address encoded as `klt0` + lowercase hex string in JSON.
/// Deserialization validates the address and normalizes it to lowercase so
/// that every `Address` held in memory is byte-for-byte comparable.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Address(pub String);

impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Address::from_hex(&raw).map_err(de::Error::custom)
    }
}

impl Address {
    pub fn from_pubkey_bytes(pubkey: &[u8; 32]) -> Self {
        Self(format!("{ADDRESS_PREFIX}{}", hex::encode(pubkey)))
    }

    pub fn from_hex(s: &str) -> ChainResult<Self> {
        let lower = s.trim().to_ascii_lowercase();
        let raw = lower.strip_prefix(ADDRESS_PREFIX).unwrap_or(&lower);
        let bytes = hex::decode(raw).map_err(|e| ChainError::InvalidAddress(e.to_string()))?;
        if bytes.len() != ADDRESS_BYTES {
            return Err(ChainError::InvalidAddress(format!(
                "expected {ADDRESS_BYTES} bytes, got {}",
                bytes.len()
            )));
        }
        // Re-encode from the decoded bytes so odd hex casing cannot linger.
        Ok(Self(format!("{ADDRESS_PREFIX}{}", hex::encode(bytes))))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn to_bytes(&self) -> ChainResult<[u8; 32]> {
        let raw = self.0.strip_prefix(ADDRESS_PREFIX).unwrap_or(&self.0);
        let bytes = hex::decode(raw).map_err(|e| ChainError::InvalidAddress(e.to_string()))?;
        bytes
            .try_into()
            .map_err(|_| ChainError::InvalidAddress("address must be 32 bytes".into()))
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::str::FromStr for Address {
    type Err = ChainError;

    fn from_str(s: &str) -> ChainResult<Self> {
        Self::from_hex(s)
    }
}

pub struct Keypair {
    signing_key: SigningKey,
}

impl Keypair {
    pub fn generate() -> Self {
        let mut csprng = OsRng;
        Self {
            signing_key: SigningKey::generate(&mut csprng),
        }
    }

    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(bytes),
        }
    }

    pub fn secret_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn public_key_bytes(&self) -> PublicKeyBytes {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn address(&self) -> Address {
        Address::from_pubkey_bytes(&self.public_key_bytes())
    }

    /// Builds a keypair from its 64-char hex secret and verifies that the
    /// derived address matches `expected`. Used at node startup so a config
    /// cannot pair one address with another validator's secret.
    pub fn from_secret_hex(secret_hex: &str, expected: &Address) -> ChainResult<Self> {
        let bytes = hex::decode(secret_hex.trim())
            .map_err(|e| ChainError::InvalidAddress(format!("validator_secret_hex: {e}")))?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            ChainError::InvalidAddress("validator_secret_hex must be 32 bytes".into())
        })?;
        let kp = Self::from_secret_bytes(&arr);
        if &kp.address() != expected {
            return Err(ChainError::InvalidAddress(format!(
                "validator_secret_hex derives {} but validator_address is {}",
                kp.address(),
                expected
            )));
        }
        Ok(kp)
    }

    pub fn sign(&self, message: &[u8]) -> SignatureBytes {
        self.signing_key.sign(message).to_bytes()
    }
}

impl std::fmt::Debug for Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print secret material.
        f.debug_struct("Keypair")
            .field("address", &self.address())
            .finish()
    }
}

pub fn verify_signature(
    pubkey: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> ChainResult<()> {
    let vk = VerifyingKey::from_bytes(pubkey)
        .map_err(|e| ChainError::InvalidPublicKey(e.to_string()))?;
    let sig = Signature::from_bytes(signature);
    vk.verify(message, &sig)
        .map_err(|_| ChainError::InvalidSignature)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Constant-time byte comparison for secrets (API keys, tokens).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_roundtrip_is_normalized() {
        let kp = Keypair::from_secret_bytes(&[3u8; 32]);
        let addr = kp.address();
        let upper = addr.as_str().to_ascii_uppercase();
        assert_eq!(Address::from_hex(&upper).unwrap(), addr);

        let raw_hex = addr.as_str().trim_start_matches(ADDRESS_PREFIX);
        let no_prefix = Address::from_hex(raw_hex).unwrap();
        assert_eq!(no_prefix, addr);

        assert!(Address::from_hex("klt0deadbeef").is_err());
    }

    #[test]
    fn ct_eq_behaves() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }

    #[test]
    fn secret_hex_must_match_address() {
        let kp = Keypair::from_secret_bytes(&[9u8; 32]);
        let other = Keypair::from_secret_bytes(&[10u8; 32]);
        let hex_secret = hex::encode(kp.secret_bytes());
        assert!(Keypair::from_secret_hex(&hex_secret, &kp.address()).is_ok());
        assert!(Keypair::from_secret_hex(&hex_secret, &other.address()).is_err());
    }
}
