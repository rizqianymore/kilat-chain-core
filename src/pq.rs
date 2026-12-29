use pqcrypto_dilithium::dilithium3;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey, SecretKey};

use crate::crypto::{sha256_bytes, Address};
use crate::error::{ChainError, ChainResult};

pub const SIG_SCHEME_ED25519: &str = "ed25519";
pub const SIG_SCHEME_HYBRID_PQ: &str = "hybrid-ed25519-dilithium3";

/// Post-quantum Dilithium3 (ML-DSA-65 equivalent) keypair.
pub struct PqKeypair {
    pk: dilithium3::PublicKey,
    sk: dilithium3::SecretKey,
}

impl PqKeypair {
    pub fn generate() -> Self {
        let (pk, sk) = dilithium3::keypair();
        Self { pk, sk }
    }

    pub fn from_bytes(pk_bytes: &[u8], sk_bytes: &[u8]) -> ChainResult<Self> {
        let pk = dilithium3::PublicKey::from_bytes(pk_bytes)
            .map_err(|_| ChainError::InvalidPublicKey("invalid Dilithium3 public key".into()))?;
        let sk = dilithium3::SecretKey::from_bytes(sk_bytes)
            .map_err(|_| ChainError::InvalidPublicKey("invalid Dilithium3 secret key".into()))?;
        Ok(Self { pk, sk })
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        self.pk.as_bytes()
    }

    pub fn secret_key_bytes(&self) -> &[u8] {
        self.sk.as_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        dilithium3::detached_sign(message, &self.sk)
            .as_bytes()
            .to_vec()
    }
}

pub fn verify_pq_signature(pk_bytes: &[u8], message: &[u8], sig_bytes: &[u8]) -> ChainResult<()> {
    let pk = dilithium3::PublicKey::from_bytes(pk_bytes)
        .map_err(|_| ChainError::InvalidPublicKey("invalid Dilithium3 public key".into()))?;
    let sig = dilithium3::DetachedSignature::from_bytes(sig_bytes)
        .map_err(|_| ChainError::InvalidSignature)?;
    dilithium3::verify_detached_signature(&sig, message, &pk)
        .map_err(|_| ChainError::InvalidSignature)
}

/// Derives a hybrid `klt0` address from SHA-256(ed25519_pub || pq_pub).
pub fn derive_hybrid_address(ed_pubkey: &[u8; 32], pq_pubkey: &[u8]) -> Address {
    let mut combined = Vec::with_capacity(ed_pubkey.len() + pq_pubkey.len());
    combined.extend_from_slice(ed_pubkey);
    combined.extend_from_slice(pq_pubkey);
    let digest = sha256_bytes(&combined);
    Address::from_pubkey_bytes(&digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_sign_verify_and_detect_tampering() {
        let kp = PqKeypair::generate();
        let msg = b"kilat post-quantum tx";
        let sig = kp.sign(msg);

        assert!(verify_pq_signature(kp.public_key_bytes(), msg, &sig).is_ok());
        assert_eq!(
            verify_pq_signature(kp.public_key_bytes(), b"tampered", &sig),
            Err(ChainError::InvalidSignature)
        );
    }
}
