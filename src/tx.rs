use serde::{Deserialize, Serialize};

use crate::crypto::{sha256_hex, verify_signature, Address, Keypair};
use crate::error::{ChainError, ChainResult};
use crate::pq::{verify_pq_signature, PqKeypair, SIG_SCHEME_ED25519, SIG_SCHEME_HYBRID_PQ};

/// Upper bounds on attacker-controlled hex blobs. Dilithium3 keys/signatures are
/// 1952 and 3293 bytes; these caps stop oversized payloads from reaching the
/// allocation-heavy PQ verifier.
const MAX_PQ_PUBKEY_HEX: usize = 8_192;
const MAX_PQ_SIG_HEX: usize = 16_384;

fn default_sig_scheme() -> String {
    SIG_SCHEME_ED25519.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Transaction {
    pub chain_id: String,
    pub from: Address,
    pub to: Address,
    pub amount: u64,
    pub fee: u64,
    pub nonce: u64,
    pub timestamp: u64,
    pub signature: String,
    #[serde(default = "default_sig_scheme")]
    pub sig_scheme: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<String>,
}

/// The payload that is actually signed and hashed. It commits to the signature
/// scheme and the PQ public key so that an attacker cannot strip the
/// post-quantum half (or swap its key) while keeping a valid Ed25519 signature.
#[derive(Debug, Serialize)]
struct CanonicalTx<'a> {
    chain_id: &'a str,
    from: &'a str,
    to: &'a str,
    amount: u64,
    fee: u64,
    nonce: u64,
    timestamp: u64,
    sig_scheme: &'a str,
    pq_pubkey: Option<&'a str>,
}

impl Transaction {
    pub fn new_signed(
        keypair: &Keypair,
        chain_id: String,
        to: Address,
        amount: u64,
        fee: u64,
        nonce: u64,
        timestamp: u64,
    ) -> ChainResult<Self> {
        let mut tx = Self {
            chain_id,
            from: keypair.address(),
            to,
            amount,
            fee,
            nonce,
            timestamp,
            signature: String::new(),
            sig_scheme: default_sig_scheme(),
            pq_pubkey: None,
            pq_signature: None,
        };
        let bytes = tx.canonical_bytes()?;
        tx.signature = hex::encode(keypair.sign(&bytes));
        Ok(tx)
    }

    /// Creates a hybrid post-quantum transaction signed by both Ed25519 and Dilithium3.
    #[allow(clippy::too_many_arguments)]
    pub fn new_hybrid_signed(
        keypair: &Keypair,
        pq_keypair: &PqKeypair,
        chain_id: String,
        to: Address,
        amount: u64,
        fee: u64,
        nonce: u64,
        timestamp: u64,
    ) -> ChainResult<Self> {
        let mut tx = Self {
            chain_id,
            from: keypair.address(),
            to,
            amount,
            fee,
            nonce,
            timestamp,
            signature: String::new(),
            sig_scheme: SIG_SCHEME_HYBRID_PQ.to_string(),
            pq_pubkey: Some(hex::encode(pq_keypair.public_key_bytes())),
            pq_signature: None,
        };
        let bytes = tx.canonical_bytes()?;
        tx.signature = hex::encode(keypair.sign(&bytes));
        tx.pq_signature = Some(hex::encode(pq_keypair.sign(&bytes)));
        Ok(tx)
    }

    pub fn canonical_bytes(&self) -> ChainResult<Vec<u8>> {
        let canonical = CanonicalTx {
            chain_id: self.chain_id.as_str(),
            from: self.from.as_str(),
            to: self.to.as_str(),
            amount: self.amount,
            fee: self.fee,
            nonce: self.nonce,
            timestamp: self.timestamp,
            sig_scheme: self.sig_scheme.as_str(),
            pq_pubkey: self.pq_pubkey.as_deref(),
        };
        serde_json::to_vec(&canonical).map_err(|e| ChainError::Serialization(e.to_string()))
    }

    pub fn hash(&self) -> ChainResult<String> {
        Ok(sha256_hex(&self.canonical_bytes()?))
    }

    pub fn verify_signature(&self) -> ChainResult<()> {
        match self.sig_scheme.as_str() {
            SIG_SCHEME_ED25519 => {
                // Classical transactions must not carry PQ fields: accepting them
                // would let a third party mutate an otherwise valid message.
                if self.pq_pubkey.is_some() || self.pq_signature.is_some() {
                    return Err(ChainError::InvalidSigScheme(
                        "pq fields present on an ed25519 transaction".into(),
                    ));
                }
            }
            SIG_SCHEME_HYBRID_PQ => {
                let pk = self
                    .pq_pubkey
                    .as_deref()
                    .ok_or(ChainError::InvalidSignature)?;
                let sig = self
                    .pq_signature
                    .as_deref()
                    .ok_or(ChainError::InvalidSignature)?;
                if pk.len() > MAX_PQ_PUBKEY_HEX || sig.len() > MAX_PQ_SIG_HEX {
                    return Err(ChainError::InvalidSignature);
                }
            }
            other => return Err(ChainError::InvalidSigScheme(other.to_string())),
        }

        let pubkey = self.from.to_bytes()?;
        let sig_vec = hex::decode(&self.signature).map_err(|_| ChainError::InvalidSignature)?;
        let sig: [u8; 64] = sig_vec
            .try_into()
            .map_err(|_| ChainError::InvalidSignature)?;
        let msg = self.canonical_bytes()?;
        verify_signature(&pubkey, &msg, &sig)?;

        if self.sig_scheme == SIG_SCHEME_HYBRID_PQ {
            let pq_pk = hex::decode(self.pq_pubkey.as_deref().unwrap_or_default())
                .map_err(|_| ChainError::InvalidSignature)?;
            let pq_sig = hex::decode(self.pq_signature.as_deref().unwrap_or_default())
                .map_err(|_| ChainError::InvalidSignature)?;
            verify_pq_signature(&pq_pk, &msg, &pq_sig)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_pq_tx_requires_both_signatures() {
        let ed_alice = Keypair::from_secret_bytes(&[20u8; 32]);
        let pq_alice = PqKeypair::generate();
        let bob = Keypair::from_secret_bytes(&[21u8; 32]);

        let tx = Transaction::new_hybrid_signed(
            &ed_alice,
            &pq_alice,
            "kilat-local-1".into(),
            bob.address(),
            500,
            10,
            0,
            1,
        )
        .unwrap();

        assert!(tx.verify_signature().is_ok());

        let mut bad_ed = tx.clone();
        bad_ed.signature = hex::encode([0u8; 64]);
        assert_eq!(bad_ed.verify_signature(), Err(ChainError::InvalidSignature));

        let mut bad_pq = tx.clone();
        if let Some(ref mut s) = bad_pq.pq_signature {
            let mut bytes = hex::decode(&*s).unwrap();
            bytes[0] ^= 0xff;
            *s = hex::encode(bytes);
        }
        assert_eq!(bad_pq.verify_signature(), Err(ChainError::InvalidSignature));
    }

    #[test]
    fn hybrid_pq_cannot_be_downgraded_or_swapped() {
        let ed = Keypair::from_secret_bytes(&[22u8; 32]);
        let pq = PqKeypair::generate();
        let to = Keypair::from_secret_bytes(&[23u8; 32]).address();
        let tx = Transaction::new_hybrid_signed(&ed, &pq, "c".into(), to, 1, 0, 0, 1).unwrap();
        assert!(tx.verify_signature().is_ok());
        let original_hash = tx.hash().unwrap();

        // Strip the PQ half: the scheme is part of the signed payload now.
        let mut stripped = tx.clone();
        stripped.sig_scheme = SIG_SCHEME_ED25519.into();
        stripped.pq_pubkey = None;
        stripped.pq_signature = None;
        assert_eq!(
            stripped.verify_signature(),
            Err(ChainError::InvalidSignature)
        );
        assert_ne!(stripped.hash().unwrap(), original_hash);

        // Swap the PQ key: the public key is signed too.
        let mut swapped = tx.clone();
        swapped.pq_pubkey = Some(hex::encode(PqKeypair::generate().public_key_bytes()));
        assert_eq!(
            swapped.verify_signature(),
            Err(ChainError::InvalidSignature)
        );

        // Unknown schemes are rejected outright.
        let mut weird = tx.clone();
        weird.sig_scheme = "rsa".into();
        assert_eq!(
            weird.verify_signature(),
            Err(ChainError::InvalidSigScheme("rsa".into()))
        );
    }

    #[test]
    fn canonical_payload_is_stable_and_field_ordered() {
        let kp = Keypair::from_secret_bytes(&[24u8; 32]);
        let to = Keypair::from_secret_bytes(&[25u8; 32]).address();
        let tx = Transaction::new_signed(&kp, "c".into(), to, 7, 1, 0, 5).unwrap();
        let bytes = tx.canonical_bytes().unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with(r#"{"chain_id":"c","from":"#));
        assert!(text.contains(r#""sig_scheme":"ed25519","pq_pubkey":null}"#));
        assert_eq!(tx.hash().unwrap(), tx.hash().unwrap());
    }
}
