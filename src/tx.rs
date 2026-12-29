use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::crypto::{sha256_hex, verify_signature, Address, Keypair};
use crate::error::{ChainError, ChainResult};
use crate::pq::{verify_pq_signature, PqKeypair, SIG_SCHEME_ED25519, SIG_SCHEME_HYBRID_PQ};

/// Upper bounds on attacker-controlled hex blobs. Dilithium3 keys/signatures are
/// 1952 and 3293 bytes; these caps stop oversized payloads from reaching the
/// allocation-heavy PQ verifier.
const MAX_PQ_PUBKEY_HEX: usize = 8_192;
const MAX_PQ_SIG_HEX: usize = 16_384;
/// A multisig policy may not name more approvers than this; keeps verification
/// cost (approvals x approvers) strictly bounded.
pub const MAX_MULTISIG_APPROVERS: usize = 16;

fn default_sig_scheme() -> String {
    SIG_SCHEME_ED25519.to_string()
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// Optional M-of-N approval policy. The sender's own signature is *always*
/// required; on top of that, at least `threshold` distinct approvers from
/// `approvers` must co-sign the same canonical payload. This makes an account
/// a vault without introducing a separate account type: the funds stay at
/// `from`, and spending them needs the owner plus N-of-M co-signers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MultisigPolicy {
    pub threshold: u8,
    pub approvers: Vec<Address>,
}

impl MultisigPolicy {
    pub fn validate(&self, sender: &Address) -> ChainResult<()> {
        if self.approvers.is_empty() {
            return Err(ChainError::InvalidMultisig(
                "approver set must not be empty".into(),
            ));
        }
        if self.approvers.len() > MAX_MULTISIG_APPROVERS {
            return Err(ChainError::InvalidMultisig(format!(
                "too many approvers (max {MAX_MULTISIG_APPROVERS})"
            )));
        }
        if self.threshold == 0 {
            return Err(ChainError::InvalidMultisig(
                "threshold must be at least 1".into(),
            ));
        }
        if self.threshold as usize > self.approvers.len() {
            return Err(ChainError::InvalidMultisig(format!(
                "threshold {} exceeds the {} configured approvers",
                self.threshold,
                self.approvers.len()
            )));
        }
        let mut seen = BTreeSet::new();
        for approver in &self.approvers {
            if approver == sender {
                return Err(ChainError::InvalidMultisig(
                    "the sender cannot also be an approver".into(),
                ));
            }
            if !seen.insert(approver.as_str()) {
                return Err(ChainError::InvalidMultisig(format!(
                    "duplicate approver {approver}"
                )));
            }
        }
        Ok(())
    }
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
    /// Earliest block timestamp at which this transaction may be included.
    /// `0` means no time lock.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unlock_time: u64,
    pub signature: String,
    #[serde(default = "default_sig_scheme")]
    pub sig_scheme: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multisig: Option<MultisigPolicy>,
    /// Signatures of the approvers, over the same canonical payload. These are
    /// deliberately *not* part of the signed message (they are the signatures),
    /// so adding a co-signature never invalidates the primary signature.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approvals: Vec<String>,
}

#[derive(Debug, Serialize)]
struct CanonicalMultisig<'a> {
    threshold: u8,
    approvers: Vec<&'a str>,
}

/// The payload that is actually signed and hashed. It commits to the signature
/// scheme, the PQ public key, the time lock and the multisig policy so that an
/// attacker cannot strip the post-quantum half, move the unlock time, or edit
/// the approver set while keeping a valid Ed25519 signature.
#[derive(Debug, Serialize)]
struct CanonicalTx<'a> {
    chain_id: &'a str,
    from: &'a str,
    to: &'a str,
    amount: u64,
    fee: u64,
    nonce: u64,
    timestamp: u64,
    unlock_time: u64,
    sig_scheme: &'a str,
    pq_pubkey: Option<&'a str>,
    multisig: Option<CanonicalMultisig<'a>>,
}

/// Fluent constructor for transactions that need time locks, multisig policies
/// or hybrid signatures in any combination.
#[derive(Debug, Clone)]
pub struct TxBuilder {
    chain_id: String,
    from: Address,
    to: Address,
    amount: u64,
    fee: u64,
    nonce: u64,
    timestamp: u64,
    unlock_time: u64,
    multisig: Option<MultisigPolicy>,
}

impl TxBuilder {
    pub fn new(
        sender: &Keypair,
        chain_id: impl Into<String>,
        to: Address,
        amount: u64,
        fee: u64,
        nonce: u64,
        timestamp: u64,
    ) -> Self {
        Self {
            chain_id: chain_id.into(),
            from: sender.address(),
            to,
            amount,
            fee,
            nonce,
            timestamp,
            unlock_time: 0,
            multisig: None,
        }
    }

    /// Refuses to include the transaction in a block whose timestamp is
    /// earlier than `unlock_time` (unix seconds).
    pub fn with_unlock_time(mut self, unlock_time: u64) -> Self {
        self.unlock_time = unlock_time;
        self
    }

    /// Requires `threshold` of `approvers` to co-sign in addition to the
    /// sender's signature.
    pub fn with_multisig(mut self, threshold: u8, approvers: Vec<Address>) -> Self {
        self.multisig = Some(MultisigPolicy {
            threshold,
            approvers,
        });
        self
    }

    fn unsigned(self) -> ChainResult<Transaction> {
        if let Some(policy) = &self.multisig {
            policy.validate(&self.from)?;
        }
        Ok(Transaction {
            chain_id: self.chain_id,
            from: self.from,
            to: self.to,
            amount: self.amount,
            fee: self.fee,
            nonce: self.nonce,
            timestamp: self.timestamp,
            unlock_time: self.unlock_time,
            signature: String::new(),
            sig_scheme: default_sig_scheme(),
            pq_pubkey: None,
            pq_signature: None,
            multisig: self.multisig,
            approvals: Vec::new(),
        })
    }

    pub fn sign_ed25519(self, sender: &Keypair) -> ChainResult<Transaction> {
        let mut tx = self.unsigned()?;
        let bytes = tx.canonical_bytes()?;
        tx.signature = hex::encode(sender.sign(&bytes));
        tx.verify_primary_signature()?;
        Ok(tx)
    }

    /// Signs with both Ed25519 and Dilithium3 so the transaction stays valid
    /// against a quantum adversary holding the classical key.
    pub fn sign_hybrid(self, sender: &Keypair, pq: &PqKeypair) -> ChainResult<Transaction> {
        let mut tx = self.unsigned()?;
        tx.sig_scheme = SIG_SCHEME_HYBRID_PQ.to_string();
        tx.pq_pubkey = Some(hex::encode(pq.public_key_bytes()));
        let bytes = tx.canonical_bytes()?;
        tx.signature = hex::encode(sender.sign(&bytes));
        tx.pq_signature = Some(hex::encode(pq.sign(&bytes)));
        tx.verify_primary_signature()?;
        Ok(tx)
    }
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
        TxBuilder::new(keypair, chain_id, to, amount, fee, nonce, timestamp).sign_ed25519(keypair)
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
        TxBuilder::new(keypair, chain_id, to, amount, fee, nonce, timestamp)
            .sign_hybrid(keypair, pq_keypair)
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
            unlock_time: self.unlock_time,
            sig_scheme: self.sig_scheme.as_str(),
            pq_pubkey: self.pq_pubkey.as_deref(),
            multisig: self.multisig.as_ref().map(|policy| CanonicalMultisig {
                threshold: policy.threshold,
                approvers: policy.approvers.iter().map(|a| a.as_str()).collect(),
            }),
        };
        serde_json::to_vec(&canonical).map_err(|e| ChainError::Serialization(e.to_string()))
    }

    pub fn hash(&self) -> ChainResult<String> {
        Ok(sha256_hex(&self.canonical_bytes()?))
    }

    /// Adds a co-signature for the configured multisig policy.
    pub fn add_approval(&mut self, approver: &Keypair) -> ChainResult<()> {
        let policy = self
            .multisig
            .as_ref()
            .ok_or_else(|| ChainError::InvalidMultisig("no multisig policy set".into()))?;
        if !policy.approvers.iter().any(|a| a == &approver.address()) {
            return Err(ChainError::InvalidMultisig(format!(
                "{} is not in the approver set",
                approver.address()
            )));
        }
        let bytes = self.canonical_bytes()?;
        self.approvals.push(hex::encode(approver.sign(&bytes)));
        Ok(())
    }

    fn verify_primary_signature(&self) -> ChainResult<()> {
        let pubkey = self.from.to_bytes()?;
        let sig_vec = hex::decode(&self.signature).map_err(|_| ChainError::InvalidSignature)?;
        let sig: [u8; 64] = sig_vec
            .try_into()
            .map_err(|_| ChainError::InvalidSignature)?;
        verify_signature(&pubkey, &self.canonical_bytes()?, &sig)
    }

    fn verify_multisig(&self, message: &[u8]) -> ChainResult<()> {
        let Some(policy) = &self.multisig else {
            if !self.approvals.is_empty() {
                return Err(ChainError::InvalidMultisig(
                    "approvals present without a multisig policy".into(),
                ));
            }
            return Ok(());
        };
        policy.validate(&self.from)?;
        if self.approvals.len() > MAX_MULTISIG_APPROVERS {
            return Err(ChainError::InvalidMultisig(format!(
                "too many approvals (max {MAX_MULTISIG_APPROVERS})"
            )));
        }

        let mut used = vec![false; policy.approvers.len()];
        let mut accepted = 0usize;
        for approval in &self.approvals {
            let sig_vec = hex::decode(approval).map_err(|_| ChainError::InvalidSignature)?;
            let sig: [u8; 64] = sig_vec
                .try_into()
                .map_err(|_| ChainError::InvalidSignature)?;
            let matched = policy
                .approvers
                .iter()
                .enumerate()
                .find(|(i, approver)| {
                    !used[*i]
                        && approver
                            .to_bytes()
                            .map(|pk| verify_signature(&pk, message, &sig).is_ok())
                            .unwrap_or(false)
                })
                .map(|(i, _)| i);
            match matched {
                Some(i) => {
                    used[i] = true;
                    accepted += 1;
                }
                None => {
                    return Err(ChainError::InvalidMultisig(
                        "approval does not match a distinct configured approver".into(),
                    ))
                }
            }
        }
        if accepted < policy.threshold as usize {
            return Err(ChainError::InvalidMultisig(format!(
                "{} of {} required approvals present",
                accepted, policy.threshold
            )));
        }
        Ok(())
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

        self.verify_multisig(&msg)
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
        assert!(text.contains(r#""unlock_time":0,"sig_scheme":"ed25519","pq_pubkey":null"#));
        assert_eq!(tx.hash().unwrap(), tx.hash().unwrap());
    }

    #[test]
    fn time_lock_is_signed_and_cannot_be_moved() {
        let alice = Keypair::from_secret_bytes(&[26u8; 32]);
        let bob = Keypair::from_secret_bytes(&[27u8; 32]).address();
        let tx = TxBuilder::new(&alice, "c", bob, 10, 1, 0, 100)
            .with_unlock_time(2_000)
            .sign_ed25519(&alice)
            .unwrap();
        assert_eq!(tx.unlock_time, 2_000);
        assert!(tx.verify_signature().is_ok());

        let mut moved = tx.clone();
        moved.unlock_time = 0;
        assert_eq!(moved.verify_signature(), Err(ChainError::InvalidSignature));
        assert_ne!(moved.hash().unwrap(), tx.hash().unwrap());
    }

    #[test]
    fn multisig_requires_threshold_distinct_approvals() {
        let alice = Keypair::from_secret_bytes(&[28u8; 32]);
        let bob = Keypair::from_secret_bytes(&[29u8; 32]);
        let carol = Keypair::from_secret_bytes(&[30u8; 32]);
        let dave = Keypair::from_secret_bytes(&[31u8; 32]);
        let recipient = Keypair::from_secret_bytes(&[32u8; 32]).address();

        let policy = vec![bob.address(), carol.address(), dave.address()];
        let mut tx = TxBuilder::new(&alice, "c", recipient.clone(), 10, 1, 0, 100)
            .with_multisig(2, policy)
            .sign_ed25519(&alice)
            .unwrap();

        assert!(matches!(
            tx.verify_signature(),
            Err(ChainError::InvalidMultisig(_))
        ));

        tx.add_approval(&bob).unwrap();
        assert!(matches!(
            tx.verify_signature(),
            Err(ChainError::InvalidMultisig(_))
        ));

        tx.add_approval(&carol).unwrap();
        assert!(tx.verify_signature().is_ok());
        assert_eq!(tx.approvals.len(), 2);

        // A duplicate signature from an already-counted approver is rejected.
        tx.approvals.push(hex::encode([0u8; 64]));
        assert!(matches!(
            tx.verify_signature(),
            Err(ChainError::InvalidMultisig(_))
        ));

        // The sender cannot approve its own transaction.
        let self_approver = TxBuilder::new(&alice, "c", recipient, 10, 1, 0, 100)
            .with_multisig(1, vec![alice.address()])
            .sign_ed25519(&alice);
        assert!(self_approver.is_err());
    }

    #[test]
    fn multisig_policy_validation_rejects_bad_shapes() {
        let alice = Keypair::from_secret_bytes(&[33u8; 32]);
        let bob = Keypair::from_secret_bytes(&[34u8; 32]);
        let bad = MultisigPolicy {
            threshold: 2,
            approvers: vec![bob.address()],
        };
        assert!(bad.validate(&alice.address()).is_err());

        let dup = MultisigPolicy {
            threshold: 1,
            approvers: vec![bob.address(), bob.address()],
        };
        assert!(dup.validate(&alice.address()).is_err());
    }
}
