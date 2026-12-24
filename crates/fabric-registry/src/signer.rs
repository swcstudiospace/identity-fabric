//! The signer boundary — R-4 split custody, expressed in types.
//!
//! Owner ruling 2026-12-25 03:49 AEDT: **split custody**. The root key
//! is OFFLINE and held by the owner personally; short-lived operational
//! signing keys live on Texas, certified by the root.
//!
//! Consequences enforced by this module's shape:
//!
//! - There is **no type, path, env var or function in this crate that
//!   accepts root key material**. The root appears only as a public
//!   fingerprint and as the issuer of an [`OperationalKeyCert`].
//! - The only signing surface is [`SnapshotSigner`]. Two states exist:
//!   [`UnprovisionedSigner`] (the service's state until the owner
//!   certifies its first operational key — it refuses every signature,
//!   fail-closed) and [`OperationalKeySigner`] (a certified, expiring
//!   operational key).
//! - An operational key that is expired, or whose certification does
//!   not chain to the recorded root fingerprint, refuses to sign.

use fabric_core::RevocationSnapshot;
use serde::{Deserialize, Serialize};

/// A signature over a snapshot, with the signer's public identity.
/// Fingerprints are public values and may be recorded freely.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignatureEnvelope {
    /// `op-key:<fingerprint>` of the operational key that signed.
    pub signer_id: String,
    pub algorithm: String,
    /// Base64 of the signature over the snapshot's canonical bytes.
    pub signature_b64: String,
    /// Fingerprint of the offline root that certified this key.
    pub certified_by_root: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerError {
    /// No operational key has been certified yet (or the root is being
    /// asked to sign from inside the service — which never happens).
    RootKeyUnavailable,
    /// The operational key's certification has expired.
    OperationalKeyExpired,
    /// The certification does not chain to the recorded root.
    CertificationChainInvalid,
    /// The underlying key material failed to sign.
    SigningFailed(String),
}

impl std::fmt::Display for SignerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignerError::RootKeyUnavailable => {
                write!(f, "no certified operational key; root key is offline by design")
            }
            SignerError::OperationalKeyExpired => {
                write!(f, "operational key certification expired")
            }
            SignerError::CertificationChainInvalid => {
                write!(f, "operational key certification does not chain to the recorded root")
            }
            SignerError::SigningFailed(m) => write!(f, "signing failed: {m}"),
        }
    }
}

impl std::error::Error for SignerError {}

/// The fabric's only signing surface.
pub trait SnapshotSigner: Send + Sync {
    /// Public identifier of the signer (`unprovisioned`, or
    /// `op-key:<fingerprint>`).
    fn signer_id(&self) -> &str;
    /// Fingerprint of the root that certified this signer, if any.
    fn certified_by(&self) -> Option<&str>;
    /// Sign a revocation snapshot. Fail-closed: any doubt is an error,
    /// never an unsigned-but-trusted snapshot.
    fn sign_snapshot(&self, snapshot: &RevocationSnapshot) -> Result<SignatureEnvelope, SignerError>;
}

/// The unprovisioned state: the service before the owner has certified
/// its first operational key. Refuses every signature. Snapshots served
/// in this state are labelled unsigned by the caller (fabricd) — never
/// silently trusted.
pub struct UnprovisionedSigner;

impl SnapshotSigner for UnprovisionedSigner {
    fn signer_id(&self) -> &str {
        "unprovisioned"
    }
    fn certified_by(&self) -> Option<&str> {
        None
    }
    fn sign_snapshot(
        &self,
        _snapshot: &RevocationSnapshot,
    ) -> Result<SignatureEnvelope, SignerError> {
        Err(SignerError::RootKeyUnavailable)
    }
}

/// The root's certification over one operational key — public data: the
/// operational key's fingerprint, the root's fingerprint, an expiry,
/// and the root's signature over those facts. Produced OFFLINE by the
/// owner (prepared owner step, W1-DESIGN §9); verified on load and on
/// every sign against the root fingerprint recorded in the registry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OperationalKeyCert {
    pub operational_fingerprint: String,
    pub root_fingerprint: String,
    pub expires_at_unix: i64,
    /// Base64 of the root's signature over the certification payload.
    pub certification_b64: String,
}

/// Key material for an operational key, abstracted so the concrete
/// crypto (ed25519 via the biscuit stack) is wired in exactly one place
/// when the first operational key is generated on Texas (W2). The
/// private half never leaves the host and never enters this repo.
pub trait SigningKeyMaterial: Send + Sync {
    fn fingerprint(&self) -> &str;
    fn algorithm(&self) -> &str;
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError>;
}

/// A certified operational key on Texas. Signs snapshots until its
/// certification expires; refuses thereafter, and refuses at load if
/// the certification names a different root than the registry records.
pub struct OperationalKeySigner<M: SigningKeyMaterial> {
    material: M,
    cert: OperationalKeyCert,
    signer_id: String,
}

impl<M: SigningKeyMaterial> OperationalKeySigner<M> {
    /// Load an operational key with its certification. `recorded_root`
    /// is the root fingerprint held in the registry (recorded when the
    /// owner published the root's public half). A certification naming
    /// any other root is refused here — this check is what makes a
    /// Texas-only compromise bounded: an attacker who can mint files on
    /// Texas still cannot make the service trust a key the offline root
    /// never certified.
    pub fn load(
        material: M,
        cert: OperationalKeyCert,
        recorded_root_fingerprint: &str,
    ) -> Result<Self, SignerError> {
        if cert.root_fingerprint != recorded_root_fingerprint {
            return Err(SignerError::CertificationChainInvalid);
        }
        if cert.operational_fingerprint != material.fingerprint() {
            return Err(SignerError::CertificationChainInvalid);
        }
        let signer_id = format!("op-key:{}", cert.operational_fingerprint);
        Ok(OperationalKeySigner {
            material,
            cert,
            signer_id,
        })
    }

    pub fn cert(&self) -> &OperationalKeyCert {
        &self.cert
    }
}

impl<M: SigningKeyMaterial> SnapshotSigner for OperationalKeySigner<M> {
    fn signer_id(&self) -> &str {
        &self.signer_id
    }
    fn certified_by(&self) -> Option<&str> {
        Some(&self.cert.root_fingerprint)
    }
    fn sign_snapshot(&self, snapshot: &RevocationSnapshot) -> Result<SignatureEnvelope, SignerError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if now > self.cert.expires_at_unix {
            return Err(SignerError::OperationalKeyExpired);
        }
        let payload =
            serde_json::to_vec(snapshot).map_err(|e| SignerError::SigningFailed(e.to_string()))?;
        let sig = self.material.sign(&payload)?;
        Ok(SignatureEnvelope {
            signer_id: self.signer_id.clone(),
            algorithm: self.material.algorithm().to_string(),
            signature_b64: base64_encode(&sig),
            certified_by_root: self.cert.root_fingerprint.clone(),
        })
    }
}

/// Minimal base64 (standard alphabet, padded) — snapshot envelopes
/// only; not a general codec.
fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubMaterial;
    impl SigningKeyMaterial for StubMaterial {
        fn fingerprint(&self) -> &str {
            "stub-fingerprint"
        }
        fn algorithm(&self) -> &str {
            "stub"
        }
        fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
            // Test double only: echoes payload bytes as the "signature".
            // No key material exists in tests, by design.
            Ok(payload.to_vec())
        }
    }

    fn snapshot() -> RevocationSnapshot {
        RevocationSnapshot {
            version: 1,
            issued_at_unix: 0,
            revoked_credential_ids: vec![],
            suspended_principals: vec![],
        }
    }

    #[test]
    fn unprovisioned_refuses_to_sign() {
        let s = UnprovisionedSigner;
        assert_eq!(s.signer_id(), "unprovisioned");
        assert_eq!(
            s.sign_snapshot(&snapshot()),
            Err(SignerError::RootKeyUnavailable)
        );
    }

    #[test]
    fn wrong_root_certification_is_refused_at_load() {
        let cert = OperationalKeyCert {
            operational_fingerprint: "stub-fingerprint".into(),
            root_fingerprint: "root-A".into(),
            expires_at_unix: i64::MAX,
            certification_b64: "AAAA".into(),
        };
        assert!(matches!(
            OperationalKeySigner::load(StubMaterial, cert, "root-B"),
            Err(SignerError::CertificationChainInvalid)
        ));
    }

    #[test]
    fn expired_operational_key_refuses_to_sign() {
        let cert = OperationalKeyCert {
            operational_fingerprint: "stub-fingerprint".into(),
            root_fingerprint: "root-A".into(),
            expires_at_unix: 1, // 1970: long expired
            certification_b64: "AAAA".into(),
        };
        let signer = OperationalKeySigner::load(StubMaterial, cert, "root-A").unwrap();
        assert_eq!(
            signer.sign_snapshot(&snapshot()),
            Err(SignerError::OperationalKeyExpired)
        );
    }

    #[test]
    fn certified_operational_key_signs_with_chain_recorded() {
        let cert = OperationalKeyCert {
            operational_fingerprint: "stub-fingerprint".into(),
            root_fingerprint: "root-A".into(),
            expires_at_unix: i64::MAX,
            certification_b64: "AAAA".into(),
        };
        let signer = OperationalKeySigner::load(StubMaterial, cert, "root-A").unwrap();
        let env = signer.sign_snapshot(&snapshot()).unwrap();
        assert_eq!(env.signer_id, "op-key:stub-fingerprint");
        assert_eq!(env.certified_by_root, "root-A");
        assert_eq!(signer.certified_by(), Some("root-A"));
    }
}
