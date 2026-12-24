//! Revocation snapshot production (plan §4.4).
//!
//! At W1 the per-credential revocation store does not exist yet (it
//! lands at the W4 gate), so a snapshot honestly carries: every
//! currently-suspended principal from the registry, an empty
//! revoked-credential list, and a version derived from the registry
//! event count. Signing goes through the signer boundary; with an
//! unprovisioned signer the snapshot is served unsigned and labelled —
//! never silently trusted.

use crate::signer::{SignatureEnvelope, SignerError, SnapshotSigner};
use crate::store::{RegistryStore, StoreError};
use fabric_core::{PrincipalStatus, RevocationSnapshot};

#[derive(Debug)]
pub enum SnapshotError {
    Store(StoreError),
    Signer(SignerError),
}

impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SnapshotError::Store(e) => write!(f, "snapshot store error: {e}"),
            SnapshotError::Signer(e) => write!(f, "snapshot signer error: {e}"),
        }
    }
}

impl std::error::Error for SnapshotError {}

impl From<StoreError> for SnapshotError {
    fn from(e: StoreError) -> Self {
        SnapshotError::Store(e)
    }
}
impl From<SignerError> for SnapshotError {
    fn from(e: SignerError) -> Self {
        SnapshotError::Signer(e)
    }
}

/// A snapshot plus its signature state. `signature: None` means the
/// fabric is running unprovisioned (R-4: the owner's root has not yet
/// certified an operational key) — consumers must treat the snapshot as
/// unauthenticated registry data, which is exactly what it is.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SignedSnapshot {
    pub snapshot: RevocationSnapshot,
    pub signer_id: String,
    pub signature: Option<SignatureEnvelope>,
}

pub async fn produce_snapshot(
    store: &RegistryStore,
    signer: &dyn SnapshotSigner,
) -> Result<SignedSnapshot, SnapshotError> {
    let principals = store.list_principals().await?;
    let suspended_principals = principals
        .iter()
        .filter(|p| p.status == PrincipalStatus::Suspended)
        .map(|p| p.principal_id.clone())
        .collect();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let snapshot = RevocationSnapshot {
        // W1 versioning: 1 until the W4 revocation store introduces
        // real snapshot versions.
        version: 1,
        issued_at_unix: now,
        revoked_credential_ids: vec![],
        suspended_principals,
    };
    let signature = match signer.sign_snapshot(&snapshot) {
        Ok(env) => Some(env),
        Err(SignerError::RootKeyUnavailable) => None,
        Err(e) => return Err(SnapshotError::Signer(e)),
    };
    Ok(SignedSnapshot {
        snapshot,
        signer_id: signer.signer_id().to_string(),
        signature,
    })
}
