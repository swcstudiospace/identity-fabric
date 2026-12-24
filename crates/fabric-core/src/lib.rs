//! fabric-core — types and public-data formats. No I/O, no private
//! keys, no signing: the only cryptography here is *verification* of
//! signatures over public payloads (`cert` module, W2-DESIGN §5).
//!
//! The fabric's vocabulary: principal identifiers (`did:key`), principal
//! kinds and statuses, scope ceilings with the restate-or-diminish subset
//! law (attenuation, plan §3.1), and the revocation snapshot shape whose
//! signing boundary lives in `fabric-registry::signer`.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// The token format carried by the fabric (R-2): Biscuit, spec v3.3.
pub const TOKEN_FORMAT: &str = "biscuit-spec-3.3";

/// Re-export so consumers pin the same biscuit-auth major version.
pub use biscuit_auth;

pub mod cert;

/// A principal identifier: a `did:key` (the public key, encoded) once the
/// principal's key is recorded, or the provisional
/// `urn:fabric:pending:<surface>` while `key_status = key_pending`
/// (W1-DESIGN §6 key_pending flow). The provisional id is replaced by the
/// real `did:key` at the principal's W2 cutover.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PrincipalId(pub String);

impl PrincipalId {
    pub fn pending_for_surface(surface: &str) -> Self {
        PrincipalId(format!("urn:fabric:pending:{}", surface.to_lowercase()))
    }
    pub fn is_pending(&self) -> bool {
        self.0.starts_with("urn:fabric:pending:")
    }
    pub fn is_did_key(&self) -> bool {
        self.0.starts_with("did:key:z")
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PrincipalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrincipalKind {
    Si,
    Service,
    Tenant,
    Seat,
}

impl PrincipalKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            PrincipalKind::Si => "si",
            PrincipalKind::Service => "service",
            PrincipalKind::Tenant => "tenant",
            PrincipalKind::Seat => "seat",
        }
    }
}

impl FromStr for PrincipalKind {
    type Err = CoreError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "si" => Ok(PrincipalKind::Si),
            "service" => Ok(PrincipalKind::Service),
            "tenant" => Ok(PrincipalKind::Tenant),
            "seat" => Ok(PrincipalKind::Seat),
            other => Err(CoreError::UnknownKind(other.to_string())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrincipalStatus {
    Active,
    Suspended,
    Retired,
}

impl PrincipalStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            PrincipalStatus::Active => "active",
            PrincipalStatus::Suspended => "suspended",
            PrincipalStatus::Retired => "retired",
        }
    }
}

impl FromStr for PrincipalStatus {
    type Err = CoreError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "active" => Ok(PrincipalStatus::Active),
            "suspended" => Ok(PrincipalStatus::Suspended),
            "retired" => Ok(PrincipalStatus::Retired),
            other => Err(CoreError::UnknownStatus(other.to_string())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    Recorded,
    KeyPending,
}

impl KeyStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            KeyStatus::Recorded => "recorded",
            KeyStatus::KeyPending => "key_pending",
        }
    }
}

impl FromStr for KeyStatus {
    type Err = CoreError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "recorded" => Ok(KeyStatus::Recorded),
            "key_pending" => Ok(KeyStatus::KeyPending),
            other => Err(CoreError::UnknownKeyStatus(other.to_string())),
        }
    }
}

/// A principal's delegable scope ceiling, and the shape of any held
/// scope: named surfaces, named operations, and numeric limits.
/// Attenuation (plan §3.1) is expressed by `is_subset_of`: a delegation
/// is valid only if every dimension restates-or-diminishes.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ScopeCeiling {
    #[serde(default)]
    pub surfaces: Vec<String>,
    #[serde(default)]
    pub operations: Vec<String>,
    /// Named numeric limits (e.g. per-transaction ceiling in minor
    /// units). A child may lower a limit or drop it only if the parent
    /// also lacks it — see `is_subset_of`.
    #[serde(default)]
    pub limits: serde_json::Map<String, serde_json::Value>,
}

impl ScopeCeiling {
    /// True iff `self` restates-or-diminishes `parent` on every
    /// dimension: surfaces ⊆ parent, operations ⊆ parent, and every
    /// numeric limit present in `self` exists in `parent` with a
    /// greater-or-equal value. A limit absent from the parent can never
    /// be introduced by a child; a limit absent from the child means the
    /// child claims no headroom on that dimension beyond the parent's,
    /// which is only safe if the parent has none either — so a dropped
    /// limit also fails unless the parent lacks it.
    pub fn is_subset_of(&self, parent: &ScopeCeiling) -> bool {
        if !self.surfaces.iter().all(|s| parent.surfaces.contains(s)) {
            return false;
        }
        if !self.operations.iter().all(|o| parent.operations.contains(o)) {
            return false;
        }
        if self.limits.len() != parent.limits.len() {
            // Any added or dropped limit key breaks restate-or-diminish.
            if !(self.limits.keys().all(|k| parent.limits.contains_key(k))
                && parent.limits.keys().all(|k| self.limits.contains_key(k)))
            {
                return false;
            }
        }
        for (k, v) in &self.limits {
            match (v.as_f64(), parent.limits.get(k).and_then(|p| p.as_f64())) {
                (Some(child), Some(par)) => {
                    if child > par {
                        return false;
                    }
                }
                _ => return false,
            }
        }
        true
    }
}

/// One registry row (W1-DESIGN §6 `principals`). Public keys and
/// metadata only — nothing in this record is a secret.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Principal {
    pub principal_id: PrincipalId,
    pub kind: PrincipalKind,
    pub display_name: String,
    pub owner_principal_id: Option<PrincipalId>,
    pub status: PrincipalStatus,
    pub key_algorithm: Option<String>,
    pub key_status: KeyStatus,
    pub max_credential_lifetime_s: i64,
    pub scope_ceiling: ScopeCeiling,
}

/// A signed, versioned revocation snapshot (plan §4.4). W1 fixes the
/// shape; the per-credential revocation store lands at the W4 gate, so
/// at W1 the revocation sets are empty by construction. Signing goes
/// through the `fabric-registry::signer` boundary (R-4 split custody).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RevocationSnapshot {
    pub version: u64,
    pub issued_at_unix: i64,
    pub revoked_credential_ids: Vec<String>,
    pub suspended_principals: Vec<PrincipalId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    UnknownKind(String),
    UnknownStatus(String),
    UnknownKeyStatus(String),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::UnknownKind(s) => write!(f, "unknown principal kind: {s}"),
            CoreError::UnknownStatus(s) => write!(f, "unknown principal status: {s}"),
            CoreError::UnknownKeyStatus(s) => write!(f, "unknown key status: {s}"),
        }
    }
}

impl std::error::Error for CoreError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_id_shape() {
        let id = PrincipalId::pending_for_surface("OMP");
        assert_eq!(id.as_str(), "urn:fabric:pending:omp");
        assert!(id.is_pending());
        assert!(!id.is_did_key());
    }

    #[test]
    fn did_key_shape() {
        let id = PrincipalId("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".into());
        assert!(id.is_did_key());
        assert!(!id.is_pending());
    }

    #[test]
    fn attenuation_subset_holds() {
        let parent = ScopeCeiling {
            surfaces: vec!["substrate-mcp".into(), "corpus".into()],
            operations: vec!["ingest".into(), "status".into()],
            limits: serde_json::Map::from_iter([(
                "amount_minor".into(),
                serde_json::json!(5000),
            )]),
        };
        let child = ScopeCeiling {
            surfaces: vec!["corpus".into()],
            operations: vec!["status".into()],
            limits: serde_json::Map::from_iter([(
                "amount_minor".into(),
                serde_json::json!(500),
            )]),
        };
        assert!(child.is_subset_of(&parent));
    }

    #[test]
    fn widening_is_refused() {
        let parent = ScopeCeiling {
            surfaces: vec!["corpus".into()],
            operations: vec!["status".into()],
            limits: serde_json::Map::new(),
        };
        let wider_surface = ScopeCeiling {
            surfaces: vec!["corpus".into(), "substrate-mcp".into()],
            operations: vec!["status".into()],
            limits: serde_json::Map::new(),
        };
        assert!(!wider_surface.is_subset_of(&parent));
        let new_limit = ScopeCeiling {
            surfaces: vec!["corpus".into()],
            operations: vec!["status".into()],
            limits: serde_json::Map::from_iter([(
                "amount_minor".into(),
                serde_json::json!(1),
            )]),
        };
        assert!(!new_limit.is_subset_of(&parent));
    }
}
