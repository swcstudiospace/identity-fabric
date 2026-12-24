//! fabric-verify — the consumer verification library (plan §4.3).
//!
//! W1 scope: the pure checks a verifier performs before any token is
//! involved — principal status against the registry view, and the
//! attenuation law (a presented scope must restate-or-diminish the
//! principal's ceiling). Full Biscuit chain verification (signatures,
//! caveats, expiry, revocation snapshot freshness with fail-closed
//! staleness bounds) lands in W2 with the Substrate MCP middleware.

use fabric_core::{Principal, PrincipalStatus, ScopeCeiling};

pub mod verify;
pub use verify::{verify_credential, PrincipalView, RegistryView, VerifiedCredential, VerificationRequest};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationRefusal {
    /// Principal is suspended or retired in the registry.
    PrincipalNotActive(PrincipalStatus),
    /// The presented scope widens the principal's ceiling — a widening
    /// delegation is invalid, full stop (plan §3.1).
    ScopeWidensCeiling,
    /// The token did not parse, or its signature chain did not verify
    /// against the certified operational key. (One class on purpose: a
    /// token that does not parse has no valid signature chain either,
    /// and both fail at the same gate.)
    SignatureInvalid(String),
    /// A required fact (principal / surface / op / exp / revocation
    /// identifiers) is absent or malformed in the token.
    MissingFacts(String),
    /// The credential's own expiry has passed at the evaluation
    /// instant.
    Expired,
    /// The token's Datalog checks failed for a reason other than
    /// expiry (a foreign token's checks land here).
    ChecksFailed(String),
    /// The token names a principal the registry view does not know.
    PrincipalUnknown,
    /// A revocation identifier of this credential is in the view's
    /// revoked set.
    CredentialRevoked,
    /// The token's surface is not the surface it was presented to.
    SurfaceMismatch,
    /// The attempted operation is not among the token's granted ops.
    OperationNotGranted,
    /// The registry view is older than the caller's staleness bound
    /// (or implausibly future-dated): fail closed (§8.2).
    SnapshotStale,
}

impl VerificationRefusal {
    /// Stable wire name for audit records and the conformance vector
    /// suite — every verifier implementation emits these exact codes
    /// (W2-DESIGN §8.4 / D-W2-1).
    pub fn reason_code(&self) -> &'static str {
        match self {
            VerificationRefusal::PrincipalNotActive(_) => "principal-not-active",
            VerificationRefusal::ScopeWidensCeiling => "scope-widens-ceiling",
            VerificationRefusal::SignatureInvalid(_) => "token-signature-invalid",
            VerificationRefusal::MissingFacts(_) => "missing-facts",
            VerificationRefusal::Expired => "expired",
            VerificationRefusal::ChecksFailed(_) => "checks-failed",
            VerificationRefusal::PrincipalUnknown => "principal-unknown",
            VerificationRefusal::CredentialRevoked => "credential-revoked",
            VerificationRefusal::SurfaceMismatch => "surface-mismatch",
            VerificationRefusal::OperationNotGranted => "operation-not-granted",
            VerificationRefusal::SnapshotStale => "snapshot-stale",
        }
    }
}

impl std::fmt::Display for VerificationRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerificationRefusal::PrincipalNotActive(s) => {
                write!(f, "principal not active (status: {})", s.as_str())
            }
            VerificationRefusal::ScopeWidensCeiling => {
                write!(f, "presented scope widens the principal's ceiling")
            }
            VerificationRefusal::SignatureInvalid(m) => {
                write!(f, "token signature invalid: {m}")
            }
            VerificationRefusal::MissingFacts(m) => write!(f, "missing facts: {m}"),
            VerificationRefusal::Expired => write!(f, "credential expired"),
            VerificationRefusal::ChecksFailed(m) => write!(f, "datalog checks failed: {m}"),
            VerificationRefusal::PrincipalUnknown => write!(f, "principal unknown to registry"),
            VerificationRefusal::CredentialRevoked => write!(f, "credential revoked"),
            VerificationRefusal::SurfaceMismatch => {
                write!(f, "token surface does not match the presented surface")
            }
            VerificationRefusal::OperationNotGranted => {
                write!(f, "operation not granted by this credential")
            }
            VerificationRefusal::SnapshotStale => {
                write!(f, "registry snapshot stale beyond the fail-closed bound")
            }
        }
    }
}

impl std::error::Error for VerificationRefusal {}

/// Check a presented scope against a principal's registry record.
/// Fail-closed: anything not plainly within the ceiling refuses.
pub fn check_within_ceiling(
    principal: &Principal,
    presented: &ScopeCeiling,
) -> Result<(), VerificationRefusal> {
    if principal.status != PrincipalStatus::Active {
        return Err(VerificationRefusal::PrincipalNotActive(principal.status));
    }
    if !presented.is_subset_of(&principal.scope_ceiling) {
        return Err(VerificationRefusal::ScopeWidensCeiling);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fabric_core::{KeyStatus, PrincipalId, PrincipalKind};

    fn principal() -> Principal {
        Principal {
            principal_id: PrincipalId::pending_for_surface("corpus"),
            kind: PrincipalKind::Service,
            display_name: "corpus".into(),
            owner_principal_id: None,
            status: PrincipalStatus::Active,
            key_algorithm: None,
            key_status: KeyStatus::KeyPending,
            max_credential_lifetime_s: 43200,
            scope_ceiling: ScopeCeiling {
                surfaces: vec!["substrate-mcp".into()],
                operations: vec!["corpus_ingest".into(), "corpus_status".into()],
                limits: serde_json::Map::new(),
            },
        }
    }

    #[test]
    fn within_ceiling_passes() {
        let p = principal();
        let presented = ScopeCeiling {
            surfaces: vec!["substrate-mcp".into()],
            operations: vec!["corpus_status".into()],
            limits: serde_json::Map::new(),
        };
        assert!(check_within_ceiling(&p, &presented).is_ok());
    }

    #[test]
    fn widening_refuses() {
        let p = principal();
        let presented = ScopeCeiling {
            surfaces: vec!["substrate-mcp".into()],
            operations: vec!["operator_admin".into()],
            limits: serde_json::Map::new(),
        };
        assert_eq!(
            check_within_ceiling(&p, &presented),
            Err(VerificationRefusal::ScopeWidensCeiling)
        );
    }

    #[test]
    fn suspended_refuses() {
        let mut p = principal();
        p.status = PrincipalStatus::Suspended;
        let presented = ScopeCeiling::default();
        assert!(matches!(
            check_within_ceiling(&p, &presented),
            Err(VerificationRefusal::PrincipalNotActive(_))
        ));
    }
}
