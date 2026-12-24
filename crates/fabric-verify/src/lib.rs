//! fabric-verify — the consumer verification library (plan §4.3).
//!
//! W1 scope: the pure checks a verifier performs before any token is
//! involved — principal status against the registry view, and the
//! attenuation law (a presented scope must restate-or-diminish the
//! principal's ceiling). Full Biscuit chain verification (signatures,
//! caveats, expiry, revocation snapshot freshness with fail-closed
//! staleness bounds) lands in W2 with the Substrate MCP middleware.

use fabric_core::{Principal, PrincipalStatus, ScopeCeiling};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationRefusal {
    /// Principal is suspended or retired in the registry.
    PrincipalNotActive(PrincipalStatus),
    /// The presented scope widens the principal's ceiling — a widening
    /// delegation is invalid, full stop (plan §3.1).
    ScopeWidensCeiling,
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
