//! Full credential verification (W2-DESIGN §8.2) — the reference
//! implementation every other verifier is conformance-tested against
//! (D-W2-1). Pure: the caller supplies the registry view (in
//! production, assembled from the signed snapshot + registry read) and
//! the evaluation instant; this function makes the accept/refuse call.
//!
//! Steps, in order, each fail-closed:
//! 1. snapshot freshness (a stale view invalidates everything),
//! 2. token parse + signature chain against the certified
//!    operational key (done by `Biscuit::from_base64` with the op key
//!    as root key provider — the Biscuit "root" of a fabric credential
//!    IS the operational key, W2-DESIGN D-W2-2),
//! 3. fact extraction (`principal`, `surface`, `op`, `exp`),
//! 4. expiry (from the exp fact, at the caller's instant),
//! 5. Datalog authorization (the token's own checks, incl. the
//!    expiry check, evaluated by the engine),
//! 6. principal known + active in the view,
//! 7. no revocation id of this credential in the view,
//! 8. surface match and operation grant for the attempted call,
//! 9. presented scope restates-or-diminishes the registry ceiling.

use crate::VerificationRefusal;
use fabric_core::biscuit_auth::builder::{Fact, Term};
use fabric_core::biscuit_auth::{AuthorizerBuilder, Biscuit, PublicKey};
use fabric_core::{PrincipalStatus, ScopeCeiling};
use std::collections::{HashMap, HashSet};

/// One principal as the verifier needs it: status + ceiling.
#[derive(Debug, Clone)]
pub struct PrincipalView {
    pub status: PrincipalStatus,
    pub scope_ceiling: ScopeCeiling,
}

/// The verifier's whole picture of the registry at an instant.
#[derive(Debug, Clone)]
pub struct RegistryView {
    pub principals: HashMap<String, PrincipalView>,
    pub revoked_credential_ids: HashSet<String>,
    pub snapshot_issued_at_unix: i64,
    pub snapshot_version: u64,
}

/// One verification attempt.
#[derive(Debug, Clone)]
pub struct VerificationRequest {
    /// The surface the credential is presented to (exactly one).
    pub surface: String,
    /// The operation attempted, when the call maps to one; `None` for
    /// presence-only checks (any granted op suffices).
    pub operation: Option<String>,
    pub now_unix: i64,
    /// Fail-closed staleness bound for the registry view (§8.2: 300s).
    pub max_snapshot_age_s: i64,
}

/// A verified credential's attribution — the only thing a consumer
/// may log or act on. Never the credential itself.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedCredential {
    pub principal_id: String,
    pub surface: String,
    pub operations: Vec<String>,
    pub expires_at_unix: i64,
    /// Hex of the first revocation identifier — the credential's id
    /// for audit and revocation purposes (§6.1).
    pub credential_id: String,
    pub revocation_ids: Vec<String>,
}

fn fact_strings(authorizer: &mut fabric_core::biscuit_auth::Authorizer, name: &str) -> Vec<String> {
    let rule = format!("query($x) <- {name}($x)");
    let facts: Vec<Fact> = authorizer.query(rule.as_str()).unwrap_or_default();
    facts
        .iter()
        .filter_map(|f| match f.predicate.terms.first() {
            Some(Term::Str(s)) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

fn fact_int(authorizer: &mut fabric_core::biscuit_auth::Authorizer, name: &str) -> Option<i64> {
    let rule = format!("query($x) <- {name}($x)");
    let facts: Vec<Fact> = authorizer.query(rule.as_str()).unwrap_or_default();
    facts.iter().find_map(|f| match f.predicate.terms.first() {
        Some(Term::Integer(i)) => Some(*i),
        _ => None,
    })
}

/// Verify a presented credential. See the module docs for the steps.
pub fn verify_credential(
    token_b64: &str,
    operational_public: &PublicKey,
    view: &RegistryView,
    req: &VerificationRequest,
) -> Result<VerifiedCredential, VerificationRefusal> {
    // 1. Snapshot freshness: too old, or implausibly from the future.
    let age = req.now_unix - view.snapshot_issued_at_unix;
    if age > req.max_snapshot_age_s || age < -60 {
        return Err(VerificationRefusal::SnapshotStale);
    }

    // 2. Parse + signature chain.
    let token = Biscuit::from_base64(token_b64, operational_public.clone())
        .map_err(|e| VerificationRefusal::SignatureInvalid(e.to_string()))?;
    let revocation_ids: Vec<String> = token
        .revocation_identifiers()
        .iter()
        .map(hex::encode)
        .collect();
    let credential_id = revocation_ids
        .first()
        .cloned()
        .ok_or_else(|| VerificationRefusal::MissingFacts("revocation identifiers".into()))?;

    // 3 + 4. Facts and expiry. The authorizer carries the evaluation
    // instant as a `time` fact so the token's own expiry check (step
    // 5) is evaluated at the same instant.
    let eval_time = std::time::UNIX_EPOCH
        + std::time::Duration::from_secs(req.now_unix.max(0) as u64);
    let mut authorizer = AuthorizerBuilder::new()
        .fact(fabric_core::biscuit_auth::builder::fact(
            "time",
            &[fabric_core::biscuit_auth::builder::date(&eval_time)],
        ))
        .map_err(|e| VerificationRefusal::ChecksFailed(e.to_string()))?
        .code("allow if true")
        .map_err(|e| VerificationRefusal::ChecksFailed(e.to_string()))?
        .build(&token)
        .map_err(|e| VerificationRefusal::ChecksFailed(e.to_string()))?;

    let principals = fact_strings(&mut authorizer, "principal");
    let surfaces = fact_strings(&mut authorizer, "surface");
    let operations = fact_strings(&mut authorizer, "op");
    let expires_at_unix = fact_int(&mut authorizer, "exp")
        .ok_or_else(|| VerificationRefusal::MissingFacts("exp".into()))?;
    if principals.len() != 1 {
        return Err(VerificationRefusal::MissingFacts(format!(
            "principal facts: {}",
            principals.len()
        )));
    }
    if surfaces.len() != 1 {
        return Err(VerificationRefusal::MissingFacts(format!(
            "surface facts: {}",
            surfaces.len()
        )));
    }
    let principal_id = principals.into_iter().next().unwrap();
    let surface = surfaces.into_iter().next().unwrap();

    if req.now_unix >= expires_at_unix {
        return Err(VerificationRefusal::Expired);
    }

    // 5. The token's own Datalog checks (expiry among them).
    authorizer
        .authorize()
        .map_err(|e| VerificationRefusal::ChecksFailed(e.to_string()))?;

    // 6. Principal known + active.
    let principal = view
        .principals
        .get(&principal_id)
        .ok_or(VerificationRefusal::PrincipalUnknown)?;
    if principal.status != PrincipalStatus::Active {
        return Err(VerificationRefusal::PrincipalNotActive(principal.status));
    }

    // 7. Revocation: ANY of the credential's revocation ids in the
    // view's revoked set refuses the whole credential.
    if revocation_ids
        .iter()
        .any(|id| view.revoked_credential_ids.contains(id))
    {
        return Err(VerificationRefusal::CredentialRevoked);
    }

    // 8. Surface + operation for this call.
    if surface != req.surface {
        return Err(VerificationRefusal::SurfaceMismatch);
    }
    if let Some(op) = &req.operation {
        if !operations.contains(op) {
            return Err(VerificationRefusal::OperationNotGranted);
        }
    }
    if operations.is_empty() {
        return Err(VerificationRefusal::MissingFacts("op".into()));
    }

    // 9. Ceiling re-check: the presented scope must restate-or-
    // diminish the registry ceiling even if the issuer was bypassed.
    let presented = ScopeCeiling {
        surfaces: vec![surface.clone()],
        operations: operations.clone(),
        limits: serde_json::Map::new(),
    };
    if !presented.is_subset_of(&principal.scope_ceiling) {
        return Err(VerificationRefusal::ScopeWidensCeiling);
    }

    Ok(VerifiedCredential {
        principal_id,
        surface,
        operations,
        expires_at_unix,
        credential_id,
        revocation_ids,
    })
}
