//! Minting (W2-DESIGN §6, §7) — the W2 completion of this crate.
//!
//! A mint is the issuer signing a Biscuit whose root key is the
//! certified OPERATIONAL key (D-W2-2: in Biscuit terms the op key is
//! the root key of every fabric token; the offline root only certifies
//! the op key). The keypair arrives as a parameter — this crate never
//! stores key material; fabricd loads it from the key file and hands
//! it in per call.
//!
//! Refusals are structural, mirroring §8.2's verify-side discipline:
//! unknown principal, non-active principal, `key_pending` principal,
//! TTL outside the principal's ceiling or the 24h fabric bound, and
//! any scope that widens the principal's ceiling all refuse BEFORE a
//! token exists. Every successful mint records a `credential_minted`
//! registry event carrying ids and facts only (§7: never the
//! credential, never key material).

use fabric_core::biscuit_auth::builder;
use fabric_core::biscuit_auth::{Biscuit, KeyPair};
use fabric_core::{KeyStatus, PrincipalId, PrincipalStatus, ScopeCeiling};
use fabric_registry::store::StoreError;
use fabric_verify::{check_within_ceiling, VerificationRefusal};

/// The fabric-wide TTL bound (§6.1): no credential outlives 24h,
/// whatever a principal's ceiling says.
pub const MAX_TTL_S: i64 = 86_400;

/// What a mint asks for. The surface is singular by construction
/// (§6.1: exactly one surface per credential).
#[derive(Debug, Clone)]
pub struct MintRequest {
    pub surface: String,
    pub ops: Vec<String>,
    pub ttl_s: i64,
    /// Optional task attribution, carried as a token fact (§6.1).
    pub task: Option<String>,
}

/// A minted credential. `token_base64` is a live credential: callers
/// deliver it to its destination and never log or persist it (§7).
#[derive(Debug, Clone)]
pub struct MintedCredential {
    pub credential_id: String,
    pub token_base64: String,
    pub expires_at_unix: i64,
    pub revocation_ids: Vec<String>,
}

#[derive(Debug)]
pub enum MintError {
    UnknownPrincipal,
    PrincipalNotActive(PrincipalStatus),
    /// §6.3: a key_pending principal is refused by the issuer until
    /// its key is recorded.
    KeyPending,
    TtlInvalid(String),
    Refused(VerificationRefusal),
    Store(StoreError),
    Token(String),
}

impl std::fmt::Display for MintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MintError::UnknownPrincipal => write!(f, "unknown principal"),
            MintError::PrincipalNotActive(s) => {
                write!(f, "principal not active (status: {})", s.as_str())
            }
            MintError::KeyPending => {
                write!(f, "principal key_pending: issuer refuses until the key is recorded")
            }
            MintError::TtlInvalid(m) => write!(f, "ttl invalid: {m}"),
            MintError::Refused(r) => write!(f, "mint refused: {r}"),
            MintError::Store(e) => write!(f, "registry store error: {e}"),
            MintError::Token(m) => write!(f, "token build failed: {m}"),
        }
    }
}

impl std::error::Error for MintError {}

impl From<StoreError> for MintError {
    fn from(e: StoreError) -> Self {
        MintError::Store(e)
    }
}
impl From<VerificationRefusal> for MintError {
    fn from(r: VerificationRefusal) -> Self {
        MintError::Refused(r)
    }
}

/// Build the credential itself — the pure half of a mint, separated
/// so the conformance vector suite can mint against TEST keys without
/// a registry. All policy checks live in
/// [`crate::IssuerService::mint_credential`]; this function only
/// refuses structurally empty requests.
pub fn build_credential(
    operational_key: &KeyPair,
    principal_id: &str,
    req: &MintRequest,
    now_unix: i64,
) -> Result<MintedCredential, MintError> {
    if req.surface.is_empty() || req.ops.is_empty() || req.ttl_s <= 0 {
        return Err(MintError::TtlInvalid(
            "surface, ops and a positive ttl are all required".into(),
        ));
    }
    let expires_at_unix = now_unix + req.ttl_s;
    let mut b = Biscuit::builder();
    b = b
        .fact(builder::fact(
            "principal",
            &[builder::string(principal_id)],
        ))
        .map_err(|e| MintError::Token(e.to_string()))?;
    b = b
        .fact(builder::fact("surface", &[builder::string(&req.surface)]))
        .map_err(|e| MintError::Token(e.to_string()))?;
    for op in &req.ops {
        b = b
            .fact(builder::fact("op", &[builder::string(op)]))
            .map_err(|e| MintError::Token(e.to_string()))?;
    }
    b = b
        .fact(builder::fact("exp", &[builder::int(expires_at_unix)]))
        .map_err(|e| MintError::Token(e.to_string()))?;
    if let Some(task) = &req.task {
        b = b
            .fact(builder::fact("task", &[builder::string(task)]))
            .map_err(|e| MintError::Token(e.to_string()))?;
    }
    // The expiry caveat (§6.1): a Datalog check the verifier's engine
    // evaluates against its `time` fact.
    b = b
        .code(format!(
            "check if time($t), $t < {}",
            fabric_core::cert::format_rfc3339(expires_at_unix)
        ))
        .map_err(|e| MintError::Token(e.to_string()))?;
    let token = b
        .build(operational_key)
        .map_err(|e| MintError::Token(e.to_string()))?;
    let revocation_ids: Vec<String> = token.revocation_identifiers().iter().map(hex::encode).collect();
    let credential_id = revocation_ids
        .first()
        .cloned()
        .ok_or_else(|| MintError::Token("token carries no revocation identifiers".into()))?;
    Ok(MintedCredential {
        credential_id,
        token_base64: token.to_base64().map_err(|e| MintError::Token(e.to_string()))?,
        expires_at_unix,
        revocation_ids,
    })
}

impl crate::IssuerService {
    /// Mint a credential for a principal (§7.1/§7.2 share this path;
    /// the transports differ, the checks do not).
    pub async fn mint_credential(
        &self,
        operational_key: &KeyPair,
        principal_id: &PrincipalId,
        req: &MintRequest,
        actor: &str,
    ) -> Result<MintedCredential, MintError> {
        let principal = self
            .store()
            .get_principal(principal_id)
            .await?
            .ok_or(MintError::UnknownPrincipal)?;
        if principal.status != PrincipalStatus::Active {
            return Err(MintError::PrincipalNotActive(principal.status));
        }
        if principal.key_status == KeyStatus::KeyPending {
            return Err(MintError::KeyPending);
        }
        if req.ttl_s <= 0
            || req.ttl_s > principal.max_credential_lifetime_s
            || req.ttl_s > MAX_TTL_S
        {
            return Err(MintError::TtlInvalid(format!(
                "ttl {}s outside (0, min(principal ceiling {}s, fabric bound {}s)]",
                req.ttl_s, principal.max_credential_lifetime_s, MAX_TTL_S
            )));
        }
        let presented = ScopeCeiling {
            surfaces: vec![req.surface.clone()],
            operations: req.ops.clone(),
            limits: serde_json::Map::new(),
        };
        check_within_ceiling(&principal, &presented)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let minted = build_credential(operational_key, principal_id.as_str(), req, now)?;
        // The audit record: ids and facts only, never the credential.
        self.store()
            .record_event(
                Some(principal_id),
                "credential_minted",
                actor,
                serde_json::json!({
                    "credential_id": minted.credential_id,
                    "surface": req.surface,
                    "ops": req.ops,
                    "expires_at_unix": minted.expires_at_unix,
                }),
            )
            .await?;
        Ok(minted)
    }
}
