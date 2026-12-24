//! fabricd — the Identity & Capability Fabric service binary.
//!
//! Endpoints (W2):
//!   GET /health                — liveness
//!   GET /v1/registry           — the public registry view (public keys
//!                                and metadata only, incl. scope
//!                                ceilings — all public data)
//!   GET /v1/revocation-snapshot — the v2 snapshot (W2-DESIGN §12):
//!                                versioned, carrying the revoked
//!                                credential ids, the operational key's
//!                                certification chain and the pinned
//!                                root, signed by the operational key
//!                                over domain-separated canonical
//!                                bytes. Until the owner certifies an
//!                                operational key (R-4 split custody),
//!                                the signer is unprovisioned and the
//!                                snapshot is served with
//!                                `signature: null` and
//!                                `signer_id: "unprovisioned"` —
//!                                labelled, never silently trusted.
//!   unix:/run/identity-fabric/mint.sock — the service-mint endpoint
//!                                (§7.1): one JSON request per
//!                                connection; the caller's systemd
//!                                unit identity (via SO_PEERCRED pid →
//!                                /proc cgroup) selects the principal
//!                                from the bindings file. Closed while
//!                                unprovisioned.
//!
//! Binds loopback by default (FABRICD_BIND or --bind host:port). The
//! database is named by FABRIC_DATABASE_URL from the service's runtime
//! env file (deploy/identity-fabric.service) — never from this repo.

use axum::{extract::State, routing::get, Json, Router};
use base64::Engine;
use fabric_core::cert::{
    canonical_json, pubkey_fingerprint, verify_cert_signature, OpkeyCertPayload,
    SNAPSHOT_V2_DOMAIN,
};
use fabric_issuer::IssuerService;
use fabric_registry::signer::{
    Ed25519Material, OperationalKeyCert, OperationalKeySigner, PayloadSigner, SnapshotSigner,
    UnprovisionedSigner,
};
use fabric_registry::store::OperationalKeyRow;
use fabric_registry::RegistryStore;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn b64e(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}
fn b64d(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| e.to_string())
}
fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The pinned root's public record (ceremony Part A output).
#[derive(Clone)]
struct RootView {
    public_key_b64: String,
    fingerprint: String,
}

/// The active operational key's public record, for the snapshot's
/// certification chain.
#[derive(Clone)]
struct OpKeyView {
    payload: OpkeyCertPayload,
    cert_signature_b64: String,
}

struct AppState {
    issuer: IssuerService,
    payload_signer: Arc<dyn PayloadSigner>,
    mint_material: Option<Arc<Ed25519Material>>,
    root: Option<RootView>,
    opkey: Option<OpKeyView>,
    mint_bindings: HashMap<String, String>, // unit -> principal_id
}

/// Provision the signer from the registry + key file. Every failure
/// lands in the unprovisioned state with the reason logged — the
/// service runs and serves honest unsigned snapshots rather than
/// crashing or, worse, signing with an unverified key.
async fn provision(
    store: &RegistryStore,
    key_file: &str,
) -> (
    Box<dyn SnapshotSigner>,
    Arc<dyn PayloadSigner>,
    Option<Arc<Ed25519Material>>,
    Option<RootView>,
    Option<OpKeyView>,
) {
    let unprovisioned = |reason: &str,
                         root: Option<RootView>|
     -> (
        Box<dyn SnapshotSigner>,
        Arc<dyn PayloadSigner>,
        Option<Arc<Ed25519Material>>,
        Option<RootView>,
        Option<OpKeyView>,
    ) {
        eprintln!("fabricd: signer unprovisioned: {reason}");
        (
            Box::new(UnprovisionedSigner),
            Arc::new(UnprovisionedSigner),
            None,
            root,
            None,
        )
    };

    let root = match (
        store.get_meta("root_pubkey_b64").await,
        store.get_meta("root_fingerprint").await,
    ) {
        (Ok(Some(public_key_b64)), Ok(Some(fingerprint))) => {
            Some(RootView {
                public_key_b64,
                fingerprint,
            })
        }
        _ => None,
    };
    let root = match root {
        Some(r) => r,
        None => return unprovisioned("root not pinned (ceremony Part A has not run)", None),
    };
    let root_pub = match b64d(&root.public_key_b64) {
        Ok(b) if b.len() == 32 => b,
        _ => return unprovisioned("pinned root public key is malformed", Some(root)),
    };
    if pubkey_fingerprint(&root_pub) != root.fingerprint {
        return unprovisioned("pinned root fingerprint does not match the pinned root public key", Some(root));
    }
    let row: OperationalKeyRow = match store.active_operational_key().await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return unprovisioned(
                "no certified operational key (ceremony Part B has not completed)",
                Some(root),
            )
        }
        Err(e) => return unprovisioned(&format!("operational key lookup failed: {e}"), Some(root)),
    };
    if row.expires_at_unix <= now_unix() {
        return unprovisioned("operational key certification has expired", Some(root));
    }
    let key_bytes = match std::fs::read(key_file) {
        Ok(b) => b,
        Err(e) => {
            return unprovisioned(
                &format!("operational key file {key_file} unreadable: {e}"),
                Some(root),
            )
        }
    };
    let material = match Ed25519Material::from_private_key_bytes(&key_bytes) {
        Ok(m) => m,
        Err(e) => return unprovisioned(&format!("operational key load failed: {e}"), Some(root)),
    };
    let op_pub = match b64d(&row.public_key) {
        Ok(b) => b,
        Err(e) => return unprovisioned(&format!("operational public key malformed: {e}"), Some(root)),
    };
    if material.public_key_bytes() != op_pub || pubkey_fingerprint(&op_pub) != row.opkey_id {
        return unprovisioned("key file does not match the certified operational key row", Some(root));
    }
    // The certification itself: the root's signature over the §5
    // payload rebuilt from the row. This is the check that bounds a
    // Texas-only compromise (CEREMONY-SWITCH Part C).
    let payload = OpkeyCertPayload::new(&op_pub, &root_pub, row.not_before_unix, row.expires_at_unix);
    let sig = match b64d(&row.cert_blob) {
        Ok(s) => s,
        Err(e) => return unprovisioned(&format!("certification blob malformed: {e}"), Some(root)),
    };
    if !verify_cert_signature(&root_pub, &payload, &sig) {
        return unprovisioned(
            "operational key certification does not verify against the pinned root",
            Some(root),
        );
    }
    let cert = OperationalKeyCert {
        operational_fingerprint: row.opkey_id.clone(),
        root_fingerprint: row.root_fingerprint.clone(),
        expires_at_unix: row.expires_at_unix,
        certification_b64: row.cert_blob.clone(),
    };
    // Two material instances from the same key bytes: one moves into
    // the signer, one is kept for minting. Same key, two handles.
    let material = Arc::new(material);
    let signer_material = match Ed25519Material::from_private_key_bytes(&key_bytes) {
        Ok(m) => m,
        Err(e) => return unprovisioned(&format!("operational key reload failed: {e}"), Some(root)),
    };
    let signer = match OperationalKeySigner::load(signer_material, cert, &root.fingerprint) {
        Ok(s) => s,
        Err(e) => {
            return unprovisioned(
                &format!("operational signer load refused: {e}"),
                Some(root),
            )
        }
    };
    let opkey_view = OpKeyView {
        payload,
        cert_signature_b64: row.cert_blob.clone(),
    };
    eprintln!(
        "fabricd: signer provisioned op-key:{} certified_by={}",
        row.opkey_id, root.fingerprint
    );
    // One signer instance behind both trait surfaces (snapshot v1
    // trait for the issuer service, payload trait for snapshot v2):
    // wrap the single-key signer in an Arc and hand out trait objects
    // over the same underlying key.
    let shared = Arc::new(signer);
    (
        Box::new(SharedSigner(shared.clone())),
        shared as Arc<dyn PayloadSigner>,
        Some(material),
        Some(root),
        Some(opkey_view),
    )
}

/// An `Arc` bridge so one `OperationalKeySigner` can serve as both
/// the issuer's `SnapshotSigner` and fabricd's `PayloadSigner`.
struct SharedSigner(Arc<OperationalKeySigner<Ed25519Material>>);

impl SnapshotSigner for SharedSigner {
    fn signer_id(&self) -> &str {
        SnapshotSigner::signer_id(&*self.0)
    }
    fn certified_by(&self) -> Option<&str> {
        SnapshotSigner::certified_by(&*self.0)
    }
    fn sign_snapshot(
        &self,
        snapshot: &fabric_core::RevocationSnapshot,
    ) -> Result<fabric_registry::signer::SignatureEnvelope, fabric_registry::signer::SignerError>
    {
        SnapshotSigner::sign_snapshot(&*self.0, snapshot)
    }
}

fn load_mint_bindings(path: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    match std::fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str::<serde_json::Value>(&text) {
            Ok(doc) => {
                if let Some(bindings) = doc.get("bindings").and_then(|b| b.as_array()) {
                    for b in bindings {
                        if let (Some(unit), Some(principal)) = (
                            b.get("unit").and_then(|v| v.as_str()),
                            b.get("principal_id").and_then(|v| v.as_str()),
                        ) {
                            out.insert(unit.to_string(), principal.to_string());
                        }
                    }
                }
                eprintln!("fabricd: mint bindings loaded: {} unit(s)", out.len());
            }
            Err(e) => eprintln!("fabricd: mint bindings {path} unparseable: {e} (mint refuses all)"),
        },
        Err(_) => {
            eprintln!("fabricd: no mint bindings file at {path} (mint refuses all until one is written)")
        }
    }
    out
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let bind = args
        .windows(2)
        .find(|w| w[0] == "--bind")
        .map(|w| w[1].clone())
        .or_else(|| std::env::var("FABRICD_BIND").ok())
        .unwrap_or_else(|| "127.0.0.1:7460".to_string());
    let url = match std::env::var("FABRIC_DATABASE_URL") {
        Ok(u) => u,
        Err(_) => {
            eprintln!("fabricd: FABRIC_DATABASE_URL is not set");
            std::process::exit(1);
        }
    };
    let store = match RegistryStore::connect(&url).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("fabricd: registry connect failed: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = store.migrate().await {
        eprintln!("fabricd: registry migrate failed: {e}");
        std::process::exit(1);
    }
    let key_file = std::env::var("FABRIC_OPKEY_FILE")
        .unwrap_or_else(|_| "/var/lib/identity-fabric/opkey.key".to_string());
    let (snapshot_signer, payload_signer, mint_material, root, opkey) =
        provision(&store, &key_file).await;
    let signer_id = snapshot_signer.signer_id().to_string();
    let issuer = IssuerService::new(store, snapshot_signer);
    let mint_bindings = load_mint_bindings(
        &std::env::var("FABRIC_MINT_BINDINGS")
            .unwrap_or_else(|_| "/etc/identity-fabric/mint-bindings.json".to_string()),
    );
    let state = Arc::new(AppState {
        issuer,
        payload_signer,
        mint_material,
        root,
        opkey,
        mint_bindings,
    });

    // The service-mint unix socket (§7.1). Failure to bind it is not
    // fatal to the read surface, but it is loud: mint stays closed.
    let sock_path = std::env::var("FABRIC_MINT_SOCK")
        .unwrap_or_else(|_| "/run/identity-fabric/mint.sock".to_string());
    match tokio::net::UnixListener::bind(&sock_path) {
        Ok(listener) => {
            let mint_state = state.clone();
            tokio::spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok((stream, _)) => {
                            let s = mint_state.clone();
                            tokio::spawn(async move { handle_mint(stream, s).await });
                        }
                        Err(e) => {
                            eprintln!("fabricd: mint socket accept failed: {e}");
                            break;
                        }
                    }
                }
            });
            println!("fabricd mint socket at {sock_path}");
        }
        Err(e) => {
            eprintln!("fabricd: mint socket {sock_path} unavailable: {e} (service mint closed)")
        }
    }

    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/registry", get(registry))
        .route("/v1/revocation-snapshot", get(revocation_snapshot))
        .with_state(state);
    let listener = match tokio::net::TcpListener::bind(&bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("fabricd: bind {bind} failed: {e}");
            std::process::exit(1);
        }
    };
    println!("fabricd listening on {bind} signer={signer_id}");
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("fabricd: serve failed: {e}");
        std::process::exit(1);
    }
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({"status": "ok", "service": "identity-fabric"}))
}

async fn registry(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    match state.issuer.store().list_principals().await {
        Ok(principals) => {
            let view: Vec<serde_json::Value> = principals
                .iter()
                .map(|p| {
                    serde_json::json!({
                        "principal_id": p.principal_id.as_str(),
                        "kind": p.kind.as_str(),
                        "display_name": p.display_name,
                        "owner_principal_id": p.owner_principal_id.as_ref().map(|o| o.as_str()),
                        "status": p.status.as_str(),
                        "key_algorithm": p.key_algorithm,
                        "key_status": p.key_status.as_str(),
                        "max_credential_lifetime_s": p.max_credential_lifetime_s,
                        "scope_ceiling": p.scope_ceiling,
                    })
                })
                .collect();
            Json(serde_json::json!({"principals": view, "count": view.len()}))
        }
        Err(e) => Json(serde_json::json!({"error": e.to_string()})),
    }
}

/// The v2 snapshot (§12): the object verifiers chain trust through —
/// pinned root → cert → operational key → this signature → token.
async fn revocation_snapshot(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let store = state.issuer.store();
    let version = store.snapshot_version().await.unwrap_or(0);
    let principals = match store.list_principals().await {
        Ok(p) => p,
        Err(e) => return Json(serde_json::json!({"error": e.to_string()})),
    };
    let suspended: Vec<String> = principals
        .iter()
        .filter(|p| p.status == fabric_core::PrincipalStatus::Suspended)
        .map(|p| p.principal_id.to_string())
        .collect();
    let mut snap = serde_json::json!({
        "v": 2,
        "version": version,
        "issued_at_unix": now_unix(),
        // The per-credential revocation store lands at the W4 gate;
        // until then this set is empty by construction (§12) and the
        // field is honoured by every verifier.
        "revoked_credential_ids": [],
        "suspended_principals": suspended,
        "operational_key": match &state.opkey {
            Some(op) => serde_json::json!({
                "fingerprint": op.payload.op_fingerprint,
                "public_key_b64": op.payload.op_pubkey_b64,
                "cert_payload": op.payload.to_json(),
                "cert_signature_b64": op.cert_signature_b64,
            }),
            None => serde_json::Value::Null,
        },
        "root": match &state.root {
            Some(r) => serde_json::json!({
                "public_key_b64": r.public_key_b64,
                "fingerprint": r.fingerprint,
            }),
            None => serde_json::Value::Null,
        },
        "signer_id": state.payload_signer.signer_id(),
    });
    let to_sign = format!(
        "{SNAPSHOT_V2_DOMAIN}\n{}",
        canonical_json(&snap)
    );
    match state.payload_signer.sign_bytes(to_sign.as_bytes()) {
        Ok(sig) => {
            snap["signature"] = serde_json::json!({
                "signer_id": state.payload_signer.signer_id(),
                "algorithm": "ed25519",
                "signature_b64": b64e(&sig),
                "certified_by_root": state.payload_signer.certified_by(),
            });
        }
        Err(_) => {
            snap["signature"] = serde_json::Value::Null;
        }
    }
    Json(snap)
}

/// One mint connection (§7.1): the caller's unit identity selects the
/// principal; the request may only narrow (ttl) within the registry
/// ceiling. Every refusal is a JSON error and mints nothing.
async fn handle_mint(mut stream: tokio::net::UnixStream, state: Arc<AppState>) {
    let reply = async {
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > 65_536 || buf.contains(&b'\n') {
                        break;
                    }
                }
                Err(e) => return serde_json::json!({"error": format!("read failed: {e}")}),
            }
        }
        let cred = match stream.peer_cred() {
            Ok(c) => c,
            Err(e) => return serde_json::json!({"error": format!("peer cred unavailable: {e}")}),
        };
        let pid = cred.pid().unwrap_or(0);
        let unit = unit_for_pid(pid);
        let unit = match unit {
            Some(u) => u,
            None => {
                return serde_json::json!({
                    "error": "caller is not a systemd service unit; service mint requires a unit identity"
                })
            }
        };
        let principal_id = match state.mint_bindings.get(&unit) {
            Some(p) => p.clone(),
            None => {
                return serde_json::json!({
                    "error": format!("no mint binding for unit {unit}")
                })
            }
        };
        let material = match &state.mint_material {
            Some(m) => m.clone(),
            None => {
                return serde_json::json!({
                    "error": "unprovisioned: minting is closed until the root ceremony (S5)"
                })
            }
        };
        let request: serde_json::Value =
            serde_json::from_slice(&buf).unwrap_or(serde_json::json!({}));
        if let Some(named) = request.get("principal_id").and_then(|v| v.as_str()) {
            if named != principal_id {
                return serde_json::json!({
                    "error": "requested principal does not match the unit binding"
                });
            }
        }
        let pid_obj = fabric_core::PrincipalId(principal_id.clone());
        let principal = match state.issuer.store().get_principal(&pid_obj).await {
            Ok(Some(p)) => p,
            Ok(None) => {
                return serde_json::json!({"error": "bound principal not in the registry"})
            }
            Err(e) => return serde_json::json!({"error": format!("registry read failed: {e}")}),
        };
        if principal.scope_ceiling.surfaces.len() != 1 || principal.scope_ceiling.operations.is_empty()
        {
            return serde_json::json!({
                "error": "service mint requires a single-surface ceiling with named operations (set at the principal's cutover)"
            });
        }
        let ttl_s = request
            .get("ttl_s")
            .and_then(|v| v.as_i64())
            .unwrap_or_else(|| principal.max_credential_lifetime_s.min(900));
        let req = fabric_issuer::MintRequest {
            surface: principal.scope_ceiling.surfaces[0].clone(),
            ops: principal.scope_ceiling.operations.clone(),
            ttl_s,
            task: request
                .get("task")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
        };
        let actor = format!("fabricd-mint:{unit}");
        match state
            .issuer
            .mint_credential(material.keypair(), &pid_obj, &req, &actor)
            .await
        {
            Ok(minted) => serde_json::json!({
                "credential": minted.token_base64,
                "credential_id": minted.credential_id,
                "expires_at_unix": minted.expires_at_unix,
            }),
            Err(e) => serde_json::json!({"error": format!("mint refused: {e}")}),
        }
    }
    .await;
    let mut line = serde_json::to_vec(&reply).unwrap_or_default();
    line.push(b'\n');
    let _ = stream.write_all(&line).await;
    let _ = stream.shutdown().await;
}

/// The systemd unit a pid belongs to, from its cgroup path — the
/// unit-identity leg of the mint binding (§7.1: peer-uid alone is too
/// coarse on this estate, where services share uids).
fn unit_for_pid(pid: i32) -> Option<String> {
    if pid <= 0 {
        return None;
    }
    let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    for line in cgroup.lines() {
        let path = line.rsplit(':').next().unwrap_or("");
        for component in path.split('/') {
            if component.ends_with(".service") {
                return Some(component.to_string());
            }
        }
    }
    None
}
