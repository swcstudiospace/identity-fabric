//! fabricd — the Identity & Capability Fabric service binary.
//!
//! Endpoints (W1):
//!   GET /health                — liveness
//!   GET /v1/registry           — the public registry view (public keys
//!                                and metadata only; at W1 every
//!                                principal is `key_pending`, so the
//!                                view carries provisional ids)
//!   GET /v1/revocation-snapshot — the current revocation snapshot.
//!                                Until the owner certifies an
//!                                operational key (R-4 split custody),
//!                                the signer is unprovisioned and the
//!                                snapshot is served with
//!                                `signature: null` and
//!                                `signer_id: "unprovisioned"` —
//!                                labelled, never silently trusted.
//!
//! Binds loopback by default (FABRICD_BIND or --bind host:port). The
//! database is named by FABRIC_DATABASE_URL from the service's runtime
//! env file (deploy/identity-fabric.service) — never from this repo.

use axum::{extract::State, routing::get, Json, Router};
use fabric_issuer::IssuerService;
use fabric_registry::{RegistryStore, UnprovisionedSigner};
use std::sync::Arc;

struct AppState {
    issuer: IssuerService,
}

#[tokio::main]
async fn main() {
    let bind = std::env::args()
        .collect::<Vec<_>>()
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
    // R-4: no certified operational key exists yet. The signer is
    // unprovisioned and refuses to sign; snapshots say so.
    let issuer = IssuerService::new(store, Box::new(UnprovisionedSigner));
    let state = Arc::new(AppState { issuer });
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
    println!("fabricd listening on {bind} signer=unprovisioned");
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
                        "status": p.status.as_str(),
                        "key_algorithm": p.key_algorithm,
                        "key_status": p.key_status.as_str(),
                        "max_credential_lifetime_s": p.max_credential_lifetime_s,
                    })
                })
                .collect();
            Json(serde_json::json!({"principals": view, "count": view.len()}))
        }
        Err(e) => Json(serde_json::json!({"error": e.to_string()})),
    }
}

async fn revocation_snapshot(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    match state.issuer.revocation_snapshot().await {
        Ok(signed) => Json(serde_json::to_value(&signed).unwrap_or(serde_json::Value::Null)),
        Err(e) => Json(serde_json::json!({"error": e.to_string()})),
    }
}
