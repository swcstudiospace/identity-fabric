//! fabric — the operator CLI for the Identity & Capability Fabric.
//!
//! Output is names, fingerprints and counts only (plan §3.3): this tool
//! never prints a credential value, because it never holds one.
//!
//! Usage:
//!   fabric register --surface <name> --kind <si|service|tenant|seat>
//!                   [--display <name>] [--max-lifetime-s <secs>]
//!   fabric list
//!   fabric status <principal_id>
//!   fabric census-import <census.json>
//!
//! The database is named by FABRIC_DATABASE_URL (read from the
//! environment; the value lives in the service's runtime env file on
//! Texas, never in this repo).
//!
//! `register` is the W1 census path: a surface discovered by the census
//! is registered under its provisional `urn:fabric:pending:<surface>`
//! id with `key_status = key_pending`. The real `did:key` replaces it
//! at the principal's W2 cutover.
//!
//! `census-import` consumes the census report (W1-DESIGN §7): a JSON
//! object {"surfaces": [{"surface": "omp", "kind": "seat",
//! "was_operator": true, "presenters": ["<env file path>", ...]}, ...]}
//! — names, booleans and paths only, exactly as the census produces.

use fabric_core::{KeyStatus, PrincipalId, PrincipalKind, ScopeCeiling};
use fabric_registry::store::NewPrincipal;
use fabric_registry::RegistryStore;
use std::str::FromStr;

fn env_url() -> Result<String, String> {
    std::env::var("FABRIC_DATABASE_URL")
        .map_err(|_| "FABRIC_DATABASE_URL is not set".to_string())
}

fn default_lifetime_s(kind: PrincipalKind) -> i64 {
    // Plan §3.2 targets: minutes for task credentials, hours for
    // service credentials. These are registry policy defaults for the
    // standing principals registered at W1; per-task lifetimes are set
    // at mint time (W2+).
    match kind {
        PrincipalKind::Service => 43_200, // 12h
        PrincipalKind::Si => 3_600,       // 1h
        PrincipalKind::Seat => 3_600,     // 1h
        PrincipalKind::Tenant => 86_400,  // 24h pilot ceiling; tokens expire far sooner
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args).await {
        eprintln!("fabric: {e}");
        std::process::exit(1);
    }
}

async fn run(args: &[String]) -> Result<(), String> {
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("");
    let store = RegistryStore::connect(&env_url()?)
        .await
        .map_err(|e| e.to_string())?;
    store.migrate().await.map_err(|e| e.to_string())?;
    match cmd {
        "register" => {
            let surface = flag(args, "--surface").ok_or("--surface is required")?;
            let kind_s = flag(args, "--kind").ok_or("--kind is required")?;
            let kind = PrincipalKind::from_str(&kind_s).map_err(|e| e.to_string())?;
            let display = flag(args, "--display").unwrap_or_else(|| surface.clone());
            let lifetime = flag(args, "--max-lifetime-s")
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or_else(|| default_lifetime_s(kind));
            let p = NewPrincipal {
                principal_id: PrincipalId::pending_for_surface(&surface),
                kind,
                display_name: display,
                owner_principal_id: None,
                key_algorithm: None,
                key_status: KeyStatus::KeyPending,
                max_credential_lifetime_s: lifetime,
                scope_ceiling: ScopeCeiling::default(),
            };
            let created = store
                .register_principal(&p, "fabric-cli")
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "registered {} kind={} key_status=key_pending",
                created.principal_id,
                created.kind.as_str()
            );
            Ok(())
        }
        "list" => {
            let all = store.list_principals().await.map_err(|e| e.to_string())?;
            for p in &all {
                println!(
                    "{} kind={} status={} key_status={} max_lifetime_s={}",
                    p.principal_id,
                    p.kind.as_str(),
                    p.status.as_str(),
                    p.key_status.as_str(),
                    p.max_credential_lifetime_s
                );
            }
            println!("count={}", all.len());
            Ok(())
        }
        "status" => {
            let id = args.get(1).ok_or("usage: fabric status <principal_id>")?;
            match store
                .get_principal(&PrincipalId(id.clone()))
                .await
                .map_err(|e| e.to_string())?
            {
                Some(p) => {
                    println!(
                        "{} kind={} status={} key_status={} key_algorithm={}",
                        p.principal_id,
                        p.kind.as_str(),
                        p.status.as_str(),
                        p.key_status.as_str(),
                        p.key_algorithm.as_deref().unwrap_or("-")
                    );
                    Ok(())
                }
                None => Err(format!("no such principal: {id}")),
            }
        }
        "census-import" => {
            let path = args.get(1).ok_or("usage: fabric census-import <census.json>")?;
            let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
            let report: serde_json::Value =
                serde_json::from_str(&text).map_err(|e| e.to_string())?;
            let surfaces = report
                .get("surfaces")
                .and_then(|v| v.as_array())
                .ok_or("census report has no surfaces array")?;
            let mut registered = 0usize;
            for entry in surfaces {
                let surface = entry
                    .get("surface")
                    .and_then(|v| v.as_str())
                    .ok_or("census entry missing surface name")?
                    .to_lowercase();
                let kind = entry
                    .get("kind")
                    .and_then(|v| v.as_str())
                    .and_then(|k| PrincipalKind::from_str(k).ok())
                    .unwrap_or(PrincipalKind::Seat);
                let was_operator = entry
                    .get("was_operator")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let presenters: Vec<String> = entry
                    .get("presenters")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                let id = PrincipalId::pending_for_surface(&surface);
                if store
                    .get_principal(&id)
                    .await
                    .map_err(|e| e.to_string())?
                    .is_none()
                {
                    let p = NewPrincipal {
                        principal_id: id.clone(),
                        kind,
                        display_name: surface.clone(),
                        owner_principal_id: None,
                        key_algorithm: None,
                        key_status: KeyStatus::KeyPending,
                        max_credential_lifetime_s: default_lifetime_s(kind),
                        scope_ceiling: ScopeCeiling::default(),
                    };
                    store
                        .register_principal(&p, "fabric-cli:census-import")
                        .await
                        .map_err(|e| e.to_string())?;
                    registered += 1;
                }
                let note = if presenters.is_empty() {
                    None
                } else {
                    Some(format!("presented by: {}", presenters.join(", ")))
                };
                store
                    .map_legacy_surface(&surface, &id, was_operator, note.as_deref())
                    .await
                    .map_err(|e| e.to_string())?;
                println!(
                    "census surface={} principal={} was_operator={}",
                    surface, id, was_operator
                );
            }
            let total = store.count_principals().await.map_err(|e| e.to_string())?;
            println!("census-import registered={} principals_total={}", registered, total);
            Ok(())
        }
        _ => Err(
            "usage: fabric <register|list|status|census-import> ...".to_string(),
        ),
    }
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
}
