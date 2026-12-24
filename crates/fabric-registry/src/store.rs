//! The registry store: Postgres-backed, schema per W1-DESIGN §6.
//!
//! All queries are runtime-checked sqlx queries (no compile-time query
//! macros, so the crate builds without a live database). Rows are
//! mapped by hand from the §6 column set.

use fabric_core::{
    KeyStatus, Principal, PrincipalId, PrincipalKind, PrincipalStatus, ScopeCeiling,
};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use std::str::FromStr;

const MIGRATION_0001: &str = include_str!("../../../migrations/0001_registry.sql");
const MIGRATION_0002: &str = include_str!("../../../migrations/0002_w2.sql");

#[derive(Debug)]
pub enum StoreError {
    Sql(sqlx::Error),
    Core(fabric_core::CoreError),
    Json(serde_json::Error),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Sql(e) => write!(f, "registry store sql error: {e}"),
            StoreError::Core(e) => write!(f, "registry store core error: {e}"),
            StoreError::Json(e) => write!(f, "registry store json error: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<sqlx::Error> for StoreError {
    fn from(e: sqlx::Error) -> Self {
        StoreError::Sql(e)
    }
}
impl From<fabric_core::CoreError> for StoreError {
    fn from(e: fabric_core::CoreError) -> Self {
        StoreError::Core(e)
    }
}
impl From<serde_json::Error> for StoreError {
    fn from(e: serde_json::Error) -> Self {
        StoreError::Json(e)
    }
}

/// What a registration writes before the row exists. Timestamps are the
/// database's business (DEFAULT now()).
#[derive(Debug, Clone)]
pub struct NewPrincipal {
    pub principal_id: PrincipalId,
    pub kind: PrincipalKind,
    pub display_name: String,
    pub owner_principal_id: Option<PrincipalId>,
    pub key_algorithm: Option<String>,
    pub key_status: KeyStatus,
    pub max_credential_lifetime_s: i64,
    pub scope_ceiling: ScopeCeiling,
}

/// One row of `legacy_surface_map`: a legacy bearer surface NAME (never
/// a value) mapped to its fabric principal.
#[derive(Debug, Clone, PartialEq)]
pub struct LegacySurface {
    pub surface_name: String,
    pub principal_id: PrincipalId,
    pub was_operator: bool,
    pub census_note: Option<String>,
}

#[derive(Clone)]
pub struct RegistryStore {
    pool: PgPool,
}

impl RegistryStore {
    pub async fn connect(database_url: &str) -> Result<Self, StoreError> {
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(database_url)
            .await?;
        Ok(RegistryStore { pool })
    }

    /// Apply the §6 schema. Idempotent (the migration uses
    /// IF NOT EXISTS throughout).
    pub async fn migrate(&self) -> Result<(), StoreError> {
        sqlx::raw_sql(MIGRATION_0001).execute(&self.pool).await?;
        sqlx::raw_sql(MIGRATION_0002).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn register_principal(
        &self,
        p: &NewPrincipal,
        actor: &str,
    ) -> Result<Principal, StoreError> {
        let ceiling = serde_json::to_value(&p.scope_ceiling)?;
        sqlx::query(
            "INSERT INTO principals (principal_id, kind, display_name, owner_principal_id,              key_algorithm, key_status, max_credential_lifetime_s, scope_ceiling)              VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(p.principal_id.as_str())
        .bind(p.kind.as_str())
        .bind(&p.display_name)
        .bind(p.owner_principal_id.as_ref().map(|o| o.as_str()))
        .bind(&p.key_algorithm)
        .bind(p.key_status.as_str())
        .bind(p.max_credential_lifetime_s)
        .bind(ceiling)
        .execute(&self.pool)
        .await?;
        self.record_event(Some(&p.principal_id), "registered", actor, serde_json::json!({}))
            .await?;
        self.get_principal(&p.principal_id)
            .await?
            .ok_or_else(|| StoreError::Sql(sqlx::Error::RowNotFound))
    }

    pub async fn get_principal(
        &self,
        id: &PrincipalId,
    ) -> Result<Option<Principal>, StoreError> {
        let row = sqlx::query(
            "SELECT principal_id, kind, display_name, owner_principal_id, status,              key_algorithm, key_status, max_credential_lifetime_s, scope_ceiling              FROM principals WHERE principal_id = $1",
        )
        .bind(id.as_str())
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(r) => Ok(Some(row_to_principal(&r)?)),
            None => Ok(None),
        }
    }

    pub async fn list_principals(&self) -> Result<Vec<Principal>, StoreError> {
        let rows = sqlx::query(
            "SELECT principal_id, kind, display_name, owner_principal_id, status,              key_algorithm, key_status, max_credential_lifetime_s, scope_ceiling              FROM principals ORDER BY principal_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(row_to_principal(r)?);
        }
        Ok(out)
    }

    pub async fn count_principals(&self) -> Result<i64, StoreError> {
        let row = sqlx::query("SELECT count(*) AS n FROM principals")
            .fetch_one(&self.pool)
            .await?;
        Ok(row.get::<i64, _>("n"))
    }

    pub async fn map_legacy_surface(
        &self,
        surface_name: &str,
        principal_id: &PrincipalId,
        was_operator: bool,
        census_note: Option<&str>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO legacy_surface_map (surface_name, principal_id, was_operator, census_note)              VALUES ($1,$2,$3,$4)              ON CONFLICT (surface_name) DO UPDATE SET principal_id = EXCLUDED.principal_id,              was_operator = EXCLUDED.was_operator, census_note = EXCLUDED.census_note",
        )
        .bind(surface_name.to_lowercase())
        .bind(principal_id.as_str())
        .bind(was_operator)
        .bind(census_note)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_legacy_surface_map(&self) -> Result<Vec<LegacySurface>, StoreError> {
        let rows = sqlx::query(
            "SELECT surface_name, principal_id, was_operator, census_note              FROM legacy_surface_map ORDER BY surface_name",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(LegacySurface {
                surface_name: r.get::<String, _>("surface_name"),
                principal_id: PrincipalId(r.get::<String, _>("principal_id")),
                was_operator: r.get::<bool, _>("was_operator"),
                census_note: r.get::<Option<String>, _>("census_note"),
            });
        }
        Ok(out)
    }

    pub async fn record_event(
        &self,
        principal_id: Option<&PrincipalId>,
        event_kind: &str,
        actor: &str,
        detail: serde_json::Value,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO registry_events (principal_id, event_kind, actor, detail)              VALUES ($1,$2,$3,$4)",
        )
        .bind(principal_id.map(|p| p.as_str()))
        .bind(event_kind)
        .bind(actor)
        .bind(detail)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

fn row_to_principal(r: &sqlx::postgres::PgRow) -> Result<Principal, StoreError> {
    let ceiling_json: serde_json::Value = r.get("scope_ceiling");
    let scope_ceiling: ScopeCeiling = serde_json::from_value(ceiling_json)?;
    Ok(Principal {
        principal_id: PrincipalId(r.get::<String, _>("principal_id")),
        kind: PrincipalKind::from_str(&r.get::<String, _>("kind"))?,
        display_name: r.get::<String, _>("display_name"),
        owner_principal_id: r
            .get::<Option<String>, _>("owner_principal_id")
            .map(PrincipalId),
        status: PrincipalStatus::from_str(&r.get::<String, _>("status"))?,
        key_algorithm: r.get::<Option<String>, _>("key_algorithm"),
        key_status: KeyStatus::from_str(&r.get::<String, _>("key_status"))?,
        max_credential_lifetime_s: r.get::<i32, _>("max_credential_lifetime_s") as i64,
        scope_ceiling,
    })
}

// ---------------------------------------------------------------------------
// W2 additions (W2-DESIGN §12): fabric_meta, operational_keys, and the
// key-recording transition that replaces a provisional key_pending id
// with the principal's real did:key at cutover (§6.3).
// ---------------------------------------------------------------------------

/// One row of `operational_keys`: the operational key's public record.
/// The private half is never in this schema — it lives only in the
/// key file on the fabricd host, loaded through the signer boundary.
#[derive(Debug, Clone, PartialEq)]
pub struct OperationalKeyRow {
    /// Fingerprint (SHA-256 hex of the public key) — the row's id.
    pub opkey_id: String,
    /// Base64 raw ed25519 public key.
    pub public_key: String,
    pub root_fingerprint: String,
    /// Base64 root signature over the §5 certification payload;
    /// empty until the owner certifies the key at the ceremony.
    pub cert_blob: String,
    pub purposes: Vec<String>,
    pub not_before_unix: i64,
    pub expires_at_unix: i64,
    /// pending_cert | active | superseded | revoked
    pub status: String,
}

impl RegistryStore {
    pub async fn set_meta(&self, key: &str, value: &str) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO fabric_meta (key, value) VALUES ($1,$2)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        )
        .bind(key)
        .bind(value)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn get_meta(&self, key: &str) -> Result<Option<String>, StoreError> {
        let row = sqlx::query("SELECT value FROM fabric_meta WHERE key = $1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| r.get::<String, _>("value")))
    }

    pub async fn insert_operational_key(&self, row: &OperationalKeyRow) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO operational_keys
               (opkey_id, public_key, root_fingerprint, cert_blob, purposes,
                not_before, expires_at, status)
             VALUES ($1,$2,$3,$4,$5, to_timestamp($6), to_timestamp($7), $8)",
        )
        .bind(&row.opkey_id)
        .bind(&row.public_key)
        .bind(&row.root_fingerprint)
        .bind(&row.cert_blob)
        .bind(serde_json::to_value(&row.purposes)?)
        .bind(row.not_before_unix as f64)
        .bind(row.expires_at_unix as f64)
        .bind(&row.status)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    fn map_opkey_row(row: &sqlx::postgres::PgRow) -> Result<OperationalKeyRow, StoreError> {
        let purposes_json: serde_json::Value = row.get("purposes");
        let purposes: Vec<String> = serde_json::from_value(purposes_json)?;
        Ok(OperationalKeyRow {
            opkey_id: row.get("opkey_id"),
            public_key: row.get("public_key"),
            root_fingerprint: row.get("root_fingerprint"),
            cert_blob: row.get("cert_blob"),
            purposes,
            not_before_unix: row.get::<i64, _>("nb"),
            expires_at_unix: row.get::<i64, _>("ex"),
            status: row.get("status"),
        })
    }

    pub async fn get_operational_key(
        &self,
        opkey_id: &str,
    ) -> Result<Option<OperationalKeyRow>, StoreError> {
        let row = sqlx::query(
            "SELECT opkey_id, public_key, root_fingerprint, cert_blob, purposes,
                    EXTRACT(EPOCH FROM not_before)::bigint AS nb,
                    EXTRACT(EPOCH FROM expires_at)::bigint AS ex, status
             FROM operational_keys WHERE opkey_id = $1",
        )
        .bind(opkey_id)
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(r) => Ok(Some(Self::map_opkey_row(&r)?)),
            None => Ok(None),
        }
    }

    /// The currently active operational key, if the ceremony has
    /// completed one. At most one row is active at a time by
    /// construction (rotation supersedes the predecessor in the same
    /// transaction that activates the successor — W3+ work; W2 has a
    /// single key).
    pub async fn active_operational_key(&self) -> Result<Option<OperationalKeyRow>, StoreError> {
        let row = sqlx::query(
            "SELECT opkey_id, public_key, root_fingerprint, cert_blob, purposes,
                    EXTRACT(EPOCH FROM not_before)::bigint AS nb,
                    EXTRACT(EPOCH FROM expires_at)::bigint AS ex, status
             FROM operational_keys WHERE status = 'active'
             ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(r) => Ok(Some(Self::map_opkey_row(&r)?)),
            None => Ok(None),
        }
    }

    pub async fn set_operational_key_cert(
        &self,
        opkey_id: &str,
        cert_blob: &str,
        status: &str,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE operational_keys SET cert_blob = $2, status = $3 WHERE opkey_id = $1",
        )
        .bind(opkey_id)
        .bind(cert_blob)
        .bind(status)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// §6.3 key recording: replace a provisional `urn:fabric:pending:*`
    /// id with the principal's real `did:key`, in one transaction —
    /// principals row, legacy surface map, and both registry events
    /// move together or not at all.
    pub async fn record_principal_key(
        &self,
        pending_id: &PrincipalId,
        new_id: &PrincipalId,
        actor: &str,
    ) -> Result<Principal, StoreError> {
        let mut tx = self.pool.begin().await?;
        let updated = sqlx::query(
            "UPDATE principals
             SET principal_id = $2, key_status = 'recorded', key_algorithm = 'ed25519'
             WHERE principal_id = $1 AND key_status = 'key_pending'",
        )
        .bind(pending_id.as_str())
        .bind(new_id.as_str())
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(StoreError::Sql(sqlx::Error::RowNotFound));
        }
        sqlx::query("UPDATE legacy_surface_map SET principal_id = $2 WHERE principal_id = $1")
            .bind(pending_id.as_str())
            .bind(new_id.as_str())
            .execute(&mut *tx)
            .await?;
        // Both events are attributed to the NEW id: registry_events
        // carries an FK to principals, and the old id no longer exists
        // by the time the events land. The from/to pair is in detail.
        for kind in ["key_recorded", "key_pending_cleared"] {
            sqlx::query(
                "INSERT INTO registry_events (principal_id, event_kind, actor, detail)
                 VALUES ($1,$2,$3,$4)",
            )
            .bind(new_id.as_str())
            .bind(kind)
            .bind(actor)
            .bind(serde_json::json!({
                "from": pending_id.as_str(),
                "to": new_id.as_str(),
            }))
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        self.get_principal(new_id)
            .await?
            .ok_or(StoreError::Sql(sqlx::Error::RowNotFound))
    }
}

impl RegistryStore {
    /// The snapshot version counter: the registry event sequence.
    /// Monotonic; verifiers detect a rolled-back view by it (§12).
    pub async fn snapshot_version(&self) -> Result<u64, StoreError> {
        let row = sqlx::query(
            "SELECT COALESCE(MAX(event_id), 0)::bigint AS v FROM registry_events",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(row.get::<i64, _>("v") as u64)
    }
}
