-- Identity & Capability Fabric — registry schema (W1-DESIGN §6, FINAL).
-- The registry holds public keys and metadata only. No credential values,
-- no hashes of credential values, ever.
--
-- Revocation store is deliberately NOT in this migration: per-credential
-- revocation ids, snapshot versioning and signing land at the W4 gate as
-- a named future migration.

CREATE TABLE IF NOT EXISTS principals (
  principal_id              TEXT PRIMARY KEY,
  kind                      TEXT NOT NULL CHECK (kind IN ('si','service','tenant','seat')),
  display_name              TEXT NOT NULL,
  owner_principal_id        TEXT REFERENCES principals(principal_id),
  status                    TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','retired')),
  key_algorithm             TEXT,
  key_status                TEXT NOT NULL DEFAULT 'recorded' CHECK (key_status IN ('recorded','key_pending')),
  max_credential_lifetime_s INTEGER NOT NULL,
  scope_ceiling             JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
  retired_at                TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS legacy_surface_map (
  surface_name  TEXT PRIMARY KEY,
  principal_id  TEXT NOT NULL REFERENCES principals(principal_id),
  was_operator  BOOLEAN NOT NULL DEFAULT FALSE,
  census_note   TEXT
);

CREATE TABLE IF NOT EXISTS registry_events (
  event_id     BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  principal_id TEXT REFERENCES principals(principal_id),
  event_kind   TEXT NOT NULL CHECK (event_kind IN
                 ('registered','status_changed','policy_changed','key_recorded','key_pending_cleared')),
  actor        TEXT NOT NULL,
  detail       JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS registry_events_principal_idx
  ON registry_events (principal_id, event_id);
