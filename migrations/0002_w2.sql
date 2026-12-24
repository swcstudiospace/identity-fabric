-- Identity Fabric registry — W2 migration (W2-DESIGN §12).
--
-- Adds: the fabric_meta key/value table (root pin + fabric-wide
-- settings), the operational_keys table (the operational key's public
-- record: public key, root fingerprint, certification blob, purposes,
-- validity window, status), and the W2 event kinds on
-- registry_events. A build-level completion recorded in W2-BUILD.md:
-- the opkey status set includes 'pending_cert' — the row must exist
-- before the owner certifies the key at the ceremony (S5), because
-- `fabric-cli opkey generate` writes it and `opkey certify` completes
-- it.
--
-- Public data only throughout: public keys, fingerprints, signature
-- blobs over public payloads. No private key material ever enters this
-- schema (R-4 split custody).

CREATE TABLE IF NOT EXISTS fabric_meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS operational_keys (
  opkey_id         TEXT PRIMARY KEY,  -- fingerprint (SHA-256 hex of the public key)
  public_key       TEXT NOT NULL,     -- base64 raw ed25519 public key
  root_fingerprint TEXT NOT NULL,     -- fingerprint of the certifying root
  cert_blob        TEXT NOT NULL DEFAULT '',  -- base64 root signature over the §5 payload; '' until certified
  purposes         JSONB NOT NULL,
  not_before       TIMESTAMPTZ NOT NULL,
  expires_at       TIMESTAMPTZ NOT NULL,
  status           TEXT NOT NULL DEFAULT 'pending_cert'
                   CHECK (status IN ('pending_cert','active','superseded','revoked')),
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE registry_events DROP CONSTRAINT IF EXISTS registry_events_event_kind_check;
ALTER TABLE registry_events ADD CONSTRAINT registry_events_event_kind_check
  CHECK (event_kind IN (
    'registered','status_changed','policy_changed','key_recorded','key_pending_cleared',
    'opkey_generated','opkey_certified','credential_minted','mode_changed'
  ));
