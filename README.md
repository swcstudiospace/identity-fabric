# Identity & Capability Fabric

Agent-native identity and capability credentials for the estate's Super
Intelligences, their services, and external tenants — replacing static
bearer tokens in env files.

A small standalone Rust service on Texas (owner ruling R-1, 2026-12-25):
principal registry + issuer + revocation snapshot endpoint. Token format:
**Biscuit** (spec v3.3, `biscuit-auth` v6), with UCAN's delegation /
invocation discipline adopted in usage (ruling R-2).

## Operating posture

- **Boring, fail-closed, names/counts only.** The registry holds public
  keys and metadata only — nothing in it worth stealing.
- **Attenuation only.** A delegate never holds more than its delegator
  held; a widening chain is invalid, enforced by the verifier.
- **No credential value at rest** in files, logs, transcripts or this
  repo. A credential that appears in a record is treated as compromised
  and revoked on sight.
- **Split key custody (owner ruling R-4, 2026-12-25).** The root key is
  **offline and held by the owner personally**. Short-lived operational
  signing keys live on Texas, certified by the root. No code in this
  repo can hold root key material: the root appears only as a public
  fingerprint and as the issuer of certifications over operational keys.
  Until the owner certifies the first operational key, the service runs
  with an unprovisioned signer that refuses to sign — fail-closed, and
  labelled as such in every snapshot it serves.

## Layout

- `crates/fabric-core` — types only: principal ids (`did:key`), kinds,
  statuses, scope ceilings (with the restate-or-diminish subset law),
  revocation snapshot shape. Declares the `biscuit-auth` v6 dependency.
- `crates/fabric-registry` — the registry store (Postgres), the §6
  migrations, and the **signer trait boundary** (`signer` module) that
  expresses the split custody above.
- `crates/fabric-issuer` — issuer service logic. W1: registry-admin
  surface only. Minting lands in W2.
- `crates/fabric-verify` — consumer verification library. W1: ceiling
  checks; full Biscuit chain verification lands in W2.
- `crates/fabric-cli` — operator CLI: `register`, `list`, `status`,
  `census-import`. Output is names, fingerprints and counts only.
- `bins/fabricd` — the service binary (loopback + tailnet HTTP):
  `GET /health`, `GET /v1/registry`, `GET /v1/revocation-snapshot`.
- `migrations/` — the registry schema.
- `deploy/` — the systemd unit sketch.

## Waves

W1 registry + census (this build) · W2 issuer + verification middleware
live on Substrate MCP (corpus + omp first) · W3 all surfaces migrated,
legacy bearers retired · W4 hot revocation + expiry drills · W5 SI-to-SI
delegation · W6 tenant issuance · W7 Wanda bounded-spend capabilities ·
W8 close-out, rotation + compromise drills, runbook.
