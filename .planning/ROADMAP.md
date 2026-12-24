# Identity & Capability Fabric — Roadmap (repo-local)

Programme record (full): `~/workspace/programmes/identity-capability-fabric/`
on the Muse VM — `.planning/` there carries ROADMAP/STATE and the W1
phase record (`phases/w1-principal-registry/W1-DESIGN.md`, whose §6/§7/§8
are the FINAL schema, census method and skeleton plan this repo builds).

- [ ] **W1 — Principal registry & identity census.** This repo's
  skeleton, the §6 registry schema live in the `identity_fabric`
  database, principals seeded from the §7 census. No runtime behaviour
  changes anywhere.
- [ ] **W2 — Issuer + verification middleware** live on Substrate MCP
  (corpus + omp first citizens, dual-accept → enforce → retire).
- [ ] **W3 — All Substrate surfaces migrated**; legacy bearers retired,
  proven by refusal sweeps.
- [ ] **W4 — Hot revocation & expiry** (revocation store migration
  lands here), drills.
- [ ] **W5 — SI-to-SI delegation** (attenuated chains, max depth 3).
- [ ] **W6 — Tenant issuance** (Northcairn).
- [ ] **W7 — Wanda bounded-spend capabilities.**
- [ ] **W8 — Close-out & hardening** (rotation + compromise drills,
  runbook).

Rulings: R-1 issuer home = this standalone service (owner, 2026-12-25);
R-2 token format = Biscuit v6 / spec v3.3 (main seat, 2026-12-25);
R-4 key custody = split — offline root held by the owner, operational
keys on Texas (owner, 2026-12-25). No seat creates root key material.
