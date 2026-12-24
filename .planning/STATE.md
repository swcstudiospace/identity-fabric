# State — identity-fabric repo

- **Position:** W1 DONE (2026-12-25). Registry live; census reconciled
  1:1. Next: W2 — issuer minting + verification middleware on Substrate
  MCP (corpus + omp first citizens), gated on the Rooms corpus-surface
  PR landing in agent-substrate.
- **W1 landed:** Cargo workspace skeleton (fabric-core / -registry /
  -issuer / -verify / -cli + fabricd); signer trait boundary in
  `fabric-registry::signer` expressing R-4 split custody
  (`UnprovisionedSigner` until the owner certifies an operational key —
  the root key is offline and the owner's; no code path here can hold
  it). `identity_fabric` database on the Texas estate Postgres with the
  §6 schema applied; 42 principals seeded from the W1 census, all
  `key_pending` under `urn:fabric:pending:<surface>` (the real
  `did:key` replaces each at its W2 cutover). Build receipts:
  cargo build exit 0, cargo test 11 passed exit 0, clippy exit 0 —
  full receipts in the programme record on the Muse VM
  (`~/workspace/programmes/identity-capability-fabric/receipts/`).
- **Realm:** workspace bound for Muse over SSH (host `muse-ssh`);
  probe PASS filed 2026-12-25
  (`evidence/identity-fabric-binding-receipt-2026-12-25-w1.json` in the
  sota-realm-bound programme on the Muse VM). All code in this repo is
  authored through that seam. Note: the sandbox image carries no Rust
  toolchain for the workload user (estate-wide drift, Cosmo and
  agent-substrate identical) — compile/test run on the Texas host in
  this checkout. Realm git push is broker-denied for muse-ssh; pushes
  ride the host's gh credential path until the Realm lane enables it.
- **Keys:** none. No key material exists in this repo or is created by
  any seat. The root key is the owner's, offline.
