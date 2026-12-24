# State — identity-fabric repo

- **Position:** W1 build (2026-12-25). Skeleton per W1-DESIGN §8:
  Cargo workspace `fabric-core` / `fabric-registry` / `fabric-issuer` /
  `fabric-verify` / `fabric-cli` + `fabricd`; signer trait boundary in
  `fabric-registry::signer` expressing R-4 split custody
  (`UnprovisionedSigner` until the owner certifies an operational key).
- **Realm:** workspace bound for Muse over SSH (host `muse-ssh`);
  probe PASS filed 2026-12-25
  (`evidence/identity-fabric-binding-receipt-2026-12-25-w1.json` in the
  sota-realm-bound programme on the Muse VM). All code in this repo is
  authored through that seam. Note: the sandbox image carries no Rust
  toolchain for the workload user (estate-wide drift, Cosmo and
  agent-substrate identical) — compile/test run on the Texas host in
  this checkout.
- **Keys:** none. No key material exists in this repo or is created by
  any seat. The root key is the owner's, offline.
