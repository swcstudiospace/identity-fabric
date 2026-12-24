//! fabric-registry — the principal registry store and the signing
//! boundary.
//!
//! The registry holds public keys and metadata only (plan §4.1). The
//! store is Postgres (dedicated `identity_fabric` database on the Texas
//! estate Postgres/Timescale); the schema is W1-DESIGN §6 FINAL, applied
//! from `migrations/`.
//!
//! The revocation store (per-credential ids, snapshot versioning) is
//! deliberately NOT here yet: it lands at the W4 gate as a named future
//! migration. W1 fixes the snapshot *shape* (fabric-core) and the
//! signer *boundary* (`signer` module).

pub mod signer;
pub mod snapshot;
pub mod store;

pub use signer::{
    OperationalKeyCert, OperationalKeySigner, SignatureEnvelope, SignerError, SnapshotSigner,
    UnprovisionedSigner,
};
pub use store::{LegacySurface, NewPrincipal, RegistryStore, StoreError};
