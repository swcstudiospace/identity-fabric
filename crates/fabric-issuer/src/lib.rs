//! fabric-issuer — the issuer service logic (plan §4.2).
//!
//! The issuer is the only component that signs root credentials. W1
//! lands the registry-admin surface only: principal registration and
//! snapshot production. **Minting lands in W2** — there is deliberately
//! no mint method in this crate yet, and no key material of any kind is
//! generated, held or accepted here. Registration records a principal's
//! PUBLIC half (or marks it `key_pending`); private keys are generated
//! by each principal's own runtime, never by the issuer (plan §4.2).

use fabric_registry::signer::SnapshotSigner;
use fabric_registry::snapshot::{produce_snapshot, SignedSnapshot, SnapshotError};
use fabric_registry::store::{NewPrincipal, StoreError};
use fabric_registry::RegistryStore;
use fabric_core::Principal;

pub struct IssuerService {
    store: RegistryStore,
    signer: Box<dyn SnapshotSigner>,
}

impl IssuerService {
    pub fn new(store: RegistryStore, signer: Box<dyn SnapshotSigner>) -> Self {
        IssuerService { store, signer }
    }

    pub fn store(&self) -> &RegistryStore {
        &self.store
    }

    pub fn signer_id(&self) -> &str {
        self.signer.signer_id()
    }

    /// Register a principal (W1 registry-admin surface). Records public
    /// metadata only; a principal whose runtime cannot yet hold a
    /// keypair is registered `key_pending` under its provisional
    /// `urn:fabric:pending:<surface>` id (W1-DESIGN §6).
    pub async fn register_principal(
        &self,
        p: &NewPrincipal,
        actor: &str,
    ) -> Result<Principal, StoreError> {
        self.store.register_principal(p, actor).await
    }

    /// Produce the current revocation snapshot. Until the owner
    /// certifies an operational key (R-4), the signer is unprovisioned
    /// and the snapshot is served unsigned and labelled as such.
    pub async fn revocation_snapshot(&self) -> Result<SignedSnapshot, SnapshotError> {
        produce_snapshot(&self.store, self.signer.as_ref()).await
    }
}
