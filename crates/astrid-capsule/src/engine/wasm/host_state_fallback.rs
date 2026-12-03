//! Neutral fail-closed KV and secret-store fallbacks for `HostState`.
//! Split out of `host_state.rs` to stay under the 1000-line CI cap; included via `#[path]`.

use super::*;

impl HostState {
    /// Namespace of the neutral, fail-closed KV fallback.
    ///
    /// A real per-principal namespace is `{principal}:capsule:{capsule_id}` and a
    /// [`PrincipalId`](astrid_core::PrincipalId) is restricted to `[a-zA-Z0-9_-]`.
    /// The `.` in `neutral.fail-closed` therefore cannot appear in any real
    /// principal segment, so this namespace can never collide with a principal's
    /// namespace even by construction. Belt-and-braces: the neutral store is also
    /// backed by a *separate* in-memory store (see [`Self::neutral_kv`]), so it is
    /// physically isolated from the persistent backend regardless of namespace.
    pub const NEUTRAL_KV_NAMESPACE: &'static str = "neutral.fail-closed:capsule";

    /// Build the NEUTRAL, physically-isolated KV fallback store.
    ///
    /// Backed by a fresh [`MemoryKvStore`](astrid_storage::MemoryKvStore) — NOT
    /// the shared persistent backend — so a stray read is empty and a stray write
    /// cannot reach any principal's persistent namespace. This is the store a
    /// neutral test/lifecycle context can use without touching persistent state.
    #[must_use]
    pub fn neutral_kv() -> ScopedKvStore {
        ScopedKvStore::new(
            Arc::new(astrid_storage::MemoryKvStore::new()),
            Self::NEUTRAL_KV_NAMESPACE,
        )
        .expect("neutral KV namespace is a valid, non-empty, null-free constant")
    }

    /// Build the NEUTRAL, deny-all secret-store fallback.
    ///
    /// See [`astrid_storage::DenySecretStore`]. Used by neutral test/lifecycle
    /// contexts that have no persistent authority namespace.
    #[must_use]
    pub fn neutral_secret_store() -> Arc<dyn SecretStore> {
        Arc::new(astrid_storage::DenySecretStore::new())
    }
}
