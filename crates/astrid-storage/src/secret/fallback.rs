use std::fmt;

use super::{KeychainSecretStore, KvSecretStore, SecretStore, SecretStoreError};

/// Composite secret store that probes the OS keychain at creation time and
/// commits to a single backend for the lifetime of the store.
///
/// This avoids split-brain: if the keychain is unavailable at construction,
/// all operations go to KV. If available, all go to keychain. No per-operation
/// fallback that could scatter secrets across both backends.
#[non_exhaustive]
pub struct FallbackSecretStore {
    keychain: KeychainSecretStore,
    kv: KvSecretStore,
    use_keychain: bool,
}

impl fmt::Debug for FallbackSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FallbackSecretStore")
            .field("keychain", &self.keychain)
            .field("kv", &self.kv)
            .field("use_keychain", &self.use_keychain)
            .finish_non_exhaustive()
    }
}

impl FallbackSecretStore {
    /// Create a new fallback secret store.
    ///
    /// Probes the keychain with a dummy `exists()` call. If that succeeds,
    /// all future operations go to the keychain. If it fails with
    /// `NoAccess`, all operations go to KV and a warning is logged once.
    pub fn new(keychain: KeychainSecretStore, kv: KvSecretStore) -> Self {
        let use_keychain = match keychain.exists("__probe") {
            Ok(_) | Err(SecretStoreError::Invalid(_)) => true,
            Err(SecretStoreError::NoAccess(reason)) => {
                tracing::warn!(
                    %reason,
                    "OS keychain unavailable at startup, using KV secret storage"
                );
                false
            },
            Err(SecretStoreError::Internal(reason)) => {
                tracing::warn!(
                    %reason,
                    "OS keychain probe failed, using KV secret storage"
                );
                false
            },
        };
        Self {
            keychain,
            kv,
            use_keychain,
        }
    }

    /// Whether this store is using the OS keychain backend.
    #[must_use]
    pub fn is_using_keychain(&self) -> bool {
        self.use_keychain
    }

    /// Force the KV backend regardless of keychain availability.
    /// Used in tests to exercise the degradation path.
    #[cfg(test)]
    pub(crate) fn new_kv_only(keychain: KeychainSecretStore, kv: KvSecretStore) -> Self {
        Self {
            keychain,
            kv,
            use_keychain: false,
        }
    }
}

impl SecretStore for FallbackSecretStore {
    fn set(&self, key: &str, value: &str) -> Result<(), SecretStoreError> {
        if self.use_keychain {
            self.keychain.set(key, value)
        } else {
            self.kv.set(key, value)
        }
    }

    fn exists(&self, key: &str) -> Result<bool, SecretStoreError> {
        if self.use_keychain {
            self.keychain.exists(key)
        } else {
            self.kv.exists(key)
        }
    }

    fn get(&self, key: &str) -> Result<Option<String>, SecretStoreError> {
        if self.use_keychain {
            self.keychain.get(key)
        } else {
            self.kv.get(key)
        }
    }

    fn delete(&self, key: &str) -> Result<bool, SecretStoreError> {
        if self.use_keychain {
            self.keychain.delete(key)
        } else {
            self.kv.delete(key)
        }
    }
}
