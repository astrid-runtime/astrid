//! Persist a consumed pairing's profile update until durable publication.

use astrid_capabilities::CapabilityStore;
use astrid_capsule::profile_cache::{PairProfilePublication, PrincipalProfileCache};
use astrid_core::PrincipalUid;
use astrid_core::dirs::AstridHome;
use astrid_core::profile::{DeviceKeyId, PrincipalProfile};
use astrid_storage::{
    KvBatchCondition, KvBatchMutation, KvEntryKey, PrincipalDirectory, StorageError, StorageResult,
};
use serde::{Deserialize, Serialize};

use super::reservation_plan::{self, ACTIVATION_PREFIX, JournalRemoval};
use super::{
    DurablePairToken, DurablePairTokenStore, MAX_RECORDS, SYSTEM_KV_NAMESPACE, TokenHash, now_epoch,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PairActivation {
    token: DurablePairToken,
    device_key: String,
    previous: PrincipalProfile,
    updated: PrincipalProfile,
}

impl PairActivation {
    pub(crate) fn new(
        token: DurablePairToken,
        device_key: String,
        previous: PrincipalProfile,
        updated: PrincipalProfile,
    ) -> Self {
        Self {
            token,
            device_key,
            previous,
            updated,
        }
    }

    fn hash(&self) -> StorageResult<TokenHash> {
        TokenHash::parse(&self.token.token_hash)
    }

    fn encode(&self) -> StorageResult<Vec<u8>> {
        serde_json::to_vec(self).map_err(|error| StorageError::Serialization(error.to_string()))
    }

    fn decode(bytes: &[u8]) -> StorageResult<Self> {
        let activation: Self = serde_json::from_slice(bytes)
            .map_err(|error| StorageError::Serialization(error.to_string()))?;
        DurablePairTokenStore::validate_record(&activation.token)?;
        activation
            .previous
            .validate()
            .map_err(|error| profile_error(&error))?;
        activation
            .updated
            .validate()
            .map_err(|error| profile_error(&error))?;
        DeviceKeyId::new(activation.device_key.as_str()).map_err(StorageError::Serialization)?;
        if activation
            .updated
            .auth
            .device_by_key_id(&activation.device_key)
            .is_none()
        {
            return Err(StorageError::Serialization(
                "pair activation has no matching device".into(),
            ));
        }
        Ok(activation)
    }
}

/// A journal row observed while authorizing cancellation of an unpublished device.
pub(crate) struct PendingPairCancellation {
    owner: PrincipalUid,
    device_key: String,
    removal: JournalRemoval<Vec<u8>>,
}

impl std::fmt::Debug for PendingPairCancellation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PendingPairCancellation")
            .field("owner", &self.owner)
            .field("device_key", &self.device_key)
            .finish_non_exhaustive()
    }
}

impl PendingPairCancellation {
    pub(crate) fn matches(&self, owner: PrincipalUid, key: &str) -> bool {
        self.owner == owner && self.device_key == key
    }
}

impl DurablePairTokenStore {
    pub(crate) async fn commit_activation(
        &self,
        profiles: &PrincipalProfileCache,
        activation: &PairActivation,
    ) -> StorageResult<bool> {
        let _publication = profiles.lock_pair_publication().await;
        if activation.token.expires_at_epoch <= now_epoch() {
            return Ok(false);
        }
        let hash = activation.hash()?;
        let plan = reservation_plan::activate(
            hash.as_str(),
            Self::encode(&activation.token)?,
            activation.encode()?,
        );
        let reservation = KvEntryKey::new(SYSTEM_KV_NAMESPACE, plan.reservation)?;
        let activation = KvEntryKey::new(SYSTEM_KV_NAMESPACE, plan.journal)?;
        self.apply(
            vec![
                KvBatchCondition::ValueEquals {
                    key: reservation.clone(),
                    expected: Some(plan.expected),
                },
                KvBatchCondition::ValueEquals {
                    key: activation.clone(),
                    expected: None,
                },
            ],
            vec![
                KvBatchMutation::Delete { key: reservation },
                KvBatchMutation::Set {
                    key: activation,
                    value: plan.payload,
                },
            ],
        )
        .await
    }

    pub(crate) async fn finish_activation(
        &self,
        activation: &PairActivation,
        directory: &PrincipalDirectory,
        profiles: &PrincipalProfileCache,
        capabilities: &CapabilityStore,
    ) -> StorageResult<astrid_core::PrincipalId> {
        let hash = activation.hash()?;
        let removal = reservation_plan::retire(hash.as_str(), activation.encode()?);
        self.publish_record(removal, activation, directory, profiles, capabilities)
            .await?
            .ok_or_else(|| {
                StorageError::Internal("pair activation lost current profile authority".into())
            })
    }

    pub(crate) async fn recover_activations(
        &self,
        directory: &PrincipalDirectory,
        profiles: &PrincipalProfileCache,
        capabilities: &CapabilityStore,
    ) -> StorageResult<()> {
        for key in self.activation_keys().await? {
            let Some((activation, removal)) = self.observe_activation(&key).await? else {
                continue;
            };
            if self
                .publish_record(removal, &activation, directory, profiles, capabilities)
                .await?
                .is_none()
            {
                tracing::warn!(%key, "pair activation still awaits matching owner and profile");
            }
        }
        Ok(())
    }

    /// Retire only journals whose exact device is already published.
    pub(crate) async fn reconcile_before_revocation(
        &self,
        _publication: &PairProfilePublication<'_>,
        uid: PrincipalUid,
        key: &str,
        directory: &PrincipalDirectory,
        home: &AstridHome,
    ) -> StorageResult<()> {
        for journal_key in self.activation_keys().await? {
            let Some((activation, removal)) = self.observe_activation(&journal_key).await? else {
                continue;
            };
            if activation.token.principal_uid != uid || activation.device_key != key {
                continue;
            }
            let confirmed = directory
                .with_live_uid_binding(uid, |principal| {
                    Ok(
                        PrincipalProfile::load_required(home, principal).map(|current| {
                            let expected = activation.updated.auth.device_by_key_id(key);
                            expected.is_some() && current.auth.device_by_key_id(key) == expected
                        }),
                    )
                })
                .map_err(|error| StorageError::Internal(error.to_string()))?;
            if confirmed
                .transpose()
                .map_err(|error| profile_error(&error))?
                != Some(true)
            {
                return Err(StorageError::Internal(
                    "pair activation device does not match the published registration".into(),
                ));
            }
            if !self.remove_activation(removal).await? {
                return Err(StorageError::Internal(
                    "pair activation changed before revocation".into(),
                ));
            }
        }
        Ok(())
    }

    pub(crate) async fn capture_unpublished_activation(
        &self,
        uid: PrincipalUid,
        key: &str,
    ) -> StorageResult<Option<PendingPairCancellation>> {
        let mut selected = None;
        for journal_key in self.activation_keys().await? {
            let Some((activation, removal)) = self.observe_activation(&journal_key).await? else {
                continue;
            };
            if activation.token.principal_uid == uid && activation.device_key == key {
                if selected.is_some() {
                    return Err(StorageError::Internal(
                        "multiple pending activations for device".into(),
                    ));
                }
                selected = Some(PendingPairCancellation {
                    owner: uid,
                    device_key: activation.device_key,
                    removal,
                });
            }
        }
        Ok(selected)
    }

    pub(crate) async fn cancel_unpublished_activation(
        &self,
        _publication: &PairProfilePublication<'_>,
        target: &PendingPairCancellation,
    ) -> StorageResult<bool> {
        // A distinct activation for this device may have been committed
        // after admission. Resolve the unique row again under the gate
        // used for commits, then condition deletion on its exact bytes.
        let Some(current) = self
            .capture_unpublished_activation(target.owner, &target.device_key)
            .await?
        else {
            return Ok(false);
        };
        if current.removal.journal != target.removal.journal
            || current.removal.expected != target.removal.expected
        {
            return Ok(false);
        }
        self.remove_activation(current.removal).await
    }

    async fn activation_keys(&self) -> StorageResult<Vec<String>> {
        let mut keys = self
            .backend
            .list_keys_with_prefix(SYSTEM_KV_NAMESPACE, ACTIVATION_PREFIX)
            .await?;
        if keys.len() > MAX_RECORDS {
            return Err(StorageError::Internal(
                "too many pending pair activations".into(),
            ));
        }
        keys.sort_unstable();
        Ok(keys)
    }

    async fn observe_activation(
        &self,
        key: &str,
    ) -> StorageResult<Option<(PairActivation, JournalRemoval<Vec<u8>>)>> {
        let Some(bytes) = self.backend.get(SYSTEM_KV_NAMESPACE, key).await? else {
            return Ok(None);
        };
        let activation = PairActivation::decode(&bytes)?;
        let removal = reservation_plan::retire(activation.hash()?.as_str(), bytes);
        if key != removal.journal {
            return Err(StorageError::Serialization(
                "pair activation does not match its key".into(),
            ));
        }
        Ok(Some((activation, removal)))
    }

    async fn publish_record(
        &self,
        removal: JournalRemoval<Vec<u8>>,
        activation: &PairActivation,
        directory: &PrincipalDirectory,
        profiles: &PrincipalProfileCache,
        capabilities: &CapabilityStore,
    ) -> StorageResult<Option<astrid_core::PrincipalId>> {
        let publication = profiles.lock_pair_publication().await;
        if self
            .backend
            .get(SYSTEM_KV_NAMESPACE, &removal.journal)
            .await?
            .as_deref()
            != Some(removal.expected.as_slice())
        {
            return Err(StorageError::Internal(
                "pair activation is not the committed record".into(),
            ));
        }
        let selected = directory
            .with_live_uid_binding(activation.token.principal_uid, |principal| {
                let Some(_retirement) = capabilities.try_hold_unfenced_principal(principal) else {
                    return Ok(Ok(None));
                };
                Ok(publication
                    .publish_pair_activation(principal, &activation.previous, &activation.updated)
                    .map(|published| published.then(|| principal.clone())))
            })
            .map_err(|error| StorageError::Internal(error.to_string()))?;
        let Some(principal) = selected
            .transpose()
            .map_err(|error| profile_error(&error))?
            .flatten()
        else {
            return Ok(None);
        };
        if !self.remove_activation(removal).await? {
            return Err(StorageError::Internal(
                "pair activation changed before retirement".into(),
            ));
        }
        Ok(Some(principal))
    }

    async fn remove_activation(&self, removal: JournalRemoval<Vec<u8>>) -> StorageResult<bool> {
        let key = KvEntryKey::new(SYSTEM_KV_NAMESPACE, removal.journal)?;
        self.apply(
            vec![KvBatchCondition::ValueEquals {
                key: key.clone(),
                expected: Some(removal.expected),
            }],
            vec![KvBatchMutation::Delete { key }],
        )
        .await
    }
}

fn profile_error(error: &astrid_core::profile::ProfileError) -> StorageError {
    StorageError::Internal(format!("pair profile publication failed: {error}"))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use astrid_core::dirs::AstridHome;
    use astrid_core::profile::{AuthMethod, DeviceKey, DeviceScope};
    use astrid_core::{PrincipalId, PrincipalUid};
    use astrid_storage::{StateOwner, open_runtime_kv};

    use super::*;

    #[tokio::test]
    async fn recovery_finishes_committed_profile_with_or_without_a_prior_file_write() {
        for already_written in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let home = AstridHome::from_path(dir.path());
            let unlimited = |_: &StateOwner| Ok(None);
            let volume = open_runtime_kv(&home, Arc::new(unlimited)).await.unwrap();
            let directory = PrincipalDirectory::default();
            let capabilities = CapabilityStore::default();
            let profiles = PrincipalProfileCache::with_home(home.clone());
            let alias = PrincipalId::new("activation-owner").unwrap();
            let uid = PrincipalUid::from_bytes([67; 32]);
            directory.register(alias.clone(), uid).unwrap();
            let previous = PrincipalProfile::default();
            previous.save(&home, &alias).unwrap();
            let mut updated = previous.clone();
            updated.auth.methods.push(AuthMethod::Keypair);
            let device = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
            let key = device.key_id.clone();
            updated.add_device(device);
            let record = DurablePairToken {
                token_hash: crate::pair_token::hash_token("pair activation recovery"),
                principal_uid: uid,
                expires_at_epoch: now_epoch().saturating_add(300),
                issued_at_epoch: now_epoch(),
                label: None,
                scope: DeviceScope::Full,
            };
            let activation = PairActivation::new(record, key, previous.clone(), updated.clone());
            let store = DurablePairTokenStore::new(volume.clone()).unwrap();
            assert_commit_stages_without_profile(
                &store,
                &activation,
                &directory,
                &profiles,
                &capabilities,
                &home,
                &alias,
            )
            .await;

            if already_written {
                assert!(
                    profiles
                        .lock_pair_publication()
                        .await
                        .publish_pair_activation(&alias, &previous, &updated)
                        .unwrap()
                );
            }
            drop(store);
            volume.close().await.unwrap();
            drop(volume);

            let volume = open_runtime_kv(&home, Arc::new(unlimited)).await.unwrap();
            let store = DurablePairTokenStore::new(volume.clone()).unwrap();
            if !already_written {
                assert_recovery_defers_conflicting_profile(
                    &store,
                    &directory,
                    &profiles,
                    &capabilities,
                    &home,
                    &alias,
                    &previous,
                )
                .await;
            }
            assert_recovered(
                &store,
                &directory,
                &profiles,
                &capabilities,
                &home,
                &alias,
                &updated,
            )
            .await;
            drop(store);
            volume.close().await.unwrap();
        }
    }
    async fn assert_commit_stages_without_profile(
        store: &DurablePairTokenStore,
        activation: &PairActivation,
        directory: &PrincipalDirectory,
        profiles: &PrincipalProfileCache,
        capabilities: &CapabilityStore,
        home: &AstridHome,
        alias: &PrincipalId,
    ) {
        assert!(!store.commit_activation(profiles, activation).await.unwrap());
        assert!(
            store
                .finish_activation(activation, directory, profiles, capabilities)
                .await
                .is_err()
        );
        assert_eq!(
            PrincipalProfile::load_required(home, alias).unwrap(),
            activation.previous
        );
        assert!(store.issue(&activation.token).await.unwrap());
        assert!(store.reserve_if_unchanged(&activation.token).await.unwrap());
        assert!(store.commit_activation(profiles, activation).await.unwrap());
        assert!(
            store
                .redeemable(&activation.token.token_hash)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            PrincipalProfile::load_required(home, alias).unwrap(),
            activation.previous
        );
    }

    async fn assert_recovered(
        store: &DurablePairTokenStore,
        directory: &PrincipalDirectory,
        profiles: &PrincipalProfileCache,
        capabilities: &CapabilityStore,
        home: &AstridHome,
        alias: &PrincipalId,
        updated: &PrincipalProfile,
    ) {
        store
            .recover_activations(directory, profiles, capabilities)
            .await
            .unwrap();
        assert_eq!(
            PrincipalProfile::load_required(home, alias).unwrap(),
            *updated
        );
        assert_eq!(
            store
                .backend
                .list_keys_with_prefix(SYSTEM_KV_NAMESPACE, ACTIVATION_PREFIX)
                .await
                .unwrap()
                .len(),
            0
        );
    }

    async fn assert_recovery_defers_conflicting_profile(
        store: &DurablePairTokenStore,
        directory: &PrincipalDirectory,
        profiles: &PrincipalProfileCache,
        capabilities: &CapabilityStore,
        home: &AstridHome,
        alias: &PrincipalId,
        previous: &PrincipalProfile,
    ) {
        capabilities.begin_principal_retirement(alias.clone()).await;
        store
            .recover_activations(directory, profiles, capabilities)
            .await
            .unwrap();
        assert_eq!(
            PrincipalProfile::load_required(home, alias).unwrap(),
            *previous
        );
        assert_eq!(
            store
                .backend
                .list_keys_with_prefix(SYSTEM_KV_NAMESPACE, ACTIVATION_PREFIX)
                .await
                .unwrap()
                .len(),
            1
        );
        capabilities.finish_principal_retirement(alias).await;
        let mut changed = previous.clone();
        changed.enabled = false;
        changed.save(home, alias).unwrap();
        store
            .recover_activations(directory, profiles, capabilities)
            .await
            .unwrap();
        assert_eq!(
            PrincipalProfile::load_required(home, alias).unwrap(),
            changed
        );
        assert_eq!(
            store
                .backend
                .list_keys_with_prefix(SYSTEM_KV_NAMESPACE, ACTIVATION_PREFIX)
                .await
                .unwrap()
                .len(),
            1
        );
        previous.save(home, alias).unwrap();
    }
}
