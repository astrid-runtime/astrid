//! Persist a consumed pairing's profile update until durable publication.

use astrid_capabilities::CapabilityStore;
use astrid_capsule::profile_cache::PrincipalProfileCache;
use astrid_core::PrincipalUid;
use astrid_core::profile::{DeviceKeyId, PrincipalProfile};
use astrid_storage::{
    KvBatchCondition, KvBatchMutation, KvEntryKey, PrincipalDirectory, StorageError, StorageResult,
};
use serde::{Deserialize, Serialize};

use super::reservation_plan::{self, ACTIVATION_PREFIX};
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

impl DurablePairTokenStore {
    pub(crate) async fn commit_activation(
        &self,
        activation: &PairActivation,
    ) -> StorageResult<bool> {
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
        let key = reservation_plan::activation_key(hash.as_str());
        let bytes = activation.encode()?;
        self.publish_record(&key, bytes, activation, directory, profiles, capabilities)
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
        self.reconcile_activations(None, directory, profiles, capabilities)
            .await?;
        Ok(())
    }

    /// Publish and retire matching journal records before the device can be removed.
    pub(crate) async fn reconcile_before_revocation(
        &self,
        uid: PrincipalUid,
        key: &str,
        directory: &PrincipalDirectory,
        profiles: &PrincipalProfileCache,
        capabilities: &CapabilityStore,
    ) -> StorageResult<()> {
        if self
            .reconcile_activations(Some((uid, key)), directory, profiles, capabilities)
            .await?
        {
            return Err(StorageError::Internal(
                "pair activation must be settled before revocation".into(),
            ));
        }
        Ok(())
    }

    async fn reconcile_activations(
        &self,
        target: Option<(PrincipalUid, &str)>,
        directory: &PrincipalDirectory,
        profiles: &PrincipalProfileCache,
        capabilities: &CapabilityStore,
    ) -> StorageResult<bool> {
        let mut deferred = false;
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
        for key in keys {
            let Some(bytes) = self.backend.get(SYSTEM_KV_NAMESPACE, &key).await? else {
                continue;
            };
            let activation = PairActivation::decode(&bytes)?;
            if key != reservation_plan::activation_key(activation.hash()?.as_str()) {
                return Err(StorageError::Serialization(
                    "pair activation does not match its key".into(),
                ));
            }
            if target.is_some_and(|(uid, key)| {
                uid != activation.token.principal_uid || key != activation.device_key
            }) {
                continue;
            }
            if self
                .publish_record(&key, bytes, &activation, directory, profiles, capabilities)
                .await?
                .is_none()
            {
                deferred = true;
                tracing::warn!(%key, "pair activation still awaits matching owner and profile");
            }
        }
        Ok(deferred)
    }

    async fn publish_record(
        &self,
        key: &str,
        bytes: Vec<u8>,
        activation: &PairActivation,
        directory: &PrincipalDirectory,
        profiles: &PrincipalProfileCache,
        capabilities: &CapabilityStore,
    ) -> StorageResult<Option<astrid_core::PrincipalId>> {
        if self.backend.get(SYSTEM_KV_NAMESPACE, key).await?.as_deref() != Some(bytes.as_slice()) {
            return Err(StorageError::Internal(
                "pair activation is not the committed record".into(),
            ));
        }
        let selected = directory
            .with_live_uid_binding(activation.token.principal_uid, |principal| {
                let Some(_retirement) = capabilities.try_hold_unfenced_principal(principal) else {
                    return Ok(Ok(None));
                };
                Ok(profiles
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
        let key = KvEntryKey::new(SYSTEM_KV_NAMESPACE, key)?;
        if !self
            .apply(
                vec![KvBatchCondition::ValueEquals {
                    key: key.clone(),
                    expected: Some(bytes),
                }],
                vec![KvBatchMutation::Delete { key }],
            )
            .await?
        {
            return Err(StorageError::Internal(
                "pair activation changed before retirement".into(),
            ));
        }
        Ok(Some(principal))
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
            let activation = PairActivation::new(
                record.clone(),
                key.clone(),
                previous.clone(),
                updated.clone(),
            );
            let store = DurablePairTokenStore::new(volume.clone()).unwrap();
            assert!(!store.commit_activation(&activation).await.unwrap());
            assert!(
                store
                    .finish_activation(&activation, &directory, &profiles, &capabilities)
                    .await
                    .is_err()
            );
            assert_eq!(
                PrincipalProfile::load_required(&home, &alias).unwrap(),
                previous
            );
            assert!(store.issue(&record).await.unwrap());
            assert!(store.reserve_if_unchanged(&record).await.unwrap());
            assert!(store.commit_activation(&activation).await.unwrap());
            assert!(
                store
                    .redeemable(&record.token_hash)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                PrincipalProfile::load_required(&home, &alias).unwrap(),
                previous
            );

            if already_written {
                assert!(
                    profiles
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
            store
                .recover_activations(&directory, &profiles, &capabilities)
                .await
                .unwrap();
            assert_eq!(
                PrincipalProfile::load_required(&home, &alias).unwrap(),
                updated
            );
            assert!(
                store
                    .redeemable(&record.token_hash)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                volume
                    .list_keys_with_prefix(SYSTEM_KV_NAMESPACE, ACTIVATION_PREFIX)
                    .await
                    .unwrap()
                    .is_empty()
            );
            drop(store);
            volume.close().await.unwrap();
        }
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
