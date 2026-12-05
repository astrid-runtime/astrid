//! Recover an inherited package and its environment against the durable profile.
use astrid_core::{
    PrincipalUid,
    dirs::AstridHome,
    profile::{PrincipalProfile, ProfileError},
};
use astrid_storage::{
    KvBatchCondition, KvBatchMutation, KvEntryKey, KvMutationBatch, KvStore, PrincipalDirectory,
    RuntimePrincipalStore, StateOwner, StorageError, StorageResult,
    env::{env_key, principal_capsule_namespace},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

mod decision;
use decision::Recovery;

const INDEX: &str = "system:control:install-env-journal";
const ACTIVE: &str = "profile-inheritance-active";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    attempt: Uuid,
    owner: PrincipalUid,
    capsules: Vec<String>,
    before: PrincipalProfile,
    after: PrincipalProfile,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CopiedField {
    capsule: String,
    field: String,
    value_digest: [u8; 32],
}

pub(super) struct InheritanceJournal {
    intent: Intent,
    encoded: Vec<u8>,
}

impl InheritanceJournal {
    pub(super) async fn begin(
        kv: &dyn KvStore,
        owner: PrincipalUid,
        capsules: Vec<String>,
        before: PrincipalProfile,
        after: PrincipalProfile,
    ) -> StorageResult<Self> {
        let intent = Intent {
            attempt: Uuid::new_v4(),
            owner,
            capsules,
            before,
            after,
        };
        validate(&intent)?;
        let encoded = encode(&intent)?;
        let key = KvEntryKey::new(INDEX, ACTIVE)?;
        let batch = KvMutationBatch::new(
            [KvBatchCondition::ValueEquals {
                key: key.clone(),
                expected: None,
            }],
            [KvBatchMutation::Set {
                key,
                value: encoded.clone(),
            }],
        )?;
        if !kv.apply_batch(&batch).await?.applied {
            return Err(journal_error(
                "an inherited package still requires recovery",
            ));
        }
        Ok(Self { intent, encoded })
    }

    pub(super) const fn attempt(&self) -> Uuid {
        self.intent.attempt
    }

    pub(super) fn owner(&self) -> PrincipalUid {
        self.intent.owner
    }

    pub(super) fn capsules(&self) -> &[String] {
        &self.intent.capsules
    }

    /// Add the recovery row to the same owner-root batch as the inserted bytes.
    pub(super) fn record_field(
        &self,
        capsule: &str,
        field: &str,
        value: &[u8],
    ) -> StorageResult<(KvBatchCondition, KvBatchMutation)> {
        let record = CopiedField {
            capsule: capsule.to_owned(),
            field: field.to_owned(),
            value_digest: *blake3::hash(value).as_bytes(),
        };
        let key = self.undo_address(&record)?;
        Ok((
            KvBatchCondition::ValueEquals {
                key: key.clone(),
                expected: None,
            },
            KvBatchMutation::Set {
                key,
                value: encode(&record)?,
            },
        ))
    }

    fn namespace(&self) -> String {
        format!(
            "principal-uid:{}:control:install-env-journal",
            self.intent.owner
        )
    }

    fn prefix(&self) -> String {
        format!("profile-inheritance/{}/", self.intent.attempt)
    }

    fn undo_address(&self, record: &CopiedField) -> StorageResult<KvEntryKey> {
        if !self.intent.capsules.contains(&record.capsule)
            || record.field.is_empty()
            || record.field.contains([':', '\0'])
        {
            return Err(journal_error("invalid inherited environment record"));
        }
        KvEntryKey::new(
            self.namespace(),
            format!(
                "{}{}/{}",
                self.prefix(),
                record.capsule,
                hex::encode(&record.field)
            ),
        )
    }

    /// Reconcile against the profile on disk. An ambiguous save error does not
    /// authorize rollback based on the handler's in-memory result.
    pub(super) async fn finish(
        self,
        kv: &dyn KvStore,
        store: &RuntimePrincipalStore,
        directory: &PrincipalDirectory,
        home: &AstridHome,
    ) -> StorageResult<()> {
        if kv.get(INDEX, ACTIVE).await?.as_deref() != Some(self.encoded.as_slice()) {
            return Err(journal_error("inheritance intent changed before recovery"));
        }
        let observed = directory
            .with_live_uid_binding(self.intent.owner, |principal| {
                Ok(PrincipalProfile::load_required(home, principal))
            })
            .map_err(|error| journal_error(&error.to_string()))?;
        let observed = match observed {
            Some(Ok(profile)) => Some(profile),
            None => None,
            Some(Err(ProfileError::Io(err))) if err.kind() == std::io::ErrorKind::NotFound => None,
            Some(Err(error)) => return Err(journal_error(&error.to_string())),
        };
        let recovery = decision::select(
            observed.is_some(),
            observed.as_ref() == Some(&self.intent.before),
            observed.as_ref() == Some(&self.intent.after),
        );
        if recovery == Recovery::Refuse {
            return Err(journal_error(
                "inherited package profile changed before recovery",
            ));
        }
        let owner = StateOwner::Principal(self.intent.owner);
        for capsule in &self.intent.capsules {
            store
                .capsules()
                .reconcile_install_attempt(
                    &owner,
                    capsule,
                    self.intent.attempt,
                    recovery == Recovery::Keep,
                )
                .map_err(|error| journal_error(&error.to_string()))?;
        }
        for key in kv
            .list_keys_with_prefix(&self.namespace(), &self.prefix())
            .await?
        {
            self.finish_field(kv, key, recovery).await?;
        }
        if !kv.compare_and_delete(INDEX, ACTIVE, self.encoded).await? {
            return Err(journal_error("inheritance intent changed during recovery"));
        }
        Ok(())
    }

    async fn finish_field(
        &self,
        kv: &dyn KvStore,
        key: String,
        recovery: Recovery,
    ) -> StorageResult<()> {
        let namespace = self.namespace();
        let Some(encoded) = kv.get(&namespace, &key).await? else {
            return Err(journal_error("inherited environment record disappeared"));
        };
        let record: CopiedField = decode(&encoded)?;
        let address = self.undo_address(&record)?;
        if address.key() != key {
            return Err(journal_error(
                "inheritance undo record differs from its address",
            ));
        }
        let mut conditions = vec![KvBatchCondition::ValueEquals {
            key: address.clone(),
            expected: Some(encoded),
        }];
        let mut mutations = vec![KvBatchMutation::Delete { key: address }];
        if recovery == Recovery::Undo {
            let field = KvEntryKey::new(
                principal_capsule_namespace(self.intent.owner, &record.capsule),
                env_key(&record.field),
            )?;
            let current = kv.get(field.namespace(), field.key()).await?;
            let matches = current
                .as_ref()
                .is_some_and(|value| blake3::hash(value).as_bytes() == &record.value_digest);
            if let Some((key, value)) = decision::undo_value(field, current, matches) {
                conditions.push(KvBatchCondition::ValueEquals {
                    key: key.clone(),
                    expected: Some(value),
                });
                mutations.push(KvBatchMutation::Delete { key });
            }
        }
        if !kv
            .apply_batch(&KvMutationBatch::new(conditions, mutations)?)
            .await?
            .applied
        {
            return Err(journal_error(
                "inherited environment changed during recovery",
            ));
        }
        Ok(())
    }
}

pub(crate) async fn recover(
    kv: &dyn KvStore,
    store: Option<&RuntimePrincipalStore>,
    directory: &PrincipalDirectory,
    home: &AstridHome,
) -> StorageResult<()> {
    let Some(encoded) = kv.get(INDEX, ACTIVE).await? else {
        return Ok(());
    };
    let store = store.ok_or_else(|| journal_error("inheritance package store is unavailable"))?;
    let intent = decode(&encoded)?;
    validate(&intent)?;
    InheritanceJournal { intent, encoded }
        .finish(kv, store, directory, home)
        .await
}

fn validate(intent: &Intent) -> StorageResult<()> {
    if intent.attempt.get_version() != Some(uuid::Version::Random)
        || intent.attempt.get_variant() != uuid::Variant::RFC4122
        || intent.before == intent.after
        || intent.capsules.is_empty()
    {
        return Err(journal_error("invalid inherited package intent"));
    }
    let mut unique = std::collections::HashSet::new();
    for capsule in &intent.capsules {
        if !unique.insert(capsule)
            || astrid_capsule::capsule::CapsuleId::new(capsule).is_err()
            || !intent.after.capsules.contains(capsule)
        {
            return Err(journal_error("invalid capsule in inheritance intent"));
        }
    }
    intent
        .before
        .validate()
        .and_then(|()| intent.after.validate())
        .map_err(|error| journal_error(&error.to_string()))
}

fn encode(value: &impl Serialize) -> StorageResult<Vec<u8>> {
    serde_json::to_vec(value).map_err(|error| journal_error(&error.to_string()))
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> StorageResult<T> {
    serde_json::from_slice(bytes).map_err(|error| journal_error(&error.to_string()))
}

fn journal_error(message: &str) -> StorageError {
    StorageError::Internal(message.to_owned())
}

#[cfg(test)]
mod tests;
