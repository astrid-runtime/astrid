//! Durable ownership of staged environment edits across the two KV owners.

use std::collections::HashSet;

use astrid_core::PrincipalUid;
use astrid_events::kernel_api::EnvStorageScope;
use astrid_storage::{
    KvBatchCondition, KvBatchMutation, KvEntryKey, KvMutationBatch, StorageError,
};
use base64::{Engine as _, prelude::BASE64_STANDARD};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{EnvSnapshot, env_edit};

const INDEX: &str = "system:control:install-env-journal";
const ACTIVE: &str = "active";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    attempt: Uuid,
    owner: PrincipalUid,
    capsule: String,
    #[serde(rename = "committed")]
    activation_receipt: Option<[String; 4]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    release_authorized: Option<bool>,
    agent: bool,
    shared: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ScopeRow {
    attempt: Uuid,
    fields: Vec<Undo>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Undo {
    field: String,
    previous: Option<String>,
    staged: Option<String>,
}

pub(crate) struct Journal {
    intent: Intent,
    encoded: Vec<u8>,
    uncertain: Option<Vec<u8>>,
}

type Result<T> = astrid_storage::StorageResult<T>;

impl Journal {
    /// Persist the index before either owner can publish a staged scope.
    pub(super) async fn begin(
        kv: &dyn astrid_storage::KvStore,
        owner: PrincipalUid,
        capsule: &str,
        agent: bool,
        shared: bool,
        admission: Option<astrid_storage::kv::KvWriteAdmission>,
    ) -> Result<Self> {
        let intent = Intent {
            attempt: Uuid::new_v4(),
            owner,
            capsule: capsule.to_owned(),
            activation_receipt: None,
            release_authorized: Some(false),
            agent,
            shared,
        };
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
        let result = match admission {
            Some(admit) => kv.apply_batch_with_admission(&batch, admit).await?,
            None => Some(kv.apply_batch(&batch).await?),
        }
        .ok_or_else(|| journal_error("install environment intent was not admitted"))?;
        if !result.applied {
            return Err(journal_error(
                "an install environment transaction still requires recovery",
            ));
        }
        Ok(Self {
            intent,
            encoded,
            uncertain: None,
        })
    }

    /// Append the undo row to the same atomic batch as this owner's writes.
    pub(super) fn record_scope(
        &self,
        scope: EnvStorageScope,
        snapshots: &[EnvSnapshot],
        conditions: &mut Vec<KvBatchCondition>,
        mutations: &mut Vec<KvBatchMutation>,
    ) -> Result<()> {
        let row = ScopeRow {
            attempt: self.intent.attempt,
            fields: snapshots
                .iter()
                .map(|snapshot| self.encode_undo(scope, snapshot))
                .collect::<Result<_>>()?,
        };
        let key = self.undo_key(scope)?;
        conditions.push(KvBatchCondition::ValueEquals {
            key: key.clone(),
            expected: None,
        });
        mutations.push(KvBatchMutation::Set {
            key,
            value: encode(&row)?,
        });
        Ok(())
    }

    /// Settle what boot must do before the runtime can publish a live route.
    pub(super) async fn prepare_activation(
        &mut self,
        kv: &dyn astrid_storage::KvStore,
        owner: PrincipalUid,
        capsule: &str,
        publication: astrid_storage::CapsulePublicationIdentity,
    ) -> Result<()> {
        if self.intent.owner != owner || self.intent.capsule != capsule {
            return Err(journal_error(
                "install activation target differs from environment intent",
            ));
        }
        let receipt = encode_publication(publication)?;
        self.write_decision(kv, Some(receipt), false).await
    }

    pub(crate) async fn authorize_release(
        &mut self,
        kv: &dyn astrid_storage::KvStore,
    ) -> Result<()> {
        let receipt = self.intent.activation_receipt.clone().ok_or_else(|| {
            journal_error("cannot authorize a route without its prepared install receipt")
        })?;
        self.write_decision(kv, Some(receipt), true).await
    }

    pub(crate) async fn withdraw_release(
        &mut self,
        kv: &dyn astrid_storage::KvStore,
    ) -> Result<()> {
        self.resolve_uncertain(kv).await?;
        if self.intent.release_authorized != Some(true) {
            return Ok(());
        }
        let receipt = self.intent.activation_receipt.clone().ok_or_else(|| {
            journal_error("cannot withdraw release without its prepared install receipt")
        })?;
        self.write_decision(kv, Some(receipt), false).await
    }

    /// On an activation failure, persist the decision to compensate before
    /// restoring the first value. A crash can then resume that compensation.
    pub(super) async fn rollback(mut self, kv: &dyn astrid_storage::KvStore) -> Result<()> {
        self.resolve_uncertain(kv).await?;
        if self.intent.activation_receipt.is_some()
            && let Err(error) = self.write_decision(kv, None, false).await
            && !self.resolve_uncertain(kv).await?
        {
            return Err(error);
        }
        self.finish(kv).await
    }

    async fn write_decision(
        &mut self,
        kv: &dyn astrid_storage::KvStore,
        decision: Option<[String; 4]>,
        authorized: bool,
    ) -> Result<()> {
        let previous = std::mem::replace(&mut self.intent.activation_receipt, decision);
        let previous_release = self.intent.release_authorized.replace(authorized);
        let next = encode(&self.intent);
        // A failed or ambiguous write must not change the in-memory decision.
        let decision = std::mem::replace(&mut self.intent.activation_receipt, previous);
        self.intent.release_authorized = previous_release;
        let next = next?;
        match kv
            .compare_and_swap(INDEX, ACTIVE, Some(&self.encoded), next.clone())
            .await
        {
            Ok(true) => {
                self.intent.activation_receipt = decision;
                self.intent.release_authorized = Some(authorized);
                self.encoded = next;
                Ok(())
            },
            Ok(false) => Err(journal_error(
                "install environment intent changed before activation decision",
            )),
            Err(error) => {
                self.uncertain = Some(next);
                if self.resolve_uncertain(kv).await? {
                    return Ok(());
                }
                Err(error)
            },
        }
    }

    async fn resolve_uncertain(&mut self, kv: &dyn astrid_storage::KvStore) -> Result<bool> {
        let Some(candidate) = &self.uncertain else {
            return Ok(false);
        };
        let current = kv.get(INDEX, ACTIVE).await?;
        match env_edit::resolve_decision(
            current.as_deref() == Some(self.encoded.as_slice()),
            current.as_deref() == Some(candidate.as_slice()),
        ) {
            env_edit::DecisionReadback::Adopt => {
                self.intent = decode(candidate)?;
                self.encoded.clone_from(candidate);
                self.uncertain = None;
                Ok(true)
            },
            env_edit::DecisionReadback::Previous => {
                self.uncertain = None;
                Ok(false)
            },
            env_edit::DecisionReadback::Refuse => Err(journal_error(
                "install environment decision read-back found unrelated bytes",
            )),
        }
    }

    pub(super) async fn finish(self, kv: &dyn astrid_storage::KvStore) -> Result<()> {
        // A failed decision write may already be durable. A stale journal
        // handle must never act on its old decision in that case.
        if kv.get(INDEX, ACTIVE).await?.as_deref() != Some(self.encoded.as_slice()) {
            return Err(journal_error(
                "install environment decision changed before cleanup",
            ));
        }
        // Resolve site state first even if the principal store is unavailable.
        let scopes = [
            (EnvStorageScope::Shared, self.intent.shared),
            (EnvStorageScope::Agent, self.intent.agent),
        ];
        for (scope, present) in scopes {
            if !present {
                continue;
            }
            let key = self.undo_key(scope)?;
            let Some(encoded) = kv.get(key.namespace(), key.key()).await? else {
                continue;
            };
            let row: ScopeRow = decode(&encoded)?;
            let fields = self.validate_scope(scope, row)?;
            if let env_edit::Recovery::Inspect =
                env_edit::recovery(self.intent.release_authorized == Some(true))
            {
                for (key, previous, staged) in fields {
                    restore_one(kv, key, previous, staged).await?;
                }
            }
            if !kv
                .compare_and_delete(key.namespace(), key.key(), encoded)
                .await?
            {
                return Err(journal_error(
                    "install environment undo row changed during recovery",
                ));
            }
        }
        if !kv.compare_and_delete(INDEX, ACTIVE, self.encoded).await? {
            return Err(journal_error(
                "install environment intent changed during recovery",
            ));
        }
        Ok(())
    }

    fn undo_key(&self, scope: EnvStorageScope) -> Result<KvEntryKey> {
        let namespace = match scope {
            EnvStorageScope::Agent => format!(
                "principal-uid:{}:control:install-env-journal",
                self.intent.owner
            ),
            EnvStorageScope::Shared => INDEX.to_owned(),
        };
        KvEntryKey::new(namespace, self.intent.attempt.to_string())
    }

    fn env_namespace(&self, scope: EnvStorageScope) -> String {
        match scope {
            EnvStorageScope::Agent => astrid_storage::env::principal_capsule_namespace(
                self.intent.owner,
                &self.intent.capsule,
            ),
            EnvStorageScope::Shared => {
                astrid_storage::env::system_secret_namespace(&self.intent.capsule)
            },
        }
    }

    fn encode_undo(&self, scope: EnvStorageScope, snapshot: &EnvSnapshot) -> Result<Undo> {
        if scope != snapshot.scope || snapshot.key.namespace() != self.env_namespace(scope) {
            return Err(journal_error("install environment undo scope mismatch"));
        }
        let field = snapshot
            .key
            .key()
            .strip_prefix(prefix(scope))
            .filter(|field| valid_field(field))
            .ok_or_else(|| journal_error("invalid install environment undo field"))?;
        Ok(Undo {
            field: field.to_owned(),
            previous: snapshot
                .previous
                .as_ref()
                .map(|value| BASE64_STANDARD.encode(value)),
            staged: snapshot
                .staged
                .as_ref()
                .map(|value| BASE64_STANDARD.encode(value)),
        })
    }

    fn validate_scope(&self, scope: EnvStorageScope, row: ScopeRow) -> Result<Vec<Restoration>> {
        if row.attempt != self.intent.attempt {
            return Err(journal_error("install environment undo attempt mismatch"));
        }
        let namespace = self.env_namespace(scope);
        let mut seen = HashSet::new();
        row.fields
            .into_iter()
            .map(|undo| {
                if !valid_field(&undo.field) || !seen.insert(undo.field.clone()) {
                    return Err(journal_error(
                        "invalid or duplicate install environment undo field",
                    ));
                }
                let key = KvEntryKey::new(&namespace, format!("{}{}", prefix(scope), undo.field))?;
                Ok((
                    key,
                    decode_value(undo.previous)?,
                    decode_value(undo.staged)?,
                ))
            })
            .collect()
    }
}

type Restoration = (KvEntryKey, Option<Vec<u8>>, Option<Vec<u8>>);

async fn restore_one(
    kv: &dyn astrid_storage::KvStore,
    key: KvEntryKey,
    previous: Option<Vec<u8>>,
    staged: Option<Vec<u8>>,
) -> Result<()> {
    let observed = kv.get(key.namespace(), key.key()).await?;
    let Some((key, staged, previous)) =
        env_edit::restoration(observed == staged, key, previous, staged)
    else {
        return Ok(());
    };
    let restored = match previous {
        Some(previous) => {
            kv.compare_and_swap(key.namespace(), key.key(), staged.as_deref(), previous)
                .await?
        },
        None => match staged {
            Some(staged) => {
                kv.compare_and_delete(key.namespace(), key.key(), staged)
                    .await?
            },
            None => true,
        },
    };
    if !restored {
        return Err(journal_error(
            "install environment key changed during recovery",
        ));
    }
    Ok(())
}

fn encode_publication(
    publication: astrid_storage::CapsulePublicationIdentity,
) -> Result<[String; 4]> {
    let [
        Some(archive),
        Some(metadata),
        Some(authority),
        Some(installation),
    ] = publication.object_ids()
    else {
        return Err(journal_error("install publication has no marker"));
    };
    Ok([archive, metadata, authority, installation].map(|id| hex::encode(id.as_bytes())))
}

pub(crate) async fn recover(
    kv: &dyn astrid_storage::KvStore,
    store: Option<&astrid_storage::RuntimePrincipalStore>,
) -> Result<()> {
    let Some(encoded) = kv.get(INDEX, ACTIVE).await? else {
        return Ok(());
    };
    let intent: Intent = decode(&encoded)?;
    if (!intent.agent && !intent.shared)
        || intent.attempt.is_nil()
        || astrid_capsule::capsule::CapsuleId::new(&intent.capsule).is_err()
    {
        return Err(journal_error("invalid install environment intent"));
    }
    let matched = if let Some(expected) = &intent.activation_receipt {
        let store = store.ok_or_else(|| journal_error("install publication store unavailable"))?;
        store
            .capsules()
            .get_snapshot(
                &astrid_storage::StateOwner::Principal(intent.owner),
                &intent.capsule,
            )
            .map_err(|error| journal_error(&format!("read install publication: {error}")))?
            .map(|snapshot| encode_publication(snapshot.publication_identity()))
            .transpose()?
            .as_ref()
            == Some(expected)
    } else {
        false
    };
    let action = env_edit::boot_action(
        intent.activation_receipt.is_some(),
        intent.release_authorized,
        matched,
    );
    let journal = Journal {
        intent,
        encoded,
        uncertain: None,
    };
    match action {
        env_edit::BootAction::Refuse => Err(journal_error(
            "install publication changed or its release decision cannot be established",
        )),
        env_edit::BootAction::Compensate => journal.rollback(kv).await,
        env_edit::BootAction::Finish => journal.finish(kv).await,
    }
}

fn prefix(scope: EnvStorageScope) -> &'static str {
    match scope {
        EnvStorageScope::Agent => astrid_storage::env::ENV_KEY_PREFIX,
        EnvStorageScope::Shared => astrid_storage::env::SECRET_KEY_PREFIX,
    }
}

fn valid_field(field: &str) -> bool {
    !field.is_empty() && !field.contains([':', '\0'])
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value)
        .map_err(|_| journal_error("cannot encode install environment journal"))
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes)
        .map_err(|_| journal_error("cannot decode install environment journal"))
}

fn decode_value(value: Option<String>) -> Result<Option<Vec<u8>>> {
    value
        .map(|value| {
            BASE64_STANDARD
                .decode(value)
                .map_err(|_| journal_error("invalid install environment undo value"))
        })
        .transpose()
}

fn journal_error(message: &str) -> StorageError {
    StorageError::Internal(message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use astrid_core::{PrincipalId, dirs::AstridHome};
    use astrid_storage::{
        IdentityStore, KvIdentityStore, KvStore, RuntimePrincipalStore, ScopedKvStore, StateOwner,
    };
    use std::sync::Arc;

    async fn open(home: &AstridHome) -> RuntimePrincipalStore {
        let unlimited = Arc::new(|_: &StateOwner| Ok(None));
        astrid_storage::open_runtime_principal_store(home, unlimited)
            .await
            .unwrap()
    }

    async fn stage(
        journal: &Journal,
        kv: &dyn KvStore,
        scope: EnvStorageScope,
        field: &str,
        staged: &[u8],
    ) -> KvEntryKey {
        let key = KvEntryKey::new(
            journal.env_namespace(scope),
            format!("{}{field}", prefix(scope)),
        )
        .unwrap();
        let snapshot = EnvSnapshot {
            scope,
            key: key.clone(),
            previous: kv.get(key.namespace(), key.key()).await.unwrap(),
            staged: Some(staged.to_vec()),
        };
        let mut conditions = vec![KvBatchCondition::ValueEquals {
            key: key.clone(),
            expected: snapshot.previous.clone(),
        }];
        let mut mutations = vec![KvBatchMutation::Set {
            key: key.clone(),
            value: staged.to_vec(),
        }];
        journal
            .record_scope(scope, &[snapshot], &mut conditions, &mut mutations)
            .unwrap();
        let batch = KvMutationBatch::new(conditions, mutations).unwrap();
        assert!(kv.apply_batch(&batch).await.unwrap().applied);
        key
    }

    #[tokio::test]
    async fn recovery_reopens_both_owners_and_preserves_a_divergent_edit() {
        let scratch = tempfile::tempdir().unwrap();
        let home = AstridHome::from_path(scratch.path());
        home.ensure().unwrap();
        let store = open(&home).await;
        let kv = store.kv();
        let alias = PrincipalId::default();
        KvIdentityStore::with_principal_directory(
            ScopedKvStore::new(Arc::clone(&kv), "system:identity").unwrap(),
            store.principal_directory(),
        )
        .create_principal(alias.clone(), [41; 32])
        .await
        .unwrap();
        let owner = store.principal_directory().uid_for(&alias).unwrap();
        let journal = Journal::begin(kv.as_ref(), owner, "install-fixture", true, true, None)
            .await
            .unwrap();
        let agent = stage(
            &journal,
            kv.as_ref(),
            EnvStorageScope::Agent,
            "URL",
            b"staged text",
        )
        .await;
        let secret = stage(
            &journal,
            kv.as_ref(),
            EnvStorageScope::Shared,
            "TOKEN",
            b"staged secret",
        )
        .await;
        kv.set(secret.namespace(), secret.key(), b"newer secret".to_vec())
            .await
            .unwrap();
        drop(kv);
        drop(store);

        let store = open(&home).await;
        assert_eq!(store.principal_directory().uid_for(&alias).unwrap(), owner);
        let kv = store.kv();
        assert_eq!(
            kv.get(agent.namespace(), agent.key())
                .await
                .unwrap()
                .as_deref(),
            Some(b"staged text".as_slice())
        );
        recover(kv.as_ref(), Some(&store)).await.unwrap();
        recover(kv.as_ref(), Some(&store)).await.unwrap();
        assert_eq!(kv.get(agent.namespace(), agent.key()).await.unwrap(), None);
        assert_eq!(
            kv.get(secret.namespace(), secret.key())
                .await
                .unwrap()
                .as_deref(),
            Some(b"newer secret".as_slice())
        );
        assert_eq!(kv.get(INDEX, ACTIVE).await.unwrap(), None);
        for scope in [EnvStorageScope::Agent, EnvStorageScope::Shared] {
            let undo = journal.undo_key(scope).unwrap();
            assert_eq!(kv.get(undo.namespace(), undo.key()).await.unwrap(), None);
        }
    }
    #[tokio::test]
    async fn prepared_recovery_requires_the_exact_publication_across_reopen() {
        let scratch = tempfile::tempdir().unwrap();
        let home = AstridHome::from_path(scratch.path());
        home.ensure().unwrap();
        let store = open(&home).await;
        let kv = store.kv();
        let alias = PrincipalId::default();
        KvIdentityStore::with_principal_directory(
            ScopedKvStore::new(Arc::clone(&kv), "system:identity").unwrap(),
            store.principal_directory(),
        )
        .create_principal(alias.clone(), [45; 32])
        .await
        .unwrap();
        let owner = store.principal_directory().uid_for(&alias).unwrap();
        let id = "install-fixture";
        let mut journal = Journal::begin(kv.as_ref(), owner, id, true, false, None)
            .await
            .unwrap();
        let key = stage(
            &journal,
            kv.as_ref(),
            EnvStorageScope::Agent,
            "URL",
            b"staged",
        )
        .await;

        let registry = store.capsules();
        let package = astrid_storage::CapsulePackage::new(vec![1], vec![2], vec![3]);
        let publication = registry
            .install_publication(
                &StateOwner::Principal(owner),
                id,
                &package,
                astrid_storage::CapsuleInstallExpectation::Absent,
            )
            .unwrap();
        assert!(
            journal
                .prepare_activation(kv.as_ref(), owner, "other-capsule", publication)
                .await
                .is_err()
        );
        journal
            .prepare_activation(kv.as_ref(), owner, id, publication)
            .await
            .unwrap();
        journal.authorize_release(kv.as_ref()).await.unwrap();
        drop(registry);
        drop(kv);
        drop(store);

        let store = open(&home).await;
        let kv = store.kv();
        assert!(recover(kv.as_ref(), None).await.is_err());
        assert!(kv.get(INDEX, ACTIVE).await.unwrap().is_some());
        recover(kv.as_ref(), Some(&store)).await.unwrap();
        assert_eq!(
            kv.get(key.namespace(), key.key()).await.unwrap().as_deref(),
            Some(b"staged".as_slice()),
        );
        assert_eq!(kv.get(INDEX, ACTIVE).await.unwrap(), None);

        let registry = store.capsules();
        let mut retry = Journal::begin(kv.as_ref(), owner, id, true, false, None)
            .await
            .unwrap();
        retry
            .prepare_activation(kv.as_ref(), owner, id, publication)
            .await
            .unwrap();
        retry.authorize_release(kv.as_ref()).await.unwrap();
        assert!(
            registry
                .remove_checked(
                    &StateOwner::Principal(owner),
                    id,
                    astrid_storage::CapsuleInstallExpectation::Publication(publication),
                )
                .unwrap()
        );
        let replacement = registry
            .install_publication(
                &StateOwner::Principal(owner),
                id,
                &package,
                astrid_storage::CapsuleInstallExpectation::Absent,
            )
            .unwrap();
        assert_ne!(replacement, publication);
        assert!(matches!(recover(kv.as_ref(), Some(&store)).await,
            Err(error) if error.to_string().contains("publication changed")));
        assert!(kv.get(INDEX, ACTIVE).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn failed_activation_settles_compensation_before_restoring_values() {
        let kv = astrid_storage::MemoryKvStore::new();
        let owner = PrincipalUid::from_bytes([43; 32]);
        let mut journal = Journal::begin(&kv, owner, "install-fixture", true, false, None)
            .await
            .unwrap();
        let key = stage(&journal, &kv, EnvStorageScope::Agent, "URL", b"staged").await;
        journal
            .write_decision(&kv, Some(std::array::from_fn(|_| "a".repeat(64))), false)
            .await
            .unwrap();
        journal.rollback(&kv).await.unwrap();
        assert_eq!(kv.get(key.namespace(), key.key()).await.unwrap(), None);
        assert_eq!(kv.get(INDEX, ACTIVE).await.unwrap(), None);
    }
    #[tokio::test]
    async fn stale_handle_cannot_restore_after_the_prepared_decision_reaches_storage() {
        let kv = astrid_storage::MemoryKvStore::new();
        let owner = PrincipalUid::from_bytes([47; 32]);
        let journal = Journal::begin(&kv, owner, "install-fixture", true, false, None)
            .await
            .unwrap();
        let key = stage(&journal, &kv, EnvStorageScope::Agent, "URL", b"staged").await;

        let mut durable = Journal {
            intent: decode(&journal.encoded).unwrap(),
            encoded: journal.encoded.clone(),
            uncertain: None,
        };
        durable
            .write_decision(&kv, Some(std::array::from_fn(|_| "a".repeat(64))), false)
            .await
            .unwrap();
        assert!(journal.rollback(&kv).await.is_err());
        assert_eq!(
            kv.get(key.namespace(), key.key()).await.unwrap().as_deref(),
            Some(b"staged".as_slice()),
        );
        assert_eq!(kv.get(INDEX, ACTIVE).await.unwrap(), Some(durable.encoded));
    }
    #[tokio::test]
    async fn abandoned_activation_resets_its_ambiguously_persisted_receipt() {
        let kv = astrid_storage::MemoryKvStore::new();
        let owner = PrincipalUid::from_bytes([49; 32]);
        let mut journal = Journal::begin(&kv, owner, "install-fixture", true, false, None)
            .await
            .unwrap();
        let key = stage(&journal, &kv, EnvStorageScope::Agent, "URL", b"staged").await;

        // Simulate a CAS that reached storage but whose outcome and first
        // read-back were lost to the activation task.
        let mut durable: Intent = decode(&journal.encoded).unwrap();
        durable.activation_receipt = Some(std::array::from_fn(|_| "a".repeat(64)));
        let encoded = encode(&durable).unwrap();
        assert!(
            kv.compare_and_swap(INDEX, ACTIVE, Some(&journal.encoded), encoded.clone())
                .await
                .unwrap()
        );
        journal.uncertain = Some(encoded);
        journal.rollback(&kv).await.unwrap();
        recover(&kv, None).await.unwrap();
        assert_eq!(kv.get(key.namespace(), key.key()).await.unwrap(), None);
        assert_eq!(kv.get(INDEX, ACTIVE).await.unwrap(), None);
    }
    const PREPARE_ONLY_HOME: &str = "ASTRID_TEST_PREPARE_ONLY_INSTALL_HOME";
    const PREPARE_ONLY_WITHDRAW: &str = "ASTRID_TEST_WITHDRAW_INSTALL_RELEASE";
    const PREPARED_EXIT: i32 = 77;

    #[tokio::test]
    #[ignore = "subprocess fixture for restart after prepare-only install"]
    async fn exit_after_preparing_install_environment() {
        let home = AstridHome::from_path(std::env::var_os(PREPARE_ONLY_HOME).unwrap());
        home.ensure().unwrap();
        let store = open(&home).await;
        let kv = store.kv();
        let alias = PrincipalId::default();
        KvIdentityStore::with_principal_directory(
            ScopedKvStore::new(Arc::clone(&kv), "system:identity").unwrap(),
            store.principal_directory(),
        )
        .create_principal(alias.clone(), [51; 32])
        .await
        .unwrap();
        let owner = store.principal_directory().uid_for(&alias).unwrap();
        let capsule = "install-fixture";
        let mut journal = Journal::begin(kv.as_ref(), owner, capsule, true, false, None)
            .await
            .unwrap();
        stage(
            &journal,
            kv.as_ref(),
            EnvStorageScope::Agent,
            "URL",
            b"staged",
        )
        .await;
        let publication = store
            .capsules()
            .install_publication(
                &StateOwner::Principal(owner),
                capsule,
                &astrid_storage::CapsulePackage::new(vec![1], vec![2], vec![3]),
                astrid_storage::CapsuleInstallExpectation::Absent,
            )
            .unwrap();
        journal
            .prepare_activation(kv.as_ref(), owner, capsule, publication)
            .await
            .unwrap();
        if std::env::var_os(PREPARE_ONLY_WITHDRAW).as_deref() == Some(std::ffi::OsStr::new("1")) {
            journal.authorize_release(kv.as_ref()).await.unwrap();
            journal.withdraw_release(kv.as_ref()).await.unwrap();
        }
        std::process::exit(PREPARED_EXIT);
    }

    #[tokio::test]
    async fn abrupt_exit_after_prepare_compensates_before_startup() {
        assert_interrupted_release_is_compensated(false).await;
    }

    #[tokio::test]
    async fn abrupt_exit_after_withdrawing_release_compensates_before_startup() {
        assert_interrupted_release_is_compensated(true).await;
    }

    async fn assert_interrupted_release_is_compensated(withdraw: bool) {
        let scratch = tempfile::tempdir().unwrap();
        let (_, module) = module_path!().split_once("::").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                &format!("{module}::exit_after_preparing_install_environment"),
            ])
            .env(PREPARE_ONLY_HOME, scratch.path())
            .env(PREPARE_ONLY_WITHDRAW, if withdraw { "1" } else { "0" })
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(PREPARED_EXIT), "{output:?}");

        let home = AstridHome::from_path(scratch.path());
        let store = open(&home).await;
        let kv = store.kv();
        let owner = store
            .principal_directory()
            .uid_for(&PrincipalId::default())
            .unwrap();
        let namespace = astrid_storage::env::principal_capsule_namespace(owner, "install-fixture");
        let key = format!("{}URL", prefix(EnvStorageScope::Agent));
        assert_eq!(
            kv.get(&namespace, &key).await.unwrap().as_deref(),
            Some(b"staged".as_slice())
        );
        recover(kv.as_ref(), Some(&store)).await.unwrap();
        assert_eq!(kv.get(&namespace, &key).await.unwrap(), None);
        assert_eq!(kv.get(INDEX, ACTIVE).await.unwrap(), None);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn failed_release_decision_keeps_the_candidate_out_of_the_live_registry() {
        use super::super::{activate_installed_capsule, tests::install_without_activation};
        let scratch = tempfile::tempdir().unwrap();
        let kernel = crate::test_kernel_with_home(AstridHome::from_path(scratch.path())).await;
        crate::kernel_router::admin::seed_operator(&kernel).await;
        crate::kernel_router::install_env_activation_tests::write_runtime_signing_key(&kernel);
        let source = scratch.path().join("src");
        std::fs::create_dir_all(&source).unwrap();
        let principal = PrincipalId::default();
        let uid = kernel.principal_directory.uid_for(&principal).unwrap();
        let output =
            install_without_activation(&kernel, &principal, &source, "refused-release").await;
        let id = output.capsule_id.as_str();
        let mut journal = Journal::begin(kernel.kv.as_ref(), uid, id, true, false, None)
            .await
            .unwrap();
        journal
            .prepare_activation(kernel.kv.as_ref(), uid, id, output.publication.unwrap())
            .await
            .unwrap();
        assert!(kernel.kv.delete(INDEX, ACTIVE).await.unwrap());
        let journal = tokio::sync::Mutex::new(journal);
        let error =
            activate_installed_capsule(&kernel, &principal, uid, &output, None, Some(&journal))
                .await
                .unwrap_err();
        assert!(
            error.contains("intent changed before activation decision"),
            "{error}"
        );
        assert!(
            kernel
                .capsules
                .read()
                .await
                .get_for(&principal, &output.capsule_id)
                .is_none()
        );
    }
    #[tokio::test]
    async fn release_withdrawal_retries_from_a_still_authorized_intent() {
        let kv = astrid_storage::MemoryKvStore::new();
        let owner = PrincipalUid::from_bytes([57; 32]);
        let mut journal = Journal::begin(&kv, owner, "install-fixture", true, false, None)
            .await
            .unwrap();
        assert!(journal.withdraw_release(&kv).await.is_ok());
        journal
            .write_decision(&kv, Some(std::array::from_fn(|_| "a".repeat(64))), true)
            .await
            .unwrap();
        let authorized = journal.encoded.clone();
        kv.set(INDEX, ACTIVE, b"conflicting stored decision".to_vec())
            .await
            .unwrap();
        assert!(journal.withdraw_release(&kv).await.is_err());
        kv.set(INDEX, ACTIVE, authorized).await.unwrap();
        journal.withdraw_release(&kv).await.unwrap();
        journal.withdraw_release(&kv).await.unwrap();
        let stored: Intent = decode(&kv.get(INDEX, ACTIVE).await.unwrap().unwrap()).unwrap();
        assert_eq!(stored.release_authorized, Some(false));
        assert!(stored.activation_receipt.is_some());
    }
}
