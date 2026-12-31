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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    tracks_package: bool,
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
        tracks_package: bool,
    ) -> Result<Self> {
        let intent = Intent {
            attempt: Uuid::new_v4(),
            owner,
            capsule: capsule.to_owned(),
            activation_receipt: None,
            release_authorized: Some(false),
            tracks_package,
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

    pub(super) const fn package_attempt(&self) -> Option<Uuid> {
        if self.intent.tracks_package {
            Some(self.intent.attempt)
        } else {
            None
        }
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
    pub(super) async fn rollback(
        mut self,
        kv: &dyn astrid_storage::KvStore,
        store: Option<&astrid_storage::RuntimePrincipalStore>,
    ) -> Result<()> {
        self.resolve_uncertain(kv).await?;
        if self.intent.activation_receipt.is_some()
            && let Err(error) = self.write_decision(kv, None, false).await
            && !self.resolve_uncertain(kv).await?
        {
            return Err(error);
        }
        self.finish_with_store(kv, store).await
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

    pub(super) async fn finish_with_store(
        self,
        kv: &dyn astrid_storage::KvStore,
        store: Option<&astrid_storage::RuntimePrincipalStore>,
    ) -> Result<()> {
        if let Some(attempt) = self.package_attempt() {
            self.check_unchanged(kv).await?;
            let store = store
                .cloned()
                .ok_or_else(|| journal_error("install publication store unavailable"))?;
            let owner = astrid_storage::StateOwner::Principal(self.intent.owner);
            let id = self.intent.capsule.clone();
            let released = self.intent.release_authorized == Some(true);
            tokio::task::spawn_blocking(move || {
                store
                    .capsules()
                    .reconcile_install_attempt(&owner, &id, attempt, released)
            })
            .await
            .map_err(|error| journal_error(&format!("install package recovery worker: {error}")))?
            .map_err(|error| journal_error(&format!("recover install package: {error}")))?;
        }
        self.finish(kv).await
    }

    async fn check_unchanged(&self, kv: &dyn astrid_storage::KvStore) -> Result<()> {
        if kv.get(INDEX, ACTIVE).await?.as_deref() != Some(self.encoded.as_slice()) {
            return Err(journal_error(
                "install environment decision changed before cleanup",
            ));
        }
        Ok(())
    }

    pub(super) async fn finish(self, kv: &dyn astrid_storage::KvStore) -> Result<()> {
        // A failed decision write may already be durable. A stale journal
        // handle must never act on its old decision in that case.
        self.check_unchanged(kv).await?;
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
    if (!intent.tracks_package && !intent.agent && !intent.shared)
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
        env_edit::BootAction::Compensate => journal.rollback(kv, store).await,
        env_edit::BootAction::Finish => journal.finish_with_store(kv, store).await,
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
mod tests;
