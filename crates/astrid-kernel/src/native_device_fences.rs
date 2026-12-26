//! Exact native device retirements that survive an interrupted profile update.
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use astrid_core::{PrincipalUid, profile::DeviceKeyId};
use astrid_events::ipc::DeviceStamp;
use astrid_storage::{KvStore, StorageError, StorageResult};
use uuid::Uuid;

mod address;

type Registrations = HashMap<PrincipalUid, HashMap<String, HashSet<Option<Uuid>>>>;

#[derive(Clone, Default)]
pub(super) struct NativeDeviceFences(Arc<RwLock<Registrations>>);

impl NativeDeviceFences {
    pub(super) async fn recover(store: &dyn KvStore) -> StorageResult<Self> {
        let fences = Self::default();
        let recovered = fences.clone();
        let visit: astrid_storage::kv::KvEntryVisitor = Box::new(move |namespace, key, value| {
            let (owner, fingerprint, generation) = decode(namespace, key, value)?;
            let mut registrations = recovered.0.write().map_err(|_| unavailable())?;
            insert(&mut registrations, owner, fingerprint, generation);
            Ok(())
        });
        address::scan(visit, |namespace, visit| {
            store.visit_namespace(namespace, visit)
        })
        .await?;
        Ok(fences)
    }

    pub(super) fn publish(
        &self,
        owner: PrincipalUid,
        fingerprint: &DeviceKeyId,
        generation: Option<Uuid>,
    ) -> StorageResult<PublishedFence> {
        let generation_text = generation.map(|id| id.to_string());
        let key = address::key(
            &owner.to_string(),
            fingerprint.as_str(),
            generation_text.as_deref(),
        );
        let mut registrations = self.0.write().map_err(|_| unavailable())?;
        insert(&mut registrations, owner, fingerprint.as_str(), generation);
        Ok(PublishedFence { key })
    }

    /// Hold the exact device generation until a protected reply is queued.
    pub(super) fn try_hold_unfenced(
        &self,
        owner: PrincipalUid,
        stamp: DeviceStamp<'_>,
    ) -> Option<impl Sized + use<'_>> {
        let fingerprint = stamp.fingerprint?;
        let registrations = self.0.try_read().ok()?;
        let retired = registration_retired(
            &registrations,
            &owner,
            Some(fingerprint),
            stamp.registration,
        );
        address::release_pair(false, retired, || registrations)
    }

    pub(super) fn with_unfenced(
        &self,
        owner: PrincipalUid,
        stamp: DeviceStamp<'_>,
        operation: &mut dyn FnMut(),
    ) {
        self.with_unfenced_pair(owner, DeviceStamp::default(), stamp, operation);
    }

    pub(super) fn with_unfenced_pair(
        &self,
        owner: PrincipalUid,
        caller: DeviceStamp<'_>,
        responder: DeviceStamp<'_>,
        operation: &mut dyn FnMut(),
    ) {
        let Ok(registrations) = self.0.try_read() else {
            tracing::warn!("native device fence read guard unavailable");
            return;
        };
        let Some(responder_key) = responder.fingerprint else {
            return;
        };
        let caller_retired = registration_retired(
            &registrations,
            &owner,
            caller.fingerprint,
            caller.registration,
        );
        let responder_retired = registration_retired(
            &registrations,
            &owner,
            Some(responder_key),
            responder.registration,
        );
        if address::release_under_view(&registrations, caller_retired, responder_retired, |_| {
            operation();
        })
        .is_none()
        {
            tracing::warn!(
                caller_retired,
                responder_retired,
                "native device fence refused poll"
            );
        }
    }
}

/// The durable address of the same fence already installed in memory.
#[must_use = "a live fence must be persisted before removal"]
pub(super) struct PublishedFence {
    key: String,
}

impl PublishedFence {
    pub(super) async fn persist(self, store: &dyn KvStore) -> StorageResult<()> {
        address::persist(&self.key, |namespace, key, value| {
            store.set(namespace, key, value)
        })
        .await
    }
}

fn registration_retired(
    registrations: &Registrations,
    owner: &PrincipalUid,
    fingerprint: Option<&str>,
    generation: Option<Uuid>,
) -> bool {
    address::registration_retired(
        registrations,
        owner,
        fingerprint,
        generation,
        |view, owner, key, generation| {
            view.get(owner)
                .and_then(|keys| keys.get(key))
                .is_some_and(|generations| generations.contains(&generation))
        },
    )
}

fn insert(
    registrations: &mut Registrations,
    owner: PrincipalUid,
    fingerprint: &str,
    generation: Option<Uuid>,
) {
    registrations
        .entry(owner)
        .or_default()
        .entry(fingerprint.to_owned())
        .or_default()
        .insert(generation);
}

fn unavailable() -> StorageError {
    StorageError::Internal("native device retirement view is poisoned".into())
}

fn decode<'a>(
    namespace: &str,
    key: &'a str,
    value: &[u8],
) -> StorageResult<(PrincipalUid, &'a str, Option<Uuid>)> {
    let malformed =
        || StorageError::Serialization(format!("invalid native device retirement row {key:?}"));
    if !address::valid_marker(namespace, value) {
        return Err(malformed());
    }
    let mut parts = key.split('/');
    let (Some(owner), Some(fingerprint), Some(generation), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(malformed());
    };
    let owner = owner.parse::<PrincipalUid>().map_err(|_| malformed())?;
    DeviceKeyId::new(fingerprint).map_err(|_| malformed())?;
    let generation = if generation == address::LEGACY {
        None
    } else {
        Some(generation.parse::<Uuid>().map_err(|_| malformed())?)
    };
    let canonical = generation.map(|id| id.to_string());
    if address::key(&owner.to_string(), fingerprint, canonical.as_deref()) != key {
        return Err(malformed());
    }
    Ok((owner, fingerprint, generation))
}

#[cfg(test)]
mod tests;
