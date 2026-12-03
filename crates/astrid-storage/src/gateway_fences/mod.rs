//! Durable gateway compatibility fences shared by retirement and recovery.
mod device_address;
mod epoch;
pub mod fences;
mod principal_key;
mod record;

#[cfg(verus_keep_ghost)]
pub use device_address::device_rejected;
pub use device_address::{
    DEVICE_OWNER_PREFIX, device_address, rejects_device_bearer, rejects_owned_device_bearer,
};
pub use epoch::{Update, decode, encode, update};
pub use principal_key::{PREFIX as PRINCIPAL_PREFIX, owner as principal_owner};
pub use record::{REVOCATION_NAMESPACE, decode_row, scan};

use crate::{KvStore, StorageError, StorageResult};
use astrid_core::{PrincipalId, profile::DeviceKeyId};

/// Live principal epoch view shared by the kernel and its co-located gateway.
pub type PrincipalFences =
    std::sync::Arc<std::sync::RwLock<std::collections::HashMap<PrincipalId, u64>>>;

/// Publish a durable principal epoch into the live view without rolling it back.
///
/// # Errors
/// Refuses publication if the live view is poisoned.
pub fn publish_principal(
    live: &PrincipalFences,
    principal: PrincipalId,
    epoch: u64,
) -> StorageResult<()> {
    let mut live = live
        .write()
        .map_err(|_| StorageError::Internal("principal revocation map poisoned".into()))?;
    fences::publish_one(&mut live, principal, epoch);
    Ok(())
}

/// Live device epochs for both historical fingerprints and owner-scoped keys.
pub type DeviceFences = std::sync::Arc<std::sync::RwLock<std::collections::HashMap<String, u64>>>;

/// Publish the maximum epoch for a device under the selected owner.
///
/// # Errors
/// Refuses publication if the live view is poisoned.
pub fn publish_owned_device(
    live: &DeviceFences,
    principal: &PrincipalId,
    device: &DeviceKeyId<impl AsRef<str>>,
    epoch: u64,
) -> StorageResult<()> {
    let key = device_address(principal.as_str(), device.as_str());
    let mut live = live
        .write()
        .map_err(|_| StorageError::Internal("device revocation map poisoned".into()))?;
    device_address::publish_device_epoch(&mut live, key, epoch);
    Ok(())
}

/// Record the maximum principal revocation epoch durably. The returned value
/// is the epoch now authoritative in storage (which may be newer than the
/// requested event when another writer won the CAS race).
///
/// # Errors
/// Fails when the record cannot be read, decoded, or durably written.
pub async fn record_principal_max(
    store: &dyn KvStore,
    principal: &PrincipalId,
    epoch: u64,
) -> StorageResult<u64> {
    let key = principal_key::encode(principal.as_str());
    record_max(store, &key, epoch, OnCasError::Tombstone).await
}

/// Persist a compatibility fence for a device fingerprint under its exact owner.
///
/// # Errors
/// Fails when the record cannot be read, decoded, or durably written.
pub async fn record_owned_device_max(
    store: &dyn KvStore,
    principal: &PrincipalId,
    device: &DeviceKeyId<impl AsRef<str>>,
    epoch: u64,
) -> StorageResult<u64> {
    let key = device_address(principal.as_str(), device.as_str());
    record_max(store, &key, epoch, OnCasError::Report).await
}

/// Fence a device after a separate authority has already removed it.
///
/// # Errors
/// Reports a failed compare-and-swap even if the maximum-epoch fallback
/// succeeded. A caller must withhold its acknowledgement on that path.
pub async fn record_retired_device_max(
    store: &dyn KvStore,
    principal: &PrincipalId,
    device: &DeviceKeyId<impl AsRef<str>>,
    epoch: u64,
) -> StorageResult<u64> {
    let key = device_address(principal.as_str(), device.as_str());
    record_max(store, &key, epoch, OnCasError::TombstoneAndReport).await
}

/// Preserve an owner-scoped historical fence for a noncanonical but slash-free key.
/// # Errors
/// Refuses an empty or compound key and reports durable write failures.
pub async fn record_legacy_owned_device_max(
    store: &dyn KvStore,
    principal: &PrincipalId,
    key: &str,
    epoch: u64,
) -> StorageResult<u64> {
    if key.is_empty() || key.contains('/') {
        return Err(StorageError::InvalidKey(
            "invalid legacy device key id".into(),
        ));
    }
    let address = format!("device/{principal}/{key}");
    record_max(store, &address, epoch, OnCasError::TombstoneAndReport).await
}

enum OnCasError {
    Report,
    Tombstone,
    TombstoneAndReport,
}

async fn record_max(
    store: &dyn KvStore,
    key: &str,
    epoch: u64,
    on_cas_error: OnCasError,
) -> StorageResult<u64> {
    let record = record::Record::at(key);
    loop {
        let current = record
            .read(|ns, key| store.get(ns, key))
            .await
            .map_err(|error| StorageError::Internal(format!("read revocation {key}: {error}")))?;
        let current_epoch = current
            .as_deref()
            .map(|bytes| {
                epoch::decode(bytes).ok_or_else(|| {
                    StorageError::Serialization(format!(
                        "revocation KV value for {key:?} has {} bytes; expected 8",
                        bytes.len()
                    ))
                })
            })
            .transpose()?;
        let wanted = match epoch::update(current_epoch, epoch) {
            epoch::Update::Keep(existing) => return Ok(existing),
            epoch::Update::Compare(next) => next,
        };
        let result = record
            .replace(current.as_deref(), wanted, |ns, key, expected, bytes| {
                store.compare_and_swap(ns, key, expected, bytes)
            })
            .await;
        match record::complete(wanted, result) {
            record::Completion::Acknowledged(at) => return Ok(at),
            record::Completion::Retry => {},
            record::Completion::Fallback(cas_error) => {
                if matches!(on_cas_error, OnCasError::Report) {
                    return Err(StorageError::Internal(format!(
                        "write revocation {key}: CAS failed: {cas_error}"
                    )));
                }
                // A successful delete must never become reversible merely
                // because the monotonic CAS path is unavailable. Persist an
                // unconditional maximum-epoch tombstone: this intentionally
                // sacrifices alias reuse until operator repair, but it is
                // monotonic under every concurrent writer and survives a
                // restart when this fallback write succeeds. If the fallback
                // write also fails, no durable fence exists; propagate that
                // loss so callers can retain their fail-closed state and
                // avoid claiming restart durability.
                let write = record.tombstone(|ns, key, bytes| store.set(ns, key, bytes));
                let epoch = record::finish_fallback(write.await).map_err(|fallback_error| {
                    StorageError::Internal(format!(
                        "write revocation {key}: CAS failed: {cas_error}; fail-closed tombstone failed: {fallback_error}"
                    ))
                })?;
                if matches!(on_cas_error, OnCasError::TombstoneAndReport) {
                    return Err(StorageError::Internal(format!(
                        "write revocation {key}: CAS failed: {cas_error}; fail-closed tombstone installed"
                    )));
                }
                return Ok(epoch);
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{PrincipalFences, publish_principal};
    use astrid_core::PrincipalId;

    #[test]
    fn delayed_publication_preserves_the_newer_principal_fence() {
        let live = PrincipalFences::default();
        let principal = PrincipalId::new("alice").unwrap();
        publish_principal(&live, principal.clone(), 20).unwrap();
        publish_principal(&live, principal.clone(), 10).unwrap();
        assert_eq!(live.read().unwrap().get(&principal), Some(&20));
    }
}
