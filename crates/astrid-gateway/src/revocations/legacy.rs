//! Legacy global device fences at `device/{key_id}`.
//!
//! Owner-scoped revokes must not call these functions. They exist so a
//! successful revoke that cannot name one owner keeps the admission behavior
//! from before owner scoping: every principal is fenced.

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::sync::RwLock;

use astrid_storage::KvStore;

/// Record the maximum global device revocation epoch.
///
/// The durable key is `device/{key_id}`. A successful CAS, or a successful
/// maximum-epoch fallback write after a CAS error, leaves a fence that startup
/// hydration restores for every principal. The function still returns an error
/// after any CAS error so the caller withholds success, even when the fallback
/// tombstone succeeded. If both writes fail, there is no durable fence.
pub async fn record_device_max(
    store: &dyn KvStore,
    key_id: &str,
    epoch: u64,
) -> anyhow::Result<u64> {
    if key_id.is_empty() || key_id.contains('/') {
        anyhow::bail!("invalid device revocation key id");
    }
    let key = format!("{}{key_id}", super::DEVICE_PREFIX);
    loop {
        let current = store
            .get(super::REVOCATION_NAMESPACE, &key)
            .await
            .map_err(|error| anyhow::anyhow!("read device revocation {key_id}: {error}"))?;
        let current_epoch = current
            .as_deref()
            .map(|bytes| super::decode_epoch(bytes, &key))
            .transpose()?;
        let wanted = current_epoch.map_or(epoch, |current| current.max(epoch));
        if current_epoch == Some(wanted) {
            return Ok(wanted);
        }
        match store
            .compare_and_swap(
                super::REVOCATION_NAMESPACE,
                &key,
                current.as_deref(),
                super::encode_epoch(wanted),
            )
            .await
        {
            Ok(true) => return Ok(wanted),
            Ok(false) => {},
            Err(cas_error) => {
                // MAX cannot be moved backward by a later CAS writer, so a
                // successful fallback write is restart-durable for every
                // principal. If this set also fails, no durable fence exists.
                store
                    .set(
                        super::REVOCATION_NAMESPACE,
                        &key,
                        super::encode_epoch(u64::MAX),
                    )
                    .await
                    .map_err(|fallback_error| {
                        anyhow::anyhow!(
                            "write device revocation {key_id}: CAS failed: {cas_error}; fail-closed tombstone failed: {fallback_error}"
                        )
                    })?;
                return Err(anyhow::anyhow!(
                    "write device revocation {key_id}: CAS failed: {cas_error}; fail-closed tombstone installed"
                ));
            },
        }
    }
}

fn publish_device_epoch<S: BuildHasher>(
    revoked_key_ids: &RwLock<HashMap<String, u64, S>>,
    key_id: &str,
    epoch: u64,
) -> u64 {
    let mut guard = revoked_key_ids
        .write()
        .expect("revoked-key-id map poisoned — fail-stop");
    let previous = guard.get(key_id).copied().unwrap_or(0);
    let published = previous.max(epoch);
    if published > previous {
        guard.insert(key_id.to_owned(), published);
    }
    published
}

/// Publish a legacy global device fence.
///
/// This is the pre-owner signature. Durable KV publication finishes before the
/// in-memory map is updated, so `Ok` means a restart will hydrate the same
/// monotonic fence. On a persistence error, an in-memory `u64::MAX` is
/// installed before the error is returned. When CAS fails but the MAX fallback
/// succeeds, that live MAX is restart-durable. When both writes fail, only
/// this process has it. Without storage, `epoch` is in-memory only.
///
/// # Panics
///
/// Panics if the legacy device revocation lock is poisoned.
pub async fn apply_device_revocation<S: BuildHasher>(
    revoked_key_ids: &RwLock<HashMap<String, u64, S>>,
    storage: Option<&dyn KvStore>,
    key_id: &str,
    epoch: u64,
) -> anyhow::Result<u64> {
    if key_id.is_empty() || key_id.contains('/') {
        anyhow::bail!("invalid device revocation key id");
    }

    let durable_epoch = match storage {
        Some(store) => match record_device_max(store, key_id, epoch).await {
            Ok(epoch) => epoch,
            Err(error) => {
                publish_device_epoch(revoked_key_ids, key_id, u64::MAX);
                return Err(error);
            },
        },
        None => epoch,
    };
    Ok(publish_device_epoch(revoked_key_ids, key_id, durable_epoch))
}
