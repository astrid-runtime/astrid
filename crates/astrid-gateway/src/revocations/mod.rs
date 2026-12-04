//! Bearer revocation persistence + audit-event watcher.
//!
//! When an admin successfully deletes a principal, every outstanding
//! bearer for that principal must stop authenticating. The gateway's
//! bearers are stateless ed25519-signed tokens, so revocation lives
//! in this side-channel:
//!
//! 1. The bearer wire format carries an `iat` (issued-at) claim —
//!    see [`crate::auth`] for the format definition.
//! 2. This module maintains `principal → revoked_at_epoch` (the
//!    moment the principal was deleted).
//! 3. [`crate::auth::verify_bearer`] rejects any bearer whose `iat`
//!    is at-or-before the recorded epoch.
//!
//! Persistence: principal and device epochs live in the fixed system control
//! KV namespace [`REVOCATION_NAMESPACE`]. Updates use compare-and-swap/max
//! semantics so concurrent gateway instances cannot move an epoch backwards.
//! When a revoke names one unambiguous device owner, the fence is stored at
//! `device/{principal}/{key_id}` and rejects only that principal. A successful
//! revoke with a valid key id and no unambiguous owner writes the legacy
//! global `device/{key_id}` row again; that row rejects every principal. The
//! admin caller is never the device owner. Already-stored global rows stay in
//! force.
//! The old `etc/gateway-revocations.json` is accepted only as an explicit,
//! one-time migration source and is removed after durable KV read-back. A
//! successful CAS, or a successful maximum-epoch fallback write after a CAS
//! error, is restart-durable. If both writes fail, callers retain only a
//! process-local maximum fence and must surface the persistence error; startup
//! fails closed when KV is unavailable or corrupt, but an otherwise healthy
//! empty KV cannot reconstruct that lost fence.
//!
//! Concurrency: writes are rare (admin deletes), reads are frequent
//! (every authenticated request). Backed by `std::sync::RwLock`; the
//! critical sections are non-`await`-blocking by construction.

use std::collections::HashMap;
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use anyhow::Context;
use astrid_core::PrincipalId;
use astrid_storage::KvStore;

mod legacy;
mod wake;

pub use legacy::{apply_device_revocation, record_device_max};
pub(crate) use wake::StreamWake;

/// Subscribe before reading persisted state, then process buffered events only
/// after hydration succeeds so installing the snapshot cannot overwrite them.
pub(crate) struct Subscriptions {
    principals: astrid_events::EventReceiver,
    devices: astrid_events::EventReceiver,
}

impl Subscriptions {
    pub(crate) async fn hydrate(state: &crate::GatewayState) -> anyhow::Result<Option<Self>> {
        let subscriptions = state.event_bus.as_ref().map(|bus| Self {
            principals: bus
                .subscribe_topic_as(crate::routes::events::AUDIT_TOPIC, "revocation_watcher"),
            devices: bus
                .subscribe_topic_as(crate::routes::events::AUDIT_TOPIC, "key_revocation_watcher"),
        });
        state.hydrate_revocations().await?;
        Ok(subscriptions)
    }

    pub(crate) fn start(
        subscriptions: Option<Self>,
        state: &crate::GatewayState,
        stream_wake: StreamWake,
    ) {
        if let Some(receivers) = subscriptions {
            watch_principals(
                receivers.principals,
                Arc::clone(&state.revoked_at),
                state.storage_kv.clone(),
                Some(stream_wake.clone()),
            );
            watch_devices(
                receivers.devices,
                Arc::clone(&state.revoked_key_ids),
                Arc::clone(&state.revoked_owner_devices),
                state.storage_kv.clone(),
                Some(stream_wake),
            );
        } else {
            tracing::warn!(
                "gateway running without a kernel event bus; live revocation events are unavailable"
            );
        }
    }
}

/// Fixed host-only control namespace. Capsules never receive this scope.
pub const REVOCATION_NAMESPACE: &str = "system:gateway:revocations";
const PRINCIPAL_PREFIX: &str = "principal/";
const DEVICE_PREFIX: &str = "device/";
const MIGRATION_RECEIPT_KEY: &str = "migration/legacy-json-v1";
const MAX_REVOCATION_ENTRIES: usize = 1_000_000;

/// Owner-scoped device epochs. Nested maps let authentication borrow the
/// bearer principal instead of cloning it; a key id is not a global identity.
pub type OwnerDeviceEpochs = HashMap<PrincipalId, HashMap<String, u64>>;

/// Durable revocation snapshot. `owner_devices` holds fences for one
/// unambiguous owner. `legacy_devices` holds global `device/{key_id}` rows,
/// both historical ones and a new row when a successful revoke has no
/// unambiguous owner.
pub struct LoadedRevocations {
    /// Principal deletion epochs.
    pub principals: HashMap<PrincipalId, u64>,
    /// Global device fences. A known owner does not add a row here.
    pub legacy_devices: HashMap<String, u64>,
    /// Device fences scoped to the owning principal.
    pub owner_devices: OwnerDeviceEpochs,
}

/// Released JSON file under `etc/`, retained only as a one-time migration
/// source. Runtime authority is the system control KV namespace above.
fn revocations_path() -> anyhow::Result<PathBuf> {
    let home = astrid_core::dirs::AstridHome::resolve()
        .map_err(|e| anyhow::anyhow!("resolve $ASTRID_HOME for revocation file: {e}"))?;
    Ok(home.etc_dir().join("gateway-revocations.json"))
}

/// Whether the released JSON index exists. Used only to fail closed when a
/// standalone gateway has no authoritative KV wiring during startup.
pub fn legacy_file_exists() -> anyhow::Result<bool> {
    let path = revocations_path()?;
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                anyhow::bail!(
                    "legacy gateway revocation path is not a regular file: {}",
                    path.display()
                );
            }
            Ok(true)
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(anyhow::anyhow!("inspect legacy revocation file: {error}")),
    }
}

/// Hard cap on the legacy migration file. Each entry is ~50 bytes of JSON;
/// `10 MiB` gives migration ample room without permitting an unbounded boot
/// allocation from a corrupted or hostile operator file.
const MAX_REVOCATIONS_FILE_BYTES: u64 = 10 * 1024 * 1024;

fn read_legacy_bytes(path: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("open legacy revocation file {}", path.display()))?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)
        .with_context(|| format!("open legacy revocation file {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_REVOCATIONS_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("read legacy revocation file {}", path.display()))?;
    if bytes.len() as u64 > MAX_REVOCATIONS_FILE_BYTES {
        anyhow::bail!("legacy revocation file exceeds migration cap");
    }
    Ok(bytes)
}

fn decode_epoch(bytes: &[u8], key: &str) -> anyhow::Result<u64> {
    let raw: [u8; 8] = bytes.try_into().map_err(|_| {
        anyhow::anyhow!(
            "revocation KV value for {key:?} has {} bytes; expected 8",
            bytes.len()
        )
    })?;
    Ok(u64::from_le_bytes(raw))
}

fn encode_epoch(epoch: u64) -> Vec<u8> {
    epoch.to_le_bytes().to_vec()
}

/// Record the maximum principal revocation epoch durably. The returned value
/// is the epoch now authoritative in storage (which may be newer than the
/// requested event when another writer won the CAS race).
pub async fn record_principal_max(
    store: &dyn KvStore,
    principal: &PrincipalId,
    epoch: u64,
) -> anyhow::Result<u64> {
    let key = format!("{PRINCIPAL_PREFIX}{principal}");
    loop {
        let current = store
            .get(REVOCATION_NAMESPACE, &key)
            .await
            .map_err(|error| anyhow::anyhow!("read principal revocation {principal}: {error}"))?;
        let current_epoch = current
            .as_deref()
            .map(|bytes| decode_epoch(bytes, &key))
            .transpose()?;
        let wanted = current_epoch.map_or(epoch, |current| current.max(epoch));
        if current_epoch == Some(wanted) {
            return Ok(wanted);
        }
        match store
            .compare_and_swap(
                REVOCATION_NAMESPACE,
                &key,
                current.as_deref(),
                encode_epoch(wanted),
            )
            .await
        {
            Ok(true) => return Ok(wanted),
            Ok(false) => {},
            Err(cas_error) => {
                // A successful delete must never become reversible merely
                // because the monotonic CAS path is unavailable. Persist an
                // unconditional maximum-epoch tombstone: this intentionally
                // sacrifices alias reuse until operator repair, but it is
                // monotonic under every concurrent writer and survives a
                // restart when this fallback write succeeds. If the fallback
                // write also fails, no durable fence exists; propagate that
                // loss so the caller can retain only a process-local fence and
                // avoid claiming restart durability.
                store
                    .set(REVOCATION_NAMESPACE, &key, encode_epoch(u64::MAX))
                    .await
                    .map_err(|fallback_error| {
                        anyhow::anyhow!(
                            "write principal revocation {principal}: CAS failed: {cas_error}; fail-closed tombstone failed: {fallback_error}"
                        )
                    })?;
                return Ok(u64::MAX);
            },
        }
    }
}

/// Record the maximum device revocation epoch for one owning principal.
///
/// The durable key is `device/{owner}/{key_id}`. This never writes the legacy
/// global `device/{key_id}` row, including the `u64::MAX` tombstone. A CAS
/// error still returns `Err` after a successful tombstone so HTTP withholds
/// 204. If both writes fail, only the caller can keep a process-local maximum.
pub async fn record_owner_device_max(
    store: &dyn KvStore,
    owner: &PrincipalId,
    key_id: &str,
    epoch: u64,
) -> anyhow::Result<u64> {
    if key_id.is_empty() || key_id.contains('/') {
        anyhow::bail!("invalid device revocation key id");
    }
    let key = format!("{DEVICE_PREFIX}{owner}/{key_id}");
    loop {
        let current = store
            .get(REVOCATION_NAMESPACE, &key)
            .await
            .map_err(|error| anyhow::anyhow!("read device revocation {owner}/{key_id}: {error}"))?;
        let current_epoch = current
            .as_deref()
            .map(|bytes| decode_epoch(bytes, &key))
            .transpose()?;
        let wanted = current_epoch.map_or(epoch, |current| current.max(epoch));
        if current_epoch == Some(wanted) {
            return Ok(wanted);
        }
        match store
            .compare_and_swap(
                REVOCATION_NAMESPACE,
                &key,
                current.as_deref(),
                encode_epoch(wanted),
            )
            .await
        {
            Ok(true) => return Ok(wanted),
            Ok(false) => {},
            Err(cas_error) => {
                // Tombstone this owner's key only. MAX cannot move backward, so
                // a successful fallback is restart-durable for this principal.
                // If the set also fails, no durable fence exists. Either way
                // the caller gets `Err` and must not acknowledge HTTP 204.
                store
                    .set(REVOCATION_NAMESPACE, &key, encode_epoch(u64::MAX))
                    .await
                    .map_err(|fallback_error| {
                        anyhow::anyhow!(
                            "write device revocation {owner}/{key_id}: CAS failed: {cas_error}; fail-closed tombstone failed: {fallback_error}"
                        )
                    })?;
                return Err(anyhow::anyhow!(
                    "write device revocation {owner}/{key_id}: CAS failed: {cas_error}; fail-closed tombstone installed"
                ));
            },
        }
    }
}

fn publish_owner_device_epoch(
    revoked_owner_devices: &RwLock<OwnerDeviceEpochs>,
    owner: &PrincipalId,
    key_id: &str,
    epoch: u64,
) -> u64 {
    let mut guard = revoked_owner_devices
        .write()
        .expect("revoked-owner-device map poisoned — fail-stop");
    let previous = guard
        .get(owner)
        .and_then(|devices| devices.get(key_id).copied())
        .unwrap_or(0);
    let published = previous.max(epoch);
    if published > previous {
        guard
            .entry(owner.clone())
            .or_default()
            .insert(key_id.to_owned(), published);
    }
    published
}

/// Publish one principal's device fence after the durable write.
///
/// HTTP 204 is valid only when this returns `Ok`: the live owner map and a
/// future restart then share that epoch. A persistence error still installs
/// an in-memory `u64::MAX` for this owner before returning `Err`. A successful
/// MAX tombstone is restart-durable; if both writes fail, only this process
/// has it. Without storage, `epoch` is in-memory only (`u64::MAX` is the
/// watcher's degraded fence).
///
/// # Panics
///
/// Panics if the owner-device revocation lock is poisoned.
#[allow(clippy::implicit_hasher)] // map shape is internal to this module
pub async fn apply_owner_device_revocation(
    revoked_owner_devices: &RwLock<OwnerDeviceEpochs>,
    storage: Option<&dyn KvStore>,
    owner: &PrincipalId,
    key_id: &str,
    epoch: u64,
) -> anyhow::Result<u64> {
    if key_id.is_empty() || key_id.contains('/') {
        anyhow::bail!("invalid device revocation key id");
    }

    let durable_epoch = match storage {
        Some(store) => match record_owner_device_max(store, owner, key_id, epoch).await {
            Ok(epoch) => epoch,
            Err(error) => {
                publish_owner_device_epoch(revoked_owner_devices, owner, key_id, u64::MAX);
                return Err(error);
            },
        },
        None => epoch,
    };
    Ok(publish_owner_device_epoch(
        revoked_owner_devices,
        owner,
        key_id,
        durable_epoch,
    ))
}

enum StoredDeviceKey<'a> {
    /// `device/{key_id}` with no further slash: a historical global fence.
    Legacy(&'a str),
    /// `device/{principal}/{key_id}`: one owner's fence.
    Owner { owner: PrincipalId, key_id: &'a str },
}

/// Zero slashes after `device/` is legacy and global. One slash is
/// `principal/key_id`. Any other shape fails hydration.
fn classify_stored_device_key(key: &str) -> anyhow::Result<StoredDeviceKey<'_>> {
    let rest = key
        .strip_prefix(DEVICE_PREFIX)
        .filter(|rest| !rest.is_empty())
        .ok_or_else(|| anyhow::anyhow!("invalid device revocation key {key:?}"))?;
    if let Some((owner, key_id)) = rest.split_once('/') {
        if key_id.is_empty() || key_id.contains('/') {
            anyhow::bail!("invalid device revocation key {key:?}");
        }
        let owner = PrincipalId::new(owner)
            .map_err(|error| anyhow::anyhow!("invalid device revocation key {key:?}: {error}"))?;
        Ok(StoredDeviceKey::Owner { owner, key_id })
    } else {
        Ok(StoredDeviceKey::Legacy(rest))
    }
}

/// Load durable principal and device epochs. A malformed device key fails
/// the whole load so startup does not expose an unfenced listener.
pub async fn load_from_store(store: &dyn KvStore) -> anyhow::Result<LoadedRevocations> {
    let principal_keys = store
        .list_keys_with_prefix(REVOCATION_NAMESPACE, PRINCIPAL_PREFIX)
        .await
        .map_err(|error| anyhow::anyhow!("list principal revocations: {error}"))?;
    let device_keys = store
        .list_keys_with_prefix(REVOCATION_NAMESPACE, DEVICE_PREFIX)
        .await
        .map_err(|error| anyhow::anyhow!("list device revocations: {error}"))?;
    if principal_keys.len().saturating_add(device_keys.len()) > MAX_REVOCATION_ENTRIES {
        anyhow::bail!("gateway revocation namespace exceeds entry cap");
    }
    let mut principals = HashMap::with_capacity(principal_keys.len());
    for key in principal_keys {
        let alias = key
            .strip_prefix(PRINCIPAL_PREFIX)
            .filter(|alias| !alias.is_empty())
            .ok_or_else(|| anyhow::anyhow!("invalid principal revocation key {key:?}"))?;
        let principal = PrincipalId::new(alias).map_err(|error| {
            anyhow::anyhow!("invalid principal revocation key {key:?}: {error}")
        })?;
        let value = store
            .get(REVOCATION_NAMESPACE, &key)
            .await
            .map_err(|error| anyhow::anyhow!("read principal revocation {key:?}: {error}"))?
            .ok_or_else(|| {
                anyhow::anyhow!("principal revocation {key:?} disappeared during load")
            })?;
        principals.insert(principal, decode_epoch(&value, &key)?);
    }
    let mut legacy_devices = HashMap::with_capacity(device_keys.len());
    let mut owner_devices = OwnerDeviceEpochs::new();
    for key in device_keys {
        let stored = classify_stored_device_key(&key)?;
        let value = store
            .get(REVOCATION_NAMESPACE, &key)
            .await
            .map_err(|error| anyhow::anyhow!("read device revocation {key:?}: {error}"))?
            .ok_or_else(|| anyhow::anyhow!("device revocation {key:?} disappeared during load"))?;
        let epoch = decode_epoch(&value, &key)?;
        match stored {
            StoredDeviceKey::Legacy(key_id) => {
                legacy_devices.insert(key_id.to_owned(), epoch);
            },
            StoredDeviceKey::Owner { owner, key_id } => {
                owner_devices
                    .entry(owner)
                    .or_default()
                    .insert(key_id.to_owned(), epoch);
            },
        }
    }
    Ok(LoadedRevocations {
        principals,
        legacy_devices,
        owner_devices,
    })
}

#[derive(serde::Serialize, serde::Deserialize)]
struct LegacyMigrationReceipt {
    schema: u8,
    digest: String,
    principal_count: usize,
}

/// Import the released JSON index into durable KV, verify read-back, write a
/// receipt, and retire the legacy file. This is called only during explicit
/// gateway startup migration; runtime updates never touch `etc/`.
pub async fn migrate_legacy_file(store: &dyn KvStore) -> anyhow::Result<bool> {
    let path = revocations_path()?;
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(anyhow::anyhow!("stat {}: {error}", path.display())),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        anyhow::bail!(
            "legacy gateway revocation path is not a regular file: {}",
            path.display()
        );
    }
    if metadata.len() > MAX_REVOCATIONS_FILE_BYTES {
        anyhow::bail!("legacy revocation file exceeds migration cap");
    }
    let bytes = read_legacy_bytes(&path)?;
    let text = std::str::from_utf8(&bytes).context("legacy revocation file is not UTF-8")?;
    let raw: HashMap<String, u64> = if text.trim().is_empty() {
        HashMap::new()
    } else {
        serde_json::from_str(text).with_context(|| format!("parse {}", path.display()))?
    };
    if raw.len() > MAX_REVOCATION_ENTRIES {
        anyhow::bail!("legacy revocation file exceeds entry cap");
    }
    let digest = blake3::hash(&bytes).to_hex().to_string();
    let entries = raw
        .into_iter()
        .map(|(alias, epoch)| {
            PrincipalId::new(&alias)
                .map(|principal| (principal, epoch))
                .map_err(|error| anyhow::anyhow!("invalid principal {alias:?}: {error}"))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    for (principal, epoch) in &entries {
        record_principal_max(store, principal, *epoch).await?;
    }
    let loaded = load_from_store(store).await?;
    for (principal, epoch) in &entries {
        let durable = loaded.principals.get(principal).copied().ok_or_else(|| {
            anyhow::anyhow!("principal revocation {principal} missing after migration")
        })?;
        if durable < *epoch {
            anyhow::bail!(
                "principal revocation {principal} read back epoch {durable}, expected at least {epoch}"
            );
        }
    }
    let receipt = LegacyMigrationReceipt {
        schema: 1,
        digest,
        principal_count: entries.len(),
    };
    let encoded = serde_json::to_vec(&receipt).context("encode revocation migration receipt")?;
    let existing = store
        .get(REVOCATION_NAMESPACE, MIGRATION_RECEIPT_KEY)
        .await
        .map_err(|error| anyhow::anyhow!("read revocation migration receipt: {error}"))?;
    if let Some(existing) = existing {
        if existing != encoded {
            anyhow::bail!("gateway revocation migration receipt conflicts");
        }
    } else if !store
        .compare_and_swap(REVOCATION_NAMESPACE, MIGRATION_RECEIPT_KEY, None, encoded)
        .await
        .map_err(|error| anyhow::anyhow!("write revocation migration receipt: {error}"))?
    {
        anyhow::bail!("gateway revocation migration receipt raced; retry startup");
    }
    let _ = load_from_store(store).await?;
    match std::fs::remove_file(&path) {
        Ok(()) => {},
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
        Err(error) => return Err(anyhow::anyhow!("retire {}: {error}", path.display())),
    }
    Ok(true)
}

/// Spawn the audit-event watcher. Subscribes to the kernel's audit
/// topic and updates the revocation map whenever a successful
/// `AgentDelete` admin op lands. Detached: terminates when the bus
/// is dropped (i.e. daemon shutdown), so no explicit join is needed.
///
/// `bus` is the kernel's shared event bus; `revoked_at` is the same
/// `Arc<RwLock<…>>` held by [`crate::state::GatewayState`] so writes
/// here become visible to every in-flight verify call.
///
/// # Panics
/// The spawned task panics if the revocation map's `RwLock` is
/// poisoned. Same fail-stop posture as the verify path — a poisoned
/// lock means an earlier writer crashed mid-update, and continuing
/// against an undefined snapshot is worse than dropping the task.
#[allow(clippy::implicit_hasher)] // map shape is internal to this module
#[expect(
    clippy::needless_pass_by_value,
    reason = "preserve the public Arc-taking watcher API"
)]
pub fn spawn_watcher(
    bus: Arc<astrid_events::EventBus>,
    revoked_at: Arc<RwLock<HashMap<PrincipalId, u64>>>,
    storage: Option<Arc<dyn KvStore>>,
) {
    watch_principals(
        bus.subscribe_topic_as(crate::routes::events::AUDIT_TOPIC, "revocation_watcher"),
        revoked_at,
        storage,
        None,
    );
}

fn watch_principals(
    mut receiver: astrid_events::EventReceiver,
    revoked_at: Arc<RwLock<HashMap<PrincipalId, u64>>>,
    storage: Option<Arc<dyn KvStore>>,
    stream_wake: Option<StreamWake>,
) {
    tokio::spawn(async move {
        while let Some(event) = receiver.recv().await {
            let astrid_events::AstridEvent::Ipc { message, .. } = &*event else {
                continue;
            };
            let astrid_events::ipc::IpcPayload::RawJson(val) = &message.payload else {
                continue;
            };
            // The kernel publishes the dotted wire-name from `admin_request_method`
            // (`admin.agent.delete`), NOT the PascalCase enum variant — matching
            // the variant name here meant the watcher never fired in production.
            if val.get("method").and_then(serde_json::Value::as_str) != Some("admin.agent.delete") {
                continue;
            }
            if val.get("outcome").and_then(serde_json::Value::as_str) != Some("success") {
                continue;
            }
            let Some(target) = val
                .get("target_principal")
                .and_then(serde_json::Value::as_str)
            else {
                tracing::warn!(
                    audit = ?val,
                    "AgentDelete audit event missing target_principal — cannot revoke"
                );
                continue;
            };
            let Ok(principal) = PrincipalId::new(target) else {
                tracing::warn!(
                    target = %target,
                    "AgentDelete audit event carries invalid principal id"
                );
                continue;
            };
            // `ts_epoch` from the audit envelope is authoritative —
            // using wall-clock `now()` here would race the audit
            // publish if the gateway clock drifted from the kernel's.
            let ts_epoch = val
                .get("ts_epoch")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or_else(|| {
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs())
                });

            let durable_epoch = if let Some(storage) = storage.as_deref() {
                match record_principal_max(storage, &principal, ts_epoch).await {
                    Ok(epoch) => epoch,
                    Err(error) => {
                        // Preserve a fail-closed in-memory fence even when
                        // both CAS and tombstone writes fail. A fresh start
                        // against the same unavailable or corrupt backend
                        // fails hydration rather than exposing the listener;
                        // an empty healthy backend cannot reconstruct this
                        // process-local fence.
                        tracing::error!(
                            error = %error,
                            principal = %principal,
                            "gateway revocation KV write failed; running in degraded in-memory mode"
                        );
                        u64::MAX
                    },
                }
            } else {
                tracing::error!(
                    principal = %principal,
                    "gateway revocation storage is unavailable; running in degraded in-memory mode"
                );
                u64::MAX
            };

            let advanced = {
                let mut guard = revoked_at
                    .write()
                    .expect("revocation map poisoned — fail-stop");
                // Idempotent: a duplicate AgentDelete event (or a
                // retry from a flaky subscriber) won't move the
                // epoch backward.
                let prev = guard.get(&principal).copied().unwrap_or(0);
                if durable_epoch <= prev {
                    false
                } else {
                    guard.insert(principal.clone(), durable_epoch);
                    true
                }
            };
            if !advanced {
                continue;
            }
            if let Some(wake) = &stream_wake {
                wake.published();
            }
            tracing::info!(
                principal = %principal,
                revoked_at_epoch = durable_epoch,
                "bearer revocation recorded"
            );
        }
    });
}

struct ParsedPairRevoke {
    /// `Some` is the one unambiguous device owner. `None` keeps the legacy
    /// global fence.
    owner: Option<PrincipalId>,
    key_id: String,
    ts_epoch: u64,
}

fn validated_audit_principal(value: Option<&serde_json::Value>) -> Option<PrincipalId> {
    let raw = value.and_then(serde_json::Value::as_str)?;
    PrincipalId::new(raw).ok()
}

/// Resolve the device owner from trusted audit fields only.
///
/// `target_principal` wins when it is a [`PrincipalId`]. Otherwise the
/// principal embedded in the kernel's sanitized `PairDeviceRevoke` params
/// (`params.params.principal`) is the request target. The envelope's
/// `principal` field is the admin caller and is ignored. Two validated owners
/// that differ are ambiguous, so neither is chosen.
fn resolve_device_owner(envelope: &serde_json::Value) -> Option<PrincipalId> {
    let target = validated_audit_principal(envelope.get("target_principal"));
    let embedded = validated_audit_principal(
        envelope
            .get("params")
            .and_then(|params| params.get("params"))
            .and_then(|params| params.get("principal")),
    );
    match (target, embedded) {
        (Some(target), Some(embedded)) if target != embedded => {
            tracing::warn!(
                target_principal = %target,
                embedded_principal = %embedded,
                "pair-device revoke owner fields disagree — retaining the legacy global device fence"
            );
            None
        },
        (Some(owner), _) | (None, Some(owner)) => Some(owner),
        (None, None) => {
            tracing::warn!(
                "pair-device revoke has no unambiguous device owner — retaining the legacy global device fence"
            );
            None
        },
    }
}

fn audit_wall_clock_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

/// Parse a successful pair-revoke audit event.
///
/// A missing `key_id`, or one that is empty or contains `/`, is dropped so it
/// cannot enter the control namespace and break hydration. No unambiguous
/// owner still returns an event: the caller writes the legacy global fence.
fn parse_pair_revoke_audit(event: &astrid_events::AstridEvent) -> Option<ParsedPairRevoke> {
    let astrid_events::AstridEvent::Ipc { message, .. } = event else {
        return None;
    };
    let astrid_events::ipc::IpcPayload::RawJson(value) = &message.payload else {
        return None;
    };
    if value.get("method").and_then(serde_json::Value::as_str) != Some("admin.auth.pair.revoke") {
        return None;
    }
    if value.get("outcome").and_then(serde_json::Value::as_str) != Some("success") {
        return None;
    }
    let Some(key_id) = value
        .get("params")
        .and_then(|params| params.get("params"))
        .and_then(|params| params.get("key_id"))
        .and_then(serde_json::Value::as_str)
    else {
        tracing::warn!(
            audit = ?value,
            "pair-device revoke audit event missing key_id — cannot evict bearer"
        );
        return None;
    };
    if key_id.is_empty() || key_id.contains('/') {
        tracing::warn!(
            key_id = %key_id,
            "pair-device revoke audit event has an invalid key_id — refusing to store it"
        );
        return None;
    }
    // `ts_epoch` from the audit envelope is the revocation moment; a bearer
    // minted at-or-before it is dead, and one minted after a re-pair survives.
    let ts_epoch = value
        .get("ts_epoch")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(audit_wall_clock_epoch);
    Some(ParsedPairRevoke {
        owner: resolve_device_owner(value),
        key_id: key_id.to_owned(),
        ts_epoch,
    })
}

async fn record_scoped_device_revocation(
    revoked_owner_devices: &RwLock<OwnerDeviceEpochs>,
    storage: Option<&dyn KvStore>,
    owner: &PrincipalId,
    key_id: &str,
    requested_epoch: u64,
) {
    match apply_owner_device_revocation(
        revoked_owner_devices,
        storage,
        owner,
        key_id,
        requested_epoch,
    )
    .await
    {
        Ok(epoch) => {
            tracing::info!(
                principal = %owner,
                key_id = %key_id,
                revoked_at_epoch = epoch,
                "device bearer revocation recorded"
            );
        },
        Err(error) => {
            tracing::error!(
                error = %error,
                principal = %owner,
                key_id = %key_id,
                "device revocation KV write failed; running with an in-memory fail-closed fence"
            );
        },
    }
}

async fn record_legacy_device_revocation(
    revoked_key_ids: &RwLock<HashMap<String, u64>>,
    storage: Option<&dyn KvStore>,
    key_id: &str,
    requested_epoch: u64,
) {
    match apply_device_revocation(revoked_key_ids, storage, key_id, requested_epoch).await {
        Ok(epoch) => {
            tracing::info!(
                key_id = %key_id,
                revoked_at_epoch = epoch,
                "legacy global device bearer revocation recorded"
            );
        },
        Err(error) => {
            tracing::error!(
                error = %error,
                key_id = %key_id,
                "legacy device revocation KV write failed; running with an in-memory fail-closed fence"
            );
        },
    }
}

async fn record_watched_device_revocation(
    revoked_key_ids: &RwLock<HashMap<String, u64>>,
    revoked_owner_devices: &RwLock<OwnerDeviceEpochs>,
    storage: Option<&dyn KvStore>,
    audit: &ParsedPairRevoke,
) {
    let requested_epoch = if storage.is_some() {
        audit.ts_epoch
    } else {
        // Without a durable backend, preserve the watcher's historic
        // fail-closed behavior rather than allowing a future bearer to pass
        // after the kernel removed the key.
        u64::MAX
    };
    if let Some(owner) = &audit.owner {
        record_scoped_device_revocation(
            revoked_owner_devices,
            storage,
            owner,
            &audit.key_id,
            requested_epoch,
        )
        .await;
        return;
    }
    record_legacy_device_revocation(revoked_key_ids, storage, &audit.key_id, requested_epoch).await;
}

/// Spawn the device revocation watcher.
///
/// A successful `admin.auth.pair.revoke` with one unambiguous owner fences
/// that principal only. A valid key id with no unambiguous owner, including
/// disagreeing owner fields, writes the legacy global fence into
/// `revoked_key_ids` and `device/{key_id}`. The audit caller is never the
/// owner. An empty key id, or one containing `/`, is not stored. Detached
/// until the bus drops. Without storage, the live fence is `u64::MAX`. When
/// both KV writes fail, the live fence is process-local.
///
/// # Panics
///
/// Panics if a device revocation lock is poisoned.
#[allow(clippy::implicit_hasher)] // map shape is internal to this module
#[expect(
    clippy::needless_pass_by_value,
    reason = "preserve the public Arc-taking watcher API"
)]
pub fn spawn_key_revocation_watcher(
    bus: Arc<astrid_events::EventBus>,
    revoked_key_ids: Arc<RwLock<HashMap<String, u64>>>,
    revoked_owner_devices: Arc<RwLock<OwnerDeviceEpochs>>,
    storage: Option<Arc<dyn KvStore>>,
) {
    watch_devices(
        bus.subscribe_topic_as(crate::routes::events::AUDIT_TOPIC, "key_revocation_watcher"),
        revoked_key_ids,
        revoked_owner_devices,
        storage,
        None,
    );
}

fn watch_devices(
    mut receiver: astrid_events::EventReceiver,
    revoked_key_ids: Arc<RwLock<HashMap<String, u64>>>,
    revoked_owner_devices: Arc<RwLock<OwnerDeviceEpochs>>,
    storage: Option<Arc<dyn KvStore>>,
    stream_wake: Option<StreamWake>,
) {
    tokio::spawn(async move {
        while let Some(event) = receiver.recv().await {
            let Some(audit) = parse_pair_revoke_audit(&event) else {
                continue;
            };
            record_watched_device_revocation(
                &revoked_key_ids,
                &revoked_owner_devices,
                storage.as_deref(),
                &audit,
            )
            .await;
            // Persistence errors still install a process-local fence.
            if let Some(wake) = &stream_wake {
                wake.published();
            }
        }
    });
}

#[cfg(test)]
mod tests;
