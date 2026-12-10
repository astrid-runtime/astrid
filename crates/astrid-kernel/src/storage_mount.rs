//! Native filesystem lease lifecycle and private callback service.

use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use astrid_core::PrincipalId;
use astrid_core::local_transport::{self, LocalListener, LocalStream};
use astrid_core::storage_filesystem::{
    STORAGE_FILESYSTEM_MAX_IO_BYTES, STORAGE_FILESYSTEM_PROTOCOL_V1,
    STORAGE_FILESYSTEM_PROTOCOL_V2, STORAGE_FILESYSTEM_SERVICE_LAUNCH_SCHEMA_V1,
    STORAGE_FILESYSTEM_SERVICE_READY_SCHEMA_V1, StorageFilesystemEntryKindV1,
    StorageFilesystemEntryV1, StorageFilesystemFailureV1, StorageFilesystemOperationV1,
    StorageFilesystemOutcomeV1, StorageFilesystemResponseV1, StorageFilesystemSuccessV1,
    StorageFilesystemTargetV1, StorageMountLeaseV1, StorageProviderParentLifetimeV1,
    StorageProviderServiceLaunchV1, StorageProviderServiceReadyV1,
    storage_provider_service_ready_challenge,
};
#[cfg(test)]
use astrid_core::storage_filesystem::{
    StorageFilesystemOperationV2, StorageFilesystemOutcomeV2, StorageFilesystemRequestV1,
    StorageFilesystemRequestV2, StorageFilesystemResponseV2, StorageFilesystemSuccessV2,
};
use astrid_core::storage_provider::{
    StorageMountId, StorageProviderAccessV1, StorageProviderViewV1,
};
use astrid_storage::{
    AstridFilesystem, FilesystemEntry, FilesystemEntryKind, FilesystemError, FilesystemPath,
    OwnerSubtreeFilesystem, StateOwner, WorkspaceBranchStore,
};
#[cfg(test)]
use base64::Engine as _;
use serde_json::json;
#[cfg(test)]
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::{Notify, watch};

use crate::Kernel;

mod admin_projection;
mod requester_lifecycle;
use requester_lifecycle::{Issue, Requester};
pub(crate) use requester_lifecycle::{PendingMountIssues, retire_disabled_alias, retire_requester};
mod callback_frame;
mod lease_authority;
use lease_authority::{LeaseAuthority, admitted_requester_uid, resolve_owner};
#[cfg(target_os = "macos")]
mod callback_resolver;
mod expiry;
mod filesystem;
mod lease_token;
mod volume_info;
use callback_frame::{CallbackRequest, CallbackResponse, response_v2};
#[cfg(any(unix, windows))]
use callback_frame::{read_request, write_response};
use expiry::LeaseExpiry;
use filesystem::{CallbackFilesystem, PrefixedFilesystem, execute_blocking};
use lease_token::{generate_lease_token, token_matches};
#[cfg(any(unix, windows))]
mod process_broker;
#[cfg(any(unix, windows))]
pub(crate) use process_broker::KernelProcessStorageMountBroker;
#[cfg(all(test, any(unix, windows)))]
pub(super) use process_broker::process_launch::validate_process_provider_ready;
#[cfg(all(test, any(unix, windows)))]
pub(super) use process_broker::{
    CachedProcessProjection, ProcessProjectionKey, cached_projection_mount,
    platform_process_provider_name, retry_failed_projection,
};

const MAX_CALLBACK_FRAME_BYTES: usize = 8 * 1024 * 1024;
const LEASE_MANIFEST_NAME: &str = "lease.json";

/// In-memory authority fixed when a native filesystem lease is issued.
pub(crate) struct StorageMountLeaseState {
    mount_id: StorageMountId,
    requester: Requester,
    owner: StateOwner,
    view: StorageProviderViewV1,
    target: StorageFilesystemTargetV1,
    access: StorageProviderAccessV1,
    provider: String,
    mountpoint: PathBuf,
    resource_path: PathBuf,
    callback_path: PathBuf,
    token_hash: [u8; 32],
    expiry: LeaseExpiry,
    revoked: AtomicBool,
    dirty: AtomicBool,
    in_flight_mutations: AtomicU64,
    /// Callbacks accepted for this generation, including reads and sync.
    /// Mutations also remain in `in_flight_mutations` for lease status.
    in_flight_callbacks: AtomicU64,
    callback_idle: Notify,
    shutdown_tx: watch::Sender<bool>,
    #[cfg(any(unix, windows))]
    listener_exit: watch::Receiver<()>,
    #[cfg(test)]
    mutation_test_gate: std::sync::Mutex<Option<Arc<MutationTestGate>>>,
    /// Pauses `wait_for_callbacks` after the waiter is registered and the
    /// count is still non-zero, so a test can drop the last callback in the
    /// old lost-wakeup window.
    #[cfg(test)]
    callback_wait_gate: std::sync::Mutex<Option<Arc<CallbackWaitGate>>>,
}

struct InFlightMutation {
    lease: Arc<StorageMountLeaseState>,
}

impl InFlightMutation {
    fn begin(state: &Arc<StorageMountLeaseState>) -> Self {
        state.in_flight_mutations.fetch_add(1, Ordering::AcqRel);
        Self {
            lease: Arc::clone(state),
        }
    }
}

impl Drop for InFlightMutation {
    fn drop(&mut self) {
        self.lease
            .in_flight_mutations
            .fetch_sub(1, Ordering::AcqRel);
    }
}

/// Counts one callback from acceptance until its filesystem worker finishes.
struct AcceptedCallback {
    lease: Arc<StorageMountLeaseState>,
}

impl AcceptedCallback {
    /// Increment before the liveness sample so detach cannot pass a zero count
    /// and then lose the callback that is about to be rejected or admitted.
    fn try_begin(state: &Arc<StorageMountLeaseState>) -> Option<Self> {
        state.in_flight_callbacks.fetch_add(1, Ordering::AcqRel);
        if state.is_live() {
            Some(Self {
                lease: Arc::clone(state),
            })
        } else {
            finish_callback(state);
            None
        }
    }
}

impl Drop for AcceptedCallback {
    fn drop(&mut self) {
        finish_callback(&self.lease);
    }
}

fn finish_callback(state: &StorageMountLeaseState) {
    let previous = state.in_flight_callbacks.fetch_sub(1, Ordering::AcqRel);
    debug_assert!(previous > 0, "accepted callback count underflow");
    if previous == 1 {
        state.callback_idle.notify_waiters();
    }
}

async fn wait_for_callbacks(state: &StorageMountLeaseState) {
    loop {
        // `notified()` does not register until polled, and `notify_waiters`
        // stores no permit when nobody is registered. Pin and enable before
        // the load so a last-callback drop cannot pass the sample and then leave this
        // wait parked with the count already at zero.
        let mut notified = std::pin::pin!(state.callback_idle.notified());
        notified.as_mut().enable();
        if state.in_flight_callbacks.load(Ordering::Acquire) == 0 {
            return;
        }
        #[cfg(test)]
        pause_callback_wait_for_test(state).await;
        notified.await;
    }
}

#[cfg(test)]
struct MutationTestGate {
    entered: tokio::sync::Semaphore,
    release: tokio::sync::Semaphore,
}

#[cfg(test)]
struct CallbackWaitGate {
    entered: tokio::sync::Semaphore,
    release: tokio::sync::Semaphore,
}

impl StorageMountLeaseState {
    fn is_live(&self) -> bool {
        !self.revoked.load(Ordering::Acquire) && self.expiry.live()
    }

    #[cfg(test)]
    pub(crate) fn mark_revoked_for_test(&self) {
        self.revoked.store(true, Ordering::Release);
    }

    fn renew(&self) {
        self.expiry.renew();
    }

    fn public_lease(&self, token: String) -> StorageMountLeaseV1 {
        StorageMountLeaseV1 {
            mount_id: self.mount_id,
            view: self.view.clone(),
            access: self.access,
            resource_path: self.resource_path.clone(),
            callback_path: self.callback_path.clone(),
            lease_token: token,
            expires_at_epoch_secs: self.expiry.epoch_secs(),
        }
    }
}

/// Resolve and issue one native mount lease.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn issue_lease(
    kernel: &Arc<Kernel>,
    caller: PrincipalId,
    allow_cross_owner: bool,
    view: StorageProviderViewV1,
    target: StorageFilesystemTargetV1,
    access: StorageProviderAccessV1,
    provider: String,
    mountpoint: PathBuf,
) -> Result<StorageMountLeaseV1, String> {
    issue_bound_lease(
        kernel,
        caller,
        LeaseAuthority::Management { allow_cross_owner },
        view,
        target,
        access,
        provider,
        mountpoint,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn issue_bound_lease(
    kernel: &Arc<Kernel>,
    caller: PrincipalId,
    authority: LeaseAuthority,
    view: StorageProviderViewV1,
    target: StorageFilesystemTargetV1,
    access: StorageProviderAccessV1,
    provider: String,
    mountpoint: PathBuf,
) -> Result<StorageMountLeaseV1, String> {
    if provider.is_empty() || provider.len() > 128 || provider.chars().any(char::is_control) {
        return Err("native storage provider identity is invalid".to_owned());
    }
    if !mountpoint.is_absolute() {
        return Err("native storage mountpoint must be absolute".to_owned());
    }
    let _work = kernel
        .runtime_work
        .admit()
        .ok_or_else(|| "kernel lifecycle is shutting down".to_owned())?;
    let requester_uid = admitted_requester_uid(kernel, &caller, authority)?;
    let mount_id = StorageMountId::new();
    let requester = Requester::new(&caller, requester_uid);
    let issue = Issue::admit(kernel, mount_id, &caller, &requester).await?;
    let (owner, target) =
        resolve_owner(kernel, &caller, authority, requester_uid, &view, target).await?;
    #[cfg(unix)]
    let resource_path = private_mount_resource_path(mount_id)?;
    #[cfg(not(unix))]
    let resource_path = kernel
        .astrid_home
        .run_dir()
        .join("mounts")
        .join(mount_id.to_string());
    let (token, token_hash) = generate_lease_token()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    #[cfg(any(unix, windows))]
    let (listener_exit, listener_exited) = watch::channel(());
    #[cfg(target_os = "macos")]
    let callback_path = if provider == "astrid-storage-provider-fskit" {
        callback_resolver::resolve(mount_id).await?
    } else {
        resource_path.join("control.sock")
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let callback_path = resource_path.join("control.sock");
    #[cfg(not(unix))]
    let callback_path = resource_path.join("control.endpoint");
    let expiry = LeaseExpiry::new()?;
    astrid_core::platform_fs::ensure_private_directory(&resource_path)
        .map_err(|error| format!("create private mount resource: {error}"))?;
    let state = Arc::new(StorageMountLeaseState {
        mount_id,
        requester,
        owner,
        view,
        target,
        access,
        provider,
        mountpoint,
        resource_path: resource_path.clone(),
        callback_path: callback_path.clone(),
        token_hash,
        expiry,
        revoked: AtomicBool::new(false),
        dirty: AtomicBool::new(false),
        in_flight_mutations: AtomicU64::new(0),
        in_flight_callbacks: AtomicU64::new(0),
        callback_idle: Notify::new(),
        shutdown_tx,
        #[cfg(any(unix, windows))]
        listener_exit: listener_exited,
        #[cfg(test)]
        mutation_test_gate: std::sync::Mutex::new(None),
        #[cfg(test)]
        callback_wait_gate: std::sync::Mutex::new(None),
    });

    #[cfg(any(unix, windows))]
    let listener = bind_private_listener(&resource_path, &callback_path)?;
    #[cfg(not(any(unix, windows)))]
    return Err("native mount callback transport is not implemented on this platform".to_owned());

    let lease = state.public_lease(token);
    if let Err(error) = publish_issued_manifest(&resource_path.join(LEASE_MANIFEST_NAME), &lease) {
        drop(listener);
        cleanup_resource(&resource_path, &callback_path);
        return Err(format!("write private mount manifest: {error}"));
    }
    if !issue.install(kernel, &state, || {
        #[cfg(any(unix, windows))]
        astrid_runtime::spawn(serve_listener(
            Arc::downgrade(kernel),
            Arc::clone(&state),
            listener,
            listener_exit,
            shutdown_rx,
        ));
    }) {
        cleanup_resource(&resource_path, &callback_path);
        return Err("storage mount requester retired during issuance".to_owned());
    }
    Ok(lease)
}

/// Return non-secret status for a lease owned by the caller.
pub(crate) fn lease_status(
    kernel: &Kernel,
    caller: &PrincipalId,
    allow_cross_owner: bool,
    mount_id: StorageMountId,
) -> Result<serde_json::Value, String> {
    let state = owned_lease(kernel, caller, allow_cross_owner, mount_id)?;
    state.renew();
    Ok(json!({
        "mount_id": state.mount_id,
        "view": state.view,
        "target": state.target,
        "access": state.access,
        "provider": state.provider,
        "mountpoint": state.mountpoint,
        "resource_path": state.resource_path,
        "callback_path": state.callback_path,
        "dirty": state.dirty.load(Ordering::Acquire),
        "in_flight_mutations": state.in_flight_mutations.load(Ordering::Acquire),
        "expires_at_epoch_secs": state.expiry.epoch_secs(),
    }))
}

/// Flush one lease's authoritative owner store.
pub(crate) async fn sync_lease(
    kernel: &Kernel,
    caller: &PrincipalId,
    allow_cross_owner: bool,
    mount_id: StorageMountId,
) -> Result<(), String> {
    let state = owned_lease(kernel, caller, allow_cross_owner, mount_id)?;
    let Some(accepted) = AcceptedCallback::try_begin(&state) else {
        return Err("storage mount lease is expired or revoked".to_owned());
    };
    let guard = Arc::clone(&kernel.storage_mount_mutations)
        .lock_owned()
        .await;
    if !state.is_live() {
        return Err("storage mount lease is expired or revoked".to_owned());
    }
    let store = kernel
        .principal_store
        .clone()
        .ok_or_else(|| "native principal store is unavailable".to_owned())?;
    let owner = state.owner;
    let target = state.target.clone();
    tokio::task::spawn_blocking(move || {
        let _guard = guard;
        let _accepted = accepted;
        #[cfg(test)]
        tokio::runtime::Handle::current().block_on(pause_mutation_for_test(&state));
        if !state.is_live() {
            return Err("storage mount lease is expired or revoked".to_owned());
        }
        match target {
            StorageFilesystemTargetV1::OwnerRoot => AstridFilesystem::new(store.content(), owner)
                .sync()
                .map_err(|error| error.to_string()),
            StorageFilesystemTargetV1::WorkspaceBranch { workspace } => {
                WorkspaceBranchStore::new(store.content())
                    .filesystem(owner, workspace)
                    .sync()
                    .map_err(|error| error.to_string())
            },
            StorageFilesystemTargetV1::OwnerSubtree { prefix } => {
                if prefix == "shared" {
                    AstridFilesystem::new_fleet_shared(store.content(), owner)
                        .sync()
                        .map_err(|error| error.to_string())
                } else {
                    let filesystem = PrefixedFilesystem {
                        inner: AstridFilesystem::new(store.content(), owner),
                        prefix,
                    };
                    filesystem.sync().map_err(|error| error.to_string())
                }
            },
        }?;
        if !state.is_live() {
            return Err("storage mount lease is expired or revoked".to_owned());
        }
        state.dirty.store(false, Ordering::Release);
        state.renew();
        Ok(())
    })
    .await
    .map_err(|error| format!("mount sync worker failed: {error}"))?
}

/// Revoke one lease and drain accepted callbacks before cleanup.
pub(crate) async fn revoke_lease(
    kernel: &Kernel,
    caller: &PrincipalId,
    allow_cross_owner: bool,
    mount_id: StorageMountId,
) -> Result<(), String> {
    let state = lookup_lease(kernel, caller, allow_cross_owner, mount_id)?
        .ok_or_else(|| format!("storage mount lease {mount_id} was not found"))?;
    finish_revoke(kernel, state).await
}

/// Revoke a projection lease if it is still recorded.
///
/// Missing leases succeed. A recorded lease that is expired or already marked
/// revoked is still removed and cleaned. A live lease owned by another
/// principal remains fail-closed.
#[cfg(test)]
pub(crate) async fn revoke_lease_if_present(
    kernel: &Kernel,
    caller: &PrincipalId,
    allow_cross_owner: bool,
    mount_id: StorageMountId,
) -> Result<(), String> {
    match lookup_lease(kernel, caller, allow_cross_owner, mount_id)? {
        None => Ok(()),
        Some(state) => finish_revoke(kernel, state).await,
    }
}

fn lookup_lease(
    kernel: &Kernel,
    caller: &PrincipalId,
    allow_cross_owner: bool,
    mount_id: StorageMountId,
) -> Result<Option<Arc<StorageMountLeaseState>>, String> {
    let Some(state) = kernel
        .storage_mounts
        .get(&mount_id)
        .map(|entry| Arc::clone(entry.value()))
    else {
        return Ok(None);
    };
    if !allow_cross_owner && !state.is_owned_by(kernel.principal_directory.uid_for(caller).ok()) {
        return Err("storage mount lease belongs to another principal".to_owned());
    }
    Ok(Some(state))
}

fn owned_lease(
    kernel: &Kernel,
    caller: &PrincipalId,
    allow_cross_owner: bool,
    mount_id: StorageMountId,
) -> Result<Arc<StorageMountLeaseState>, String> {
    let state = lookup_lease(kernel, caller, allow_cross_owner, mount_id)?
        .ok_or_else(|| format!("storage mount lease {mount_id} was not found"))?;
    if !state.is_live() {
        return Err("storage mount lease is expired or revoked".to_owned());
    }
    Ok(state)
}

/// Seal every live projection lease before awaiting any of their retirements.
#[cfg(any(unix, windows))]
async fn retire_projection_mounts(
    kernel: &Kernel,
    mount_ids: impl IntoIterator<Item = StorageMountId>,
) -> Result<(), String> {
    let leases: Vec<_> = {
        let _issues = kernel.pending_mount_issues.lock();
        mount_ids
            .into_iter()
            .filter_map(|id| {
                kernel
                    .storage_mounts
                    .get(&id)
                    .map(|row| Arc::clone(row.value()))
            })
            .collect()
    };
    for lease in &leases {
        seal_mount(lease);
    }
    let mut failures = Vec::new();
    for lease in leases {
        if let Err(error) = retire_lease(kernel, &lease).await {
            failures.push(error);
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

async fn finish_revoke(kernel: &Kernel, state: Arc<StorageMountLeaseState>) -> Result<(), String> {
    retire_lease(kernel, &state).await
}

/// Drain every native mount after kernel lifecycle admission has closed.
pub(crate) async fn drain_shutdown_mounts(kernel: &Kernel) {
    let leases: Vec<_> = kernel
        .storage_mounts
        .iter()
        .map(|entry| Arc::clone(entry.value()))
        .collect();
    for lease in &leases {
        seal_mount(lease);
    }
    for lease in leases {
        if let Err(error) = retire_lease(kernel, &lease).await {
            tracing::error!(mount_id = %lease.mount_id, %error, "Native mount retirement failed during shutdown");
        }
    }
}

fn seal_mount(state: &StorageMountLeaseState) {
    state.revoked.store(true, Ordering::Release);
    state.shutdown_tx.send_if_modified(|closed| {
        if *closed {
            false
        } else {
            *closed = true;
            true
        }
    });
}

/// Publish revocation, wait until this generation's accepted callbacks finish,
/// then drop only this lease from the map.
///
/// The callback count is not the mutation mutex. Reads never take that mutex,
/// and a waiter that already holds it must be able to finish before detach
/// acquires it. Cleanup therefore waits for the count first and only then
/// takes the mutex, retrying if another callback is still inside its worker.
async fn retire_lease(kernel: &Kernel, state: &Arc<StorageMountLeaseState>) -> Result<(), String> {
    seal_mount(state);
    #[cfg(any(unix, windows))]
    {
        // The listener closes its connections before dropping the only sender.
        let _ = state.listener_exit.clone().changed().await;
    }
    loop {
        wait_for_callbacks(state).await;
        let _guard = kernel.storage_mount_mutations.lock().await;
        if state.in_flight_callbacks.load(Ordering::Acquire) == 0 {
            let _issues = kernel.pending_mount_issues.lock();
            if !kernel
                .storage_mounts
                .get(&state.mount_id)
                .is_some_and(|current| Arc::ptr_eq(current.value(), state))
            {
                return Ok(());
            }
            remove_mount_resources(&state.resource_path, &state.callback_path)
                .map_err(|error| format!("clean up storage mount {}: {error}", state.mount_id))?;
            kernel
                .storage_mounts
                .remove_if(&state.mount_id, |_, current| Arc::ptr_eq(current, state));
            return Ok(());
        }
    }
}

#[cfg(any(unix, windows))]
fn bind_private_listener(
    resource_path: &Path,
    callback_path: &Path,
) -> Result<LocalListener, String> {
    let listener = local_transport::bind(callback_path).map_err(|error| {
        // This attempt did not acquire the endpoint. Remove only its empty
        // resource directory, which may be separate from the endpoint.
        let _ = std::fs::remove_dir(resource_path);
        format!("bind private mount callback endpoint: {error}")
    })?;

    #[cfg(unix)]
    if let Err(error) = validate_private_listener(callback_path) {
        // The transport already applied mode 0600 and this attempt owns the
        // bound socket. Close it before removing its path and directory.
        drop(listener);
        cleanup_resource(resource_path, callback_path);
        return Err(error);
    }

    Ok(listener)
}

#[cfg(unix)]
fn validate_private_listener(callback_path: &Path) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};

    let metadata = std::fs::symlink_metadata(callback_path)
        .map_err(|error| format!("inspect private mount callback socket: {error}"))?;
    if !metadata.file_type().is_socket() {
        return Err("private mount callback path is not a socket".to_owned());
    }
    if metadata.uid() != nix::unistd::getuid().as_raw() {
        return Err("private mount callback socket is foreign-owned".to_owned());
    }
    if metadata.permissions().mode() & 0o777 != 0o600 {
        return Err("private mount callback socket is not owner-only".to_owned());
    }
    astrid_core::platform_fs::validate_no_extended_acl(callback_path)
        .map_err(|error| format!("validate private mount callback ACL: {error}"))?;
    let parent = callback_path
        .parent()
        .ok_or_else(|| "private mount callback socket has no parent".to_owned())?;
    astrid_core::platform_fs::validate_private_directory(parent)
        .map_err(|error| format!("validate private mount callback parent: {error}"))?;
    Ok(())
}

#[cfg(unix)]
fn private_mount_resource_path(mount_id: StorageMountId) -> Result<PathBuf, String> {
    #[cfg(target_os = "macos")]
    let temporary_root = "/private/tmp";
    #[cfg(not(target_os = "macos"))]
    let temporary_root = "/tmp";
    let root =
        PathBuf::from(temporary_root).join(format!("astrid-mounts-{}", nix::unistd::getuid()));
    astrid_core::platform_fs::ensure_private_directory(&root)
        .map_err(|error| format!("create private mount resource root: {error}"))?;
    Ok(root.join(mount_id.to_string()))
}

#[cfg(any(unix, windows))]
async fn serve_listener(
    kernel: std::sync::Weak<Kernel>,
    state: Arc<StorageMountLeaseState>,
    listener: LocalListener,
    listener_exit: watch::Sender<()>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let expiry_period = std::time::Duration::from_mins(1);
    let first_expiry_check = tokio::time::Instant::now()
        .checked_add(expiry_period)
        .expect("one-minute mount expiry interval must fit in a monotonic instant");
    let mut expiry_check = tokio::time::interval_at(first_expiry_check, expiry_period);
    expiry_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Windows acceptance claims a connected pipe, installs its replacement,
    // then pre-reads one byte before authenticating the client. Keep that one
    // future alive across harmless expiry ticks: recreating it on every
    // `select!` iteration could drop a claimed pipe and break a valid client.
    // Drop the socket before its completion sender, including on cancellation.
    let listener = (listener, listener_exit);
    let mut accepted = Box::pin(local_transport::accept(&listener.0));
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = async {
                // Both a shutdown signal and sender closure stop acceptance.
                drop(shutdown_rx.wait_for(|closed| *closed).await);
            } => break,
            _ = expiry_check.tick() => {
                if !state.is_live() {
                    break;
                }
            },
            Some(_) = connections.join_next(), if !connections.is_empty() => {},
            result = accepted.as_mut() => {
                accepted.set(local_transport::accept(&listener.0));
                match result {
                    Ok(stream) => {
                        let Some(kernel) = kernel.upgrade() else { break };
                        let state = Arc::clone(&state);
                        connections.spawn(handle_connection(kernel, state, stream));
                    },
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::UnexpectedEof | io::ErrorKind::WouldBlock
                        ) => {},
                    Err(_) => break,
                }
            }
        }
    }
    drop(accepted);
    state.revoked.store(true, Ordering::Release);
    state.shutdown_tx.send_replace(true);
    while connections.join_next().await.is_some() {}
    drop(listener);
    if let Some(kernel) = kernel.upgrade() {
        if let Err(error) = retire_lease(&kernel, &state).await {
            tracing::warn!(mount_id = %state.mount_id, %error, "Mount listener cleanup remains pending");
        }
    } else {
        wait_for_callbacks(&state).await;
        cleanup_resource(&state.resource_path, &state.callback_path);
    }
}

#[cfg(any(unix, windows))]
async fn handle_connection(
    kernel: Arc<Kernel>,
    state: Arc<StorageMountLeaseState>,
    mut stream: LocalStream,
) {
    let mut shutdown = state.shutdown_tx.subscribe();
    tokio::select! {
        biased;
        () = async { drop(shutdown.wait_for(|closed| *closed).await) } => {},
        () = async {
            loop {
                let Ok(Some(request)) = read_request(&mut stream).await else {
                    return;
                };
                let response = dispatch_request(&kernel, &state, request).await;
                if write_response(&mut stream, response).await.is_err() {
                    return;
                }
            }
        } => {},
    }
}

async fn dispatch_request(
    kernel: &Kernel,
    state: &Arc<StorageMountLeaseState>,
    callback: CallbackRequest,
) -> CallbackResponse {
    let request = callback.request;
    let request_id = request.request_id.clone();
    let outcome = if !state.is_live() {
        failure("stale-lease", "storage mount lease is expired or revoked")
    } else if !token_matches(&state.token_hash, &request.lease_token) {
        failure("unauthorized", "storage mount lease token is invalid")
    } else {
        execute_operation(kernel, state, request.operation).await
    };
    let response = StorageFilesystemResponseV1 {
        protocol_version: STORAGE_FILESYSTEM_PROTOCOL_V1,
        request_id,
        outcome,
    };
    match callback.response_version {
        STORAGE_FILESYSTEM_PROTOCOL_V1 => CallbackResponse::V1(response),
        STORAGE_FILESYSTEM_PROTOCOL_V2 => CallbackResponse::V2(response_v2(response)),
        _ => unreachable!("read_request validated the callback protocol version"),
    }
}

async fn execute_operation(
    kernel: &Kernel,
    state: &Arc<StorageMountLeaseState>,
    operation: StorageFilesystemOperationV1,
) -> StorageFilesystemOutcomeV1 {
    let Some(accepted) = AcceptedCallback::try_begin(state) else {
        return failure("stale-lease", "storage mount lease is expired or revoked");
    };
    if state.is_live() {
        state.renew();
    }
    if matches!(&operation, StorageFilesystemOperationV1::VolumeInfo) {
        let outcome = volume_info::read(kernel).await;
        let live = state.is_live();
        drop(accepted);
        return if live {
            outcome
        } else {
            failure("stale-lease", "storage mount lease is expired or revoked")
        };
    }
    let is_mutation = is_mutation(&operation);
    let is_sync = matches!(&operation, StorageFilesystemOperationV1::Sync);
    if is_mutation && state.access != StorageProviderAccessV1::ReadWrite {
        return failure("read-only", "storage mount lease is read-only");
    }
    let guard = if requires_mutation_serialization(&operation) {
        let guard = Arc::clone(&kernel.storage_mount_mutations)
            .lock_owned()
            .await;
        if !state.is_live() {
            return failure("stale-lease", "storage mount lease is expired or revoked");
        }
        Some(guard)
    } else {
        None
    };
    let Some(store) = kernel.principal_store.clone() else {
        return failure("unavailable", "native principal store is unavailable");
    };
    let owner = state.owner;
    let target = state.target.clone();
    let runtime_home = kernel.astrid_home.clone();
    let in_flight = is_mutation.then(|| InFlightMutation::begin(state));
    let state = Arc::clone(state);
    tokio::task::spawn_blocking(move || {
        // A cancelled waiter cannot join a blocking worker. The worker owns
        // serialization through both the filesystem effect and dirty accounting.
        let _guard = guard;
        let _accepted = accepted;
        let _in_flight = in_flight;
        #[cfg(test)]
        tokio::runtime::Handle::current().block_on(pause_mutation_for_test(&state));
        if !state.is_live() {
            return failure("stale-lease", "storage mount lease is expired or revoked");
        }
        let result = match target {
            StorageFilesystemTargetV1::OwnerRoot => {
                let filesystem = AstridFilesystem::new(store.content(), owner);
                if owner == StateOwner::System && is_mutation {
                    admin_projection::execute(&runtime_home, &store, operation)
                } else {
                    execute_blocking(&filesystem, operation)
                }
            },
            StorageFilesystemTargetV1::WorkspaceBranch { workspace } => {
                let branches = WorkspaceBranchStore::new(store.content());
                let filesystem = branches.filesystem(owner, workspace);
                execute_blocking(&filesystem, operation)
            },
            StorageFilesystemTargetV1::OwnerSubtree { prefix } => {
                if prefix == "shared" {
                    let filesystem = AstridFilesystem::new_fleet_shared(store.content(), owner);
                    execute_blocking(&filesystem, operation)
                } else {
                    let filesystem = PrefixedFilesystem {
                        inner: AstridFilesystem::new(store.content(), owner),
                        prefix,
                    };
                    execute_blocking(&filesystem, operation)
                }
            },
        };
        if !state.is_live() {
            return failure("stale-lease", "storage mount lease is expired or revoked");
        }
        if result.is_ok() && (is_mutation || is_sync) {
            state.dirty.store(is_mutation, Ordering::Release);
        }
        match result {
            Ok(success) => StorageFilesystemOutcomeV1::Success(success),
            Err(error) => map_filesystem_error(&error),
        }
    })
    .await
    .unwrap_or_else(|error| failure("internal", &format!("filesystem worker failed: {error}")))
}

#[cfg(test)]
async fn pause_mutation_for_test(state: &StorageMountLeaseState) {
    let gate = state
        .mutation_test_gate
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if let Some(gate) = gate {
        gate.entered.add_permits(1);
        tokio::time::timeout(std::time::Duration::from_secs(20), gate.release.acquire())
            .await
            .expect("test must release the filesystem worker")
            .unwrap()
            .forget();
    }
}

#[cfg(test)]
async fn pause_callback_wait_for_test(state: &StorageMountLeaseState) {
    let gate = state
        .callback_wait_gate
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if let Some(gate) = gate {
        gate.entered.add_permits(1);
        tokio::time::timeout(std::time::Duration::from_secs(20), gate.release.acquire())
            .await
            .expect("test must release the callback waiter")
            .unwrap()
            .forget();
    }
}

fn entry(value: &FilesystemEntry) -> StorageFilesystemEntryV1 {
    StorageFilesystemEntryV1 {
        name: value.name().to_owned(),
        kind: match value.kind() {
            FilesystemEntryKind::File => StorageFilesystemEntryKindV1::File,
            FilesystemEntryKind::Directory => StorageFilesystemEntryKindV1::Directory,
        },
        logical_bytes: value.logical_bytes(),
    }
}

fn map_filesystem_error(error: &FilesystemError) -> StorageFilesystemOutcomeV1 {
    let code = match error {
        FilesystemError::InvalidPath(_) => "invalid-path",
        FilesystemError::NotFound(_) => "not-found",
        FilesystemError::IsDirectory(_) => "is-directory",
        FilesystemError::NotDirectory(_) => "not-directory",
        FilesystemError::AlreadyExists(_) => "already-exists",
        FilesystemError::DirectoryNotEmpty(_) => "directory-not-empty",
        FilesystemError::NamespaceConflict(_) => "namespace-conflict",
        FilesystemError::Staging(_) => "staging",
        FilesystemError::Content(_) => "storage",
    };
    failure(code, &error.to_string())
}

fn failure(code: &str, message: &str) -> StorageFilesystemOutcomeV1 {
    StorageFilesystemOutcomeV1::Failure(StorageFilesystemFailureV1 {
        code: code.to_owned(),
        message: message.chars().take(1024).collect(),
    })
}

fn is_mutation(operation: &StorageFilesystemOperationV1) -> bool {
    matches!(
        operation,
        StorageFilesystemOperationV1::Write { .. }
            | StorageFilesystemOperationV1::SetLength { .. }
            | StorageFilesystemOperationV1::Create { .. }
            | StorageFilesystemOperationV1::Remove { .. }
            | StorageFilesystemOperationV1::Rename { .. }
    )
}

fn requires_mutation_serialization(operation: &StorageFilesystemOperationV1) -> bool {
    is_mutation(operation) || matches!(operation, StorageFilesystemOperationV1::Sync)
}

fn publish_issued_manifest(path: &Path, lease: &StorageMountLeaseV1) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(lease).map_err(io::Error::other)?;
    bytes.push(b'\n');
    cfg_select! {
        windows => astrid_core::platform_fs::atomic_create_private_file(path, &bytes),
        _ => astrid_core::platform_fs::atomic_write_private_file(path, &bytes),
    }
}

fn cleanup_resource(resource_path: &Path, callback_path: &Path) {
    let _ = local_transport::remove_endpoint(callback_path);
    #[cfg(windows)]
    if let Err(error) =
        astrid_core::platform_fs::retire_private_file_transaction_lock(resource_path)
    {
        tracing::warn!(directory = %resource_path.display(), %error, "storage mount transaction lock retirement deferred");
        return;
    }
    let _ = std::fs::remove_file(resource_path.join(LEASE_MANIFEST_NAME));
    let _ = std::fs::remove_dir(resource_path);
    // The parent is shared across leases (and Unix daemon processes). Another
    // creator may already hold it open before creating its UUID directory;
    // unlinking the empty parent here would make that mkdirat fail with ENOENT.
}

fn remove_mount_resources(resource_path: &Path, callback_path: &Path) -> io::Result<()> {
    let absent_ok = |result: io::Result<()>| {
        result.or_else(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(error)
            }
        })
    };
    absent_ok(local_transport::remove_endpoint(callback_path))?;
    #[cfg(windows)]
    astrid_core::platform_fs::retire_private_file_transaction_lock(resource_path)?;
    absent_ok(std::fs::remove_file(
        resource_path.join(LEASE_MANIFEST_NAME),
    ))?;
    absent_ok(std::fs::remove_dir(resource_path))
}

#[cfg(all(test, any(unix, windows)))]
mod tests;
