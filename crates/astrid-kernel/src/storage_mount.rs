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
use astrid_core::storage_provider::{
    StorageMountId, StorageProviderAccessV1, StorageProviderViewV1,
};
use astrid_storage::{
    AstridFilesystem, FilesystemEntry, FilesystemEntryKind, FilesystemError, FilesystemPath,
    OwnerSubtreeFilesystem, StateOwner, WorkspaceBranchStore,
};
use serde_json::json;
#[cfg(test)]
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::watch;

use crate::Kernel;
use crate::runtime_work::{OwnedWorkPermit, RuntimeWork, WorkPermit};

mod admin_projection;
mod callback_frame;
use callback_frame::{
    CallbackRequest, CallbackResponse, read_request, response_v2, write_response,
};
#[cfg(any(unix, windows))]
mod listener_preparation;
#[cfg(any(unix, windows))]
use listener_preparation::bind_private_listener;
mod lease_authority;
use lease_authority::callback::{
    Admission, Admitted, Destinations, Effect, Issued, OperationClass, admit_request,
    prepare_worker,
};
use lease_authority::destination::Backend;
use lease_authority::retirement::RegistryObservation;
use lease_authority::worker::{Queued, Worker};
use lease_authority::{
    LeaseAuthority, LeaseTarget, resolve_owner,
    subtree::{BoundSubtree, Subtree},
};
mod requester_lifecycle;
use requester_lifecycle::{Issue, Requester};
pub(crate) use requester_lifecycle::{PendingMountIssues, retire_disabled_alias, retire_requester};
#[cfg(target_os = "macos")]
mod callback_resolver;
mod expiry;
mod filesystem;
mod lease_token;
mod volume_info;
use expiry::LeaseExpiry;
use filesystem::{CallbackFilesystem, PrefixedFilesystem, execute_blocking};
use lease_token::{generate_lease_token, token_matches};
#[cfg(any(unix, windows))]
mod process_broker;
#[cfg(any(unix, windows))]
pub(crate) use process_broker::KernelProcessStorageMountBroker;
#[cfg(unix)]
pub(crate) use process_broker::inspect_previous_launches;
#[cfg(all(test, any(unix, windows)))]
pub(super) use process_broker::process_launch::validate_process_provider_ready;
#[cfg(all(test, any(unix, windows)))]
pub(super) use process_broker::{
    CachedProcessProjection, ProcessProjectionKey, cached_projection_mount,
    platform_process_provider_name, retry_failed_projection,
};

const MAX_CALLBACK_FRAME_BYTES: usize = 8 * 1024 * 1024;
pub(crate) type LiveMounts = Arc<dashmap::DashMap<StorageMountId, Arc<StorageMountLeaseState>>>;

/// Mount authority begins empty on every kernel boot. Files left by a
/// previous process are provider metadata and cannot populate these tables.
pub(crate) fn new_mount_authority() -> io::Result<(PendingMountIssues, LiveMounts)> {
    lease_authority::confirm_fresh_tables(
        PendingMountIssues::default(),
        Arc::new(dashmap::DashMap::new()),
        |pending: &PendingMountIssues| pending.lock().is_empty(),
        |live: &LiveMounts| live.is_empty(),
    )
    .ok_or_else(|| io::Error::other("fresh mount authority is not empty"))
}

const LEASE_MANIFEST_NAME: &str = "lease.json";
const STALE_LEASE: &str = "storage mount lease is expired or revoked";

struct LeaseScope {
    id: StorageMountId,
    requester: Requester,
    target: LeaseTarget,
}

struct MountBacking {
    home: astrid_core::dirs::AstridHome,
    store: Option<astrid_storage::RuntimePrincipalStore>,
    mutations: Arc<tokio::sync::Mutex<()>>,
}

struct MountWorkerDestination<'a> {
    lease: &'a StorageMountLeaseState,
    target: LeaseTarget,
    backing: &'a MountBacking,
}

// The async waiter owns only the join handle. A queued task owns one
// aggregate whose work resources drop before the last callback permit.
fn spawn_mount_worker<P, R>(
    payload: P,
    callback: OwnedWorkPermit,
    run: impl FnOnce(P, OwnedWorkPermit) -> R + Send + 'static,
) -> tokio::task::JoinHandle<R>
where
    P: Send + 'static,
    R: Send + 'static,
{
    lease_authority::worker::handoff(Queued::new(payload, callback), |work| {
        tokio::task::spawn_blocking(move || {
            let (payload, callback) = work.into_parts();
            run(payload, callback)
        })
    })
}

impl MountWorkerDestination<'_> {
    fn matches_guard(guard: &tokio::sync::OwnedMutexGuard<()>, destination: &Self) -> bool {
        Arc::ptr_eq(
            tokio::sync::OwnedMutexGuard::mutex(guard),
            &destination.backing.mutations,
        )
    }
}

/// In-memory authority fixed when a native filesystem lease is issued.
pub(crate) struct StorageMountLeaseState {
    view: StorageProviderViewV1,
    issued: Issued<LeaseScope, Arc<MountBacking>>,
    access: StorageProviderAccessV1,
    provider: String,
    mountpoint: PathBuf,
    resource_path: PathBuf,
    callback_path: PathBuf,
    token_hash: [u8; 32],
    expiry: LeaseExpiry,
    callbacks: Arc<RuntimeWork>,
    #[cfg(any(unix, windows))]
    connections: Arc<RuntimeWork>,
    dirty: AtomicBool,
    in_flight_mutations: AtomicU64,
    shutdown_tx: watch::Sender<bool>,
    #[cfg(any(unix, windows))]
    listener_exit: watch::Receiver<()>,
    #[cfg(test)]
    listener_exit_test_gate: std::sync::Mutex<Option<Arc<WorkerTestGate>>>,
    #[cfg(test)]
    connection_exit_test_gate: std::sync::Mutex<Option<Arc<WorkerTestGate>>>,
    #[cfg(test)]
    mutation_test_gate: std::sync::Mutex<Option<Arc<WorkerTestGate>>>,
    #[cfg(test)]
    effect_test_gate: std::sync::Mutex<Option<Arc<WorkerTestGate>>>,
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

#[cfg(test)]
struct WorkerTestGate {
    entered: tokio::sync::Semaphore,
    release: tokio::sync::Semaphore,
}

impl StorageMountLeaseState {
    fn is_live(&self) -> bool {
        self.callbacks.while_open(|| self.expiry.live()) == Some(true)
    }

    fn seal_callbacks(&self) {
        lease_authority::shutdown::seal_before_signal(
            self,
            |lease| lease.callbacks.seal(),
            |lease| {
                #[cfg(any(unix, windows))]
                lease.connections.seal();
                #[cfg(not(any(unix, windows)))]
                let _ = lease;
            },
            |lease| {
                lease.shutdown_tx.send_replace(true);
            },
        );
    }

    fn accept_callback(&self) -> Option<OwnedWorkPermit> {
        self.callbacks.admit_owned_if(|| self.expiry.live())
    }

    fn admit_effect(&self) -> Option<WorkPermit<'_>> {
        self.callbacks.admit_if(|| self.expiry.live())
    }

    fn with_reply_poll<T>(&self, requires_live: bool, poll: impl FnOnce() -> T) -> Option<T> {
        let observed = self.callbacks.while_open(|| {
            lease_authority::callback::poll_reply(requires_live, poll, |poll| {
                self.expiry.while_live(poll)
            })
        });
        lease_authority::callback::finish_reply_poll(observed)
    }

    #[cfg(test)]
    pub(crate) fn expire_for_test(&self) {
        self.expiry.elapse_idle_for_test();
    }

    fn renew(&self) {
        self.expiry.renew();
    }

    fn public_lease(&self, token: String) -> StorageMountLeaseV1 {
        StorageMountLeaseV1 {
            mount_id: self.issued.scope.id,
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
    let (requester_uid, allow_cross_owner) = authority.requester(kernel, &caller)?;
    let mount_id = StorageMountId::new();
    let requester = Requester::new(&caller, requester_uid);
    let issue = Issue::admit(kernel, mount_id, &caller, &requester).await?;
    let target = resolve_owner(
        kernel,
        &caller,
        requester_uid,
        allow_cross_owner,
        &view,
        target,
    )
    .await?;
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
        view,
        issued: Issued {
            scope: LeaseScope {
                id: mount_id,
                requester,
                target,
            },
            backing: Arc::new(MountBacking {
                home: kernel.astrid_home.clone(),
                store: kernel.principal_store.clone(),
                mutations: Arc::clone(&kernel.storage_mount_mutations),
            }),
        },
        access,
        provider,
        mountpoint,
        resource_path: resource_path.clone(),
        callback_path: callback_path.clone(),
        token_hash,
        expiry,
        callbacks: Arc::new(RuntimeWork::default()),
        #[cfg(any(unix, windows))]
        connections: Arc::new(RuntimeWork::default()),
        dirty: AtomicBool::new(false),
        in_flight_mutations: AtomicU64::new(0),
        shutdown_tx,
        #[cfg(any(unix, windows))]
        listener_exit: listener_exited,
        #[cfg(test)]
        listener_exit_test_gate: std::sync::Mutex::new(None),
        #[cfg(test)]
        connection_exit_test_gate: std::sync::Mutex::new(None),
        #[cfg(test)]
        mutation_test_gate: std::sync::Mutex::new(None),
        #[cfg(test)]
        effect_test_gate: std::sync::Mutex::new(None),
    });

    #[cfg(any(unix, windows))]
    return publish_mount(kernel, &issue, &state, token, shutdown_rx, listener_exit);
    #[cfg(not(any(unix, windows)))]
    Err("native mount callback transport is not implemented on this platform".to_owned())
}

#[cfg(any(unix, windows))]
fn publish_mount(
    kernel: &Arc<Kernel>,
    issue: &Issue<'_>,
    state: &Arc<StorageMountLeaseState>,
    token: String,
    shutdown_rx: watch::Receiver<bool>,
    listener_exit: watch::Sender<()>,
) -> Result<StorageMountLeaseV1, String> {
    let resource_path = state.resource_path.as_path();
    let callback_path = state.callback_path.as_path();
    let prepared = lease_authority::reservation::prepare_publication(
        bind_private_listener(resource_path, callback_path),
        (state, token),
        |(state, token): (&Arc<StorageMountLeaseState>, String)| {
            let lease = state.public_lease(token);
            write_private_manifest(&state.resource_path.join(LEASE_MANIFEST_NAME), &lease)
                .map_err(|error| format!("write private mount manifest: {error}"))?;
            Ok(lease)
        },
        |listener| rollback_private_listener(listener, resource_path, callback_path),
    );

    lease_authority::reservation::publish_prepared(
        prepared,
        |listener| {
            issue.install(kernel, state, listener, |published, listener| {
                astrid_runtime::spawn(serve_listener(
                    Arc::downgrade(kernel),
                    published,
                    MountedListener {
                        socket: listener,
                        exit: listener_exit,
                    },
                    shutdown_rx,
                ));
            })
        },
        "storage mount requester retired during issuance".to_owned(),
        |listener| rollback_private_listener(listener, resource_path, callback_path),
    )
}

/// Return non-secret status for a lease owned by the caller.
pub(crate) fn lease_status(
    kernel: &Kernel,
    caller: &PrincipalId,
    allow_cross_owner: bool,
    mount_id: StorageMountId,
) -> Result<serde_json::Value, String> {
    let state = owned_lease(kernel, caller, allow_cross_owner, mount_id)?;
    lease_authority::render_status(
        state.as_ref(),
        state.admit_effect(),
        |permit: &WorkPermit<'_>, state: &StorageMountLeaseState| {
            permit.belongs_to(&state.callbacks)
        },
        |_, state: &StorageMountLeaseState| {
            state.renew();
            json!({
                "mount_id": state.issued.scope.id,
                "view": state.view,
                "target": state.issued.scope.target.wire(),
                "access": state.access,
                "provider": state.provider,
                "mountpoint": state.mountpoint,
                "resource_path": state.resource_path,
                "callback_path": state.callback_path,
                "dirty": state.dirty.load(Ordering::Acquire),
                "in_flight_mutations": state.in_flight_mutations.load(Ordering::Acquire),
                "expires_at_epoch_secs": state.expiry.epoch_secs(),
            })
        },
    )
    .ok_or_else(|| STALE_LEASE.to_owned())
}

/// Flush one lease's authoritative owner store.
pub(crate) async fn sync_lease(
    kernel: &Kernel,
    caller: &PrincipalId,
    allow_cross_owner: bool,
    mount_id: StorageMountId,
) -> Result<StorageMountId, String> {
    let state = owned_lease(kernel, caller, allow_cross_owner, mount_id)?;
    let callback = state
        .accept_callback()
        .ok_or_else(|| STALE_LEASE.to_owned())?;
    let guard = Arc::clone(&state.issued.backing.mutations)
        .lock_owned()
        .await;
    if !state.is_live() {
        return Err(STALE_LEASE.to_owned());
    }
    if state.issued.backing.store.is_none() {
        return Err("native principal store is unavailable".to_owned());
    }
    spawn_mount_worker((state, guard), callback, |(state, guard), callback| {
        #[cfg(test)]
        tokio::runtime::Handle::current()
            .block_on(pause_worker_for_test(&state.mutation_test_gate));
        let destination = MountWorkerDestination {
            lease: &state,
            target: state.issued.scope.target,
            backing: &state.issued.backing,
        };
        let worker = prepare_worker(
            Some(guard),
            state.is_live(),
            destination,
            StorageFilesystemOperationV1::Sync,
            MountWorkerDestination::matches_guard,
        )
        .ok_or_else(|| STALE_LEASE.to_owned())?;
        let worker = worker
            .retain_matching(callback, |permit, (destination, _, _)| {
                permit.belongs_to(&destination.lease.callbacks)
            })
            .ok_or_else(|| STALE_LEASE.to_owned())?;
        worker
            .run_matching(
                state.admit_effect(),
                |permit, (destination, _, _)| permit.belongs_to(&destination.lease.callbacks),
                |_, _, (destination, _, _)| {
                    let lease = destination.lease;
                    lease_authority::worker::sync_selected(
                        lease.issued.scope.id,
                        lease,
                        destination.target,
                        destination.backing,
                        sync_selected_backing,
                        |lease: &StorageMountLeaseState| {
                            lease.dirty.store(false, Ordering::Release);
                            lease.renew();
                        },
                    )
                },
            )
            .unwrap_or_else(|| Err(STALE_LEASE.to_owned()))
    })
    .await
    .map_err(|error| format!("mount sync worker failed: {error}"))?
}

fn sync_selected_backing(target: LeaseTarget, backing: &MountBacking) -> Result<(), String> {
    let store = backing
        .store
        .as_ref()
        .ok_or_else(|| "native principal store is unavailable".to_owned())?;
    match target {
        LeaseTarget::OwnerRoot(owner) => AstridFilesystem::new(store.content(), owner.into())
            .sync()
            .map_err(|error| error.to_string()),
        LeaseTarget::WorkspaceBranch(owner, workspace) => {
            WorkspaceBranchStore::new(store.content())
                .filesystem(owner.into(), workspace)
                .sync()
                .map_err(|error| error.to_string())
        },
        LeaseTarget::Subtree(BoundSubtree::FleetShared(uid)) => {
            AstridFilesystem::new_fleet_shared(store.content(), StateOwner::Fleet(uid))
                .sync()
                .map_err(|error| error.to_string())
        },
        LeaseTarget::Subtree(BoundSubtree::PrincipalHome(uid)) => {
            PrefixedFilesystem::principal_home(AstridFilesystem::new(
                store.content(),
                StateOwner::Principal(uid),
            ))
            .sync()
            .map_err(|error| error.to_string())
        },
    }
}

/// The mount selected by a completed explicit revocation.
#[derive(Debug)]
pub(crate) struct MountRevocation {
    mount_id: StorageMountId,
}

pub(crate) use lease_authority::retirement::render_revocation;

impl MountRevocation {
    pub(crate) fn mount_id(self) -> StorageMountId {
        self.mount_id
    }
}

/// Revoke one lease and drain its accepted callbacks before cleanup.
pub(crate) async fn revoke_lease(
    kernel: &Kernel,
    caller: &PrincipalId,
    allow_cross_owner: bool,
    mount_id: StorageMountId,
) -> Result<MountRevocation, String> {
    let state = lease_authority::retirement::retirement_target(
        lookup_lease(kernel, caller, allow_cross_owner, mount_id),
        || format!("storage mount lease {mount_id} was not found"),
    )?;
    lease_authority::shutdown::check_retirement(
        &mount_id,
        retire_lease(Some(kernel), &state).await,
        |receipt| receipt.mount_id,
        || format!("storage mount {mount_id} retirement returned a different identity"),
    )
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
        Some(state) => retire_lease(Some(kernel), &state).await.map(|_| ()),
    }
}

/// Seal the exact live projection leases before awaiting any retirement.
#[cfg(any(unix, windows))]
async fn retire_projection_mounts(
    kernel: &Kernel,
    branch: StorageMountId,
    owner: Option<StorageMountId>,
    shared: Option<StorageMountId>,
) -> Result<(), String> {
    let ids = lease_authority::shutdown::projection_ids(branch, owner, shared);
    let snapshot = {
        let _issues = kernel.pending_mount_issues.lock();
        let lookup = |id: StorageMountId| {
            let Some(row) = kernel.storage_mounts.get(&id) else {
                return Ok(None);
            };
            lease_authority::shutdown::check_retirement(
                &id,
                Ok(Arc::clone(row.value())),
                |lease| lease.issued.scope.id,
                || format!("storage mount registry row {id} has a different lease identity"),
            )
            .map(Some)
        };
        let branch = lease_authority::shutdown::projection_slot(ids[0], lookup)?;
        let owner = lease_authority::shutdown::projection_slot(ids[1], lookup)?;
        let shared = lease_authority::shutdown::projection_slot(ids[2], lookup)?;
        lease_authority::shutdown::projection_snapshot(branch, owner, shared)
    };
    let sealed = lease_authority::shutdown::seal_snapshot(snapshot, |lease| {
        StorageMountLeaseState::seal_callbacks(lease);
    });
    retire_mount_snapshot(kernel, sealed).await
}

fn lookup_lease(
    kernel: &Kernel,
    caller: &PrincipalId,
    allow_cross_owner: bool,
    mount_id: StorageMountId,
) -> Result<Option<Arc<StorageMountLeaseState>>, String> {
    lease_authority::resolve_live_entry(
        &mount_id,
        |id: &StorageMountId| {
            kernel
                .storage_mounts
                .get(id)
                .map(|entry| Arc::clone(entry.value()))
        },
        |state: Arc<StorageMountLeaseState>| {
            let issued = state
                .issued
                .scope
                .requester
                .uid()
                .map(|uid| *uid.as_bytes());
            lease_authority::select_management_lease(state, issued, allow_cross_owner, || {
                kernel
                    .principal_directory
                    .uid_for(caller)
                    .ok()
                    .map(|uid| *uid.as_bytes())
            })
            .ok_or_else(|| "storage mount lease belongs to another principal".to_owned())
        },
    )
}

fn owned_lease(
    kernel: &Kernel,
    caller: &PrincipalId,
    allow_cross_owner: bool,
    mount_id: StorageMountId,
) -> Result<Arc<StorageMountLeaseState>, String> {
    lease_authority::require_live_entry(
        lookup_lease(kernel, caller, allow_cross_owner, mount_id),
        || format!("storage mount lease {mount_id} was not found"),
        STALE_LEASE.to_owned(),
        |lease: &Arc<StorageMountLeaseState>| lease.is_live(),
    )
}

/// Drain native mounts after consuming this kernel's lifecycle drain evidence.
#[cfg(not(target_family = "wasm"))]
pub(crate) async fn drain_shutdown_mounts(
    kernel: &Kernel,
    drained: crate::runtime_work::DrainedWork<'_>,
) -> astrid_storage::StorageResult<()> {
    let sealed = drained.select(&kernel.runtime_work, kernel, |kernel| {
        lease_authority::shutdown::select_and_seal(
            kernel,
            |kernel| {
                let _issues = kernel.pending_mount_issues.lock();
                kernel
                    .storage_mounts
                    .iter()
                    .map(|entry| Arc::clone(entry.value()))
                    .collect()
            },
            |lease| StorageMountLeaseState::seal_callbacks(lease),
        )
    });
    retire_mount_snapshot(kernel, sealed)
        .await
        .map_err(astrid_storage::StorageError::Internal)
}

/// Each entry already has its admission sealed by the snapshot producer.
/// Drain all entries even when cleanup fails for an earlier lease.
async fn retire_mount_snapshot(
    kernel: &Kernel,
    leases: Vec<Arc<StorageMountLeaseState>>,
) -> Result<(), String> {
    let mut failures = Vec::new();
    for lease in leases {
        let id = lease.issued.scope.id;
        let outcome = lease_authority::shutdown::check_retirement(
            &id,
            retire_lease(Some(kernel), &lease).await,
            |receipt| receipt.mount_id,
            || format!("storage mount {id} retirement returned a different identity"),
        );
        lease_authority::shutdown::record_retirement(&mut failures, outcome);
    }
    lease_authority::shutdown::finish_retirement(failures, |errors| errors.join("; "))
}

#[cfg(not(target_family = "wasm"))]
pub(crate) use lease_authority::shutdown::combine_producer_results;

async fn retire_lease(
    kernel: Option<&Kernel>,
    state: &Arc<StorageMountLeaseState>,
) -> Result<MountRevocation, String> {
    state.seal_callbacks();
    // A callback waiting for the mutation lock still owns its lease permit.
    // Drain without either the mutation lock or the issue reservation lock.
    let callbacks = state.callbacks.close_and_drain().await;
    #[cfg(any(unix, windows))]
    let (listener, connections) = {
        let listener = wait_for_mount_listener_exit(state.as_ref()).await;
        (listener, state.connections.close_and_drain().await)
    };
    remove_retired_lease(
        kernel,
        state,
        MountDrain {
            callbacks,
            #[cfg(any(unix, windows))]
            listener,
            #[cfg(any(unix, windows))]
            connections,
        },
    )
}

#[cfg(any(unix, windows))]
async fn wait_for_mount_listener_exit(state: &StorageMountLeaseState) -> &StorageMountLeaseState {
    let (state, receiver) = lease_authority::retirement::select_listener_exit(
        state,
        |lease: &StorageMountLeaseState| lease.listener_exit.clone(),
    );
    observe_mount_listener_exit(state, receiver).await
}

#[cfg(any(unix, windows))]
async fn observe_mount_listener_exit<L>(lease: L, mut exit: watch::Receiver<()>) -> L {
    // Only sender closure witnesses listener exit. Values carry no evidence.
    let observation = exit.wait_for(|()| false).await.map_err(|_| ());
    lease_authority::retirement::observe_listener_exit(lease, &observation)
        .expect("a false listener exit predicate cannot observe a successful value")
}

struct MountDrain<'a> {
    callbacks: crate::runtime_work::DrainedWork<'a>,
    #[cfg(any(unix, windows))]
    listener: &'a StorageMountLeaseState,
    #[cfg(any(unix, windows))]
    connections: crate::runtime_work::DrainedWork<'a>,
}

impl MountDrain<'_> {
    fn acknowledge(
        self,
        state: &Arc<StorageMountLeaseState>,
    ) -> Option<(StorageMountId, &Arc<StorageMountLeaseState>)> {
        let subject = (state.issued.scope.id, state);
        #[cfg(any(unix, windows))]
        {
            lease_authority::retirement::acknowledge_listener_drain(
                std::ptr::eq(self.listener, state.as_ref()),
                subject,
                |subject| {
                    self.connections.acknowledge_matching(
                        &state.connections,
                        self.callbacks,
                        &state.callbacks,
                        subject,
                    )
                },
            )
        }
        #[cfg(not(any(unix, windows)))]
        Some(self.callbacks.acknowledge(&state.callbacks, subject))
    }
}

fn remove_retired_lease(
    kernel: Option<&Kernel>,
    state: &Arc<StorageMountLeaseState>,
    drained: MountDrain<'_>,
) -> Result<MountRevocation, String> {
    let (id, state) = drained
        .acknowledge(state)
        .ok_or_else(|| "mount retirement received drain evidence for another lease".to_owned())?;
    // Keep path cleanup ordered against reserving the same mount ID again.
    let _issues = kernel.map(|kernel| kernel.pending_mount_issues.lock());
    let observation = match kernel {
        None => RegistryObservation::Selected,
        Some(kernel) => {
            let current = kernel.storage_mounts.get(&id);
            RegistryObservation::observe(
                current.as_ref().map(dashmap::mapref::one::Ref::value),
                &state,
                |left, right| Arc::ptr_eq(left, right),
            )
        },
    };
    lease_authority::retirement::cleanup_and_acknowledge(
        id,
        state,
        observation,
        format!("storage mount {id} was replaced during retirement"),
        |retired| {
            remove_mount_resources(&retired.resource_path, &retired.callback_path)
                .map_err(|error| format!("clean up storage mount {id}: {error}"))
        },
        |id, retired| {
            if let Some(kernel) = kernel
                && kernel
                    .storage_mounts
                    .remove_if(id, |_, current| Arc::ptr_eq(current, retired))
                    .is_none()
            {
                return Err(format!("storage mount {id} removal was not confirmed"));
            }
            Ok(())
        },
    )
    .map(|mount_id| MountRevocation { mount_id })
}

#[cfg(unix)]
fn private_mount_resource_root() -> PathBuf {
    #[cfg(target_os = "macos")]
    let temporary_root = "/private/tmp";
    #[cfg(not(target_os = "macos"))]
    let temporary_root = "/tmp";
    PathBuf::from(temporary_root).join(format!("astrid-mounts-{}", nix::unistd::getuid()))
}

#[cfg(unix)]
fn private_mount_resource_path(mount_id: StorageMountId) -> Result<PathBuf, String> {
    let root = private_mount_resource_root();
    astrid_core::platform_fs::ensure_private_directory(&root)
        .map_err(|error| format!("create private mount resource root: {error}"))?;
    Ok(root.join(mount_id.to_string()))
}

/// Drop the native listener before closing its completion channel.
#[cfg(any(unix, windows))]
struct MountedListener {
    socket: LocalListener,
    exit: watch::Sender<()>,
}

#[cfg(any(unix, windows))]
async fn serve_listener(
    kernel: std::sync::Weak<Kernel>,
    state: Arc<StorageMountLeaseState>,
    listener: MountedListener,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    use lease_authority::retirement::{ListenerPoll, accept_outcome, expiry_ends_listener};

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
    let mut accepted = Box::pin(local_transport::accept(&listener.socket));
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = async { drop(shutdown_rx.wait_for(|closed| *closed).await) } => break,
            _ = expiry_check.tick() => {
                if expiry_ends_listener(state.as_ref(), StorageMountLeaseState::is_live) {
                    break;
                }
            },
            Some(_) = connections.join_next(), if !connections.is_empty() => {},
            result = accepted.as_mut() => {
                accepted.set(local_transport::accept(&listener.socket));
                match accept_outcome(result, |error: &io::Error| {
                    matches!(error.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::WouldBlock)
                }) {
                    ListenerPoll::Accepted(stream) => {
                        let Some((kernel, stream, permit)) = lease_authority::retirement::handoff_connection(
                            kernel.upgrade(), stream, || state.connections.admit_owned_if(|| true), drop,
                        ) else { break };
                        if lease_authority::retirement::start_connection(
                            (kernel, stream, permit),
                            Arc::clone(&state),
                            |permit: &OwnedWorkPermit, lease: &Arc<StorageMountLeaseState>| {
                                permit.belongs_to(&lease.connections)
                            },
                            |kernel, state, stream, permit| connections.spawn(handle_connection(
                                kernel, MountedConnection { stream, permit, state },
                            )),
                            |stream, permit| drop((stream, permit)),
                        ).is_none() { break }
                    },
                    ListenerPoll::Retry => {},
                    ListenerPoll::Retire => break,
                }
            }
        }
    }
    // Release a possibly claimed transport before waking admitted handlers.
    // Accepted workers remain counted by the separate callback gate.
    lease_authority::retirement::close_before_release(
        accepted,
        state.as_ref(),
        drop,
        |lease, ()| lease.seal_callbacks(),
    );
    while connections.join_next().await.is_some() {}
    #[cfg(test)]
    {
        let pause = state.listener_exit_test_gate.lock().unwrap().take();
        if let Some(pause) = pause {
            pause.entered.add_permits(1);
            pause.release.acquire().await.unwrap().forget();
        }
    }
    let MountedListener { socket, exit } = listener;
    lease_authority::retirement::close_before_release(socket, exit, drop, |exit, ()| drop(exit));
    if let Err(error) = retire_lease(kernel.upgrade().as_deref(), &state).await {
        tracing::warn!(mount_id = %state.issued.scope.id, %error, "Mount listener could not finish cleanup");
    }
}

/// Cancellation drops the socket before releasing its connection permit.
#[cfg(any(unix, windows))]
struct MountedConnection {
    stream: LocalStream,
    permit: OwnedWorkPermit,
    state: Arc<StorageMountLeaseState>,
}

#[cfg(any(unix, windows))]
async fn handle_connection(
    // Keep the issuing kernel alive for this connection.
    _kernel: Arc<Kernel>,
    mut connection: MountedConnection,
) {
    let state = &connection.state;
    let mut shutdown = state.shutdown_tx.subscribe();
    tokio::select! {
        biased;
        _ = shutdown.wait_for(|closed| *closed) => {},
        () = async {
            loop {
                let read = read_request(&mut connection.stream).await;
                let Some(request) = lease_authority::callback::decoded_request(read) else {
                    return;
                };
                let response = dispatch_request(state, request).await;
                if write_response(&mut connection.stream, response).await.is_err() {
                    return;
                }
            }
        } => {},
    }
    #[cfg(test)]
    pause_worker_for_test(&state.connection_exit_test_gate).await;
    let MountedConnection { stream, permit, .. } = connection;
    lease_authority::retirement::close_before_release(stream, permit, drop, |permit, ()| {
        drop(permit);
    });
}

async fn dispatch_request(
    state: &Arc<StorageMountLeaseState>,
    callback: CallbackRequest,
) -> lease_authority::callback::BoundReply<&StorageMountLeaseState, CallbackResponse> {
    let request = callback.request;
    let live = state.is_live();
    let authenticated = lease_authority::callback::authenticates_live_lease(live, || {
        token_matches(&state.token_hash, &request.lease_token)
    });
    let (request_id, admission) = admit_request(
        request.request_id,
        state.issued.bind(state),
        live,
        authenticated,
        state.access == StorageProviderAccessV1::ReadWrite,
        request.operation,
    );
    let outcome = match admission {
        Admission::Stale => failure("stale-lease", STALE_LEASE),
        Admission::Unauthorized => failure("unauthorized", "storage mount lease token is invalid"),
        Admission::ReadOnly => {
            if let Some(_permit) = state.admit_effect() {
                state.renew();
                failure("read-only", "storage mount lease is read-only")
            } else {
                failure("stale-lease", STALE_LEASE)
            }
        },
        Admission::Accepted(operation) => execute_operation(operation).await,
    };
    let response = StorageFilesystemResponseV1 {
        protocol_version: STORAGE_FILESYSTEM_PROTOCOL_V1,
        request_id,
        outcome,
    };
    let reply = match callback.response_version {
        STORAGE_FILESYSTEM_PROTOCOL_V1 => CallbackResponse::V1(response),
        STORAGE_FILESYSTEM_PROTOCOL_V2 => CallbackResponse::V2(response_v2(response)),
        _ => unreachable!("read_request validated the callback protocol version"),
    };
    lease_authority::callback::BoundReply::new(state.as_ref(), reply)
}

type CallbackAdmission<'a> = Admitted<
    Destinations<&'a Arc<StorageMountLeaseState>, &'a LeaseScope, &'a Arc<MountBacking>>,
    StorageFilesystemOperationV1,
>;

async fn execute_volume(
    state: &Arc<StorageMountLeaseState>,
    backing: &Arc<MountBacking>,
) -> StorageFilesystemOutcomeV1 {
    let Some(callback) = state.accept_callback() else {
        return failure("stale-lease", STALE_LEASE);
    };
    state.renew();
    let state = Arc::clone(state);
    let backing = Arc::clone(backing);
    spawn_mount_worker((state, backing), callback, |(state, backing), callback| {
        let Some(worker) = Worker::new((), (&state, &backing))
            .retain_matching(callback, |permit, (state, _)| {
                permit.belongs_to(&state.callbacks)
            })
        else {
            return failure("stale-lease", STALE_LEASE);
        };
        worker
            .run_matching(
                state.admit_effect(),
                |permit, (state, _)| permit.belongs_to(&state.callbacks),
                |_, _, (_, backing)| volume_info::read(&backing.home),
            )
            .unwrap_or_else(|| failure("stale-lease", STALE_LEASE))
    })
    .await
    .unwrap_or_else(|error| failure("internal", &format!("volume worker failed: {error}")))
}

async fn execute_operation(admission: CallbackAdmission<'_>) -> StorageFilesystemOutcomeV1 {
    let (state, target, backing, operation, class) = match admission.into_effect() {
        Effect::Volume(state, _, backing) => return execute_volume(state, backing).await,
        Effect::Filesystem(state, scope, backing, operation, class) => {
            (state, scope.target, backing, operation, class)
        },
    };
    let Some(callback) = state.accept_callback() else {
        return failure("stale-lease", STALE_LEASE);
    };
    state.renew();
    let is_mutation = class.records_mutation();
    let guard = if class.requires_serialization() {
        Some(Arc::clone(&backing.mutations).lock_owned().await)
    } else {
        None
    };
    let live_after_wait = guard.is_none() || state.is_live();
    let state = Arc::clone(state);
    // Keep the admitted backing used to acquire the guard with the effect.
    let backing = Arc::clone(backing);
    let in_flight = is_mutation.then(|| InFlightMutation::begin(&state));
    let payload = (state, backing, guard, in_flight, target, operation);
    spawn_mount_worker(
        payload,
        callback,
        move |(state, backing, guard, in_flight, target, operation), callback| {
            let destination = MountWorkerDestination {
                lease: &state,
                target,
                backing: &backing,
            };
            let matches = MountWorkerDestination::matches_guard;
            let Some(worker) =
                prepare_worker(guard, live_after_wait, destination, operation, matches)
            else {
                return failure("stale-lease", STALE_LEASE);
            };
            if backing.store.is_none() {
                return failure("unavailable", "native principal store is unavailable");
            }
            #[cfg(test)]
            if is_mutation {
                tokio::runtime::Handle::current()
                    .block_on(pause_worker_for_test(&state.mutation_test_gate));
            }
            let Some(worker) = worker
                .retain_matching((in_flight, callback), |(_, permit), (destination, _, _)| {
                    permit.belongs_to(&destination.lease.callbacks)
                })
            else {
                return failure("stale-lease", STALE_LEASE);
            };
            worker
                .run_matching(
                    state.admit_effect(),
                    |permit, (destination, _, _)| permit.belongs_to(&destination.lease.callbacks),
                    |_, _, (destination, operation, class)| {
                        execute_prepared_filesystem(&destination, operation, class)
                    },
                )
                .unwrap_or_else(|| failure("stale-lease", STALE_LEASE))
        },
    )
    .await
    .unwrap_or_else(|error| failure("internal", &format!("filesystem worker failed: {error}")))
}

fn execute_prepared_filesystem(
    destination: &MountWorkerDestination<'_>,
    operation: StorageFilesystemOperationV1,
    class: OperationClass,
) -> StorageFilesystemOutcomeV1 {
    let MountWorkerDestination {
        lease: state,
        target,
        backing,
    } = destination;
    let (backing, backend) = target.backend_on(*backing, operation);
    let Some(store) = &backing.store else {
        return failure("unavailable", "native principal store is unavailable");
    };
    #[cfg(test)]
    tokio::runtime::Handle::current().block_on(pause_worker_for_test(&state.effect_test_gate));
    let result = match backend {
        Backend::SystemProjection(operation) => {
            admin_projection::execute(&backing.home, store, operation)
        },
        Backend::InvalidPath => {
            return failure("invalid-path", "storage mount path must be canonical");
        },
        Backend::ReadOnlyPublication => {
            return failure(
                "read-only",
                "capsule publications require the capsule registry",
            );
        },
        Backend::Filesystem(LeaseTarget::OwnerRoot(owner), operation) => {
            let filesystem = AstridFilesystem::new(store.content(), owner.into());
            execute_blocking(&filesystem, operation)
        },
        Backend::Filesystem(LeaseTarget::WorkspaceBranch(owner, workspace), operation) => {
            let branches = WorkspaceBranchStore::new(store.content());
            let filesystem = branches.filesystem(owner.into(), workspace);
            execute_blocking(&filesystem, operation)
        },
        Backend::Filesystem(LeaseTarget::Subtree(BoundSubtree::FleetShared(uid)), operation) => {
            let filesystem =
                AstridFilesystem::new_fleet_shared(store.content(), StateOwner::Fleet(uid));
            execute_blocking(&filesystem, operation)
        },
        Backend::Filesystem(LeaseTarget::Subtree(BoundSubtree::PrincipalHome(uid)), operation) => {
            execute_home_mount(store.content(), uid, operation)
        },
    };
    let result = class.finish(result, |update| {
        if let Some(dirty) = update {
            state.dirty.store(dirty, Ordering::Release);
        }
    });
    lease_authority::callback::render_result(result, StorageFilesystemOutcomeV1::Success, |error| {
        map_filesystem_error(&error)
    })
}

fn execute_home_mount(
    content: Arc<astrid_storage::principal_state::NativePrincipalContentStore>,
    uid: astrid_core::PrincipalUid,
    operation: StorageFilesystemOperationV1,
) -> Result<StorageFilesystemSuccessV1, FilesystemError> {
    let filesystem = PrefixedFilesystem::principal_home(AstridFilesystem::new(
        content,
        StateOwner::Principal(uid),
    ));
    execute_blocking(&filesystem, operation)
}

#[cfg(test)]
async fn pause_worker_for_test(gate: &std::sync::Mutex<Option<Arc<WorkerTestGate>>>) {
    let gate = gate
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

fn write_private_manifest(path: &Path, lease: &StorageMountLeaseV1) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(lease).map_err(io::Error::other)?;
    bytes.push(b'\n');
    astrid_core::platform_fs::atomic_write_private_file(path, &bytes)
}

#[cfg(any(unix, windows))]
fn rollback_private_listener(listener: LocalListener, resource_path: &Path, callback_path: &Path) {
    lease_authority::retirement::close_before_release(
        listener,
        (resource_path, callback_path),
        drop,
        |(root, endpoint), ()| cleanup_resource(root, endpoint),
    );
}

fn cleanup_resource(resource_path: &Path, callback_path: &Path) {
    let _ = local_transport::remove_endpoint(callback_path);
    let _ = std::fs::remove_file(resource_path.join(LEASE_MANIFEST_NAME));
    let _ = std::fs::remove_dir(resource_path);
    // The parent is shared across leases (and Unix daemon processes). Another
    // creator may already hold it open before creating its UUID directory;
    // unlinking the empty parent here would make that mkdirat fail with ENOENT.
}

/// Retired lease cleanup is retryable. Treat a missing path as completed.
fn remove_mount_resources(resource_path: &Path, callback_path: &Path) -> io::Result<()> {
    let absent_ok = |result: io::Result<()>| {
        let absent = matches!(&result, Err(error) if error.kind() == io::ErrorKind::NotFound);
        lease_authority::retirement::absent_is_removed(result, absent)
    };
    let endpoint = absent_ok(local_transport::remove_endpoint(callback_path));
    let manifest = lease_authority::retirement::remove_after(endpoint, resource_path, |root| {
        absent_ok(std::fs::remove_file(root.join(LEASE_MANIFEST_NAME)))
    });
    lease_authority::retirement::remove_after(manifest, resource_path, |root| {
        absent_ok(std::fs::remove_dir(root))
    })
}

#[cfg(all(test, any(unix, windows)))]
mod tests;
