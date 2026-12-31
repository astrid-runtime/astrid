//! Serve and dispatch callbacks against the selected live filesystem lease.

use super::callback_frame::{CallbackRequest, CallbackResponse, build_response};
#[cfg(any(unix, windows))]
use super::callback_frame::{read_request, write_selected_response};
use std::io;
use std::sync::{Arc, atomic::Ordering};

#[cfg(test)]
use super::pause_worker_for_test;
#[cfg(any(unix, windows))]
use super::retire_lease;
use super::{
    InFlightMutation, LeaseScope, MountBacking, MountWorkerDestination, STALE_LEASE,
    StorageMountLeaseState, admin_projection, spawn_mount_worker, volume_info,
};
#[cfg(any(unix, windows))]
use crate::{Kernel, runtime_work::OwnedWorkPermit};
#[cfg(any(unix, windows))]
use astrid_core::local_transport::{self, LocalListener, LocalStream};
use astrid_core::storage_filesystem::{
    StorageFilesystemEntryKindV1, StorageFilesystemEntryV1, StorageFilesystemFailureV1,
    StorageFilesystemOperationV1, StorageFilesystemOutcomeV1, StorageFilesystemSuccessV1,
};
use astrid_core::storage_provider::StorageProviderAccessV1;
use astrid_storage::{
    AstridFilesystem, FilesystemEntry, FilesystemEntryKind, FilesystemError, StateOwner,
    WorkspaceBranchStore,
};
#[cfg(any(unix, windows))]
use tokio::sync::watch;

use super::filesystem::{PrefixedFilesystem, execute_blocking};
use super::lease_authority::callback::{
    Admission, Admitted, Destinations, Effect, admit_request, prepare_worker,
};
use super::lease_authority::{
    self, LeaseTarget, destination::Backend, subtree::BoundSubtree, worker::Worker,
};
use super::lease_token::token_matches;

/// Keep the listener and its completion sender with their issuing lease.
/// Close the native listener before dropping the sender.
#[cfg(any(unix, windows))]
pub(super) struct MountedListener {
    transport: Option<(LocalListener, watch::Sender<()>)>,
    state: Arc<StorageMountLeaseState>,
}

#[cfg(any(unix, windows))]
impl MountedListener {
    pub(super) fn new(
        state: Arc<StorageMountLeaseState>,
        socket: LocalListener,
        exit: watch::Sender<()>,
    ) -> Self {
        let (state, transport) =
            lease_authority::reservation::bind_listener_transport(state, socket, exit);
        Self { transport, state }
    }

    fn socket(&self) -> &LocalListener {
        let (socket, _) = self.transport.as_ref().expect("mounted listener is open");
        socket
    }

    fn close(&mut self) -> Option<&Arc<StorageMountLeaseState>> {
        lease_authority::retirement::close_bound_listener(
            &mut self.transport,
            &self.state,
            drop,
            |exit, ()| drop(exit),
        )
    }
}

#[cfg(any(unix, windows))]
impl Drop for MountedListener {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

#[cfg(any(unix, windows))]
pub(super) async fn serve_listener(
    kernel: std::sync::Weak<Kernel>,
    mut listener: MountedListener,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    use lease_authority::retirement::{ListenerPoll, accept_outcome, expiry_ends_listener};

    let state = Arc::clone(&listener.state);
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
    let mut accepted = Box::pin(local_transport::accept(listener.socket()));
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
                accepted.set(local_transport::accept(listener.socket()));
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
                                kernel, MountedConnection { transport: Some((stream, permit)), state },
                            )),
                            |stream, permit| {
                                lease_authority::retirement::close_before_release(
                                    stream, permit, drop, |permit, ()| drop(permit),
                                );
                            },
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
    let joined = loop {
        let next = connections.join_next().await;
        match lease_authority::worker::JoinedConnections::observe(
            connections,
            next.as_ref(),
            tokio::task::JoinSet::is_empty,
        ) {
            Ok(joined) => break joined,
            Err(pending) => connections = pending,
        }
    };
    #[cfg(test)]
    {
        let pause = state.listener_exit_test_gate.lock().unwrap().take();
        if let Some(pause) = pause {
            pause.entered.add_permits(1);
            pause.release.acquire().await.unwrap().forget();
        }
    }
    let retired = joined
        .close_listener(&mut listener, |connections, listener| {
            drop(connections);
            MountedListener::close(listener)
        })
        .expect("running mount listener owns its transport");
    if let Err(error) = retire_lease(kernel.upgrade().as_deref(), retired).await {
        tracing::warn!(mount_id = %state.issued.scope.id, %error, "Mount listener could not finish cleanup");
    }
}

/// Cancellation drops the socket before releasing its connection permit.
#[cfg(any(unix, windows))]
struct MountedConnection {
    transport: Option<(LocalStream, OwnedWorkPermit)>,
    state: Arc<StorageMountLeaseState>,
}

#[cfg(any(unix, windows))]
impl MountedConnection {
    fn close(&mut self) {
        lease_authority::retirement::close_transport_once(
            &mut self.transport,
            drop,
            |permit, ()| drop(permit),
        );
    }
}

#[cfg(any(unix, windows))]
impl Drop for MountedConnection {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(any(unix, windows))]
async fn handle_connection(
    // Keep the issuing kernel alive for this connection.
    _kernel: Arc<Kernel>,
    mut connection: MountedConnection,
) {
    let state = &connection.state;
    let (stream, _) = connection
        .transport
        .as_mut()
        .expect("accepted mount callback owns a socket");
    let mut shutdown = state.shutdown_tx.subscribe();
    tokio::select! {
        biased;
        _ = shutdown.wait_for(|closed| *closed) => {},
        () = async {
            loop {
                let read = read_request(&mut *stream).await;
                let Some(request) = lease_authority::callback::decoded_request(read) else {
                    return;
                };
                let response = dispatch_request(state, request).await;
                let Some(selected) = select_reply_for_connection(
                    state,
                    &mut *stream,
                    response,
                ) else {
                    return;
                };
                if write_selected_response(selected).await.is_err() {
                    return;
                }
            }
        } => {},
    }
    #[cfg(test)]
    pause_worker_for_test(&state.connection_exit_test_gate).await;
    connection.close();
}

#[cfg(any(unix, windows))]
pub(super) fn select_reply_for_connection<'a, S>(
    connection: &'a StorageMountLeaseState,
    stream: S,
    reply: lease_authority::callback::BoundReply<&'a StorageMountLeaseState, CallbackResponse>,
) -> Option<
    lease_authority::callback::SelectedConnectionReply<
        S,
        &'a StorageMountLeaseState,
        CallbackResponse,
    >,
> {
    lease_authority::callback::select_connection_reply(
        &connection,
        stream,
        reply,
        |connection, issued| std::ptr::eq(*connection, *issued),
    )
}

pub(super) async fn dispatch_request(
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
        Admission::Stale => {
            StorageFilesystemOutcomeV1::fixed_mount_refusal("stale-lease", STALE_LEASE)
        },
        Admission::Unauthorized => StorageFilesystemOutcomeV1::unauthorized_credential(),
        Admission::ReadOnly => {
            let (code, message) = lease_authority::renew_read_only_reply(
                &state.as_ref(),
                STALE_LEASE,
                |lease| (*lease).admit_effect(),
                |lease, _permit| {
                    #[cfg(all(test, unix))]
                    if lease
                        .expire_before_read_only_renewal
                        .swap(false, Ordering::Relaxed)
                    {
                        lease.expire_for_test();
                    }
                    lease.expiry.renew()
                },
            );
            StorageFilesystemOutcomeV1::fixed_mount_refusal(code, message)
        },
        Admission::Accepted(operation) => execute_operation(operation).await,
    };
    let reply = build_response(callback.response_version, request_id, outcome);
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
    let Some(callback) = lease_authority::renew_admitted(
        state,
        |lease| lease.accept_callback(),
        |lease, _permit| lease.renew(),
    ) else {
        return failure("stale-lease", STALE_LEASE);
    };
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
            .acquire_and_run(
                |(state, _)| state.admit_effect(),
                |permit, (state, _)| permit.belongs_to(&state.callbacks),
                |_, _, (_, backing)| volume_info::read(&backing.home),
            )
            .1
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
    let Some(callback) = lease_authority::renew_admitted(
        state,
        |lease| lease.accept_callback(),
        |lease, _permit| lease.renew(),
    ) else {
        return failure("stale-lease", STALE_LEASE);
    };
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
    let joined = spawn_mount_worker(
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
                .acquire_and_run(
                    |(destination, _, _)| destination.lease.admit_effect(),
                    |permit, (destination, _, _)| permit.belongs_to(&destination.lease.callbacks),
                    |permit, guard, (destination, operation, class)| {
                        let result = lease_authority::callback::complete_filesystem(
                            (permit, guard),
                            &destination,
                            operation,
                            class,
                            |_, _, destination, operation| {
                                execute_prepared_filesystem(destination, operation)
                            },
                            |update| {
                                if let Some(dirty) = update {
                                    destination.lease.dirty.store(dirty, Ordering::Release);
                                }
                            },
                        );
                        lease_authority::callback::render_result(
                            result,
                            StorageFilesystemOutcomeV1::Success,
                            std::convert::identity,
                        )
                    },
                )
                .1
                .unwrap_or_else(|| failure("stale-lease", STALE_LEASE))
        },
    )
    .await;
    lease_authority::retirement::resolve_join(joined, std::convert::identity, |error| {
        failure("internal", &format!("filesystem worker failed: {error}"))
    })
}

fn execute_prepared_filesystem(
    destination: &MountWorkerDestination<'_>,
    operation: StorageFilesystemOperationV1,
) -> Result<StorageFilesystemSuccessV1, StorageFilesystemOutcomeV1> {
    let (backing, backend) = destination
        .target
        .backend_on(destination.backing, operation);
    let Some(store) = &backing.store else {
        return Err(failure(
            "unavailable",
            "native principal store is unavailable",
        ));
    };
    #[cfg(test)]
    tokio::runtime::Handle::current()
        .block_on(pause_worker_for_test(&destination.lease.effect_test_gate));
    match backend {
        Backend::SystemProjection(operation) => {
            admin_projection::execute(&backing.home, store, operation)
        },
        Backend::InvalidPath => {
            return Err(failure(
                "invalid-path",
                "storage mount path must be canonical",
            ));
        },
        Backend::ReadOnlyPublication => {
            return Err(failure(
                "read-only",
                "capsule publications require the capsule registry",
            ));
        },
        Backend::Filesystem(LeaseTarget::OwnerRoot(owner), operation) => {
            let filesystem = AstridFilesystem::new(store.content(), owner.into());
            super::filesystem::execute_blocking_with_write_receipt(
                &filesystem,
                operation,
                |root, offset| {
                    #[cfg(test)]
                    {
                        *destination.lease.overwrite_receipt.lock().unwrap() = Some((root, offset));
                    }
                    #[cfg(not(test))]
                    let _ = (root, offset);
                },
            )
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
    }
    .map_err(|error| map_filesystem_error(&error))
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

pub(super) fn entry(value: &FilesystemEntry) -> StorageFilesystemEntryV1 {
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

pub(super) fn failure(code: &str, message: &str) -> StorageFilesystemOutcomeV1 {
    StorageFilesystemOutcomeV1::Failure(StorageFilesystemFailureV1 {
        code: code.to_owned(),
        message: message.chars().take(1024).collect(),
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::super::{WorkerTestGate, issue_lease};
    use super::*;
    use astrid_core::PrincipalId;
    use astrid_core::storage_filesystem::{
        STORAGE_FILESYSTEM_PROTOCOL_V1, StorageFilesystemRequestV1, StorageFilesystemTargetV1,
    };
    use astrid_core::storage_provider::StorageProviderViewV1;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[tokio::test]
    async fn aborting_a_parked_callback_closes_its_peer_and_drains_its_permit() {
        let temporary = tempfile::tempdir().unwrap();
        let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
        let kernel = crate::test_kernel_with_home(home).await;
        let caller = PrincipalId::default();
        let lease = issue_lease(
            &kernel,
            caller.clone(),
            false,
            StorageProviderViewV1::Principal(caller),
            StorageFilesystemTargetV1::OwnerRoot,
            StorageProviderAccessV1::ReadOnly,
            "test-provider".to_owned(),
            temporary.path().join("mount"),
        )
        .await
        .unwrap();
        let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
        let gate = Arc::new(WorkerTestGate {
            entered: tokio::sync::Semaphore::new(0),
            release: tokio::sync::Semaphore::new(0),
        });
        *state.reply_body_test_gate.lock().unwrap() = Some(Arc::clone(&gate));

        let (stream, mut peer) = LocalStream::pair().unwrap();
        let task = tokio::spawn(handle_connection(
            Arc::clone(&kernel),
            MountedConnection {
                transport: Some((stream, state.connections.admit_owned().unwrap())),
                state: Arc::clone(&state),
            },
        ));
        let request = StorageFilesystemRequestV1 {
            protocol_version: STORAGE_FILESYSTEM_PROTOCOL_V1,
            request_id: "aborted-callback".to_owned(),
            lease_token: lease.lease_token,
            operation: StorageFilesystemOperationV1::Sync,
        };
        let bytes = serde_json::to_vec(&request).unwrap();
        let timeout = std::time::Duration::from_secs(5);
        tokio::time::timeout(timeout, async {
            peer.write_all(&u32::try_from(bytes.len()).unwrap().to_be_bytes())
                .await
                .unwrap();
            peer.write_all(&bytes).await.unwrap();
            gate.entered.acquire().await.unwrap().forget();

            let mut prefix = [0; 4];
            peer.read_exact(&mut prefix).await.unwrap();
            assert!(u32::from_be_bytes(prefix) > 0);
            task.abort();
            let _drained = state.connections.close_and_drain().await;
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            assert!(task.await.unwrap_err().is_cancelled());
        })
        .await
        .expect("aborting the parked reply must close the peer and drain its permit");
    }
}
