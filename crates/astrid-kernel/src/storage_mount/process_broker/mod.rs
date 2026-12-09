use super::{
    Arc, AstridFilesystem, AtomicBool, AtomicU64, FilesystemEntryKind, FilesystemError,
    FilesystemPath, Future, Kernel, LeaseAuthority, Ordering, Path, PathBuf, Pin, PrincipalId,
    STORAGE_FILESYSTEM_SERVICE_LAUNCH_SCHEMA_V1, STORAGE_FILESYSTEM_SERVICE_READY_SCHEMA_V1,
    StateOwner, StorageFilesystemTargetV1, StorageMountId, StorageMountLeaseV1,
    StorageProviderAccessV1, StorageProviderParentLifetimeV1, StorageProviderServiceLaunchV1,
    StorageProviderServiceReadyV1, StorageProviderViewV1, generate_lease_token, issue_bound_lease,
    revoke_lease_if_present, storage_provider_service_ready_challenge,
};
#[cfg(test)]
use super::{issue_lease, revoke_lease};

#[cfg(any(unix, windows))]
mod process_identity;
#[cfg(any(unix, windows))]
use process_identity::parent_start_identity;
#[cfg(any(unix, windows))]
mod process_cleanup;
#[cfg(any(unix, windows))]
mod process_stop;
#[cfg(any(unix, windows))]
use process_cleanup::{ProjectionCleanupState, RunningProvider, cleanup_projection_state};
#[cfg(all(test, any(unix, windows)))]
mod process_cache_tests;
#[cfg(any(unix, windows))]
pub(super) mod process_launch;

#[cfg(all(test, unix))]
mod process_test_launcher;
#[cfg(all(test, unix))]
pub(crate) use process_test_launcher::TestLauncherConfig;
#[cfg(all(test, unix))]
use process_test_launcher::TestProcessLauncher;

pub(crate) type ProjectionCleanup =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync + 'static>;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct ProcessProjectionKey {
    pub(crate) principal_uid: astrid_core::PrincipalUid,
    pub(crate) owner: StateOwner,
    pub(crate) branch: astrid_core::WorkspaceUid,
    pub(crate) read_write: bool,
}

pub(crate) struct CachedProcessProjection {
    pub(crate) workspace_mountpoint: PathBuf,
    pub(crate) home_mountpoint: PathBuf,
    pub(crate) fleet_shared_mountpoint: Option<PathBuf>,
    pub(crate) refs: AtomicU64,
    pub(crate) closing: AtomicBool,
    pub(crate) cleanup_failed: AtomicBool,
    pub(super) cleanup: ProjectionCleanup,
}

pub(crate) type ProjectionMap =
    std::collections::BTreeMap<ProcessProjectionKey, Arc<CachedProcessProjection>>;
pub(crate) type ProjectionCache = Arc<tokio::sync::Mutex<ProjectionMap>>;

/// Kernel implementation of the capsule-neutral process storage broker.
///
/// The selected `workspace/default` branch and the acting principal's private
/// owner root are mounted once per immutable projection key and reference
/// counted across child processes. Every caller still receives a separate
/// lease guard, but the provider pair and native mountpoints are shared until
/// the last guard closes. The provider receives only the target-free lease
/// envelope; owner and branch remain in [`StorageMountLeaseState`] and
/// callback dispatch.
#[cfg(any(unix, windows))]
#[derive(Clone)]
pub(crate) struct KernelProcessStorageMountBroker {
    pub(crate) kernel: std::sync::Weak<Kernel>,
    projections: ProjectionCache,
    /// Present only while a unit test replaces provider startup.
    #[cfg(all(test, unix))]
    launcher: Arc<std::sync::Mutex<Option<Arc<TestProcessLauncher>>>>,
    #[cfg(all(test, unix))]
    launch_pause: Arc<std::sync::Mutex<Option<process_cache_tests::LaunchPause>>>,
}

#[cfg(any(unix, windows))]
impl KernelProcessStorageMountBroker {
    pub(crate) fn new(kernel: std::sync::Weak<Kernel>) -> Self {
        Self {
            kernel,
            projections: Arc::new(tokio::sync::Mutex::new(std::collections::BTreeMap::new())),
            #[cfg(all(test, unix))]
            launcher: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(all(test, unix))]
            launch_pause: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    /// Production uses the coinstalled provider name. macOS resolves the
    /// `FSKit` name before launch, so an injected test uses a different name
    /// and fails in the launch arm instead of container lookup.
    #[cfg_attr(not(all(test, target_os = "macos")), allow(clippy::unused_self))]
    fn projection_provider_name(&self) -> &'static str {
        #[cfg(all(test, target_os = "macos"))]
        if self.launcher_installed() {
            return "astrid-test-process-provider";
        }
        platform_process_provider_name()
    }

    async fn start_projection_provider(
        &self,
        launch: &StorageProviderServiceLaunchV1,
    ) -> Result<tokio::process::Child, process_launch::ProcessProviderLaunchError> {
        #[cfg(all(test, unix))]
        if let Some(child) = self.take_handshake_failure_child(launch) {
            self.pause_launch(process_cache_tests::LaunchStage::ChildSpawned)
                .await;
            // Same post-spawn return as production. It must not STOP here.
            return process_launch::complete_provider_handshake(child, launch).await;
        }
        #[cfg(all(test, unix))]
        if let Some(outcome) = self.injected_process_launch(launch).await {
            return outcome;
        }
        process_launch::launch_process_provider(launch).await
    }

    /// Production never injects a failure. The signature matches the test hook.
    #[cfg(not(all(test, unix)))]
    #[allow(
        clippy::unused_self,
        reason = "production stub matches the unix test injection hook"
    )]
    fn take_pre_lease_failure(&self) -> bool {
        false
    }

    /// Production never injects a failure. The signature matches the test hook.
    #[cfg(not(all(test, unix)))]
    #[allow(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "production stub matches the unix test injection hook"
    )]
    fn reject_injected_lease(&self) -> Result<(), String> {
        Ok(())
    }
}

/// Own an undelivered mount and its shutdown admission until the caller
/// actually takes the result from the channel.
#[cfg(any(unix, windows))]
struct PendingMount {
    mount: Option<astrid_capsule::context::ProcessStorageMount>,
    kernel: Arc<Kernel>,
    work: crate::runtime_work::OwnedWorkPermit,
    executor: tokio::runtime::Handle,
}

#[cfg(any(unix, windows))]
impl PendingMount {
    fn claim(mut self) -> astrid_capsule::context::ProcessStorageMount {
        self.mount.take().expect("pending process mount")
    }
}

#[cfg(any(unix, windows))]
impl Drop for PendingMount {
    fn drop(&mut self) {
        let Some(mount) = self.mount.take() else {
            return;
        };
        // Clones share one admission. The last clone releases it, after
        // `close_async` returns, so shutdown waiting on that admission cannot
        // finish early and cannot release the count twice.
        finish_undelivered_mount(
            mount,
            Arc::clone(&self.kernel),
            self.work.clone(),
            &self.executor,
        );
    }
}

/// Run teardown where the admitting runtime cannot cancel it.
///
/// `Drop` often runs because that runtime is itself being dropped. A task
/// spawned onto it is then never polled, or is dropped at its next await, and
/// both the kernel and the shutdown permit go with it. `cleanup_projection_state`
/// fails closed without a live kernel, and the provider is left running.
/// This thread owns a current-thread runtime and awaits `close_async` to
/// completion, including when that future hands the callback to another thread
/// after its first poll. The kernel and the permit stay on this stack until
/// that wait returns. The admitting runtime is the fallback only when this
/// thread cannot start, exits before it takes the mount, or cannot build its
/// own runtime.
#[cfg(any(unix, windows))]
fn finish_undelivered_mount(
    mount: astrid_capsule::context::ProcessStorageMount,
    kernel: Arc<Kernel>,
    work: crate::runtime_work::OwnedWorkPermit,
    executor: &tokio::runtime::Handle,
) {
    let (send, receive) = std::sync::mpsc::channel();
    let fallback = executor.clone();
    let spawned = std::thread::Builder::new()
        .name("astrid-pending-mount-cleanup".to_owned())
        .spawn(move || {
            let Ok((mount, kernel, work)) = receive.recv() else {
                return;
            };
            // Keep the runtime outside the callback so a panic in teardown
            // does not drop it while its context is entered.
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                fallback.spawn(await_undelivered_mount(mount, kernel, work));
                return;
            };
            // `block_on` panics leave the runtime context entered. Catch the
            // panic, drop the runtime, then resume so the permit still drops.
            let teardown = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                runtime.block_on(await_undelivered_mount(mount, kernel, work));
            }));
            drop(runtime);
            if let Err(payload) = teardown {
                std::panic::resume_unwind(payload);
            }
        });
    match spawned {
        Ok(_worker) => {
            if let Err(std::sync::mpsc::SendError((mount, kernel, work))) =
                send.send((mount, kernel, work))
            {
                // The thread exited before taking custody.
                executor.spawn(await_undelivered_mount(mount, kernel, work));
            }
        },
        Err(_) => {
            executor.spawn(await_undelivered_mount(mount, kernel, work));
        },
    }
}

#[cfg(any(unix, windows))]
async fn await_undelivered_mount(
    mount: astrid_capsule::context::ProcessStorageMount,
    kernel: Arc<Kernel>,
    work: crate::runtime_work::OwnedWorkPermit,
) {
    mount.close_async().await;
    drop(kernel);
    drop(work);
}

#[cfg(any(unix, windows))]
#[async_trait::async_trait]
impl astrid_capsule::context::ProcessStorageMountBroker for KernelProcessStorageMountBroker {
    async fn mount(
        &self,
        principal: &PrincipalId,
    ) -> Result<astrid_capsule::context::ProcessStorageMount, String> {
        let kernel = self
            .kernel
            .upgrade()
            .ok_or_else(|| "kernel has shut down".to_owned())?;
        let uid = kernel
            .principal_directory
            .uid_for(principal)
            .map_err(|error| error.to_string())?;
        self.mount_for(principal, uid).await
    }

    async fn mount_for(
        &self,
        principal: &PrincipalId,
        principal_uid: astrid_core::PrincipalUid,
    ) -> Result<astrid_capsule::context::ProcessStorageMount, String> {
        let kernel = self
            .kernel
            .upgrade()
            .ok_or_else(|| "kernel has shut down".to_owned())?;
        let work = kernel
            .runtime_work
            .admit_owned()
            .ok_or_else(|| "runtime is shutting down".to_owned())?;
        let broker = self.clone();
        let principal = principal.clone();
        let (send, receive) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let result = broker
                .mount_owned(&kernel, &principal, principal_uid, || send.is_closed())
                .await;
            let result = result.map(|mount| PendingMount {
                mount: Some(mount),
                kernel,
                work,
                executor: tokio::runtime::Handle::current(),
            });
            // On a closed receiver this drops the pending result here.
            // A receiver that is dropped after send drops the same guard.
            let _ = send.send(result);
        });
        receive
            .await
            .map_err(|_| "process storage mount task stopped".to_owned())?
            .map(PendingMount::claim)
    }
}

#[cfg(any(unix, windows))]
impl KernelProcessStorageMountBroker {
    #[allow(clippy::too_many_lines)]
    async fn mount_owned(
        &self,
        kernel: &Arc<Kernel>,
        principal: &PrincipalId,
        principal_uid: astrid_core::PrincipalUid,
        abandoned: impl Fn() -> bool + Send + Sync,
    ) -> Result<astrid_capsule::context::ProcessStorageMount, String> {
        let service = kernel
            .workspace_branches
            .as_ref()
            .ok_or_else(|| "workspace branch service is unavailable".to_owned())?;
        // Serialize projection admission. The success path holds this lock
        // through provider startup so one key cannot start two provider pairs.
        // Failed-launch cleanup inserts a same-key fence, then releases the
        // lock before STOP, unmount, and revocation so other principals are
        // not stalled.
        let projections = self.projections.lock().await;
        if abandoned() {
            return Err("process storage mount request was cancelled".to_owned());
        }
        let binding = service.bind_for_uid(principal, principal_uid).await?;
        let branch_view = match binding.owner {
            StateOwner::Principal(_) => StorageProviderViewV1::Principal(principal.clone()),
            StateOwner::Fleet(uid) => StorageProviderViewV1::Fleet(uid),
            StateOwner::System => {
                return Err("system workspace owner is not process-mountable".to_owned());
            },
        };
        let access = StorageProviderAccessV1::ReadWrite;
        let key = ProcessProjectionKey {
            principal_uid,
            owner: binding.owner,
            branch: binding.branch,
            read_write: matches!(access, StorageProviderAccessV1::ReadWrite),
        };
        let (cached, projections) =
            admit_cached_process_projection(&self.projections, projections, key).await?;
        if abandoned() {
            return Err("process storage mount request was cancelled".to_owned());
        }
        if let Some(projection) = cached {
            return retain_locked_projection(
                projection,
                projections,
                Arc::clone(&self.projections),
                key,
            );
        }
        // A durable branch is an authority target, not a host mount identity.
        // The random root identifies this one provider-service incarnation;
        // all concurrent children over the same key share it.
        ensure_owner_home(kernel, principal_uid).await?;
        if let StateOwner::Fleet(fleet_uid) = binding.owner {
            ensure_fleet_shared(kernel, fleet_uid).await?;
        }
        let process_root = kernel.astrid_home.run_dir().join("process-storage");
        astrid_core::platform_fs::ensure_private_directory(&process_root)
            .map_err(|error| format!("create process storage root: {error}"))?;
        let mount_root = process_root.join(uuid::Uuid::new_v4().simple().to_string());
        astrid_core::platform_fs::ensure_private_directory(&mount_root)
            .map_err(|error| format!("validate process storage mount root: {error}"))?;
        // Armed until the branch lease exists. Pre-lease returns drop the
        // admission guard before this root is removed. Rollback owns it after disarm.
        let mut armed_root = ArmedMountRoot::arm(mount_root.clone());
        let layout = match prepare_process_mount_layout(&mount_root, binding.owner) {
            Ok(layout) => layout,
            Err(error) => return pre_lease_failure(projections, error),
        };
        let workspace_mountpoint = layout.workspace;
        let home_mountpoint = layout.home;
        let fleet_shared_mountpoint = layout.fleet_shared;
        let parent_pid = std::process::id();
        let Some(parent_start) = parent_start_identity(parent_pid) else {
            return pre_lease_failure(
                projections,
                "resolve process creation identity for provider lifetime".to_owned(),
            );
        };

        let provider = self.projection_provider_name();
        let paths = process_launch::ProjectionPaths {
            mount_root: mount_root.clone(),
            workspace_mountpoint: workspace_mountpoint.clone(),
            home_mountpoint: home_mountpoint.clone(),
            fleet_shared_mountpoint: fleet_shared_mountpoint.clone(),
        };
        if self.take_pre_lease_failure() {
            return pre_lease_failure(
                projections,
                "injected process projection pre-lease failure".to_owned(),
            );
        }
        // Attempt 0 is still armed: a lease rejection removes the root on drop
        // and must not enter rollback.
        if let Err(error) = self.reject_injected_lease() {
            return pre_lease_failure(projections, error);
        }
        #[cfg(all(test, unix))]
        self.pause_launch(process_cache_tests::LaunchStage::BeforeLease)
            .await;
        let branch_lease = match issue_bound_lease(
            kernel,
            principal.clone(),
            LeaseAuthority::Process(principal_uid),
            branch_view,
            StorageFilesystemTargetV1::WorkspaceBranch {
                workspace: binding.branch,
            },
            access,
            provider.to_owned(),
            workspace_mountpoint.clone(),
        )
        .await
        {
            Ok(lease) => lease,
            Err(error) => return pre_lease_failure(projections, error),
        };
        armed_root.disarm();
        #[cfg(all(test, unix))]
        self.pause_launch(process_cache_tests::LaunchStage::BranchIssued)
            .await;
        if let Err(error) = self.reject_injected_lease() {
            process_launch::rollback_failed_launch(
                &self.projections,
                projections,
                process_launch::failed_launch(
                    key,
                    kernel,
                    principal,
                    &paths,
                    &branch_lease,
                    None,
                    None,
                ),
            )
            .await;
            return Err(error);
        }
        let owner_lease = match issue_bound_lease(
            kernel,
            principal.clone(),
            LeaseAuthority::Process(principal_uid),
            // HOME is always the acting principal's owner-local root.  A
            // principal assigned to a Fleet still receives a private HOME;
            // the Fleet workspace branch above is an explicit separate view.
            StorageProviderViewV1::Principal(principal.clone()),
            StorageFilesystemTargetV1::OwnerSubtree {
                prefix: "home".to_owned(),
            },
            access,
            provider.to_owned(),
            home_mountpoint.clone(),
        )
        .await
        {
            Ok(lease) => lease,
            Err(error) => {
                process_launch::rollback_failed_launch(
                    &self.projections,
                    projections,
                    process_launch::failed_launch(
                        key,
                        kernel,
                        principal,
                        &paths,
                        &branch_lease,
                        None,
                        None,
                    ),
                )
                .await;
                return Err(error);
            },
        };

        #[cfg(all(test, unix))]
        self.pause_launch(process_cache_tests::LaunchStage::OwnerIssued)
            .await;
        let shared_lease = if let (StateOwner::Fleet(fleet_uid), Some(shared_mountpoint)) =
            (binding.owner, fleet_shared_mountpoint.as_ref())
        {
            if let Err(error) = self.reject_injected_lease() {
                process_launch::rollback_failed_launch(
                    &self.projections,
                    projections,
                    process_launch::failed_launch(
                        key,
                        kernel,
                        principal,
                        &paths,
                        &branch_lease,
                        Some(&owner_lease),
                        None,
                    ),
                )
                .await;
                return Err(error);
            }
            match issue_bound_lease(
                kernel,
                principal.clone(),
                LeaseAuthority::Process(principal_uid),
                StorageProviderViewV1::Fleet(fleet_uid),
                StorageFilesystemTargetV1::OwnerSubtree {
                    prefix: "shared".to_owned(),
                },
                access,
                provider.to_owned(),
                shared_mountpoint.clone(),
            )
            .await
            {
                Ok(lease) => Some(lease),
                Err(error) => {
                    process_launch::rollback_failed_launch(
                        &self.projections,
                        projections,
                        process_launch::failed_launch(
                            key,
                            kernel,
                            principal,
                            &paths,
                            &branch_lease,
                            Some(&owner_lease),
                            None,
                        ),
                    )
                    .await;
                    return Err(error);
                },
            }
        } else {
            None
        };

        #[cfg(all(test, unix))]
        self.pause_launch(process_cache_tests::LaunchStage::SharedIssued)
            .await;
        let (branch_parent_token, owner_parent_token, shared_parent_token, mut projections) =
            process_launch::parent_tokens_or_rollback(
                &self.projections,
                projections,
                shared_lease.is_some(),
                || {
                    process_launch::failed_launch(
                        key,
                        kernel,
                        principal,
                        &paths,
                        &branch_lease,
                        Some(&owner_lease),
                        shared_lease.as_ref(),
                    )
                },
            )
            .await?;
        let branch_control = branch_lease.resource_path.join("process-control.sock");
        let owner_control = owner_lease.resource_path.join("process-control.sock");
        let parent = StorageProviderParentLifetimeV1 {
            pid: parent_pid,
            start_identity: Some(parent_start.clone()),
            token: branch_parent_token,
        };
        let branch_launch = StorageProviderServiceLaunchV1 {
            schema: STORAGE_FILESYSTEM_SERVICE_LAUNCH_SCHEMA_V1,
            lease: branch_lease.clone(),
            mountpoint: workspace_mountpoint.clone(),
            control_path: branch_control.clone(),
            parent: parent.clone(),
        };
        let owner_launch = StorageProviderServiceLaunchV1 {
            schema: STORAGE_FILESYSTEM_SERVICE_LAUNCH_SCHEMA_V1,
            lease: owner_lease.clone(),
            mountpoint: home_mountpoint.clone(),
            control_path: owner_control.clone(),
            parent: StorageProviderParentLifetimeV1 {
                pid: parent.pid,
                start_identity: Some(parent_start),
                token: owner_parent_token,
            },
        };
        let shared_launch =
            shared_lease
                .as_ref()
                .zip(shared_parent_token.as_ref())
                .map(|(lease, token)| StorageProviderServiceLaunchV1 {
                    schema: STORAGE_FILESYSTEM_SERVICE_LAUNCH_SCHEMA_V1,
                    lease: lease.clone(),
                    mountpoint: fleet_shared_mountpoint
                        .as_ref()
                        .expect("shared lease has a mountpoint")
                        .clone(),
                    control_path: lease.resource_path.join("process-control.sock"),
                    parent: StorageProviderParentLifetimeV1 {
                        pid: parent.pid,
                        start_identity: parent.start_identity.clone(),
                        token: token.clone(),
                    },
                });
        let branch_child = match self.start_projection_provider(&branch_launch).await {
            Ok(child) => child,
            Err(error) => {
                let mut failed = process_launch::failed_launch(
                    key,
                    kernel,
                    principal,
                    &paths,
                    &branch_lease,
                    Some(&owner_lease),
                    shared_lease.as_ref(),
                );
                failed.branch = process_launch::provider_slot(
                    error.residual_child,
                    branch_control.clone(),
                    branch_launch.parent.token.clone(),
                    workspace_mountpoint.clone(),
                );
                return Err(process_launch::report_failed_launch(
                    &self.projections,
                    projections,
                    failed,
                    error.message,
                    error.stderr_task,
                )
                .await);
            },
        };
        let owner_child = match self.start_projection_provider(&owner_launch).await {
            Ok(child) => child,
            Err(error) => {
                let mut failed = process_launch::failed_launch(
                    key,
                    kernel,
                    principal,
                    &paths,
                    &branch_lease,
                    Some(&owner_lease),
                    shared_lease.as_ref(),
                );
                failed.branch = process_launch::provider_slot(
                    Some(branch_child),
                    branch_control.clone(),
                    branch_launch.parent.token.clone(),
                    workspace_mountpoint.clone(),
                );
                failed.owner = process_launch::provider_slot(
                    error.residual_child,
                    owner_control.clone(),
                    owner_launch.parent.token.clone(),
                    home_mountpoint.clone(),
                );
                return Err(process_launch::report_failed_launch(
                    &self.projections,
                    projections,
                    failed,
                    error.message,
                    error.stderr_task,
                )
                .await);
            },
        };
        let mut shared_child = if let Some(shared_launch) = shared_launch.clone() {
            match self.start_projection_provider(&shared_launch).await {
                Ok(child) => Some((child, shared_launch)),
                Err(error) => {
                    let mut failed = process_launch::failed_launch(
                        key,
                        kernel,
                        principal,
                        &paths,
                        &branch_lease,
                        Some(&owner_lease),
                        shared_lease.as_ref(),
                    );
                    failed.branch = process_launch::provider_slot(
                        Some(branch_child),
                        branch_control.clone(),
                        branch_launch.parent.token.clone(),
                        workspace_mountpoint.clone(),
                    );
                    failed.owner = process_launch::provider_slot(
                        Some(owner_child),
                        owner_control.clone(),
                        owner_launch.parent.token.clone(),
                        home_mountpoint.clone(),
                    );
                    failed.shared = Some(process_launch::provider_slot(
                        error.residual_child,
                        shared_launch.control_path.clone(),
                        shared_launch.parent.token.clone(),
                        shared_launch.mountpoint.clone(),
                    ));
                    return Err(process_launch::report_failed_launch(
                        &self.projections,
                        projections,
                        failed,
                        error.message,
                        error.stderr_task,
                    )
                    .await);
                },
            }
        } else {
            None
        };
        let mut cleanup_state = ProjectionCleanupState {
            kernel: Arc::downgrade(kernel),
            principal: principal.clone(),
            branch: process_launch::provider_slot(
                Some(branch_child),
                branch_control,
                branch_launch.parent.token,
                branch_launch.mountpoint,
            ),
            owner: process_launch::provider_slot(
                Some(owner_child),
                owner_control,
                owner_launch.parent.token,
                owner_launch.mountpoint,
            ),
            shared: shared_child.take().map(|(child, launch)| {
                process_launch::provider_slot(
                    Some(child),
                    launch.control_path,
                    launch.parent.token,
                    launch.mountpoint,
                )
            }),
            branch_id: branch_lease.mount_id,
            owner_id: Some(owner_lease.mount_id),
            shared_id: shared_lease.as_ref().map(|lease| lease.mount_id),
            mount_root: mount_root.clone(),
            cleaned: false,
        };
        let publication = cleanup_state.require_running_providers();
        let cleanup_state = Arc::new(tokio::sync::Mutex::new(cleanup_state));
        let cleanup_state_for_projection = Arc::clone(&cleanup_state);
        let cleanup: ProjectionCleanup = Arc::new(move || {
            let cleanup_state = Arc::clone(&cleanup_state_for_projection);
            Box::pin(async move { cleanup_projection_state(cleanup_state).await })
        });
        let projection = Arc::new(CachedProcessProjection {
            workspace_mountpoint,
            // The lease target is the fixed `home` owner subtree, so the
            // provider exposes that subtree directly at its mountpoint.
            // Do not append another logical `home` component here: doing so
            // would make `home://file` resolve to `<mount>/home/file` and
            // leave children unable to see the mounted owner subtree.
            home_mountpoint,
            fleet_shared_mountpoint,
            refs: AtomicU64::new(0),
            closing: AtomicBool::new(false),
            cleanup_failed: AtomicBool::new(publication.is_err()),
            cleanup,
        });
        projections.insert(key, Arc::clone(&projection));
        if let Err(error) = publication {
            // Publish only the rollback fence. Slow teardown can now release
            // the global cache lock while this key remains unavailable.
            drop(projections);
            let _ = retry_failed_projection(&projection, &self.projections, key).await;
            return Err(error);
        }
        retain_cached_projection(&projection)?;
        drop(projections);
        Ok(projection_mount(
            projection,
            Arc::clone(&self.projections),
            key,
        ))
    }
}

#[cfg(any(unix, windows))]
pub(crate) async fn retry_failed_projection(
    projection: &Arc<CachedProcessProjection>,
    projections: &Arc<
        tokio::sync::Mutex<
            std::collections::BTreeMap<ProcessProjectionKey, Arc<CachedProcessProjection>>,
        >,
    >,
    key: ProcessProjectionKey,
) -> bool {
    if !(projection.cleanup)().await {
        return false;
    }
    let mut projections = projections.lock().await;
    if projections
        .get(&key)
        .is_some_and(|current| Arc::ptr_eq(current, projection))
    {
        projections.remove(&key);
        projection.cleanup_failed.store(false, Ordering::Release);
    }
    true
}

/// Drop the cache guard before retrying cleanup so this helper can re-lock.
/// After a successful retry, re-acquire and retain any healthy pair another
/// caller already inserted under the same key.
#[cfg(any(unix, windows))]
pub(crate) async fn admit_cached_process_projection<'cache>(
    projections: &'cache Arc<
        tokio::sync::Mutex<
            std::collections::BTreeMap<ProcessProjectionKey, Arc<CachedProcessProjection>>,
        >,
    >,
    guard: tokio::sync::MutexGuard<
        'cache,
        std::collections::BTreeMap<ProcessProjectionKey, Arc<CachedProcessProjection>>,
    >,
    key: ProcessProjectionKey,
) -> Result<
    (
        Option<Arc<CachedProcessProjection>>,
        tokio::sync::MutexGuard<
            'cache,
            std::collections::BTreeMap<ProcessProjectionKey, Arc<CachedProcessProjection>>,
        >,
    ),
    String,
> {
    let Some(projection) = guard.get(&key).cloned() else {
        return Ok((None, guard));
    };
    if !projection.cleanup_failed.load(Ordering::Acquire) {
        return Ok((Some(projection), guard));
    }
    // A failed last-close retains the projection so a later authenticated
    // mount can retry STOP/reap, lease revocation, and resource removal.
    // Do not hold this mutex across that await, and do not create a second
    // provider pair while any prior resources remain.
    drop(guard);
    if !retry_failed_projection(&projection, projections, key).await {
        return Err("native process storage projection requires administrative cleanup".to_owned());
    }
    let guard = projections.lock().await;
    if let Some(current) = guard.get(&key).cloned() {
        if current.cleanup_failed.load(Ordering::Acquire) {
            return Err(
                "native process storage projection requires administrative cleanup".to_owned(),
            );
        }
        return Ok((Some(current), guard));
    }
    Ok((None, guard))
}

#[cfg(any(unix, windows))]
fn retain_cached_projection(projection: &CachedProcessProjection) -> Result<(), String> {
    if projection.closing.load(Ordering::Acquire) {
        return Err("native process storage projection is closing".to_owned());
    }
    projection.refs.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

#[cfg(any(unix, windows))]
fn retain_locked_projection(
    projection: Arc<CachedProcessProjection>,
    projections: tokio::sync::MutexGuard<
        '_,
        std::collections::BTreeMap<ProcessProjectionKey, Arc<CachedProcessProjection>>,
    >,
    cache: Arc<
        tokio::sync::Mutex<
            std::collections::BTreeMap<ProcessProjectionKey, Arc<CachedProcessProjection>>,
        >,
    >,
    key: ProcessProjectionKey,
) -> Result<astrid_capsule::context::ProcessStorageMount, String> {
    retain_cached_projection(&projection)?;
    drop(projections);
    Ok(projection_mount(projection, cache, key))
}

#[cfg(any(unix, windows))]
#[allow(clippy::needless_pass_by_value)]
pub(crate) fn projection_mount(
    projection: Arc<CachedProcessProjection>,
    projections: Arc<
        tokio::sync::Mutex<
            std::collections::BTreeMap<ProcessProjectionKey, Arc<CachedProcessProjection>>,
        >,
    >,
    key: ProcessProjectionKey,
) -> astrid_capsule::context::ProcessStorageMount {
    let workspace_mountpoint = projection.workspace_mountpoint.clone();
    let home_mountpoint = projection.home_mountpoint.clone();
    let fleet_shared_mountpoint = projection.fleet_shared_mountpoint.clone();
    let cleanup_projection = Arc::clone(&projection);
    let cleanup = move || -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move {
            {
                let projections = projections.lock().await;
                if cleanup_projection.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
                    return;
                }
                if !projections
                    .get(&key)
                    .is_some_and(|current| Arc::ptr_eq(current, &cleanup_projection))
                {
                    return;
                }
                cleanup_projection.closing.store(true, Ordering::Release);
            }
            let cleanup_ok = (cleanup_projection.cleanup)().await;
            if !cleanup_ok {
                cleanup_projection
                    .cleanup_failed
                    .store(true, Ordering::Release);
                return;
            }
            let mut projections = projections.lock().await;
            if projections
                .get(&key)
                .is_some_and(|current| Arc::ptr_eq(current, &cleanup_projection))
            {
                projections.remove(&key);
            }
        })
    };
    let mut mount = astrid_capsule::context::ProcessStorageMount::new_async(
        workspace_mountpoint,
        home_mountpoint,
        cleanup,
    );
    mount.fleet_shared_root = fleet_shared_mountpoint;
    mount
}

#[cfg(all(test, any(unix, windows)))]
pub(crate) async fn cached_projection_mount(
    projection: Arc<CachedProcessProjection>,
    projections: Arc<
        tokio::sync::Mutex<
            std::collections::BTreeMap<ProcessProjectionKey, Arc<CachedProcessProjection>>,
        >,
    >,
    key: ProcessProjectionKey,
) -> Result<astrid_capsule::context::ProcessStorageMount, String> {
    {
        let _guard = projections.lock().await;
        retain_cached_projection(&projection)?;
    }
    Ok(projection_mount(projection, projections, key))
}

#[cfg(any(unix, windows))]
pub(crate) fn platform_process_provider_name() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "astrid-storage-provider-fuse"
    }
    #[cfg(target_os = "macos")]
    {
        "astrid-storage-provider-fskit"
    }
    #[cfg(windows)]
    {
        "astrid-storage-provider-winfsp"
    }
}

#[cfg(any(unix, windows))]
struct PreparedProcessMount {
    workspace: PathBuf,
    home: PathBuf,
    fleet_shared: Option<PathBuf>,
}

#[cfg(any(unix, windows))]
fn prepare_process_mount_layout(
    mount_root: &std::path::Path,
    owner: StateOwner,
) -> Result<PreparedProcessMount, String> {
    let workspace_mountpoint = mount_root.join("workspace");
    let home_mountpoint = mount_root.join("owner");
    astrid_core::platform_fs::ensure_private_directory(&workspace_mountpoint)
        .map_err(|error| format!("create workspace mountpoint: {error}"))?;
    astrid_core::platform_fs::ensure_private_directory(&home_mountpoint)
        .map_err(|error| format!("create owner mountpoint: {error}"))?;
    let fleet_shared_mountpoint = if let StateOwner::Fleet(_) = owner {
        let path = mount_root.join("shared");
        astrid_core::platform_fs::ensure_private_directory(&path)
            .map_err(|error| format!("create Fleet shared mountpoint: {error}"))?;
        Some(path)
    } else {
        None
    };
    Ok(PreparedProcessMount {
        workspace: workspace_mountpoint,
        home: home_mountpoint,
        fleet_shared: fleet_shared_mountpoint,
    })
}

/// Drop admission before the armed root destructor removes the directory.
#[cfg(any(unix, windows))]
fn pre_lease_failure(
    guard: tokio::sync::MutexGuard<'_, ProjectionMap>,
    error: String,
) -> Result<astrid_capsule::context::ProcessStorageMount, String> {
    drop(guard);
    Err(error)
}

/// Removes a mount root created before the branch lease is issued.
///
/// Disarm only after that lease succeeds. Later failures belong to rollback,
/// which keeps the root when cleanup does not finish. Callers drop the
/// projection admission guard before returning so this `Drop` does not remove
/// the directory while another key is waiting on that mutex. `Drop` logs
/// removal errors other than `NotFound` and does not panic.
#[cfg(any(unix, windows))]
struct ArmedMountRoot {
    path: Option<PathBuf>,
}

#[cfg(any(unix, windows))]
impl ArmedMountRoot {
    fn arm(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path.take();
    }
}

#[cfg(any(unix, windows))]
impl Drop for ArmedMountRoot {
    fn drop(&mut self) {
        let Some(path) = self.path.take() else {
            return;
        };
        if let Err(error) = std::fs::remove_dir_all(&path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::error!(
                %error,
                "failed to remove process storage mount root before the branch lease"
            );
        }
    }
}

async fn ensure_owner_home(
    kernel: &Arc<Kernel>,
    uid: astrid_core::PrincipalUid,
) -> Result<(), String> {
    let store = kernel
        .principal_store
        .clone()
        .ok_or_else(|| "native principal store is unavailable".to_owned())?;
    tokio::task::spawn_blocking(move || {
        let filesystem = AstridFilesystem::new(store.content(), StateOwner::Principal(uid));
        let path = FilesystemPath::new("home").map_err(|error| error.to_string())?;
        match filesystem.stat(&path) {
            Ok(entry) if entry.kind() == FilesystemEntryKind::Directory => Ok(()),
            Ok(_) => Err("principal HOME entry is not a directory".to_owned()),
            Err(FilesystemError::NotFound(_)) => filesystem
                .create_dir(&path)
                .map_err(|error| format!("create principal HOME entry: {error}")),
            Err(error) => Err(format!("inspect principal HOME entry: {error}")),
        }
    })
    .await
    .map_err(|error| format!("HOME preparation worker failed: {error}"))?
}

async fn ensure_fleet_shared(
    kernel: &Arc<Kernel>,
    fleet_uid: astrid_core::FleetUid,
) -> Result<(), String> {
    let store = kernel
        .principal_store
        .clone()
        .ok_or_else(|| "native principal store is unavailable".to_owned())?;
    tokio::task::spawn_blocking(move || {
        let filesystem =
            AstridFilesystem::new_fleet_shared(store.content(), StateOwner::Fleet(fleet_uid));
        let root = FilesystemPath::root();
        match filesystem.stat(&root) {
            Ok(entry) if entry.kind() == FilesystemEntryKind::Directory => Ok(()),
            Ok(_) => Err("Fleet shared attachment is not a directory".to_owned()),
            Err(FilesystemError::NotFound(_)) => filesystem
                .create_dir(&root)
                .map_err(|error| format!("create Fleet shared attachment: {error}")),
            Err(error) => Err(format!("inspect Fleet shared attachment: {error}")),
        }
    })
    .await
    .map_err(|error| format!("Fleet shared preparation worker failed: {error}"))?
}
