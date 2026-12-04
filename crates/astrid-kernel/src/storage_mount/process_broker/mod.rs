use super::*;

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
pub(crate) struct KernelProcessStorageMountBroker {
    pub(crate) kernel: std::sync::Weak<Kernel>,
    projections: Arc<
        tokio::sync::Mutex<
            std::collections::BTreeMap<ProcessProjectionKey, Arc<CachedProcessProjection>>,
        >,
    >,
    /// Present only while a unit test replaces provider startup.
    #[cfg(all(test, unix))]
    launcher: std::sync::Mutex<Option<Arc<TestProcessLauncher>>>,
}

#[cfg(any(unix, windows))]
impl KernelProcessStorageMountBroker {
    pub(crate) fn new(kernel: std::sync::Weak<Kernel>) -> Self {
        Self {
            kernel,
            projections: Arc::new(tokio::sync::Mutex::new(std::collections::BTreeMap::new())),
            #[cfg(all(test, unix))]
            launcher: std::sync::Mutex::new(None),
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
        if let Some(outcome) = self.injected_process_launch(launch) {
            return outcome;
        }
        process_launch::launch_process_provider(launch).await
    }

    #[cfg(all(test, unix))]
    fn install_test_launcher(&self, fail_at: usize) {
        let launcher = Arc::new(TestProcessLauncher {
            fail_at,
            calls: std::sync::atomic::AtomicUsize::new(0),
            clean_failure: AtomicBool::new(false),
            wedge: std::sync::Mutex::new(None),
        });
        *self.launcher.lock().expect("test launcher lock") = Some(launcher);
    }

    #[cfg(all(test, unix))]
    async fn release_test_launch_wedge(&self) {
        let wedge = self
            .launcher
            .lock()
            .expect("test launcher lock")
            .as_ref()
            .and_then(|launcher| launcher.wedge.lock().expect("test launch wedge").take());
        if let Some(wedge) = wedge {
            wedge.task.abort();
            let _ = wedge.task.await;
            let _ = std::fs::remove_file(wedge.path);
        }
    }

    #[cfg(all(test, unix))]
    fn reset_test_launcher_for_clean_failure(&self) {
        let guard = self.launcher.lock().expect("test launcher lock");
        let launcher = guard.as_ref().expect("test launcher is installed");
        launcher.calls.store(0, Ordering::Release);
        launcher.clean_failure.store(true, Ordering::Release);
    }

    #[cfg(all(test, target_os = "macos"))]
    fn launcher_installed(&self) -> bool {
        self.launcher.lock().expect("test launcher lock").is_some()
    }

    #[cfg(all(test, unix))]
    fn injected_process_launch(
        &self,
        launch: &StorageProviderServiceLaunchV1,
    ) -> Option<Result<tokio::process::Child, process_launch::ProcessProviderLaunchError>> {
        let launcher = self.launcher.lock().expect("test launcher lock").clone()?;
        Some(launcher.launch(launch))
    }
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

    #[allow(clippy::too_many_lines)]
    async fn mount_for(
        &self,
        principal: &PrincipalId,
        principal_uid: astrid_core::PrincipalUid,
    ) -> Result<astrid_capsule::context::ProcessStorageMount, String> {
        let kernel = self
            .kernel
            .upgrade()
            .ok_or_else(|| "kernel has shut down".to_owned())?;
        let service = kernel
            .workspace_branches
            .as_ref()
            .ok_or_else(|| "workspace branch service is unavailable".to_owned())?;
        // Serialize projection admission and startup. Holding this narrow
        // kernel-local lock through provider readiness prevents concurrent
        // capsules for one immutable UID from racing to create duplicate
        // provider pairs; subsequent callers take the cached fast path.
        let projections = self.projections.lock().await;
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
        let (cached, mut projections) =
            admit_cached_process_projection(&self.projections, projections, key).await?;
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
        let process_root = kernel.astrid_home.run_dir().join("process-storage");
        astrid_core::platform_fs::ensure_private_directory(&process_root)
            .map_err(|error| format!("create process storage root: {error}"))?;
        let mount_root = process_root.join(uuid::Uuid::new_v4().simple().to_string());
        astrid_core::platform_fs::ensure_private_directory(&mount_root)
            .map_err(|error| format!("validate process storage mount root: {error}"))?;
        let workspace_mountpoint = mount_root.join("workspace");
        let home_mountpoint = mount_root.join("owner");
        astrid_core::platform_fs::ensure_private_directory(&workspace_mountpoint)
            .map_err(|error| format!("create workspace mountpoint: {error}"))?;
        astrid_core::platform_fs::ensure_private_directory(&home_mountpoint)
            .map_err(|error| format!("create owner mountpoint: {error}"))?;
        let fleet_shared_mountpoint = if let StateOwner::Fleet(fleet_uid) = binding.owner {
            ensure_fleet_shared(&kernel, fleet_uid).await?;
            let path = mount_root.join("shared");
            astrid_core::platform_fs::ensure_private_directory(&path)
                .map_err(|error| format!("create Fleet shared mountpoint: {error}"))?;
            Some(path)
        } else {
            None
        };

        ensure_owner_home(&kernel, principal_uid).await?;
        let parent_pid = std::process::id();
        let parent_start = parent_start_identity(parent_pid)
            .ok_or_else(|| "resolve process creation identity for provider lifetime".to_owned())?;

        let provider = self.projection_provider_name();
        let paths = process_launch::ProjectionPaths {
            mount_root: mount_root.clone(),
            workspace_mountpoint: workspace_mountpoint.clone(),
            home_mountpoint: home_mountpoint.clone(),
            fleet_shared_mountpoint: fleet_shared_mountpoint.clone(),
        };
        let branch_lease = match issue_bound_lease(
            &kernel,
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
            Err(error) => {
                if let Err(remove_error) = std::fs::remove_dir_all(&mount_root) {
                    tracing::error!(
                        %remove_error,
                        "failed to remove process storage mount root after branch lease failure"
                    );
                }
                return Err(error);
            },
        };
        let owner_lease = match issue_bound_lease(
            &kernel,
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
                    &mut projections,
                    process_launch::failed_launch(
                        key,
                        &kernel,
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

        let shared_lease = if let (StateOwner::Fleet(fleet_uid), Some(shared_mountpoint)) =
            (binding.owner, fleet_shared_mountpoint.as_ref())
        {
            match issue_bound_lease(
                &kernel,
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
                        &mut projections,
                        process_launch::failed_launch(
                            key,
                            &kernel,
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

        let (branch_parent_token, owner_parent_token, shared_parent_token) =
            process_launch::parent_tokens_or_rollback(
                &mut projections,
                shared_lease.is_some(),
                || {
                    process_launch::failed_launch(
                        key,
                        &kernel,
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
                    &kernel,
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
                process_launch::rollback_failed_launch(&mut projections, failed).await;
                return Err(error.message);
            },
        };
        let owner_child = match self.start_projection_provider(&owner_launch).await {
            Ok(child) => child,
            Err(error) => {
                let mut failed = process_launch::failed_launch(
                    key,
                    &kernel,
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
                process_launch::rollback_failed_launch(&mut projections, failed).await;
                return Err(error.message);
            },
        };
        let mut shared_child = if let Some(shared_launch) = shared_launch.clone() {
            match self.start_projection_provider(&shared_launch).await {
                Ok(child) => Some((child, shared_launch)),
                Err(error) => {
                    let mut failed = process_launch::failed_launch(
                        key,
                        &kernel,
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
                    process_launch::rollback_failed_launch(&mut projections, failed).await;
                    return Err(error.message);
                },
            }
        } else {
            None
        };
        let cleanup_state = Arc::new(tokio::sync::Mutex::new(ProjectionCleanupState {
            kernel: Arc::downgrade(&kernel),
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
        }));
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
            cleanup_failed: AtomicBool::new(false),
            cleanup,
        });
        projections.insert(key, Arc::clone(&projection));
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

#[cfg(all(test, unix))]
struct TestProcessLauncher {
    fail_at: usize,
    calls: std::sync::atomic::AtomicUsize,
    clean_failure: AtomicBool,
    wedge: std::sync::Mutex<Option<TestLaunchWedge>>,
}

#[cfg(all(test, unix))]
struct TestLaunchWedge {
    path: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

#[cfg(all(test, unix))]
fn injected_launch_error(
    residual_child: Option<tokio::process::Child>,
) -> process_launch::ProcessProviderLaunchError {
    process_launch::ProcessProviderLaunchError {
        message: "injected process provider launch failure".to_owned(),
        residual_child,
    }
}

#[cfg(all(test, unix))]
fn spawn_injected_provider(program: &str, args: &[&str]) -> tokio::process::Child {
    let mut command = tokio::process::Command::new(program);
    command.args(args).kill_on_drop(true);
    command.spawn().expect("spawn injected process provider")
}

#[cfg(all(test, unix))]
fn spawn_ready_control(control_path: &std::path::Path) -> tokio::task::JoinHandle<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = astrid_core::local_transport::bind(control_path)
        .expect("bind injected provider control socket");
    tokio::spawn(async move {
        loop {
            let Ok(mut stream) = astrid_core::local_transport::accept(&listener).await else {
                break;
            };
            let mut saw_newline = false;
            let mut byte = [0_u8; 1];
            for _ in 0..8192 {
                match stream.read(&mut byte).await {
                    Ok(1) if byte[0] == b'\n' => {
                        saw_newline = true;
                        break;
                    },
                    Ok(1) => {},
                    _ => break,
                }
            }
            if saw_newline {
                let _ = stream.write_all(b"{\"status\":\"ready\"}\n").await;
                let _ = stream.flush().await;
            }
        }
    })
}

#[cfg(all(test, unix))]
impl TestProcessLauncher {
    #[expect(
        clippy::result_large_err,
        reason = "rollback must receive the residual child inside the production launch error"
    )]
    fn launch(
        &self,
        launch: &StorageProviderServiceLaunchV1,
    ) -> Result<tokio::process::Child, process_launch::ProcessProviderLaunchError> {
        let call = self.calls.fetch_add(1, Ordering::AcqRel);
        if call < self.fail_at {
            return Ok(spawn_injected_provider("/usr/bin/true", &[]));
        }
        if self.clean_failure.load(Ordering::Acquire) {
            return Err(injected_launch_error(None));
        }
        let child = spawn_injected_provider("/bin/sleep", &["30"]);
        self.arm_ready_socket(&launch.control_path);
        Err(injected_launch_error(Some(child)))
    }

    fn arm_ready_socket(&self, control_path: &std::path::Path) {
        let task = spawn_ready_control(control_path);
        *self.wedge.lock().expect("test launch wedge") = Some(TestLaunchWedge {
            path: control_path.to_path_buf(),
            task,
        });
    }
}
