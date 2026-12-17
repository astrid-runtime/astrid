//! Private launch identity written before a projection can issue a lease.

use std::{io, path::Path};

use astrid_core::platform_fs::{DirectoryIdentity, private_directory_identity};

use super::mount_layout::PreparedProcessMount;
use super::process_identity::parent_start_identity;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::restart_mount_table::{MountObservation, MountTable};

#[cfg(any(unix, test))]
#[path = "restart_record/reclaim_intent.rs"]
mod reclaim_intent;

pub(super) const RECORD_NAME: &str = "launch-custody.json";
pub(super) const WORKSPACE_MOUNTPOINT: &str = "workspace";
pub(super) const OWNER_MOUNTPOINT: &str = "owner";
pub(super) const SHARED_MOUNTPOINT: &str = "shared";
const RECORD_VERSION: u8 = 3;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MountpointIdentities {
    workspace: DirectoryIdentity,
    home: DirectoryIdentity,
    fleet_shared: Option<DirectoryIdentity>,
}

impl MountpointIdentities {
    fn capture(layout: &PreparedProcessMount) -> io::Result<Self> {
        Ok(Self {
            workspace: private_directory_identity(&layout.workspace)?,
            home: private_directory_identity(&layout.home)?,
            fleet_shared: layout
                .fleet_shared
                .as_deref()
                .map(private_directory_identity)
                .transpose()?,
        })
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchRecord {
    version: u8,
    projection: uuid::Uuid,
    root_identity: DirectoryIdentity,
    mountpoints: MountpointIdentities,
    parent_pid: u32,
    parent_start: String,
}

#[cfg(any(unix, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProcessObservation {
    SameInstance,
    DifferentInstance,
    AbsentAtObservation,
    #[cfg(windows)]
    ExitedInstance,
    Unavailable,
}

#[cfg(any(unix, test))]
impl ProcessObservation {
    fn original_instance_is_gone(self) -> bool {
        match self {
            Self::SameInstance | Self::Unavailable => false,
            Self::DifferentInstance => true,
            Self::AbsentAtObservation => true,
            #[cfg(windows)]
            Self::ExitedInstance => true,
        }
    }
}

#[cfg(any(unix, test))]
fn all_recorded_processes_gone(
    daemon: ProcessObservation,
    workspace: Option<ProcessObservation>,
    owner: Option<ProcessObservation>,
    shared: Option<ProcessObservation>,
    has_shared: bool,
) -> bool {
    let gone = |observation: Option<ProcessObservation>| {
        observation.is_some_and(ProcessObservation::original_instance_is_gone)
    };
    daemon.original_instance_is_gone()
        && gone(workspace)
        && gone(owner)
        && (!has_shared || gone(shared))
}

#[cfg(any(unix, test))]
#[derive(Debug, PartialEq, Eq)]
enum MountpointObservation {
    RecordedDirectory,
    DifferentDirectory,
    Unavailable,
}

#[cfg(any(unix, test))]
impl LaunchRecord {
    fn observe_mountpoint(
        &self,
        root: &Path,
        name: &str,
        identity: DirectoryIdentity,
    ) -> MountpointObservation {
        match astrid_core::platform_fs::observe_private_child_directory(
            root,
            self.root_identity,
            name,
            identity,
        ) {
            Ok(true) => MountpointObservation::RecordedDirectory,
            Ok(false) => MountpointObservation::DifferentDirectory,
            Err(_) => MountpointObservation::Unavailable,
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn report_native_mounts(&self, canonical_root: &Path, table: &MountTable) -> bool {
        // Keep all decisions in this pass on the same root and snapshot.
        // Resolving a path again could enter an intervening provider mount.
        let observe = |name| table.at(&canonical_root.join(name));
        let workspace = observe(WORKSPACE_MOUNTPOINT);
        let owner_home = observe(OWNER_MOUNTPOINT);
        let fleet_shared = self
            .mountpoints
            .fleet_shared
            .map(|_| observe(SHARED_MOUNTPOINT));
        let subtree_mounted = table.has_mount_in_subtree(canonical_root);
        tracing::warn!(
            projection = %self.projection,
            ?subtree_mounted,
            ?workspace,
            ?owner_home,
            ?fleet_shared,
            "Observed retained projection paths in the native mount table"
        );
        !subtree_mounted
            && workspace == MountObservation::Absent
            && owner_home == MountObservation::Absent
            && fleet_shared.is_none_or(|status| status == MountObservation::Absent)
    }

    fn has_original_empty_mountpoints(&self, root: &Path) -> bool {
        let empty = |name, identity| {
            astrid_core::platform_fs::observe_empty_private_child_directory(
                root,
                self.root_identity,
                name,
                identity,
            )
            .is_ok_and(|empty| empty)
        };
        empty(WORKSPACE_MOUNTPOINT, self.mountpoints.workspace)
            && empty(OWNER_MOUNTPOINT, self.mountpoints.home)
            && self
                .mountpoints
                .fleet_shared
                .is_none_or(|identity| empty(SHARED_MOUNTPOINT, identity))
    }

    fn root_inventory_matches(&self, root: &Path) -> bool {
        let names = [
            RECORD_NAME,
            WORKSPACE_MOUNTPOINT,
            OWNER_MOUNTPOINT,
            ProviderRole::Workspace.receipt_name(),
            ProviderRole::Owner.receipt_name(),
            SHARED_MOUNTPOINT,
            ProviderRole::Shared.receipt_name(),
        ];
        let count = if self.mountpoints.fleet_shared.is_some() {
            names.len()
        } else {
            5
        };
        let expected = &names[..count];
        #[cfg(windows)]
        let Some(windows_names) = reclaim_intent::with_private_transaction_lock(root, expected)
        else {
            return false;
        };
        #[cfg(windows)]
        let expected = windows_names.as_slice();
        astrid_core::platform_fs::observe_private_directory_inventory(
            root,
            self.root_identity,
            expected,
        )
        .is_ok_and(|matches| matches)
    }

    fn observe_parent(&self) -> ProcessObservation {
        observe_process(self.parent_pid, &self.parent_start)
    }
}

#[cfg(unix)]
fn observe_process(pid: u32, expected_start: &str) -> ProcessObservation {
    match parent_start_identity(pid).as_deref() {
        Some(start) if start == expected_start => ProcessObservation::SameInstance,
        Some(_) => ProcessObservation::DifferentInstance,
        None if super::process_identity::parent_pid_is_absent(pid) => {
            ProcessObservation::AbsentAtObservation
        },
        None => ProcessObservation::Unavailable,
    }
}

#[cfg(all(windows, test))]
fn observe_process(pid: u32, expected_start: &str) -> ProcessObservation {
    match super::process_identity::parent_start_and_exit(pid) {
        Some((start, _)) if start != expected_start => ProcessObservation::DifferentInstance,
        Some((_, true)) => ProcessObservation::ExitedInstance,
        Some((_, false)) => ProcessObservation::SameInstance,
        None if super::process_identity::parent_pid_is_absent(pid) => {
            ProcessObservation::AbsentAtObservation
        },
        None => ProcessObservation::Unavailable,
    }
}

pub(super) fn record_launch(
    root: &Path,
    projection: uuid::Uuid,
    parent_pid: u32,
    parent_start: &str,
    layout: &PreparedProcessMount,
) -> io::Result<()> {
    let record = LaunchRecord {
        version: RECORD_VERSION,
        projection,
        root_identity: private_directory_identity(root)?,
        mountpoints: MountpointIdentities::capture(layout)?,
        parent_pid,
        parent_start: parent_start.to_owned(),
    };
    let bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
    astrid_core::platform_fs::atomic_write_private_file(&root.join(RECORD_NAME), &bytes)
}

const PROVIDER_RECEIPT_VERSION: u8 = 2;
#[cfg(any(unix, test))]
const MAX_PROVIDER_RECEIPT_BYTES: u64 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ProviderRole {
    Workspace,
    Owner,
    Shared,
}

impl ProviderRole {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn mountpoint_name(self) -> &'static str {
        match self {
            Self::Workspace => WORKSPACE_MOUNTPOINT,
            Self::Owner => OWNER_MOUNTPOINT,
            Self::Shared => SHARED_MOUNTPOINT,
        }
    }

    const fn receipt_name(self) -> &'static str {
        match self {
            Self::Workspace => "provider-workspace.json",
            Self::Owner => "provider-owner.json",
            Self::Shared => "provider-shared.json",
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderReceipt {
    version: u8,
    role: ProviderRole,
    projection: uuid::Uuid,
    root_identity: DirectoryIdentity,
    mount_id: uuid::Uuid,
    pid: u32,
    start: String,
}

#[cfg(any(unix, test))]
fn read_provider_receipt(
    root: &Path,
    record: &LaunchRecord,
    role: ProviderRole,
) -> io::Result<ProviderReceipt> {
    read_provider_receipt_bytes(root, record, role).map(|(receipt, _)| receipt)
}

#[cfg(any(unix, test))]
fn read_provider_receipt_bytes(
    root: &Path,
    record: &LaunchRecord,
    role: ProviderRole,
) -> io::Result<(ProviderReceipt, Vec<u8>)> {
    let (identity, bytes) = astrid_core::platform_fs::read_private_file_with_directory_identity(
        &root.join(role.receipt_name()),
        MAX_PROVIDER_RECEIPT_BYTES,
    )?;
    let receipt = decode_provider_receipt(record, role, identity, &bytes)?;
    Ok((receipt, bytes))
}

#[cfg(any(unix, test))]
fn decode_provider_receipt(
    record: &LaunchRecord,
    role: ProviderRole,
    identity: DirectoryIdentity,
    bytes: &[u8],
) -> io::Result<ProviderReceipt> {
    let receipt: ProviderReceipt = serde_json::from_slice(bytes).map_err(io::Error::other)?;
    if receipt.version != PROVIDER_RECEIPT_VERSION
        || receipt.role != role
        || receipt.projection != record.projection
        || receipt.root_identity != identity
        || identity != record.root_identity
        || receipt.mount_id.is_nil()
        || receipt.pid <= 1
        || receipt.start.is_empty()
        || receipt.start.chars().any(char::is_control)
        || (role == ProviderRole::Shared && record.mountpoints.fleet_shared.is_none())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid projection provider receipt identity",
        ));
    }
    Ok(receipt)
}

#[cfg(any(unix, test))]
fn inspect_provider_receipt(
    root: &Path,
    record: &LaunchRecord,
    role: ProviderRole,
) -> Option<(ProviderReceipt, ProcessObservation)> {
    match read_provider_receipt(root, record, role) {
        Ok(receipt) => {
            let observation = observe_process(receipt.pid, &receipt.start);
            tracing::warn!(
                projection = %receipt.projection, ?role,
                mount_id = %receipt.mount_id, provider_pid = receipt.pid,
                provider_observation = ?observation,
                "Found a retained projection provider receipt"
            );
            Some((receipt, observation))
        },
        Err(error) => {
            tracing::warn!(
                projection = %record.projection, ?role, %error,
                "Retained projection provider receipt is unavailable"
            );
            None
        },
    }
}

/// Record the child before the broker releases its launch envelope over stdin.
pub(super) fn record_provider(
    child: &tokio::process::Child,
    launch: &astrid_core::storage_filesystem::StorageProviderServiceLaunchV1,
) -> io::Result<()> {
    let root = launch.mountpoint.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "provider mountpoint has no projection root",
        )
    })?;
    let record = read_launch(root)?;
    let role = match launch
        .mountpoint
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
    {
        Some(WORKSPACE_MOUNTPOINT) => ProviderRole::Workspace,
        Some(OWNER_MOUNTPOINT) => ProviderRole::Owner,
        Some(SHARED_MOUNTPOINT) if record.mountpoints.fleet_shared.is_some() => {
            ProviderRole::Shared
        },
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unknown projection mountpoint",
            ));
        },
    };
    if record.parent_pid != launch.parent.pid
        || launch.parent.start_identity.as_deref() != Some(record.parent_start.as_str())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "provider launch parent mismatch",
        ));
    }
    let pid = child
        .id()
        .ok_or_else(|| io::Error::other("provider child has no PID"))?;
    let start = parent_start_identity(pid)
        .ok_or_else(|| io::Error::other("provider creation identity is unavailable"))?;
    let receipt = ProviderReceipt {
        version: PROVIDER_RECEIPT_VERSION,
        role,
        projection: record.projection,
        root_identity: record.root_identity,
        mount_id: launch.lease.mount_id.as_uuid(),
        pid,
        start,
    };
    astrid_core::platform_fs::atomic_write_private_file(
        &root.join(role.receipt_name()),
        &serde_json::to_vec(&receipt).map_err(io::Error::other)?,
    )
}

#[cfg(target_os = "linux")]
fn open_projection_mount(path: &Path) -> io::Result<std::fs::File> {
    use nix::fcntl::{OFlag, open};
    use nix::sys::stat::Mode;

    open(
        path,
        OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(|error| io::Error::from_raw_os_error(error as i32))
}

/// Keep the descriptor alive with the evidence derived from it, so a later
/// operation can use the same mount object instead of reopening its path.
#[cfg(target_os = "linux")]
struct CapturedProviderMount {
    path: std::path::PathBuf,
    file: std::fs::File,
    id: std::num::NonZeroU64,
}

#[cfg(target_os = "linux")]
impl CapturedProviderMount {
    fn open(path: std::path::PathBuf, expected: std::num::NonZeroU64) -> io::Result<Self> {
        let file = open_projection_mount(&path)?;
        let id = astrid_core::platform_fs::linux_mount_id(&file)?;
        if id != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "retained projection mount changed",
            ));
        }
        Ok(Self { path, file, id })
    }

    fn confirms_snapshot(
        &self,
        mounts: &MountTable,
        lease: astrid_core::storage_provider::StorageMountId,
    ) -> bool {
        mounts.process_projection_mount_id(&self.path, lease) == Some(self.id)
            && mounts.mount_has_nonshared_parent(self.id)
            && astrid_core::platform_fs::linux_mount_id(&self.file).is_ok_and(|id| id == self.id)
    }
}

#[cfg(target_os = "linux")]
fn observe_mounted_provider_ownership(
    canonical_root: &Path,
    mounts: &MountTable,
    providers: &[&ProviderReceipt],
) {
    use astrid_core::storage_provider::StorageMountId;

    let owned: Vec<_> = providers
        .iter()
        .filter_map(|receipt| {
            let path = canonical_root.join(receipt.role.mountpoint_name());
            let lease = StorageMountId::from_uuid(receipt.mount_id);
            let expected = mounts.process_projection_mount_id(&path, lease)?;
            CapturedProviderMount::open(path, expected)
                .ok()
                .map(|capture| (capture, lease))
        })
        .collect();
    let paths: Vec<_> = owned
        .iter()
        .map(|(capture, _)| capture.path.as_path())
        .collect();
    let fully_owned = mounts.subtree_has_only_owned_mounts(canonical_root, &paths);
    let nonshared_attachments = !owned.is_empty()
        && owned
            .iter()
            .all(|(capture, lease)| capture.confirms_snapshot(mounts, *lease));
    tracing::debug!(
        root = %canonical_root.display(), ?paths, fully_owned, nonshared_attachments,
        "Compared captured Linux mounts with recorded provider roles and propagation"
    );
}

#[cfg(target_os = "macos")]
fn observe_mounted_provider_ownership(
    canonical_root: &Path,
    mounts: &MountTable,
    providers: &[&ProviderReceipt],
) {
    let owned: Vec<_> = providers
        .iter()
        .filter_map(|receipt| {
            let path = canonical_root.join(receipt.role.mountpoint_name());
            mounts
                .matches_fskit_resource(
                    &path,
                    &super::super::private_mount_resource_root().join(receipt.mount_id.to_string()),
                )
                .then_some(path)
        })
        .collect();
    let paths: Vec<_> = owned.iter().map(std::path::PathBuf::as_path).collect();
    let fully_owned = mounts.subtree_has_only_owned_mounts(canonical_root, &paths);
    tracing::debug!(
        root = %canonical_root.display(), ?owned, fully_owned,
        "Compared retained mount sources with recorded provider roles"
    );
}

#[cfg(any(unix, test))]
fn report_process_lifetime(
    root: &Path,
    record: &LaunchRecord,
    #[cfg(any(target_os = "linux", target_os = "macos"))] mounts: &MountTable,
    #[cfg(any(target_os = "linux", target_os = "macos"))] canonical_root: &Path,
) -> (ProcessObservation, bool) {
    let observe_provider = |role: ProviderRole| {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if mounts.at(&canonical_root.join(role.receipt_name())) != MountObservation::Absent {
            return None;
        }
        inspect_provider_receipt(root, record, role)
    };
    let daemon = record.observe_parent();
    let has_shared = record.mountpoints.fleet_shared.is_some();
    let workspace = observe_provider(ProviderRole::Workspace);
    let owner = observe_provider(ProviderRole::Owner);
    let shared = has_shared
        .then(|| observe_provider(ProviderRole::Shared))
        .flatten();
    let all_processes_gone = all_recorded_processes_gone(
        daemon,
        workspace.as_ref().map(|(_, observation)| *observation),
        owner.as_ref().map(|(_, observation)| *observation),
        shared.as_ref().map(|(_, observation)| *observation),
        has_shared,
    );
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if all_processes_gone {
        let providers = [workspace.as_ref(), owner.as_ref(), shared.as_ref()];
        let providers: Vec<_> = providers
            .into_iter()
            .flatten()
            .map(|(receipt, _)| receipt)
            .collect();
        observe_mounted_provider_ownership(canonical_root, mounts, &providers);
    }
    tracing::debug!(
        projection = %record.projection,
        parent_observation = ?daemon, all_processes_gone,
        "Observed retained projection process lifetime"
    );
    (daemon, all_processes_gone)
}

/// Inspect surviving launch records while native boot owns the home singleton.
/// Resource removal requires separate provider and filesystem evidence.
#[cfg(any(unix, test))]
pub(crate) fn inspect_previous_launches(run: &Path) -> io::Result<()> {
    let directory = run.join("process-storage");
    let inspect = || -> io::Result<()> {
        // A fresh or stopped home can have no runtime directory yet.
        // Observe the leaf without following it before inspecting the mount table.
        astrid_core::platform_fs::verify_no_redirects(&directory)?;
        match std::fs::symlink_metadata(&directory) {
            Ok(_) => {},
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let (canonical_directory, mounts) = inspect_mount_table(run)?;
        astrid_core::platform_fs::validate_private_directory(&directory)?;
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        let mut seen_reclaims = std::collections::HashSet::new();
        for entry in std::fs::read_dir(&directory)? {
            let entry = entry?;
            if let Some(projection) =
                reclaim_intent::projection_from_reclaim_name(&entry.file_name())
            {
                #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
                if !seen_reclaims.insert(projection) {
                    continue;
                }
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                if !reclaim_observation_clear(&canonical_directory, &mounts, projection) {
                    continue;
                }
                report_reclaim_intent(
                    &directory,
                    projection,
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    &canonical_directory,
                );
                continue;
            }
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let root = entry.path();
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let canonical_root = canonical_directory.join(entry.file_name());
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if !may_read_launch_record(&mounts, &canonical_root) {
                report_deferred_record_read(&root);
                continue;
            }
            if let Some(projection) = reclaim_intent::projection_from_moved_name(&entry.file_name())
            {
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                let mount_blocked =
                    reclaim_is_mount_blocked(&canonical_directory, &mounts, projection);
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                let mount_blocked = false;
                report_retired_root(&directory, projection, &root, mount_blocked);
                continue;
            }
            match read_launch(&root) {
                Ok(record) => {
                    let (daemon, all_processes_gone) = report_process_lifetime(
                        &root,
                        &record,
                        #[cfg(any(target_os = "linux", target_os = "macos"))]
                        &mounts,
                        #[cfg(any(target_os = "linux", target_os = "macos"))]
                        &canonical_root,
                    );
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    if !record.report_native_mounts(&canonical_root, &mounts) {
                        continue;
                    }
                    if all_processes_gone {
                        prepare_reclaim(
                            &directory,
                            &root,
                            &record,
                            #[cfg(any(target_os = "linux", target_os = "macos"))]
                            &canonical_directory,
                            #[cfg(any(target_os = "linux", target_os = "macos"))]
                            &mounts,
                        );
                    }
                    tracing::warn!(
                    projection = %record.projection,
                    parent_pid = record.parent_pid,
                    workspace = ?record.observe_mountpoint(&root, WORKSPACE_MOUNTPOINT, record.mountpoints.workspace),
                    owner_home = ?record.observe_mountpoint(&root, OWNER_MOUNTPOINT, record.mountpoints.home),
                    fleet_shared = ?record.mountpoints.fleet_shared.map(|identity| {
                        record.observe_mountpoint(&root, SHARED_MOUNTPOINT, identity)
                    }),
                    parent_observation = ?daemon, all_processes_gone,
                    "Found a retained process projection launch at startup"
                    );
                },
                Err(error) => report_unreadable_entry(&root, &error),
            }
        }
        Ok(())
    };
    inspect().map_err(|error| {
        tracing::warn!(path = %directory.display(), %error, "Cannot inspect previous process projection launches");
        io::Error::new(
            error.kind(),
            format!("inspect retained projection root {}: {error}", directory.display()),
        )
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn inspect_mount_table(run: &Path) -> io::Result<(std::path::PathBuf, MountTable)> {
    let canonical = std::fs::canonicalize(run)?.join("process-storage");
    let mounts = MountTable::read()?;
    if mounts.at(&canonical) != MountObservation::Absent {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "projection storage directory is mounted",
        ));
    }
    Ok((canonical, mounts))
}

#[cfg(any(unix, test))]
fn prepare_reclaim(
    directory: &Path,
    root: &Path,
    record: &LaunchRecord,
    #[cfg(any(target_os = "linux", target_os = "macos"))] canonical_directory: &Path,
    #[cfg(any(target_os = "linux", target_os = "macos"))] mounts: &MountTable,
) {
    if !record.has_original_empty_mountpoints(root) || !record.root_inventory_matches(root) {
        return;
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if !reclaim_observation_clear(canonical_directory, mounts, record.projection) {
        return;
    }
    if let Err(error) = persist_reclaim(directory, record) {
        tracing::warn!(%error, projection = %record.projection, "Could not prepare projection reclaim");
    } else {
        report_reclaim_intent(
            directory,
            record.projection,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            canonical_directory,
        );
    }
}

#[cfg(any(unix, test))]
fn report_reclaim_intent(
    directory: &Path,
    projection: uuid::Uuid,
    #[cfg(any(target_os = "linux", target_os = "macos"))] canonical_directory: &Path,
) {
    #[cfg(windows)]
    let progress = reclaim_intent::reclaim_windows(directory, projection);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let progress =
        reclaim_intent::reclaim_unmounted_unix(directory, canonical_directory, projection);
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    let progress = reclaim_intent::observe(directory, projection);
    match progress {
        Ok(progress) => {
            tracing::debug!(%projection, ?progress, "Reopened projection reclaim intent");
        },
        Err(error) => {
            tracing::warn!(%projection, %error, "Reclaim not completed; preserving projection reclaim intent");
        },
    }
}

#[cfg(any(unix, test))]
fn persist_reclaim(directory: &Path, record: &LaunchRecord) -> io::Result<()> {
    reclaim_intent::persist(directory, record)?;
    #[cfg(windows)]
    reclaim_intent::move_original(directory, record)?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn reclaim_observation_clear(
    directory: &Path,
    mounts: &MountTable,
    projection: uuid::Uuid,
) -> bool {
    mounts.at(&directory.join(reclaim_intent::name(projection))) == MountObservation::Absent
        && !mounts.has_mount_in_subtree(&directory.join(projection.simple().to_string()))
        && !mounts.has_mount_in_subtree(&directory.join(reclaim_intent::moved_name(projection)))
}

/// A directory entry that is not a retired root and has no readable record is
/// left in place; nothing here classifies or changes it.
#[cfg(any(unix, test))]
fn report_unreadable_entry(root: &Path, error: &std::io::Error) {
    tracing::warn!(
        %error,
        root = %root.display(),
        "Preserving a process projection entry without a readable launch record"
    );
}

/// The same mount conditions under which the reclaim itself refuses to run.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn reclaim_is_mount_blocked(
    canonical_directory: &Path,
    mounts: &MountTable,
    projection: uuid::Uuid,
) -> bool {
    mounts.at(canonical_directory) != MountObservation::Absent
        || !reclaim_observation_clear(canonical_directory, mounts, projection)
        || mounts.at(&canonical_directory.join(reclaim_intent::drained_name(projection)))
            != MountObservation::Absent
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn report_deferred_record_read(root: &Path) {
    tracing::warn!(
        root = %root.display(),
        "Deferring retained projection record read across a mount boundary"
    );
}

/// A retired root is removed through its reclaim intent, which this scan may
/// not have reached yet. One that an intent seen earlier in this scan has
/// already removed draws nothing. One without an intent, and one that a mount
/// keeps this pass from reclaiming, is preserved and reported.
#[cfg(any(unix, test))]
fn report_retired_root(directory: &Path, projection: uuid::Uuid, root: &Path, mount_blocked: bool) {
    if matches!(
        std::fs::symlink_metadata(root),
        Err(error) if error.kind() == io::ErrorKind::NotFound
    ) {
        return;
    }
    match reclaim_intent::intent_is_recorded(directory, projection) {
        Ok(true) if mount_blocked => tracing::warn!(
            root = %root.display(),
            "Retired projection root awaits a clear mount boundary"
        ),
        Ok(true) => tracing::debug!(
            root = %root.display(),
            "Retired projection root has a recorded reclaim intent"
        ),
        Ok(false) => tracing::warn!(
            root = %root.display(),
            "Preserving a retired projection root without a reclaim intent"
        ),
        Err(error) => tracing::warn!(
            %error,
            root = %root.display(),
            "Preserving a retired projection root whose reclaim intent cannot be read"
        ),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn may_read_launch_record(mounts: &MountTable, canonical_root: &Path) -> bool {
    mounts.at(canonical_root) == MountObservation::Absent
        && mounts.at(&canonical_root.join(RECORD_NAME)) == MountObservation::Absent
}

fn read_launch(root: &Path) -> io::Result<LaunchRecord> {
    let Some(name) = root.file_name().and_then(std::ffi::OsStr::to_str) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing projection name",
        ));
    };
    let projection = uuid::Uuid::parse_str(name)
        .ok()
        .filter(|id| id.simple().to_string() == name)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid projection directory name",
            )
        })?;
    read_launch_at(root, projection)
}

const MAX_RECORD_BYTES: u64 = 4096;

fn read_launch_at(root: &Path, projection: uuid::Uuid) -> io::Result<LaunchRecord> {
    read_launch_bytes_at(root, projection).map(|(record, _)| record)
}

fn read_launch_bytes_at(
    root: &Path,
    projection: uuid::Uuid,
) -> io::Result<(LaunchRecord, Vec<u8>)> {
    let (root_identity, bytes) =
        astrid_core::platform_fs::read_private_file_with_directory_identity(
            &root.join(RECORD_NAME),
            MAX_RECORD_BYTES,
        )?;
    let record: LaunchRecord = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    if record.version != RECORD_VERSION
        || record.projection != projection
        || record.root_identity != root_identity
        || astrid_core::platform_fs::private_directory_identity(root)? != root_identity
        || record.parent_pid <= 1
        || record.parent_start.is_empty()
        || record.parent_start.chars().any(char::is_control)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "projection launch record identity mismatch",
        ));
    }
    Ok((record, bytes))
}

#[cfg(test)]
#[path = "restart_record/tests.rs"]
mod tests;

#[cfg(all(test, unix))]
#[path = "restart_record/startup_recovery_tests.rs"]
mod startup_recovery_tests;
