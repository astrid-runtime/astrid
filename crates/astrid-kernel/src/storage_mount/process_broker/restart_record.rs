//! Private launch identity written before a projection can issue a lease.

use std::{io, path::Path};

use astrid_core::platform_fs::{DirectoryIdentity, private_directory_identity};

use super::PreparedProcessMount;
use super::process_identity::parent_start_identity;
#[cfg(any(unix, test))]
use super::restart_identity::{
    MountpointObservation, ProcessObservation, ProviderReceiptFields, all_recorded_processes_gone,
    classify_process, matches_provider,
};
use super::restart_identity::{PROVIDER_RECEIPT_VERSION, RECORD_VERSION, mountpoint_identities};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::restart_mount_table::{MountObservation, MountTable};

#[cfg(any(unix, test))]
#[path = "restart_record/reclaim_intent.rs"]
mod reclaim_intent;

pub(super) const RECORD_NAME: &str = "launch-custody.json";
pub(super) const WORKSPACE_MOUNTPOINT: &str = "workspace";
pub(super) const OWNER_MOUNTPOINT: &str = "owner";
pub(super) const SHARED_MOUNTPOINT: &str = "shared";

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MountpointIdentities {
    workspace: DirectoryIdentity,
    home: DirectoryIdentity,
    fleet_shared: Option<DirectoryIdentity>,
}

impl MountpointIdentities {
    fn capture(layout: &PreparedProcessMount) -> io::Result<Self> {
        let (workspace, home, fleet_shared) = mountpoint_identities(
            private_directory_identity(&layout.workspace)?,
            private_directory_identity(&layout.home)?,
            layout
                .fleet_shared
                .as_deref()
                .map(private_directory_identity)
                .transpose()?,
        );
        Ok(Self {
            workspace,
            home,
            fleet_shared,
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
impl LaunchRecord {
    fn observe_mountpoint(
        &self,
        root: &Path,
        name: &str,
        identity: DirectoryIdentity,
    ) -> MountpointObservation {
        super::restart_identity::observe_mountpoint(
            &self.root_identity,
            name,
            &identity,
            |root_identity: &DirectoryIdentity, name: &str, child: &DirectoryIdentity| {
                astrid_core::platform_fs::observe_private_child_directory(
                    root,
                    *root_identity,
                    name,
                    *child,
                )
                .ok()
            },
        )
        .0
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn with_clear_mount_snapshot(
        &self,
        canonical_root: &Path,
        table: &MountTable,
        probe: impl FnOnce(&Self),
    ) {
        // Keep every observation in the pass on the same snapshot and root.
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
        let _ = super::restart_identity::with_unmounted_projection(
            Some(subtree_mounted),
            workspace == MountObservation::Absent,
            owner_home == MountObservation::Absent,
            fleet_shared.map(|status| status == MountObservation::Absent),
            self,
            probe,
        );
    }

    fn has_original_empty_mountpoints(&self, root: &Path) -> bool {
        let empty = |name: &str, identity| {
            super::restart_identity::observe_empty_mountpoint(
                &self.root_identity,
                name,
                &identity,
                |parent: &DirectoryIdentity, name: &str, child: &DirectoryIdentity| {
                    astrid_core::platform_fs::observe_empty_private_child_directory(
                        root, *parent, name, *child,
                    )
                    .ok()
                },
            )
            .0
        };
        super::restart_identity::original_mountpoints_empty(
            empty(WORKSPACE_MOUNTPOINT, self.mountpoints.workspace),
            empty(OWNER_MOUNTPOINT, self.mountpoints.home),
            self.mountpoints
                .fleet_shared
                .map(|identity| empty(SHARED_MOUNTPOINT, identity)),
        )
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
        super::restart_identity::observe_inventory(
            &self.root_identity,
            expected,
            |identity: &DirectoryIdentity, names: &[&str]| {
                astrid_core::platform_fs::observe_private_directory_inventory(
                    root, *identity, names,
                )
                .ok()
            },
        )
        .0
    }

    fn observe_parent(&self) -> ProcessObservation {
        observe_process(self.parent_pid, &self.parent_start)
    }
}

#[cfg(unix)]
fn observe_process(pid: u32, expected_start: &str) -> ProcessObservation {
    let observed = parent_start_identity(pid);
    let pid_absent = observed.is_none() && super::process_identity::parent_pid_is_absent(pid);
    classify_process(expected_start, observed.as_deref(), pid_absent, false)
}

#[cfg(all(windows, test))]
fn observe_process(pid: u32, expected_start: &str) -> ProcessObservation {
    let observed = super::process_identity::parent_start_and_exit(pid);
    let pid_absent = observed.is_none() && super::process_identity::parent_pid_is_absent(pid);
    classify_process(
        expected_start,
        observed.as_ref().map(|(start, _)| start.as_str()),
        pid_absent,
        observed.as_ref().is_some_and(|(_, exited)| *exited),
    )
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
    let expected_role = (role != ProviderRole::Shared || record.mountpoints.fleet_shared.is_some())
        .then_some(role as u8);
    if !matches_provider(
        &ProviderReceiptFields {
            version: receipt.version,
            role: receipt.role as u8,
            projection: receipt.projection.as_u128(),
            mount: receipt.mount_id.as_u128(),
            pid: receipt.pid,
        },
        expected_role,
        record.projection.as_u128(),
        receipt.root_identity == identity,
        identity == record.root_identity,
        !receipt.start.is_empty() && !receipt.start.chars().any(char::is_control),
    ) {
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
        let file = super::restart_identity::capture_linux_mount(
            path.as_path(),
            expected,
            open_projection_mount,
            astrid_core::platform_fs::linux_mount_id,
        )?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "retained projection mount changed",
            )
        })?;
        Ok(Self {
            path,
            file,
            id: expected,
        })
    }

    fn confirms_snapshot(
        &self,
        mounts: &MountTable,
        lease: astrid_core::storage_provider::StorageMountId,
    ) -> bool {
        super::restart_identity::confirms_retained_mount(
            self.id,
            mounts.process_projection_mount_id(&self.path, lease),
            mounts.mount_has_nonshared_parent(self.id),
            &self.file,
            astrid_core::platform_fs::linux_mount_id,
        )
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
        &daemon,
        workspace
            .as_ref()
            .map(|(_, observation)| observation.clone()),
        owner.as_ref().map(|(_, observation)| observation.clone()),
        shared.as_ref().map(|(_, observation)| observation.clone()),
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

#[cfg(any(unix, test))]
fn prepare_reclaim(
    directory: &Path,
    root: &Path,
    record: &LaunchRecord,
    all_processes_gone: bool,
    #[cfg(any(target_os = "linux", target_os = "macos"))] canonical_directory: &Path,
    #[cfg(any(target_os = "linux", target_os = "macos"))] mounts: &MountTable,
) {
    let original_empty_mountpoints = record.has_original_empty_mountpoints(root);
    let expected_root_inventory = record.root_inventory_matches(root);
    tracing::debug!(
        projection = %record.projection, original_empty_mountpoints, expected_root_inventory,
        "Inspected original unmounted projection directories"
    );
    let Some(result) = super::restart_identity::prepare_reclaim_intent(
        (directory, record),
        all_processes_gone,
        original_empty_mountpoints,
        expected_root_inventory,
        |(_, selected): &(&Path, &LaunchRecord)| {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                reclaim_observation_clear(canonical_directory, mounts, selected.projection)
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                let _ = selected;
                true
            }
        },
        |(directory, record)| persist_reclaim(directory, record),
    ) else {
        return;
    };
    let replay = super::restart_identity::replay_persisted_reclaim(
        record.projection,
        result,
        |projection| {
            report_reclaim_intent(
                directory,
                projection,
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                canonical_directory,
            );
        },
    );
    if let Err(error) = replay {
        tracing::warn!(%error, projection = %record.projection, "Failed to persist projection reclaim intent");
    }
}

/// Inspect surviving launch records while native boot owns the home singleton.
/// Resource removal requires separate provider and filesystem evidence.
#[cfg(any(unix, test))]
pub(crate) fn inspect_previous_launches(run: &Path) {
    let directory = run.join("process-storage");
    let inspect = || -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let (canonical_directory, mounts) = inspect_mount_table(run)?;
        match astrid_core::platform_fs::validate_private_directory(&directory) {
            Ok(()) => {},
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        }
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        let mut seen_reclaims = std::collections::HashSet::new();
        for entry in std::fs::read_dir(&directory)? {
            let entry = entry?;
            if observe_reclaim_entry(
                &directory,
                &entry.file_name(),
                #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
                &mut seen_reclaims,
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                &canonical_directory,
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                &mounts,
            ) || !entry.file_type()?.is_dir()
            {
                continue;
            }
            let root = entry.path();
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let canonical_root = canonical_directory.join(entry.file_name());
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let result = {
                let Some(result) =
                    read_retained_record(&mounts, &canonical_root, &root, read_launch)
                else {
                    report_deferred_record_read(&root);
                    continue;
                };
                result
            };
            #[cfg(windows)]
            let result = read_launch(&root);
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
            match result {
                Ok(record) => {
                    let (daemon, all_processes_gone) = report_process_lifetime(
                        &root,
                        &record,
                        #[cfg(any(target_os = "linux", target_os = "macos"))]
                        &mounts,
                        #[cfg(any(target_os = "linux", target_os = "macos"))]
                        &canonical_root,
                    );
                    let probe = |record: &LaunchRecord| {
                        if all_processes_gone {
                            prepare_reclaim(
                                &directory,
                                &root,
                                record,
                                all_processes_gone,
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
                    };
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    record.with_clear_mount_snapshot(&canonical_root, &mounts, probe);
                    #[cfg(windows)]
                    probe(&record);
                },
                Err(error) => report_unreadable_entry(&root, &error),
            }
        }
        Ok(())
    };
    if let Err(error) = inspect() {
        tracing::warn!(%error, "Cannot inspect previous process projection launches");
    }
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
fn observe_reclaim_entry(
    directory: &Path,
    name: &std::ffi::OsStr,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    seen_reclaims: &mut std::collections::HashSet<uuid::Uuid>,
    #[cfg(any(target_os = "linux", target_os = "macos"))] canonical_directory: &Path,
    #[cfg(any(target_os = "linux", target_os = "macos"))] mounts: &MountTable,
) -> bool {
    let Some(projection) = reclaim_intent::projection_from_reclaim_name(name) else {
        return false;
    };
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let _ = super::restart_identity::replay_clear_reclaim(
        projection,
        |projection| reclaim_observation_clear(canonical_directory, mounts, projection),
        |projection| seen_reclaims.insert(projection),
        |projection| report_reclaim_intent(directory, projection, canonical_directory),
    );
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        #[cfg(windows)]
        if !seen_reclaims.insert(projection) {
            return true;
        }
        report_reclaim_intent(directory, projection);
    }
    true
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
    #[cfg(windows)]
    {
        super::restart_identity::persist_before_reclaim_move(
            (directory, record),
            |&(directory, record): &(&Path, &LaunchRecord)| {
                reclaim_intent::persist(directory, record)
            },
            |(directory, record)| reclaim_intent::move_original(directory, record),
        )
    }
    #[cfg(not(windows))]
    {
        reclaim_intent::persist(directory, record)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn reclaim_observation_clear(
    directory: &Path,
    mounts: &MountTable,
    projection: uuid::Uuid,
) -> bool {
    super::restart_identity::reclaim_paths_clear(
        mounts.at(&directory.join(reclaim_intent::name(projection))) == MountObservation::Absent,
        !mounts.has_mount_in_subtree(&directory.join(projection.simple().to_string())),
        !mounts.has_mount_in_subtree(&directory.join(reclaim_intent::moved_name(projection))),
    )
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
    let (parent, projection, checkpoint) =
        reclaim_mount_boundary(canonical_directory, mounts, projection);
    !super::restart_identity::reclaim_mutation_boundary_clear(parent, projection, checkpoint)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn reclaim_mount_boundary(
    directory: &Path,
    mounts: &MountTable,
    projection: uuid::Uuid,
) -> (bool, bool, bool) {
    (
        mounts.at(directory) == MountObservation::Absent,
        reclaim_observation_clear(directory, mounts, projection),
        mounts.at(&directory.join(reclaim_intent::drained_name(projection)))
            == MountObservation::Absent,
    )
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
fn read_retained_record<T>(
    mounts: &MountTable,
    canonical_root: &Path,
    root: &Path,
    read: impl FnOnce(&Path) -> T,
) -> Option<T> {
    super::restart_identity::read_unmounted_record(
        mounts.at(canonical_root) == MountObservation::Absent,
        mounts.at(&canonical_root.join(RECORD_NAME)) == MountObservation::Absent,
        root,
        read,
    )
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
    let record_matches = super::restart_identity::matches(
        record.version,
        record.projection.as_u128(),
        projection.as_u128(),
        record.parent_pid,
        !record.parent_start.is_empty() && !record.parent_start.chars().any(char::is_control),
        record.root_identity == root_identity,
    );
    if !super::restart_identity::confirm_directory(
        record_matches,
        &root_identity,
        |held: &astrid_core::platform_fs::DirectoryIdentity| -> io::Result<bool> {
            Ok(astrid_core::platform_fs::private_directory_identity(root)? == *held)
        },
    )? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "projection launch record identity mismatch",
        ));
    }
    Ok((record, bytes))
}

#[cfg(all(test, unix))]
#[path = "restart_record/startup_recovery_tests.rs"]
mod startup_recovery_tests;
#[cfg(test)]
#[path = "restart_record/tests.rs"]
mod tests;
