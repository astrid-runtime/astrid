//! Private launch identity written before a projection can issue a lease.

use std::{io, path::Path};

use astrid_core::platform_fs::{DirectoryIdentity, private_directory_identity};

use super::PreparedProcessMount;
use super::process_identity::parent_start_identity;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::restart_mount_table::{MountObservation, MountTable};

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

#[derive(Debug, PartialEq, Eq)]
enum ProcessObservation {
    SameInstance,
    DifferentInstance,
    #[cfg(unix)]
    AbsentAtObservation,
    #[cfg(windows)]
    ExitedInstance,
    Unavailable,
}

impl ProcessObservation {
    fn original_instance_is_gone(&self) -> bool {
        match self {
            Self::SameInstance | Self::Unavailable => false,
            Self::DifferentInstance => true,
            #[cfg(unix)]
            Self::AbsentAtObservation => true,
            #[cfg(windows)]
            Self::ExitedInstance => true,
        }
    }
}

fn all_recorded_processes_gone(
    daemon: &ProcessObservation,
    workspace: Option<ProcessObservation>,
    owner: Option<ProcessObservation>,
    shared: Option<ProcessObservation>,
    has_shared: bool,
) -> bool {
    let gone = |observation: Option<ProcessObservation>| {
        observation.is_some_and(|process| process.original_instance_is_gone())
    };
    daemon.original_instance_is_gone()
        && gone(workspace)
        && gone(owner)
        && (!has_shared || gone(shared))
}

#[derive(Debug, PartialEq, Eq)]
enum MountpointObservation {
    RecordedDirectory,
    DifferentDirectory,
    Unavailable,
}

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
        astrid_core::platform_fs::observe_private_directory_inventory(
            root,
            self.root_identity,
            &names[..count],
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

#[cfg(windows)]
fn observe_process(pid: u32, expected_start: &str) -> ProcessObservation {
    match super::process_identity::parent_start_and_exit(pid) {
        Some((start, _)) if start != expected_start => ProcessObservation::DifferentInstance,
        Some((_, true)) => ProcessObservation::ExitedInstance,
        Some((_, false)) => ProcessObservation::SameInstance,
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

    fn receipt_name(self) -> &'static str {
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

fn read_provider_receipt(
    root: &Path,
    record: &LaunchRecord,
    role: ProviderRole,
) -> io::Result<ProviderReceipt> {
    let (identity, bytes) = astrid_core::platform_fs::read_private_file_with_directory_identity(
        &root.join(role.receipt_name()),
        MAX_PROVIDER_RECEIPT_BYTES,
    )?;
    let receipt: ProviderReceipt = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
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

fn inspect_provider_receipt(
    root: &Path,
    record: &LaunchRecord,
    role: ProviderRole,
    #[cfg(any(target_os = "linux", target_os = "macos"))] mounts: &MountTable,
    #[cfg(any(target_os = "linux", target_os = "macos"))] canonical_root: &Path,
) -> Option<ProcessObservation> {
    match read_provider_receipt(root, record, role) {
        Ok(receipt) => {
            #[cfg(target_os = "linux")]
            let source_matches = mounts.matches_process_projection(
                &canonical_root.join(role.mountpoint_name()),
                astrid_core::storage_provider::StorageMountId::from_uuid(receipt.mount_id),
            );
            #[cfg(target_os = "macos")]
            let source_matches = mounts.matches_fskit_resource(
                &canonical_root.join(role.mountpoint_name()),
                &super::super::private_mount_resource_root().join(receipt.mount_id.to_string()),
            );
            let observation = observe_process(receipt.pid, &receipt.start);
            tracing::warn!(
                projection = %receipt.projection, ?role,
                mount_id = %receipt.mount_id, provider_pid = receipt.pid,
                provider_observation = ?observation,
                "Found a retained projection provider receipt"
            );
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            tracing::debug!(
                projection = %receipt.projection, ?role, source_matches,
                "Compared the native mount source with the retained lease"
            );
            Some(observation)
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
        inspect_provider_receipt(
            root,
            record,
            role,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            mounts,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            canonical_root,
        )
    };
    let daemon = record.observe_parent();
    let has_shared = record.mountpoints.fleet_shared.is_some();
    let all_processes_gone = all_recorded_processes_gone(
        &daemon,
        observe_provider(ProviderRole::Workspace),
        observe_provider(ProviderRole::Owner),
        if has_shared {
            observe_provider(ProviderRole::Shared)
        } else {
            None
        },
        has_shared,
    );
    tracing::debug!(
        projection = %record.projection,
        parent_observation = ?daemon, all_processes_gone,
        "Observed retained projection process lifetime"
    );
    (daemon, all_processes_gone)
}

/// Inspect surviving launch records while native boot owns the home singleton.
/// Resource removal requires separate provider and filesystem evidence.
pub(crate) fn inspect_previous_launches(run: &Path) {
    let directory = run.join("process-storage");
    let inspect = || -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let (canonical_directory, mounts) = {
            let canonical = std::fs::canonicalize(run)?.join("process-storage");
            let mounts = MountTable::read()?;
            if mounts.at(&canonical) != MountObservation::Absent {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "projection storage directory is mounted",
                ));
            }
            (canonical, mounts)
        };
        match astrid_core::platform_fs::validate_private_directory(&directory) {
            Ok(()) => {},
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        }
        for entry in std::fs::read_dir(&directory)? {
            let entry = entry?;
            let root = entry.path();
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let canonical_root = canonical_directory.join(entry.file_name());
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if !may_read_launch_record(&mounts, &canonical_root) {
                tracing::warn!(
                    root = %root.display(),
                    "Deferring retained projection record read across a mount boundary"
                );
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
                        let original_empty_mountpoints =
                            record.has_original_empty_mountpoints(&root);
                        let expected_root_inventory = record.root_inventory_matches(&root);
                        tracing::debug!(
                            projection = %record.projection, original_empty_mountpoints, expected_root_inventory,
                            "Inspected original unmounted projection directories"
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
                Err(error) => tracing::warn!(
                    %error,
                    root = %root.display(),
                    "Preserving an unclassified process projection entry"
                ),
            }
        }
        Ok(())
    };
    if let Err(error) = inspect() {
        tracing::warn!(%error, "Cannot inspect previous process projection launches");
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn may_read_launch_record(mounts: &MountTable, canonical_root: &Path) -> bool {
    mounts.at(canonical_root) == MountObservation::Absent
        && mounts.at(&canonical_root.join(RECORD_NAME)) == MountObservation::Absent
}

fn read_launch(root: &Path) -> io::Result<LaunchRecord> {
    const MAX_RECORD_BYTES: u64 = 4096;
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
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_requires_a_known_exit_for_every_applicable_provider() {
        use ProcessObservation::{DifferentInstance, SameInstance, Unavailable};
        for (daemon, workspace, owner, shared, has_shared, expected) in [
            (
                DifferentInstance,
                Some(DifferentInstance),
                Some(DifferentInstance),
                None,
                false,
                true,
            ),
            (
                DifferentInstance,
                Some(DifferentInstance),
                Some(DifferentInstance),
                Some(DifferentInstance),
                true,
                true,
            ),
            (
                SameInstance,
                Some(DifferentInstance),
                Some(DifferentInstance),
                None,
                false,
                false,
            ),
            (
                Unavailable,
                Some(DifferentInstance),
                Some(DifferentInstance),
                None,
                false,
                false,
            ),
            (
                DifferentInstance,
                None,
                Some(DifferentInstance),
                None,
                false,
                false,
            ),
            (
                DifferentInstance,
                Some(DifferentInstance),
                Some(Unavailable),
                None,
                false,
                false,
            ),
            (
                DifferentInstance,
                Some(DifferentInstance),
                Some(DifferentInstance),
                None,
                true,
                false,
            ),
            (
                DifferentInstance,
                Some(DifferentInstance),
                Some(DifferentInstance),
                Some(SameInstance),
                true,
                false,
            ),
        ] {
            assert_eq!(
                all_recorded_processes_gone(&daemon, workspace, owner, shared, has_shared),
                expected
            );
        }
    }

    fn prepare_test_layout(root: &Path) -> PreparedProcessMount {
        super::super::prepare_process_mount_layout(root, super::super::StateOwner::System).unwrap()
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn opening_a_record_requires_both_its_root_and_leaf_to_be_unmounted() {
        let root = Path::new("/projections/retained");
        let table = MountTable::parse(
            concat!(
                "24 1 0:2 / / rw - ext4 /dev/root rw\n",
                "25 24 0:3 / /projections/retained/launch-custody.json rw - tmpfs tmpfs rw\n",
                "26 24 0:4 / /projections/other rw - tmpfs tmpfs rw\n",
                "27 24 0:5 / /projections/clear/workspace rw - fuse.astrid AOS rw\n",
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(!may_read_launch_record(&table, root));
        assert!(!may_read_launch_record(
            &table,
            Path::new("/projections/other")
        ));
        assert!(may_read_launch_record(
            &table,
            Path::new("/projections/clear")
        ));
    }

    #[test]
    fn provider_receipt_is_bound_to_the_projection_and_role() {
        let directory = tempfile::tempdir().unwrap();
        let id = uuid::Uuid::new_v4();
        let root = directory.path().join(id.simple().to_string());
        astrid_core::platform_fs::ensure_private_directory(&root).unwrap();
        record_launch(&root, id, 42, "daemon", &prepare_test_layout(&root)).unwrap();
        let launch = read_launch(&root).unwrap();
        let mut receipt = ProviderReceipt {
            version: PROVIDER_RECEIPT_VERSION,
            role: ProviderRole::Workspace,
            projection: id,
            root_identity: launch.root_identity,
            mount_id: uuid::Uuid::new_v4(),
            pid: 43,
            start: "provider".to_owned(),
        };
        let write = |name, receipt: &ProviderReceipt| {
            astrid_core::platform_fs::atomic_write_private_file(
                &root.join(name),
                &serde_json::to_vec(receipt).unwrap(),
            )
            .unwrap();
        };
        receipt.pid = std::process::id();
        receipt.start = parent_start_identity(receipt.pid).unwrap();
        write(ProviderRole::Workspace.receipt_name(), &receipt);
        let reopened = read_provider_receipt(&root, &launch, ProviderRole::Workspace).unwrap();
        assert_eq!(
            observe_process(reopened.pid, &reopened.start),
            ProcessObservation::SameInstance
        );

        receipt.start.push('0');
        write(ProviderRole::Workspace.receipt_name(), &receipt);
        let reopened = read_provider_receipt(&root, &launch, ProviderRole::Workspace).unwrap();
        assert_eq!(
            observe_process(reopened.pid, &reopened.start),
            ProcessObservation::DifferentInstance
        );
        write(ProviderRole::Owner.receipt_name(), &receipt);
        assert!(read_provider_receipt(&root, &launch, ProviderRole::Owner).is_err());

        receipt.projection = uuid::Uuid::new_v4();
        write(ProviderRole::Workspace.receipt_name(), &receipt);
        assert!(read_provider_receipt(&root, &launch, ProviderRole::Workspace).is_err());
    }

    #[test]
    fn record_reopens_with_the_exact_projection_and_parent() {
        let directory = tempfile::tempdir().unwrap();
        let projection = uuid::Uuid::new_v4();
        let root = directory.path().join(projection.simple().to_string());
        astrid_core::platform_fs::ensure_private_directory(&root).unwrap();

        record_launch(
            &root,
            projection,
            42,
            "start-instance",
            &prepare_test_layout(&root),
        )
        .unwrap();

        let path = root.join(RECORD_NAME);
        astrid_core::platform_fs::validate_private_file(&path).unwrap();
        let reopened: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(
            reopened,
            serde_json::json!({
                "version": RECORD_VERSION,
                "root_identity": astrid_core::platform_fs::private_directory_identity(&root).unwrap(),
                "projection": projection,
                "mountpoints": {
                    "workspace": private_directory_identity(&root.join(WORKSPACE_MOUNTPOINT)).unwrap(),
                    "home": private_directory_identity(&root.join(OWNER_MOUNTPOINT)).unwrap(),
                    "fleet_shared": null,
                },
                "parent_pid": 42,
                "parent_start": "start-instance",
            })
        );
    }
    #[test]
    fn reader_refuses_foreign_or_unknown_records_without_cleanup() {
        let directory = tempfile::tempdir().unwrap();
        let projection = uuid::Uuid::new_v4();
        let root = directory.path().join(projection.simple().to_string());
        astrid_core::platform_fs::ensure_private_directory(&root).unwrap();

        let missing = read_launch(&root);
        assert!(matches!(missing, Err(error) if error.kind() == io::ErrorKind::NotFound));
        record_launch(
            &root,
            uuid::Uuid::new_v4(),
            42,
            "start-instance",
            &prepare_test_layout(&root),
        )
        .unwrap();
        assert!(read_launch(&root).is_err());
        record_launch(
            &root,
            projection,
            42,
            "start-instance",
            &prepare_test_layout(&root),
        )
        .unwrap();
        assert_eq!(read_launch(&root).unwrap().projection, projection);
        assert!(root.is_dir());
    }
    #[test]
    fn observes_only_the_original_underlying_mountpoint_directory() {
        let directory = tempfile::tempdir().unwrap();
        let projection = uuid::Uuid::new_v4();
        let root = directory.path().join(projection.simple().to_string());
        astrid_core::platform_fs::ensure_private_directory(&root).unwrap();
        let layout = prepare_test_layout(&root);
        record_launch(&root, projection, 42, "start-instance", &layout).unwrap();
        let record = read_launch(&root).unwrap();
        let check =
            || record.observe_mountpoint(&root, WORKSPACE_MOUNTPOINT, record.mountpoints.workspace);
        assert_eq!(check(), MountpointObservation::RecordedDirectory);

        let retained = root.join("retained");
        std::fs::rename(&layout.workspace, &retained).unwrap();
        assert_eq!(check(), MountpointObservation::Unavailable);
        astrid_core::platform_fs::ensure_private_directory(&layout.workspace).unwrap();
        assert_eq!(check(), MountpointObservation::DifferentDirectory);
    }

    #[test]
    fn restart_checks_emptiness_on_the_original_mountpoint() {
        let directory = tempfile::tempdir().unwrap();
        let projection = uuid::Uuid::new_v4();
        let root = directory.path().join(projection.simple().to_string());
        astrid_core::platform_fs::ensure_private_directory(&root).unwrap();
        let layout = prepare_test_layout(&root);
        record_launch(&root, projection, 42, "start-instance", &layout).unwrap();
        let record = read_launch(&root).unwrap();
        assert!(record.has_original_empty_mountpoints(&root));
        let payload = layout.workspace.join("unrecorded-data");
        std::fs::write(&payload, b"preserve").unwrap();
        assert!(!record.has_original_empty_mountpoints(&root));
        std::fs::rename(&layout.workspace, root.join("retained")).unwrap();
        assert!(!record.has_original_empty_mountpoints(&root));
        astrid_core::platform_fs::ensure_private_directory(&layout.workspace).unwrap();
        assert!(!record.has_original_empty_mountpoints(&root));
        assert_eq!(
            std::fs::read(root.join("retained/unrecorded-data")).unwrap(),
            b"preserve"
        );
    }

    #[test]
    fn restart_rejects_an_unrecorded_root_entry() {
        let directory = tempfile::tempdir().unwrap();
        let projection = uuid::Uuid::new_v4();
        let root = directory.path().join(projection.simple().to_string());
        astrid_core::platform_fs::ensure_private_directory(&root).unwrap();
        let layout = prepare_test_layout(&root);
        record_launch(&root, projection, 42, "daemon", &layout).unwrap();
        let record = read_launch(&root).unwrap();
        assert!(!record.root_inventory_matches(&root));
        for role in [ProviderRole::Owner, ProviderRole::Workspace] {
            std::fs::write(root.join(role.receipt_name()), b"fixture").unwrap();
        }
        assert!(record.root_inventory_matches(&root));
        let extra = root.join("unrecorded");
        std::fs::write(&extra, b"retain").unwrap();
        assert!(!record.root_inventory_matches(&root));
        assert_eq!(std::fs::read(extra).unwrap(), b"retain");
    }

    #[test]
    fn copied_record_does_not_classify_a_replacement_root() {
        let directory = tempfile::tempdir().unwrap();
        let projection = uuid::Uuid::new_v4();
        let root = directory.path().join(projection.simple().to_string());
        astrid_core::platform_fs::ensure_private_directory(&root).unwrap();
        record_launch(
            &root,
            projection,
            42,
            "start-instance",
            &prepare_test_layout(&root),
        )
        .unwrap();
        let retained = directory.path().join("retained");
        std::fs::rename(&root, &retained).unwrap();
        astrid_core::platform_fs::ensure_private_directory(&root).unwrap();
        let copied = std::fs::read(retained.join(RECORD_NAME)).unwrap();
        astrid_core::platform_fs::atomic_write_private_file(&root.join(RECORD_NAME), &copied)
            .unwrap();
        assert!(
            matches!(read_launch(&root), Err(error) if error.kind() == io::ErrorKind::InvalidData)
        );
        assert!(retained.join(RECORD_NAME).is_file());
        assert!(root.join(RECORD_NAME).is_file());
    }

    #[cfg(unix)]
    #[test]
    fn observes_pid_absence_after_reaping_a_child() {
        use super::super::process_identity::parent_pid_is_absent;

        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let pid = child.id();
        assert!(!parent_pid_is_absent(std::process::id()));
        assert!(!parent_pid_is_absent(0));
        assert!(!parent_pid_is_absent(u32::MAX));
        child.wait().unwrap();
        if parent_pid_is_absent(pid) {
            let directory = tempfile::tempdir().unwrap();
            let projection = uuid::Uuid::new_v4();
            let root = directory.path().join(projection.simple().to_string());
            astrid_core::platform_fs::ensure_private_directory(&root).unwrap();
            record_launch(
                &root,
                projection,
                pid,
                "prior-instance",
                &prepare_test_layout(&root),
            )
            .unwrap();
            let observation = read_launch(&root).unwrap().observe_parent();
            // PID reuse between the two native observations remains possible.
            assert_ne!(observation, ProcessObservation::SameInstance);
        }
    }

    #[test]
    fn observes_the_live_writer_and_preserves_its_record_after_exit() {
        const PROBE_PATH: &str = "ASTRID_PROJECTION_RECORD_EXIT_PROBE";
        const EXIT_WITH_RECORD: i32 = 87;

        if let Some(root) = std::env::var_os(PROBE_PATH) {
            let root = std::path::PathBuf::from(root);
            let projection =
                uuid::Uuid::parse_str(root.file_name().unwrap().to_str().unwrap()).unwrap();
            let pid = std::process::id();
            let start = parent_start_identity(pid).unwrap();
            record_launch(&root, projection, pid, &start, &prepare_test_layout(&root)).unwrap();
            let mut record = read_launch(&root).unwrap();
            assert_eq!(record.observe_parent(), ProcessObservation::SameInstance);
            record.parent_start.push('0');
            assert_eq!(
                record.observe_parent(),
                ProcessObservation::DifferentInstance
            );
            std::process::exit(EXIT_WITH_RECORD);
        }

        let directory = tempfile::tempdir().unwrap();
        let projection = uuid::Uuid::new_v4();
        let root = directory.path().join(projection.simple().to_string());
        astrid_core::platform_fs::ensure_private_directory(&root).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg(
                concat!(
                    module_path!(),
                    "::observes_the_live_writer_and_preserves_its_record_after_exit"
                )
                .split_once("::")
                .unwrap()
                .1,
            )
            .arg("--exact")
            .env(PROBE_PATH, &root)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(EXIT_WITH_RECORD),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let record = read_launch(&root).unwrap();
        assert_eq!(record.projection, projection);
        #[cfg(unix)]
        assert!(matches!(
            record.observe_parent(),
            ProcessObservation::AbsentAtObservation
                | ProcessObservation::Unavailable
                | ProcessObservation::DifferentInstance
        ));
        #[cfg(windows)]
        assert!(matches!(
            record.observe_parent(),
            ProcessObservation::ExitedInstance
                | ProcessObservation::Unavailable
                | ProcessObservation::DifferentInstance
        ));
        assert!(root.join(RECORD_NAME).is_file());
    }

    #[cfg(unix)]
    #[test]
    fn reader_refuses_redirected_and_oversized_records() {
        let directory = tempfile::tempdir().unwrap();
        let projection = uuid::Uuid::new_v4();
        let root = directory.path().join(projection.simple().to_string());
        astrid_core::platform_fs::ensure_private_directory(&root).unwrap();
        let record = root.join(RECORD_NAME);
        let outside = directory.path().join("outside");
        std::fs::write(&outside, b"untrusted").unwrap();
        std::os::unix::fs::symlink(outside, &record).unwrap();
        assert!(read_launch(&root).is_err());
        std::fs::remove_file(&record).unwrap();
        astrid_core::platform_fs::atomic_write_private_file(&record, &[b' '; 4097]).unwrap();
        assert!(
            matches!(read_launch(&root), Err(error) if error.kind() == io::ErrorKind::InvalidData)
        );
    }
}
