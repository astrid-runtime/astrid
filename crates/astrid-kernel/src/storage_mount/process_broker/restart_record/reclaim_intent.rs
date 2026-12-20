//! Durable reclaim intent lives beside the projection so it survives root retirement.

use super::LaunchRecord;
use astrid_core::platform_fs::{self, PrivateProjectionInspection};
use std::{ffi::OsStr, io, path::Path};

const PREFIX: &str = ".reclaim-";
const MOVED_PREFIX: &str = ".retired-";
#[cfg(any(windows, target_os = "linux", target_os = "macos", test))]
const DRAINED_PREFIX: &str = ".reclaim-drained-";
const SUFFIX: &str = ".json";
const MAX_INTENT_BYTES: u64 = 4096;

pub(super) fn name(projection: uuid::Uuid) -> String {
    format!("{PREFIX}{}{SUFFIX}", projection.simple())
}

pub(super) fn projection_from_reclaim_name(name: &OsStr) -> Option<uuid::Uuid> {
    let name = name.to_str()?;
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    if let Some(projection) = projection_from_record_name(name, DRAINED_PREFIX) {
        return Some(projection);
    }
    projection_from_record_name(name, PREFIX)
}

fn projection_from_record_name(name: &str, prefix: &str) -> Option<uuid::Uuid> {
    let value = name.strip_prefix(prefix)?.strip_suffix(SUFFIX)?;
    uuid::Uuid::parse_str(value)
        .ok()
        .filter(|id| id.simple().to_string() == value)
}

pub(super) fn moved_name(projection: uuid::Uuid) -> String {
    format!("{MOVED_PREFIX}{}", projection.simple())
}

/// The projection a retired root name records, when it is a canonical one.
pub(super) fn projection_from_moved_name(name: &OsStr) -> Option<uuid::Uuid> {
    let value = name.to_str()?.strip_prefix(MOVED_PREFIX)?;
    uuid::Uuid::parse_str(value)
        .ok()
        .filter(|id| id.simple().to_string() == value)
}

/// Whether a projection's reclaim intent is still recorded beside its root.
/// An intent is a regular file; an error reading the directory is reported.
pub(super) fn intent_is_recorded(directory: &Path, projection: uuid::Uuid) -> io::Result<bool> {
    match std::fs::symlink_metadata(directory.join(name(projection))) {
        Ok(metadata) => Ok(metadata.file_type().is_file()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos", test))]
pub(super) fn drained_name(projection: uuid::Uuid) -> String {
    format!("{DRAINED_PREFIX}{}{SUFFIX}", projection.simple())
}

#[cfg(windows)]
pub(super) fn with_private_transaction_lock<'a>(
    root: &Path,
    expected: &[&'a str],
) -> Option<Vec<&'a str>> {
    let name = platform_fs::PRIVATE_FILE_TRANSACTION_LOCK_NAME;
    let inspection = PrivateProjectionInspection::try_open(root).ok()?;
    if !inspection.matches_private_file(Path::new(name), &[]).ok()? {
        return None;
    }
    let mut names = expected.to_vec();
    names.push(name);
    Some(names)
}

/// Exact private bytes authorized for a later handle-relative removal. The
/// typed fields fix the only file names that replay will be allowed to use.
#[cfg(any(windows, target_os = "linux", target_os = "macos", test))]
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DrainedReceipts {
    launch: Vec<u8>,
    workspace: Vec<u8>,
    owner: Vec<u8>,
    shared: Option<Vec<u8>>,
}

#[cfg(any(windows, target_os = "linux", target_os = "macos", test))]
impl DrainedReceipts {
    // A JSON byte array takes at most four bytes per input byte. The remaining
    // allowance covers the fixed field names, delimiters and optional `null`.
    const MAX_BYTES: u64 =
        4 * (super::MAX_RECORD_BYTES + 3 * super::MAX_PROVIDER_RECEIPT_BYTES) + 128;

    fn capture(
        root: &Path,
        projection: uuid::Uuid,
        expected_intent: &[u8],
        process_is_gone: impl Fn(u32, &str) -> bool,
    ) -> io::Result<Self> {
        use super::ProviderRole;

        let (record, launch) = super::read_launch_bytes_at(root, projection)?;
        let canonical = serde_json::to_vec(&record).map_err(io::Error::other)?;
        let launch = super::super::restart_identity::retain_exited_launch(
            record.parent_pid,
            &record.parent_start,
            launch,
            &canonical,
            expected_intent,
            &process_is_gone,
        )
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "reclaim launch record or process observation changed",
            )
        })?;
        let read = |role| -> io::Result<Vec<u8>> {
            let (receipt, bytes) = super::read_provider_receipt_bytes(root, &record, role)?;
            super::super::restart_identity::retain_exited_receipt(
                receipt.pid,
                &receipt.start,
                bytes,
                &process_is_gone,
            )
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "reclaim provider is not known to have exited",
                )
            })
        };
        let (workspace, owner, shared) =
            super::super::restart_identity::capture_reclaim_provider_receipts(
                ProviderRole::Workspace,
                ProviderRole::Owner,
                record
                    .mountpoints
                    .fleet_shared
                    .map(|_| ProviderRole::Shared),
                read,
            )?;
        Ok(Self {
            launch,
            workspace,
            owner,
            shared,
        })
    }

    fn validate(&self, projection: uuid::Uuid, intent: Option<&[u8]>) -> io::Result<LaunchRecord> {
        use super::ProviderRole;

        let record: LaunchRecord =
            serde_json::from_slice(&self.launch).map_err(io::Error::other)?;
        let matches_intent = match intent {
            Some(intent) => serde_json::to_vec(&record).map_err(io::Error::other)? == intent,
            None => true,
        };
        let launch_valid = super::super::restart_identity::matches(
            record.version,
            record.projection.as_u128(),
            projection.as_u128(),
            record.parent_pid,
            !record.parent_start.is_empty() && !record.parent_start.chars().any(char::is_control),
            true,
        );
        if !super::super::restart_identity::matches_drained_checkpoint(
            launch_valid,
            self.launch.len() as u64 <= super::MAX_RECORD_BYTES,
            super::super::restart_identity::SharedReceiptPresence {
                recorded: self.shared.is_some(),
                expected: record.mountpoints.fleet_shared.is_some(),
            },
            matches_intent,
        ) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "drained receipt checkpoint differs from reclaim intent",
            ));
        }
        super::super::restart_identity::capture_reclaim_provider_receipts(
            (ProviderRole::Workspace, self.workspace.as_slice()),
            (ProviderRole::Owner, self.owner.as_slice()),
            self.shared
                .as_deref()
                .map(|bytes| (ProviderRole::Shared, bytes)),
            |(role, bytes)| {
                super::super::restart_identity::validate_bounded_checkpoint_receipt(
                    role,
                    bytes,
                    super::MAX_PROVIDER_RECEIPT_BYTES,
                    |role, bytes| {
                        super::decode_provider_receipt(&record, role, record.root_identity, bytes)
                            .map(|_| ())
                    },
                    || {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "drained provider receipt exceeds read limit",
                        )
                    },
                )
            },
        )?;
        Ok(record)
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn drained_inventory(has_shared: bool) -> &'static [&'static str] {
    const PERSONAL: &[&str] = &[
        super::RECORD_NAME,
        super::ProviderRole::Workspace.receipt_name(),
        super::ProviderRole::Owner.receipt_name(),
    ];
    const FLEET: &[&str] = &[
        super::RECORD_NAME,
        super::ProviderRole::Workspace.receipt_name(),
        super::ProviderRole::Owner.receipt_name(),
        super::ProviderRole::Shared.receipt_name(),
    ];
    if has_shared { FLEET } else { PERSONAL }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ReclaimProgress {
    Prepared,
    Moved,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    MountpointsRemoved,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    RootRemoved,
}

pub(super) fn observe(directory: &Path, projection: uuid::Uuid) -> io::Result<ReclaimProgress> {
    let path = directory.join(name(projection));
    let (_, contents) =
        platform_fs::read_private_file_with_directory_identity(&path, MAX_INTENT_BYTES)?;
    let intended: LaunchRecord = serde_json::from_slice(&contents).map_err(io::Error::other)?;
    if intended.projection != projection {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reclaim intent name mismatch",
        ));
    }
    let source = directory.join(projection.simple().to_string());
    let destination = directory.join(moved_name(projection));
    let exists = |path: &Path| match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    };
    let source_exists = exists(&source)?;
    let destination_exists = exists(&destination)?;
    let moved = super::super::restart_identity::reopen_reclaim_root(
        source,
        destination,
        source_exists,
        destination_exists,
        &contents,
        |retained| {
            let record = super::read_launch_at(&retained, projection)?;
            serde_json::to_vec(&record).map_err(io::Error::other)
        },
        || io::Error::new(io::ErrorKind::InvalidData, "ambiguous reclaim root"),
        || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "reclaim root differs from intent",
            )
        },
    )?;
    Ok(if moved {
        ReclaimProgress::Moved
    } else {
        ReclaimProgress::Prepared
    })
}

/// Only a validated moved root needs to commit the parent namespace again.
#[cfg(any(windows, target_os = "linux", target_os = "macos", test))]
fn resume_moved(
    directory: &Path,
    projection: uuid::Uuid,
    sync: impl FnOnce() -> io::Result<()>,
) -> io::Result<ReclaimProgress> {
    let observed_moved = |&(directory, projection): &(&Path, uuid::Uuid)| {
        observe(directory, projection).map(|progress| progress == ReclaimProgress::Moved)
    };
    super::super::restart_identity::resume_reclaim_move(
        &(directory, projection),
        observed_moved,
        |_| sync(),
        observed_moved,
        || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "reclaim move changed during sync",
            )
        },
    )
    .map(|moved| {
        if moved {
            ReclaimProgress::Moved
        } else {
            ReclaimProgress::Prepared
        }
    })
}

#[cfg(windows)]
pub(super) fn resume(directory: &Path, projection: uuid::Uuid) -> io::Result<ReclaimProgress> {
    let inspection = PrivateProjectionInspection::try_open(directory)?;
    resume_moved(directory, projection, || inspection.open_writer()?.sync())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn reclaim_unmounted_unix(
    directory: &Path,
    canonical_directory: &Path,
    projection: uuid::Uuid,
) -> io::Result<ReclaimProgress> {
    let intent = canonical_directory.join(name(projection));
    let original = canonical_directory.join(projection.simple().to_string());
    let moved = canonical_directory.join(moved_name(projection));
    let checkpoint = canonical_directory.join(drained_name(projection));
    let paths = super::super::restart_mount_table::ReclaimPaths {
        parent: canonical_directory,
        intent: intent.as_path(),
        original: original.as_path(),
        moved: moved.as_path(),
        checkpoint: checkpoint.as_path(),
    };
    let verify_mount_boundary =
        || super::MountTable::check_fresh_reclaim_boundary(&paths, super::MountTable::read);
    reclaim_with_boundary(directory, projection, &verify_mount_boundary)
}

/// The reclaim steps, each behind the caller's mount-boundary check.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn reclaim_with_boundary(
    directory: &Path,
    projection: uuid::Uuid,
    verify_mount_boundary: &dyn Fn() -> io::Result<()>,
) -> io::Result<ReclaimProgress> {
    if let Some(progress) = resume_unix_receipts(directory, projection, verify_mount_boundary)? {
        return Ok(progress);
    }
    verify_mount_boundary()?;
    let inspection = PrivateProjectionInspection::try_open(directory)?;
    let sync = || inspection.open_writer()?.sync();
    if resume_moved(directory, projection, sync)? == ReclaimProgress::Moved {
        return drain_and_remove_unix_receipts(directory, projection, verify_mount_boundary);
    }

    let source = projection.simple().to_string();
    let destination = moved_name(projection);
    let original = directory.join(&source);
    let record = super::read_launch_at(&original, projection)?;
    let (parent_id, intent) = platform_fs::read_private_file_with_directory_identity(
        &directory.join(name(projection)),
        MAX_INTENT_BYTES,
    )?;
    if serde_json::to_vec(&record).map_err(io::Error::other)? != intent
        || !record.has_original_empty_mountpoints(&original)
        || !record.root_inventory_matches(&original)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "original projection no longer matches reclaim intent",
        ));
    }
    let relocation = (
        directory,
        parent_id,
        source.as_str(),
        destination.as_str(),
        record.root_identity,
    );
    super::super::restart_identity::move_under_rechecked_boundary(
        relocation,
        verify_mount_boundary,
        |(parent, parent_id, source, destination, root_id)| {
            platform_fs::move_private_child_directory(
                parent,
                parent_id,
                source,
                destination,
                root_id,
            )
        },
        verify_mount_boundary,
    )?;
    if resume_moved(directory, projection, sync)? != ReclaimProgress::Moved {
        return Err(io::Error::other("reclaim move was not observed"));
    }
    drain_and_remove_unix_receipts(directory, projection, verify_mount_boundary)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn drain_and_remove_unix_receipts(
    directory: &Path,
    projection: uuid::Uuid,
    verify_mount_boundary: impl Fn() -> io::Result<()>,
) -> io::Result<ReclaimProgress> {
    super::super::restart_identity::drain_before_reopening_receipts(
        projection,
        |target| drain_unix_mountpoints(directory, target, &verify_mount_boundary).map(|_| ()),
        |target| resume_unix_receipts(directory, target, &verify_mount_boundary),
        || io::Error::other("durable Unix receipt checkpoint disappeared"),
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn resume_unix_receipts(
    directory: &Path,
    projection: uuid::Uuid,
    verify_mount_boundary: impl Fn() -> io::Result<()>,
) -> io::Result<Option<ReclaimProgress>> {
    use super::super::restart_identity::{
        ReclaimRootAction, classify_reclaim_root, mutate_recorded_child, retire_after_root_absence,
        retire_reclaim_records,
    };

    verify_mount_boundary()?;
    let checkpoint_leaf = drained_name(projection);
    let (parent_id, snapshot) = match platform_fs::read_private_file_with_directory_identity(
        &directory.join(&checkpoint_leaf),
        DrainedReceipts::MAX_BYTES,
    ) {
        Ok(observed) => observed,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let intent_leaf = name(projection);
    let intent = read_unix_checkpoint_intent(directory, &intent_leaf, parent_id)?;
    let receipts: DrainedReceipts = serde_json::from_slice(&snapshot).map_err(io::Error::other)?;
    let record = receipts.validate(projection, intent.as_deref())?;
    let selected_parent = (directory, parent_id);
    let sync_parent = |&(directory, identity): &(&Path, _)| {
        platform_fs::sync_recorded_private_directory(directory, identity)
    };
    sync_parent(&selected_parent)?;
    let original = projection.simple().to_string();
    let retired = moved_name(projection);
    let retired_present = inspect_unix_reclaim_names(directory, parent_id, &original, &retired)?;
    match classify_reclaim_root(retired_present, intent.is_some()) {
        ReclaimRootAction::RemoveRecordedRoot => {
            super::super::projection_release::remove_drained_reclaim_root(
                &(directory, parent_id, retired.as_str(), record.root_identity),
                |&(directory, _, leaf, identity)| {
                    remove_unix_receipt_files(
                        &directory.join(leaf),
                        identity,
                        &receipts,
                        &verify_mount_boundary,
                    )
                },
                |&(directory, parent, leaf, identity)| {
                    mutate_recorded_child(
                        directory,
                        parent,
                        leaf,
                        identity,
                        &verify_mount_boundary,
                        |(directory, parent, leaf, identity)| {
                            platform_fs::remove_recorded_empty_private_child(
                                directory, parent, leaf, identity,
                            )
                        },
                    )
                },
            )?;
        },
        ReclaimRootAction::FinishAbsentRoot => {},
        ReclaimRootAction::Preserve => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "retired projection has no reclaim intent",
            ));
        },
    }

    let observed_root_names = (&selected_parent, [original.as_str(), retired.as_str()]);
    retire_after_root_absence(
        &observed_root_names,
        |(parent, _): &(&_, [_; 2])| sync_parent(parent),
        |&(&(directory, identity), names): &(&_, [_; 2])| {
            verify_mount_boundary()?;
            platform_fs::private_child_names_absent(directory, identity, &names)
        },
        |&(parent, _): &(&_, [_; 2])| {
            let intent_bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
            retire_reclaim_records(
                parent,
                &(intent_leaf, intent_bytes.as_slice()),
                &(checkpoint_leaf, snapshot.as_slice()),
                |&(directory, identity), (leaf, bytes): &(String, &[u8])| {
                    mutate_recorded_child(
                        directory,
                        identity,
                        leaf.as_str(),
                        *bytes,
                        &verify_mount_boundary,
                        |(directory, parent, leaf, bytes)| {
                            platform_fs::remove_matching_private_file(
                                directory, parent, leaf, bytes,
                            )
                        },
                    )
                },
                sync_parent,
                sync_parent,
            )
        },
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "projection root name remains occupied",
        ),
    )?;
    Ok(Some(ReclaimProgress::RootRemoved))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn inspect_unix_reclaim_names(
    directory: &Path,
    parent_id: platform_fs::DirectoryIdentity,
    original: &str,
    retired: &str,
) -> io::Result<bool> {
    super::super::restart_identity::inspect_reclaim_names(
        &parent_id,
        |parent| platform_fs::private_child_names_absent(directory, *parent, &[original]),
        |parent| {
            platform_fs::private_child_names_absent(directory, *parent, &[retired])
                .map(|absent| !absent)
        },
        || {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "original projection name is occupied",
            )
        },
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_unix_checkpoint_intent(
    directory: &Path,
    intent_leaf: &str,
    parent_id: platform_fs::DirectoryIdentity,
) -> io::Result<Option<Vec<u8>>> {
    let intent = match platform_fs::read_private_file_with_directory_identity(
        &directory.join(intent_leaf),
        MAX_INTENT_BYTES,
    ) {
        Ok((intent_parent, intent)) => Some((intent_parent == parent_id, intent)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    super::super::restart_identity::select_checkpoint_intent(intent, || {
        io::Error::new(io::ErrorKind::InvalidData, "reclaim parent changed")
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn remove_unix_receipt_files(
    retired: &Path,
    root_identity: platform_fs::DirectoryIdentity,
    receipts: &DrainedReceipts,
    verify_mount_boundary: impl Fn() -> io::Result<()>,
) -> io::Result<()> {
    use super::ProviderRole;

    super::super::projection_release::remove_reclaim_receipts(
        (
            ProviderRole::Workspace.receipt_name(),
            receipts.workspace.as_slice(),
        ),
        (
            ProviderRole::Owner.receipt_name(),
            receipts.owner.as_slice(),
        ),
        receipts
            .shared
            .as_deref()
            .map(|bytes| (ProviderRole::Shared.receipt_name(), bytes)),
        (super::RECORD_NAME, receipts.launch.as_slice()),
        |(leaf, bytes)| {
            super::super::restart_identity::mutate_recorded_child(
                retired,
                root_identity,
                leaf,
                bytes,
                &verify_mount_boundary,
                |(directory, parent, name, expected)| {
                    platform_fs::remove_matching_private_file(directory, parent, name, expected)
                },
            )
        },
        || {
            super::super::restart_identity::mutate_after_mount_check(
                (retired, root_identity),
                &verify_mount_boundary,
                |(directory, identity)| {
                    if platform_fs::observe_private_directory_inventory(directory, identity, &[])? {
                        Ok(())
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected survivor after receipt retirement",
                        ))
                    }
                },
            )
        },
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn drain_unix_mountpoints(
    directory: &Path,
    projection: uuid::Uuid,
    verify_mount_boundary: impl FnMut() -> io::Result<()>,
) -> io::Result<ReclaimProgress> {
    drain_unix_mountpoints_with_process_check(
        directory,
        projection,
        verify_mount_boundary,
        |pid, start| super::observe_process(pid, start).original_instance_is_gone(),
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn drain_unix_mountpoints_with_process_check(
    directory: &Path,
    projection: uuid::Uuid,
    mut verify_mount_boundary: impl FnMut() -> io::Result<()>,
    process_is_gone: impl Fn(u32, &str) -> bool,
) -> io::Result<ReclaimProgress> {
    verify_mount_boundary()?;
    let retired = directory.join(moved_name(projection));
    let record = super::read_launch_at(&retired, projection)?;
    let (_, intent) = platform_fs::read_private_file_with_directory_identity(
        &directory.join(name(projection)),
        MAX_INTENT_BYTES,
    )?;
    let receipts = DrainedReceipts::capture(&retired, projection, &intent, process_is_gone)?;
    if serde_json::to_vec(&record).map_err(io::Error::other)? != intent {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reclaim root no longer matches intent",
        ));
    }
    for (leaf, identity) in super::super::restart_identity::reclaim_child_targets(
        (super::WORKSPACE_MOUNTPOINT, record.mountpoints.workspace),
        (super::OWNER_MOUNTPOINT, record.mountpoints.home),
        (super::SHARED_MOUNTPOINT, record.mountpoints.fleet_shared),
    ) {
        if let Some(identity) = identity {
            super::super::restart_identity::mutate_recorded_child(
                retired.as_path(),
                record.root_identity,
                leaf,
                identity,
                &mut verify_mount_boundary,
                |(directory, parent, name, child)| {
                    platform_fs::remove_recorded_empty_private_child(directory, parent, name, child)
                },
            )?;
        }
    }
    verify_mount_boundary()?;
    if !platform_fs::observe_private_directory_inventory(
        &retired,
        record.root_identity,
        drained_inventory(record.mountpoints.fleet_shared.is_some()),
    )? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected retained projection inventory",
        ));
    }
    let snapshot = serde_json::to_vec(&receipts).map_err(io::Error::other)?;
    super::super::restart_identity::mutate_after_mount_check(
        (drained_name(projection), snapshot),
        verify_mount_boundary,
        |(leaf, bytes)| persist_bytes_at(directory, &leaf, &bytes, DrainedReceipts::MAX_BYTES),
    )?;
    Ok(ReclaimProgress::MountpointsRemoved)
}

#[cfg(windows)]
pub(super) fn reclaim_windows(
    directory: &Path,
    projection: uuid::Uuid,
) -> io::Result<ReclaimProgress> {
    if let Some(progress) = resume_receipt_removal(directory, projection)? {
        return Ok(progress);
    }
    let progress = reclaim_mountpoints_after_process_check(directory, projection, |pid, start| {
        super::observe_process(pid, start).original_instance_is_gone()
    })?;
    if progress != ReclaimProgress::MountpointsRemoved {
        return Ok(progress);
    }
    resume_receipt_removal(directory, projection)?
        .ok_or_else(|| io::Error::other("durable drain checkpoint disappeared"))
}

#[cfg(windows)]
fn resume_receipt_removal(
    directory: &Path,
    projection: uuid::Uuid,
) -> io::Result<Option<ReclaimProgress>> {
    use super::super::restart_identity::{
        ReclaimRootAction, classify_reclaim_root, retire_after_root_absence, retire_reclaim_records,
    };

    let (parent, snapshot) = match platform_fs::read_private_file_with_directory_identity(
        &directory.join(drained_name(projection)),
        DrainedReceipts::MAX_BYTES,
    ) {
        Ok(observed) => observed,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let intent_leaf = name(projection);
    let intent = match platform_fs::read_private_file_with_directory_identity(
        &directory.join(&intent_leaf),
        MAX_INTENT_BYTES,
    ) {
        Ok((intent_parent, intent)) => Some((parent == intent_parent, intent)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let intent = super::super::restart_identity::select_checkpoint_intent(intent, || {
        io::Error::new(io::ErrorKind::InvalidData, "reclaim parent changed")
    })?;
    let receipts: DrainedReceipts = serde_json::from_slice(&snapshot).map_err(io::Error::other)?;
    let record = receipts.validate(projection, intent.as_deref())?;
    let inspection = PrivateProjectionInspection::try_open(directory)?;
    inspection.open_writer()?.sync()?;
    if platform_fs::private_directory_identity(directory)? != parent {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reclaim parent changed during sync",
        ));
    }
    let original = projection.simple().to_string();
    let retired = moved_name(projection);
    let open_retired = || {
        platform_fs::CapturedDirectory::open_retired(
            directory,
            parent,
            OsStr::new(&original),
            OsStr::new(&retired),
        )
    };

    let root = open_retired()?;
    match classify_reclaim_root(root.is_some(), intent.is_some()) {
        ReclaimRootAction::RemoveRecordedRoot => {
            let root = root.ok_or_else(|| io::Error::other("recorded root disappeared"))?;
            remove_retired_projection(root, &record, &receipts)?;
        },
        ReclaimRootAction::FinishAbsentRoot => {},
        ReclaimRootAction::Preserve => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "retired directory remains without reclaim intent",
            ));
        },
    }
    let sync_parent = || inspection.open_writer()?.sync();
    let selected_parent = (directory, parent);
    retire_after_root_absence(
        &selected_parent,
        |_| sync_parent(),
        |_| Ok(open_retired()?.is_none()),
        |target| {
            // The checkpoint stays discoverable until intent removal is durable.
            let intent_bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
            let intent_target = (intent_leaf, intent_bytes.as_slice());
            let checkpoint_target = (drained_name(projection), snapshot.as_slice());
            retire_reclaim_records(
                target,
                &intent_target,
                &checkpoint_target,
                |&(directory, parent), (leaf, bytes): &(String, &[u8])| {
                    platform_fs::CapturedDirectory::remove_matching_private_file_under(
                        directory,
                        parent,
                        OsStr::new(leaf),
                        bytes,
                    )
                },
                |_| sync_parent(),
                |_| sync_parent(),
            )
        },
        io::Error::other("retired name appeared after removal"),
    )?;
    Ok(Some(ReclaimProgress::RootRemoved))
}

#[cfg(windows)]
fn remove_retired_projection(
    root: platform_fs::CapturedDirectory,
    record: &LaunchRecord,
    receipts: &DrainedReceipts,
) -> io::Result<()> {
    use super::ProviderRole;

    if root.identity() != record.root_identity {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "retired projection identity changed",
        ));
    }
    let fence = root.open_paired_flush()?;
    for (name, bytes) in [
        (
            ProviderRole::Workspace.receipt_name(),
            Some(receipts.workspace.as_slice()),
        ),
        (
            ProviderRole::Owner.receipt_name(),
            Some(receipts.owner.as_slice()),
        ),
        (
            ProviderRole::Shared.receipt_name(),
            receipts.shared.as_deref(),
        ),
        (super::RECORD_NAME, Some(receipts.launch.as_slice())),
        (
            platform_fs::PRIVATE_FILE_TRANSACTION_LOCK_NAME,
            Some(&[][..]),
        ),
    ] {
        if let Some(bytes) = bytes {
            root.remove_matching_private_file(OsStr::new(name), bytes)?;
        }
    }
    fence.flush()?;
    if !root.private_inventory_matches(&[])? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected retained entry after receipt removal",
        ));
    }
    drop(fence);
    root.remove_empty()
}

#[cfg(windows)]
fn reclaim_mountpoints_after_process_check(
    directory: &Path,
    projection: uuid::Uuid,
    process_is_gone: impl Fn(u32, &str) -> bool,
) -> io::Result<ReclaimProgress> {
    let progress = resume(directory, projection)?;
    if progress != ReclaimProgress::Moved {
        return Ok(progress);
    }
    let destination = directory.join(moved_name(projection));
    let record = super::read_launch_at(&destination, projection)?;
    let (_, intent) = platform_fs::read_private_file_with_directory_identity(
        &directory.join(name(projection)),
        MAX_INTENT_BYTES,
    )?;
    if serde_json::to_vec(&record).map_err(io::Error::other)? != intent {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reclaim record changed",
        ));
    }
    let expected = with_private_transaction_lock(
        &destination,
        drained_inventory(record.mountpoints.fleet_shared.is_some()),
    )
    .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected private transaction lock",
        )
    })?;
    let receipts = DrainedReceipts::capture(&destination, projection, &intent, process_is_gone)?;
    let root = platform_fs::CapturedDirectory::open(&destination)?;
    if root.identity() != record.root_identity {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reclaim root changed",
        ));
    }
    let fence = root.open_paired_flush()?;
    fence.flush()?;
    for (name, identity) in super::super::restart_identity::reclaim_child_targets(
        (super::WORKSPACE_MOUNTPOINT, record.mountpoints.workspace),
        (super::OWNER_MOUNTPOINT, record.mountpoints.home),
        (super::SHARED_MOUNTPOINT, record.mountpoints.fleet_shared),
    ) {
        if let Some(identity) = identity {
            root.remove_recorded_empty_child(OsStr::new(name), identity)?;
        }
    }
    fence.flush()?;
    let exact = root.private_inventory_matches(&expected)?;
    if !super::super::restart_identity::may_record_mountpoints_removed(exact) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected retained projection inventory",
        ));
    }
    let snapshot = serde_json::to_vec(&receipts).map_err(io::Error::other)?;
    persist_bytes_at(
        directory,
        &drained_name(projection),
        &snapshot,
        DrainedReceipts::MAX_BYTES,
    )?;
    Ok(ReclaimProgress::MountpointsRemoved)
}

#[cfg(windows)]
pub(super) fn move_original(directory: &Path, record: &LaunchRecord) -> io::Result<()> {
    if resume(directory, record.projection)? == ReclaimProgress::Moved {
        return Ok(());
    }
    let source = directory.join(record.projection.simple().to_string());
    let destination = directory.join(moved_name(record.projection));
    let mut captured = platform_fs::CapturedDirectory::open(&source)?;
    if captured.identity() != record.root_identity {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reclaim source changed",
        ));
    }
    captured.rename_to(&destination)?;
    drop(captured);
    if resume(directory, record.projection)? != ReclaimProgress::Moved {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reclaim move was not observed",
        ));
    }
    Ok(())
}

pub(super) fn persist(directory: &Path, record: &LaunchRecord) -> io::Result<()> {
    persist_at(directory, &name(record.projection), record)
}

fn persist_at(directory: &Path, leaf: &str, record: &LaunchRecord) -> io::Result<()> {
    let expected = serde_json::to_vec(record).map_err(io::Error::other)?;
    persist_bytes_at(directory, leaf, &expected, MAX_INTENT_BYTES)
}

fn persist_bytes_at(directory: &Path, leaf: &str, expected: &[u8], limit: u64) -> io::Result<()> {
    let relative = Path::new(leaf);
    let path = directory.join(relative);
    let inspection = PrivateProjectionInspection::try_open(directory)?;
    let writer = inspection.open_writer()?;
    let existing = match platform_fs::read_private_file_with_directory_identity(&path, limit) {
        Ok((_, existing)) => Some(existing),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    super::super::restart_identity::persist_observed_reclaim_record(
        relative,
        expected,
        existing.as_deref(),
        || writer.sync(),
        |target, bytes| writer.write(target, bytes),
        || io::Error::new(io::ErrorKind::AlreadyExists, "reclaim intent differs"),
    )
}

#[cfg(test)]
#[path = "reclaim_intent/tests.rs"]
mod tests;
