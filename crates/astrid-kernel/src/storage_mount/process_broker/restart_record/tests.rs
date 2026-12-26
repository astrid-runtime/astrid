use super::*;

#[cfg(windows)]
#[test]
fn windows_recovery_scanner_preserves_an_unclassified_root() {
    let temporary = tempfile::tempdir().unwrap();
    let run = temporary.path();
    let directory = run.join("process-storage");
    astrid_core::platform_fs::ensure_private_directory(&directory).unwrap();
    let root = directory.join(uuid::Uuid::new_v4().simple().to_string());
    astrid_core::platform_fs::ensure_private_directory(&root).unwrap();

    inspect_previous_launches(run).unwrap();

    assert!(root.is_dir());
}

#[test]
fn reclaim_move_uses_the_written_target_and_refuses_after_write_failure() {
    use super::super::restart_identity::persist_before_reclaim_move;

    let target = String::from("retained-root");
    let result = persist_before_reclaim_move(
        &target,
        |selected| {
            assert!(std::ptr::eq(*selected, &raw const target));
            Err("intent fence failed")
        },
        |_| panic!("root move must not run after an intent write failure"),
    );
    assert_eq!(result, Err("intent fence failed"));

    let written = std::cell::Cell::new(false);
    let result = persist_before_reclaim_move(
        &target,
        |selected| {
            assert!(std::ptr::eq(*selected, &raw const target));
            written.set(true);
            Ok(())
        },
        |selected| {
            assert!(written.get());
            assert!(std::ptr::eq(selected, &raw const target));
            Err("parent fence failed")
        },
    );
    assert_eq!(result, Err("parent fence failed"));
}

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

mod inventory;

pub(super) fn prepare_test_layout(root: &Path) -> PreparedProcessMount {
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
    for blocked in [root, Path::new("/projections/other")] {
        assert_eq!(
            read_retained_record(&table, blocked, blocked, |_| {
                panic!("blocked record must not be opened")
            }),
            None::<()>
        );
    }
    let clear = Path::new("/projections/clear");
    assert_eq!(
        read_retained_record(&table, clear, clear, Path::to_path_buf),
        Some(clear.to_path_buf())
    );
}

/// Each mount the reclaim itself refuses on blocks the retired root's report
/// on its own, so no condition of that check can be dropped unnoticed.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn retired_root_is_blocked_by_each_mount_its_reclaim_refuses() {
    let directory = Path::new("/projections");
    let projection = uuid::Uuid::parse_str("1f2e3d4c-5b6a-4c7d-8e9f-0a1b2c3d4e5f").unwrap();
    let simple = projection.simple().to_string();
    let blocked = |rows: &str| {
        let table =
            MountTable::parse(format!("24 1 0:2 / / rw - ext4 /dev/root rw\n{rows}").as_bytes())
                .unwrap();
        reclaim_is_mount_blocked(directory, &table, projection)
    };
    assert!(!blocked(""));
    for path in [
        "/projections".to_owned(),
        format!("/projections/.reclaim-{simple}.json"),
        format!("/projections/.reclaim-drained-{simple}.json"),
        format!("/projections/{simple}/workspace"),
        format!("/projections/.retired-{simple}/workspace"),
    ] {
        assert!(
            blocked(&format!("25 24 0:3 / {path} rw - tmpfs tmpfs rw\n")),
            "{path}"
        );
    }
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
        ProcessObservation::SameInstance,
    );

    receipt.start.push('0');
    write(ProviderRole::Workspace.receipt_name(), &receipt);
    let reopened = read_provider_receipt(&root, &launch, ProviderRole::Workspace).unwrap();
    assert_eq!(
        observe_process(reopened.pid, &reopened.start),
        ProcessObservation::DifferentInstance,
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
fn unavailable_parent_lookup_does_not_classify_a_replacement() {
    assert_eq!(
        classify_process("start-instance", None, false, false),
        ProcessObservation::Unavailable
    );
}

#[test]
fn an_exit_observation_must_match_the_recorded_process() {
    assert_eq!(
        classify_process("recorded", Some("recorded"), false, true),
        ProcessObservation::ExitedInstance,
    );
    assert_eq!(
        classify_process("recorded", Some("replacement"), false, true),
        ProcessObservation::DifferentInstance,
    );
    assert_eq!(
        classify_process("recorded", None, false, true),
        ProcessObservation::Unavailable,
    );
}

#[test]
fn observed_pid_absence_does_not_override_creation_identity_evidence() {
    assert_eq!(
        classify_process("recorded", None, true, false),
        ProcessObservation::AbsentAtObservation,
    );
    assert_eq!(
        classify_process("recorded", Some("replacement"), true, false),
        ProcessObservation::DifferentInstance,
    );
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
    astrid_core::platform_fs::atomic_write_private_file(&root.join(RECORD_NAME), &copied).unwrap();
    assert!(matches!(read_launch(&root), Err(error) if error.kind() == io::ErrorKind::InvalidData));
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn startup_scan_reclaims_only_the_projection_with_exited_processes() {
    assert_startup_scan_reclaim(|_, _, _, _| {}).await;
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn startup_scan_retries_after_reclaim_intent_write_fails() {
    use astrid_core::platform_fs::atomic_write_private_file;

    assert_startup_scan_reclaim(|run, root, workspace, intent| {
        let conflict = b"unrecognized intent";
        let launch = std::fs::read(root.join(RECORD_NAME)).unwrap();
        atomic_write_private_file(intent, conflict).unwrap();
        inspect_previous_launches(run).unwrap();
        assert_eq!(std::fs::read(intent).unwrap(), conflict);
        assert_eq!(std::fs::read(root.join(RECORD_NAME)).unwrap(), launch);
        assert!(workspace.is_dir());
        std::fs::remove_file(intent).unwrap();
    })
    .await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires a private mount namespace with CAP_SYS_ADMIN"]
async fn bind_mount_restart_scan_preserves_mounted_projection() {
    use astrid_core::platform_fs::mount_test_fixtures::{BindMount, require_private_namespace};

    require_private_namespace();
    assert_startup_scan_reclaim(|run, root, workspace, intent| {
        let mut mount = BindMount::attach(workspace).unwrap();
        assert_eq!(
            MountTable::read().unwrap().at(workspace),
            MountObservation::Mounted
        );
        inspect_previous_launches(run).unwrap();
        assert!(root.join(RECORD_NAME).is_file());
        assert!(!intent.exists());
        mount.unmount().unwrap();
    })
    .await;
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn assert_startup_scan_reclaim(before_reclaim: impl FnOnce(&Path, &Path, &Path, &Path)) {
    use astrid_core::platform_fs::{atomic_write_private_file, ensure_private_directory};
    use astrid_core::storage_filesystem::{
        STORAGE_FILESYSTEM_SERVICE_LAUNCH_SCHEMA_V1, StorageMountLeaseV1,
        StorageProviderParentLifetimeV1, StorageProviderServiceLaunchV1,
    };
    use astrid_core::storage_provider::{
        StorageMountId, StorageProviderAccessV1, StorageProviderViewV1,
    };
    use std::process::Stdio;

    async fn exit(child: &mut tokio::process::Child) {
        drop(child.stdin.take());
        let status = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(status.success());
    }

    let temporary = tempfile::tempdir().unwrap();
    let run = temporary.path().canonicalize().unwrap();
    let run = run.as_path();
    let parent = run.join("process-storage");
    ensure_private_directory(&parent).unwrap();
    let spawn = || {
        tokio::process::Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    };
    let mut broker = spawn();
    let mut workspace = spawn();
    let mut owner = spawn();
    let pid = broker.id().unwrap();
    let start = parent_start_identity(pid).unwrap();

    let projection = uuid::Uuid::new_v4();
    let root = parent.join(projection.simple().to_string());
    let unrelated = parent.join("unrelated");
    ensure_private_directory(&root).unwrap();
    ensure_private_directory(&unrelated).unwrap();
    atomic_write_private_file(&unrelated.join("keep"), b"untouched").unwrap();
    let layout = prepare_test_layout(&root);
    record_launch(&root, projection, pid, &start, &layout).unwrap();
    let workspace_mount = layout.workspace.clone();
    for (provider, mountpoint) in [(&workspace, layout.workspace), (&owner, layout.home)] {
        let resource_path = run.join("unused-provider-resource");
        let launch = StorageProviderServiceLaunchV1 {
            schema: STORAGE_FILESYSTEM_SERVICE_LAUNCH_SCHEMA_V1,
            lease: StorageMountLeaseV1 {
                mount_id: StorageMountId::new(),
                view: StorageProviderViewV1::Admin,
                access: StorageProviderAccessV1::ReadOnly,
                callback_path: resource_path.join("unused-callback"),
                resource_path: resource_path.clone(),
                lease_token: String::new(),
                expires_at_epoch_secs: u64::MAX,
            },
            mountpoint,
            control_path: resource_path.join("unused-control"),
            parent: StorageProviderParentLifetimeV1 {
                pid,
                start_identity: Some(start.clone()),
                token: String::new(),
            },
        };
        record_provider(provider, &launch).unwrap();
    }

    let intent = parent.join(reclaim_intent::name(projection));
    inspect_previous_launches(run).unwrap();
    assert!(root.is_dir());
    assert!(!intent.exists());

    exit(&mut broker).await;
    exit(&mut workspace).await;
    inspect_previous_launches(run).unwrap();
    assert!(root.is_dir(), "the owner provider is still live");
    assert!(!intent.exists());

    exit(&mut owner).await;
    before_reclaim(run, &root, &workspace_mount, &intent);
    inspect_previous_launches(run).unwrap();
    assert!(
        !root.exists(),
        "the recorded empty projection must be reclaimed"
    );
    assert!(!parent.join(reclaim_intent::moved_name(projection)).exists());
    assert!(!intent.exists());
    assert_eq!(std::fs::read(unrelated.join("keep")).unwrap(), b"untouched");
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
            | ProcessObservation::AbsentAtObservation
            | ProcessObservation::Unavailable
            | ProcessObservation::DifferentInstance
    ));
    assert!(root.join(RECORD_NAME).is_file());
}

#[cfg(windows)]
#[test]
fn observes_windows_pid_absence_after_releasing_the_child_handle() {
    use super::super::process_identity::parent_pid_is_absent;

    assert!(!parent_pid_is_absent(0));
    assert!(!parent_pid_is_absent(std::process::id()));

    let mut child = std::process::Command::new("cmd.exe")
        .args(["/C", "exit", "0"])
        .spawn()
        .unwrap();
    let pid = child.id();
    let start = parent_start_identity(pid).unwrap();
    child.wait().unwrap();
    assert_eq!(
        observe_process(pid, &start),
        ProcessObservation::ExitedInstance
    );
    drop(child);
    // Another process may still hold an open handle to the exited instance.
    // Once all handles close, the numeric PID may be absent or assigned anew.
    assert!(matches!(
        observe_process(pid, &start),
        ProcessObservation::ExitedInstance
            | ProcessObservation::AbsentAtObservation
            | ProcessObservation::DifferentInstance
    ));
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a private mount namespace with CAP_SYS_ADMIN"]
fn bind_mount_restart_observes_descriptor_identity_and_attachment_parent() {
    use astrid_core::platform_fs::mount_test_fixtures::{BindMount, require_private_namespace};
    use std::process::Command;

    require_private_namespace();
    let temporary = tempfile::tempdir().unwrap();
    let parent = temporary.path().canonicalize().unwrap();
    let child = parent.join("workspace");
    std::fs::create_dir(&child).unwrap();
    let _parent_mount = BindMount::attach(&parent).unwrap();
    let opened_mount_id = |path: &Path| {
        astrid_core::platform_fs::linux_mount_id(&open_projection_mount(path).unwrap()).unwrap()
    };
    let parent_id = opened_mount_id(&parent);
    assert_eq!(opened_mount_id(&child), parent_id);

    let mut child_mount = BindMount::attach(&child).unwrap();
    let mounted_id = opened_mount_id(&child);
    assert_ne!(mounted_id, parent_id);
    assert!(CapturedProviderMount::open(child.clone(), parent_id).is_err());
    let captured = CapturedProviderMount::open(child.clone(), mounted_id).unwrap();
    assert_eq!(
        astrid_core::platform_fs::linux_mount_id(&captured.file).unwrap(),
        mounted_id
    );
    let mounts = MountTable::read().unwrap();
    assert_eq!(mounts.at(&child), MountObservation::Mounted);
    assert!(mounts.mount_has_nonshared_parent(mounted_id));

    // Only the isolated fixture changes propagation, and cleanup unmounts the
    // child before dropping its parent fixture.
    assert!(
        Command::new("mount")
            .arg("--make-shared")
            .arg(&parent)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        !MountTable::read()
            .unwrap()
            .mount_has_nonshared_parent(mounted_id)
    );
    assert!(
        Command::new("mount")
            .arg("--make-private")
            .arg(&parent)
            .status()
            .unwrap()
            .success()
    );
    drop(captured);
    child_mount.unmount().unwrap();
    assert!(CapturedProviderMount::open(child.clone(), mounted_id).is_err());
    assert_eq!(opened_mount_id(&child), parent_id);
    assert_eq!(
        MountTable::read().unwrap().at(&child),
        MountObservation::Absent
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a private mount namespace with CAP_SYS_ADMIN"]
fn bind_mount_restart_detaches_only_the_held_mount_in_a_private_namespace() {
    use astrid_core::platform_fs::mount_test_fixtures::{BindMount, require_private_namespace};
    use nix::{
        errno::Errno,
        mount::{MntFlags, umount2},
    };
    use std::{os::fd::AsRawFd as _, process::Command};

    require_private_namespace();
    let temporary = tempfile::tempdir().unwrap();
    let parent = temporary.path().canonicalize().unwrap();
    let target = parent.join("target");
    let sibling = parent.join("sibling");
    std::fs::create_dir(&target).unwrap();
    std::fs::create_dir(&sibling).unwrap();
    let _parent_mount = BindMount::attach(&parent).unwrap();
    let _sibling_mount = BindMount::attach(&sibling).unwrap();
    let retained_neighbor = open_projection_mount(&sibling).unwrap();
    let sibling_id = astrid_core::platform_fs::linux_mount_id(&retained_neighbor).unwrap();

    assert!(
        Command::new("mount")
            .arg("--bind")
            .arg(&target)
            .arg(&target)
            .status()
            .unwrap()
            .success()
    );
    let held = open_projection_mount(&target).unwrap();
    let target_id = astrid_core::platform_fs::linux_mount_id(&held).unwrap();
    assert_ne!(target_id, sibling_id);
    assert!(
        MountTable::read()
            .unwrap()
            .mount_has_nonshared_parent(target_id)
    );

    let descriptor = format!("/proc/self/fd/{}", held.as_raw_fd());
    assert_eq!(
        umount2(descriptor.as_str(), MntFlags::empty()),
        Err(Errno::EBUSY)
    );
    umount2(descriptor.as_str(), MntFlags::MNT_DETACH).unwrap();

    let snapshot = MountTable::read().unwrap();
    assert_eq!(snapshot.at(&target), MountObservation::Absent);
    assert_eq!(snapshot.at(&sibling), MountObservation::Mounted);
    let current_sibling = open_projection_mount(&sibling).unwrap();
    assert_eq!(
        astrid_core::platform_fs::linux_mount_id(&current_sibling).unwrap(),
        sibling_id
    );
    assert_eq!(
        astrid_core::platform_fs::linux_mount_id(&held).unwrap(),
        target_id
    );

    // A retry using the old descriptor must leave a replacement mount alone.
    let _replacement_mount = BindMount::attach(&target).unwrap();
    let replacement = open_projection_mount(&target).unwrap();
    let replacement_id = astrid_core::platform_fs::linux_mount_id(&replacement).unwrap();
    assert_ne!(replacement_id, target_id);
    assert!(CapturedProviderMount::open(target.clone(), target_id).is_err());
    assert!(umount2(descriptor.as_str(), MntFlags::MNT_DETACH).is_err());
    let reopened = open_projection_mount(&target).unwrap();
    assert_eq!(
        astrid_core::platform_fs::linux_mount_id(&reopened).unwrap(),
        replacement_id
    );
    assert_eq!(
        MountTable::read().unwrap().at(&target),
        MountObservation::Mounted
    );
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
    assert!(matches!(read_launch(&root), Err(error) if error.kind() == io::ErrorKind::InvalidData));
}
