use std::process::{Command, Output};
use std::sync::mpsc;
use std::time::Duration;

use super::*;

const CHILD_PATH: &str = "ASTRID_STORAGE_TEST_FOREIGN_OPEN";

#[test]
#[ignore = "subprocess entry point"]
fn foreign_process_cannot_open_owned_volume() {
    let path = std::env::var_os(CHILD_PATH).expect("subprocess fixture path");
    let error = HostedFileVolume::open(PathBuf::from(path)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
}

pub(super) fn try_foreign_open(path: &std::path::Path) -> Output {
    Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "volume::hosted::open_tests::foreign_process_cannot_open_owned_volume",
            "--ignored",
            "--nocapture",
        ])
        .env(CHILD_PATH, path)
        .output()
        .unwrap()
}

#[test]
fn foreign_open_cannot_remove_in_flight_reclaim_artifacts() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let volume = HostedFileVolume::open(&path).unwrap();
    let staged = reclaim::temp_path(&path);
    std::fs::write(&staged, b"in-flight fixture").unwrap();
    let output = try_foreign_open(&path);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(std::fs::read(&staged).unwrap(), b"in-flight fixture");
    drop(volume);
    let reopened = HostedFileVolume::open(&path).unwrap();
    assert!(!staged.exists());
    drop(reopened);
}

#[test]
fn foreign_open_is_fenced_during_reclaim_inode_swap() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let region = VolumeRegion::new("objects").unwrap();
    let volume = HostedFileVolume::open(&path).unwrap();
    volume.create_region(&region, true).unwrap();
    volume.write_region_at(&region, 0, b"protected").unwrap();
    volume.sync().unwrap();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    reclaim::set_test_swap_hook(
        path.clone(),
        Box::new(move || {
            entered_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        }),
    );
    let reclaiming = Arc::clone(&volume);
    let task = std::thread::spawn(move || reclaiming.reclaim());
    entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let output = try_foreign_open(&path);
    let staged_survives = reclaim::temp_path(&path).exists();
    release_tx.send(()).unwrap();
    task.join().unwrap().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(staged_survives);
    drop(volume);
    let reopened = HostedFileVolume::open(&path).unwrap();
    let mut bytes = [0; 9];
    reopened.read_region_at(&region, 0, &mut bytes).unwrap();
    assert_eq!(&bytes, b"protected");
}

#[test]
fn opener_rejects_a_retired_descriptor_after_atomic_replacement() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let volume = HostedFileVolume::open(&path).unwrap();
    let stale = super::open::open_regular(
        &path,
        false,
        #[cfg(windows)]
        false,
    )
    .unwrap();
    volume.reclaim().unwrap();
    fs2::FileExt::try_lock_exclusive(&stale).unwrap();
    assert_eq!(
        super::open::require_current(&stale, &path)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    let output = try_foreign_open(&path);
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn artifact_promotion_transfers_the_locked_open_description() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    drop(HostedFileVolume::open(&path).unwrap());
    std::fs::rename(&path, reclaim::previous_path(&path)).unwrap();
    let promoted = reclaim::recover_artifacts(
        &path,
        #[cfg(windows)]
        false,
    )
    .unwrap();
    // A fork can temporarily inherit this open description even with
    // close-on-exec enabled. Reusing it must not contend with its own lock.
    let inherited = promoted.try_clone().unwrap();
    #[cfg(unix)]
    fs2::FileExt::try_lock_exclusive(&promoted).unwrap();
    super::open::require_current(&promoted, &path).unwrap();
    assert!(try_foreign_open(&path).status.success());
    fs2::FileExt::unlock(&promoted).unwrap();
    drop(inherited);
    drop(promoted);
    drop(HostedFileVolume::open(&path).unwrap());
    assert!(!reclaim::previous_path(&path).exists());
}

#[test]
fn ordinary_recovery_retains_artifacts_until_active_sync_succeeds() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("astrid.volume");
    let volume = HostedFileVolume::open(&path).unwrap();
    let region = VolumeRegion::new("objects").unwrap();
    volume.create_region(&region, true).unwrap();
    let value = b"acknowledged";
    volume.write_region_at(&region, 0, value).unwrap();
    volume.sync().unwrap();
    drop(volume);

    let previous = reclaim::previous_path(&path);
    let staging = reclaim::temp_path(&path);
    std::fs::copy(&path, &previous).unwrap();
    std::fs::write(&staging, b"incomplete staging").unwrap();
    let expected_previous = std::fs::read(&previous).unwrap();
    reclaim::FAIL_DIRECTORY_SYNC.with(|fail| fail.set(true));
    let Err(error) = HostedFileVolume::open(&path) else {
        panic!("open must fail");
    };
    assert_eq!(error.to_string(), "injected directory flush failure");
    assert_eq!(std::fs::read(&previous).unwrap(), expected_previous);
    assert_eq!(std::fs::read(&staging).unwrap(), b"incomplete staging");

    let recovered = HostedFileVolume::open(&path).unwrap();
    let mut bytes = [0; 12];
    assert_eq!(
        recovered.read_region_at(&region, 0, &mut bytes).unwrap(),
        value.len()
    );
    assert_eq!(&bytes, value);
    assert!(!previous.exists());
    assert!(!staging.exists());
}

#[test]
fn first_create_contender_opens_existing_inode_without_modifying_it() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("astrid.volume");
    let volume = HostedFileVolume::open(&path).unwrap();
    let before = super::test_support::read_container(&volume);
    let contender = super::open::open_regular(
        &path,
        true,
        #[cfg(windows)]
        false,
    )
    .unwrap();
    super::open::require_current(&contender, &path).unwrap();
    assert!(fs2::FileExt::try_lock_exclusive(&contender).is_err());
    assert_eq!(super::test_support::read_container(&volume), before);
    drop(volume);
}

#[cfg(windows)]
#[test]
fn runtime_volume_is_private_and_retains_lock_through_reclaim() {
    use astrid_core::platform_fs::directory_capability::RetainedPrivateRoot;

    let scratch = tempfile::tempdir().unwrap();
    let root = RetainedPrivateRoot::admit(&scratch.path().join("runtime")).unwrap();
    let path = root.path().join("astrid.volume");
    let volume = HostedFileVolume::open_runtime(std::sync::Arc::clone(&root), &path).unwrap();
    astrid_core::platform_fs::validate_private_file_handle(&volume.state.lock().file)
        .expect("new runtime media must be private before first use");
    assert!(
        try_foreign_open(&path).status.success(),
        "birth lost the exclusive lock"
    );
    volume
        .reclaim()
        .expect("private replacement must rename while both inode locks stay held");
    astrid_core::platform_fs::validate_private_file_handle(&volume.state.lock().file)
        .expect("reclaimed media must be private on its live handle");
    assert!(
        try_foreign_open(&path).status.success(),
        "reclaim lost the exclusive lock"
    );
    drop(volume);
    astrid_core::platform_fs::validate_private_file(&path).unwrap();
    let reopened = HostedFileVolume::open_runtime(root, &path).unwrap();
    astrid_core::platform_fs::validate_private_file_handle(&reopened.state.lock().file).unwrap();
}

#[cfg(windows)]
#[test]
fn runtime_open_rejects_existing_nonprivate_volume_without_repair() {
    use astrid_core::platform_fs::directory_capability::RetainedPrivateRoot;

    let scratch = tempfile::tempdir().unwrap();
    let root = RetainedPrivateRoot::admit(&scratch.path().join("runtime")).unwrap();
    let path = root.path().join("astrid.volume");
    drop(HostedFileVolume::open(&path).unwrap());
    astrid_core::platform_fs::validate_private_file(&path)
        .expect_err("generic inherited ACL must differ from ExactPrivate");
    let before = std::fs::read(&path).unwrap();
    let error = HostedFileVolume::open_runtime(root, &path)
        .expect_err("existing nonprivate media must fail without repair");
    assert!(
        error.to_string().contains("private Windows path ACL"),
        "{error}"
    );
    astrid_core::platform_fs::validate_private_file(&path)
        .expect_err("rejection must not repair the volume ACL");
    assert_eq!(std::fs::read(path).unwrap(), before);
}

#[cfg(windows)]
#[test]
fn generic_volume_open_keeps_ordinary_parent_contract() {
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("nested/astrid.volume");
    drop(HostedFileVolume::open(&path).unwrap());
    assert!(path.is_file());
}
