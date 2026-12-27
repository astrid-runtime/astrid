use std::process::Stdio;

use astrid_storage::principal_state::RuntimeLifecycleGuard;

use super::*;
use crate::server::launch_lifetime::is_cancellation;

#[tokio::test]
async fn cancellation_after_durable_publication_withholds_the_release_byte() {
    let fixture = tempfile::tempdir().unwrap();
    let guard = RuntimeLifecycleGuard::acquire(&AstridHome::from_path(fixture.path())).unwrap();
    let journal = guard.native_containment_journal().unwrap();
    let record = NativeContainmentRecord::from_bytes([19; 48]);
    let mut child = tokio::process::Command::new("/bin/cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let lifetime = NativeLaunchLifetime::default();
    let mut published = false;
    {
        let mut launch = JournalRelease {
            journal: &journal,
            stdin: &mut stdin,
            lifetime: &lifetime,
            published: &mut published,
        };
        launch.publish(&record).unwrap();
        lifetime.cancel();
        let error = launch.release(&record).unwrap_err();
        assert!(is_cancellation(&error));
    }
    assert!(published);
    let mut observed = None;
    journal
        .reconcile(|entry| {
            observed = Some(entry);
            Ok(true)
        })
        .unwrap();
    assert_eq!(observed, Some(record));

    drop(stdin);
    let output = child.wait_with_output().await.unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, [] as [u8; 0]);
}

#[tokio::test]
async fn reinstalled_package_withholds_release_from_the_previous_installation() {
    use astrid_storage::{CapsuleInstallExpectation, CapsulePackage, StateOwner};

    let fixture = tempfile::tempdir().unwrap();
    let journal_home = AstridHome::from_path(fixture.path().join("journal"));
    let guard = RuntimeLifecycleGuard::acquire(&journal_home).unwrap();
    let journal = guard.native_containment_journal().unwrap();
    let store_home = AstridHome::from_path(fixture.path().join("store"));
    let directory = astrid_storage::PrincipalDirectory::default();
    let uid = astrid_core::PrincipalUid::from_bytes([17; 32]);
    directory
        .register(
            astrid_core::PrincipalId::new("native-launch-owner").unwrap(),
            uid,
        )
        .unwrap();
    let store = astrid_storage::open_runtime_principal_store_with_directory(
        &store_home,
        Arc::new(|_: &StateOwner| Ok(None)),
        directory,
    )
    .await
    .unwrap();
    let registry = store.capsules();
    let owner = StateOwner::Principal(uid);
    let package = CapsulePackage::new(vec![1], vec![2], vec![3]);
    registry
        .install(
            &owner,
            "selected",
            &package,
            CapsuleInstallExpectation::Absent,
        )
        .unwrap();
    let snapshot = registry.get_snapshot(&owner, "selected").unwrap().unwrap();
    let lifetime = NativeLaunchLifetime::default().with_publication(
        store
            .package_launch_authority(uid, "selected", &snapshot)
            .unwrap(),
    );
    registry
        .install(&owner, "other", &package, CapsuleInstallExpectation::Absent)
        .unwrap();
    assert!(lifetime.while_live(|()| Ok(true)).unwrap());

    let mut child = tokio::process::Command::new("/bin/cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut published = false;
    let record = NativeContainmentRecord::from_bytes([29; 48]);
    {
        let mut launch = JournalRelease {
            journal: &journal,
            stdin: &mut stdin,
            lifetime: &lifetime,
            published: &mut published,
        };
        launch.publish(&record).unwrap();
        assert!(registry.remove(&owner, "selected").unwrap());
        registry
            .install(
                &owner,
                "selected",
                &package,
                CapsuleInstallExpectation::Absent,
            )
            .unwrap();
        let current = registry.get_snapshot(&owner, "selected").unwrap().unwrap();
        assert_eq!(current.generation(), snapshot.generation());
        assert_ne!(current, snapshot);
        let new_lifetime = NativeLaunchLifetime::default().with_publication(
            store
                .package_launch_authority(uid, "selected", &current)
                .unwrap(),
        );
        assert!(new_lifetime.while_live(|()| Ok(true)).unwrap());
        assert_eq!(
            launch.release(&record).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    assert!(published);
    drop(stdin);
    let output = child.wait_with_output().await.unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, [] as [u8; 0]);
}
