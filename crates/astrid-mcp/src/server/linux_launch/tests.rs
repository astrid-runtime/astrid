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
    assert!(output.stdout.is_empty());
}
