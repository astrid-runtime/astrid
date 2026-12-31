use std::cell::RefCell;
use std::io;
use std::time::Duration;

use super::OwnedProcessTransport;
use crate::server_process::wrap_process_tree;

#[tokio::test]
async fn failed_admission_retains_cleanup_and_leaves_payload_parked() {
    let fixture = tempfile::tempdir().unwrap();
    let marker = fixture.path().join("payload");
    let mut command = tokio::process::Command::new("/bin/sh");
    command
        .args([
            "-c",
            "IFS= read -r release && printf '%s' started > \"$1\"",
            "fixture",
        ])
        .arg(&marker);
    let termination = RefCell::new(None);

    let result = OwnedProcessTransport::new_observed_with_admission(
        wrap_process_tree(command),
        |receipt| {
            termination.replace(Some(receipt));
        },
        |pid, _stdin, _admission| {
            assert!(pid.is_some());
            assert!(termination.borrow().is_some());
            Err::<(), _>(io::Error::other("publication failed"))
        },
    );
    let Err(error) = result else {
        panic!("refused admission yielded a protocol transport");
    };
    assert_eq!(error.to_string(), "publication failed");
    let receipt = termination.into_inner().unwrap();
    tokio::time::timeout(Duration::from_secs(6), receipt.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(!marker.exists());
}

#[tokio::test]
async fn dropping_parked_process_forces_the_retained_cleanup() {
    let fixture = tempfile::tempdir().unwrap();
    let marker = fixture.path().join("payload");
    let mut command = tokio::process::Command::new("/bin/sh");
    command
        .args([
            "-c",
            "IFS= read -r release && printf '%s' started > \"$1\"",
            "fixture",
        ])
        .arg(&marker);
    let mut receipt = None;
    let process = OwnedProcessTransport::park_observed(wrap_process_tree(command), |observed| {
        receipt = Some(observed);
    })
    .unwrap();
    drop(process);
    tokio::time::timeout(Duration::from_secs(6), receipt.unwrap().wait())
        .await
        .unwrap()
        .unwrap();
    assert!(!marker.exists());
}
