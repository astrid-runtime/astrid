//! Before cold restart, retire a native V2 connection whose write is still running.

use super::*;

pub(super) async fn run(
    kernel: &Kernel,
    root: &Path,
    lease: &StorageMountLeaseV1,
    state: &StorageMountLeaseState,
    operation: StorageFilesystemOperationV1,
) {
    let deadline = std::time::Duration::from_secs(5);
    let gate = Arc::new(WorkerTestGate {
        entered: tokio::sync::Semaphore::new(0),
        release: tokio::sync::Semaphore::new(0),
    });
    *state.effect_test_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let mut stream = local_transport::connect(&lease.callback_path)
        .await
        .unwrap();
    let request = StorageFilesystemRequestV2 {
        protocol_version: STORAGE_FILESYSTEM_PROTOCOL_V2,
        request_id: "retire-before-overwrite-reply".to_owned(),
        lease_token: lease.lease_token.clone(),
        operation: encode_operation_v2(operation),
    };
    let body = serde_json::to_vec(&request).unwrap();
    let len = u32::try_from(body.len()).unwrap();
    stream.write_all(&len.to_be_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();

    tokio::time::timeout(deadline, gate.entered.acquire())
        .await
        .expect("the V2 write worker reached the effect gate")
        .unwrap()
        .forget();
    let mut revoke = std::pin::pin!(save_and_revoke_mount(kernel, root, false, lease));
    let mut reply_byte = [0];
    let read = tokio::select! {
        () = &mut revoke => panic!("revocation acknowledged before the write settled"),
        read = tokio::time::timeout(deadline, stream.read(&mut reply_byte)) => {
            read.expect("revocation cancelled the connection waiter").unwrap()
        },
    };
    assert_eq!(read, 0, "no acknowledgement reached the cancelled waiter");
    assert!(!state.is_live());
    assert_eq!(state.in_flight_mutations.load(Ordering::Acquire), 1);
    assert!(kernel.storage_mounts.contains_key(&lease.mount_id));
    gate.release.add_permits(1);
    tokio::time::timeout(deadline, revoke)
        .await
        .expect("revocation acknowledged after the admitted write settled");
    assert_eq!(state.in_flight_mutations.load(Ordering::Acquire), 0);
}
