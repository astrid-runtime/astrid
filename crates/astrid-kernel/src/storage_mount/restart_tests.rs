//! Exercise lease authority and synced file recovery across an abrupt process exit.
use crate::kernel_router::admin::seed_operator;
use astrid_events::kernel_api::{AdminRequestKind, AdminResponseBody};

use super::*;

const CHILD_HOME: &str = "ASTRID_MOUNT_RESTART_TEST_HOME";
const CHILD_SYSTEM_MOUNT: &str = "ASTRID_MOUNT_RESTART_TEST_SYSTEM";
const CHILD_REVOKE: &str = "ASTRID_MOUNT_RESTART_TEST_REVOKE";
#[derive(Clone, Copy)]
enum BeforeExit {
    Published,
    ManagementSync,
    Acknowledged,
    OwnerOverwriteWithoutSync,
    CancelledOwnerOverwriteWithoutSync,
    AcknowledgedWithUnpublishedReservation,
    Cancelled,
    WorkerStillDraining,
}

impl BeforeExit {
    fn argument(self) -> &'static str {
        match self {
            Self::Published => "no",
            Self::ManagementSync => "management-sync",
            Self::Acknowledged => "yes",
            Self::OwnerOverwriteWithoutSync => "owner-overwrite-without-sync",
            Self::CancelledOwnerOverwriteWithoutSync => "cancelled-owner-overwrite-without-sync",
            Self::AcknowledgedWithUnpublishedReservation => "unpublished-reservation",
            Self::Cancelled => "cancelled",
            Self::WorkerStillDraining => "worker-still-draining",
        }
    }

    fn owner_overwrite(self) -> bool {
        matches!(
            self,
            Self::OwnerOverwriteWithoutSync | Self::CancelledOwnerOverwriteWithoutSync
        )
    }

    fn retired(self) -> bool {
        !matches!(self, Self::Published | Self::ManagementSync)
    }
}

const ISSUED: i32 = 75;
const UNRELATED: &str = "unrelated-host-edit.txt";
const FILE: &str = "synced-before-process-exit.txt";
const RENAME_FROM: &str = "source-parent/entry";
const RENAME_TO: &str = "target-parent/moved";
const RENAME_FROM_CHILD: &str = "source-parent/entry/child";
const RENAME_TO_CHILD: &str = "target-parent/moved/child";
const RENAME_FROM_EARLY_CHILD: &str = "source-parent/entry/a-first";
const RENAME_TO_EARLY_CHILD: &str = "target-parent/moved/a-first";
const PREVIOUS_TARGET: &[u8] = b"previous target";
const BYTES: &[u8] = b"native mount sync survived process exit";
const OVERWRITTEN_BYTES: &[u8] = b"native mount write survived process exit";

async fn issue(
    kernel: &Arc<Kernel>,
    root: &Path,
    system: bool,
    access: StorageProviderAccessV1,
) -> StorageMountLeaseV1 {
    let principal = PrincipalId::default();
    let view = if system {
        StorageProviderViewV1::Admin
    } else {
        StorageProviderViewV1::Principal(principal.clone())
    };
    issue_lease(
        kernel,
        principal,
        system,
        view,
        StorageFilesystemTargetV1::OwnerRoot,
        access,
        "test-provider".to_owned(),
        root.join("mount"),
    )
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "internal subprocess for the mount restart regression"]
async fn exit_with_a_published_mount() {
    let root = PathBuf::from(std::env::var_os(CHILD_HOME).unwrap());
    let system = std::env::var_os(CHILD_SYSTEM_MOUNT).is_some_and(|value| value == "yes");
    let home = astrid_core::dirs::AstridHome::from_path(root.join("runtime"));
    let kernel = crate::test_kernel_with_home(home.clone()).await;
    let lease = issue(&kernel, &root, system, StorageProviderAccessV1::ReadWrite).await;
    std::fs::write(root.join("issued-id"), lease.mount_id.to_string()).unwrap();
    let interrupt = std::env::var(admin_projection::INTERRUPT_AFTER_LOGICAL_EDIT).unwrap();
    if !interrupt.is_empty() {
        std::fs::write(home.root().join(UNRELATED), b"keep the unrelated host edit").unwrap();
    }
    if interrupt.starts_with("rename-") {
        interrupt_rename(&lease, interrupt == "rename-dir").await;
    }
    if matches!(interrupt.as_str(), "mkdir" | "rmdir") {
        interrupt_directory_edit(&lease, &interrupt).await;
    }
    create_and_write_restart_file(&lease).await;
    if interrupt == "unlink" {
        let outcome = callback(
            &lease,
            &lease.lease_token,
            StorageFilesystemOperationV1::Remove {
                path: FILE.to_owned(),
            },
        )
        .await;
        panic!("expected unlink subprocess exit, received {outcome:?}");
    }
    let revocation_mode = std::env::var(CHILD_REVOKE);
    if matches!(
        revocation_mode.as_deref(),
        Ok("owner-overwrite-without-sync" | "cancelled-owner-overwrite-without-sync")
    ) {
        assert!(!system && interrupt.is_empty());
        let cancel = revocation_mode.as_deref() == Ok("cancelled-owner-overwrite-without-sync");
        overwrite_and_revoke(&kernel, &root, &lease, cancel).await;
        std::process::exit(ISSUED);
    }
    if !system && interrupt.is_empty() {
        record_acknowledged_owner_root(&kernel, &root, &lease).await;
    }
    assert_eq!(
        lease_status(&kernel, &PrincipalId::default(), system, lease.mount_id).unwrap()["dirty"],
        true
    );
    if matches!(
        revocation_mode.as_deref(),
        Ok("yes" | "management-sync" | "unpublished-reservation")
    ) {
        seed_operator(&kernel).await;
        assert_mount_sync_through_router(&kernel, lease.mount_id).await;
    } else {
        assert!(matches!(
            callback(
                &lease,
                &lease.lease_token,
                StorageFilesystemOperationV1::Sync
            )
            .await,
            StorageFilesystemOutcomeV1::Success(_)
        ));
    }
    assert_eq!(
        lease_status(&kernel, &PrincipalId::default(), system, lease.mount_id).unwrap()["dirty"],
        false
    );
    if system {
        assert_eq!(std::fs::read(home.root().join(FILE)).unwrap(), BYTES);
    }
    match revocation_mode.as_deref() {
        Ok("yes") => save_and_revoke_mount(&kernel, &root, system, &lease).await,
        Ok("unpublished-reservation") => {
            save_and_revoke_mount(&kernel, &root, system, &lease).await;
            reserve_without_publishing(&kernel, &root, lease.mount_id).await;
        },
        Ok("cancelled") => {
            cancel_revocation_and_wait_for_listener(&kernel, &root, system, &lease).await;
        },
        Ok("worker-still-draining") => {
            exit_during_mount_worker_drain(&kernel, &root, system, &lease).await;
        },
        Ok("no" | "management-sync") => {},
        _ => panic!("mount restart subprocess requires a revocation mode"),
    }
    std::process::exit(ISSUED);
}

async fn reserve_without_publishing(kernel: &Kernel, root: &Path, retired: StorageMountId) {
    let reserved = mount_ids::reserve(kernel).await.unwrap();
    assert_ne!(reserved, retired);
    assert!(kernel.storage_mounts.is_empty());
    assert!(kernel.pending_mount_issues.lock().is_empty());
    std::fs::write(root.join("reserved-id"), reserved.to_string()).unwrap();
    let store = kernel.principal_store.as_ref().unwrap();
    let (system_root, watermark) = store.live_mount_watermark_for_test().await.unwrap();
    let system_root = system_root.unwrap();
    let watermark = watermark.unwrap();
    std::fs::write(
        root.join("reserved-system-watermark"),
        system_watermark_identity(system_root, watermark),
    )
    .unwrap();
}

fn system_watermark_identity(
    root: astrid_storage::storage_model::RootState,
    watermark: astrid_storage::principal_state::MountWatermark,
) -> [u8; 56] {
    let mut identity = [0; 56];
    identity[..8].copy_from_slice(&root.generation.get().to_le_bytes());
    identity[8..40].copy_from_slice(root.commit.as_bytes());
    identity[40..48].copy_from_slice(&watermark.namespace().to_le_bytes());
    identity[48..].copy_from_slice(&watermark.sequence().to_le_bytes());
    identity
}

async fn interrupt_directory_edit(lease: &StorageMountLeaseV1, interrupt: &str) {
    let outcome = callback(
        lease,
        &lease.lease_token,
        StorageFilesystemOperationV1::Create {
            path: FILE.to_owned(),
            kind: StorageFilesystemEntryKindV1::Directory,
        },
    )
    .await;
    if interrupt == "rmdir" {
        assert_eq!(
            outcome,
            StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done)
        );
        let outcome = callback(
            lease,
            &lease.lease_token,
            StorageFilesystemOperationV1::Remove {
                path: FILE.to_owned(),
            },
        )
        .await;
        panic!("expected rmdir subprocess exit, received {outcome:?}");
    }
    panic!("expected mkdir subprocess exit, received {outcome:?}");
}

async fn overwrite_and_revoke(
    kernel: &Arc<Kernel>,
    root: &Path,
    lease: &StorageMountLeaseV1,
    cancel: bool,
) {
    seed_operator(kernel).await;
    let store = kernel.principal_store.as_ref().unwrap();
    let before = store.root_journal_end_for_test().unwrap();
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    let (owner, previous, prior_file) = owner_file_state(kernel);
    let length = u64::try_from(OVERWRITTEN_BYTES.len()).unwrap();
    let overwrite = || StorageFilesystemOperationV1::Write {
        path: FILE.to_owned(),
        offset: 13,
        data: b"write survived process exit".to_vec(),
    };
    if cancel {
        cancelled_overwrite::run(kernel, root, lease, &state, overwrite()).await;
    } else {
        assert_eq!(
            callback(lease, &lease.lease_token, overwrite()).await,
            StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Written(length))
        );
    }
    let (receipt_root, position) = state.overwrite_receipt.lock().unwrap().take().unwrap();
    let position = position.expect("journal-backed write has a canonical offset");
    if cancel {
        // The routed revoke can journal its admission before the gated write.
        assert!(position >= before);
    } else {
        assert_eq!(position, before);
    }
    let (_, acknowledged, acknowledged_file) = owner_file_state(kernel);
    assert_eq!(receipt_root, acknowledged);
    assert_ne!(acknowledged_file, prior_file);
    assert_eq!(acknowledged_file, expected_owner_overwrite_file());
    assert_ne!(acknowledged, previous);
    assert!(
        store
            .check_root_journal_transition_for_test(position, &owner, previous, acknowledged,)
            .unwrap(),
        "the settled overwrite must publish this exact owner transition"
    );
    if !cancel {
        let acknowledged_end = store.root_journal_end_for_test().unwrap();
        assert_eq!(
            callback(lease, &lease.lease_token, overwrite()).await,
            StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Written(length))
        );
        assert_eq!(
            owner_file_state(kernel),
            (owner, acknowledged, acknowledged_file)
        );
        assert_eq!(
            state.overwrite_receipt.lock().unwrap().take(),
            Some((acknowledged, None))
        );
        assert_eq!(store.root_journal_end_for_test().unwrap(), acknowledged_end);
    }
    std::fs::write(
        root.join("acknowledged-root"),
        encode_owner_root(acknowledged),
    )
    .unwrap();
    std::fs::write(
        root.join("overwrite-predecessor"),
        encode_owner_root(previous),
    )
    .unwrap();
    std::fs::write(
        root.join("overwrite-journal-offset"),
        position.to_le_bytes(),
    )
    .unwrap();
    std::fs::write(root.join("acknowledged-file"), acknowledged_file.as_bytes()).unwrap();
    assert!(state.dirty.load(Ordering::Acquire));
    if !cancel {
        save_and_revoke_mount(kernel, root, false, lease).await;
    }
}

async fn create_and_write_restart_file(lease: &StorageMountLeaseV1) {
    assert_eq!(
        callback(lease, &lease.lease_token, create(FILE)).await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done)
    );
    assert_eq!(
        callback(
            lease,
            &lease.lease_token,
            StorageFilesystemOperationV1::Write {
                path: FILE.to_owned(),
                offset: 0,
                data: BYTES.to_vec(),
            },
        )
        .await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Written(
            u64::try_from(BYTES.len()).unwrap()
        ))
    );
}

async fn record_acknowledged_owner_root(kernel: &Kernel, root: &Path, lease: &StorageMountLeaseV1) {
    // Force a new root through the mounted streaming path, then restore the expected bytes.
    let previous = owner_file_root(kernel);
    let length = u64::try_from(BYTES.len()).unwrap();
    for byte in [BYTES[0] ^ 1, BYTES[0]] {
        assert_eq!(
            callback(
                lease,
                &lease.lease_token,
                StorageFilesystemOperationV1::Write {
                    path: FILE.to_owned(),
                    offset: 0,
                    data: vec![byte],
                },
            )
            .await,
            StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Written(length))
        );
    }
    let acknowledged = owner_file_root(kernel);
    assert_ne!(acknowledged, previous);
    std::fs::write(root.join("acknowledged-root"), acknowledged).unwrap();
}

fn owner_file_state(
    kernel: &Kernel,
) -> (
    StateOwner,
    astrid_storage::storage_model::RootState,
    astrid_storage::storage_model::ObjectId,
) {
    let uid = kernel
        .principal_directory
        .uid_for(&PrincipalId::default())
        .unwrap();
    let file = kernel
        .principal_store
        .as_ref()
        .unwrap()
        .content()
        .open_read(
            &StateOwner::Principal(uid),
            &astrid_storage::ContentName::new(FILE).unwrap(),
        )
        .unwrap()
        .unwrap();
    (
        StateOwner::Principal(uid),
        file.principal_root(),
        file.descriptor().file(),
    )
}

fn expected_owner_overwrite_file() -> astrid_storage::storage_model::ObjectId {
    use astrid_storage::content_dag::{ChunkingProfile, build_content};
    use astrid_storage::principal_state::Blake3ObjectIdentityV1;

    build_content(
        &Blake3ObjectIdentityV1,
        ChunkingProfile::ASTRID_V1,
        OVERWRITTEN_BYTES,
    )
    .unwrap()
    .descriptor()
    .file()
}

fn owner_file_root(kernel: &Kernel) -> [u8; 40] {
    encode_owner_root(owner_file_state(kernel).1)
}

fn encode_owner_root(root: astrid_storage::storage_model::RootState) -> [u8; 40] {
    let mut encoded = [0; 40];
    let (generation, commit) = encoded.split_at_mut(8);
    generation.copy_from_slice(&root.generation.get().to_le_bytes());
    commit.copy_from_slice(root.commit.as_bytes());
    encoded
}

fn assert_recovered_overwrite_journal(kernel: &Kernel, root: &Path) {
    use astrid_storage::storage_model::{ObjectId, RootGeneration, RootState};

    let offset = std::fs::read(root.join("overwrite-journal-offset")).unwrap();
    let offset = u64::from_le_bytes(offset.try_into().unwrap());
    let previous = std::fs::read(root.join("overwrite-predecessor")).unwrap();
    let (generation, commit) = previous.split_at(8);
    let previous = RootState {
        generation: RootGeneration::new(u64::from_le_bytes(generation.try_into().unwrap())),
        commit: ObjectId::new(commit.try_into().unwrap()),
    };
    let (owner, recovered, recovered_file) = owner_file_state(kernel);
    let expected_file = std::fs::read(root.join("acknowledged-file")).unwrap();
    assert_eq!(recovered_file.as_bytes().as_slice(), expected_file);
    assert_eq!(recovered_file, expected_owner_overwrite_file());
    assert!(
        kernel
            .principal_store
            .as_ref()
            .unwrap()
            .check_root_journal_transition_for_test(offset, &owner, previous, recovered)
            .unwrap(),
        "cold startup must retain the acknowledged owner transition at its original offset"
    );
}

async fn save_and_revoke_mount(
    kernel: &Kernel,
    root: &Path,
    system: bool,
    lease: &StorageMountLeaseV1,
) {
    std::fs::copy(
        lease.resource_path.join(LEASE_MANIFEST_NAME),
        root.join("revoked-lease.json"),
    )
    .unwrap();

    let reply = mount_request_through_router(
        kernel,
        AdminRequestKind::StorageMountRevoke {
            mount_id: lease.mount_id,
        },
    )
    .await;
    let AdminResponseBody::Success(value) = reply else {
        panic!("expected acknowledgement for the revoked mount, got {reply:?}");
    };
    let confirmed: StorageMountId = serde_json::from_value(value["mount_id"].clone()).unwrap();
    assert_eq!(confirmed, lease.mount_id);
    std::fs::write(root.join("revoked-id"), confirmed.to_string()).unwrap();
    assert!(lease_status(kernel, &PrincipalId::default(), system, lease.mount_id).is_err());
}

async fn cancel_revocation_and_wait_for_listener(
    kernel: &Arc<Kernel>,
    root: &Path,
    system: bool,
    lease: &StorageMountLeaseV1,
) {
    std::fs::copy(
        lease.resource_path.join(LEASE_MANIFEST_NAME),
        root.join("revoked-lease.json"),
    )
    .unwrap();
    seed_operator(kernel).await;
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    let gate = Arc::new(WorkerTestGate {
        entered: tokio::sync::Semaphore::new(0),
        release: tokio::sync::Semaphore::new(0),
    });
    *state.listener_exit_test_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let deadline = std::time::Duration::from_secs(5);
    let caller = PrincipalId::default();
    {
        let mut revoke = std::pin::pin!(revoke_lease(kernel, &caller, system, lease.mount_id));
        tokio::select! {
            result = &mut revoke => panic!("revocation finished before cancellation: {result:?}"),
            entered = tokio::time::timeout(deadline, gate.entered.acquire()) => {
                entered.expect("listener reaches the exit gate").unwrap().forget();
            }
        }
    }
    assert!(!state.is_live());
    assert!(kernel.storage_mounts.contains_key(&lease.mount_id));
    gate.release.add_permits(1);
    tokio::time::timeout(deadline, async {
        while kernel.storage_mounts.contains_key(&lease.mount_id) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("listener finishes retirement without the waiter");
    assert!(!lease.resource_path.exists());
}

async fn exit_during_mount_worker_drain(
    kernel: &Arc<Kernel>,
    root: &Path,
    system: bool,
    lease: &StorageMountLeaseV1,
) -> ! {
    std::fs::copy(
        lease.resource_path.join(LEASE_MANIFEST_NAME),
        root.join("revoked-lease.json"),
    )
    .unwrap();
    seed_operator(kernel).await;
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    let gate = super::callback_revocation_tests::hold_worker(&state);
    let worker = tokio::spawn({
        let state = Arc::clone(&state);
        let token = lease.lease_token.clone();
        async move { dispatch_v1_operation(&state, &token, create("interrupted-worker.txt")).await }
    });
    let deadline = std::time::Duration::from_secs(5);
    tokio::time::timeout(deadline, gate.entered.acquire())
        .await
        .expect("worker reaches the pause before effect admission")
        .unwrap()
        .forget();
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());

    let caller = PrincipalId::default();
    let mut revoke = std::pin::pin!(revoke_lease(kernel, &caller, system, lease.mount_id));
    std::future::poll_fn(|cx| {
        assert!(revoke.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    assert!(!state.is_live());
    assert_eq!(state.in_flight_mutations.load(Ordering::Acquire), 1);
    assert!(kernel.storage_mounts.contains_key(&lease.mount_id));
    std::process::exit(ISSUED);
}

pub(crate) async fn mount_request_through_router(
    kernel: &Kernel,
    request: AdminRequestKind,
) -> AdminResponseBody {
    use astrid_core::kernel_api::{AdminKernelRequest, AdminKernelResponse, admin_topic_suffix};
    use astrid_core::profile::PrincipalProfile;
    use astrid_events::ipc::{IpcMessage, IpcPayload, MessageOrigin, RequestOwnerId, Topic};
    use astrid_events::{AstridEvent, EventMetadata};

    let caller = PrincipalId::default();
    let profile =
        PrincipalProfile::load_from_path(&PrincipalProfile::path_for(&kernel.astrid_home, &caller))
            .unwrap();
    let device = profile.auth.device_by_pubkey(&"ab".repeat(32)).unwrap();
    let registration = device.registration_id.map(Into::into);
    let owner = RequestOwnerId::generate();
    let suffix = admin_topic_suffix(&request);
    let request_id = format!("restart-test-{suffix}-{}", owner.as_u128());
    let response_topic = Topic::admin_response(suffix);
    let mut replies = kernel.event_bus.subscribe_topic(response_topic.as_str());
    let payload = serde_json::to_value(AdminKernelRequest {
        request_id: Some(request_id.clone()),
        kind: request,
    })
    .unwrap();
    let mut message = IpcMessage::new(
        Topic::admin_request(suffix),
        IpcPayload::RawJson(payload),
        kernel.session_id.0,
    )
    .with_principal(caller.as_str())
    .with_request_owner(owner)
    .with_origin(MessageOrigin::LocalSocket);
    message.device_key_id = Some(device.key_id.clone());
    message.device_registration_id = registration;
    let caller_uid = kernel.principal_directory.uid_for(&caller).unwrap();
    message.transport_principal_uid = Some(*caller_uid.as_bytes());
    let _ = kernel.event_bus.publish(AstridEvent::Ipc {
        message,
        metadata: EventMetadata::new("mount-restart-test"),
    });
    let event = tokio::time::timeout(std::time::Duration::from_secs(5), replies.recv())
        .await
        .expect("mount management reply within five seconds")
        .expect("mount management reply event");
    assert!(kernel.event_bus.is_kernel_reply(&event));
    let AstridEvent::Ipc { message, .. } = event.as_ref() else {
        panic!("expected IPC revocation response");
    };
    assert_eq!(message.topic, response_topic);
    assert_eq!(
        message.request_owner,
        Some(owner),
        "received {:?}",
        message.payload
    );
    assert_eq!(message.principal.as_deref(), Some(caller.as_str()));
    assert_eq!(
        message.transport_principal_uid,
        Some(*caller_uid.as_bytes())
    );
    assert_eq!(
        message.device_key_id.as_deref(),
        Some(device.key_id.as_str())
    );
    assert_eq!(message.device_registration_id, registration);
    let IpcPayload::RawJson(value) = &message.payload else {
        panic!("expected JSON revocation response");
    };
    let reply: AdminKernelResponse = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(reply.request_id.as_deref(), Some(request_id.as_str()));
    reply.body
}

async fn assert_mount_sync_through_router(kernel: &Kernel, id: StorageMountId) {
    let reply =
        mount_request_through_router(kernel, AdminRequestKind::StorageMountSync { mount_id: id })
            .await;
    assert!(
        matches!(reply, AdminResponseBody::Success(ref value)
            if value["mount_id"] == serde_json::json!(id)),
        "{reply:?}"
    );
}

pub(super) async fn assert_stale_mount_management(kernel: &Arc<Kernel>, old_id: StorageMountId) {
    let missing = format!("storage mount lease {old_id} was not found");
    let live_before = kernel
        .storage_mounts
        .snapshot(&kernel.pending_mount_issues.lock())
        .unwrap();
    let pending_count = kernel.pending_mount_issues.lock().len();
    for request in [
        AdminRequestKind::StorageMountStatus { mount_id: old_id },
        AdminRequestKind::StorageMountSync { mount_id: old_id },
        AdminRequestKind::StorageMountRevoke { mount_id: old_id },
    ] {
        let reply = mount_request_through_router(kernel, request).await;
        assert!(
            matches!(reply, AdminResponseBody::Error(ref error) if error == &missing),
            "{reply:?}"
        );
        assert!(!kernel.storage_mounts.contains_key(&old_id));
        assert_eq!(kernel.storage_mounts.len(), live_before.len());
        for (id, lease) in &live_before {
            let current = kernel.storage_mounts.get(id).unwrap();
            assert!(Arc::ptr_eq(current.value(), lease));
        }
        assert_eq!(kernel.pending_mount_issues.lock().len(), pending_count);
    }
}

async fn assert_live_mount_management(kernel: &Arc<Kernel>, live_id: StorageMountId) {
    let reply = mount_request_through_router(
        kernel,
        AdminRequestKind::StorageMountStatus { mount_id: live_id },
    )
    .await;
    assert!(
        matches!(reply, AdminResponseBody::Success(ref value)
        if value["mount_id"] == serde_json::json!(live_id)),
        "{reply:?}"
    );
}

async fn interrupt_rename(lease: &StorageMountLeaseV1, directory: bool) -> ! {
    for parent in ["source-parent", "target-parent"] {
        create_directory(lease, parent).await;
    }
    let payload = if directory {
        create_directory(lease, RENAME_FROM).await;
        RENAME_FROM_CHILD
    } else {
        write_test_file(lease, RENAME_TO, PREVIOUS_TARGET).await;
        RENAME_FROM
    };
    write_test_file(lease, payload, BYTES).await;
    if directory {
        write_test_file(lease, RENAME_FROM_EARLY_CHILD, PREVIOUS_TARGET).await;
    }
    let outcome = callback(
        lease,
        &lease.lease_token,
        StorageFilesystemOperationV1::Rename {
            from: RENAME_FROM.to_owned(),
            to: RENAME_TO.to_owned(),
            replace: !directory,
        },
    )
    .await;
    panic!("expected rename subprocess exit, received {outcome:?}");
}

async fn create_directory(lease: &StorageMountLeaseV1, path: &str) {
    assert_eq!(
        callback(
            lease,
            &lease.lease_token,
            StorageFilesystemOperationV1::Create {
                path: path.to_owned(),
                kind: StorageFilesystemEntryKindV1::Directory,
            }
        )
        .await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done)
    );
}

async fn write_test_file(lease: &StorageMountLeaseV1, path: &str, bytes: &[u8]) {
    assert_eq!(
        callback(lease, &lease.lease_token, create(path)).await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done)
    );
    assert_eq!(
        callback(
            lease,
            &lease.lease_token,
            StorageFilesystemOperationV1::Write {
                path: path.to_owned(),
                offset: 0,
                data: bytes.to_vec(),
            }
        )
        .await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Written(
            u64::try_from(bytes.len()).unwrap()
        ))
    );
}

#[tokio::test]
async fn revoke_router_publishes_correlated_cleanup_failure_and_retry() {
    let root = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(root.path().join("runtime"));
    let kernel = crate::test_kernel_with_home(home).await;
    seed_operator(&kernel).await;
    let lease = issue(
        &kernel,
        root.path(),
        true,
        StorageProviderAccessV1::ReadOnly,
    )
    .await;
    let other = issue(
        &kernel,
        root.path(),
        true,
        StorageProviderAccessV1::ReadOnly,
    )
    .await;
    let selected = kernel.storage_mounts.observe(&lease.mount_id).unwrap();
    let unrelated = kernel.storage_mounts.observe(&other.mount_id).unwrap();
    let retained = lease.resource_path.join("retained");
    std::fs::write(&retained, b"keep").unwrap();

    let request = || AdminRequestKind::StorageMountRevoke {
        mount_id: lease.mount_id,
    };
    let failed = mount_request_through_router(&kernel, request()).await;
    assert!(
        matches!(&failed, AdminResponseBody::Error(message)
        if message.starts_with("clean up storage mount ")),
        "{failed:?}"
    );
    let retained_lease = kernel.storage_mounts.observe(&lease.mount_id).unwrap();
    assert!(Arc::ptr_eq(&retained_lease, &selected));
    assert!(!retained_lease.is_live());
    assert_live_mount_management(&kernel, other.mount_id).await;
    assert_eq!(std::fs::read(&retained).unwrap(), b"keep");

    std::fs::remove_file(retained).unwrap();
    let retried = mount_request_through_router(&kernel, request()).await;
    assert!(
        matches!(&retried, AdminResponseBody::Success(value)
        if value["mount_id"] == serde_json::json!(lease.mount_id)),
        "{retried:?}"
    );
    assert!(!kernel.storage_mounts.contains_key(&lease.mount_id));
    assert!(!lease.resource_path.exists());
    assert_stale_mount_management(&kernel, lease.mount_id).await;
    let live = kernel.storage_mounts.observe(&other.mount_id).unwrap();
    assert!(Arc::ptr_eq(&live, &unrelated));
    assert!(live.is_live());
    assert_mount_sync_through_router(&kernel, other.mount_id).await;
    revoke_lease(&kernel, &PrincipalId::default(), true, other.mount_id)
        .await
        .unwrap();
}

#[tokio::test]
async fn reopening_the_same_home_recovers_synced_bytes_and_requires_a_new_credential() {
    check_mount_restart(false, "").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reopening_after_management_sync_recovers_bytes_without_retirement() {
    for system in [false, true] {
        check_mount_restart_with_revocation(system, "", BeforeExit::ManagementSync).await;
    }
}

#[tokio::test]
async fn reopening_an_acknowledged_system_projection_preserves_host_and_volume_bytes() {
    check_mount_restart(true, "").await;
}

#[tokio::test]
async fn system_mount_recovers_logical_write_before_host_publication() {
    check_mount_restart(true, "write").await;
}

#[tokio::test]
async fn system_mount_recovers_directory_creation_before_host_publication() {
    check_mount_restart(true, "mkdir").await;
}

#[tokio::test]
async fn system_mount_recovers_file_removal_before_host_publication() {
    check_mount_restart(true, "unlink").await;
}

#[tokio::test]
async fn system_mount_recovers_empty_directory_removal_before_host_publication() {
    check_mount_restart(true, "rmdir").await;
}

#[tokio::test]
async fn system_mount_recovers_file_rename_before_host_publication() {
    check_mount_restart(true, "rename-file").await;
}

#[tokio::test]
async fn system_mount_recovers_directory_rename_before_host_publication() {
    check_mount_restart(true, "rename-dir").await;
}

#[tokio::test]
async fn system_mount_recovers_rename_after_host_move_before_receipt() {
    check_mount_restart(true, "rename-file-host").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reopening_after_acknowledged_revocation_rejects_the_old_credential() {
    check_mount_restart_with_revocation(false, "", BeforeExit::Acknowledged).await;
    check_mount_restart_with_revocation(true, "", BeforeExit::Acknowledged).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reopening_after_acknowledged_owner_overwrite_without_explicit_sync() {
    check_mount_restart_with_revocation(false, "", BeforeExit::OwnerOverwriteWithoutSync).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reopening_after_revocation_drained_a_cancelled_owner_overwrite() {
    check_mount_restart_with_revocation(false, "", BeforeExit::CancelledOwnerOverwriteWithoutSync)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reopening_after_cancelled_revocation_rejects_the_old_credential() {
    check_mount_restart_with_revocation(false, "", BeforeExit::Cancelled).await;
    check_mount_restart_with_revocation(true, "", BeforeExit::Cancelled).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reopening_while_revocation_was_draining_a_cancelled_worker() {
    check_mount_restart_with_revocation(false, "", BeforeExit::WorkerStillDraining).await;
    check_mount_restart_with_revocation(true, "", BeforeExit::WorkerStillDraining).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a private mount namespace with CAP_SYS_ADMIN"]
async fn reopening_with_a_mounted_projection_denies_old_callback_authority() {
    use astrid_core::platform_fs::mount_test_fixtures::{BindMount, require_private_namespace};

    require_private_namespace();
    check_mount_restart_with_retained_projection(
        false,
        "",
        BeforeExit::Acknowledged,
        |projection| {
            let projection = projection.canonicalize().unwrap();
            let mount_id_at = |path: &Path| {
                astrid_core::platform_fs::linux_mount_id(&std::fs::File::open(path).unwrap())
                    .unwrap()
            };
            let original_id = mount_id_at(&projection);
            let mount = BindMount::attach(&projection).unwrap();
            let mounted_id = mount_id_at(&projection);
            assert_ne!(mounted_id, original_id);
            move || {
                assert_eq!(mount_id_at(&projection), mounted_id);
                drop(mount);
            }
        },
    )
    .await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a private mount namespace with CAP_SYS_ADMIN"]
async fn reopening_with_a_mounted_launch_record_denies_old_callback_authority() {
    use astrid_core::platform_fs::mount_test_fixtures::{BindMount, require_private_namespace};

    require_private_namespace();
    check_mount_restart_with_retained_projection(
        false,
        "",
        BeforeExit::Acknowledged,
        |projection| {
            let record = projection
                .canonicalize()
                .unwrap()
                .join("launch-custody.json");
            let marker = b"preserve the mounted launch record";
            astrid_core::platform_fs::atomic_write_private_file(&record, marker).unwrap();
            let attached_id = |path: &Path| {
                astrid_core::platform_fs::linux_mount_id(&std::fs::File::open(path).unwrap())
                    .unwrap()
            };
            let original = attached_id(&record);
            let mount = BindMount::attach(&record).unwrap();
            let retained = attached_id(&record);
            assert_ne!(retained, original);
            assert_ne!(retained, attached_id(record.parent().unwrap()));
            move || {
                assert_eq!(attached_id(&record), retained);
                assert_eq!(std::fs::read(&record).unwrap(), marker);
                drop(mount);
            }
        },
    )
    .await;
}

#[tokio::test]
async fn delayed_retirement_preserves_a_replaced_registry_entry() {
    let root = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(root.path().join("runtime"));
    let kernel = crate::test_kernel_with_home(home).await;
    let access = StorageProviderAccessV1::ReadWrite;
    let old = issue(&kernel, root.path(), false, access).await;
    let replacement = issue(&kernel, root.path(), false, access).await;
    let state = Arc::clone(kernel.storage_mounts.get(&old.mount_id).unwrap().value());
    let successor = Arc::clone(
        kernel
            .storage_mounts
            .get(&replacement.mount_id)
            .unwrap()
            .value(),
    );

    let issues = kernel.pending_mount_issues.lock();
    // Substitute another instance at the key to exercise the stale
    // retirement path without depending on UUID allocation.
    kernel
        .storage_mounts
        .insert(old.mount_id, Arc::clone(&successor));
    drop(issues);
    let observed = lookup_lease(&kernel, &PrincipalId::default(), false, old.mount_id);
    assert!(matches!(observed, Err(error) if error.contains("different lease identity")));
    let result = retire_lease(Some(&kernel), &state).await;
    assert!(matches!(result, Err(error) if error.contains("was replaced during retirement")));
    assert!(Arc::ptr_eq(
        kernel.storage_mounts.get(&old.mount_id).unwrap().value(),
        &successor,
    ));
    assert!(old.resource_path.join(LEASE_MANIFEST_NAME).is_file());
    assert!(successor.is_live());

    kernel
        .storage_mounts
        .insert(old.mount_id, Arc::clone(&state));
    let receipt = retire_lease(Some(&kernel), &state).await.unwrap();
    assert_eq!(receipt.mount_id(), old.mount_id);
    let repeated = retire_lease(Some(&kernel), &state).await.unwrap();
    assert_eq!(repeated.mount_id(), old.mount_id);
    assert!(!kernel.storage_mounts.contains_key(&old.mount_id));
    assert!(Arc::ptr_eq(
        kernel
            .storage_mounts
            .get(&replacement.mount_id)
            .unwrap()
            .value(),
        &successor,
    ));
    revoke_lease(
        &kernel,
        &PrincipalId::default(),
        false,
        replacement.mount_id,
    )
    .await
    .unwrap();
}

async fn check_mount_restart(system: bool, interrupt: &str) {
    check_mount_restart_with_revocation(system, interrupt, BeforeExit::Published).await;
}

#[cfg(unix)]
fn create_unreadable_projection(home: &astrid_core::dirs::AstridHome) -> PathBuf {
    // Leave the private directory without a launch record so recovery defers it.
    let parent = home.run_dir().join("process-storage");
    astrid_core::platform_fs::ensure_private_directory(&parent).unwrap();
    let projection = parent.join(uuid::Uuid::new_v4().simple().to_string());
    astrid_core::platform_fs::ensure_private_directory(&projection).unwrap();
    projection
}

async fn reopen_mount_test_kernel(
    home: &astrid_core::dirs::AstridHome,
    workspace: &Path,
    retired: bool,
) -> Arc<Kernel> {
    #[cfg(unix)]
    if retired {
        return Kernel::boot_configured_in_home(
            home.clone(),
            astrid_core::SessionId::new(),
            workspace.to_owned(),
            std::collections::HashMap::new(),
            astrid_core::dirs::WorkspaceLayout::default(),
            |_| Ok(Default::default()),
        )
        .await
        .unwrap()
        .0;
    }
    // Windows has a native test kernel but no production daemon boot entry point.
    #[cfg(windows)]
    let _ = (workspace, retired);
    crate::test_kernel_with_home(home.clone()).await
}

fn retain_mount_manifest(old: &StorageMountLeaseV1, old_manifest: &Path) {
    // Exercise retained provider metadata even when retirement removed it
    // before the child exited. An interrupted drain can leave it in place.
    match std::fs::read(old_manifest) {
        Ok(bytes) => {
            let retained: StorageMountLeaseV1 = serde_json::from_slice(&bytes).unwrap();
            assert!(
                &retained == old,
                "the retained manifest must match the old lease"
            );
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            astrid_core::platform_fs::ensure_private_directory(&old.resource_path).unwrap();
            write_private_manifest(old_manifest, old).unwrap();
        },
        Err(error) => panic!("cannot read the retained mount manifest: {error}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn restart_retains_committed_mount_reservation_without_a_published_lease() {
    let root = tempfile::tempdir().unwrap();
    let retired = run_mount_subprocess(
        root.path(),
        false,
        "",
        BeforeExit::AcknowledgedWithUnpublishedReservation,
    );
    let reserved: StorageMountId = std::fs::read_to_string(root.path().join("reserved-id"))
        .unwrap()
        .parse()
        .unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(root.path().join("runtime"));
    let kernel = reopen_mount_test_kernel(&home, root.path(), true).await;
    assert!(kernel.storage_mounts.is_empty());
    assert!(kernel.pending_mount_issues.lock().is_empty());
    let recovered = check_recovered_mount_watermark(&kernel, &retired).await;
    let startup = kernel.mount_startup_watermark.as_ref().unwrap();
    let recovered_identity = system_watermark_identity(startup.root, startup.watermark);
    let committed_identity: [u8; 56] = std::fs::read(root.path().join("reserved-system-watermark"))
        .unwrap()
        .try_into()
        .unwrap();
    let generation = |identity: &[u8; 56]| u64::from_le_bytes(identity[..8].try_into().unwrap());
    assert!(generation(&recovered_identity) >= generation(&committed_identity));
    if generation(&recovered_identity) == generation(&committed_identity) {
        assert_eq!(recovered_identity, committed_identity);
    }
    assert_eq!(
        &recovered_identity[40..],
        &committed_identity[40..],
        "a later System root must preserve the reserved namespace and sequence",
    );
    let raw = reserved.as_uuid().as_u128();
    let reserved_sequence = (raw & 0x3fff_ffff_ffff_ffff) | (((raw >> 64) & 3) << 62);
    assert_eq!(u128::from(recovered.sequence()), reserved_sequence);
    assert_stale_mount_management(&kernel, reserved).await;

    let replacement = issue(
        &kernel,
        root.path(),
        false,
        StorageProviderAccessV1::ReadWrite,
    )
    .await;
    assert_ne!(replacement.mount_id, reserved);
    let replacement_bits = replacement.mount_id.as_uuid().as_u128();
    let replacement_sequence =
        (replacement_bits & 0x3fff_ffff_ffff_ffff) | (((replacement_bits >> 64) & 3) << 62);
    assert_eq!(replacement_sequence, reserved_sequence + 1);
    assert_replacement_mount_registration(&kernel, &retired, &replacement, recovered).await;
}

async fn check_mount_restart_with_revocation(system: bool, interrupt: &str, mode: BeforeExit) {
    check_mount_restart_with_retained_projection(system, interrupt, mode, |_| || {}).await;
}

async fn check_mount_restart_with_retained_projection<Check: FnOnce()>(
    system: bool,
    interrupt: &str,
    mode: BeforeExit,
    prepare_projection: impl FnOnce(&Path) -> Check,
) {
    #[cfg(not(unix))]
    let _ = prepare_projection;
    let revoke = mode.retired();
    let root = tempfile::tempdir().unwrap();
    let old = run_mount_subprocess(root.path(), system, interrupt, mode);
    let home = astrid_core::dirs::AstridHome::from_path(root.path().join("runtime"));
    let file = home.root().join(FILE);
    check_host_before_restart(home.root(), &file, interrupt);
    let old_manifest = old.resource_path.join(LEASE_MANIFEST_NAME);
    #[cfg(unix)]
    let retained_projection = revoke.then(|| create_unreadable_projection(&home));
    #[cfg(unix)]
    let check_retained_projection = retained_projection.as_deref().map(prepare_projection);
    if revoke {
        retain_mount_manifest(&old, &old_manifest);
    }
    let management_sync = matches!(mode, BeforeExit::ManagementSync);
    let kernel = reopen_mount_test_kernel(&home, root.path(), revoke || management_sync).await;
    assert_recovered_mount_state(&kernel, root.path(), system, interrupt, old.mount_id);
    if mode.owner_overwrite() {
        assert_recovered_overwrite_journal(&kernel, root.path());
    }
    if revoke {
        #[cfg(unix)]
        assert!(retained_projection.as_ref().unwrap().is_dir());
        assert!(old_manifest.is_file());
    }
    if revoke || management_sync {
        assert_stale_mount_management(&kernel, old.mount_id).await;
        assert!(kernel.storage_mounts.is_empty());
        assert!(kernel.pending_mount_issues.lock().is_empty());
    }
    assert!(
        astrid_core::local_transport::connect(&old.callback_path)
            .await
            .is_err()
    );
    let recovered_watermark = check_recovered_mount_watermark(&kernel, &old).await;

    let fresh = if mode.owner_overwrite() {
        issue_owner_replacement_through_router(&kernel, root.path().join("mount")).await
    } else {
        issue(
            &kernel,
            root.path(),
            system,
            if revoke {
                StorageProviderAccessV1::ReadWrite
            } else {
                StorageProviderAccessV1::ReadOnly
            },
        )
        .await
    };
    assert_replacement_mount_registration(&kernel, &old, &fresh, recovered_watermark).await;
    if revoke || management_sync {
        assert_stale_mount_management(&kernel, old.mount_id).await;
        assert_live_mount_management(&kernel, fresh.mount_id).await;
        if management_sync || matches!(mode, BeforeExit::Acknowledged) {
            assert_mount_sync_through_router(&kernel, fresh.mount_id).await;
        }
    }
    check_replacement_mount_authority(&old, &fresh, revoke).await;
    if interrupt.starts_with("rename-") {
        check_reopened_rename(&fresh, home.root(), interrupt == "rename-dir").await;
    } else {
        let expected = if mode.owner_overwrite() {
            OVERWRITTEN_BYTES
        } else {
            BYTES
        };
        check_reopened_entry(&fresh, &file, system, interrupt, expected).await;
    }
    if !interrupt.is_empty() {
        assert_eq!(
            std::fs::read(home.root().join(UNRELATED)).unwrap(),
            b"keep the unrelated host edit"
        );
    }
    if matches!(mode, BeforeExit::WorkerStillDraining) {
        assert_interrupted_worker_left_no_file(&fresh).await;
    }
    if revoke {
        assert_replacement_writes(&fresh).await;
    }
    revoke_lease(&kernel, &PrincipalId::default(), system, fresh.mount_id)
        .await
        .unwrap();
    cleanup_resource(&old.resource_path, &old.callback_path);
    #[cfg(unix)]
    if let Some(check) = check_retained_projection {
        check();
    }
}

async fn issue_owner_replacement_through_router(
    kernel: &Kernel,
    mountpoint: PathBuf,
) -> StorageMountLeaseV1 {
    let reply = mount_request_through_router(
        kernel,
        AdminRequestKind::StorageMountIssue {
            view: StorageProviderViewV1::Principal(PrincipalId::default()),
            access: StorageProviderAccessV1::ReadWrite,
            provider: "test-provider".to_owned(),
            mountpoint,
        },
    )
    .await;
    let AdminResponseBody::StorageMountLease(lease) = reply else {
        panic!("expected a separately authorized replacement: {reply:?}");
    };
    *lease
}

async fn check_recovered_mount_watermark(
    kernel: &Kernel,
    old: &StorageMountLeaseV1,
) -> astrid_storage::principal_state::MountWatermark {
    let store = kernel.principal_store.as_ref().unwrap();
    // Audit activity may advance System after kernel startup. Compare one
    // captured live header to the watermark installed before listener binding.
    let (recovered_root, recovered_watermark) =
        store.live_mount_watermark_for_test().await.unwrap();
    let recovered_watermark = recovered_watermark.unwrap();
    let startup = kernel.mount_startup_watermark.as_ref().unwrap();
    let startup_root = startup.root;
    let live_root = recovered_root.expect("reopened store retains a System root");
    assert!(startup_root.generation.get() <= live_root.generation.get());
    if startup_root.generation == live_root.generation {
        assert_eq!(startup_root, live_root);
    }
    assert_eq!(startup.watermark, recovered_watermark);
    let retired_bits = old.mount_id.as_uuid().as_u128();
    let retired_sequence =
        (retired_bits & 0x3fff_ffff_ffff_ffff) | (((retired_bits >> 64) & 3) << 62);
    assert!(retired_sequence <= u128::from(recovered_watermark.sequence()));

    recovered_watermark
}

async fn assert_replacement_mount_registration(
    kernel: &Kernel,
    old: &StorageMountLeaseV1,
    fresh: &StorageMountLeaseV1,
    recovered_watermark: astrid_storage::principal_state::MountWatermark,
) {
    assert_ne!(fresh.mount_id, old.mount_id);
    assert!(
        !kernel.storage_mounts.contains_key(&old.mount_id),
        "replacement publication must leave the retired registry key absent"
    );
    {
        let published = kernel.storage_mounts.get(&fresh.mount_id).unwrap();
        assert_eq!(published.issued.scope.id, fresh.mount_id);
    }
    let store = kernel.principal_store.as_ref().unwrap();
    let fresh_watermark = store.mount_watermark().await.unwrap().unwrap();
    let fresh_bits = fresh.mount_id.as_uuid().as_u128();
    let fresh_sequence = (fresh_bits & 0x3fff_ffff_ffff_ffff) | (((fresh_bits >> 64) & 3) << 62);
    assert_eq!(fresh_watermark.namespace(), recovered_watermark.namespace());
    assert!(fresh_watermark.sequence() > recovered_watermark.sequence());
    assert_eq!(fresh_sequence, u128::from(fresh_watermark.sequence()));
    assert_ne!(fresh.callback_path, old.callback_path);
    assert!(
        astrid_core::local_transport::connect(&old.callback_path)
            .await
            .is_err(),
        "publishing a replacement must not reactivate the old callback address"
    );
}

fn assert_recovered_mount_state(
    kernel: &Kernel,
    root: &Path,
    system: bool,
    interrupt: &str,
    old_mount: StorageMountId,
) {
    if !system && interrupt.is_empty() {
        assert_eq!(
            owner_file_root(kernel).as_slice(),
            std::fs::read(root.join("acknowledged-root")).unwrap(),
        );
    }
    assert!(kernel.storage_mounts.is_empty());
    assert!(kernel.pending_mount_issues.lock().is_empty());
    if system {
        let marker =
            astrid_storage::ContentName::new("run/.system-mount-file-edit-v1.json").unwrap();
        assert!(
            kernel
                .principal_store
                .as_ref()
                .unwrap()
                .content()
                .describe(&StateOwner::System, &marker)
                .unwrap()
                .is_none(),
            "the recovered ACTIVE root must not retain the system mount intent"
        );
    }
    assert!(lease_status(kernel, &PrincipalId::default(), system, old_mount).is_err());
}

async fn assert_interrupted_worker_left_no_file(fresh: &StorageMountLeaseV1) {
    assert!(matches!(
        callback(
            fresh,
            &fresh.lease_token,
            StorageFilesystemOperationV1::Stat {
                path: "interrupted-worker.txt".to_owned(),
            },
        )
        .await,
        StorageFilesystemOutcomeV1::Failure(ref error) if error.code == "not-found"
    ));
}

async fn assert_replacement_writes(fresh: &StorageMountLeaseV1) {
    let path = "replacement-credential.txt";
    write_test_file(fresh, path, BYTES).await;
    let operation = StorageFilesystemOperationV1::Read {
        path: path.to_owned(),
        offset: 0,
        length: u64::try_from(BYTES.len()).unwrap(),
    };
    assert_eq!(
        callback(fresh, &fresh.lease_token, operation).await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Data(BYTES.to_vec())),
    );
}

async fn check_replacement_mount_authority(
    old: &StorageMountLeaseV1,
    fresh: &StorageMountLeaseV1,
    revoked: bool,
) {
    if revoked {
        assert_old_credential_refuses_callback_effects(old, fresh).await;
    }
    assert!(
        matches!(callback(fresh, &old.lease_token, StorageFilesystemOperationV1::Sync).await,
        StorageFilesystemOutcomeV1::Failure(ref error) if error.code == "unauthorized")
    );
    assert!(matches!(
        callback(
            fresh,
            &fresh.lease_token,
            StorageFilesystemOperationV1::Sync
        )
        .await,
        StorageFilesystemOutcomeV1::Success(_)
    ));
}

async fn assert_old_credential_refuses_callback_effects(
    old: &StorageMountLeaseV1,
    fresh: &StorageMountLeaseV1,
) {
    use StorageFilesystemOperationV1 as Operation;

    let mut legacy = local_transport::connect(&fresh.callback_path)
        .await
        .unwrap();
    let mut current = local_transport::connect(&fresh.callback_path)
        .await
        .unwrap();
    for (kind, operation) in [
        ("volume-info", Operation::VolumeInfo),
        (
            "stat",
            Operation::Stat {
                path: FILE.to_owned(),
            },
        ),
        (
            "read-directory",
            Operation::ReadDirectory {
                path: String::new(),
            },
        ),
        (
            "read",
            Operation::Read {
                path: FILE.to_owned(),
                offset: 0,
                length: 1,
            },
        ),
        (
            "write",
            Operation::Write {
                path: FILE.to_owned(),
                offset: 0,
                data: vec![0xff],
            },
        ),
        (
            "set-length",
            Operation::SetLength {
                path: FILE.to_owned(),
                length: 0,
            },
        ),
        ("create", create("old-credential.txt")),
        (
            "remove",
            Operation::Remove {
                path: FILE.to_owned(),
            },
        ),
        (
            "rename",
            Operation::Rename {
                from: FILE.to_owned(),
                to: "old-credential.txt".to_owned(),
                replace: false,
            },
        ),
        ("sync", Operation::Sync),
    ] {
        let v1 = request_v1_named(&mut legacy, &old.lease_token, kind, operation.clone()).await;
        let v2 = request_v2(&mut current, &old.lease_token, kind, operation).await;
        for (version, outcome) in [(1, v1), (2, v2)] {
            assert!(
                matches!(
                    outcome,
                    StorageFilesystemOutcomeV1::Failure(ref error)
                        if error.code == "unauthorized"
                            && error.message == "storage mount lease token is invalid"
                ),
                "v{version} {kind} with the old credential returned {outcome:?}"
            );
        }
    }

    assert_eq!(
        request_v1_named(
            &mut legacy,
            &fresh.lease_token,
            "fresh-sync",
            Operation::Sync
        )
        .await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done),
    );
    assert_eq!(
        request_v2(
            &mut current,
            &fresh.lease_token,
            "fresh-sync",
            Operation::Sync
        )
        .await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done),
    );
}

fn run_mount_subprocess(
    root: &Path,
    system: bool,
    interrupt: &str,
    mode: BeforeExit,
) -> StorageMountLeaseV1 {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "storage_mount::tests::restart_tests::exit_with_a_published_mount",
            "--ignored",
            "--nocapture",
        ])
        .env(CHILD_HOME, root)
        .env(CHILD_REVOKE, mode.argument())
        .env(CHILD_SYSTEM_MOUNT, if system { "yes" } else { "no" })
        .env(admin_projection::INTERRUPT_AFTER_LOGICAL_EDIT, interrupt)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(if interrupt.is_empty() {
            ISSUED
        } else {
            admin_projection::INTERRUPTED
        }),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let id = std::fs::read_to_string(root.join("issued-id")).unwrap();
    let id: StorageMountId = id.parse().unwrap();
    let manifest = if mode.retired() {
        root.join("revoked-lease.json")
    } else {
        #[cfg(unix)]
        let resource = private_mount_resource_path(id).unwrap();
        #[cfg(windows)]
        let resource = astrid_core::dirs::AstridHome::from_path(root.join("runtime"))
            .run_dir()
            .join("mounts")
            .join(id.to_string());
        resource.join(LEASE_MANIFEST_NAME)
    };
    let old: StorageMountLeaseV1 =
        serde_json::from_slice(&std::fs::read(manifest).unwrap()).unwrap();
    assert_eq!(old.mount_id, id);
    if matches!(
        mode,
        BeforeExit::Acknowledged
            | BeforeExit::AcknowledgedWithUnpublishedReservation
            | BeforeExit::OwnerOverwriteWithoutSync
            | BeforeExit::CancelledOwnerOverwriteWithoutSync
    ) {
        let confirmed = std::fs::read_to_string(root.join("revoked-id")).unwrap();
        let confirmed: StorageMountId = confirmed.parse().unwrap();
        assert_eq!(confirmed, old.mount_id);
        return StorageMountLeaseV1 {
            mount_id: confirmed,
            ..old
        };
    }
    old
}

fn check_host_before_restart(root: &Path, file: &Path, interrupt: &str) {
    match interrupt {
        "write" => assert_eq!(std::fs::read(file).unwrap(), b""),
        "mkdir" => assert!(!file.exists()),
        "unlink" => assert_eq!(std::fs::read(file).unwrap(), BYTES),
        "rmdir" => assert!(file.is_dir()),
        "rename-file" => {
            assert_eq!(std::fs::read(root.join(RENAME_FROM)).unwrap(), BYTES);
            assert_eq!(
                std::fs::read(root.join(RENAME_TO)).unwrap(),
                PREVIOUS_TARGET
            );
        },
        "rename-dir" => {
            assert_eq!(std::fs::read(root.join(RENAME_FROM_CHILD)).unwrap(), BYTES);
            assert!(!root.join(RENAME_TO).exists());
        },
        "rename-file-host" => {
            assert!(!root.join(RENAME_FROM).exists());
            assert_eq!(std::fs::read(root.join(RENAME_TO)).unwrap(), BYTES);
        },
        _ => {},
    }
}

async fn check_reopened_entry(
    fresh: &StorageMountLeaseV1,
    file: &Path,
    system: bool,
    interrupt: &str,
    expected: &[u8],
) {
    if matches!(interrupt, "mkdir" | "unlink" | "rmdir") {
        let result = callback(
            fresh,
            &fresh.lease_token,
            StorageFilesystemOperationV1::Stat {
                path: FILE.to_owned(),
            },
        )
        .await;
        if interrupt == "mkdir" {
            assert!(matches!(result, StorageFilesystemOutcomeV1::Success(
                StorageFilesystemSuccessV1::Entry(entry)
            ) if entry.kind == StorageFilesystemEntryKindV1::Directory));
            assert!(file.is_dir());
        } else {
            assert!(
                matches!(result, StorageFilesystemOutcomeV1::Failure(error) if error.code == "not-found")
            );
            assert!(!file.exists());
        }
        return;
    }
    assert_eq!(
        callback(
            fresh,
            &fresh.lease_token,
            StorageFilesystemOperationV1::Read {
                path: FILE.to_owned(),
                offset: 0,
                length: u64::try_from(expected.len()).unwrap(),
            },
        )
        .await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Data(expected.to_vec()))
    );
    if system {
        assert_eq!(std::fs::read(file).unwrap(), expected);
    }
}

async fn check_reopened_rename(fresh: &StorageMountLeaseV1, root: &Path, directory: bool) {
    assert!(!root.join(RENAME_FROM).exists());
    let former = callback(
        fresh,
        &fresh.lease_token,
        StorageFilesystemOperationV1::Stat {
            path: RENAME_FROM.to_owned(),
        },
    )
    .await;
    assert!(
        matches!(former, StorageFilesystemOutcomeV1::Failure(error) if error.code == "not-found")
    );
    let destination = if directory {
        RENAME_TO_CHILD
    } else {
        RENAME_TO
    };
    check_rename_payload(fresh, root, destination, BYTES).await;
    if directory {
        check_rename_payload(fresh, root, RENAME_TO_EARLY_CHILD, PREVIOUS_TARGET).await;
    }
}

async fn check_rename_payload(fresh: &StorageMountLeaseV1, root: &Path, name: &str, bytes: &[u8]) {
    assert_eq!(std::fs::read(root.join(name)).unwrap(), bytes);
    let restored = callback(
        fresh,
        &fresh.lease_token,
        StorageFilesystemOperationV1::Read {
            path: name.to_owned(),
            offset: 0,
            length: u64::try_from(bytes.len()).unwrap(),
        },
    )
    .await;
    assert_eq!(
        restored,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Data(bytes.to_vec()))
    );
}

#[cfg(unix)]
#[path = "owner_overwrite_block_tests.rs"]
mod owner_overwrite_block_tests;

#[path = "cancelled_overwrite_restart_tests.rs"]
mod cancelled_overwrite;
