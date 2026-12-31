//! Callback authority, worker drain, and response fencing during revocation.

use super::*;
use crate::storage_mount::callback_frame::write_response;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_the_revocation_waiter_leaves_retirement_with_the_listener() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = Arc::new(crate::test_kernel_with_home(home).await);
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        true,
        StorageProviderViewV1::Admin,
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadOnly,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    let gate = Arc::new(WorkerTestGate {
        entered: tokio::sync::Semaphore::new(0),
        release: tokio::sync::Semaphore::new(0),
    });
    *state.listener_exit_test_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let deadline = std::time::Duration::from_secs(5);

    {
        let mut revoke = std::pin::pin!(revoke_lease(&kernel, &caller, true, lease.mount_id));
        tokio::select! {
            receipt = &mut revoke => panic!("revocation completed before listener exit: {receipt:?}"),
            reached = tokio::time::timeout(deadline, gate.entered.acquire()) => {
                reached.expect("listener must reach exit").unwrap().forget();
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
    .expect("listener must retire the lease without the revocation waiter");
    assert!(!state.resource_path.exists());
    let error = revoke_lease(&kernel, &caller, true, lease.mount_id)
        .await
        .expect_err("a fresh revocation must refuse a removed lease");
    assert!(error.contains("was not found"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_drains_an_in_flight_mutation_and_fences_new_mutation() {
    check_worker_drain(WorkerCase::Write).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_drains_a_worker_after_its_waiter_is_cancelled() {
    check_worker_drain(WorkerCase::CancelledWrite).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_revocation_acknowledges_only_after_an_admitted_write_finishes() {
    Box::pin(check_admin_revoke_drains_admitted_write(false)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_revocation_drains_an_admitted_write_with_a_cancelled_waiter() {
    Box::pin(check_admin_revoke_drains_admitted_write(true)).await;
}

async fn check_admin_revoke_drains_admitted_write(cancel_waiter: bool) {
    use crate::kernel_router::admin::{dispatch_as_operator, seed_operator};
    use astrid_events::kernel_api::{AdminRequestKind, AdminResponseBody};

    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    seed_operator(&kernel).await;
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        false,
        StorageProviderViewV1::Principal(caller.clone()),
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadWrite,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    assert_eq!(
        callback(&lease, &lease.lease_token, create("admitted.txt")).await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done)
    );
    assert_eq!(
        callback(&lease, &lease.lease_token, owner_write(0, b"abcd")).await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Written(4))
    );
    let gate = Arc::new(WorkerTestGate {
        entered: tokio::sync::Semaphore::new(0),
        release: tokio::sync::Semaphore::new(0),
    });
    *state.effect_test_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let write = tokio::spawn({
        let state = Arc::clone(&state);
        let token = lease.lease_token.clone();
        async move { dispatch_v1_operation(&state, &token, owner_write(1, b"XY")).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), gate.entered.acquire())
        .await
        .expect("write must reach effect admission")
        .unwrap()
        .forget();

    let mut revoke = std::pin::pin!(dispatch_as_operator(
        &kernel,
        &caller,
        AdminRequestKind::StorageMountRevoke {
            mount_id: lease.mount_id,
        },
    ));
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        std::future::poll_fn(|cx| {
            assert!(revoke.as_mut().poll(cx).is_pending());
            if state.is_live() {
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(())
            }
        }),
    )
    .await
    .expect("revoke must seal while the write remains admitted");
    let write = if cancel_waiter {
        write.abort();
        assert!(write.await.unwrap_err().is_cancelled());
        assert_eq!(state.in_flight_mutations.load(Ordering::Acquire), 1);
        std::future::poll_fn(|cx| {
            assert!(revoke.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        None
    } else {
        Some(write)
    };
    assert!(kernel.storage_mounts.contains_key(&lease.mount_id));
    assert!(matches!(
        dispatch_v1_operation(&state, &lease.lease_token, owner_write(1, b"zz")).await,
        StorageFilesystemOutcomeV1::Failure(error) if error.code == "stale-lease"
    ));
    gate.release.add_permits(1);
    if let Some(write) = write {
        assert_eq!(
            write.await.unwrap(),
            StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Written(4))
        );
    }
    let receipt = revoke.await;
    assert!(matches!(
        receipt,
        AdminResponseBody::Success(value) if value["mount_id"] == serde_json::json!(lease.mount_id)
    ));
    assert_eq!(state.in_flight_mutations.load(Ordering::Acquire), 0);
    assert!(state.dirty.load(Ordering::Acquire));
    assert!(!kernel.storage_mounts.contains_key(&lease.mount_id));

    assert_revoked_mount_contents(&kernel, &caller, temporary.path().join("replacement")).await;
}

async fn assert_revoked_mount_contents(
    kernel: &Arc<Kernel>,
    caller: &PrincipalId,
    mountpoint: PathBuf,
) {
    let replacement = issue_lease(
        kernel,
        caller.clone(),
        false,
        StorageProviderViewV1::Principal(caller.clone()),
        astrid_core::storage_filesystem::StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadOnly,
        "test-provider".to_owned(),
        mountpoint,
    )
    .await
    .unwrap();
    let observed = callback(
        &replacement,
        &replacement.lease_token,
        StorageFilesystemOperationV1::Read {
            path: "admitted.txt".to_owned(),
            offset: 0,
            length: 4,
        },
    )
    .await;
    assert_eq!(
        observed,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Data(b"aXYd".to_vec()))
    );
    revoke_lease(kernel, caller, false, replacement.mount_id)
        .await
        .unwrap();
}

fn owner_write(offset: u64, bytes: &[u8]) -> StorageFilesystemOperationV1 {
    StorageFilesystemOperationV1::Write {
        path: "admitted.txt".to_owned(),
        offset,
        data: bytes.to_vec(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_revocation_still_drains_an_admitted_read() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        false,
        StorageProviderViewV1::Principal(caller.clone()),
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadOnly,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    let gate = Arc::new(WorkerTestGate {
        entered: tokio::sync::Semaphore::new(0),
        release: tokio::sync::Semaphore::new(0),
    });
    *state.effect_test_gate.lock().unwrap() = Some(Arc::clone(&gate));

    let read = tokio::spawn({
        let state = Arc::clone(&state);
        let token = lease.lease_token.clone();
        async move {
            dispatch_v1_operation(
                &state,
                &token,
                StorageFilesystemOperationV1::ReadDirectory {
                    path: String::new(),
                },
            )
            .await
        }
    });
    gate.entered.acquire().await.unwrap().forget();

    {
        let mut revoke = std::pin::pin!(revoke_lease(&kernel, &caller, false, lease.mount_id));
        std::future::poll_fn(|cx| {
            assert!(revoke.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
    }
    assert!(kernel.storage_mount_mutations.try_lock().is_ok());
    // The listener may close before the paused callback completes. The
    // registered allocation and its manifest must remain until it drains.
    assert!(lease.resource_path.join(LEASE_MANIFEST_NAME).is_file());
    assert!(!read.is_finished());
    assert!(kernel.storage_mounts.contains_key(&lease.mount_id));
    assert!(matches!(
        dispatch_v1_operation(&state, &lease.lease_token, StorageFilesystemOperationV1::VolumeInfo)
            .await,
        StorageFilesystemOutcomeV1::Failure(error) if error.code == "stale-lease"
    ));

    gate.release.add_permits(1);
    assert!(matches!(
        read.await.unwrap(),
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Entries(_))
    ));
    // The listener still owns cleanup after the revoke future was dropped.
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while kernel.storage_mounts.contains_key(&lease.mount_id)
            || astrid_core::local_transport::endpoint_is_present(&lease.callback_path).unwrap()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("listener must finish revocation after the accepted read drains");
}

#[tokio::test]
async fn mount_reply_stops_writing_after_expiry_or_revocation() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    for (expire, v2, prefix_bytes) in [
        (true, false, 0),
        (true, false, 2),
        (true, true, 4),
        (false, false, 4),
        (false, true, 0),
        (false, true, 2),
    ] {
        let lease = issue_lease(
            &kernel,
            caller.clone(),
            false,
            StorageProviderViewV1::Principal(caller.clone()),
            StorageFilesystemTargetV1::OwnerRoot,
            StorageProviderAccessV1::ReadOnly,
            "test-provider".to_owned(),
            temporary.path().join("mount"),
        )
        .await
        .unwrap();
        let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
        let outcome = dispatch_v1_operation(
            &state,
            &lease.lease_token,
            StorageFilesystemOperationV1::ReadDirectory {
                path: String::new(),
            },
        )
        .await;
        assert!(matches!(outcome, StorageFilesystemOutcomeV1::Success(_)));
        let version = if v2 {
            StorageFilesystemReplyVersion::V2
        } else {
            StorageFilesystemReplyVersion::V1
        };
        let response = build_response(version, "buffered-mount-reply".to_owned(), outcome);
        // A zero prefix leaves the response unpolled. Otherwise backpressure
        // parks the writer after accepting part or all of the length.
        let (mut writer, mut reader) = tokio::io::duplex(prefix_bytes.max(1));
        {
            let mut write = std::pin::pin!(write_response(
                &mut writer,
                lease_authority::callback::BoundReply::new(state.as_ref(), response),
            ));
            if prefix_bytes != 0 {
                std::future::poll_fn(|cx| {
                    assert!(write.as_mut().poll(cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                let mut written = vec![0; prefix_bytes];
                reader.read_exact(&mut written).await.unwrap();
            }
            if expire {
                state.expiry.elapse_idle_for_test();
            } else {
                revoke_lease(&kernel, &caller, false, lease.mount_id)
                    .await
                    .unwrap();
            }
            assert_eq!(
                write.await.unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        drop(writer);
        let mut body = Vec::new();
        reader.read_to_end(&mut body).await.unwrap();
        assert_eq!(body.len(), 0);
        revoke_lease_if_present(&kernel, &caller, false, lease.mount_id)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn cancelled_mount_write_reply_leaves_only_the_selected_frame_prefix() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        false,
        StorageProviderViewV1::Principal(caller.clone()),
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadOnly,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    for version in [
        StorageFilesystemReplyVersion::V1,
        StorageFilesystemReplyVersion::V2,
    ] {
        let response = || {
            build_response(
                version,
                "cancelled-write-reply".to_owned(),
                StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Written(23)),
            )
        };
        let expected_body = response()
            .serialize_with(
                |reply| serde_json::to_vec(&reply),
                |reply| serde_json::to_vec(&reply),
            )
            .unwrap();
        let prefix = u32::try_from(expected_body.len()).unwrap().to_be_bytes();
        let mut writer = PendingReplyWriter {
            partial_at: Some(2),
            ..PendingReplyWriter::default()
        };
        {
            let mut write = std::pin::pin!(write_response(
                &mut writer,
                lease_authority::callback::BoundReply::new(state.as_ref(), response()),
            ));
            std::future::poll_fn(|cx| {
                assert!(write.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }
        assert_eq!(writer.bytes, [&prefix[..], &expected_body[..1]].concat());
        assert_eq!(writer.write_polls, 3);
        assert_eq!(writer.flush_polls, 0);
    }
    revoke_lease(&kernel, &caller, false, lease.mount_id)
        .await
        .unwrap();
}

#[tokio::test]
async fn revocation_refuses_to_resume_a_pending_mount_reply_flush() {
    check_pending_mount_reply(ReplyFence::Revocation).await;
}

#[tokio::test]
async fn revocation_refuses_to_resume_a_partial_mount_reply_body() {
    check_pending_mount_reply(ReplyFence::BodyRevocation).await;
}

#[tokio::test]
async fn expiry_refuses_to_resume_a_pending_mount_refusal_flush() {
    check_pending_mount_reply(ReplyFence::Expiry).await;
}

#[tokio::test]
async fn expiry_refuses_to_resume_a_partial_mount_refusal() {
    check_pending_mount_reply(ReplyFence::PartialExpiry).await;
}

#[tokio::test]
async fn expiry_allows_only_the_fixed_stale_notice_until_sealed() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        false,
        StorageProviderViewV1::Principal(caller.clone()),
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadOnly,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    state.expire_for_test();
    for (version, protocol) in [
        (
            StorageFilesystemReplyVersion::V1,
            STORAGE_FILESYSTEM_PROTOCOL_V1,
        ),
        (
            StorageFilesystemReplyVersion::V2,
            STORAGE_FILESYSTEM_PROTOCOL_V2,
        ),
    ] {
        let refusal = |message: &str| {
            build_response(
                version,
                "stale-after-expiry".to_owned(),
                StorageFilesystemOutcomeV1::Failure(StorageFilesystemFailureV1 {
                    code: "stale-lease".to_owned(),
                    message: message.to_owned(),
                }),
            )
        };
        let mut arbitrary = Vec::new();
        let failure = write_response(
            &mut arbitrary,
            lease_authority::callback::BoundReply::new(state.as_ref(), refusal("different notice")),
        )
        .await
        .unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(arbitrary.len(), 0);

        let mut fixed = Vec::new();
        write_response(
            &mut fixed,
            lease_authority::callback::BoundReply::new(state.as_ref(), refusal(STALE_LEASE)),
        )
        .await
        .unwrap();
        let length = u32::from_be_bytes(fixed[..4].try_into().unwrap()) as usize;
        assert_eq!(fixed.len(), length.strict_add(4));
        let wire: serde_json::Value = serde_json::from_slice(&fixed[4..]).unwrap();
        assert_eq!(
            wire,
            refusal(STALE_LEASE).serialize_with(
                |reply| serde_json::to_value(reply).unwrap(),
                |reply| serde_json::to_value(reply).unwrap(),
            )
        );
        assert_eq!(wire["protocol_version"], protocol);
    }

    state.callbacks.seal();
    let mut sealed = Vec::new();
    let sealed_notice = build_response(
        StorageFilesystemReplyVersion::V1,
        "after-seal".to_owned(),
        StorageFilesystemOutcomeV1::Failure(StorageFilesystemFailureV1 {
            code: "stale-lease".to_owned(),
            message: STALE_LEASE.to_owned(),
        }),
    );
    let failure = write_response(
        &mut sealed,
        lease_authority::callback::BoundReply::new(state.as_ref(), sealed_notice),
    )
    .await
    .unwrap_err();
    assert_eq!(failure.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(sealed.len(), 0);
    revoke_lease_if_present(&kernel, &caller, false, lease.mount_id)
        .await
        .unwrap();
}

#[tokio::test]
async fn expiry_refuses_to_resume_a_partial_mount_refusal_body() {
    check_pending_mount_reply(ReplyFence::BodyExpiry).await;
}

enum ReplyFence {
    Revocation,
    BodyRevocation,
    Expiry,
    PartialExpiry,
    BodyExpiry,
}

#[derive(Default)]
struct PendingReplyWriter {
    bytes: Vec<u8>,
    flush_polls: usize,
    write_polls: usize,
    partial_at: Option<usize>,
}

impl tokio::io::AsyncWrite for PendingReplyWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        self.write_polls = self.write_polls.strict_add(1);
        if let Some(partial_at) = self.partial_at {
            if self.write_polls == partial_at {
                assert!(bytes.len() > 1);
                self.bytes.push(bytes[0]);
                return std::task::Poll::Ready(Ok(1));
            }
            if self.write_polls == partial_at.strict_add(1) {
                return std::task::Poll::Pending;
            }
        }
        self.bytes.extend_from_slice(bytes);
        std::task::Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        self.flush_polls = self.flush_polls.strict_add(1);
        if self.flush_polls == 1 {
            context.waker().wake_by_ref();
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

async fn check_pending_mount_reply(fence: ReplyFence) {
    use std::task::Poll;

    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        false,
        StorageProviderViewV1::Principal(caller.clone()),
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadOnly,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    let response = StorageFilesystemResponseV1 {
        protocol_version: STORAGE_FILESYSTEM_PROTOCOL_V1,
        request_id: "pending-flush".to_owned(),
        outcome: match fence {
            ReplyFence::Revocation | ReplyFence::BodyRevocation => {
                StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done)
            },
            ReplyFence::Expiry | ReplyFence::PartialExpiry | ReplyFence::BodyExpiry => {
                StorageFilesystemOutcomeV1::unauthorized_credential()
            },
        },
    };
    let body = serde_json::to_vec(&response).unwrap();
    let prefix = u32::try_from(body.len()).unwrap().to_be_bytes();
    let response = CallbackResponse::V1(response);
    let mut writer = PendingReplyWriter {
        partial_at: match fence {
            ReplyFence::PartialExpiry => Some(1),
            ReplyFence::BodyExpiry | ReplyFence::BodyRevocation => Some(2),
            _ => None,
        },
        ..PendingReplyWriter::default()
    };
    {
        let mut write = std::pin::pin!(write_response(
            &mut writer,
            lease_authority::callback::BoundReply::new(state.as_ref(), response),
        ));
        std::future::poll_fn(|context| {
            assert!(write.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
        match fence {
            ReplyFence::Revocation | ReplyFence::BodyRevocation => {
                revoke_lease(&kernel, &caller, false, lease.mount_id)
                    .await
                    .unwrap();
            },
            ReplyFence::Expiry | ReplyFence::PartialExpiry | ReplyFence::BodyExpiry => {
                state.expire_for_test();
                // The deadline alone must fence further polls while the gate is open.
                assert_eq!(state.callbacks.while_open(|| ()), Some(()));
            },
        }
        assert_eq!(
            write.await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    if let Some(partial_at) = writer.partial_at {
        let expected = if partial_at == 1 { 1 } else { 5 };
        let expected_bytes: Vec<_> = prefix.iter().chain(&body).copied().take(expected).collect();
        assert_eq!(writer.bytes, expected_bytes);
        assert_eq!(writer.write_polls, partial_at.strict_add(1));
        assert_eq!(writer.flush_polls, 0);
    } else {
        let length = u32::from_be_bytes(writer.bytes[..4].try_into().unwrap()) as usize;
        assert_eq!(writer.bytes.len(), length.strict_add(4));
        assert_eq!(writer.flush_polls, 1);
    }
    revoke_lease_if_present(&kernel, &caller, false, lease.mount_id)
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn revoking_a_mount_wakes_an_idle_connection() {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        false,
        StorageProviderViewV1::Principal(caller.clone()),
        StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadOnly,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    let mut connection = local_transport::connect(&lease.callback_path)
        .await
        .unwrap();
    assert!(matches!(
        request_v1(
            &mut connection,
            &lease.lease_token,
            StorageFilesystemOperationV1::Sync
        )
        .await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done)
    ));
    let timeout = std::time::Duration::from_secs(5);
    tokio::time::timeout(
        timeout,
        revoke_lease(&kernel, &caller, false, lease.mount_id),
    )
    .await
    .expect("revocation must drain the idle connection before acknowledging")
    .unwrap();
    let mut byte = [0];
    let read = tokio::time::timeout(timeout, connection.read(&mut byte))
        .await
        .expect("the peer must observe closure after revocation acknowledges");
    assert_eq!(read.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_drains_administrative_sync_after_its_waiter_is_cancelled() {
    check_worker_drain(WorkerCase::CancelledAdminSync).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admitted_administrative_sync_finishes_before_revocation_acknowledges() {
    check_worker_drain(WorkerCase::CancelledAdmittedAdminSync).await;
}

#[tokio::test]
async fn cancelling_administrative_sync_before_worker_handoff_releases_admission() {
    check_administrative_sync_waiting_for_lock(true).await;
}

#[tokio::test]
async fn sealing_administrative_sync_while_waiting_refuses_worker_handoff() {
    check_administrative_sync_waiting_for_lock(false).await;
}

async fn check_administrative_sync_waiting_for_lock(cancel: bool) {
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        true,
        StorageProviderViewV1::Admin,
        astrid_core::storage_filesystem::StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadWrite,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    assert_eq!(
        callback(&lease, &lease.lease_token, create("dirty-before-sync.bin")).await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done)
    );
    let guard = kernel.storage_mount_mutations.lock().await;
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());

    assert!(state.dirty.load(Ordering::Acquire));
    let gate = hold_worker(&state);
    gate.release.add_permits(1);
    let mut revocation = std::pin::pin!(revoke_lease(&kernel, &caller, true, lease.mount_id));
    let mut guard = Some(guard);
    {
        let mut sync = std::pin::pin!(sync_lease(&kernel, &caller, true, lease.mount_id));
        std::future::poll_fn(|cx| {
            assert!(sync.as_mut().poll(cx).is_pending());
            assert!(revocation.as_mut().poll(cx).is_pending());
            assert!(!state.is_live());
            std::task::Poll::Ready(())
        })
        .await;
        if !cancel {
            drop(guard.take());
            assert_eq!(sync.await.unwrap_err(), STALE_LEASE);
        }
    }

    if cancel {
        assert!(kernel.storage_mount_mutations.try_lock().is_err());
    }
    drop(guard);
    let receipt = tokio::time::timeout(std::time::Duration::from_secs(5), revocation)
        .await
        .expect("sync must release callback admission before revocation acknowledges")
        .unwrap();
    assert_eq!(receipt.mount_id(), lease.mount_id);
    assert_eq!(gate.entered.available_permits(), 0);
    assert!(state.dirty.load(Ordering::Acquire));
    assert!(kernel.storage_mount_mutations.try_lock().is_ok());
    assert!(!kernel.storage_mounts.contains_key(&lease.mount_id));
    assert!(!lease.callback_path.try_exists().unwrap());
    assert!(!lease.resource_path.try_exists().unwrap());
}

#[derive(Clone, Copy)]
pub(super) enum WorkerCase {
    Write,
    CancelledWrite,
    CancelledAdminSync,
    CancelledAdmittedAdminSync,
}

pub(super) fn hold_worker(state: &StorageMountLeaseState) -> Arc<WorkerTestGate> {
    park_worker_at(&state.mutation_test_gate)
}

fn park_worker_at(slot: &std::sync::Mutex<Option<Arc<WorkerTestGate>>>) -> Arc<WorkerTestGate> {
    let gate = Arc::new(WorkerTestGate {
        entered: tokio::sync::Semaphore::new(0),
        release: tokio::sync::Semaphore::new(0),
    });
    *slot.lock().unwrap() = Some(Arc::clone(&gate));
    gate
}

pub(super) fn start_worker(
    case: WorkerCase,
    kernel: Arc<Kernel>,
    state: Arc<StorageMountLeaseState>,
    caller: PrincipalId,
    token: String,
) -> tokio::task::JoinHandle<StorageFilesystemOutcomeV1> {
    tokio::spawn(async move {
        if matches!(
            case,
            WorkerCase::CancelledAdminSync | WorkerCase::CancelledAdmittedAdminSync
        ) {
            sync_lease(&kernel, &caller, true, state.issued.scope.id)
                .await
                .unwrap();
            return StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done);
        }
        dispatch_v1_operation(
            &state,
            &token,
            StorageFilesystemOperationV1::Write {
                path: "in-flight.bin".to_owned(),
                offset: 0,
                data: vec![0x36_u8; 64],
            },
        )
        .await
    })
}

async fn check_worker_drain(case: WorkerCase) {
    let admitted_sync = matches!(case, WorkerCase::CancelledAdmittedAdminSync);
    let sync = admitted_sync || matches!(case, WorkerCase::CancelledAdminSync);
    let temporary = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temporary.path().join(".astrid"));
    let kernel = Arc::new(crate::test_kernel_with_home(home).await);
    let caller = PrincipalId::default();
    let lease = issue_lease(
        &kernel,
        caller.clone(),
        true,
        StorageProviderViewV1::Admin,
        astrid_core::storage_filesystem::StorageFilesystemTargetV1::OwnerRoot,
        StorageProviderAccessV1::ReadWrite,
        "test-provider".to_owned(),
        temporary.path().join("mount"),
    )
    .await
    .unwrap();
    assert_eq!(
        callback(&lease, &lease.lease_token, create("in-flight.bin")).await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Done)
    );
    if !sync {
        assert_eq!(
            sync_lease(&kernel, &caller, true, lease.mount_id)
                .await
                .unwrap(),
            lease.mount_id,
        );
    }
    let state = Arc::clone(kernel.storage_mounts.get(&lease.mount_id).unwrap().value());
    let gate = if admitted_sync {
        park_worker_at(&state.effect_test_gate)
    } else {
        hold_worker(&state)
    };
    let mutation = start_worker(
        case,
        Arc::clone(&kernel),
        Arc::clone(&state),
        caller.clone(),
        lease.lease_token.clone(),
    );
    gate.entered.acquire().await.unwrap().forget();
    assert_eq!(
        state.in_flight_mutations.load(Ordering::Acquire),
        u64::from(!sync)
    );
    assert_eq!(state.dirty.load(Ordering::Acquire), sync);
    let waiter = match case {
        WorkerCase::Write => Some(mutation),
        WorkerCase::CancelledWrite
        | WorkerCase::CancelledAdminSync
        | WorkerCase::CancelledAdmittedAdminSync => {
            mutation.abort();
            assert!(mutation.await.unwrap_err().is_cancelled());
            None
        },
    };
    let revocation_kernel = Arc::clone(&kernel);
    let revocation_caller = caller.clone();
    let revocation = tokio::spawn(async move {
        revoke_lease(&revocation_kernel, &revocation_caller, true, lease.mount_id).await
    });
    while state.is_live() {
        tokio::task::yield_now().await;
    }
    assert!(!revocation.is_finished());
    assert!(kernel.storage_mount_mutations.try_lock().is_err());
    assert_eq!(
        state.in_flight_mutations.load(Ordering::Acquire),
        u64::from(!sync)
    );
    gate.release.add_permits(1);

    if let Some(waiter) = waiter {
        assert!(matches!(
            waiter.await.unwrap(),
            StorageFilesystemOutcomeV1::Failure(StorageFilesystemFailureV1 { code, .. })
                if code == "stale-lease"
        ));
    }
    assert_eq!(
        revocation.await.unwrap().unwrap().mount_id(),
        lease.mount_id
    );
    assert_eq!(state.in_flight_mutations.load(Ordering::Acquire), 0);
    // A worker already past admission must publish its successful bookkeeping
    // despite sealing. A worker sealed before admission must leave it dirty.
    assert_eq!(state.dirty.load(Ordering::Acquire), sync && !admitted_sync);
    assert!(!kernel.storage_mounts.contains_key(&lease.mount_id));
    assert!(!lease.callback_path.exists());
    let fenced =
        dispatch_v1_operation(&state, &lease.lease_token, create("after-revoke.txt")).await;
    assert!(matches!(
        fenced,
        StorageFilesystemOutcomeV1::Failure(StorageFilesystemFailureV1 { code, .. })
            if code == "stale-lease"
    ));
}
