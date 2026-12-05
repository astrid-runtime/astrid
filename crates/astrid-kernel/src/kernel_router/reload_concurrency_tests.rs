use super::*;
use astrid_core::profile::PrincipalProfile;

fn send(kernel: &crate::Kernel, principal: &PrincipalId, suffix: &str, request: KernelRequest) {
    let message = IpcMessage::new(
        Topic::kernel_request(suffix),
        IpcPayload::RawJson(serde_json::to_value(request).expect("serialize request")),
        kernel.session_id.0,
    )
    .with_principal(principal.to_string());
    let _ = kernel.event_bus.publish(astrid_events::AstridEvent::Ipc {
        metadata: astrid_events::EventMetadata::new("test"),
        message,
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_reload_does_not_block_management_status() {
    check_held_lifecycle_request(|id| KernelRequest::ReloadCapsule { id }, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_unload_and_remove_do_not_block_management_status() {
    check_held_lifecycle_request(|id| KernelRequest::UnloadCapsule { id }, false).await;
    check_held_lifecycle_request(
        |id| KernelRequest::RemoveCapsule {
            id,
            force: false,
            purge: false,
        },
        true,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_response_timeout_keeps_the_admitted_worker() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = crate::test_kernel_with_home_and_limits(
        astrid_core::dirs::AstridHome::from_path(dir.path()),
        astrid_capsule_types::CapsuleRuntimeLimits {
            restart_quiesce_timeout: std::time::Duration::from_millis(150),
            ..Default::default()
        },
    )
    .await;
    let principal = PrincipalId::new("timeout-operator").unwrap();
    kernel
        .principal_directory
        .register(
            principal.clone(),
            astrid_core::PrincipalUid::from_bytes([113; 32]),
        )
        .unwrap();
    PrincipalProfile {
        grants: vec!["self:capsule:remove".into()],
        ..Default::default()
    }
    .save_to_path(&PrincipalProfile::path_for(&kernel.astrid_home, &principal))
    .unwrap();
    kernel.profile_cache.invalidate(&principal);
    drop(spawn_kernel_router(Arc::clone(&kernel)));
    let id = astrid_capsule::capsule::CapsuleId::new("held-load-lock").unwrap();
    // Wait beyond view acquisition, with the task stuck before unregister.
    let load = kernel.capsule_load_lock.lock().await;
    let slots = kernel.lifecycle_request_slots.available_permits();
    let mut rx = kernel
        .event_bus
        .subscribe_topic(Topic::kernel_response("timed-out-unload").as_str());
    send(
        &kernel,
        &principal,
        "timed-out-unload",
        KernelRequest::UnloadCapsule { id: id.to_string() },
    );
    let result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let event = rx.recv().await.unwrap();
            if let astrid_events::AstridEvent::Ipc { message, .. } = &*event
                && let IpcPayload::RawJson(value) = &message.payload
            {
                let response = serde_json::from_value::<KernelResponse>(value.clone()).unwrap();
                if !matches!(response, KernelResponse::Working) {
                    break response;
                }
            }
        }
    })
    .await
    .unwrap();
    assert!(
        matches!(result, KernelResponse::Error(ref message) if message.contains("may still be running"))
    );
    assert_eq!(
        kernel.lifecycle_request_slots.available_permits(),
        slots - 1
    );
    drop(load);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while kernel.lifecycle_request_slots.available_permits() != slots {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the timed-out lifecycle worker must release capacity when done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detached_unload_rejects_a_rebound_caller() {
    let dir = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(dir.path());
    let kernel = crate::test_kernel_with_home(home).await;
    let caller = PrincipalId::new("rebound-operator").unwrap();
    let admitted = astrid_core::PrincipalUid::from_bytes([115; 32]);
    kernel
        .principal_directory
        .register(caller.clone(), admitted)
        .unwrap();
    PrincipalProfile {
        grants: vec!["self:capsule:remove".into(), "system:status".into()],
        ..Default::default()
    }
    .save_to_path(&PrincipalProfile::path_for(&kernel.astrid_home, &caller))
    .unwrap();
    kernel.profile_cache.invalidate(&caller);
    let identity = kernel.admin_write_lock.lock().await;
    let mut unload = kernel
        .event_bus
        .subscribe_topic(Topic::kernel_response("rebound-unload").as_str());
    let mut status = kernel
        .event_bus
        .subscribe_topic(Topic::kernel_response("rebound-barrier").as_str());
    drop(spawn_kernel_router(Arc::clone(&kernel)));

    send(
        &kernel,
        &caller,
        "rebound-unload",
        KernelRequest::UnloadCapsule {
            id: "held-owner".into(),
        },
    );
    send(
        &kernel,
        &caller,
        "rebound-barrier",
        KernelRequest::GetStatus,
    );
    assert!(matches!(
        terminal_response(&mut status).await,
        KernelResponse::Status(_)
    ));
    kernel
        .principal_directory
        .rename(
            admitted,
            &caller,
            PrincipalId::new("former-operator").unwrap(),
        )
        .unwrap();
    kernel
        .principal_directory
        .register(caller, astrid_core::PrincipalUid::from_bytes([116; 32]))
        .unwrap();
    drop(identity);
    assert!(matches!(
        terminal_response(&mut unload).await,
        KernelResponse::Error(message) if message.contains("principal binding changed")
    ));
}

async fn terminal_response(rx: &mut astrid_events::EventReceiver) -> KernelResponse {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let event = rx.recv().await.expect("lifecycle reply");
            if let astrid_events::AstridEvent::Ipc { message, .. } = &*event
                && let IpcPayload::RawJson(value) = &message.payload
            {
                let reply = serde_json::from_value(value.clone()).unwrap();
                if !matches!(reply, KernelResponse::Working) {
                    break reply;
                }
            }
        }
    })
    .await
    .expect("terminal lifecycle reply within five seconds")
}

async fn check_held_lifecycle_request(
    request: impl FnOnce(String) -> KernelRequest,
    expect_error: bool,
) {
    let dir = tempfile::tempdir().expect("home");
    let home = astrid_core::dirs::AstridHome::from_path(dir.path());
    let kernel = crate::test_kernel_with_home_and_limits(
        home,
        astrid_capsule_types::CapsuleRuntimeLimits {
            blocking_concurrency: 1,
            ..Default::default()
        },
    )
    .await;
    let principal = PrincipalId::new("reload-operator").expect("principal");
    kernel
        .principal_directory
        .register(
            principal.clone(),
            astrid_core::PrincipalUid::from_bytes([114; 32]),
        )
        .unwrap();
    PrincipalProfile {
        grants: vec![
            "self:capsule:reload".into(),
            "self:capsule:remove".into(),
            "system:status".into(),
        ],
        ..Default::default()
    }
    .save_to_path(&PrincipalProfile::path_for(&kernel.astrid_home, &principal))
    .expect("seed management grants");
    kernel.profile_cache.invalidate(&principal);
    drop(spawn_kernel_router(Arc::clone(&kernel)));

    let id = astrid_capsule::capsule::CapsuleId::new("held-reload").unwrap();
    let view_guard = kernel.lock_capsule_view(&principal, &id).await;
    let mut reload_rx = kernel
        .event_bus
        .subscribe_topic(Topic::kernel_response("held-reload").as_str());
    let mut status_rx = kernel
        .event_bus
        .subscribe_topic(Topic::kernel_response("during-reload").as_str());
    let mut busy_rx = kernel
        .event_bus
        .subscribe_topic(Topic::kernel_response("busy-reload").as_str());
    send(&kernel, &principal, "held-reload", request(id.to_string()));
    send(
        &kernel,
        &principal,
        "busy-reload",
        KernelRequest::ReloadCapsule { id: id.to_string() },
    );
    send(
        &kernel,
        &principal,
        "during-reload",
        KernelRequest::GetStatus,
    );

    let status = astrid_runtime::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let event = status_rx.recv().await.expect("status response");
            if let astrid_events::AstridEvent::Ipc { message, .. } = &*event
                && let IpcPayload::RawJson(value) = &message.payload
            {
                break serde_json::from_value::<KernelResponse>(value.clone()).unwrap();
            }
        }
    })
    .await
    .expect("status must respond while lifecycle work awaits its view lock");
    assert!(matches!(status, KernelResponse::Status(_)), "{status:?}");
    let busy = astrid_runtime::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let event = busy_rx.recv().await.expect("busy response");
            if let astrid_events::AstridEvent::Ipc { message, .. } = &*event
                && let IpcPayload::RawJson(value) = &message.payload
            {
                break serde_json::from_value::<KernelResponse>(value.clone()).unwrap();
            }
        }
    })
    .await
    .expect("a saturated lifecycle budget must answer promptly");
    assert!(matches!(
        busy,
        KernelResponse::Error(message) if message.contains("lifecycle queue is busy")
    ));
    let audit = kernel
        .audit_log
        .get_session_entries(&kernel.session_id)
        .await
        .expect("read lifecycle audit rows");
    assert_eq!(
        audit
            .iter()
            .filter(|entry| {
                entry.principal.as_ref() == Some(&principal)
                    && matches!(
                        &entry.action,
                        AuditAction::AdminRequest { method, .. } if method == "ReloadCapsule"
                    )
                    && matches!(
                        &entry.outcome,
                        AuditOutcome::Failure { error } if error.contains("lifecycle queue is busy")
                    )
            })
            .count(),
        1,
        "the busy lifecycle response must have one failure audit entry"
    );
    drop(view_guard);

    let reload = astrid_runtime::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let event = reload_rx.recv().await.expect("reload response");
            if let astrid_events::AstridEvent::Ipc { message, .. } = &*event
                && let IpcPayload::RawJson(value) = &message.payload
            {
                let response: KernelResponse = serde_json::from_value(value.clone()).unwrap();
                if !matches!(response, KernelResponse::Working) {
                    break response;
                }
            }
        }
    })
    .await
    .expect("the lifecycle request must answer after its view lock is released");
    if expect_error {
        assert!(matches!(reload, KernelResponse::Error(_)), "{reload:?}");
    } else {
        assert!(
            matches!(reload, KernelResponse::Success(value) if value["status"] == "not_loaded")
        );
    }
}
