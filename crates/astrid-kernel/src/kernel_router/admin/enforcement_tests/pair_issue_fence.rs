use super::*;

#[tokio::test]
async fn queued_pair_issue_denies_a_caller_whose_retirement_began_while_waiting() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("queued_pair_retiring");
    kernel
        .identity_store
        .create_principal(caller.clone(), [0x52; 32])
        .await
        .expect("seed durable identity");
    assert!(
        kernel.principal_directory.uid_for(&caller).is_ok(),
        "caller must have a durable uid"
    );
    seed_profile(
        &kernel,
        &caller,
        &PrincipalProfile {
            grants: vec!["self:auth:pair".into()],
            enabled: true,
            ..Default::default()
        },
    );

    let guard = kernel.admin_write_lock.lock().await;
    let request = AdminRequestKind::PairDeviceIssue {
        expires_secs: Some(300),
        label: None,
        scope: astrid_events::kernel_api::PairScopeArg::Explicit {
            allow: vec!["self:auth:pair".into()],
            deny: vec![],
        },
    };
    let mut responses = kernel
        .event_bus
        .subscribe_topic(Topic::admin_response("auth.pair.issue").as_str());
    let mut queued = Box::pin(super::super::handle_admin_request(
        &kernel,
        Topic::from_raw("astrid.v1.admin.auth.pair.issue"),
        crate::kernel_router::ManagementCaller {
            principal: caller.clone(),
            expected_uid: None,
            install_transport: crate::kernel_router::InstallTransport::Other,
            request_owner: None,
        },
        astrid_events::ipc::DeviceStamp::default(),
        request.into(),
    ));
    tokio::select! {
        biased;
        () = &mut queued => panic!("pair issue finished under another writer"),
        () = std::future::ready(()) => {}
    }
    kernel
        .capabilities
        .begin_principal_retirement(caller.clone())
        .await;
    drop(guard);
    queued.await;

    let response = astrid_runtime::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let event = responses.recv().await.expect("response event");
            if let astrid_events::AstridEvent::Ipc { message, .. } = &*event
                && let IpcPayload::RawJson(value) = &message.payload
            {
                return value.clone();
            }
        }
    })
    .await
    .expect("admin response within 2s");
    assert_eq!(response["status"], "Error", "{response}");
    let data = response["data"].as_str().unwrap_or_default();
    assert!(
        data.contains("permission denied for principal queued_pair_retiring")
            && data.contains("agent is retiring"),
        "{response}"
    );
    assert_pair_issue_audit(&kernel, "self:auth:pair", PairIssueAuditExpectation::Denied).await;
    let store = crate::pair_token::DurablePairTokenStore::new(
        kernel.principal_store.as_ref().unwrap().kv(),
    )
    .unwrap();
    assert_eq!(store.list().await.unwrap().len(), 0);
}
