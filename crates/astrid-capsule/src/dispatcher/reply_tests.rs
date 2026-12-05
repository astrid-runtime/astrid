use super::*;

#[test]
fn only_one_live_native_broker_generation_receives_reply_authority() {
    let request_topic = "astrid.v1.request.mcp.tool.call";
    let (broker, _) = MockCapsule::new("broker", request_topic);
    let gate = broker.delivery_gate.clone();
    let runtime = RuntimeId::for_test(broker.id().clone(), 7);
    let source =
        crate::registry::capsule_source_uuid(runtime.key().capsule_id(), runtime.key().artifact());
    let mut matches: InterceptorMatches = vec![(runtime, Arc::new(broker), "handle".into(), 100)];
    let owner = astrid_events::ipc::RequestOwnerId::generate();
    let request = astrid_events::ipc::IpcMessage::new(
        Topic::from_raw(request_topic),
        IpcPayload::RawJson(serde_json::json!({"req_id":"1234567890abcdef1234567890abcdef"})),
        uuid::Uuid::nil(),
    )
    .with_principal("alice")
    .with_request_owner(owner);
    let reply_topic = Topic::kernel_response("1234567890abcdef1234567890abcdef");

    let ticket = reply::select_matches(&mut matches, Some(&request))
        .expect("selection")
        .expect("sole broker selected");
    assert!(ticket.authorizes(&reply_topic, "alice", Some(owner), source, Some(7)));
    assert!(!ticket.authorizes(&reply_topic, "alice", Some(owner), source, Some(8)));
    assert!(!ticket.authorizes(
        &Topic::kernel_response("other"),
        "alice",
        Some(owner),
        source,
        Some(7),
    ));
    let mut same_runtime = vec![matches[0].clone(), matches[0].clone()];
    assert!(
        reply::select_matches(&mut same_runtime, Some(&request))
            .expect("one broker may register multiple interceptors")
            .is_some()
    );
    assert_eq!(same_runtime.len(), 2, "retain the full interceptor chain");
    let mut selected_request = request.clone();
    selected_request.payload = IpcPayload::RawJson(serde_json::json!({
        "req_id": "1234567890abcdef1234567890abcdef",
        "broker": "broker"
    }));
    assert!(
        reply::select_matches(&mut same_runtime, Some(&selected_request))
            .expect("explicit selection also retains one broker's full chain")
            .is_some()
    );
    let mut distinct_runtimes = same_runtime.clone();
    distinct_runtimes[1].0 = RuntimeId::for_test(matches[0].1.id().clone(), 8);
    assert_eq!(
        reply::select_matches(&mut distinct_runtimes, Some(&selected_request)).unwrap_err(),
        "multiple MCP brokers match; select one broker"
    );
    let mut forged_request = request.clone();
    forged_request.source_id = uuid::Uuid::new_v4();
    assert_eq!(
        reply::select_matches(&mut matches, Some(&forged_request)).unwrap_err(),
        "MCP request source is not host ingress"
    );
    gate.retire();
    assert!(!ticket.is_live());
}

#[tokio::test]
async fn reserved_dispatch_selects_one_broker_and_fails_ambiguous_requests() {
    let topic = "astrid.v1.request.mcp.tool.call";
    let (mut first, _) = MockCapsule::new("first-broker", topic);
    let first_log = Arc::new(Mutex::new(Vec::new()));
    first.reply_ticket_log = Some(Arc::clone(&first_log));
    let (mut second, _) = MockCapsule::new("second-broker", topic);
    let second_log = Arc::new(Mutex::new(Vec::new()));
    second.reply_ticket_log = Some(Arc::clone(&second_log));
    let mut registry = CapsuleRegistry::new();
    register_system_test_capsule(&mut registry, Box::new(first));
    register_system_test_capsule(&mut registry, Box::new(second));
    let registry = Arc::new(RwLock::new(registry));
    let bus = Arc::new(EventBus::with_capacity(64));
    let dispatcher = EventDispatcher::new(Arc::clone(&registry), Arc::clone(&bus));
    let task = tokio::spawn(dispatcher.run());
    tokio::task::yield_now().await;

    let owner = astrid_events::ipc::RequestOwnerId::generate();
    let principal = astrid_core::PrincipalId::default().to_string();
    let mut replies = bus.subscribe();
    for (request_id, broker) in [
        ("1234567890abcdef1234567890abcdef", Some("first-broker")),
        ("2234567890abcdef1234567890abcdef", None),
    ] {
        let mut payload = serde_json::json!({"req_id":request_id});
        if let Some(broker) = broker {
            payload["broker"] = serde_json::Value::String(broker.to_owned());
        }
        let message = astrid_events::ipc::IpcMessage::new(
            Topic::from_raw(topic),
            IpcPayload::RawJson(payload),
            uuid::Uuid::nil(),
        )
        .with_principal(&principal)
        .with_request_owner(owner)
        .with_origin(astrid_events::ipc::MessageOrigin::LocalSocket);
        bus.reserve_publication(AstridEvent::Ipc {
            metadata: astrid_events::EventMetadata::new("native_local"),
            message,
        })
        .await
        .expect("reserve dispatch")
        .publish()
        .expect("commit dispatch");
        if broker.is_none() {
            let failure_topic = astrid_events::ipc::request_failure::failure_topic(request_id);
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    let event = replies.recv().await.expect("bus event");
                    let AstridEvent::Ipc { message, .. } = event.as_ref() else {
                        continue;
                    };
                    if message.topic == failure_topic {
                        assert_eq!(message.request_owner, Some(owner));
                        break;
                    }
                }
            })
            .await
            .expect("inadmissible request fails promptly");
        }
    }
    let guest_request = astrid_events::ipc::IpcMessage::new(
        Topic::from_raw(topic),
        IpcPayload::RawJson(serde_json::json!({
            "req_id": "3234567890abcdef1234567890abcdef",
            "broker": "first-broker"
        })),
        uuid::Uuid::new_v4(),
    )
    .with_principal(&principal)
    .with_request_owner(owner);
    assert!(
        bus.reserve_publication(AstridEvent::Ipc {
            metadata: astrid_events::EventMetadata::new("guest_proxy"),
            message: guest_request,
        })
        .await
        .is_err(),
        "guest-origin MCP request must fail before broker dispatch"
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        while first_log.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("selected broker invoked");
    assert_eq!(*first_log.lock().unwrap(), vec![true]);
    assert!(second_log.lock().unwrap().is_empty());
    task.abort();
}
