use super::*;

#[tokio::test]
async fn pair_redeem_mints_the_registration_returned_by_the_kernel() {
    use astrid_core::kernel_api::{
        AdminKernelResponse, AdminRequestKind, AdminResponseBody, PairTokenRedeemed,
    };
    use astrid_events::{
        AstridEvent, EventBus, EventMetadata,
        ipc::{IpcMessage, IpcPayload},
    };
    use astrid_uplink::{request_topic, response_topic};

    let mut state = fresh_state_with_distro(None);
    let (bus, kernel_replies) = EventBus::new_kernel();
    let bus = Arc::new(bus);
    let kernel = uuid::Uuid::new_v4();
    let config = Arc::get_mut(&mut state).unwrap();
    config.session_id = Some(SessionId(kernel));
    config.event_bus = Some(bus.clone());
    let principal = PrincipalId::new("registered").unwrap();
    let uid = astrid_core::PrincipalUid::from_bytes([8; 32]);
    let directory = astrid_storage::PrincipalDirectory::default();
    directory.register(principal.clone(), uid).unwrap();
    config.principal_directory = Some(directory);
    let registration = uuid::Uuid::new_v4().to_string().parse().unwrap();
    let kind = AdminRequestKind::PairDeviceRedeem {
        token: "token".into(),
        public_key: "pubkey".into(),
    };
    let mut requests = bus.subscribe_topic(request_topic(&kind).as_str());
    let reply = PairTokenRedeemed {
        principal: principal.clone(),
        principal_uid: Some(uid),
        public_key_fingerprint: "fingerprint".into(),
        key_id: "0123456789abcdef".into(),
        registration_id: Some(registration),
    };
    let kernel_task = tokio::spawn(async move {
        let event = requests.recv().await.unwrap();
        let AstridEvent::Ipc { message, .. } = &*event else {
            panic!("expected kernel request")
        };
        let IpcPayload::RawJson(body) = &message.payload else {
            panic!("expected admin request")
        };
        let response = AdminKernelResponse::for_request(
            Some(body["request_id"].as_str().unwrap().to_owned()),
            AdminResponseBody::PairTokenRedeemed(Box::new(reply)),
        );
        let _ = kernel_replies.publish(
            &bus,
            AstridEvent::Ipc {
                metadata: EventMetadata::new("test::kernel"),
                message: IpcMessage::new(
                    response_topic(&kind),
                    IpcPayload::RawJson(serde_json::to_value(response).unwrap()),
                    kernel,
                ),
            },
        );
    });
    let req = Request::post("/api/auth/pair-device/redeem")
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            4000,
        ))))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"token":"token","public_key":"pubkey"}"#))
        .unwrap();
    let resp = routes::build(state.clone()).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    kernel_task.await.unwrap();
    let body = to_bytes(resp.into_body(), 4096).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let caller = verify_bearer(&state, json["session_token"].as_str().unwrap()).unwrap();
    assert_eq!(caller.registration_id, Some(registration));
    assert_eq!(caller.principal_uid, Some(uid));
    assert_eq!(caller.principal, principal);
    assert_eq!(caller.device_key_id.as_deref(), Some("0123456789abcdef"));
}

#[tokio::test]
async fn prompt_publishes_the_verified_bearer_identity() {
    let mut state = fresh_state_with_distro(None);
    let bus = Arc::new(astrid_events::EventBus::new());
    Arc::get_mut(&mut state).unwrap().event_bus = Some(bus.clone());
    let mut prompts = bus.subscribe_topic(astrid_events::ipc::Topic::user_prompt().as_str());
    let principal = PrincipalId::new("prompt-owner").unwrap();
    let bearer = mint_bearer_scoped(&state.signing.signer, &principal, "0123456789abcdef", 600);
    let caller = verify_bearer(&state, &bearer).unwrap();
    let response = routes::build(state)
        .oneshot(
            Request::post("/api/agent/prompt")
                .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"text":"hello"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let event = tokio::time::timeout(std::time::Duration::from_secs(2), prompts.recv())
        .await
        .unwrap()
        .unwrap();
    let astrid_events::AstridEvent::Ipc { message, .. } = &*event else {
        panic!("expected prompt")
    };
    assert_eq!(message.principal.as_deref(), Some(principal.as_str()));
    assert_eq!(message.device_key_id, caller.device_key_id);
    assert_eq!(message.request_owner, Some(caller.request_owner));
    assert_eq!(
        message.origin,
        astrid_events::ipc::MessageOrigin::RemoteGateway
    );
}

#[derive(Clone, Copy)]
enum SelfRevocationFence {
    Standalone,
    Shared(Option<(&'static str, u64)>),
}

#[derive(Clone, Copy)]
enum SelfRetirementEvidence {
    Matching,
    Legacy,
    OtherGeneration,
    Missing,
}

#[tokio::test]
async fn self_revocation_requires_the_original_generation_in_the_reply() {
    use SelfRetirementEvidence::{Legacy, Missing, OtherGeneration};
    for (evidence, expected) in [
        (OtherGeneration, StatusCode::UNAUTHORIZED),
        (Missing, StatusCode::UNAUTHORIZED),
        (Legacy, StatusCode::NO_CONTENT),
    ] {
        check_self_revocation(
            SelfRevocationFence::Standalone,
            true,
            true,
            evidence,
            expected,
            true,
        )
        .await;
    }
}

#[tokio::test]
async fn only_confirmed_self_revocation_returns_an_empty_acknowledgement() {
    use SelfRevocationFence::{Shared, Standalone};

    for (fence, retired_calling_device, returned_key_matches, expected, bearer_revoked) in [
        (Standalone, true, true, StatusCode::NO_CONTENT, true),
        (Standalone, false, true, StatusCode::UNAUTHORIZED, true),
        (
            Standalone,
            true,
            false,
            StatusCode::INTERNAL_SERVER_ERROR,
            false,
        ),
        (
            Shared(Some(("registered", u64::MAX))),
            true,
            true,
            StatusCode::NO_CONTENT,
            true,
        ),
        (
            Shared(Some(("peer", u64::MAX))),
            true,
            true,
            StatusCode::INTERNAL_SERVER_ERROR,
            false,
        ),
        (
            Shared(Some(("registered", 0))),
            true,
            true,
            StatusCode::INTERNAL_SERVER_ERROR,
            false,
        ),
        (
            Shared(None),
            true,
            true,
            StatusCode::INTERNAL_SERVER_ERROR,
            false,
        ),
    ] {
        check_self_revocation(
            fence,
            retired_calling_device,
            returned_key_matches,
            SelfRetirementEvidence::Matching,
            expected,
            bearer_revoked,
        )
        .await;
    }
}

async fn check_self_revocation(
    fence: SelfRevocationFence,
    retired_calling_device: bool,
    returned_key_matches: bool,
    evidence: SelfRetirementEvidence,
    expected: StatusCode,
    bearer_revoked: bool,
) {
    use SelfRevocationFence::Shared;
    use astrid_core::kernel_api::AdminRequestKind;
    use astrid_events::{
        AstridEvent, EventBus, EventMetadata,
        ipc::{IpcMessage, IpcPayload},
    };
    use astrid_uplink::{request_topic, response_topic};

    let mut state = fresh_state_with_distro(None);
    let (bus, kernel_replies) = EventBus::new_kernel();
    let bus = Arc::new(bus);
    let kernel = uuid::Uuid::new_v4();
    let config = Arc::get_mut(&mut state).unwrap();
    config.session_id = Some(SessionId(kernel));
    config.event_bus = Some(bus.clone());
    config.kernel_device_fences = matches!(fence, Shared(_));
    let live_fences = Arc::clone(&config.revoked_key_ids);
    let principal = PrincipalId::new("registered").unwrap();
    let key = "0123456789abcdef";
    let registration = (!matches!(evidence, SelfRetirementEvidence::Legacy))
        .then(|| uuid::Uuid::new_v4().to_string().parse().unwrap());
    let retired_principal = principal.clone();
    let bearer = astrid_gateway::auth::mint_device_bearer(
        &state.signing.signer,
        &principal,
        key,
        registration,
        600,
    );
    let kind = AdminRequestKind::PairDeviceRevoke {
        principal: principal.clone(),
        key_id: key.to_owned(),
    };
    let mut requests = bus.subscribe_topic(request_topic(&kind).as_str());
    let kernel_task = tokio::spawn(async move {
        let event = requests.recv().await.unwrap();
        let AstridEvent::Ipc { message, .. } = &*event else {
            panic!("expected kernel request")
        };
        let IpcPayload::RawJson(body) = &message.payload else {
            panic!("expected admin request")
        };
        assert_eq!(message.device_registration_id, registration.map(Into::into));
        if let Shared(Some((owner, epoch))) = fence {
            let owner = PrincipalId::new(owner).unwrap();
            let key = astrid_core::profile::DeviceKeyId::new(key).unwrap();
            astrid_storage::gateway_fences::publish_owned_device(&live_fences, &owner, &key, epoch)
                .unwrap();
        }
        let returned_key = if returned_key_matches {
            key
        } else {
            "fedcba9876543210"
        };
        let wire = self_retirement_wire(
            body["request_id"].as_str().unwrap(),
            returned_key,
            retired_calling_device,
            evidence,
            retired_principal,
            registration,
        );
        let _ = kernel_replies.publish(
            &bus,
            AstridEvent::Ipc {
                metadata: EventMetadata::new("test::kernel"),
                message: IpcMessage::new(response_topic(&kind), IpcPayload::RawJson(wire), kernel),
            },
        );
    });
    let request = Request::delete(format!("/api/sys/principals/{principal}/devices/{key}"))
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::empty())
        .unwrap();
    let response = routes::build(Arc::clone(&state))
        .oneshot(request)
        .await
        .unwrap();
    kernel_task.await.unwrap();
    assert_eq!(verify_bearer(&state, &bearer).is_err(), bearer_revoked);
    assert_eq!(response.status(), expected);
    if expected == StatusCode::NO_CONTENT {
        assert!(
            to_bytes(response.into_body(), 1024)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

fn self_retirement_wire(
    request_id: &str,
    returned_key: &str,
    retired_calling_device: bool,
    evidence: SelfRetirementEvidence,
    retired_principal: PrincipalId,
    registration: Option<astrid_core::profile::DeviceRegistrationId>,
) -> serde_json::Value {
    use astrid_core::kernel_api::{
        AdminKernelResponse, AdminResponseBody, AdminRetirementReply, SelfDeviceRetirement,
    };
    let response = AdminKernelResponse::for_request(
        Some(request_id.to_owned()),
        AdminResponseBody::PairDeviceRevoked {
            key_id: returned_key.to_owned(),
            retired_calling_device,
        },
    );
    let registration_id = match evidence {
        SelfRetirementEvidence::OtherGeneration => {
            Some(uuid::Uuid::new_v4().to_string().parse().unwrap())
        },
        _ => registration,
    };
    let self_retirement = (retired_calling_device
        && !matches!(evidence, SelfRetirementEvidence::Missing))
    .then_some(SelfDeviceRetirement {
        principal: retired_principal,
        principal_uid: astrid_core::PrincipalUid::from_bytes([1; 32]),
        registration_id,
    });
    let wire = serde_json::to_value(AdminRetirementReply {
        response,
        self_retirement,
    })
    .unwrap();
    let compatible: AdminKernelResponse = serde_json::from_value(wire.clone()).unwrap();
    assert!(
        matches!(compatible.body, AdminResponseBody::PairDeviceRevoked { key_id, .. } if key_id == returned_key)
    );
    assert_eq!(
        wire["data"]
            .get("retired_calling_device")
            .and_then(serde_json::Value::as_bool),
        retired_calling_device.then_some(true)
    );
    wire
}
