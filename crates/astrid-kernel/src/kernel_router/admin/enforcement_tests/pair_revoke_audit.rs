use astrid_core::profile::{AuthMethod, DeviceKey, DeviceScope};

use super::*;

#[tokio::test]
async fn pair_revocation_broadcast_matches_the_handler_outcome() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("revoke_audit_agent");
    kernel
        .principal_directory
        .register(
            caller.clone(),
            astrid_core::PrincipalUid::from_bytes([0x4b; 32]),
        )
        .expect("register the revocation target");
    let device = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
    let registered_key = device.key_id.clone();
    let missing_key = DeviceKey::new("b".repeat(64), DeviceScope::Full, None, 0).key_id;
    let mut profile = PrincipalProfile {
        grants: vec!["self:auth:pair".into()],
        enabled: true,
        ..Default::default()
    };
    profile.auth.methods.push(AuthMethod::Keypair);
    profile.auth.public_keys.push(device);
    seed_profile(&kernel, &caller, &profile);
    let mut events = kernel
        .event_bus
        .subscribe_topic(Topic::audit_entry().as_str());

    for (key, status, outcome) in [
        (missing_key, "Error", "failure"),
        (registered_key, "PairDeviceRevoked", "success"),
    ] {
        let response = send_admin(
            &kernel,
            &caller,
            "auth.pair.revoke",
            AdminRequestKind::PairDeviceRevoke {
                principal: caller.clone(),
                key_id: key.clone(),
            }
            .into(),
        )
        .await;
        assert_eq!(response["status"], status, "{response}");
        let event = astrid_runtime::time::timeout(std::time::Duration::from_secs(2), events.recv())
            .await
            .expect("revocation audit event")
            .expect("audit subscription remains open");
        let astrid_events::AstridEvent::Ipc { message, .. } = &*event else {
            panic!("expected a revocation audit IPC event");
        };
        let IpcPayload::RawJson(audit) = &message.payload else {
            panic!("expected a JSON audit payload");
        };
        assert_eq!(audit["method"], "admin.auth.pair.revoke");
        assert_eq!(audit["params"]["params"]["key_id"], key);
        assert_eq!(audit["outcome"], outcome, "{audit}");
    }
}
