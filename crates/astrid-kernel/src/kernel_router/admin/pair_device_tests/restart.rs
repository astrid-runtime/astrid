use super::{AdminRequestKind, AdminResponseBody, AstridHome, full_device, handlers, pid, seed};

const CHILD_HOME: &str = "ASTRID_DEVICE_REVOCATION_TEST_HOME";
const ACKNOWLEDGED_EXIT: i32 = 75;
const REMOVED_GENERATION: uuid::Uuid = uuid::Uuid::from_u128(1);
const SURVIVING_GENERATION: uuid::Uuid = uuid::Uuid::from_u128(2);

#[tokio::test]
#[ignore = "subprocess for the paired-device restart test"]
async fn exit_after_revocation_acknowledgement() {
    let home = AstridHome::from_path(std::env::var_os(CHILD_HOME).expect("isolated test home"));
    let kernel = crate::test_kernel_with_home(home).await;
    let owner = pid("device_owner");
    let mut device = full_device('a');
    device.registration_id = Some(REMOVED_GENERATION.to_string().parse().unwrap());
    let mut sibling = full_device('b');
    sibling.registration_id = Some(SURVIVING_GENERATION.to_string().parse().unwrap());
    let removed = device.key_id.clone();
    seed(&kernel, &pid("other_owner"), &[], vec![device.clone()]);
    seed(&kernel, &owner, &["self:*"], vec![device, sibling]);
    assert!(kernel.native_input_device_is_live(&owner, &removed));
    assert!(crate::native_input::native_input_registration_is_live(
        &kernel.profile_cache,
        &owner,
        &removed,
        Some(REMOVED_GENERATION)
    ));
    let response = handlers::dispatch(
        &kernel,
        &owner,
        AdminRequestKind::PairDeviceRevoke {
            principal: owner.clone(),
            key_id: removed.clone(),
        },
    )
    .await;
    assert!(
        matches!(response, AdminResponseBody::PairDeviceRevoked { key_id, .. } if key_id == removed)
    );
    // Skip daemon shutdown and all Rust destructors after the acknowledgement.
    std::process::exit(ACKNOWLEDGED_EXIT);
}

#[tokio::test]
async fn acknowledged_device_removal_survives_process_exit_and_kernel_reopen() {
    let home = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "kernel_router::admin::pair_device_tests::restart::exit_after_revocation_acknowledgement", "--ignored", "--nocapture"])
        .env(CHILD_HOME, home.path()).output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(ACKNOWLEDGED_EXIT),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let kernel = crate::test_kernel_with_home(AstridHome::from_path(home.path())).await;
    let owner = pid("device_owner");
    assert!(!kernel.native_input_device_is_live(&owner, &full_device('a').key_id));
    assert!(kernel.native_input_device_is_live(&owner, &full_device('b').key_id));
    let removed = full_device('a').key_id;
    let sibling = full_device('b').key_id;
    for generation in [None, Some(REMOVED_GENERATION), Some(SURVIVING_GENERATION)] {
        assert!(!crate::native_input::native_input_registration_is_live(
            &kernel.profile_cache,
            &owner,
            &removed,
            generation,
        ));
        assert_eq!(
            crate::native_input::native_input_registration_is_live(
                &kernel.profile_cache,
                &owner,
                &sibling,
                generation,
            ),
            generation == Some(SURVIVING_GENERATION)
        );
    }
    assert!(crate::native_input::native_input_registration_is_live(
        &kernel.profile_cache,
        &pid("other_owner"),
        &removed,
        Some(REMOVED_GENERATION),
    ));

    // Keep the surviving registration intact while changing only the persisted
    // policy. Each decision must use the flags from its own cold profile read.
    let home = AstridHome::from_path(home.path());
    let mut profile = super::PrincipalProfile::load_required(&home, &owner).unwrap();
    for (enabled, keypair) in [(false, true), (true, false), (false, false), (true, true)] {
        profile.enabled = enabled;
        profile
            .auth
            .methods
            .retain(|method| *method != super::AuthMethod::Keypair);
        if keypair {
            profile.auth.methods.push(super::AuthMethod::Keypair);
        }
        profile.save(&home, &owner).unwrap();
        let cache = astrid_capsule::profile_cache::PrincipalProfileCache::with_home(home.clone());
        let reopened = cache.resolve(&owner).unwrap();
        assert_eq!(reopened.auth.public_keys.len(), 1);
        assert_eq!(reopened.auth.public_keys[0].key_id, sibling);
        assert_eq!(
            crate::native_input::native_input_registration_is_live(
                &cache,
                &owner,
                &sibling,
                Some(SURVIVING_GENERATION),
            ),
            enabled && keypair,
        );
    }
}
