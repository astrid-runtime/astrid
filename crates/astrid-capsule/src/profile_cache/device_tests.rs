use super::*;

#[test]
fn public_pair_excludes_group_replacement_after_profile_unlock() {
    for warm in [false, true] {
        let (_dir, cache) = provisioned_fixture();
        let cache = Arc::new(cache);
        let alice = principal("alice");
        if warm {
            cache.resolve(&alice).unwrap();
        }
        let previous = Arc::new(astrid_core::GroupConfig::builtin_only());
        let groups = Arc::new(arc_swap::ArcSwap::from(Arc::clone(&previous)));
        AFTER_SNAPSHOT_UNLOCK.set(Some(Box::new({
            let cache = Arc::clone(&cache);
            let groups = Arc::clone(&groups);
            let alice = alice.clone();
            move || {
                let replacement = PrincipalProfile {
                    enabled: false,
                    ..PrincipalProfile::default()
                };
                replacement
                    .save_to_path(&cache.astrid_home.profile_path(&alice))
                    .unwrap();
                cache.invalidate(&alice);
                groups.store(Arc::new(astrid_core::GroupConfig::builtin_only()));
            }
        })));
        let (profile, sampled) = cache.resolve_with_groups(&alice, &groups).unwrap();
        assert!(Arc::ptr_eq(&previous, &sampled));
        assert!(!Arc::ptr_eq(&groups.load_full(), &sampled));
        assert!(profile.enabled);
        assert!(!cache.resolve(&alice).unwrap().enabled);
    }
}

#[test]
fn remove_paired_device_reports_a_missing_principal_and_drops_the_cache() {
    let (_dir, cache) = fixture();
    let alice = principal("alice");
    let key = DeviceKeyId::new("a".repeat(16)).unwrap();
    PrincipalProfile::default()
        .save(&cache.astrid_home, &alice)
        .unwrap();
    cache.resolve(&alice).unwrap();
    fs::remove_file(cache.astrid_home.profile_path(&alice)).unwrap();

    assert!(matches!(
        cache.remove_paired_device(&alice, &key).unwrap(),
        DeviceRemoval::PrincipalMissing
    ));
    assert!(cache.resolve(&alice).is_err());
}

#[test]
fn remove_paired_device_reports_a_missing_device_and_reloads_disk() {
    use astrid_core::profile::{AuthMethod, DeviceKey, DeviceScope};

    let (_dir, cache) = fixture();
    let alice = principal("alice");
    let device = DeviceKey::new("b".repeat(64), DeviceScope::Full, None, 0);
    let key = DeviceKeyId::new(device.key_id.clone()).unwrap();
    let absent = DeviceKeyId::new("c".repeat(16)).unwrap();
    let mut profile = PrincipalProfile::default();
    profile.auth.methods.push(AuthMethod::Keypair);
    profile.auth.public_keys.push(device);
    profile.save(&cache.astrid_home, &alice).unwrap();
    assert_eq!(cache.resolve(&alice).unwrap().auth.public_keys.len(), 1);

    let replaced = PrincipalProfile::default();
    replaced
        .save_to_path(&cache.astrid_home.profile_path(&alice))
        .unwrap();
    assert!(matches!(
        cache.remove_paired_device(&alice, &key).unwrap(),
        DeviceRemoval::DeviceMissing
    ));
    assert!(cache.resolve(&alice).unwrap().auth.public_keys.is_empty());
    assert!(matches!(
        cache.remove_paired_device(&alice, &absent).unwrap(),
        DeviceRemoval::DeviceMissing
    ));
}
