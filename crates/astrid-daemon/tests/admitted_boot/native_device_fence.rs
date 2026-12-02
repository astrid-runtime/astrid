use super::{AstridHome, failed_boot, launch, stop};
use std::sync::Arc;

#[test]
fn malformed_native_device_marker_blocks_fresh_daemon_readiness() {
    let root = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(root.path().join("home"));
    let workspace = root.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let mut daemon = launch(&home, &workspace, &root.path().join("seed.log"), false);
    stop(&home, &mut daemon);

    let owner = astrid_core::PrincipalUid::from_bytes([1; 32]);
    let key = format!("{owner}/aaaaaaaaaaaaaaaa/legacy");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let change_marker = |bytes: Vec<u8>| {
        runtime.block_on(async {
            let store = open_store(&home).await;
            store
                .kv()
                .set("system:native:retired-devices", &key, bytes)
                .await
                .unwrap();
        });
    };
    change_marker(vec![0]);
    failed_boot(
        &home,
        &workspace,
        &root.path().join("invalid.log"),
        false,
        "invalid native device retirement row",
    );
    change_marker(vec![1]);
    let mut recovered = launch(&home, &workspace, &root.path().join("recovered.log"), false);
    stop(&home, &mut recovered);
}

async fn open_store(home: &AstridHome) -> astrid_storage::principal_state::RuntimePrincipalStore {
    astrid_storage::open_runtime_principal_store(
        home,
        Arc::new(|_: &astrid_storage::StateOwner| Ok(None)),
    )
    .await
    .unwrap()
}

fn save_device_profile(
    home: &AstridHome,
    principal: &astrid_core::PrincipalId,
    key: &astrid_crypto::KeyPair,
) -> astrid_core::profile::DeviceKey {
    use astrid_core::profile::{AuthMethod, DeviceKey, DeviceScope};
    let mut profile = astrid_core::PrincipalProfile {
        enabled: true,
        ..Default::default()
    };
    let device = DeviceKey::new(key.export_public_key().to_hex(), DeviceScope::Full, None, 0);
    profile.auth.methods.push(AuthMethod::Keypair);
    profile.auth.public_keys.push(device.clone());
    profile.save(home, principal).unwrap();
    device
}

async fn signed_handshake(
    home: &AstridHome,
    principal: &astrid_core::PrincipalId,
) -> anyhow::Result<bool> {
    let mut socket = astrid_core::local_transport::connect(&home.socket_path()).await?;
    astrid_uplink::socket_client::perform_handshake_for_test(&mut socket, principal, home).await
}

#[test]
fn restored_native_marker_denies_old_signed_registration_and_allows_new_generation() {
    use astrid_storage::{IdentityStore, KvIdentityStore, ScopedKvStore};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let root = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(root.path().join("home"));
    let workspace = root.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let principal = astrid_core::PrincipalId::new("restart-device").unwrap();
    let key = astrid_crypto::KeyPair::generate();

    let mut bootstrap = launch(&home, &workspace, &root.path().join("bootstrap.log"), false);
    stop(&home, &mut bootstrap);
    let owner = runtime.block_on(async {
        let store = open_store(&home).await;
        let identity =
            KvIdentityStore::new(ScopedKvStore::new(store.kv(), "system:identity").unwrap());
        let user = identity
            .create_principal(principal.clone(), *key.export_public_key().as_bytes())
            .await
            .unwrap();
        identity
            .get_principal_identity(user.id)
            .await
            .unwrap()
            .unwrap()
            .uid
    });

    let mut original = launch(&home, &workspace, &root.path().join("original.log"), false);
    let previous = save_device_profile(&home, &principal, &key);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(home.keys_dir().join(format!("{principal}.key")))
        .unwrap()
        .write_all(&key.secret_key_bytes())
        .unwrap();
    assert!(
        runtime
            .block_on(signed_handshake(&home, &principal))
            .unwrap()
    );
    stop(&home, &mut original);

    runtime.block_on(async {
        let store = open_store(&home).await;
        let marker = format!(
            "{owner}/{}/{}",
            previous.key_id,
            previous.registration_id.unwrap()
        );
        store
            .kv()
            .set("system:native:retired-devices", &marker, vec![1])
            .await
            .unwrap();
    });
    let log = root.path().join("retired.log");
    let mut retired = launch(&home, &workspace, &log, false);
    let restored = astrid_core::PrincipalProfile::load(&home, &principal).unwrap();
    let registered = restored.auth.device_by_key_id(&previous.key_id).unwrap();
    assert_eq!(registered.registration_id, previous.registration_id);

    let result = runtime.block_on(signed_handshake(&home, &principal));
    assert!(
        result.is_err(),
        "the retired registration completed the handshake"
    );
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(
        text.contains("native socket write authority unavailable"),
        "{text}"
    );
    let replacement = save_device_profile(&home, &principal, &key);
    assert_eq!(replacement.key_id, previous.key_id);
    assert_ne!(replacement.registration_id, previous.registration_id);
    stop(&home, &mut retired);

    let mut repaired = launch(&home, &workspace, &root.path().join("repaired.log"), false);
    assert!(
        runtime
            .block_on(signed_handshake(&home, &principal))
            .unwrap()
    );
    stop(&home, &mut repaired);
}
