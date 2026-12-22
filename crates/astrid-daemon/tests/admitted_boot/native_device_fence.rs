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

pub(super) async fn seed_identity(
    home: &AstridHome,
    principal: &astrid_core::PrincipalId,
    key: &astrid_crypto::KeyPair,
) -> astrid_core::PrincipalUid {
    use astrid_storage::{IdentityStore, KvIdentityStore, ScopedKvStore};
    let store = open_store(home).await;
    let identity = KvIdentityStore::new(ScopedKvStore::new(store.kv(), "system:identity").unwrap());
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
}

pub(super) fn write_signing_key(
    home: &AstridHome,
    principal: &astrid_core::PrincipalId,
    key: &astrid_crypto::KeyPair,
) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(home.keys_dir().join(format!("{principal}.key")))
        .unwrap()
        .write_all(&key.secret_key_bytes())
        .unwrap();
}

pub(super) fn save_device_profile(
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
    let owner = runtime.block_on(seed_identity(&home, &principal, &key));

    let mut original = launch(&home, &workspace, &root.path().join("original.log"), false);
    let previous = save_device_profile(&home, &principal, &key);
    write_signing_key(&home, &principal, &key);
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
    let replacement = save_device_profile(&home, &principal, &key);
    assert_eq!(replacement.key_id, previous.key_id);
    assert_ne!(replacement.registration_id, previous.registration_id);
    // The client sees the closed socket before the connection task necessarily
    // writes its rejection diagnostic. Join the daemon before inspecting its
    // stderr so the assertion witnesses the completed server path.
    stop(&home, &mut retired);
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(
        text.contains("native socket write authority unavailable"),
        "{text}"
    );

    let mut repaired = launch(&home, &workspace, &root.path().join("repaired.log"), false);
    assert!(
        runtime
            .block_on(signed_handshake(&home, &principal))
            .unwrap()
    );
    stop(&home, &mut repaired);
}

const REVOKE_TEST_DEVICE: &str = "ASTRID_BOOT_TEST_REVOKE_DEVICE";

#[test]
#[ignore = "subprocess for the live revoke restart regression"]
fn interrupted_native_revoke_request_child() {
    use astrid_core::kernel_api::{AdminRequestKind, AdminResponseBody};

    let device = std::env::var(REVOKE_TEST_DEVICE).expect("the parent selects the test device");
    let principal = astrid_core::PrincipalId::new("restart-device").unwrap();
    let address = astrid_storage::gateway_fences::device_address(principal.as_str(), &device);
    let expected = format!(
        "persist device retirement fence: serialization error: revocation KV value for {address:?} has 1 bytes; expected 8"
    );
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let mut client = astrid_uplink::admin_client::AdminClient::connect(principal.clone())
            .await
            .unwrap();
        let response = client
            .request(AdminRequestKind::PairDeviceRevoke {
                principal,
                key_id: device,
            })
            .await
            .unwrap();
        assert!(
            matches!(response, AdminResponseBody::Error(ref error)
            if error.ends_with(&expected)),
            "{response:?}"
        );
    });
}

fn send_failing_revoke(home: &AstridHome, workspace: &std::path::Path, device: &str) {
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "native_device_fence::interrupted_native_revoke_request_child",
            "--ignored",
            "--nocapture",
        ])
        .env(REVOKE_TEST_DEVICE, device)
        .env("ASTRID_HOME", home.root())
        .env_remove("ASTRID_RUN_DIR")
        .current_dir(workspace)
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
}

pub(super) fn kill_owned_daemon(home: &AstridHome, daemon: &mut super::OwnedDaemon) {
    use std::os::unix::process::ExitStatusExt;
    daemon.0.kill().unwrap();
    assert!(daemon.0.wait().unwrap().signal().is_some());
    // The owned daemon was killed without its usual readiness cleanup.
    std::fs::remove_file(home.ready_path()).unwrap();
}

async fn signed_socket(
    home: &AstridHome,
    principal: &astrid_core::PrincipalId,
) -> astrid_core::local_transport::LocalStream {
    let mut socket = astrid_core::local_transport::connect(&home.socket_path())
        .await
        .unwrap();
    assert!(
        astrid_uplink::socket_client::perform_handshake_for_test(&mut socket, principal, home)
            .await
            .unwrap()
    );
    socket
}

async fn require_closed(mut socket: astrid_core::local_transport::LocalStream) {
    use tokio::io::AsyncReadExt;
    let deadline = tokio::time::Instant::now()
        .checked_add(std::time::Duration::from_secs(5))
        .expect("the revocation test deadline must fit in Instant");
    let mut length = [0; 4];
    let read = tokio::time::timeout_at(deadline, socket.read(&mut length[..1]))
        .await
        .expect("the established device connection must close before daemon termination")
        .expect("read from the established device connection");
    if read == 0 {
        return;
    }
    let diagnostic = tokio::time::timeout_at(deadline, async {
        socket.read_exact(&mut length[1..]).await?;
        let bytes = u32::from_be_bytes(length) as usize;
        if bytes > 2 * 1024 * 1024 {
            return Ok(format!("invalid frame length {bytes}"));
        }
        let mut payload = vec![0; bytes];
        socket.read_exact(&mut payload).await?;
        let frame = serde_json::from_slice::<serde_json::Value>(&payload).ok();
        let topic = frame
            .as_ref()
            .and_then(|frame| frame["topic"].as_str())
            .unwrap_or("<unrecognized>");
        Ok::<_, std::io::Error>(format!("frame topic {topic:?}, {bytes} bytes"))
    })
    .await;
    panic!("expected EOF after revocation, received data: {diagnostic:?}");
}

#[test]
fn live_revoke_fence_survives_daemon_loss_before_profile_removal() {
    use astrid_core::profile::{DeviceKey, DeviceScope};
    use astrid_storage::gateway_fences::{REVOCATION_NAMESPACE, device_address};

    let root = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(root.path().join("home"));
    let workspace = root.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let principal = astrid_core::PrincipalId::new("restart-device").unwrap();
    let target = astrid_crypto::KeyPair::generate();
    let revoker = astrid_crypto::KeyPair::generate();

    let mut bootstrap = launch(&home, &workspace, &root.path().join("bootstrap.log"), false);
    stop(&home, &mut bootstrap);
    let owner = runtime.block_on(seed_identity(&home, &principal, &target));

    let mut original = launch(&home, &workspace, &root.path().join("original.log"), false);
    let previous = save_device_profile(&home, &principal, &target);
    let mut profile = astrid_core::PrincipalProfile::load(&home, &principal).unwrap();
    profile.grants.push("self:auth:pair".to_owned());
    profile.auth.public_keys.push(DeviceKey::new(
        revoker.export_public_key().to_hex(),
        DeviceScope::Full,
        None,
        0,
    ));
    profile.save(&home, &principal).unwrap();
    write_signing_key(&home, &principal, &target);
    assert!(
        runtime
            .block_on(signed_handshake(&home, &principal))
            .unwrap()
    );
    stop(&home, &mut original);

    // Fail the existing compatibility-fence read after the new native marker
    // has been written. The test never writes the native fence directly.
    runtime.block_on(async {
        let store = open_store(&home).await;
        let key = device_address(principal.as_str(), &previous.key_id);
        store
            .kv()
            .set(REVOCATION_NAMESPACE, &key, vec![0])
            .await
            .unwrap();
    });
    let mut revoking = launch(&home, &workspace, &root.path().join("revoking.log"), false);
    write_signing_key(&home, &principal, &target);
    let target_socket = runtime.block_on(signed_socket(&home, &principal));
    write_signing_key(&home, &principal, &revoker);
    send_failing_revoke(&home, &workspace, &previous.key_id);
    runtime.block_on(require_closed(target_socket));
    kill_owned_daemon(&home, &mut revoking);
    runtime.block_on(async {
        let store = open_store(&home).await;
        let marker = format!(
            "{owner}/{}/{}",
            previous.key_id,
            previous.registration_id.unwrap()
        );
        let value = store
            .kv()
            .get("system:native:retired-devices", &marker)
            .await
            .unwrap();
        assert_eq!(value.as_deref(), Some(&[1][..]));
    });

    let mut recovered = launch(&home, &workspace, &root.path().join("recovered.log"), false);
    assert!(
        runtime
            .block_on(signed_handshake(&home, &principal))
            .unwrap()
    );

    let restored = astrid_core::PrincipalProfile::load(&home, &principal).unwrap();
    let registered = restored.auth.device_by_key_id(&previous.key_id).unwrap();
    assert_eq!(registered.registration_id, previous.registration_id);
    write_signing_key(&home, &principal, &target);
    let error = runtime
        .block_on(signed_handshake(&home, &principal))
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "Failed to read handshake response length"
    );
    stop(&home, &mut recovered);
}
