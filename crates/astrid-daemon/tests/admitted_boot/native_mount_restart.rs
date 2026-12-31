//! Exercise the first mount management requests over the shipped daemon's local transport.

use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use astrid_core::kernel_api::{AdminKernelRequest, AdminRequestKind, AdminResponseBody};
use astrid_core::local_transport::{self, ConnectOutcome};
use astrid_core::storage_filesystem::{
    STORAGE_FILESYSTEM_PROTOCOL_V1, StorageFilesystemEntryKindV1,
    StorageFilesystemOperationV1 as Operation, StorageFilesystemOutcomeV1,
    StorageFilesystemRequestV1, StorageFilesystemResponseV1, StorageFilesystemSuccessV1,
    StorageMountLeaseV1,
};
use astrid_core::storage_provider::{
    StorageMountId, StorageProviderAccessV1, StorageProviderViewV1,
};
use astrid_core::{PrincipalId, SessionId};
use astrid_events::ipc::{IpcMessage, IpcPayload};
use astrid_uplink::{AdminClient, SocketClient, request_topic, response_topic};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::native_device_fence::{
    kill_owned_daemon, save_device_profile, seed_identity, write_signing_key,
};
use super::{AstridHome, daemon_command, failed_boot, launch, launch_command, stop};

const PRINCIPAL: &str = "mount-restart-operator";
const PHASE: &str = "ASTRID_BOOT_TEST_MOUNT_PHASE";
const REPLY_SOURCE: &str = "ASTRID_BOOT_TEST_MOUNT_REPLY_SOURCE";
const CHECKPOINT_FILE: &str = "restart-checkpoint";
const CHECKPOINT: &[u8] = b"synced before daemon exit";
const REPLACEMENT: &[u8] = b"synced by replacement";

#[test]
fn malformed_mount_watermark_prevents_public_ingress_and_allows_repair() {
    let fixture = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(fixture.path().join("home"));
    let workspace = fixture.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let mut seed = launch(&home, &workspace, &fixture.path().join("seed.log"), false);
    stop(&home, &mut seed);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let change_watermark = |malformed| {
        runtime.block_on(async {
            let store = astrid_storage::open_runtime_principal_store(
                &home,
                std::sync::Arc::new(|_: &astrid_storage::StateOwner| Ok(None)),
            )
            .await
            .unwrap();
            let lane = store.system_control_kv("mount-watermark").unwrap();
            if malformed {
                lane.set("sequence-v1", vec![0; 15]).await.unwrap();
            } else {
                assert!(lane.delete("sequence-v1").await.unwrap());
            }
        });
    };
    change_watermark(true);
    let socket = home.root().join("run").join(AstridHome::SOCKET_FILE_NAME);
    assert!(!socket.exists(), "seed shutdown must release its listener");
    failed_boot(
        &home,
        &workspace,
        &fixture.path().join("malformed.log"),
        false,
        "read recovered mount watermark",
    );
    assert!(!socket.exists(), "rejected recovery must not bind a socket");

    change_watermark(false);
    let mut repaired = launch(
        &home,
        &workspace,
        &fixture.path().join("repaired.log"),
        false,
    );
    stop(&home, &mut repaired);
}

#[test]
fn shipped_daemon_rejects_a_revoked_mount_at_first_ingress_after_restart() {
    let root = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(root.path().join("home"));
    let workspace = root.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let mut bootstrap = launch(&home, &workspace, &root.path().join("bootstrap.log"), false);
    stop(&home, &mut bootstrap);

    let owner = PrincipalId::new(PRINCIPAL).unwrap();
    let signing = astrid_crypto::KeyPair::generate();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(seed_identity(&home, &owner, &signing));
    save_device_profile(&home, &owner, &signing);
    let mut profile = astrid_core::PrincipalProfile::load(&home, &owner).unwrap();
    profile.grants.extend([
        "self:storage:mount".to_owned(),
        "self:storage:mount:write".to_owned(),
    ]);
    profile.save(&home, &owner).unwrap();
    write_signing_key(&home, &owner, &signing);

    for (phase, log_name) in [
        ("revoke", "original.log"),
        ("reopen", "recovered.log"),
        ("confirm-replacement", "reopened.log"),
    ] {
        let session = uuid::Uuid::new_v4();
        let log = root.path().join(log_name);
        let mut command = daemon_command(&home, &workspace, &log, false);
        command.arg("--session").arg(session.to_string());
        let mut daemon = launch_command(command, &home, &log);
        run_mount_client(&home, &workspace, phase, session);
        if phase == "confirm-replacement" {
            stop(&home, &mut daemon);
        } else {
            kill_owned_daemon(&home, &mut daemon);
        }
    }
}

fn assert_next_mount_id(previous: StorageMountId, fresh: StorageMountId) {
    let (namespace, sequence) = mount_id_parts(previous);
    assert_eq!(
        mount_id_parts(fresh),
        (namespace, sequence.checked_add(1).unwrap())
    );
}

fn mount_id_parts(id: StorageMountId) -> (u64, u64) {
    let raw = id.as_uuid().as_u128();
    assert_eq!((raw >> 76) & 0xf, 8);
    assert_eq!((raw >> 62) & 3, 2);
    (
        u64::try_from(((raw >> 80) << 10) | ((raw >> 66) & 0x3ff)).unwrap(),
        u64::try_from((raw & 0x3fff_ffff_ffff_ffff) | (((raw >> 64) & 3) << 62)).unwrap(),
    )
}

async fn request_native_mount_envelope(
    socket: &mut SocketClient,
    owner: &PrincipalId,
    kind: AdminRequestKind,
) -> (String, serde_json::Value) {
    let topic = response_topic(&kind);
    let request_id = uuid::Uuid::new_v4().to_string();
    let message = IpcMessage::new(
        request_topic(&kind),
        IpcPayload::RawJson(
            serde_json::to_value(AdminKernelRequest::with_request_id(
                request_id.clone(),
                kind,
            ))
            .unwrap(),
        ),
        uuid::Uuid::nil(),
    )
    .with_principal(owner.as_str());
    socket.send_message(message).await.unwrap();

    let frame = socket
        .read_until_topic(topic.as_str(), Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(frame["topic"], topic.as_str());
    assert_eq!(frame["principal"], owner.as_str());
    assert_eq!(frame["source_id"], std::env::var(REPLY_SOURCE).unwrap());
    assert!(
        frame["request_owner"].as_str().is_some(),
        "native management reply must carry its captured request owner"
    );
    (request_id, frame)
}

async fn assert_native_revocation_envelope(owner: PrincipalId, mount_id: StorageMountId) {
    let mut socket = SocketClient::connect(SessionId::new(), owner.clone())
        .await
        .unwrap();
    assert!(socket.is_authenticated());
    let (request_id, frame) = request_native_mount_envelope(
        &mut socket,
        &owner,
        AdminRequestKind::StorageMountRevoke { mount_id },
    )
    .await;
    assert_eq!(
        frame["payload"],
        serde_json::json!({
            "request_id": request_id,
            "status": "Success",
            "data": { "mount_id": mount_id },
        })
    );
}

async fn assert_native_retired_mount_envelopes(owner: &PrincipalId, mount_id: StorageMountId) {
    let mut socket = SocketClient::connect(SessionId::new(), owner.clone())
        .await
        .unwrap();
    assert!(socket.is_authenticated());
    let mut peer = SocketClient::connect(SessionId::new(), owner.clone())
        .await
        .unwrap();
    assert!(peer.is_authenticated());
    let missing = format!("storage mount lease {mount_id} was not found");
    let mut captured_owner = None;
    for kind in [
        AdminRequestKind::StorageMountStatus { mount_id },
        AdminRequestKind::StorageMountSync { mount_id },
        AdminRequestKind::StorageMountRevoke { mount_id },
    ] {
        let (request_id, frame) =
            request_native_mount_envelope(&mut socket, owner, kind.clone()).await;
        assert_eq!(
            frame["payload"],
            serde_json::json!({
                "request_id": request_id,
                "status": "Error",
                "data": missing,
            })
        );
        let connection_owner = frame["request_owner"].as_str().unwrap();
        let registered_owner = captured_owner.get_or_insert_with(|| connection_owner.to_owned());
        assert_eq!(registered_owner.as_str(), connection_owner);

        // A request from the other connection must see its own response first.
        // The observer routes synchronously, so any leak would already be queued.
        let (peer_request_id, peer_frame) =
            request_native_mount_envelope(&mut peer, owner, kind).await;
        assert_eq!(
            peer_frame["payload"],
            serde_json::json!({
                "request_id": peer_request_id,
                "status": "Error",
                "data": missing,
            })
        );
        assert_ne!(peer_frame["request_owner"], frame["request_owner"]);
    }
}

fn run_mount_client(home: &AstridHome, workspace: &Path, phase: &str, source: uuid::Uuid) {
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "native_mount_restart::mount_client_child",
            "--ignored",
        ])
        .current_dir(workspace)
        .env("ASTRID_HOME", home.root())
        .env_remove("ASTRID_RUN_DIR")
        .env(PHASE, phase)
        .env(REPLY_SOURCE, source.to_string())
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "mount client {phase} failed: {} {}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
}

#[tokio::test]
#[ignore = "subprocess for the shipped daemon mount restart test"]
async fn mount_client_child() {
    let owner = PrincipalId::new(PRINCIPAL).unwrap();
    let mut client = AdminClient::connect(owner.clone()).await.unwrap();
    let lease_path = Path::new("retired-test-lease.json");
    match std::env::var(PHASE).unwrap().as_str() {
        "revoke" => {
            let lease = issue_mount(&mut client, owner.clone()).await;
            for operation in [
                Operation::Create {
                    path: CHECKPOINT_FILE.to_owned(),
                    kind: StorageFilesystemEntryKindV1::File,
                },
                Operation::Write {
                    path: CHECKPOINT_FILE.to_owned(),
                    offset: 0,
                    data: CHECKPOINT.to_vec(),
                },
            ] {
                assert!(matches!(
                    callback(&lease, &lease.lease_token, operation).await,
                    StorageFilesystemOutcomeV1::Success(_)
                ));
            }
            assert_mount_sync_receipt(&mut client, lease.mount_id).await;
            assert_native_revocation_envelope(owner, lease.mount_id).await;
            assert!(
                matches!(
                    local_transport::connect_outcome(&lease.callback_path)
                        .await
                        .unwrap(),
                    ConnectOutcome::Absent
                ),
                "the successful revoke reply must follow callback endpoint removal"
            );
            let mount_id = lease.mount_id;
            let expected = format!("storage mount lease {mount_id} was not found");
            assert!(matches!(
                client.request(AdminRequestKind::StorageMountRevoke { mount_id }).await.unwrap(),
                AdminResponseBody::Error(actual) if actual == expected
            ));
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(lease_path)
                .unwrap();
            serde_json::to_writer(file, &lease).unwrap();
        },
        "reopen" => reopen_and_replace_mount(&mut client, owner, lease_path).await,
        "confirm-replacement" => {
            let previous: StorageMountLeaseV1 =
                serde_json::from_reader(std::fs::File::open(lease_path).unwrap()).unwrap();
            std::fs::remove_file(lease_path).unwrap();
            assert_retired_mount_is_missing(&mut client, previous.mount_id).await;
            let fresh = issue_mount(&mut client, owner).await;
            assert_next_mount_id(previous.mount_id, fresh.mount_id);
            assert!(matches!(
                callback(&fresh, &fresh.lease_token, Operation::Read {
                    path: CHECKPOINT_FILE.to_owned(),
                    offset: 0,
                    length: CHECKPOINT.len() as u64,
                }).await,
                StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Data(bytes))
                    if bytes == REPLACEMENT
            ));
            let mount_id = fresh.mount_id;
            assert!(matches!(
                client.request(AdminRequestKind::StorageMountRevoke { mount_id }).await.unwrap(),
                AdminResponseBody::Success(value) if value["mount_id"] == serde_json::json!(mount_id)
            ));
        },
        _ => panic!("unexpected mount client phase"),
    }
}

async fn reopen_and_replace_mount(client: &mut AdminClient, owner: PrincipalId, lease_path: &Path) {
    let retired: StorageMountLeaseV1 =
        serde_json::from_reader(std::fs::File::open(lease_path).unwrap()).unwrap();
    std::fs::remove_file(lease_path).unwrap();
    let mount_id = retired.mount_id;
    assert!(matches!(
        local_transport::connect_outcome(&retired.callback_path)
            .await
            .unwrap(),
        ConnectOutcome::Absent | ConnectOutcome::Stale
    ));
    assert_native_retired_mount_envelopes(&owner, mount_id).await;
    assert_retired_mount_is_missing(client, mount_id).await;
    let fresh = issue_mount(client, owner).await;
    assert_next_mount_id(mount_id, fresh.mount_id);
    assert_ne!(fresh.callback_path, retired.callback_path);
    assert!(matches!(
        local_transport::connect_outcome(&retired.callback_path)
            .await
            .unwrap(),
        ConnectOutcome::Absent | ConnectOutcome::Stale
    ));
    assert_retired_mount_is_missing(client, mount_id).await;
    let stale_write = Operation::Write {
        path: CHECKPOINT_FILE.to_owned(),
        offset: 0,
        data: vec![0; CHECKPOINT.len()],
    };
    assert!(matches!(
        callback(&fresh, &retired.lease_token, stale_write).await,
        StorageFilesystemOutcomeV1::Failure(error) if error.code == "unauthorized"
    ));
    let read = Operation::Read {
        path: CHECKPOINT_FILE.to_owned(),
        offset: 0,
        length: CHECKPOINT.len() as u64,
    };
    assert!(matches!(
        callback(&fresh, &fresh.lease_token, read).await,
        StorageFilesystemOutcomeV1::Success(StorageFilesystemSuccessV1::Data(bytes))
            if bytes == CHECKPOINT
    ));
    assert!(matches!(
        callback(
            &fresh,
            &fresh.lease_token,
            Operation::SetLength {
                path: CHECKPOINT_FILE.to_owned(),
                length: 0,
            }
        )
        .await,
        StorageFilesystemOutcomeV1::Success(_)
    ));
    assert!(matches!(
        callback(
            &fresh,
            &fresh.lease_token,
            Operation::Write {
                path: CHECKPOINT_FILE.to_owned(),
                offset: 0,
                data: REPLACEMENT.to_vec(),
            }
        )
        .await,
        StorageFilesystemOutcomeV1::Success(_)
    ));
    assert_mount_sync_receipt(client, fresh.mount_id).await;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(lease_path)
        .unwrap();
    serde_json::to_writer(file, &fresh).unwrap();
}

async fn callback(
    lease: &StorageMountLeaseV1,
    token: &str,
    operation: Operation,
) -> StorageFilesystemOutcomeV1 {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = local_transport::connect(&lease.callback_path)
            .await
            .unwrap();
        let request = StorageFilesystemRequestV1 {
            protocol_version: STORAGE_FILESYSTEM_PROTOCOL_V1,
            request_id: "restart-checkpoint".to_owned(),
            lease_token: token.to_owned(),
            operation,
        };
        let bytes = serde_json::to_vec(&request).unwrap();
        let length = u32::try_from(bytes.len()).unwrap();
        stream.write_all(&length.to_be_bytes()).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
        let length = stream.read_u32().await.unwrap();
        assert!(
            length <= 4096,
            "unexpected checkpoint callback response size"
        );
        let mut body = vec![0; length as usize];
        stream.read_exact(&mut body).await.unwrap();
        let response: StorageFilesystemResponseV1 = serde_json::from_slice(&body).unwrap();
        assert_eq!(response.protocol_version, request.protocol_version);
        assert_eq!(response.request_id, request.request_id);
        response.outcome
    })
    .await
    .expect("mount callback must reply within five seconds")
}

async fn assert_mount_sync_receipt(
    client: &mut AdminClient,
    mount_id: astrid_core::storage_provider::StorageMountId,
) {
    let response = client
        .request(AdminRequestKind::StorageMountSync { mount_id })
        .await
        .unwrap();
    assert!(
        matches!(response, AdminResponseBody::Success(ref value)
            if *value == serde_json::json!({ "mount_id": mount_id })),
        "unexpected sync receipt: {response:?}"
    );
}

async fn assert_retired_mount_is_missing(
    client: &mut AdminClient,
    mount_id: astrid_core::storage_provider::StorageMountId,
) {
    let missing = format!("storage mount lease {mount_id} was not found");
    for request in [
        AdminRequestKind::StorageMountStatus { mount_id },
        AdminRequestKind::StorageMountSync { mount_id },
        AdminRequestKind::StorageMountRevoke { mount_id },
    ] {
        let response = client.request(request).await.unwrap();
        assert!(
            matches!(response, AdminResponseBody::Error(ref error) if *error == missing),
            "{response:?}"
        );
    }
}

async fn issue_mount(client: &mut AdminClient, owner: PrincipalId) -> StorageMountLeaseV1 {
    let response = client
        .request(AdminRequestKind::StorageMountIssue {
            view: StorageProviderViewV1::Principal(owner),
            access: StorageProviderAccessV1::ReadWrite,
            provider: "test-provider".to_owned(),
            mountpoint: std::env::current_dir().unwrap().join("mount"),
        })
        .await
        .unwrap();
    let AdminResponseBody::StorageMountLease(lease) = response else {
        panic!("mount issue failed: {response:?}");
    };
    *lease
}
