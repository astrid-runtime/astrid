//! Exercise the first mount management requests over the shipped daemon's local transport.

use std::path::Path;
use std::process::Command;

use astrid_core::PrincipalId;
use astrid_core::kernel_api::{AdminRequestKind, AdminResponseBody};
use astrid_core::storage_filesystem::StorageMountLeaseV1;
use astrid_core::storage_provider::{StorageProviderAccessV1, StorageProviderViewV1};
use astrid_uplink::AdminClient;

use super::native_device_fence::{
    kill_owned_daemon, save_device_profile, seed_identity, write_signing_key,
};
use super::{AstridHome, launch, stop};

const PRINCIPAL: &str = "mount-restart-operator";
const PHASE: &str = "ASTRID_BOOT_TEST_MOUNT_PHASE";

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

    let mut original = launch(&home, &workspace, &root.path().join("original.log"), false);
    run_mount_client(&home, &workspace, "revoke");
    kill_owned_daemon(&home, &mut original);
    let mut recovered = launch(&home, &workspace, &root.path().join("recovered.log"), false);
    run_mount_client(&home, &workspace, "reopen");
    stop(&home, &mut recovered);
}

fn run_mount_client(home: &AstridHome, workspace: &Path, phase: &str) {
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
    let receipt_path = Path::new("revoked-mount-id");
    match std::env::var(PHASE).unwrap().as_str() {
        "revoke" => {
            let lease = issue_mount(&mut client, owner.clone()).await;
            let mount_id = lease.mount_id;
            let response = client
                .request(AdminRequestKind::StorageMountRevoke { mount_id })
                .await
                .unwrap();
            assert!(matches!(response, AdminResponseBody::Success(value)
                if value["mount_id"] == serde_json::json!(mount_id)));
            std::fs::write(receipt_path, mount_id.to_string()).unwrap();
        },
        "reopen" => {
            let mount_id = std::fs::read_to_string(receipt_path)
                .unwrap()
                .parse()
                .unwrap();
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
            let fresh = issue_mount(&mut client, owner).await;
            assert_ne!(fresh.mount_id, mount_id);
            let mount_id = fresh.mount_id;
            assert!(matches!(
                client.request(AdminRequestKind::StorageMountSync { mount_id }).await.unwrap(),
                AdminResponseBody::Success(value) if value["mount_id"] == serde_json::json!(mount_id)
            ));
            assert!(matches!(
                client.request(AdminRequestKind::StorageMountRevoke { mount_id }).await.unwrap(),
                AdminResponseBody::Success(value) if value["mount_id"] == serde_json::json!(mount_id)
            ));
        },
        _ => panic!("unexpected mount client phase"),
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
