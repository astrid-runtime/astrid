use super::{ServerConfig, ServerManager, ServersConfig};
use crate::process_transport::OwnedProcessTransport;
use crate::server_process::wrap_process_tree;
use rmcp::model::ErrorData;
use rmcp::service::{RoleClient, TxJsonRpcMessage};
use rmcp::transport::Transport as _;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn retirement_seals_a_late_native_receipt_before_it_can_write() {
    retired_writer_refuses(true).await;
}

#[tokio::test]
async fn retirement_seals_the_native_receipt_already_attached() {
    retired_writer_refuses(false).await;
}

async fn retired_writer_refuses(retire_before_attach: bool) {
    let client = crate::McpClient::new(ServerManager::new(ServersConfig::default()));
    let manager = client.server_manager();
    let registration = manager
        .register("fixture", ServerConfig::stdio("fixture", "/bin/cat"))
        .await
        .unwrap();
    let handle = client.registration_handle(registration.clone());
    if retire_before_attach {
        handle.begin_retirement();
    }
    let command = wrap_process_tree(tokio::process::Command::new("/bin/cat"));
    let mut transport = OwnedProcessTransport::new_observed(command, |receipt| {
        registration.record_termination(receipt);
    })
    .unwrap();
    if !retire_before_attach {
        transport.send(message()).await.unwrap();
        handle.begin_retirement();
    }
    let error = transport.send(message()).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    drop(transport);
    tokio::time::timeout(
        Duration::from_secs(6),
        manager.stop_registration(&registration),
    )
    .await
    .unwrap()
    .unwrap();
}

fn message() -> TxJsonRpcMessage<RoleClient> {
    TxJsonRpcMessage::<RoleClient>::error(ErrorData::invalid_request("fixture", None), None)
}

#[tokio::test]
async fn replacing_a_receipt_seals_the_old_writer_only() {
    let client = crate::McpClient::new(ServerManager::new(ServersConfig::default()));
    let manager = client.server_manager();
    let registration = manager
        .register("fixture", ServerConfig::stdio("fixture", "/bin/cat"))
        .await
        .unwrap();
    let start = || {
        let command = wrap_process_tree(tokio::process::Command::new("/bin/cat"));
        OwnedProcessTransport::new_observed(command, |receipt| {
            registration.record_termination(receipt);
        })
        .unwrap()
    };
    let mut old = start();
    old.send(message()).await.unwrap();
    let mut replacement = start();
    assert_eq!(
        old.send(message()).await.unwrap_err().kind(),
        std::io::ErrorKind::BrokenPipe
    );
    replacement.send(message()).await.unwrap();
    for writer in [&mut old, &mut replacement] {
        tokio::time::timeout(Duration::from_secs(6), writer.close())
            .await
            .unwrap()
            .unwrap();
    }
    manager.stop_registration(&registration).await.unwrap();
}

#[tokio::test]
async fn closing_a_sealed_transport_delivers_eof() {
    let fixture = tempfile::tempdir().unwrap();
    let marker = fixture.path().join("eof");
    let mut command = tokio::process::Command::new("/bin/sh");
    command
        .args(["-c", "cat >/dev/null; printf eof > \"$1\"", "fixture"])
        .arg(&marker);
    let mut transport =
        OwnedProcessTransport::new_observed(wrap_process_tree(command), |_| {}).unwrap();
    transport.send(message()).await.unwrap();
    transport.termination().seal_writes();
    tokio::time::timeout(Duration::from_secs(6), transport.close())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(std::fs::read(marker).unwrap(), b"eof");
}

#[tokio::test]
async fn completed_negotiation_cannot_publish_after_retirement() {
    let manager = Arc::new(ServerManager::new(ServersConfig::default()));
    let registration = manager
        .register("fixture", ServerConfig::stdio("fixture", "/bin/cat"))
        .await
        .unwrap();
    registration.fabricate_success(12);
    let mut pause = registration.arm_publish_pause();
    let connecting = tokio::spawn({
        let manager = manager.clone();
        let registration = registration.clone();
        async move {
            manager
                .connect_server(
                    &registration,
                    Arc::new(crate::capabilities::CapabilitiesHandler::new()),
                    None,
                )
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(2), pause.wait_until_reached())
        .await
        .unwrap();
    registration.cancel_negotiation();
    pause.resume();
    assert!(matches!(
        connecting.await.unwrap(),
        Err(crate::McpError::ServerNotRunning { .. })
    ));
    let running = manager.running.read().await;
    assert!(Arc::ptr_eq(&running["fixture"].registration, &registration));
    assert!(!running["fixture"].ready);
    assert_eq!(running["fixture"].marker, 0);
}
