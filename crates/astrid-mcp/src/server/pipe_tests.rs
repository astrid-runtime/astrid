use super::{ServerConfig, ServerManager, ServersConfig};
use std::time::Duration;

#[tokio::test]
async fn retirement_seals_a_late_native_receipt_before_it_can_write() {
    use crate::process_transport::OwnedProcessTransport;
    use crate::server_process::wrap_process_tree;
    use rmcp::model::ErrorData;
    use rmcp::service::{RoleClient, TxJsonRpcMessage};
    use rmcp::transport::Transport as _;

    let client = crate::McpClient::new(ServerManager::new(ServersConfig::default()));
    let manager = client.server_manager();
    let registration = manager
        .register("fixture", ServerConfig::stdio("fixture", "/bin/cat"))
        .await
        .unwrap();
    client
        .registration_handle(registration.clone())
        .begin_retirement();
    let command = wrap_process_tree(tokio::process::Command::new("/bin/cat"));
    let mut transport = OwnedProcessTransport::new_observed(command, |receipt| {
        registration.record_termination(receipt);
    })
    .unwrap();
    let message =
        TxJsonRpcMessage::<RoleClient>::error(ErrorData::invalid_request("fixture", None), None);
    let error = transport.send(message).await.unwrap_err();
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
