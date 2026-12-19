use super::audited_request;
use astrid_audit::{AuditAction, AuditEntryId, AuditOutcome};
use astrid_core::dirs::{AstridHome, WorkspaceLayout};
use astrid_core::{PrincipalId, SessionId};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const CHILD_ROOT: &str = "ASTRID_HTTP_AUDIT_CRASH_FIXTURE";
const REQUEST_ID: &str = "request-id";
const RESPONSE_ID: &str = "response-id";
const READY: &str = "fixture-ready";

async fn boot(root: &Path) -> Arc<crate::Kernel> {
    crate::Kernel::boot_configured_in_home(
        AstridHome::from_path(root.join("runtime")),
        SessionId::SYSTEM,
        root.to_owned(),
        std::collections::HashMap::new(),
        WorkspaceLayout::default(),
        |_| Ok(Default::default()),
    )
    .await
    .unwrap()
    .0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "subprocess fixture for restart_recovers_http_audit_after_process_kill"]
async fn hold_committed_http_request() {
    let root = std::path::PathBuf::from(std::env::var_os(CHILD_ROOT).unwrap());
    let kernel = boot(&root).await;
    let receipt = audited_request(kernel.audit_sink.as_ref(), &PrincipalId::default()).await;
    let id = receipt.entry_id.expect("durable request receipt");
    let mut file = std::fs::File::create(root.join(REQUEST_ID)).unwrap();
    serde_json::to_writer(&mut file, &id).unwrap();
    file.sync_all().unwrap();
    std::fs::File::create(root.join(READY)).unwrap();
    std::future::pending::<()>().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "subprocess fixture for restart_recovers_http_audit_after_process_kill"]
async fn hold_reconciled_http_response() {
    let root = std::path::PathBuf::from(std::env::var_os(CHILD_ROOT).unwrap());
    let request_id: AuditEntryId =
        serde_json::from_slice(&std::fs::read(root.join(REQUEST_ID)).unwrap()).unwrap();
    let kernel = boot(&root).await;
    let entries = kernel
        .audit_log
        .get_principal_entries(&SessionId::SYSTEM, Some(&PrincipalId::default()))
        .await
        .unwrap();
    let response = entries
        .iter()
        .find(|entry| {
            matches!(
                &entry.action,
                AuditAction::HttpResponse { request_entry_id: Some(id), .. } if *id == request_id
            )
        })
        .expect("boot must reconcile the committed request");
    let mut file = std::fs::File::create(root.join(RESPONSE_ID)).unwrap();
    serde_json::to_writer(&mut file, &response.id).unwrap();
    file.sync_all().unwrap();
    std::fs::File::create(root.join(READY)).unwrap();
    std::future::pending::<()>().await;
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn kill_after_receipt(root: &Path, fixture: &str, receipt_file: &str) -> AuditEntryId {
    let mut child = ChildGuard(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", fixture, "--ignored", "--nocapture"])
            .env(CHILD_ROOT, root)
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    while !root.join(READY).exists() {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "fixture exited before receipt"
        );
        assert!(
            start.elapsed() < Duration::from_mins(1),
            "fixture never published a receipt"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    child.0.kill().unwrap();
    assert!(!child.0.wait().unwrap().success());
    std::fs::remove_file(root.join(READY)).unwrap();
    serde_json::from_slice(&std::fs::read(root.join(receipt_file)).unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_recovers_http_audit_after_process_kill() {
    let temp = tempfile::tempdir().unwrap();
    let request_id = kill_after_receipt(
        temp.path(),
        "audit_sink::http_tests::crash::hold_committed_http_request",
        REQUEST_ID,
    );
    let response_id = kill_after_receipt(
        temp.path(),
        "audit_sink::http_tests::crash::hold_reconciled_http_response",
        RESPONSE_ID,
    );
    let reopened = boot(temp.path()).await;
    let entries = reopened
        .audit_log
        .get_principal_entries(&SessionId::SYSTEM, Some(&PrincipalId::default()))
        .await
        .unwrap();
    let request = entries.iter().find(|entry| entry.id == request_id).unwrap();
    let AuditAction::HttpRequest {
        run_id, sequence, ..
    } = &request.action
    else {
        panic!("durable receipt must select the original HTTP request");
    };
    let completed: Vec<_> = entries
        .iter()
        .filter(|entry| {
            matches!(
                &entry.action,
                AuditAction::HttpResponse { request_entry_id: Some(id), .. } if *id == request_id
            )
        })
        .collect();
    assert_eq!(completed.len(), 1);
    let completion = completed[0];
    assert_eq!(completion.id, response_id);
    assert!(matches!(
        &completion.action,
        AuditAction::HttpResponse {
            run_id: recovered_run, sequence: recovered_sequence, complete: false,
            status: None, body_hash: None, body_len: 0, ..
        } if recovered_run == run_id && recovered_sequence == sequence
    ));
    assert!(matches!(
        &completion.outcome,
        AuditOutcome::Failure { error } if error == "HTTP outcome unknown after runtime restart"
    ));
    assert!(
        reopened
            .audit_log
            .verify_chain(&SessionId::SYSTEM)
            .await
            .unwrap()
            .valid
    );
    assert!(
        reopened
            .audit_log
            .http_pending_page(None, 1)
            .await
            .unwrap()
            .is_empty()
    );
    reopened.shutdown(None).await;
}
