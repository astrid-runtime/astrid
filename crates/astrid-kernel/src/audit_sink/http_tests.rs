//! Kernel mapping of HTTP exchange records: durable pre-commits, the
//! per-principal request sequence, and completions linked to their request.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use astrid_audit::{AuditAction, AuditLog, AuditOutcome, AuthorizationProof};
use astrid_capsule::{
    HostAuditActor, HostAuditEvent, HostAuditOutcome, HostAuditReceipt, HostAuditSink,
    HostHttpRequest, HostHttpResponse,
};
use astrid_config::types::AuditConfig;
use astrid_core::{PrincipalId, SessionId};
use astrid_crypto::{ContentHash, KeyPair};
use astrid_storage::{
    KvBatchOutcome, KvMutationBatch, KvStore, MemoryKvStore, StorageError, StorageResult,
};
use async_trait::async_trait;

use super::{HostAuditPolicy, KernelAuditSink};

fn sink(log: &Arc<AuditLog>, session: &SessionId) -> KernelAuditSink {
    KernelAuditSink::with_policy(
        Arc::clone(log),
        session.clone(),
        HostAuditPolicy::from(&AuditConfig {
            host_coalesce_ms: 10,
            ..AuditConfig::default()
        }),
    )
}

fn request(host: &str) -> HostHttpRequest<'_> {
    HostHttpRequest {
        method: "POST",
        host,
        port: 443,
        path_hash: ContentHash::hash(b"/v1/chat"),
        headers_hash: ContentHash::hash(b"authorization:[REDACTED]\n"),
        body_hash: ContentHash::hash(b"{}"),
        body_len: 2,
        redirect_hop: 0,
        injected_secrets: &[],
    }
}

/// `commit` returns only after the entry is in the log, numbers requests per
/// principal from 1, and stamps the capsule identity of the handle.
#[test]
fn restart_page_rejects_a_result_larger_than_the_atomic_budget() {
    let limit = AuditLog::MAX_MULTI_SESSION_ATOMIC_BATCH_ENTRIES;
    let page = vec![0; limit];
    assert_eq!(
        super::admission_state::bound_recovery_page(page.clone(), limit, || "oversized"),
        Ok(page)
    );
    let oversized = vec![0; limit.strict_add(1)];
    assert_eq!(
        super::admission_state::bound_recovery_page(oversized, limit, || "oversized"),
        Err("oversized")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn precommit_is_durable_on_return_and_numbered_per_principal() {
    let log = Arc::new(AuditLog::in_memory(KeyPair::generate()));
    let session = SessionId::from_uuid(uuid::Uuid::from_u128(0x0b01));
    let kernel_sink = sink(&log, &session);
    let fetcher = kernel_sink
        .attributed(HostAuditActor {
            capsule_id: "llm".to_owned(),
            wasm_hash: Some(ContentHash::hash(b"llm")),
        })
        .expect("attributed");
    let alice = PrincipalId::new("alice").expect("principal");
    let bob = PrincipalId::new("bob").expect("principal");

    let first = fetcher
        .commit(
            &alice,
            HostAuditEvent::HttpRequest(request("api.example.com")),
            HostAuditOutcome::Allowed,
        )
        .await;
    let second = fetcher
        .commit(
            &alice,
            HostAuditEvent::HttpRequest(request("api.example.com")),
            HostAuditOutcome::Allowed,
        )
        .await;
    let other = kernel_sink
        .commit(
            &bob,
            HostAuditEvent::HttpRequest(request("api.example.com")),
            HostAuditOutcome::Allowed,
        )
        .await;
    assert_eq!(
        (first.sequence, second.sequence, other.sequence),
        (Some(1), Some(2), Some(1))
    );

    // Durable on return: readable without waiting for the queued writer.
    let entry = log
        .get(first.entry_id.as_ref().expect("appended"))
        .await
        .expect("read")
        .expect("present");
    assert_eq!(entry.principal.as_ref(), Some(&alice));
    let AuditAction::HttpRequest {
        sequence,
        ref run_id,
        ref method,
        ref host,
        port,
        body_len,
        ref actor,
        ..
    } = entry.action
    else {
        panic!("unexpected action {:?}", entry.action);
    };
    assert_eq!(
        (sequence, method.as_str(), host.as_str(), port, body_len),
        (1, "POST", "api.example.com", 443, 2)
    );
    assert_eq!(actor.as_ref().map(|a| a.capsule_id.as_str()), Some("llm"));
    assert!(!run_id.is_empty(), "the kernel run is recorded");
    assert!(matches!(entry.outcome, AuditOutcome::Success { .. }));
    kernel_sink.shutdown();
}

/// A denied request takes the next number too, and a completion carries the
/// request's number and entry id plus bounded provider request ids.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn denial_takes_a_number_and_completion_links_to_its_request() {
    let log = Arc::new(AuditLog::in_memory(KeyPair::generate()));
    let session = SessionId::from_uuid(uuid::Uuid::from_u128(0x0b02));
    let kernel_sink = sink(&log, &session);
    let alice = PrincipalId::new("alice").expect("principal");

    let receipt: HostAuditReceipt = kernel_sink
        .commit(
            &alice,
            HostAuditEvent::HttpRequest(request("api.example.com")),
            HostAuditOutcome::Allowed,
        )
        .await;
    kernel_sink.record(
        &alice,
        HostAuditEvent::HttpRequest(request("blocked.example.com")),
        HostAuditOutcome::Denied("security gate denied"),
    );
    let ids: Vec<(String, String)> = (0..12)
        .map(|i| (format!("x-request-id-{i}"), "v".repeat(500)))
        .collect();
    kernel_sink.record(
        &alice,
        HostAuditEvent::HttpResponse(HostHttpResponse {
            request: &receipt,
            status: Some(200),
            body_hash: Some(ContentHash::hash(b"hello")),
            body_len: 5,
            complete: true,
            provider_request_ids: &ids,
        }),
        HostAuditOutcome::Allowed,
    );
    kernel_sink.shutdown();

    let entries = log.get_session_entries(&session).await.expect("entries");
    let run_ids: std::collections::HashSet<_> = entries
        .iter()
        .filter_map(|e| match &e.action {
            AuditAction::HttpRequest { run_id, .. } | AuditAction::HttpResponse { run_id, .. } => {
                Some(run_id.clone())
            },
            _ => None,
        })
        .collect();
    assert_eq!(run_ids.len(), 1, "one kernel run: {run_ids:?}");
    assert!(!run_ids.iter().next().expect("run id").is_empty());

    let denied = entries
        .iter()
        .find_map(|e| match (&e.action, &e.authorization) {
            (
                AuditAction::HttpRequest { sequence, host, .. },
                AuthorizationProof::Denied { .. },
            ) if host == "blocked.example.com" => Some(*sequence),
            _ => None,
        })
        .expect("denied request recorded");
    assert_eq!(denied, 2);

    let completion = entries
        .iter()
        .find_map(|e| match &e.action {
            AuditAction::HttpResponse {
                sequence,
                request_entry_id,
                status,
                body_hash,
                provider_request_ids,
                ..
            } => Some((
                *sequence,
                request_entry_id.clone(),
                *status,
                *body_hash,
                provider_request_ids.clone(),
            )),
            _ => None,
        })
        .expect("completion recorded");
    assert_eq!(completion.0, 1);
    assert_eq!(completion.1, receipt.entry_id);
    assert_eq!(completion.2, Some(200));
    assert_eq!(completion.3, Some(ContentHash::hash(b"hello")));
    assert_eq!(completion.4.len(), 8, "provider ids are capped");
    assert!(completion.4.iter().all(|id| id.value.len() <= 128));
    assert!(log.verify_chain(&session).await.expect("verify").valid);
}

/// A completion written through `commit` is durable on return, keeps its
/// failure outcome, and carries the run id of its request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn committed_completion_is_durable_with_its_outcome() {
    let log = Arc::new(AuditLog::in_memory(KeyPair::generate()));
    let session = SessionId::from_uuid(uuid::Uuid::from_u128(0x0b03));
    let kernel_sink = sink(&log, &session);
    let alice = PrincipalId::new("alice").expect("principal");

    let request = kernel_sink
        .commit(
            &alice,
            HostAuditEvent::HttpRequest(request("api.example.com")),
            HostAuditOutcome::Allowed,
        )
        .await;
    let completion = kernel_sink
        .commit(
            &alice,
            HostAuditEvent::HttpResponse(HostHttpResponse {
                request: &request,
                status: None,
                body_hash: None,
                body_len: 0,
                complete: false,
                provider_request_ids: &[],
            }),
            HostAuditOutcome::Failed("ConnectionError"),
        )
        .await;

    let read = |id: &Option<astrid_audit::AuditEntryId>| {
        let log = Arc::clone(&log);
        let id = id.clone().expect("appended");
        async move { log.get(&id).await.expect("read").expect("present") }
    };
    let request_entry = read(&request.entry_id).await;
    let completion_entry = read(&completion.entry_id).await;
    let run_of = |action: &AuditAction| match action {
        AuditAction::HttpRequest { run_id, .. } | AuditAction::HttpResponse { run_id, .. } => {
            run_id.clone()
        },
        other => panic!("unexpected action {other:?}"),
    };
    assert_eq!(
        run_of(&request_entry.action),
        run_of(&completion_entry.action)
    );
    assert!(matches!(
        completion_entry.action,
        AuditAction::HttpResponse { sequence: 1, .. }
    ));
    assert!(matches!(
        &completion_entry.outcome,
        AuditOutcome::Failure { error } if error == "ConnectionError"
    ));
    kernel_sink.shutdown();
}

/// Shutdown drains the writer after sealing detached completion admission.
#[tokio::test(flavor = "current_thread")]
async fn shutdown_drains_an_http_completion_after_writer_handoff() {
    let log = Arc::new(AuditLog::in_memory(KeyPair::generate()));
    let session = SessionId::new();
    let kernel_sink = Arc::new(sink(&log, &session));
    let principal = PrincipalId::new("alice").unwrap();
    let receipt = kernel_sink
        .commit(
            &principal,
            HostAuditEvent::HttpRequest(request("api.example.com")),
            HostAuditOutcome::Allowed,
        )
        .await;
    let request_entry_id = receipt.entry_id.clone().expect("durable request");
    Arc::clone(&kernel_sink).complete_http_detached(
        principal.clone(),
        astrid_capsule::DetachedHttpCompletion {
            request: receipt,
            status: Some(200),
            body_hash: None,
            body_len: 0,
            complete: false,
            request_ids: Vec::new(),
            failure: None,
        },
    );
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        kernel_sink.shutdown_with_detached_http(),
    )
    .await
    .expect("audit drains");
    let entries = log.get_session_entries(&session).await.expect("entries");
    assert_eq!(
        entries
            .iter()
            .filter(|entry| matches!(
                &entry.action,
                AuditAction::HttpResponse { request_entry_id: Some(id), complete: false, .. }
                    if *id == request_entry_id
            ))
            .count(),
        1
    );
    Arc::clone(&kernel_sink).complete_http_detached(
        principal,
        astrid_capsule::DetachedHttpCompletion {
            request: HostAuditReceipt::default(),
            status: None,
            body_hash: None,
            body_len: 0,
            complete: false,
            request_ids: Vec::new(),
            failure: None,
        },
    );
    assert_eq!(kernel_sink.health().dropped_after_shutdown, 1);
    assert_eq!(kernel_sink.health().failed, 0);
    assert_eq!(
        log.get_session_entries(&session)
            .await
            .expect("entries")
            .len(),
        entries.len()
    );
}

/// The writer takes custody while the submitting runtime cannot poll tasks.
#[test]
fn http_completion_enters_writer_before_submitting_runtime_drop() {
    let log = Arc::new(AuditLog::in_memory(KeyPair::generate()));
    let session = SessionId::new();
    let kernel_sink = Arc::new(sink(&log, &session));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let principal = PrincipalId::new("alice").unwrap();
    let receipt = runtime.block_on(kernel_sink.commit(
        &principal,
        HostAuditEvent::HttpRequest(request("api.example.com")),
        HostAuditOutcome::Allowed,
    ));
    let request_id = receipt.entry_id.clone().expect("durable request");
    let body_hash = ContentHash::hash(b"partial response");
    {
        let _entered = runtime.enter();
        Arc::clone(&kernel_sink).complete_http_detached(
            principal,
            astrid_capsule::DetachedHttpCompletion {
                request: receipt,
                status: Some(200),
                body_hash: Some(body_hash),
                body_len: 16,
                complete: false,
                request_ids: Vec::new(),
                failure: None,
            },
        );
    }
    assert_eq!(
        kernel_sink.health().accepted,
        1,
        "writer already owns the completion"
    );
    drop(runtime);
    kernel_sink.shutdown();

    let reader = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let entries = reader.block_on(log.get_session_entries(&session)).unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|entry| matches!(
                &entry.action,
                AuditAction::HttpResponse {
                    request_entry_id: Some(id), body_hash: Some(hash), status: Some(200),
                    complete: false, ..
                } if *id == request_id && *hash == body_hash
            ))
            .count(),
        1
    );
    assert_eq!(kernel_sink.health().failed, 0);
}

/// Exercise the real kernel shutdown ordering and reopen the stored audit log.
#[tokio::test(flavor = "current_thread")]
async fn kernel_shutdown_persists_submitted_http_completion_before_close() {
    let temp = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(temp.path().join(".astrid"));
    let kernel = crate::test_kernel_with_home(home.clone()).await;
    let principal = PrincipalId::default();
    let receipt = kernel
        .audit_sink
        .commit(
            &principal,
            HostAuditEvent::HttpRequest(request("api.example.com")),
            HostAuditOutcome::Allowed,
        )
        .await;
    let request_id = receipt.entry_id.clone().expect("durable request");
    Arc::clone(&kernel.audit_sink).complete_http_detached(
        principal,
        astrid_capsule::DetachedHttpCompletion {
            request: receipt,
            status: Some(200),
            body_hash: None,
            body_len: 0,
            complete: false,
            request_ids: Vec::new(),
            failure: None,
        },
    );
    tokio::time::timeout(std::time::Duration::from_secs(10), kernel.shutdown(None))
        .await
        .expect("kernel closes after the audit drain");
    drop(kernel);
    let reopened = crate::test_kernel_with_home(home).await;
    let entries = reopened
        .audit_log
        .get_session_entries(&SessionId::SYSTEM)
        .await
        .unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|entry| matches!(
                &entry.action,
                AuditAction::HttpResponse { request_entry_id: Some(id), complete: false, .. }
                    if *id == request_id
            ))
            .count(),
        1
    );
    reopened.shutdown(None).await;
}

#[test]
fn off_runtime_http_completion_is_committed_before_return() {
    let log = Arc::new(AuditLog::in_memory(KeyPair::generate()));
    let session = SessionId::new();
    let kernel_sink = Arc::new(sink(&log, &session));
    let principal = PrincipalId::new("alice").unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let receipt = runtime.block_on(kernel_sink.commit(
        &principal,
        HostAuditEvent::HttpRequest(request("api.example.com")),
        HostAuditOutcome::Allowed,
    ));
    let request_id = receipt.entry_id.clone().expect("durable request");
    assert!(tokio::runtime::Handle::try_current().is_err());

    Arc::clone(&kernel_sink).complete_http_detached(
        principal,
        astrid_capsule::DetachedHttpCompletion {
            request: receipt,
            status: Some(202),
            body_hash: None,
            body_len: 0,
            complete: false,
            request_ids: Vec::new(),
            failure: None,
        },
    );
    let entries = runtime.block_on(log.get_session_entries(&session)).unwrap();
    assert!(entries.iter().any(|entry| matches!(
        &entry.action,
        AuditAction::HttpResponse { request_entry_id: Some(id), status: Some(202), .. }
            if *id == request_id
    )));
    assert_eq!(kernel_sink.health().accepted, 0, "append bypasses the lane");
    assert_eq!(kernel_sink.health().failed, 0);
    kernel_sink.shutdown();
}

async fn audited_request(sink: &dyn HostAuditSink, principal: &PrincipalId) -> HostAuditReceipt {
    sink.commit(
        principal,
        HostAuditEvent::HttpRequest(request("api.example.com")),
        HostAuditOutcome::Allowed,
    )
    .await
}

#[cfg(unix)]
#[test]
fn restart_reconciles_only_unanswered_http_requests_and_is_idempotent() {
    use astrid_core::dirs::{AstridHome, WorkspaceLayout};

    let temp = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(temp.path().join("runtime"));
    let executor = || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    };
    let boot = || {
        crate::Kernel::boot_configured_in_home(
            home.clone(),
            SessionId::new(),
            temp.path().to_owned(),
            std::collections::HashMap::new(),
            WorkspaceLayout::default(),
            |_| Ok(Default::default()),
        )
    };
    let first_runtime = executor();
    let (original, request_id, complete_id, reply_id) = first_runtime.block_on(async {
        let (first, _) = boot().await.unwrap();
        let actor = first
            .audit_sink
            .attributed(HostAuditActor {
                capsule_id: "restart-fixture".to_owned(),
                wasm_hash: Some(ContentHash::hash(b"restart-fixture")),
            })
            .unwrap();
        let principal = PrincipalId::default();
        let pending = audited_request(actor.as_ref(), &principal).await;
        let complete = audited_request(actor.as_ref(), &principal).await;
        let reply = actor
            .commit(
                &principal,
                HostAuditEvent::HttpResponse(HostHttpResponse {
                    request: &complete,
                    status: Some(204),
                    body_hash: None,
                    body_len: 0,
                    complete: true,
                    provider_request_ids: &[],
                }),
                HostAuditOutcome::Allowed,
            )
            .await;
        let request_id = pending.entry_id.unwrap();
        let original = first.audit_log.get(&request_id).await.unwrap().unwrap();
        let reply_id = reply.entry_id.unwrap();
        let complete_id = complete.entry_id.unwrap();
        drop(actor);
        first.shutdown(None).await;
        (original, request_id, complete_id, reply_id)
    });
    drop(first_runtime);

    for _ in 0..2 {
        executor().block_on(async {
            let (reopened, _) = boot().await.unwrap();
            assert_recovered_http_audit(&reopened, &original, &request_id, &complete_id, &reply_id)
                .await;
            reopened.shutdown(None).await;
        });
    }
}

#[cfg(unix)]
async fn assert_recovered_http_audit(
    reopened: &crate::Kernel,
    original: &astrid_audit::AuditEntry,
    request_id: &astrid_audit::AuditEntryId,
    complete_id: &astrid_audit::AuditEntryId,
    reply_id: &astrid_audit::AuditEntryId,
) {
    let principal = PrincipalId::default();
    let entries = reopened
        .audit_log
        .get_principal_entries(&original.session_id, Some(&principal))
        .await
        .unwrap();
    let linked = |id: astrid_audit::AuditEntryId| {
        entries.iter().filter(move |entry| {
            matches!(
                &entry.action,
                AuditAction::HttpResponse { request_entry_id: Some(link), .. } if *link == id
            )
        })
    };
    let mut recovered = linked(request_id.clone());
    let marker = recovered.next().expect("unanswered request reconciled");
    assert!(recovered.next().is_none(), "recovery must be idempotent");
    assert!(matches!(
        (&original.action, &marker.action),
        (
            AuditAction::HttpRequest { run_id, sequence, actor, .. },
            AuditAction::HttpResponse {
                run_id: recovered_run, sequence: recovered_seq, actor: recovered_actor,
                complete: false, status: None, body_hash: None, body_len: 0, ..
            },
        ) if run_id == recovered_run && sequence == recovered_seq && actor == recovered_actor
    ));
    assert!(matches!(
        &marker.outcome,
        AuditOutcome::Failure { error } if error == "HTTP outcome unknown after runtime restart"
    ));
    assert_eq!(
        marker.v2.as_ref().and_then(|seal| seal.principal_uid),
        original.v2.as_ref().and_then(|seal| seal.principal_uid),
    );
    assert_eq!(
        linked(complete_id.clone())
            .map(|entry| &entry.id)
            .collect::<Vec<_>>(),
        [reply_id]
    );
    assert!(
        reopened
            .audit_log
            .verify_chain(&original.session_id)
            .await
            .unwrap()
            .valid
    );
}

#[cfg(unix)]
mod crash {
    use super::*;
    use astrid_audit::AuditEntryId;
    use astrid_core::dirs::{AstridHome, WorkspaceLayout};
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    const CHILD_ROOT: &str = "ASTRID_HTTP_AUDIT_CRASH_FIXTURE";
    const REQUEST_ID: &str = "request-id";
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

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn kill_after_receipt(root: &Path) -> AuditEntryId {
        let mut child = ChildGuard(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "audit_sink::http_tests::crash::hold_committed_http_request",
                    "--ignored",
                    "--nocapture",
                ])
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
        serde_json::from_slice(&std::fs::read(root.join(REQUEST_ID)).unwrap()).unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restart_recovers_http_audit_after_process_kill() {
        let temp = tempfile::tempdir().unwrap();
        let request_id = kill_after_receipt(temp.path());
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
        let completed: Vec<_> = entries.iter().filter(|entry| matches!(
            &entry.action,
            AuditAction::HttpResponse { request_entry_id: Some(id), .. } if *id == request_id
        )).collect();
        assert_eq!(completed.len(), 1);
        let completion = completed[0];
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
        reopened.shutdown(None).await;
    }
}

#[tokio::test]
async fn detached_http_handoff_accounts_overflow_in_the_signed_chain() {
    let log = Arc::new(AuditLog::in_memory(KeyPair::generate()));
    let session = SessionId::new();
    let sink = Arc::new(KernelAuditSink::with_policy(
        Arc::clone(&log),
        session.clone(),
        HostAuditPolicy::from(&AuditConfig {
            host_coalesce_ms: 60_000,
            host_batch_max: 128,
            host_queue_capacity: 64,
            ..AuditConfig::default()
        }),
    ));
    let principal = PrincipalId::default();
    let receipt = sink
        .commit(
            &principal,
            HostAuditEvent::HttpRequest(request("api.example.com")),
            HostAuditOutcome::Allowed,
        )
        .await;
    let request_id = receipt.entry_id.clone().unwrap();
    for _ in 0..65 {
        Arc::clone(&sink).complete_http_detached(
            principal.clone(),
            astrid_capsule::DetachedHttpCompletion {
                request: receipt.clone(),
                status: Some(206),
                body_hash: None,
                body_len: 0,
                complete: false,
                request_ids: Vec::new(),
                failure: None,
            },
        );
    }
    assert_eq!(sink.health().queue_full, 1);
    sink.shutdown_with_detached_http().await;
    let entries = log
        .get_principal_entries(&session, Some(&principal))
        .await
        .unwrap();
    let individually_signed = entries
        .iter()
        .filter(|entry| {
            matches!(
                &entry.action,
                AuditAction::HttpResponse { request_entry_id: Some(id), status: Some(206), .. }
                    if *id == request_id
            )
        })
        .count();
    assert_eq!(individually_signed, 64);
    assert!(entries.iter().any(|entry| matches!(
        &entry.action,
        AuditAction::HostCallLoss { calls, reason } if calls.count == 1 && reason == "queue_full"
    )));
    assert!(log.verify_chain(&session).await.unwrap().valid);
}

#[tokio::test]
async fn cancelling_http_completion_wait_preserves_the_signed_response() {
    let log = Arc::new(AuditLog::in_memory(KeyPair::generate()));
    let session = SessionId::new();
    let sink = Arc::new(sink(&log, &session));
    let principal = PrincipalId::default();
    let receipt = audited_request(sink.as_ref(), &principal).await;
    let request_id = receipt.entry_id.clone().unwrap();
    let observer = Arc::clone(&sink).complete_http(
        principal.clone(),
        astrid_capsule::DetachedHttpCompletion {
            request: receipt,
            status: Some(206),
            body_hash: Some(ContentHash::hash(b"partial")),
            body_len: 7,
            complete: false,
            request_ids: Vec::new(),
            failure: Some("stopped after reading bytes".into()),
        },
    );
    assert_eq!(sink.health().accepted, 1);
    drop(observer);
    sink.shutdown_with_detached_http().await;
    let entries = log
        .get_principal_entries(&session, Some(&principal))
        .await
        .unwrap();
    let responses: Vec<_> = entries
        .iter()
        .filter(|entry| {
            matches!(
                &entry.action,
                AuditAction::HttpResponse {
                    request_entry_id: Some(id), status: Some(206), body_hash: Some(hash),
                    body_len: 7, complete: false, ..
                } if *id == request_id && *hash == ContentHash::hash(b"partial")
            )
        })
        .collect();
    assert_eq!(responses.len(), 1);
    assert!(matches!(
        &responses[0].outcome,
        AuditOutcome::Failure { error } if error == "stopped after reading bytes"
    ));
    assert!(log.verify_chain(&session).await.unwrap().valid);
}

#[tokio::test]
async fn http_completion_preserves_the_request_uid_after_alias_reuse() {
    let runtime_key = Arc::new(KeyPair::generate());
    let log = Arc::new(AuditLog::in_memory(Arc::clone(&runtime_key)));
    let session = SessionId::new();
    let directory = astrid_storage::PrincipalDirectory::default();
    let alias = PrincipalId::new("alice").unwrap();
    let original_uid = astrid_core::PrincipalUid::from_bytes([1; 32]);
    let replacement_uid = astrid_core::PrincipalUid::from_bytes([2; 32]);
    directory.register(alias.clone(), original_uid).unwrap();
    log.enable_entry_v2(astrid_audit::EntryV2Config {
        audit_key: Arc::new(KeyPair::generate()),
        genesis_roles: vec![(astrid_audit::KeyRole::AuditV1, runtime_key)],
        principals: Some(Arc::new(directory.clone())),
    })
    .await
    .unwrap();
    log.prepare_http_pending_index().await.unwrap();
    let sink = Arc::new(sink(&log, &session));
    let first = audited_request(sink.as_ref(), &alias).await;
    let second = audited_request(sink.as_ref(), &alias).await;
    directory
        .rename(original_uid, &alias, PrincipalId::new("renamed").unwrap())
        .unwrap();
    directory.register(alias.clone(), replacement_uid).unwrap();
    let completion = |request: HostAuditReceipt| astrid_capsule::DetachedHttpCompletion {
        request,
        status: Some(206),
        body_hash: None,
        body_len: 0,
        complete: false,
        request_ids: Vec::new(),
        failure: None,
    };
    Arc::clone(&sink)
        .complete_http(alias.clone(), completion(first))
        .await;
    Arc::clone(&sink).complete_http_detached(alias.clone(), completion(second));
    sink.shutdown_with_detached_http().await;

    let entries = log
        .get_principal_entries(&session, Some(&alias))
        .await
        .unwrap();
    assert_eq!(entries.len(), 4);
    assert!(
        entries.iter().all(
            |entry| entry.v2.as_ref().and_then(|seal| seal.principal_uid) == Some(original_uid)
        )
    );
    assert!(entries[0].is_completed_by_http_response(&entries[2]));
    assert!(entries[1].is_completed_by_http_response(&entries[3]));
    assert!(log.http_pending_page(None, 128).await.unwrap().is_empty());
    assert!(log.verify_chain(&session).await.unwrap().valid);
}

#[tokio::test]
async fn http_response_keeps_the_request_run_and_capsule_across_sinks() {
    let log = Arc::new(AuditLog::in_memory(KeyPair::generate()));
    let session = SessionId::new();
    let principal = PrincipalId::default();
    let original = sink(&log, &session);
    let original_actor = original
        .attributed(HostAuditActor {
            capsule_id: "original".into(),
            wasm_hash: Some(ContentHash::hash(b"original component")),
        })
        .unwrap();
    let reserved = audited_request(original_actor.as_ref(), &principal).await;
    let second = audited_request(original_actor.as_ref(), &principal).await;
    let replacement = sink(&log, &session);
    let replacement_actor = replacement
        .attributed(HostAuditActor {
            capsule_id: "replacement".into(),
            wasm_hash: Some(ContentHash::hash(b"replacement component")),
        })
        .unwrap();
    let completion = |request: HostAuditReceipt| astrid_capsule::DetachedHttpCompletion {
        request,
        status: Some(204),
        body_hash: None,
        body_len: 0,
        complete: true,
        request_ids: Vec::new(),
        failure: None,
    };
    Arc::clone(&replacement_actor)
        .complete_http(principal.clone(), completion(reserved))
        .await;
    replacement_actor.complete_http_detached(principal.clone(), completion(second));
    replacement.shutdown_with_detached_http().await;
    original.shutdown();
    let entries = log
        .get_principal_entries(&session, Some(&principal))
        .await
        .unwrap();
    assert_eq!(entries.len(), 4);
    assert!(entries[0].is_completed_by_http_response(&entries[2]));
    assert!(entries[1].is_completed_by_http_response(&entries[3]));
    assert!(log.verify_chain(&session).await.unwrap().valid);
}

mod detached_shutdown_tests;
