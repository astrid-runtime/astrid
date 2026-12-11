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
    let receipt = sink
        .commit(
            &principal,
            HostAuditEvent::HttpRequest(request("api.example.com")),
            HostAuditOutcome::Allowed,
        )
        .await;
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

/// A store that fails the first mutation after it is armed, then passes
/// everything through.
struct FailNextMutationStore {
    inner: MemoryKvStore,
    armed: AtomicBool,
    failed: AtomicBool,
}

impl FailNextMutationStore {
    fn fail_if_armed(&self) -> StorageResult<()> {
        if self.armed.load(Ordering::SeqCst) && !self.failed.swap(true, Ordering::SeqCst) {
            return Err(StorageError::Internal(
                "injected next mutation failure".to_owned(),
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl KvStore for FailNextMutationStore {
    fn supports_atomic_batch(&self) -> bool {
        self.inner.supports_atomic_batch()
    }

    async fn get(&self, namespace: &str, key: &str) -> StorageResult<Option<Vec<u8>>> {
        self.inner.get(namespace, key).await
    }

    async fn set(&self, namespace: &str, key: &str, value: Vec<u8>) -> StorageResult<()> {
        self.fail_if_armed()?;
        self.inner.set(namespace, key, value).await
    }

    async fn delete(&self, namespace: &str, key: &str) -> StorageResult<bool> {
        self.fail_if_armed()?;
        self.inner.delete(namespace, key).await
    }

    async fn exists(&self, namespace: &str, key: &str) -> StorageResult<bool> {
        self.inner.exists(namespace, key).await
    }

    async fn list_keys(&self, namespace: &str) -> StorageResult<Vec<String>> {
        self.inner.list_keys(namespace).await
    }

    async fn compare_and_swap(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&[u8]>,
        new: Vec<u8>,
    ) -> StorageResult<bool> {
        self.fail_if_armed()?;
        self.inner
            .compare_and_swap(namespace, key, expected, new)
            .await
    }

    async fn clear_namespace(&self, namespace: &str) -> StorageResult<u64> {
        self.fail_if_armed()?;
        self.inner.clear_namespace(namespace).await
    }

    async fn apply_batch(&self, batch: &KvMutationBatch) -> StorageResult<KvBatchOutcome> {
        self.fail_if_armed()?;
        self.inner.apply_batch(batch).await
    }
}

/// A detached completion whose direct append returns no durable entry is
/// handed to the writer, which retries it, instead of being dropped with only
/// a failed counter.
#[test]
fn an_off_runtime_completion_is_handed_to_the_writer_when_its_append_fails() {
    let store = Arc::new(FailNextMutationStore {
        inner: MemoryKvStore::new(),
        armed: AtomicBool::new(false),
        failed: AtomicBool::new(false),
    });
    let log = Arc::new(
        AuditLog::open_with_kv_store(Arc::clone(&store) as Arc<dyn KvStore>, KeyPair::generate())
            .expect("open audit log"),
    );
    let session = SessionId::new();
    let kernel_sink = Arc::new(sink(&log, &session));
    let principal = PrincipalId::new("alice").expect("principal");

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let receipt = runtime.block_on(kernel_sink.commit(
        &principal,
        HostAuditEvent::HttpRequest(request("api.example.com")),
        HostAuditOutcome::Allowed,
    ));
    let request_id = receipt.entry_id.clone().expect("durable request");

    // Arm the fault after the request is durable, so only the completion's
    // direct append fails.
    store.armed.store(true, Ordering::SeqCst);
    Arc::clone(&kernel_sink).complete_http_detached(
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

    runtime.block_on(async {
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            kernel_sink.shutdown_with_detached_http(),
        )
        .await
        .expect("audit drains");
    });
    let entries = runtime
        .block_on(log.get_session_entries(&session))
        .expect("entries");
    assert_eq!(
        entries
            .iter()
            .filter(|entry| matches!(
                &entry.action,
                AuditAction::HttpResponse {
                    request_entry_id: Some(id),
                    status: Some(200),
                    ..
                } if *id == request_id
            ))
            .count(),
        1,
        "the handed-off completion must reach the chain"
    );
    assert_eq!(
        kernel_sink.health().failed,
        0,
        "a handed-off completion is not a failed one"
    );
}

/// Shutdown waits for an admitted detached completion.
///
/// While the permit is held the fence stays pending and the lane stays
/// `Open`, so that poll has not asked the writer to stop. The fence closes
/// only after the permit drops, and the writer is gone afterwards. The
/// pending poll does not read `worker_alive`: that flag stays false until the
/// writer thread has been scheduled, which this poll does not do.
#[tokio::test(flavor = "current_thread")]
async fn shutdown_waits_for_an_admitted_detached_completion() {
    let log = Arc::new(AuditLog::in_memory(KeyPair::generate()));
    let session = SessionId::new();
    let kernel_sink = Arc::new(sink(&log, &session));

    let permit = kernel_sink
        .detached_http
        .admit()
        .expect("admit a completion");
    let shutdown = kernel_sink.shutdown_with_detached_http();
    tokio::pin!(shutdown);
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(
        shutdown.as_mut().poll(&mut context).is_pending(),
        "the fence must not close while a completion is admitted"
    );
    assert_eq!(
        kernel_sink.queue.shared.lanes().lifecycle,
        super::lane::Lifecycle::Open,
        "the first poll must not ask the writer to stop"
    );
    drop(permit);

    tokio::time::timeout(std::time::Duration::from_secs(5), shutdown)
        .await
        .expect("the fence closes once the permit drops");
    assert!(
        !kernel_sink.health().worker_alive,
        "the writer is gone once the fence closes"
    );
}

/// An awaited completion returns only after its entry is durable, so a guest
/// response is released by the write itself and not by the writer stopping.
#[tokio::test(flavor = "current_thread")]
async fn an_awaited_completion_is_released_by_its_durable_entry() {
    let log = Arc::new(AuditLog::in_memory(KeyPair::generate()));
    let session = SessionId::new();
    let kernel_sink = Arc::new(sink(&log, &session));
    let principal = PrincipalId::new("alice").expect("principal");
    let receipt = kernel_sink
        .commit(
            &principal,
            HostAuditEvent::HttpRequest(request("api.example.com")),
            HostAuditOutcome::Allowed,
        )
        .await;
    let request_id = receipt.entry_id.clone().expect("durable request");

    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        Arc::clone(&kernel_sink).complete_http(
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
        ),
    )
    .await
    .expect("the awaited completion is released");

    let entries = log.get_session_entries(&session).await.expect("entries");
    assert_eq!(
        entries
            .iter()
            .filter(|entry| matches!(
                &entry.action,
                AuditAction::HttpResponse {
                    request_entry_id: Some(id),
                    ..
                } if *id == request_id
            ))
            .count(),
        1,
        "the entry is readable when the wait returns"
    );
    assert_eq!(kernel_sink.health().persisted, 1);
    kernel_sink.shutdown();
}
