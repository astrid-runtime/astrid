//! Detached and awaited HTTP completions during writer shutdown.

use super::*;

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
        super::super::lane::Lifecycle::Open,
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
