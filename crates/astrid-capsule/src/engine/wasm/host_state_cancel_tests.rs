//! Tests for per-principal cancellation-token scoping on `HostState`.
//!
//! An explicit system runtime can serve N principal views. Releasing ONE view
//! must interrupt exactly that principal's in-flight blocking host calls
//! without cancelling the singleton the others still use. Split from
//! `host_state_tests.rs` to keep both under the 1000-line CI cap; included
//! via `#[path]` from `host_state.rs`.

use std::sync::Arc;

use tokio::sync::Semaphore;

use super::super::test_fixtures::minimal_host_state;
use super::super::{
    PrincipalInvocationTracker, QuiescenceObservationHook, cancel_principal_token,
    install_principal_overlays_sync, resume_principal_token,
};
use crate::engine::wasm::bindings::astrid::elicit::host::Host as ElicitHost;
use crate::engine::wasm::bindings::astrid::fs::host::{ErrorCode as FsError, Host as FsHost};
use crate::engine::wasm::bindings::astrid::kv::host::{ErrorCode as KvError, Host as KvHost};
use astrid_events::ipc::Topic;

fn alice() -> astrid_core::PrincipalId {
    astrid_core::PrincipalId::new("agent-alice").expect("valid principal")
}

struct BlockingSetStore {
    block_first_set: std::sync::atomic::AtomicBool,
    inner: astrid_storage::MemoryKvStore,
    entered: Arc<tokio::sync::Barrier>,
    release: Arc<tokio::sync::Barrier>,
}

#[async_trait::async_trait]
impl astrid_storage::KvStore for BlockingSetStore {
    async fn get(
        &self,
        namespace: &str,
        key: &str,
    ) -> astrid_storage::StorageResult<Option<Vec<u8>>> {
        self.inner.get(namespace, key).await
    }
    async fn set(
        &self,
        namespace: &str,
        key: &str,
        value: Vec<u8>,
    ) -> astrid_storage::StorageResult<()> {
        if self
            .block_first_set
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            self.entered.wait().await;
            self.release.wait().await;
        }
        self.inner.set(namespace, key, value).await
    }
    async fn delete(&self, namespace: &str, key: &str) -> astrid_storage::StorageResult<bool> {
        self.inner.delete(namespace, key).await
    }
    async fn exists(&self, namespace: &str, key: &str) -> astrid_storage::StorageResult<bool> {
        self.inner.exists(namespace, key).await
    }
    async fn list_keys(&self, namespace: &str) -> astrid_storage::StorageResult<Vec<String>> {
        self.inner.list_keys(namespace).await
    }
    async fn list_keys_with_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> astrid_storage::StorageResult<Vec<String>> {
        self.inner.list_keys_with_prefix(namespace, prefix).await
    }
    async fn compare_and_swap(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&[u8]>,
        new: Vec<u8>,
    ) -> astrid_storage::StorageResult<bool> {
        self.inner
            .compare_and_swap(namespace, key, expected, new)
            .await
    }
    async fn clear_namespace(&self, namespace: &str) -> astrid_storage::StorageResult<u64> {
        self.inner.clear_namespace(namespace).await
    }
    async fn clear_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> astrid_storage::StorageResult<u64> {
        self.inner.clear_prefix(namespace, prefix).await
    }
}

fn msg_from(principal: &astrid_core::PrincipalId) -> astrid_events::ipc::IpcMessage {
    astrid_events::ipc::IpcMessage::new(
        Topic::from_raw("some.v1.event"),
        astrid_events::ipc::IpcPayload::RawJson(serde_json::json!({})),
        uuid::Uuid::new_v4(),
    )
    .with_principal(principal.to_string())
}

/// (a) A wait blocked under principal A's EFFECTIVE token unblocks with the
/// cancelled outcome (`None`) when A's per-principal token is cancelled on
/// view release — while the instance token, and with it every other
/// principal's work, stays uncancelled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn view_release_cancel_unblocks_principal_wait_without_instance_cancel() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let a = alice();
    assert!(install_principal_overlays_sync(&mut state, Some(&a)));

    let wait_token = state.effective_cancel_token();
    let semaphore = Arc::new(Semaphore::new(1));
    let waiter = tokio::spawn(async move {
        // The same primitive every converted host wait site rides on.
        crate::engine::wasm::host::util::bounded_await_cancellable(
            &semaphore,
            &wait_token,
            std::future::pending::<()>(),
        )
        .await
    });

    cancel_principal_token(&state.principal_cancel_tokens, &state.cancel_token, &a);

    let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
        .await
        .expect("wait must unblock promptly after the per-principal cancel")
        .expect("waiter task joined");
    assert!(
        outcome.is_none(),
        "the blocked wait must resolve to the cancelled outcome"
    );
    assert!(
        !state.cancel_token.is_cancelled(),
        "the instance token must stay uncancelled — other principals' work survives"
    );
}

/// (b) A late invocation after unregister must keep the retirement tombstone;
/// only explicit view re-registration may mint a fresh token.
#[test]
fn retired_overlay_stays_cancelled_until_explicit_resume() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut state = minimal_host_state(rt.handle().clone());
    let a = alice();

    assert!(install_principal_overlays_sync(&mut state, Some(&a)));
    let first = state.effective_cancel_token();
    cancel_principal_token(&state.principal_cancel_tokens, &state.cancel_token, &a);
    assert!(first.is_cancelled(), "release must cancel the live token");

    // A late invocation that lost the unregister race remains cancelled.
    assert!(install_principal_overlays_sync(&mut state, Some(&a)));
    assert!(state.effective_cancel_token().is_cancelled());

    // A legitimate delete-then-recreate crosses an explicit registration edge.
    resume_principal_token(&state.principal_cancel_tokens, &a);
    assert!(install_principal_overlays_sync(&mut state, Some(&a)));
    assert!(
        !state.effective_cancel_token().is_cancelled(),
        "a re-registered principal must get a fresh, uncancelled token"
    );
}

/// (c) A principal-less context's effective token IS the instance token:
/// its waits die only on full unload (today's behaviour), never on another
/// principal's view release.
#[test]
fn principal_less_context_uses_instance_token() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut state = minimal_host_state(rt.handle().clone());
    install_principal_overlays_sync(&mut state, None);
    assert!(state.invocation_cancel_token.is_none());

    let effective = state.effective_cancel_token();
    assert!(!effective.is_cancelled());
    state.cancel_token.cancel();
    assert!(
        effective.is_cancelled(),
        "the principal-less fallback must be the instance token itself"
    );
}

/// A full-instance cancel (unload/replace/shutdown) must still cascade into
/// every per-principal child token — per-principal scoping narrows the
/// view-release path, never the teardown path.
#[test]
fn full_instance_cancel_cascades_to_principal_tokens() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut state = minimal_host_state(rt.handle().clone());
    assert!(install_principal_overlays_sync(&mut state, Some(&alice())));

    let per_principal = state.effective_cancel_token();
    state.cancel_token.cancel();
    assert!(
        per_principal.is_cancelled(),
        "instance cancel must cascade to per-principal child tokens"
    );
}

/// The recv pump re-arm: a DEPARTED principal's cancelled token persisted on
/// the run-loop Store must be cleared (falling back to the alive instance
/// token) so `ipc::recv` keeps draining every other principal's messages —
/// but a cancelled INSTANCE token (full teardown) keeps the short-circuit.
#[test]
fn clear_stale_invocation_cancel_token_rearms_only_while_instance_alive() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();

    // Departed principal, instance alive: clear and fall back.
    let mut state = minimal_host_state(rt.handle().clone());
    let a = alice();
    assert!(install_principal_overlays_sync(&mut state, Some(&a)));
    cancel_principal_token(&state.principal_cancel_tokens, &state.cancel_token, &a);
    state.clear_stale_invocation_cancel_token();
    assert!(
        state.invocation_cancel_token.is_none(),
        "the local overlay must clear so the shared pump can receive another caller"
    );
    assert!(!state.effective_cancel_token().is_cancelled());
    state.install_recv_invocation_context(&msg_from(&a));
    assert!(
        state.effective_cancel_token().is_cancelled(),
        "a queued retired-principal message must restore the tombstone"
    );

    // Explicit registration reopens the identity.
    resume_principal_token(&state.principal_cancel_tokens, &a);
    assert!(install_principal_overlays_sync(&mut state, Some(&a)));
    state.clear_stale_invocation_cancel_token();
    assert!(
        state.invocation_cancel_token.is_some(),
        "a live per-principal token must survive the re-arm check"
    );

    // Full teardown (instance token cancelled): the short-circuit is desired.
    let mut torn_down = minimal_host_state(rt.handle().clone());
    assert!(install_principal_overlays_sync(&mut torn_down, Some(&a)));
    torn_down.cancel_token.cancel();
    torn_down.clear_stale_invocation_cancel_token();
    assert!(
        torn_down.invocation_cancel_token.is_some(),
        "full-unload cancellation must keep short-circuiting every wait"
    );
    assert!(torn_down.effective_cancel_token().is_cancelled());
}

/// The recv fast path must not mint authority after unregister. Explicit view
/// registration is the only operation that may reopen the principal.
#[test]
fn recv_fast_path_refreshes_token_after_view_release_cancel() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut state = minimal_host_state(rt.handle().clone());
    let a = alice();

    state.install_recv_invocation_context(&msg_from(&a));
    let first = state.effective_cancel_token();
    cancel_principal_token(&state.principal_cancel_tokens, &state.cancel_token, &a);
    assert!(first.is_cancelled());

    // Same principal publishes after unregister, without a registration edge.
    state.install_recv_invocation_context(&msg_from(&a));
    assert!(
        state
            .invocation_cancel_token
            .as_ref()
            .is_some_and(tokio_util::sync::CancellationToken::is_cancelled),
        "the fast path must preserve the retirement tombstone"
    );

    resume_principal_token(&state.principal_cancel_tokens, &a);
    state.install_recv_invocation_context(&msg_from(&a));
    assert!(!state.effective_cancel_token().is_cancelled());
}

#[tokio::test]
async fn retirement_fence_rejects_late_admission_and_drains_existing_call() {
    let tracker = Arc::new(PrincipalInvocationTracker::default());
    let principal = alice();
    let admitted = tracker.begin(&principal).expect("initial admission");
    tracker.retire(&principal);
    assert!(
        tracker.begin(&principal).is_none(),
        "late work must be fenced"
    );

    let waiter = {
        let tracker = Arc::clone(&tracker);
        let principal = principal.clone();
        tokio::spawn(async move { tracker.wait_for_quiescence(&principal).await })
    };
    tokio::task::yield_now().await;
    assert!(
        !waiter.is_finished(),
        "retirement must wait for admitted work"
    );
    drop(admitted);
    waiter.await.unwrap();

    tracker.resume(&principal);
    assert!(tracker.begin(&principal).is_some());
}

#[tokio::test]
async fn stale_runtime_owner_cannot_install_replacement_kv_overlay() {
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let alias = alice();
    let uid = state.principal_directory.uid_for(&alias).unwrap();
    state.runtime_owner_uid = Some(uid);
    assert!(install_principal_overlays_sync(&mut state, Some(&alias)));
    let stale_uid = astrid_core::PrincipalUid::from_bytes([0x97; 32]);
    assert_ne!(uid, stale_uid);
    state.runtime_owner_uid = Some(stale_uid);
    assert!(!install_principal_overlays_sync(&mut state, Some(&alias)));
    assert!(state.invocation_kv.is_none());
    assert!(state.invocation_secret_store.is_none());
}

#[test]
fn retired_principal_loses_kv_fs_and_secret_host_authority_without_harming_peer() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut state = minimal_host_state(rt.handle().clone());
    let a = alice();
    let bob = astrid_core::PrincipalId::new("agent-bob").unwrap();

    assert!(install_principal_overlays_sync(&mut state, Some(&a)));
    KvHost::kv_set(&mut state, "before".into(), b"allowed".to_vec()).unwrap();
    cancel_principal_token(&state.principal_cancel_tokens, &state.cancel_token, &a);

    assert!(matches!(
        KvHost::kv_set(&mut state, "after".into(), b"denied".to_vec()),
        Err(KvError::Unknown(_))
    ));
    assert!(matches!(
        KvHost::kv_get(&mut state, "before".into()),
        Err(KvError::Unknown(_))
    ));
    assert!(matches!(
        KvHost::kv_delete(&mut state, "before".into()),
        Err(KvError::Unknown(_))
    ));
    assert!(matches!(
        KvHost::kv_list_keys(&mut state, String::new()),
        Err(KvError::Unknown(_))
    ));
    assert!(matches!(
        KvHost::kv_list_keys_page(&mut state, String::new(), None, 1),
        Err(KvError::Unknown(_))
    ));
    assert!(matches!(
        KvHost::kv_clear_prefix(&mut state, String::new()),
        Err(KvError::Unknown(_))
    ));
    assert!(matches!(
        KvHost::kv_cas(&mut state, "after".into(), None, vec![1]),
        Err(KvError::Unknown(_))
    ));
    assert!(matches!(
        FsHost::write_file(
            &mut state,
            "cwd://retired-effect".into(),
            b"denied".to_vec()
        ),
        Err(FsError::CapabilityDenied)
    ));
    assert!(ElicitHost::has_secret(&mut state, "token".into()).is_err());

    // The same shared Store may subsequently serve a peer. Installing Bob's
    // overlay selects his independent live token; Alice's tombstone remains.
    assert!(install_principal_overlays_sync(&mut state, Some(&bob)));
    KvHost::kv_set(&mut state, "peer".into(), b"alive".to_vec()).unwrap();
    assert_eq!(
        KvHost::kv_get(&mut state, "peer".into()).unwrap(),
        Some(b"alive".to_vec())
    );
    assert!(!state.cancel_token.is_cancelled());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retirement_waits_for_admitted_recv_kv_effect_before_reclamation() {
    let tracker = Arc::new(PrincipalInvocationTracker::default());
    let entered = Arc::new(tokio::sync::Barrier::new(2));
    let release = Arc::new(tokio::sync::Barrier::new(2));
    let backend: Arc<dyn astrid_storage::KvStore> = Arc::new(BlockingSetStore {
        block_first_set: true.into(),
        inner: astrid_storage::MemoryKvStore::new(),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let a = alice();
    state.principal_invocations = Some(Arc::clone(&tracker));
    state.invocation_kv = Some(astrid_storage::ScopedKvStore::new(backend, "alice:test").unwrap());
    assert!(install_principal_overlays_sync(&mut state, Some(&a)));
    // Restore the barrier backend after overlay installation selected the
    // production principal store.
    let backend: Arc<dyn astrid_storage::KvStore> = Arc::new(BlockingSetStore {
        block_first_set: true.into(),
        inner: astrid_storage::MemoryKvStore::new(),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });
    state.invocation_kv = Some(astrid_storage::ScopedKvStore::new(backend, "alice:test").unwrap());

    let mut operation = tokio::spawn(async move {
        let result = KvHost::kv_set(&mut state, "effect".into(), b"committed".to_vec());
        (state, result)
    });
    if tokio::time::timeout(std::time::Duration::from_secs(5), entered.wait())
        .await
        .is_err()
    {
        operation.abort();
        panic!("KV effect must reach the storage mutation barrier");
    }
    tracker.retire(&a);
    let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
    let mut draining = {
        let tracker = Arc::clone(&tracker);
        let a = a.clone();
        tokio::spawn(async move {
            tracker
                .wait_for_quiescence_with_observation_hook(
                    &a,
                    QuiescenceObservationHook {
                        observed: observed_tx,
                        resume: resume_rx,
                    },
                )
                .await;
        })
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), observed_rx)
        .await
        .expect("quiescence waiter must sample the admitted KV effect")
        .expect("quiescence observation channel must remain open");

    if tokio::time::timeout(std::time::Duration::from_secs(5), release.wait())
        .await
        .is_err()
    {
        operation.abort();
        panic!("KV effect must rendezvous at the release barrier");
    }
    let (mut state, result) =
        match tokio::time::timeout(std::time::Duration::from_secs(5), &mut operation).await {
            Ok(joined) => joined.unwrap(),
            Err(_) => {
                operation.abort();
                panic!("released KV effect must complete");
            },
        };
    result.unwrap();
    resume_tx
        .send(())
        .expect("quiescence waiter must remain paused until the KV effect drains");
    if tokio::time::timeout(std::time::Duration::from_secs(5), &mut draining)
        .await
        .is_err()
    {
        draining.abort();
        panic!("quiescence must complete after the KV effect drains");
    }

    let bob = astrid_core::PrincipalId::new("agent-bob-barrier").unwrap();
    tracker.resume(&bob);
    assert!(install_principal_overlays_sync(&mut state, Some(&bob)));
    assert!(
        state.begin_host_operation().is_ok(),
        "peer authority remains live"
    );
}

#[tokio::test]
async fn quiescence_wait_registers_before_sampling_active_operations() {
    let tracker = Arc::new(PrincipalInvocationTracker::default());
    let principal = alice();
    let admitted = tracker
        .begin(&principal)
        .expect("principal operation should be admitted");
    tracker.retire(&principal);

    let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
    let waiting_tracker = Arc::clone(&tracker);
    let waiting_principal = principal.clone();
    let waiter = tokio::spawn(async move {
        waiting_tracker
            .wait_for_quiescence_with_observation_hook(
                &waiting_principal,
                QuiescenceObservationHook {
                    observed: observed_tx,
                    resume: resume_rx,
                },
            )
            .await;
    });

    observed_rx
        .await
        .expect("waiter should observe the active operation");
    // Drop the final guard in the exact historical lost-wakeup window: after
    // the waiter sampled a non-zero count, but before it awaits notification.
    drop(admitted);
    resume_tx
        .send(())
        .expect("waiter should remain paused at the observation hook");

    tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
        .await
        .expect("registered notification must wake quiescence")
        .expect("quiescence task should join");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn device_retirement_drains_kv_and_all_seven_imports_reject_the_old_registration() {
    use astrid_core::profile::{AuthMethod, DeviceKey, DeviceKeyId, DeviceScope, PrincipalProfile};

    let dir = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(dir.path());
    let principal = alice();
    let device = || DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
    let first = device();
    let replacement = device();
    let key = DeviceKeyId::new(first.key_id.clone()).unwrap();
    let mut profile = PrincipalProfile::default();
    profile.auth.methods.push(AuthMethod::Keypair);
    profile.add_device(first.clone());
    profile.save(&home, &principal).unwrap();
    let cache = Arc::new(crate::profile_cache::PrincipalProfileCache::with_home(
        home.clone(),
    ));
    let entered = Arc::new(tokio::sync::Barrier::new(2));
    let release = Arc::new(tokio::sync::Barrier::new(2));
    let backend = Arc::new(BlockingSetStore {
        block_first_set: true.into(),
        inner: astrid_storage::MemoryKvStore::new(),
        entered: entered.clone(),
        release: release.clone(),
    });
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.profile_cache = Some(cache.clone());
    state.invocation_kv = Some(astrid_storage::ScopedKvStore::new(backend, "alice:test").unwrap());
    let mut caller = msg_from(&principal).with_device_key_id(first.key_id);
    caller.device_registration_id = first.registration_id.map(Into::into);
    state.caller_context = Some(caller);
    let sessions = state.device_sessions.clone();

    let operation = tokio::spawn(async move {
        let result = KvHost::kv_set(&mut state, "sentinel".into(), vec![7]);
        (state, result)
    });
    let timeout = std::time::Duration::from_secs(5);
    tokio::time::timeout(timeout, entered.wait())
        .await
        .expect("backend entered");
    profile.auth.public_keys.clear();
    profile.save(&home, &principal).unwrap();
    cache.invalidate(&principal);
    let mut retirement = std::pin::pin!(sessions.retire(&principal, &key));
    tokio::select! {
        biased;
        result = &mut retirement => panic!("acknowledged pending backend write: {result:?}"),
        () = std::future::ready(()) => {}
    }
    release.wait().await;
    let (mut state, result) = tokio::time::timeout(timeout, operation)
        .await
        .unwrap()
        .unwrap();
    result.unwrap();
    tokio::time::timeout(timeout, retirement)
        .await
        .unwrap()
        .unwrap();

    profile.add_device(replacement.clone());
    profile.save(&home, &principal).unwrap();
    cache.invalidate(&principal);
    assert!(KvHost::kv_get(&mut state, "sentinel".into()).is_err());
    assert!(KvHost::kv_set(&mut state, "sentinel".into(), vec![8]).is_err());
    assert!(KvHost::kv_delete(&mut state, "sentinel".into()).is_err());
    assert!(KvHost::kv_list_keys(&mut state, String::new()).is_err());
    assert!(KvHost::kv_list_keys_page(&mut state, String::new(), None, 32).is_err());
    assert!(KvHost::kv_clear_prefix(&mut state, "sent".into()).is_err());
    assert!(KvHost::kv_cas(&mut state, "sentinel".into(), Some(vec![7]), vec![9]).is_err());
    state
        .caller_context
        .as_mut()
        .unwrap()
        .device_registration_id = replacement.registration_id.map(Into::into);
    assert_eq!(
        KvHost::kv_get(&mut state, "sentinel".into()).unwrap(),
        Some(vec![7])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guest_kv_requires_the_publishing_device_to_still_be_active() {
    use astrid_core::profile::{AuthMethod, DeviceKey, DeviceScope, PrincipalProfile};

    let tmp = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(tmp.path());
    let principal = alice();
    let device = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
    let mut profile = PrincipalProfile::default();
    profile.auth.methods.push(AuthMethod::Keypair);
    profile.auth.public_keys.push(device.clone());
    profile.save(&home, &principal).unwrap();
    let cache = Arc::new(crate::profile_cache::PrincipalProfileCache::with_home(
        home.clone(),
    ));
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.profile_cache = Some(cache.clone());
    state.invocation_kv = Some(state.kv.clone());
    let mut caller = msg_from(&principal).with_device_key_id(device.key_id);
    caller.device_registration_id = device.registration_id.map(Into::into);
    state.caller_context = Some(caller);
    KvHost::kv_set(&mut state, "saved".into(), vec![1]).unwrap();
    profile.auth.public_keys.clear();
    profile.save(&home, &principal).unwrap();
    cache.invalidate(&principal);
    assert!(KvHost::kv_get(&mut state, "saved".into()).is_err());
    assert!(KvHost::kv_set(&mut state, "saved".into(), vec![2]).is_err());
    assert!(KvHost::kv_delete(&mut state, "saved".into()).is_err());
    assert!(KvHost::kv_list_keys(&mut state, String::new()).is_err());
    assert!(KvHost::kv_list_keys_page(&mut state, String::new(), None, 10).is_err());
    assert!(KvHost::kv_clear_prefix(&mut state, String::new()).is_err());
    assert!(KvHost::kv_cas(&mut state, "saved".into(), Some(vec![1]), vec![2]).is_err());
    state.caller_context = Some(msg_from(&principal));
    assert_eq!(
        KvHost::kv_get(&mut state, "saved".into()).unwrap(),
        Some(vec![1])
    );
}

#[derive(Default)]
struct FilesystemAudit {
    admitted: tokio::sync::Notify,
    events: std::sync::Mutex<Vec<(&'static str, String)>>,
}

impl crate::audit_sink::HostAuditSink for FilesystemAudit {
    fn record(
        &self,
        _: &astrid_core::PrincipalId,
        event: crate::audit_sink::HostAuditEvent<'_>,
        outcome: crate::audit_sink::HostAuditOutcome<'_>,
    ) {
        use crate::audit_sink::HostAuditOutcome;
        let label = match outcome {
            HostAuditOutcome::Denied(_) => "denied",
            HostAuditOutcome::Allowed => "allowed",
            HostAuditOutcome::Failed(_) => "failed",
        };
        self.events
            .lock()
            .unwrap()
            .push((label, format!("{event:?}")));
    }

    fn admit(
        &self,
        _: &astrid_core::PrincipalId,
        event: crate::audit_sink::HostAuditEvent<'_>,
    ) -> Result<(), crate::audit_sink::HostAuditRefusal> {
        self.events
            .lock()
            .unwrap()
            .push(("admit", format!("{event:?}")));
        self.admitted.notify_one();
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn filesystem_rechecks_device_after_wait_and_rejects_revoked_path_operations() {
    use crate::engine::wasm::host_state::{PrincipalMount, PrincipalMountLocation};
    use astrid_core::profile::{AuthMethod, DeviceKey, DeviceScope, PrincipalProfile};

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("workspace");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("marker"), b"original").unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(directory.path());
    let principal = alice();
    let device = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
    let mut profile = PrincipalProfile::default();
    profile.auth.methods.push(AuthMethod::Keypair);
    profile.auth.public_keys.push(device.clone());
    profile.save(&home, &principal).unwrap();
    let cache = Arc::new(crate::profile_cache::PrincipalProfileCache::with_home(
        home.clone(),
    ));
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.profile_cache = Some(cache.clone());
    let mut caller = msg_from(&principal).with_device_key_id(device.key_id.clone());
    caller.device_registration_id = device.registration_id.map(Into::into);
    state.caller_context = Some(caller);
    let handle = astrid_capabilities::DirHandle::new();
    state.workspace = Some(PrincipalMount {
        location: PrincipalMountLocation::Native(root.clone()),
        vfs: Arc::new(astrid_vfs::HostVfs::with_registered_dir(handle.clone(), &root).unwrap()),
        handle,
    });
    state.workspace_root = root.clone();
    assert_eq!(state.read_file("marker".into()).unwrap(), b"original");

    let admitted = Arc::new(FilesystemAudit::default());
    state.audit_sink = Some(admitted.clone());
    state.blocking_semaphore = Arc::new(Semaphore::new(1));
    let permit = state
        .blocking_semaphore
        .clone()
        .acquire_owned()
        .await
        .unwrap();
    let writer = tokio::spawn(async move {
        let result = state.write_file("marker".into(), b"updated".to_vec());
        (result, state)
    });
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        admitted.admitted.notified(),
    )
    .await
    .unwrap();
    profile.auth.public_keys.clear();
    let replacement = DeviceKey::new(device.pubkey.clone(), DeviceScope::Full, None, 0);
    assert_ne!(replacement.registration_id, device.registration_id);
    profile.add_device(replacement);
    profile.save(&home, &principal).unwrap();
    cache.invalidate(&principal);
    drop(permit);
    let (result, mut state) = writer.await.unwrap();
    assert!(matches!(result, Err(FsError::CapabilityDenied)));
    assert!(matches!(
        state.fs_exists("marker".into()),
        Err(FsError::CapabilityDenied)
    ));
    assert!(matches!(
        state.fs_mkdir("dir".into()),
        Err(FsError::CapabilityDenied)
    ));
    assert!(matches!(
        state.fs_mkdir_all("nested/dir".into()),
        Err(FsError::CapabilityDenied)
    ));
    assert!(matches!(
        state.fs_readdir(".".into()),
        Err(FsError::CapabilityDenied)
    ));
    assert!(matches!(
        state.fs_stat("marker".into()),
        Err(FsError::CapabilityDenied)
    ));
    assert!(matches!(
        state.fs_unlink("marker".into()),
        Err(FsError::CapabilityDenied)
    ));
    assert!(matches!(
        state.read_file("marker".into()),
        Err(FsError::CapabilityDenied)
    ));
    {
        let events = admitted.events.lock().unwrap();
        assert_eq!(events.len(), 9);
        assert_eq!(events[0].0, "admit");
        assert_eq!(events[0].1, events[1].1);
        assert!(events[1..].iter().all(|(outcome, _)| *outcome == "denied"));
    }
    state.caller_context = Some(msg_from(&principal));
    assert_eq!(state.read_file("marker".into()).unwrap(), b"original");
    assert!(!root.join("dir").exists());
    assert!(!root.join("nested").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identity_creation_holds_principal_admission_through_storage() {
    use crate::engine::wasm::bindings::astrid::identity::host::{
        ErrorCode, Host, IdentityCreateUserRequest, IdentityLinkRequest, IdentityResolveRequest,
        IdentityUnlinkRequest,
    };
    use astrid_storage::{IdentityStore, KvIdentityStore, MemoryKvStore, ScopedKvStore};
    use std::time::Duration;

    let tracker = Arc::new(PrincipalInvocationTracker::default());
    let entered = Arc::new(tokio::sync::Barrier::new(2));
    let release = Arc::new(tokio::sync::Barrier::new(2));
    let backend = Arc::new(BlockingSetStore {
        block_first_set: std::sync::atomic::AtomicBool::new(true),
        inner: MemoryKvStore::new(),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });
    let identities = Arc::new(KvIdentityStore::new(
        ScopedKvStore::new(backend, "system:identity").unwrap(),
    ));
    let principal = alice();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.caller_context = Some(msg_from(&principal));
    state.identity_store = Some(identities.clone());
    state.security = Some(Arc::new(crate::security::AllowAllGate));
    state.principal_invocations = Some(Arc::clone(&tracker));
    assert!(install_principal_overlays_sync(
        &mut state,
        Some(&principal)
    ));

    let request = || IdentityCreateUserRequest { display_name: None };
    let operation = tokio::spawn(async move {
        let result = state.identity_create_user(request());
        (state, result)
    });
    tokio::time::timeout(Duration::from_secs(5), entered.wait())
        .await
        .unwrap();
    tracker.retire(&principal);
    let drain = tracker.wait_for_quiescence(&principal);
    tokio::pin!(drain);
    let was_pending =
        std::future::poll_fn(|cx| std::task::Poll::Ready(drain.as_mut().poll(cx).is_pending()))
            .await;
    release.wait().await;
    let (mut state, created) = operation.await.unwrap();
    if was_pending {
        tokio::time::timeout(Duration::from_secs(5), drain)
            .await
            .unwrap();
    }
    assert!(
        was_pending,
        "retirement must include the blocked identity write"
    );
    let user = uuid::Uuid::parse_str(&created.unwrap().user_id).unwrap();
    assert!(identities.get_user(user).await.unwrap().is_some());
    assert!(matches!(
        state.identity_create_user(request()),
        Err(ErrorCode::CapabilityDenied)
    ));
    let platform = "test-platform";
    let user_key = "test-user";
    assert!(matches!(
        state.identity_resolve(IdentityResolveRequest {
            platform: platform.into(),
            platform_user_id: user_key.into(),
        }),
        Err(ErrorCode::CapabilityDenied)
    ));
    assert!(matches!(
        state.identity_link(IdentityLinkRequest {
            platform: platform.into(),
            platform_user_id: user_key.into(),
            astrid_user_id: user.to_string(),
            method: "test".into(),
        }),
        Err(ErrorCode::CapabilityDenied)
    ));
    assert!(matches!(
        state.identity_unlink(IdentityUnlinkRequest {
            platform: platform.into(),
            platform_user_id: user_key.into(),
        }),
        Err(ErrorCode::CapabilityDenied)
    ));
    assert!(matches!(
        state.identity_list_links(user.to_string()),
        Err(ErrorCode::CapabilityDenied)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identity_creation_holds_the_calling_device_until_storage_finishes() {
    use crate::engine::wasm::bindings::astrid::identity::host::{
        ErrorCode, Host, IdentityCreateUserRequest,
    };
    use astrid_core::profile::{AuthMethod, DeviceKey, DeviceKeyId, DeviceScope, PrincipalProfile};
    use astrid_storage::{KvIdentityStore, MemoryKvStore, ScopedKvStore};
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let home = astrid_core::dirs::AstridHome::from_path(dir.path());
    let principal = alice();
    let first = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
    let replacement = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
    let key = DeviceKeyId::new(first.key_id.clone()).unwrap();
    let mut profile = PrincipalProfile::default();
    profile.auth.methods.push(AuthMethod::Keypair);
    profile.add_device(first.clone());
    profile.save(&home, &principal).unwrap();
    let cache = Arc::new(crate::profile_cache::PrincipalProfileCache::with_home(
        home.clone(),
    ));
    let entered = Arc::new(tokio::sync::Barrier::new(2));
    let release = Arc::new(tokio::sync::Barrier::new(2));
    let backend = Arc::new(BlockingSetStore {
        block_first_set: true.into(),
        inner: MemoryKvStore::new(),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });
    let identities = Arc::new(KvIdentityStore::new(
        ScopedKvStore::new(backend, "system:identity").unwrap(),
    ));
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.profile_cache = Some(Arc::clone(&cache));
    state.identity_store = Some(identities);
    state.security = Some(Arc::new(crate::security::AllowAllGate));
    let mut caller = msg_from(&principal).with_device_key_id(first.key_id);
    caller.device_registration_id = first.registration_id.map(Into::into);
    state.caller_context = Some(caller);
    let sessions = state.device_sessions.clone();
    let request = || IdentityCreateUserRequest { display_name: None };

    let operation = tokio::spawn(async move {
        let result = state.identity_create_user(request());
        (state, result)
    });
    let timeout = Duration::from_secs(5);
    tokio::time::timeout(timeout, entered.wait())
        .await
        .expect("identity backend entered");
    profile.auth.public_keys.clear();
    profile.save(&home, &principal).unwrap();
    cache.invalidate(&principal);
    let mut retirement = std::pin::pin!(sessions.retire(&principal, &key));
    tokio::select! {
        biased;
        result = &mut retirement => panic!("acknowledged pending identity write: {result:?}"),
        () = std::future::ready(()) => {}
    }
    release.wait().await;
    let (mut state, created) = tokio::time::timeout(timeout, operation)
        .await
        .unwrap()
        .unwrap();
    assert!(created.is_ok());
    tokio::time::timeout(timeout, retirement)
        .await
        .unwrap()
        .unwrap();

    profile.add_device(replacement.clone());
    profile.save(&home, &principal).unwrap();
    cache.invalidate(&principal);
    assert!(matches!(
        state.identity_create_user(request()),
        Err(ErrorCode::CapabilityDenied)
    ));
    state
        .caller_context
        .as_mut()
        .unwrap()
        .device_registration_id = replacement.registration_id.map(Into::into);
    assert!(state.identity_create_user(request()).is_ok());
}
