use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use crate::engine::wasm::bindings::astrid::elicit::host::{
    ElicitRequest, ElicitType, Host as ElicitHost,
};
use crate::engine::wasm::host_state::HostState;
use crate::engine::wasm::test_fixtures::{
    mem_secret_store, minimal_host_state, register_stream_caller,
};
use astrid_events::ipc::{IpcMessage, IpcPayload, Topic};
use astrid_events::{AstridEvent, EventMetadata};
use astrid_storage::secret::{SecretStore, SecretStoreError};

#[derive(Debug)]
struct PausedSecretStore {
    inner: Arc<dyn SecretStore>,
    entered: mpsc::Sender<()>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl SecretStore for PausedSecretStore {
    fn set(&self, key: &str, value: &str) -> Result<(), SecretStoreError> {
        self.inner.set(key, value)
    }

    fn exists(&self, key: &str) -> Result<bool, SecretStoreError> {
        self.entered.send(()).expect("observer waits for lookup");
        self.release
            .lock()
            .expect("release channel")
            .recv()
            .expect("test releases lookup");
        self.inner.exists(key)
    }

    fn get(&self, key: &str) -> Result<Option<String>, SecretStoreError> {
        self.inner.get(key)
    }

    fn delete(&self, key: &str) -> Result<bool, SecretStoreError> {
        self.inner.delete(key)
    }
}

fn make_host_state_with_secret(
    rt: tokio::runtime::Handle,
    owner_namespace: &str,
) -> (HostState, Arc<dyn SecretStore>) {
    let owner_secret = mem_secret_store(owner_namespace, rt.clone());
    let mut state = minimal_host_state(rt);
    state.secret_store = Arc::clone(&owner_secret);
    (state, owner_secret)
}

fn make_invocation_store(rt: tokio::runtime::Handle, namespace: &str) -> Arc<dyn SecretStore> {
    mem_secret_store(namespace, rt)
}

async fn blocking<T, F>(f: F) -> T
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .expect("spawn_blocking join")
}

#[tokio::test(flavor = "multi_thread")]
async fn has_secret_reads_invocation_store_when_installed() {
    let rt = tokio::runtime::Handle::current();
    let (mut state, owner_secret) = make_host_state_with_secret(rt.clone(), "capsule:test-owner");
    let alice_secret = make_invocation_store(rt, "capsule:test-alice");

    {
        let s = Arc::clone(&owner_secret);
        blocking(move || s.set("shared_key", "owner-val").unwrap()).await;
    }
    state.invocation_secret_store = Some(Arc::clone(&alice_secret));

    let (state, got) = blocking(move || {
        let mut s = state;
        let got = s.has_secret("shared_key".to_string()).unwrap();
        (s, got)
    })
    .await;
    assert!(!got, "invocation store is empty; owner's key must not leak");

    {
        let s = Arc::clone(&alice_secret);
        blocking(move || s.set("shared_key", "alice-val").unwrap()).await;
    }
    let (mut state, got) = blocking(move || {
        let mut s = state;
        let got = s.has_secret("shared_key".to_string()).unwrap();
        (s, got)
    })
    .await;
    assert!(got);

    state.invocation_secret_store = None;
    let (_state, got) = blocking(move || {
        let mut s = state;
        let got = s.has_secret("shared_key".to_string()).unwrap();
        (s, got)
    })
    .await;
    assert!(got, "owner's key still present after clear");

    let (owner_val, alice_val) = blocking(move || {
        (
            owner_secret.get("shared_key").unwrap(),
            alice_secret.get("shared_key").unwrap(),
        )
    })
    .await;
    assert_eq!(owner_val.as_deref(), Some("owner-val"));
    assert_eq!(alice_val.as_deref(), Some("alice-val"));
}

#[tokio::test(flavor = "multi_thread")]
async fn has_secret_falls_back_to_load_time_store() {
    let rt = tokio::runtime::Handle::current();
    let (state, owner_secret) = make_host_state_with_secret(rt, "capsule:test-owner");
    {
        let s = Arc::clone(&owner_secret);
        blocking(move || s.set("api_key", "sk-load").unwrap()).await;
    }
    assert!(state.invocation_secret_store.is_none());
    let (_state, got1, got2) = blocking(move || {
        let mut state = state;
        let got1 = state.has_secret("api_key".to_string()).unwrap();
        let got2 = state.has_secret("other_key".to_string()).unwrap();
        (state, got1, got2)
    })
    .await;
    assert!(got1);
    assert!(!got2);
}

#[tokio::test(flavor = "multi_thread")]
async fn has_secret_isolates_across_sequential_invocations() {
    let rt = tokio::runtime::Handle::current();
    let (mut state, _owner_secret) = make_host_state_with_secret(rt.clone(), "capsule:test-owner");

    let alice_secret = make_invocation_store(rt.clone(), "capsule:test-alice");
    let bob_secret = make_invocation_store(rt, "capsule:test-bob");
    {
        let a = Arc::clone(&alice_secret);
        let b = Arc::clone(&bob_secret);
        blocking(move || {
            a.set("pk", "alice-pk").unwrap();
            b.set("pk", "bob-pk").unwrap();
        })
        .await;
    }

    state.invocation_secret_store = Some(Arc::clone(&alice_secret));
    let (mut state, alice_view) = blocking(move || {
        let mut s = state;
        let v = s.has_secret("pk".to_string()).unwrap();
        (s, v)
    })
    .await;
    assert!(alice_view);
    state.invocation_secret_store = None;

    state.invocation_secret_store = Some(Arc::clone(&bob_secret));
    let (_state, bob_view) = blocking(move || {
        let mut s = state;
        let v = s.has_secret("pk".to_string()).unwrap();
        (s, v)
    })
    .await;
    assert!(bob_view);

    let (a_val, b_val) = blocking(move || {
        (
            alice_secret.get("pk").unwrap(),
            bob_secret.get("pk").unwrap(),
        )
    })
    .await;
    assert_eq!(a_val.as_deref(), Some("alice-pk"));
    assert_eq!(b_val.as_deref(), Some("bob-pk"));
}

#[tokio::test(flavor = "multi_thread")]
async fn retired_caller_device_cannot_probe_secret_presence() {
    let rt = tokio::runtime::Handle::current();
    let home = tempfile::tempdir().expect("device profile home");
    let principal = astrid_core::PrincipalId::new("secret-presence-reader").unwrap();
    let (mut state, secret_store) =
        make_host_state_with_secret(rt, "capsule:secret-presence-reader");
    state.principal = principal.clone();
    let key = register_stream_caller(&mut state, home.path());
    state.invocation_secret_store = Some(Arc::clone(&secret_store));
    blocking({
        let secret_store = Arc::clone(&secret_store);
        move || secret_store.set("known", "value").unwrap()
    })
    .await;

    let (state, live) = blocking(move || {
        let mut state = state;
        let result = state.has_secret("known".to_owned());
        (state, result)
    })
    .await;
    assert!(matches!(live, Ok(true)));

    let cache = state.profile_cache.as_ref().expect("live profile cache");
    assert!(matches!(
        cache.remove_paired_device(&principal, &key).unwrap(),
        crate::profile_cache::DeviceRemoval::Removed(_)
    ));
    state
        .device_sessions
        .retire(&principal, &key)
        .await
        .expect("retire device");

    let (_state, after_retirement) = blocking(move || {
        let mut state = state;
        let result = state.has_secret("known".to_owned());
        (state, result)
    })
    .await;
    assert!(matches!(
        after_retirement,
        Err(crate::engine::wasm::bindings::astrid::elicit::host::ErrorCode::Cancelled)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_retirement_waits_for_admitted_secret_presence_lookup() {
    let rt = tokio::runtime::Handle::current();
    let home = tempfile::tempdir().expect("device profile home");
    let principal = astrid_core::PrincipalId::new("pending-secret-reader").unwrap();
    let (mut state, secret_store) =
        make_host_state_with_secret(rt, "capsule:pending-secret-reader");
    state.principal = principal.clone();
    let key = register_stream_caller(&mut state, home.path());
    blocking({
        let secret_store = Arc::clone(&secret_store);
        move || secret_store.set("known", "value").unwrap()
    })
    .await;

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    state.invocation_secret_store = Some(Arc::new(PausedSecretStore {
        inner: secret_store,
        entered: entered_tx,
        release: Mutex::new(release_rx),
    }));
    let sessions = state.device_sessions.clone();
    let cache = state.profile_cache.clone().expect("live profile cache");
    let reader = tokio::task::spawn_blocking(move || {
        let mut state = state;
        let result = state.has_secret("known".to_owned());
        (state, result)
    });
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("lookup reached the secret store");
    assert!(matches!(
        cache.remove_paired_device(&principal, &key).unwrap(),
        crate::profile_cache::DeviceRemoval::Removed(_)
    ));
    let mut retirement = tokio::spawn({
        let principal = principal.clone();
        async move { sessions.retire(&principal, &key).await }
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut retirement)
            .await
            .is_err(),
        "retirement completed while the secret lookup still held admission"
    );
    release_tx.send(()).expect("release lookup");
    let (mut state, result) = reader.await.expect("lookup worker");
    assert!(matches!(result, Ok(true)));
    retirement
        .await
        .expect("retirement task")
        .expect("retire device");
    assert!(matches!(
        state.has_secret("known".to_owned()),
        Err(crate::engine::wasm::bindings::astrid::elicit::host::ErrorCode::Cancelled)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn retired_caller_device_cannot_publish_an_elicit_prompt() {
    let rt = tokio::runtime::Handle::current();
    let home = tempfile::tempdir().expect("device profile home");
    let principal = astrid_core::PrincipalId::new("retired-elicit-caller").unwrap();
    let (mut state, _) = make_host_state_with_secret(rt, "capsule:retired-elicit-caller");
    state.principal = principal.clone();
    let key = register_stream_caller(&mut state, home.path());
    let mut prompts = state
        .event_bus
        .subscribe_topic(astrid_events::ipc::Topic::elicit_request().as_str());
    let cancellation = state.effective_cancel_token();
    let cache = state.profile_cache.as_ref().expect("live profile cache");
    assert!(matches!(
        cache.remove_paired_device(&principal, &key).unwrap(),
        crate::profile_cache::DeviceRemoval::Removed(_)
    ));
    state
        .device_sessions
        .retire(&principal, &key)
        .await
        .expect("retire device");

    let mut call = tokio::task::spawn_blocking(move || {
        let mut state = state;
        let result = state.elicit(ElicitRequest {
            kind: ElicitType::Text,
            key: "reply".to_owned(),
            description: "Reply".to_owned(),
            options: None,
            default_value: None,
        });
        (state, result)
    });
    let result = match tokio::time::timeout(Duration::from_millis(100), &mut call).await {
        Ok(result) => result.expect("elicit worker"),
        Err(_) => {
            cancellation.cancel();
            call.await.expect("cancelled elicit worker")
        },
    };
    assert!(matches!(
        result.1,
        Err(crate::engine::wasm::bindings::astrid::elicit::host::ErrorCode::Cancelled)
    ));
    assert!(
        prompts.try_recv().is_none(),
        "retired device published a prompt"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn elicit_releases_caller_admission_while_waiting_and_denies_late_reply() {
    let rt = tokio::runtime::Handle::current();
    let home = tempfile::tempdir().expect("device profile home");
    let principal = astrid_core::PrincipalId::new("waiting-elicit-caller").unwrap();
    let (mut state, secret_store) =
        make_host_state_with_secret(rt, "capsule:waiting-elicit-caller");
    state.principal = principal.clone();
    let key = register_stream_caller(&mut state, home.path());
    state.invocation_secret_store = Some(secret_store);
    let bus = state.event_bus.clone();
    let mut prompts = bus.subscribe_topic(Topic::elicit_request().as_str());
    let cache = state.profile_cache.clone().expect("live profile cache");
    let sessions = state.device_sessions.clone();

    let call = tokio::task::spawn_blocking(move || {
        let mut state = state;
        state.elicit(ElicitRequest {
            kind: ElicitType::Text,
            key: "reply".to_owned(),
            description: "Reply".to_owned(),
            options: None,
            default_value: None,
        })
    });
    let prompt = tokio::time::timeout(Duration::from_secs(2), prompts.recv())
        .await
        .expect("live caller publishes promptly")
        .expect("prompt bus remains open");
    let AstridEvent::Ipc { message, .. } = &*prompt else {
        panic!("expected IPC prompt");
    };
    let IpcPayload::ElicitRequest { request_id, .. } = &message.payload else {
        panic!("expected elicit request");
    };
    assert!(matches!(
        cache.remove_paired_device(&principal, &key).unwrap(),
        crate::profile_cache::DeviceRemoval::Removed(_)
    ));
    tokio::time::timeout(Duration::from_secs(2), sessions.retire(&principal, &key))
        .await
        .expect("waiting prompt does not hold caller admission")
        .expect("retire caller");

    let reply = IpcMessage::new(
        Topic::elicit_response(*request_id),
        IpcPayload::ElicitResponse {
            request_id: *request_id,
            value: Some("late answer".to_owned()),
            values: None,
        },
        uuid::Uuid::nil(),
    )
    .with_principal(principal.to_string());
    bus.publish(AstridEvent::Ipc {
        message: reply,
        metadata: EventMetadata::default(),
    });
    let result = tokio::time::timeout(Duration::from_secs(2), call)
        .await
        .expect("late reply wakes guest")
        .expect("elicit worker");
    assert!(matches!(
        result,
        Err(crate::engine::wasm::bindings::astrid::elicit::host::ErrorCode::Cancelled)
    ));
}
