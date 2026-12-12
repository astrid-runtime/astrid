use std::sync::Arc;

use crate::engine::wasm::bindings::astrid::identity::host::{
    ErrorCode, Host, IdentityCreateUserRequest, IdentityLinkRequest, IdentityResolveRequest,
    IdentityUnlinkRequest,
};
use crate::engine::wasm::test_fixtures::{mem_kv, minimal_host_state};
use astrid_storage::{IdentityStore, KvIdentityStore};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identity_imports_dispatch_exact_operands_and_denial_has_no_write() {
    let store = Arc::new(KvIdentityStore::new(mem_kv("system:identity")));
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.identity_store = Some(store.clone());
    state.security = Some(Arc::new(crate::security::AllowAllGate));

    let first = state
        .identity_create_user(IdentityCreateUserRequest {
            display_name: Some("first".into()),
        })
        .unwrap();
    let second = state
        .identity_create_user(IdentityCreateUserRequest {
            display_name: Some("second".into()),
        })
        .unwrap();
    let first_id = uuid::Uuid::parse_str(&first.user_id).unwrap();
    let second_id = uuid::Uuid::parse_str(&second.user_id).unwrap();
    assert_ne!(first_id, second_id);

    state
        .identity_link(IdentityLinkRequest {
            platform: "matrix".into(),
            platform_user_id: "alice".into(),
            astrid_user_id: first.user_id.clone(),
            method: "verified".into(),
        })
        .unwrap();
    let resolved = state
        .identity_resolve(IdentityResolveRequest {
            platform: "matrix".into(),
            platform_user_id: "alice".into(),
        })
        .unwrap();
    assert_eq!(resolved.user_id, first.user_id);
    assert_eq!(resolved.display_name.as_deref(), Some("first"));
    assert_eq!(
        state
            .identity_list_links(first.user_id.clone())
            .unwrap()
            .len(),
        1
    );
    assert!(
        state
            .identity_list_links(second.user_id.clone())
            .unwrap()
            .is_empty()
    );

    state.security = Some(Arc::new(crate::security::DenyAllGate));
    assert!(
        state
            .identity_link(IdentityLinkRequest {
                platform: "matrix".into(),
                platform_user_id: "alice".into(),
                astrid_user_id: second.user_id.clone(),
                method: "denied".into(),
            })
            .is_err()
    );
    assert!(
        state
            .identity_unlink(IdentityUnlinkRequest {
                platform: "matrix".into(),
                platform_user_id: "alice".into(),
            })
            .is_err()
    );
    assert!(
        state
            .identity_create_user(IdentityCreateUserRequest {
                display_name: Some("denied".into()),
            })
            .is_err()
    );
    assert!(
        state
            .identity_resolve(IdentityResolveRequest {
                platform: "matrix".into(),
                platform_user_id: "alice".into(),
            })
            .is_err()
    );
    assert!(state.identity_list_links(first.user_id.clone()).is_err());

    assert_eq!(
        store.resolve("matrix", "alice").await.unwrap().unwrap().id,
        first_id
    );
    assert!(store.get_user_by_name("denied").await.unwrap().is_none());

    state.security = Some(Arc::new(crate::security::AllowAllGate));
    state
        .identity_unlink(IdentityUnlinkRequest {
            platform: "matrix".into(),
            platform_user_id: "alice".into(),
        })
        .unwrap();
    assert!(matches!(
        state.identity_resolve(IdentityResolveRequest {
            platform: "matrix".into(),
            platform_user_id: "alice".into(),
        }),
        Err(ErrorCode::LinkNotFound)
    ));
    assert!(state.identity_list_links(first.user_id).unwrap().is_empty());
}

#[derive(Default)]
struct PausedKvWrite {
    inner: astrid_storage::MemoryKvStore,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl astrid_storage::KvStore for PausedKvWrite {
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
        self.entered.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(5), self.release.notified())
            .await
            .expect("test must release the paused identity write");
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

    async fn compare_and_swap(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&[u8]>,
        value: Vec<u8>,
    ) -> astrid_storage::StorageResult<bool> {
        self.inner
            .compare_and_swap(namespace, key, expected, value)
            .await
    }

    async fn clear_namespace(&self, namespace: &str) -> astrid_storage::StorageResult<u64> {
        self.inner.clear_namespace(namespace).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identity_write_holds_principal_and_device_until_storage_finishes_after_abort() {
    use crate::engine::wasm::principal_tracker::PrincipalInvocationTracker;
    use crate::engine::wasm::test_fixtures::register_stream_caller;
    use std::{future::ready, time::Duration};
    use tokio::time::timeout;

    let root = tempfile::tempdir().unwrap();
    let backend = Arc::new(PausedKvWrite::default());
    let store = Arc::new(KvIdentityStore::new(
        astrid_storage::ScopedKvStore::new(backend.clone(), "system:identity").unwrap(),
    ));
    let tracker = Arc::new(PrincipalInvocationTracker::default());
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.identity_store = Some(store.clone());
    state.security = Some(Arc::new(crate::security::AllowAllGate));
    state.principal_invocations = Some(tracker.clone());
    let key = register_stream_caller(&mut state, root.path());
    let principal = state.effective_principal();
    let sessions = state.device_sessions.clone();
    let bound = Duration::from_secs(5);

    let caller = tokio::spawn(async move {
        state
            .identity_create_user(IdentityCreateUserRequest { display_name: None })
            .unwrap();
        assert!(matches!(
            state.identity_create_user(IdentityCreateUserRequest { display_name: None }),
            Err(ErrorCode::CapabilityDenied)
        ));
    });
    timeout(bound, backend.entered.notified()).await.unwrap();
    caller.abort();

    tracker.retire(&principal);
    let mut principal_drain = std::pin::pin!(tracker.wait_for_quiescence(&principal));
    let mut device_drain = std::pin::pin!(sessions.retire(&principal, &key));
    tokio::select! {
        biased;
        () = &mut principal_drain => panic!("principal drained while the identity write was pending"),
        result = &mut device_drain => panic!("device drained while the identity write was pending: {result:?}"),
        () = ready(()) => {}
    }
    assert!(store.list_users().await.unwrap().is_empty());

    backend.release.notify_one();
    timeout(bound, principal_drain).await.unwrap();
    timeout(bound, device_drain).await.unwrap().unwrap();
    assert_eq!(store.list_users().await.unwrap().len(), 1);
    match timeout(bound, caller).await.unwrap() {
        Ok(()) => {},
        Err(error) => assert!(error.is_cancelled(), "{error}"),
    }
}
