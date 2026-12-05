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
    assert_eq!(
        state
            .identity_resolve(IdentityResolveRequest {
                platform: "matrix".into(),
                platform_user_id: "alice".into(),
            })
            .unwrap()
            .user_id,
        first.user_id
    );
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
