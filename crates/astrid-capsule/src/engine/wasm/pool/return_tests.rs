use super::{tests::empty_pool, *};

#[tokio::test]
async fn completed_free_checkout_reuses_only_a_clean_instance() {
    let cancel = CancellationToken::new();
    let pool = empty_pool(1, 1, &cancel).await;
    let mut checkout = pool.checkout().await.expect("checkout");
    checkout.begin_call();
    let held = Arc::new(());
    checkout
        .store_mut()
        .data_mut()
        .resource_table
        .push(Arc::clone(&held))
        .expect("push resource");
    checkout.complete_call();
    drop(checkout);
    assert_eq!(Arc::strong_count(&held), 1);
    assert!(pool.available.lock().unwrap().is_empty());

    let mut fresh = pool.checkout().await.expect("replacement checkout");
    fresh.begin_call();
    let table = &mut fresh.store_mut().data_mut().resource_table;
    let released = table.push(17_u32).unwrap();
    assert_eq!(table.delete(released).unwrap(), 17);
    fresh.complete_call();
    drop(fresh);
    assert_eq!(pool.available.lock().unwrap().len(), 1);
    cancel.cancel();
}

#[tokio::test]
async fn completed_persistent_checkout_keeps_the_instance_and_resource() {
    let cancel = CancellationToken::new();
    let mut pool = empty_pool(1, 1, &cancel).await;
    pool.reset_resources_on_return = false;
    let mut checkout = pool.checkout().await.expect("checkout");
    checkout.begin_call();
    let held = checkout
        .store_mut()
        .data_mut()
        .resource_table
        .push(43_u32)
        .unwrap();
    checkout.complete_call();
    drop(checkout);
    assert_eq!(pool.available.lock().unwrap().len(), 1);
    let mut next = pool.checkout().await.expect("persistent checkout");
    assert_eq!(
        next.store_mut()
            .data_mut()
            .resource_table
            .delete(held)
            .unwrap(),
        43
    );
    cancel.cancel();
}

#[tokio::test]
async fn free_checkout_discards_an_unpaired_http_response() {
    let cancel = CancellationToken::new();
    let pool = empty_pool(1, 1, &cancel).await;
    let mut checkout = pool.checkout().await.unwrap();
    checkout.begin_call();
    let state = checkout.store_mut().data_mut();
    assert!(state.resource_table.is_empty());
    let stream =
        super::super::host::http::ActiveHttpStream::dummy_for_test(&state.effective_principal());
    state.active_http_streams.insert(1, stream);
    checkout.complete_call();
    drop(checkout);
    assert!(pool.available.lock().unwrap().is_empty());
    cancel.cancel();
}

#[cfg(unix)]
#[tokio::test]
async fn warm_store_resets_identity_before_reusing_a_connection_slot() {
    use crate::engine::wasm::bindings::astrid::request_context::host::Host;
    use crate::engine::wasm::host_state::NetStream;
    use astrid_core::local_transport::LocalStream;
    use wasmtime::component::Resource;

    let cancel = CancellationToken::new();
    let mut pool = empty_pool(1, 1, &cancel).await;
    pool.reset_resources_on_return = false;
    let mut checkout = pool.checkout().await.unwrap();
    checkout.begin_call();
    let state = checkout.store_mut().data_mut();
    let (old, _peer) = LocalStream::pair().unwrap();
    let resource = state
        .resource_table
        .push(NetStream::Unix(Arc::new(tokio::sync::Mutex::new(old))))
        .unwrap();
    let slot = resource.rep();
    let principal = astrid_core::PrincipalId::new("alice").unwrap();
    state.bind_connection_principal(slot, principal.clone(), None);
    let owner = state
        .connection_principals
        .get(&slot)
        .unwrap()
        .request_owner;
    checkout.complete_call();
    drop(checkout);

    pool.reset_resources_on_return = true;
    let mut checkout = pool.checkout().await.unwrap();
    checkout.begin_call();
    let state = checkout.store_mut().data_mut();
    assert_eq!(
        Host::connection_owner(state, Resource::new_borrow(slot)).unwrap(),
        Some(owner.to_string())
    );
    assert_eq!(
        Host::connection_principal(state, Resource::new_borrow(slot)).unwrap(),
        Some(principal.to_string())
    );
    // Leave a side-table binding in an otherwise empty Store, so free return
    // exercises the reset-and-reuse path rather than discarding this instance.
    drop(state.resource_table.delete(resource).unwrap());
    assert!(state.resource_table.is_empty());
    assert_eq!(
        state
            .connection_principals
            .get(&slot)
            .unwrap()
            .request_owner,
        owner
    );
    checkout.complete_call();
    drop(checkout);
    assert_eq!(pool.available.lock().unwrap().len(), 1);

    let mut checkout = pool.checkout().await.unwrap();
    checkout.begin_call();
    let state = checkout.store_mut().data_mut();
    assert!(state.connection_principals.is_empty());
    let (new, _new_peer) = LocalStream::pair().unwrap();
    let reused = state
        .resource_table
        .push(NetStream::Unix(Arc::new(tokio::sync::Mutex::new(new))))
        .unwrap()
        .rep();
    assert_eq!(slot, reused);
    assert_eq!(
        Host::connection_owner(state, Resource::new_borrow(reused)).unwrap(),
        None
    );
    assert_eq!(
        Host::connection_principal(state, Resource::new_borrow(reused)).unwrap(),
        None
    );
    checkout.complete_call();
    cancel.cancel();
}
