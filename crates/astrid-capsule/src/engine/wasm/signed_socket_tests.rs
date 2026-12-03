use super::*;
use astrid_core::PrincipalId;
use astrid_core::profile::{DeviceKeyId, device_sessions::DeviceSessions};
use tokio::io::AsyncReadExt;

fn connection(
    registry: &DeviceSessions,
    owner: &PrincipalId,
    key: &DeviceKeyId,
) -> (SignedSocket, LocalStream) {
    let session = registry
        .challenge(owner.clone())
        .unwrap()
        .bind(key.clone(), None)
        .unwrap();
    let (server, peer) = LocalStream::pair().unwrap();
    let directory = astrid_storage::PrincipalDirectory::default();
    let uid = astrid_core::PrincipalUid::from_bytes([1; 32]);
    directory.register(owner.clone(), uid).unwrap();
    (
        SignedSocket::new(
            server,
            session,
            ConnectionIdentity::new(owner.clone(), Some(key.as_str().to_owned())),
            uid,
            directory,
            &tokio::runtime::Handle::current(),
        ),
        peer,
    )
}

#[tokio::test]
async fn captured_frame_outlives_socket_but_not_device_grant() {
    let registry = DeviceSessions::default();
    let owner = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("1".repeat(16)).unwrap();
    let (socket, mut peer) = connection(&registry, &owner, &key);
    let frame = socket.authority().clone();
    drop(socket);
    assert_eq!(
        peer.read_u8().await.unwrap_err().kind(),
        std::io::ErrorKind::UnexpectedEof
    );
    assert_eq!(
        frame.session().unwrap().while_live(async { 1 }).await,
        Some(1)
    );
    registry.retire(&owner, &key).await.unwrap();
    let (_paired_again, _peer) = connection(&registry, &owner, &key);
    assert!(frame.session().is_none());
}

#[tokio::test]
async fn retirement_drains_pending_io_without_closing_a_sibling() {
    let registry = DeviceSessions::default();
    let owner = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("1".repeat(16)).unwrap();
    let sibling_key = DeviceKeyId::new("2".repeat(16)).unwrap();
    let (socket, _peer) = connection(&registry, &owner, &key);
    let (sibling, mut peer) = connection(&registry, &owner, &sibling_key);
    let mut read = std::pin::pin!(socket.io(async |stream| stream.read_u8().await));
    tokio::select! {
        biased;
        _ = &mut read => panic!("idle read completed before retirement"),
        () = std::future::ready(()) => {}
    }
    let (read, retired) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(read, registry.retire(&owner, &key))
    })
    .await
    .unwrap();
    assert!(read.is_none());
    retired.unwrap();
    use tokio::io::AsyncWriteExt;
    peer.write_u8(42).await.unwrap();
    assert_eq!(
        sibling.io(async |s| s.read_u8().await.unwrap()).await,
        Some(42)
    );
}

#[tokio::test]
async fn request_context_keeps_retired_socket_distinct_from_new_grant_and_slot_binding() {
    use crate::engine::wasm::bindings::astrid::request_context::host::Host;
    use crate::engine::wasm::host_state::NetStream;
    use crate::engine::wasm::test_fixtures::minimal_host_state;
    use wasmtime::component::Resource;

    let registry = DeviceSessions::default();
    let principal = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("1".repeat(16)).unwrap();
    let (socket, _peer) = connection(&registry, &principal, &key);
    let owner = socket.authority().identity.request_owner.to_string();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let rep = state
        .resource_table
        .push(NetStream::Signed(socket))
        .unwrap()
        .rep();
    state.bind_connection_principal(rep, PrincipalId::new("bob").unwrap(), None);
    assert_eq!(
        Host::connection_owner(&mut state, Resource::new_borrow(rep)).unwrap(),
        Some(owner)
    );
    assert_eq!(
        Host::connection_principal(&mut state, Resource::new_borrow(rep)).unwrap(),
        Some(principal.to_string())
    );

    registry.retire(&principal, &key).await.unwrap();
    let (_replacement, _replacement_peer) = connection(&registry, &principal, &key);
    assert!(state.connection_principals.contains_key(&rep));
    assert_eq!(
        Host::connection_owner(&mut state, Resource::new_borrow(rep)).unwrap(),
        None
    );
    assert_eq!(
        Host::connection_principal(&mut state, Resource::new_borrow(rep)).unwrap(),
        None
    );
}

#[tokio::test]
async fn retirement_waits_for_the_admitted_request_identity_projection() {
    use std::time::Duration;

    let registry = DeviceSessions::default();
    let principal = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("1".repeat(16)).unwrap();
    let (socket, _peer) = connection(&registry, &principal, &key);
    let expected_owner = socket.authority().identity.request_owner;
    let reader = socket.clone();
    let (entered, projecting) = oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let read = tokio::task::spawn_blocking(move || {
        reader.read_identity(|identity| {
            entered.send(()).unwrap();
            released.recv_timeout(Duration::from_secs(15)).unwrap();
            identity.request_owner.to_string()
        })
    });
    projecting.await.unwrap();
    let retirement_runtime = tokio::runtime::Handle::current();
    let retiring_principal = principal.clone();
    let retiring_key = key.clone();
    let (started, retiring) = oneshot::channel();
    let mut retire = tokio::task::spawn_blocking(move || {
        started.send(()).unwrap();
        retirement_runtime.block_on(async {
            let receipt = registry
                .retire_with_receipt(&retiring_principal, &retiring_key)
                .await
                .unwrap();
            (receipt.principal().to_owned(), receipt.key_id().to_owned())
        })
    });
    retiring.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(25), &mut retire)
            .await
            .is_err(),
        "retirement acknowledged while the identity projection held the session"
    );
    release.send(()).unwrap();
    assert_eq!(read.await.unwrap(), Some(expected_owner.to_string()));
    let receipt = tokio::time::timeout(Duration::from_secs(5), retire)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.0, principal.as_str());
    assert_eq!(receipt.1, key.as_str());
    assert!(socket.read_identity(|_| ()).is_none());
}

#[tokio::test]
async fn live_device_socket_refuses_native_io_after_alias_rebind() {
    use crate::engine::wasm::bindings::astrid::request_context::host::Host;
    use crate::engine::wasm::host_state::NetStream;
    use crate::engine::wasm::test_fixtures::minimal_host_state;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use wasmtime::component::Resource;

    let registry = DeviceSessions::default();
    let principal = PrincipalId::new("alice").unwrap();
    let key = DeviceKeyId::new("1".repeat(16)).unwrap();
    let (socket, mut peer) = connection(&registry, &principal, &key);
    let directory = socket.socket.upgrade().unwrap().directory.clone();
    let original = socket.authority().principal_uid;
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    let slot = state
        .resource_table
        .push(NetStream::Signed(socket.clone()))
        .unwrap()
        .rep();
    state.bind_connection_principal(slot, PrincipalId::new("bob").unwrap(), None);
    assert_eq!(
        Host::connection_principal(&mut state, Resource::new_borrow(slot)).unwrap(),
        Some(principal.to_string())
    );
    assert_eq!(
        Host::connection_owner(&mut state, Resource::new_borrow(slot)).unwrap(),
        Some(socket.authority().identity.request_owner.to_string())
    );
    socket
        .io(async |s| s.write_u8(7).await)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer.read_u8().await.unwrap(), 7);

    directory
        .rename(
            original,
            &principal,
            PrincipalId::new("former-alice").unwrap(),
        )
        .unwrap();
    directory
        .register(principal, astrid_core::PrincipalUid::from_bytes([2; 32]))
        .unwrap();
    assert!(!socket.authority().session().unwrap().is_retired());
    assert_eq!(
        Host::connection_principal(&mut state, Resource::new_borrow(slot)).unwrap(),
        None
    );
    assert_eq!(
        Host::connection_owner(&mut state, Resource::new_borrow(slot)).unwrap(),
        None
    );

    let write = socket.io(async |s| s.write_u8(8).await).await.unwrap();
    assert_eq!(
        write.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionAborted
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(25), peer.read_u8())
            .await
            .is_err()
    );

    peer.write_u8(9).await.unwrap();
    let read = socket.io(async |s| s.read_u8().await).await.unwrap();
    assert_eq!(
        read.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionAborted
    );
}
