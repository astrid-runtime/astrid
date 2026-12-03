//! Tests for the inbound socket handshake, including the optional
//! per-connection principal challenge-response (issue #45/#852).
//!
//! The protocol tests drive a transport-neutral in-memory byte-stream pair:
//! one half is fed to [`validate_handshake`] (the server), the other is
//! driven by a minimal in-test client that mirrors the production framing in
//! `astrid-uplink`. The claimed principal's profile is written to a
//! tempdir-backed [`AstridHome`] passed explicitly into the handshake, so no
//! process-environment mutation is needed (the crate is
//! `#![deny(unsafe_code)]`).

use super::*;

use astrid_core::dirs::AstridHome;
use astrid_core::profile::{DeviceKey, DeviceScope};
use astrid_core::session_token::{
    HandshakeRequest, HandshakeResponse, PROTOCOL_VERSION, principal_auth_challenge_message,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Build a Full-scope [`DeviceKey`] from a keypair's exported public key for
/// the signature-verification tests (the scope is irrelevant to the pure
/// signature check, which only consults the registered pubkey).
fn full_device(keypair: &astrid_crypto::KeyPair) -> DeviceKey {
    DeviceKey::new(
        keypair.export_public_key().to_hex(),
        DeviceScope::Full,
        None,
        0,
    )
}

// ── Crypto-core: challenge-message sign/verify round trip ──────────────

#[test]
fn challenge_signature_verifies_against_registered_key() {
    let principal = PrincipalId::new("alice").expect("valid principal");
    let nonce_hex = hex::encode([7u8; PRINCIPAL_AUTH_NONCE_LEN]);

    let keypair = astrid_crypto::KeyPair::generate();
    let registered = full_device(&keypair);

    let message = principal_auth_challenge_message(principal.as_str(), &nonce_hex);
    let signature = keypair.sign(message.as_bytes()).to_hex();

    // An earlier valid registration need not be the signer. The returned
    // fingerprint must identify the public key that actually verified.
    let other = astrid_crypto::KeyPair::generate();
    let other_registered = full_device(&other);
    // A registered key over the exact challenge message verifies, returning
    // THAT device's key_id so the connection can be scoped to it.
    assert_eq!(
        verify_signature_against_keys(
            &principal,
            &[other_registered.clone(), registered.clone()],
            &nonce_hex,
            &signature
        ),
        Ok((registered.key_id.clone(), registered.registration_id)),
        "valid signature must verify and return the matched device key_id"
    );

    // A DIFFERENT key fails.
    assert!(
        verify_signature_against_keys(&principal, &[other_registered], &nonce_hex, &signature)
            .is_err(),
        "signature must not verify against a different key"
    );

    // A TAMPERED nonce fails (the daemon would verify the issued nonce, not
    // whatever the client signed).
    let tampered_nonce = hex::encode([9u8; PRINCIPAL_AUTH_NONCE_LEN]);
    assert!(
        verify_signature_against_keys(
            &principal,
            std::slice::from_ref(&registered),
            &tampered_nonce,
            &signature
        )
        .is_err(),
        "signature over the wrong nonce must not verify"
    );

    // No registered ed25519 key at all → reject.
    assert!(
        verify_signature_against_keys(&principal, &[], &nonce_hex, &signature).is_err(),
        "a principal with no registered key must reject"
    );
}

// ── End-to-end handshake over a socket pair ────────────────────────────

/// Tempdir-backed home with a profile for `principal` registering
/// `keypair`'s public key.
fn home_with_registered_key(
    principal: &PrincipalId,
    keypair: &astrid_crypto::KeyPair,
) -> (tempfile::TempDir, AstridHome) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = AstridHome::from_path(dir.path());
    let mut profile = astrid_core::PrincipalProfile::default();
    profile.auth.public_keys.push(full_device(keypair));
    profile
        .auth
        .methods
        .push(astrid_core::profile::AuthMethod::Keypair);
    let path = astrid_core::PrincipalProfile::path_for(&home, principal);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    profile.save_to_path(&path).expect("save profile");
    (dir, home)
}

#[test]
fn registered_key_cannot_authenticate_when_keypair_method_is_disabled() {
    let principal = PrincipalId::new("alice").expect("valid principal");
    let keypair = astrid_crypto::KeyPair::generate();
    let (dir, home) = home_with_registered_key(&principal, &keypair);

    let profile_path = astrid_core::PrincipalProfile::path_for(&home, &principal);
    let mut profile = astrid_core::PrincipalProfile::load_from_path(&profile_path)
        .expect("load generated profile");
    profile.auth.methods.clear();
    profile.save_to_path(&profile_path).expect("save profile");

    let nonce_hex = hex::encode([3u8; PRINCIPAL_AUTH_NONCE_LEN]);
    let message = principal_auth_challenge_message(principal.as_str(), &nonce_hex);
    let signature = keypair.sign(message.as_bytes()).to_hex();
    let error = verify_principal_signature(&principal, &nonce_hex, &signature, &home)
        .expect_err("keypair method must gate registered keys");
    assert!(
        error.contains("keypair authentication disabled"),
        "unexpected error: {error}"
    );
    let _keep_home = dir;
}

/// Write one length-prefixed JSON value, then read one back.
async fn client_send_recv<T, R, S>(stream: &mut S, value: &T) -> R
where
    T: serde::Serialize,
    R: serde::de::DeserializeOwned,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let bytes = serde_json::to_vec(value).unwrap();
    let len = u32::try_from(bytes.len()).unwrap();
    stream.write_all(&len.to_be_bytes()).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
    stream.flush().await.unwrap();

    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await.unwrap();
    let resp_len = u32::from_be_bytes(len_buf) as usize;
    let mut payload = vec![0u8; resp_len];
    stream.read_exact(&mut payload).await.unwrap();
    serde_json::from_slice(&payload).unwrap()
}

fn token() -> SessionToken {
    SessionToken::generate()
}

#[tokio::test]
async fn handshake_unsigned_returns_no_principal() {
    let (mut server, mut client) = tokio::io::duplex(16 * 1024);
    let tok = token();
    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(dir.path());

    let tok_hex = tok.to_hex();
    let directory = PrincipalDirectory::default();
    let server_task = tokio::spawn(async move {
        validate_handshake(
            &mut server,
            &tok,
            &home,
            &DeviceSessions::default(),
            &directory,
        )
        .await
    });

    // Legacy single-frame client: no claimed_principal, no signature.
    let request = HandshakeRequest {
        token: tok_hex,
        protocol_version: PROTOCOL_VERSION,
        client_version: "test".to_string(),
        claimed_principal: None,
        signature: None,
    };
    let response: HandshakeResponse = client_send_recv(&mut client, &request).await;
    assert!(response.is_ok(), "unauthenticated handshake must succeed");
    assert!(response.challenge.is_none(), "no challenge without a claim");

    let verified = server_task.await.unwrap().expect("handshake ok");
    assert!(
        verified.is_none(),
        "unsigned handshake yields no verified principal"
    );
}

async fn sign_challenge<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    tok_hex: String,
    principal: &PrincipalId,
    keypair: &astrid_crypto::KeyPair,
) {
    // Frame 1: claim the principal, no signature → expect a challenge back.
    let first = HandshakeRequest {
        token: tok_hex.clone(),
        protocol_version: PROTOCOL_VERSION,
        client_version: "test".to_string(),
        claimed_principal: Some(principal.to_string()),
        signature: None,
    };
    let challenge_resp: HandshakeResponse = client_send_recv(client, &first).await;
    let nonce_hex = challenge_resp
        .challenge
        .expect("daemon must issue a challenge");

    // Frame 2: sign the challenge → expect final OK.
    let message = principal_auth_challenge_message(principal.as_str(), &nonce_hex);
    let signature = keypair.sign(message.as_bytes()).to_hex();
    let second = HandshakeRequest {
        token: tok_hex,
        protocol_version: PROTOCOL_VERSION,
        client_version: "test".to_string(),
        claimed_principal: Some(principal.to_string()),
        signature: Some(signature),
    };
    let final_resp: HandshakeResponse = client_send_recv(client, &second).await;
    assert!(final_resp.is_ok(), "signed handshake must succeed");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn socket_accept_and_poll_authenticate_against_the_configured_home() {
    use crate::engine::wasm::bindings::astrid::ipc::host::Host as IpcHost;
    use crate::engine::wasm::bindings::astrid::net::host::{
        Host, HostTcpStream, HostUnixListener, NetReadStatus,
    };
    use crate::engine::wasm::test_fixtures::minimal_host_state;
    use crate::profile_cache::PrincipalProfileCache;
    use astrid_core::local_transport;
    use std::sync::Arc;
    use wasmtime::component::Resource;

    let principal = PrincipalId::new("socket-home-test").unwrap();
    let keypair = astrid_crypto::KeyPair::generate();
    let (dir, home) = home_with_registered_key(&principal, &keypair);
    let path = dir.path().join("cli.sock");
    let listener = local_transport::bind(&path).unwrap();
    let token = Arc::new(token());
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.profile_cache = Some(Arc::new(PrincipalProfileCache::with_home(home)));
    let uid = PrincipalUid::from_bytes([7; 32]);
    state
        .principal_directory
        .register(principal.clone(), uid)
        .unwrap();
    state.session_token = Some(token.clone());
    state.cli_socket_listener = Some(Arc::new(tokio::sync::Mutex::new(listener)));
    state.has_uplink_capability = true;
    state.system_runtime = true;
    state.ipc_publish_patterns = vec!["client.v1.*".into()];

    for poll in [false, true] {
        let slot = state.bind_unix().unwrap();
        let mut client = local_transport::connect(&path).await.unwrap();
        let cancel = state.effective_cancel_token();
        let server = tokio::task::spawn_blocking(move || {
            let stream = if poll {
                state.poll_accept(slot, 1000).unwrap().unwrap()
            } else {
                state.accept(slot).unwrap()
            };
            let rep = stream.rep();
            let identity = crate::engine::wasm::bindings::astrid::request_context::host::Host::connection_principal(&mut state, stream).unwrap();
            (state, identity, rep)
        });
        let guard = cancel.drop_guard();
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            sign_challenge(&mut client, token.to_hex(), &principal, &keypair),
        )
        .await
        .unwrap();
        let identity;
        let rep;
        (state, identity, rep) = server.await.unwrap();
        let _ = guard.disarm();
        assert_eq!(identity.as_deref(), Some(principal.as_str()));
        let topic = "client.v1.sample";
        let mut events = state.event_bus.subscribe_topic(topic);
        let frame = br#"{"topic":"client.v1.sample","payload":{}}"#;
        client
            .write_u32(u32::try_from(frame.len()).unwrap())
            .await
            .unwrap();
        client.write_all(frame).await.unwrap();
        assert!(matches!(
            HostTcpStream::read(&mut state, Resource::new_borrow(rep)).unwrap(),
            NetReadStatus::Data(data) if data == frame
        ));
        IpcHost::publish_as(&mut state, topic.into(), "{}".into(), "ignored".into())
            .await
            .unwrap();
        let event = events.try_recv().unwrap();
        let astrid_events::AstridEvent::Ipc { message, .. } = event.as_ref() else {
            panic!("expected forwarded IPC message");
        };
        assert_eq!(message.transport_principal_uid, Some(*uid.as_bytes()));
        let key = DeviceKeyId::new(full_device(&keypair).key_id).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            state
                .device_sessions
                .retire(&principal, &key)
                .await
                .unwrap();
            assert_eq!(client.read(&mut [0u8; 1]).await.unwrap(), 0);
        })
        .await
        .expect("retirement must close the accepted resource on both listener paths");
    }
}

#[tokio::test]
async fn handshake_signed_returns_verified_principal() {
    let principal = PrincipalId::new("alice").expect("valid principal");
    let keypair = astrid_crypto::KeyPair::generate();
    let (_dir, home) = home_with_registered_key(&principal, &keypair);
    let saved = astrid_core::PrincipalProfile::load(&home, &principal).unwrap();
    let expected = &saved.auth.public_keys[0];
    assert!(expected.registration_id.is_some());

    let (mut server, mut client) = tokio::io::duplex(16 * 1024);
    let tok = token();
    let tok_hex = tok.to_hex();
    let directory = PrincipalDirectory::default();
    let uid = PrincipalUid::from_bytes([11; 32]);
    directory.register(principal.clone(), uid).unwrap();
    let server_task = tokio::spawn(async move {
        validate_handshake(
            &mut server,
            &tok,
            &home,
            &DeviceSessions::default(),
            &directory,
        )
        .await
    });

    sign_challenge(&mut client, tok_hex, &principal, &keypair).await;

    let verified = server_task.await.unwrap().expect("handshake ok");
    assert_eq!(
        verified.map(|signed| (
            signed.principal,
            signed.uid,
            signed.key_id,
            signed.session.registration()
        )),
        Some((
            principal,
            uid,
            expected.key_id.clone(),
            expected.registration_id
        )),
        "a valid signed handshake yields the verified principal and matched device key_id"
    );
}

#[tokio::test]
async fn signed_challenge_rejects_alias_replaced_before_signature() {
    let principal = PrincipalId::new("replaced").unwrap();
    let keypair = astrid_crypto::KeyPair::generate();
    let (_dir, home) = home_with_registered_key(&principal, &keypair);
    let directory = PrincipalDirectory::default();
    let uid = PrincipalUid::from_bytes([12; 32]);
    directory.register(principal.clone(), uid).unwrap();
    let server_directory = directory.clone();
    let (mut server, mut client) = tokio::io::duplex(16 * 1024);
    let tok = token();
    let mut request = HandshakeRequest {
        token: tok.to_hex(),
        protocol_version: PROTOCOL_VERSION,
        client_version: "test".into(),
        claimed_principal: Some(principal.to_string()),
        signature: None,
    };
    let server_task = tokio::spawn(async move {
        validate_handshake(
            &mut server,
            &tok,
            &home,
            &DeviceSessions::default(),
            &server_directory,
        )
        .await
    });
    let response: HandshakeResponse = client_send_recv(&mut client, &request).await;
    let nonce = response.challenge.unwrap();
    directory
        .rename(uid, &principal, PrincipalId::new("former-owner").unwrap())
        .unwrap();
    directory
        .register(principal.clone(), PrincipalUid::from_bytes([13; 32]))
        .unwrap();

    let message = principal_auth_challenge_message(principal.as_str(), &nonce);
    request.signature = Some(keypair.sign(message.as_bytes()).to_hex());
    let response: HandshakeResponse = client_send_recv(&mut client, &request).await;

    assert!(!response.is_ok());
    assert_eq!(
        server_task.await.unwrap().unwrap_err(),
        "principal identity changed during handshake"
    );
}

#[tokio::test]
async fn handshake_bad_signature_fails_closed() {
    let principal = PrincipalId::new("alice").expect("valid principal");
    let keypair = astrid_crypto::KeyPair::generate();
    let (_dir, home) = home_with_registered_key(&principal, &keypair);

    let (mut server, mut client) = tokio::io::duplex(16 * 1024);
    let tok = token();
    let tok_hex = tok.to_hex();
    let directory = PrincipalDirectory::default();
    let uid = PrincipalUid::from_bytes([11; 32]);
    directory.register(principal.clone(), uid).unwrap();
    let server_task = tokio::spawn(async move {
        validate_handshake(
            &mut server,
            &tok,
            &home,
            &DeviceSessions::default(),
            &directory,
        )
        .await
    });

    let first = HandshakeRequest {
        token: tok_hex.clone(),
        protocol_version: PROTOCOL_VERSION,
        client_version: "test".to_string(),
        claimed_principal: Some(principal.to_string()),
        signature: None,
    };
    let challenge_resp: HandshakeResponse = client_send_recv(&mut client, &first).await;
    let nonce_hex = challenge_resp
        .challenge
        .expect("daemon must issue a challenge");

    // Sign with a DIFFERENT (unregistered) key → must fail closed.
    let attacker = astrid_crypto::KeyPair::generate();
    let message = principal_auth_challenge_message(principal.as_str(), &nonce_hex);
    let bad_signature = attacker.sign(message.as_bytes()).to_hex();
    let second = HandshakeRequest {
        token: tok_hex,
        protocol_version: PROTOCOL_VERSION,
        client_version: "test".to_string(),
        claimed_principal: Some(principal.to_string()),
        signature: Some(bad_signature),
    };
    let final_resp: HandshakeResponse = client_send_recv(&mut client, &second).await;
    assert!(!final_resp.is_ok(), "bad signature must be rejected");

    let result = server_task.await.unwrap();
    assert!(
        result.is_err(),
        "a bad signature must fail the handshake, never fall back to unauthenticated"
    );
}

#[cfg(unix)]
#[path = "handshake_tests/listener_retirement.rs"]
mod listener_retirement;
