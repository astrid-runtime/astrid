//! Server side of the local-transport authentication protocol.

use astrid_core::dirs::AstridHome;
use astrid_core::local_transport::{self, LocalStream};
use astrid_core::profile::device_sessions::{DeviceChallenge, DeviceSession, DeviceSessions};
use astrid_core::profile::{DeviceKey, DeviceKeyId, DeviceRegistrationId};
use astrid_core::session_token::{
    HandshakeRequest, HandshakeResponse, PRINCIPAL_AUTH_NONCE_LEN, PROTOCOL_VERSION, SessionToken,
};
use astrid_core::{PrincipalId, PrincipalUid};
use astrid_events::ipc::DeviceStamp;
use astrid_types::ipc::RequestOwnerId;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

use super::{
    PrincipalAuthority, PrincipalBindingProbe, transport_identity, write_authority::ScopedWriter,
};

const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const MAX_HANDSHAKE_SIZE: usize = 4096;

/// Identity established for one accepted local connection.
#[derive(Debug, Clone)]
pub struct AuthenticatedIdentity {
    /// Cryptographically verified principal, or `anonymous` for the legacy
    /// token-only handshake.
    pub principal: PrincipalId,
    /// Immutable owner selected by the hosted identity directory.
    pub(super) principal_uid: Option<PrincipalUid>,
    /// Fingerprint of the device key that signed the challenge.
    pub device_key_id: Option<String>,
    /// Registration captured by this socket challenge.
    pub registration: Option<DeviceRegistrationId>,
    /// Opaque owner unique to this accepted local connection.
    pub request_owner: RequestOwnerId,
}

impl AuthenticatedIdentity {
    pub(super) fn device_stamp(&self) -> DeviceStamp<'_> {
        DeviceStamp {
            fingerprint: self.device_key_id.as_deref(),
            registration: self.registration.map(Into::into),
        }
    }

    /// Whether this connection proved a principal key rather than only
    /// possession of the daemon's session token.
    #[must_use]
    pub fn is_principal_verified(&self) -> bool {
        self.device_key_id.is_some()
    }
}

#[derive(Debug)]
struct VerifiedHandshake {
    principal: PrincipalId,
    principal_uid: Option<PrincipalUid>,
    key: String,
    session: DeviceSession,
}

// The retirement channel certifies that the transport is gone. Field order
// keeps that true on refusal and cancellation of a partially written ACK.
struct PendingAcknowledgement<S> {
    stream: S,
    verified: VerifiedHandshake,
}

/// Authenticate an accepted host-local stream.
///
/// Same-user peer credentials are mandatory. The session token is checked in
/// constant time and an optional principal claim must complete the existing
/// signed challenge protocol. A token-only legacy peer is deliberately bound
/// to the no-capability `anonymous` principal.
pub async fn authenticate(
    stream: LocalStream,
    expected_token: &SessionToken,
    home: &AstridHome,
    sessions: &DeviceSessions,
    authority: Option<&PrincipalAuthority>,
) -> Result<(LocalStream, AuthenticatedIdentity, Option<DeviceSession>), String> {
    verify_peer_credentials(&stream)?;
    let (stream, verified) =
        validate_handshake(stream, expected_token, home, sessions, authority).await?;
    let (principal, principal_uid, device_key_id, session) = match verified {
        Some(verified) => (
            verified.principal,
            verified.principal_uid,
            Some(verified.key),
            Some(verified.session),
        ),
        None => (PrincipalId::anonymous(), None, None, None),
    };
    Ok((
        stream,
        AuthenticatedIdentity {
            principal,
            principal_uid,
            device_key_id,
            registration: session.as_ref().and_then(DeviceSession::registration),
            request_owner: RequestOwnerId::generate(),
        },
        session,
    ))
}

async fn validate_handshake<S>(
    mut stream: S,
    expected_token: &SessionToken,
    home: &AstridHome,
    sessions: &DeviceSessions,
    authority: Option<&PrincipalAuthority>,
) -> Result<(S, Option<VerifiedHandshake>), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = read_request(&mut stream).await?;
    if request.protocol_version != PROTOCOL_VERSION {
        let reason = format!(
            "Protocol version mismatch (client={}, server={}). Restart the daemon with `astrid restart`.",
            request.protocol_version, PROTOCOL_VERSION,
        );
        let _ = send_response(&mut stream, &HandshakeResponse::error(&reason)).await;
        return Err(reason);
    }

    let Ok(client_token) = SessionToken::from_hex(&request.token) else {
        send_auth_failed(&mut stream).await;
        return Err("invalid session token".to_string());
    };
    if !expected_token.ct_eq(&client_token) {
        send_auth_failed(&mut stream).await;
        return Err("invalid session token".to_string());
    }

    let binding = authority.map(|scope| &scope.lookup);
    let (mut stream, verified) = match request.claimed_principal.as_deref() {
        Some(claimed) => {
            let (stream, verified) =
                run_principal_challenge(stream, claimed, home, sessions, binding).await?;
            (stream, Some(verified))
        },
        None => (stream, None),
    };
    let response = HandshakeResponse::ok();
    let (stream, verified) = if let Some(verified) = verified {
        let mut pending = PendingAcknowledgement { stream, verified };
        pending.send(&response, authority).await?;
        (pending.stream, Some(pending.verified))
    } else {
        send_response(&mut stream, &response)
            .await
            .map_err(|error| format!("failed to send handshake response: {error}"))?;
        (stream, None)
    };
    let safe_version: String = request.client_version.chars().take(64).collect();
    tracing::info!(
        client_version = %safe_version,
        authenticated = verified.is_some(),
        "Socket handshake succeeded"
    );
    Ok((stream, verified))
}

impl<S: AsyncWrite + Unpin> PendingAcknowledgement<S> {
    async fn send(
        &mut self,
        response: &HandshakeResponse,
        authority: Option<&PrincipalAuthority>,
    ) -> Result<(), String> {
        let verified = &self.verified;
        let mut writer = ScopedWriter::for_signed_handshake(
            &mut self.stream,
            &verified.principal,
            verified.principal_uid,
            authority,
            &verified.key,
            &verified.session,
        );
        verified
            .session
            .while_live(send_response(&mut writer, response))
            .await
            .ok_or_else(|| "device retired before handshake acknowledgement".to_owned())?
            .map_err(|error| format!("failed to send handshake response: {error}"))
    }
}

async fn read_request<S>(stream: &mut S) -> Result<HandshakeRequest, String>
where
    S: AsyncRead + Unpin,
{
    let mut len_buf = [0_u8; 4];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| "handshake timed out (5s)".to_string())?
        .map_err(|error| format!("handshake read error: {error}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_HANDSHAKE_SIZE {
        return Err(format!("handshake too large: {len} bytes"));
    }
    let mut payload = vec![0_u8; len];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut payload))
        .await
        .map_err(|_| "handshake payload timed out".to_string())?
        .map_err(|error| format!("handshake payload read error: {error}"))?;
    serde_json::from_slice(&payload).map_err(|error| format!("invalid handshake JSON: {error}"))
}

// The principal drain observes this channel only after the pending socket is gone.
struct PendingChallenge<S> {
    stream: S,
    admission: DeviceChallenge,
}

impl<S: AsyncRead + AsyncWrite + Unpin> PendingChallenge<S> {
    async fn exchange(
        &mut self,
        challenge: HandshakeResponse,
    ) -> Result<Option<HandshakeRequest>, String> {
        tokio::select! {
            biased;
            () = self.admission.retired() => Ok(None),
            result = async {
                send_response(&mut self.stream, &challenge)
                    .await
                    .map_err(|error| format!("failed to send challenge: {error}"))?;
                read_request(&mut self.stream).await
            } => result.map(Some),
        }
    }

    async fn refuse(&mut self) {
        tokio::select! {
            biased;
            () = self.admission.retired() => {},
            () = send_auth_failed(&mut self.stream) => {},
        }
    }
}

async fn run_principal_challenge<S>(
    mut stream: S,
    claimed: &str,
    home: &AstridHome,
    sessions: &DeviceSessions,
    binding: Option<&PrincipalBindingProbe>,
) -> Result<(S, VerifiedHandshake), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let principal = match PrincipalId::new(claimed) {
        Ok(principal) => principal,
        Err(error) => {
            send_auth_failed(&mut stream).await;
            return Err(format!("invalid claimed principal: {error}"));
        },
    };
    let admission = sessions
        .challenge(principal.clone())
        .map_err(|e| e.to_string())?;
    let mut pending = PendingChallenge { stream, admission };
    let principal_uid = binding.and_then(|lookup| lookup(&principal));
    if binding.is_some() && principal_uid.is_none() {
        pending.refuse().await;
        return Err("principal has no live identity binding".to_owned());
    }
    let nonce_hex = generate_nonce_hex()?;
    let Some(signed) = pending
        .exchange(HandshakeResponse::challenge(nonce_hex.clone()))
        .await?
    else {
        return Err("principal retired during handshake".to_owned());
    };
    if signed.claimed_principal.as_deref() != Some(principal.as_str()) {
        pending.refuse().await;
        return Err("principal changed during handshake".to_string());
    }
    let Some(signature_hex) = signed.signature else {
        pending.refuse().await;
        return Err("missing signature in second handshake frame".to_string());
    };
    match verify_signature(&principal, &nonce_hex, &signature_hex, home) {
        Ok((key_id, registration)) => {
            if let Some(expected) = principal_uid {
                let observed = binding.and_then(|lookup| lookup(&principal));
                if !transport_identity::same_uid(
                    expected.as_bytes(),
                    observed.as_ref().map(PrincipalUid::as_bytes),
                ) {
                    pending.refuse().await;
                    return Err("principal identity changed during handshake".to_owned());
                }
            }
            let key = DeviceKeyId::new(key_id.clone())?;
            let session = match pending.admission.bind_retaining(key, registration) {
                Ok(session) => session,
                Err((admission, error)) => {
                    PendingChallenge {
                        stream: pending.stream,
                        admission,
                    }
                    .refuse()
                    .await;
                    return Err(error.to_string());
                },
            };
            Ok((
                pending.stream,
                VerifiedHandshake {
                    principal,
                    principal_uid,
                    key: key_id,
                    session,
                },
            ))
        },
        Err(reason) => {
            pending.refuse().await;
            Err(reason)
        },
    }
}

fn verify_signature(
    principal: &PrincipalId,
    nonce_hex: &str,
    signature_hex: &str,
    home: &AstridHome,
) -> Result<(String, Option<DeviceRegistrationId>), String> {
    let profile = astrid_core::PrincipalProfile::load(home, principal)
        .map_err(|error| format!("cannot load principal profile: {error}"))?;
    let keys = profile.active_keypair_keys().ok_or_else(|| {
        format!("principal {principal} is disabled or has keypair authentication disabled")
    })?;
    verify_signature_against_keys(principal, keys, nonce_hex, signature_hex)
}

fn verify_signature_against_keys(
    principal: &PrincipalId,
    public_keys: &[DeviceKey],
    nonce_hex: &str,
    signature_hex: &str,
) -> Result<(String, Option<DeviceRegistrationId>), String> {
    let signature = astrid_crypto::Signature::from_hex(signature_hex)
        .map_err(|error| format!("malformed signature: {error}"))?;
    DeviceKey::identify_signer(
        public_keys,
        principal,
        nonce_hex,
        &signature,
        astrid_crypto::Signature::verifies_with_hex_key,
    )
    .map(|device| (device.key_id.clone(), device.registration_id))
}

fn generate_nonce_hex() -> Result<String, String> {
    use rand::{TryRng, rngs::SysRng};
    let mut nonce = [0_u8; PRINCIPAL_AUTH_NONCE_LEN];
    SysRng
        .try_fill_bytes(&mut nonce)
        .map_err(|error| format!("entropy source unavailable: {error}"))?;
    Ok(hex::encode(nonce))
}

async fn send_auth_failed<S>(stream: &mut S)
where
    S: AsyncWrite + Unpin,
{
    if let Err(error) =
        send_response(stream, &HandshakeResponse::error("authentication failed")).await
    {
        tracing::warn!(%error, "failed to send handshake error response");
    }
}

async fn send_response<S>(
    stream: &mut S,
    response: &HandshakeResponse,
) -> Result<(), std::io::Error>
where
    S: AsyncWrite + Unpin,
{
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let bytes = serde_json::to_vec(response)
            .map_err(|error| std::io::Error::other(format!("serialize handshake: {error}")))?;
        super::framing::write_frame(stream, &bytes).await
    })
    .await
    .map_err(|_| std::io::Error::other("handshake response write timed out (5s)"))?
}

fn verify_peer_credentials(stream: &LocalStream) -> Result<(), String> {
    match local_transport::peer_is_current_user(stream) {
        Ok(true) => Ok(()),
        Ok(false) => Err("peer operating-system user does not match daemon user".to_string()),
        Err(error) => Err(format!("failed to check peer credentials: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    use astrid_core::profile::DeviceScope;
    use astrid_core::session_token::principal_auth_challenge_message;
    use tokio::io::{AsyncRead, AsyncWrite};

    use super::*;
    use tokio::io::AsyncWriteExt;

    fn full_device(keypair: &astrid_crypto::KeyPair) -> DeviceKey {
        DeviceKey::new(
            keypair.export_public_key().to_hex(),
            DeviceScope::Full,
            None,
            0,
        )
    }

    fn home_with_key(
        principal: &PrincipalId,
        keypair: &astrid_crypto::KeyPair,
    ) -> (tempfile::TempDir, AstridHome) {
        let temp = tempfile::tempdir().expect("tempdir");
        let home = AstridHome::from_path(temp.path());
        let mut profile = astrid_core::PrincipalProfile::default();
        profile.auth.public_keys.push(full_device(keypair));
        profile
            .auth
            .methods
            .push(astrid_core::profile::AuthMethod::Keypair);
        let path = astrid_core::PrincipalProfile::path_for(&home, principal);
        std::fs::create_dir_all(path.parent().expect("profile parent"))
            .expect("create profile dir");
        profile.save_to_path(&path).expect("save profile");
        (temp, home)
    }

    async fn exchange<S>(stream: &mut S, request: &HandshakeRequest) -> HandshakeResponse
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        send_request(stream, request).await;
        let mut len_buf = [0_u8; 4];
        stream.read_exact(&mut len_buf).await.expect("read len");
        let mut response = vec![0_u8; u32::from_be_bytes(len_buf) as usize];
        stream
            .read_exact(&mut response)
            .await
            .expect("read response");
        serde_json::from_slice(&response).expect("parse response")
    }

    async fn send_request(stream: &mut (impl AsyncWrite + Unpin), request: &HandshakeRequest) {
        let bytes = serde_json::to_vec(request).expect("serialize request");
        let len = u32::try_from(bytes.len()).expect("bounded request");
        stream
            .write_all(&len.to_be_bytes())
            .await
            .expect("write len");
        stream.write_all(&bytes).await.expect("write request");
        stream.flush().await.expect("flush request");
    }

    struct ParkedWrite {
        writing: Option<tokio::sync::oneshot::Sender<()>>,
        dropping: Option<tokio::sync::oneshot::Sender<()>>,
        finish_drop: std::sync::mpsc::Receiver<()>,
    }

    impl AsyncWrite for ParkedWrite {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            if let Some(writing) = self.writing.take() {
                let _ = writing.send(());
            }
            std::task::Poll::Pending
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            panic!("a parked writer cannot flush");
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            panic!("retirement drops the transport");
        }
    }

    impl AsyncRead for ParkedWrite {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            panic!("the challenge must finish writing before reading");
        }
    }

    impl Drop for ParkedWrite {
        fn drop(&mut self) {
            if let Some(dropping) = self.dropping.take() {
                let _ = dropping.send(());
            }
            let _ = self
                .finish_drop
                .recv_timeout(std::time::Duration::from_secs(5));
        }
    }

    #[tokio::test]
    async fn retirement_cannot_acknowledge_while_the_handshake_socket_is_dropping() {
        use std::task::{Context, Waker};

        let principal = PrincipalId::new("alice").unwrap();
        let fingerprint = "a".repeat(16);
        let key = DeviceKeyId::new(fingerprint.clone()).unwrap();
        let sessions = DeviceSessions::default();
        let session = sessions
            .challenge(principal.clone())
            .unwrap()
            .bind(key.clone(), None)
            .unwrap();
        let (writing, written) = tokio::sync::oneshot::channel();
        let (dropping, drop_started) = tokio::sync::oneshot::channel();
        let (allow_drop, finish_drop) = std::sync::mpsc::channel();
        let mut pending = PendingAcknowledgement {
            stream: ParkedWrite {
                writing: Some(writing),
                dropping: Some(dropping),
                finish_drop,
            },
            verified: VerifiedHandshake {
                principal: principal.clone(),
                principal_uid: None,
                key: fingerprint,
                session,
            },
        };
        let serving = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap()
                .block_on(async move { pending.send(&HandshakeResponse::ok(), None).await })
        });
        written.await.unwrap();
        let mut retiring = std::pin::pin!(sessions.retire(&principal, &key));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(retiring.as_mut().poll(&mut cx).is_pending());
        drop_started.await.unwrap();
        let while_dropping = retiring.as_mut().poll(&mut cx);
        allow_drop.send(()).unwrap();
        assert!(while_dropping.is_pending());
        retiring.await.unwrap();
        assert_eq!(
            serving.join().unwrap().unwrap_err(),
            "device retired before handshake acknowledgement"
        );
    }

    #[tokio::test]
    async fn principal_retirement_waits_for_a_parked_challenge_transport_to_drop() {
        use std::task::{Context, Waker};

        let principal = PrincipalId::new("alice").unwrap();
        let sessions = DeviceSessions::default();
        let listener_sessions = sessions.clone();
        let (writing, written) = tokio::sync::oneshot::channel();
        let (dropping, drop_started) = tokio::sync::oneshot::channel();
        let (allow_drop, finish_drop) = std::sync::mpsc::channel();
        let stream = ParkedWrite {
            writing: Some(writing),
            dropping: Some(dropping),
            finish_drop,
        };
        let listener = std::thread::spawn(move || {
            let temp = tempfile::tempdir().unwrap();
            let home = AstridHome::from_path(temp.path());
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap()
                .block_on(run_principal_challenge(
                    stream,
                    "alice",
                    &home,
                    &listener_sessions,
                    None,
                ))
        });
        written.await.unwrap();
        let mut retiring = std::pin::pin!(sessions.retire_principal(&principal));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(retiring.as_mut().poll(&mut cx).is_pending());
        drop_started.await.unwrap();
        let while_dropping = retiring.as_mut().poll(&mut cx);
        allow_drop.send(()).unwrap();
        assert!(while_dropping.is_pending());
        retiring.await.unwrap();
        assert!(
            matches!(listener.join().unwrap(), Err(error) if error == "principal retired during handshake")
        );
    }

    #[tokio::test]
    async fn signed_handshake_returns_principal_and_device() {
        signed_handshake(None).await;
    }

    #[tokio::test]
    async fn retirement_during_signed_challenge_refuses_the_old_nonce() {
        signed_handshake(Some(ChallengeChange::DeviceRetired)).await;
    }

    #[tokio::test]
    async fn principal_retirement_closes_a_parked_native_challenge() {
        let principal = PrincipalId::new("alice").expect("principal");
        let keypair = astrid_crypto::KeyPair::generate();
        let (_temp, home) = home_with_key(&principal, &keypair);
        let token = SessionToken::generate();
        let request = HandshakeRequest {
            token: token.to_hex(),
            protocol_version: PROTOCOL_VERSION,
            client_version: "test".to_owned(),
            claimed_principal: Some(principal.to_string()),
            signature: None,
        };
        let (server, mut client) = tokio::io::duplex(16 * 1024);
        let sessions = DeviceSessions::default();
        let server_sessions = sessions.clone();
        let task = tokio::spawn(async move {
            validate_handshake(server, &token, &home, &server_sessions, None).await
        });
        assert!(exchange(&mut client, &request).await.challenge.is_some());

        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            sessions.retire_principal(&principal),
        )
        .await
        .expect("the parked handshake releases the channel before its read deadline")
        .expect("retire the principal");
        let result = task.await.expect("listener task");
        assert_eq!(
            result.expect_err("retired challenge"),
            "principal retired during handshake"
        );
    }

    enum ChallengeChange {
        DeviceRetired,
        PrincipalReplaced,
        AcknowledgementDenied,
    }

    #[tokio::test]
    async fn hosted_handshake_refuses_a_replaced_principal_uid() {
        signed_handshake(Some(ChallengeChange::PrincipalReplaced)).await;
    }

    #[tokio::test]
    async fn signed_handshake_success_requires_the_hosted_write_scope() {
        signed_handshake(Some(ChallengeChange::AcknowledgementDenied)).await;
    }

    fn test_authority(
        current: &Arc<Mutex<PrincipalUid>>,
        writes: &Arc<AtomicBool>,
    ) -> PrincipalAuthority {
        let live = Arc::clone(current);
        let scoped = Arc::clone(current);
        let writes = Arc::clone(writes);
        PrincipalAuthority::new(
            Arc::new(move |_| Some(*live.lock().unwrap())),
            Arc::new(move |_, expected, poll| {
                let guard = scoped.lock().unwrap();
                if *guard == expected && writes.load(Ordering::Relaxed) {
                    poll();
                }
            }),
        )
    }

    async fn signed_handshake(change: Option<ChallengeChange>) {
        let principal = PrincipalId::new("alice").expect("principal");
        let keypair = astrid_crypto::KeyPair::generate();
        let (_temp, home) = home_with_key(&principal, &keypair);
        let saved = astrid_core::PrincipalProfile::load(&home, &principal).unwrap();
        let expected = &saved.auth.public_keys[0];
        assert!(expected.registration_id.is_some());
        let token = SessionToken::generate();
        let token_hex = token.to_hex();
        let (server, mut client) = tokio::io::duplex(16 * 1024);
        let sessions = DeviceSessions::default();
        let listener_sessions = sessions.clone();
        let uid = PrincipalUid::from_bytes([1; 32]);
        let current = Arc::new(Mutex::new(uid));
        let writes_allowed = Arc::new(AtomicBool::new(true));
        let authority = test_authority(&current, &writes_allowed);
        let task = tokio::spawn(async move {
            validate_handshake(server, &token, &home, &listener_sessions, Some(&authority)).await
        });

        let first = HandshakeRequest {
            token: token_hex.clone(),
            protocol_version: PROTOCOL_VERSION,
            client_version: "test".to_owned(),
            claimed_principal: Some(principal.to_string()),
            signature: None,
        };
        let challenge = exchange(&mut client, &first)
            .await
            .challenge
            .expect("challenge");
        let refusal = match change {
            Some(ChallengeChange::DeviceRetired) => {
                // The profile still contains the key from the original challenge.
                let key = DeviceKeyId::new(full_device(&keypair).key_id).unwrap();
                sessions.retire(&principal, &key).await.unwrap();
                Some("device retired during handshake")
            },
            Some(ChallengeChange::PrincipalReplaced) => {
                *current.lock().unwrap() = PrincipalUid::from_bytes([2; 32]);
                Some("principal identity changed during handshake")
            },
            Some(ChallengeChange::AcknowledgementDenied) => {
                writes_allowed.store(false, Ordering::Relaxed);
                None
            },
            None => None,
        };
        let signed_message = principal_auth_challenge_message(principal.as_str(), &challenge);
        let second = HandshakeRequest {
            token: token_hex,
            protocol_version: PROTOCOL_VERSION,
            client_version: "test".to_owned(),
            claimed_principal: Some(principal.to_string()),
            signature: Some(keypair.sign(signed_message.as_bytes()).to_hex()),
        };
        if matches!(change, Some(ChallengeChange::AcknowledgementDenied)) {
            send_request(&mut client, &second).await;
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            let error = task.await.unwrap().unwrap_err();
            assert!(
                error.contains("native socket write authority unavailable"),
                "{error}"
            );
            return;
        }
        let response = exchange(&mut client, &second).await;
        if let Some(reason) = refusal {
            assert!(!response.is_ok());
            assert_eq!(task.await.unwrap().unwrap_err(), reason);
            return;
        }
        assert!(response.is_ok());
        let (_stream, identity) = task.await.expect("server task").expect("valid handshake");
        assert_eq!(
            identity.map(|verified| (
                verified.principal,
                verified.principal_uid,
                verified.key,
                verified.session.registration()
            )),
            Some((
                principal,
                Some(uid),
                expected.key_id.clone(),
                expected.registration_id
            ))
        );
    }

    #[tokio::test]
    async fn principal_cannot_change_between_handshake_frames() {
        let principal = PrincipalId::new("alice").expect("principal");
        let keypair = astrid_crypto::KeyPair::generate();
        let (_temp, home) = home_with_key(&principal, &keypair);
        let token = SessionToken::generate();
        let token_hex = token.to_hex();
        let (server, mut client) = tokio::io::duplex(16 * 1024);
        let task = tokio::spawn(async move {
            validate_handshake(server, &token, &home, &DeviceSessions::default(), None).await
        });
        let first = HandshakeRequest {
            token: token_hex.clone(),
            protocol_version: PROTOCOL_VERSION,
            client_version: "test".to_owned(),
            claimed_principal: Some(principal.to_string()),
            signature: None,
        };
        let challenge = exchange(&mut client, &first)
            .await
            .challenge
            .expect("challenge");
        let signed_message = principal_auth_challenge_message(principal.as_str(), &challenge);
        let second = HandshakeRequest {
            token: token_hex,
            protocol_version: PROTOCOL_VERSION,
            client_version: "test".to_owned(),
            claimed_principal: Some("bob".to_owned()),
            signature: Some(keypair.sign(signed_message.as_bytes()).to_hex()),
        };
        assert!(!exchange(&mut client, &second).await.is_ok());
        assert!(task.await.expect("server task").is_err());
    }

    #[test]
    fn registered_key_cannot_authenticate_when_keypair_method_is_disabled() {
        let principal = PrincipalId::new("alice").expect("principal");
        let keypair = astrid_crypto::KeyPair::generate();
        let (_temp, home) = home_with_key(&principal, &keypair);
        let profile_path = astrid_core::PrincipalProfile::path_for(&home, &principal);
        let mut profile = astrid_core::PrincipalProfile::load_from_path(&profile_path)
            .expect("load generated profile");
        profile.auth.methods.clear();
        profile.save_to_path(&profile_path).expect("save profile");

        let nonce_hex = "00".repeat(PRINCIPAL_AUTH_NONCE_LEN);
        let message = principal_auth_challenge_message(principal.as_str(), &nonce_hex);
        let signature = keypair.sign(message.as_bytes()).to_hex();
        let error = verify_signature(&principal, &nonce_hex, &signature, &home)
            .expect_err("keypair method must gate registered keys");
        assert!(
            error.contains("keypair authentication disabled"),
            "unexpected error: {error}"
        );
    }
}
