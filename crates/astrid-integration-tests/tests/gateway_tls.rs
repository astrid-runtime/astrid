//! Gateway HTTPS smoke test against a self-signed cert.
//!
//! Proves that the gateway's optional `[tls]` block actually
//! terminates TLS — boots the gateway with a self-signed
//! `rcgen`-generated cert+key, fires a real `reqwest` HTTPS request
//! at `/api/openapi.json`, and checks the response. Without this test, the
//! TLS wiring is one parse-failure away from silently regressing.
//!
//! Generating the cert at test time (rather than checking one into
//! `tests/fixtures/`) avoids the maintenance burden of rotating an
//! expired test cert and the security-scanner false positives a
//! checked-in cert tends to attract.
//!
//! The TLS test runs without the kernel — `GatewayState::new` just
//! reads the cert + key from disk and starts axum-server. The kernel
//! is exercised independently in `gateway_e2e.rs`; we don't need both
//! moving parts here.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use astrid_gateway::{
    GatewayConfig, GatewayState,
    config::TlsConfig,
    routes::distribution::{DistributionInfo, OnboardingFields},
    state::SigningMaterial,
};

/// Write a self-signed cert + private key into the tempdir and
/// return the paths. The certificate covers `localhost`.
fn mint_self_signed(dir: &std::path::Path) -> (PathBuf, PathBuf) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
        .expect("rcgen self-signed cert");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).expect("write cert");
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).expect("write key");
    (cert_path, key_path)
}

/// Build a `GatewayState` configured to terminate TLS on `bind_addr`.
fn tls_state(bind_addr: SocketAddr, cert_path: PathBuf, key_path: PathBuf) -> Arc<GatewayState> {
    let cfg = GatewayConfig {
        enabled: true,
        listen: bind_addr.to_string(),
        tls: Some(TlsConfig {
            cert_path,
            key_path,
        }),
        ..GatewayConfig::default()
    };
    cfg.validate().expect("TLS config validates");
    Arc::new(GatewayState {
        config: cfg,
        signing: SigningMaterial::fresh(),
        distribution: Arc::new(DistributionInfo::single_tenant()),
        onboarding: Arc::new(OnboardingFields::default()),
        redeem_limiter: tokio::sync::Mutex::default(),
        metrics_handle: astrid_gateway::metrics::install_recorder().expect("recorder"),
        event_bus: Some(Arc::new(astrid_events::EventBus::new())),
        storage_kv: None,
        revoked_at: std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
        revoked_key_ids: std::sync::Arc::new(std::sync::RwLock::new(
            std::collections::HashMap::new(),
        )),
        audit_log: None,
        session_id: None,
        kernel_principal_fences: false,
        kernel_device_fences: false,
        active_registration: None,
        response_authority: None,
        principal_directory: None,
        gateway_route_uuid: uuid::Uuid::new_v4(),
        readiness_probe: None,
        topic_probe: None,
        registry_timeout: None,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gateway_terminates_tls_for_openapi_endpoint() {
    // Bind to 127.0.0.1:0 so the kernel picks a free port — running
    // tests in parallel must not collide on a fixed port.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("ephemeral bind");
    let addr = listener.local_addr().expect("local addr");
    drop(listener); // free the port; axum-server opens its own listener

    let tempdir = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path) = mint_self_signed(tempdir.path());
    let certificate =
        reqwest::Certificate::from_pem(&std::fs::read(&cert_path).expect("read test certificate"))
            .expect("parse test certificate");
    let client = reqwest::Client::builder()
        .no_proxy()
        .resolve("localhost", addr)
        .tls_built_in_root_certs(false)
        .add_root_certificate(certificate)
        .build()
        .expect("build reqwest");

    let state = tls_state(addr, cert_path, key_path);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    let serving = Arc::clone(&state);
    let mut server = tokio::spawn(async move {
        astrid_gateway::run(serving, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    // A retry count cannot bound a pending HTTP request. This watchdog
    // covers asynchronous stalls; a synchronously blocked runtime still
    // requires a process-level CI timeout. It is not operator policy.
    let mut checks = tokio::spawn(async move { check_tls_gateway(&state, &client, addr).await });
    let (checked, stopped) = finish_tls_fixture(
        &mut checks,
        &mut server,
        shutdown_tx,
        std::time::Duration::from_secs(20),
        std::time::Duration::from_secs(5),
    )
    .await;
    eprintln!("TLS fixture: server result: {stopped:?}");
    checked
        .expect("TLS checks exceeded 20s")
        .expect("TLS checks failed");
    stopped
        .expect("server shut down within 5s")
        .expect("gateway task panicked")
        .expect("gateway serving failed");
}

type TaskDeadline<T> = Result<Result<T, tokio::task::JoinError>, tokio::time::error::Elapsed>;

async fn finish_tls_fixture<C, S>(
    checks: &mut tokio::task::JoinHandle<C>,
    server: &mut tokio::task::JoinHandle<S>,
    shutdown: tokio::sync::oneshot::Sender<()>,
    check_budget: std::time::Duration,
    stop_budget: std::time::Duration,
) -> (TaskDeadline<C>, TaskDeadline<S>) {
    let checked = tokio::time::timeout(check_budget, &mut *checks).await;
    if checked.is_err() {
        checks.abort();
        let _ = checks.await;
    }
    // Observe cleanup even when a check panics or times out. A dropped
    // JoinHandle would detach the gateway instead of cancelling it.
    eprintln!("TLS fixture: shutdown");
    let _ = shutdown.send(());
    let stopped = tokio::time::timeout(stop_budget, &mut *server).await;
    if stopped.is_err() {
        server.abort();
        let _ = server.await;
    }
    (checked, stopped)
}

#[tokio::test]
async fn stalled_tls_checks_are_cancelled_and_server_is_stopped() {
    struct Dropped(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let checks_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let shutdown_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let check_guard = Dropped(Arc::clone(&checks_dropped));
    let server_guard = Dropped(Arc::clone(&server_dropped));
    let seen = Arc::clone(&shutdown_seen);
    let (shutdown, signal) = tokio::sync::oneshot::channel();
    let mut checks = tokio::spawn(async move {
        let _guard = check_guard;
        std::future::pending::<()>().await;
    });
    let mut server = tokio::spawn(async move {
        let _guard = server_guard;
        signal.await.expect("fixture must request shutdown");
        seen.store(true, std::sync::atomic::Ordering::SeqCst);
        std::future::pending::<()>().await;
    });
    let budget = std::time::Duration::from_millis(20);
    let (checked, stopped) = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        finish_tls_fixture(&mut checks, &mut server, shutdown, budget, budget),
    )
    .await
    .expect("both fixture watchdogs must complete");
    assert!(checked.is_err(), "pending checks must time out");
    assert!(stopped.is_err(), "unresponsive server must time out");
    assert!(checks_dropped.load(std::sync::atomic::Ordering::SeqCst));
    assert!(server_dropped.load(std::sync::atomic::Ordering::SeqCst));
    assert!(shutdown_seen.load(std::sync::atomic::Ordering::SeqCst));
}

async fn check_tls_gateway(state: &GatewayState, client: &reqwest::Client, addr: SocketAddr) {
    eprintln!("TLS fixture: readiness");
    let url = format!("https://localhost:{}/api/openapi.json", addr.port());
    let mut last_err: Option<reqwest::Error> = None;
    let mut response = None;
    for _ in 0..50 {
        match client
            .get(&url)
            .timeout(std::time::Duration::from_secs(3))
            .send()
            .await
        {
            Ok(r) => {
                response = Some(r);
                break;
            },
            Err(e) => last_err = Some(e),
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let response = response.unwrap_or_else(|| {
        panic!("TLS gateway never responded at {url}; last error: {last_err:?}")
    });
    assert!(
        response.status().is_success(),
        "openapi: {}",
        response.status()
    );
    // HSTS must be set on the TLS path (RFC 6797 only meaningful
    // over a real https:// origin, so we wire it conditionally).
    let hsts = response
        .headers()
        .get("strict-transport-security")
        .expect("HSTS must be set on TLS responses")
        .to_str()
        .unwrap();
    assert!(
        hsts.contains("max-age=") && hsts.contains("includeSubDomains"),
        "HSTS must carry max-age + includeSubDomains: {hsts}"
    );
    // Consume the finite body before opening intentionally idle SSE streams.
    let document: serde_json::Value = response.json().await.expect("OpenAPI document");
    assert!(document.get("openapi").is_some(), "OpenAPI version missing");
    eprintln!("TLS fixture: live revocations");
    check_live_revocations(state, client, addr).await;
    eprintln!("TLS fixture: checks complete");
}

async fn assert_initial_authentication(client: &reqwest::Client, url: &str, tokens: [&str; 2]) {
    for token in tokens {
        assert_eq!(
            client
                .get(url)
                .bearer_auth(token)
                .timeout(std::time::Duration::from_secs(3))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
    }
}

async fn check_live_revocations(state: &GatewayState, client: &reqwest::Client, addr: SocketAddr) {
    use astrid_events::{
        AstridEvent, EventMetadata,
        ipc::{IpcMessage, IpcPayload, Topic},
    };
    use astrid_gateway::auth::{mint_bearer, mint_bearer_scoped, verify_bearer};

    let bus = state.event_bus.as_ref().unwrap();
    let alice = astrid_core::PrincipalId::new("alice").unwrap();
    let bob = astrid_core::PrincipalId::new("bob").unwrap();
    let key = "cafecafe";
    let bearer = mint_bearer(&state.signing.signer, &alice, 3600);
    let device = mint_bearer_scoped(&state.signing.signer, &bob, key, 3600);
    let peer = mint_bearer(&state.signing.signer, &bob, 3600);
    let issued = verify_bearer(state, &bearer).unwrap().issued_at_epoch;
    let paired = verify_bearer(state, &device).unwrap().issued_at_epoch;
    // The fixture certificate names localhost, not the bind address. The
    // client already resolves that name to this listener.
    let url = format!("https://localhost:{}/api/auth/me", addr.port());
    eprintln!("TLS fixture: initial authentication");
    assert_initial_authentication(client, &url, [&bearer, &device]).await;
    // The wake is edge-triggered, so these idle bodies must already be subscribed.
    let events = format!("https://localhost:{}/api/events", addr.port());
    eprintln!("TLS fixture: SSE subscriptions");
    let mut alice_events = open_idle_event_stream(client, &events, &bearer).await;
    let mut device_events = open_idle_event_stream(client, &events, &device).await;
    let mut peer_events = open_idle_event_stream(client, &events, &peer).await;
    eprintln!("TLS fixture: publish revocations");
    for record in [
        serde_json::json!({"method":"admin.agent.delete","outcome":"success","target_principal":"alice","ts_epoch":issued}),
        serde_json::json!({"method":"admin.auth.pair.revoke","outcome":"success","target_principal":"bob","ts_epoch":paired,"params":{"params":{"key_id":key}}}),
    ] {
        let message = IpcMessage::new(
            Topic::from_raw(astrid_gateway::routes::events::AUDIT_TOPIC),
            IpcPayload::RawJson(record),
            uuid::Uuid::new_v4(),
        )
        .with_principal("admin".to_owned());
        let delivered = bus.publish(AstridEvent::Ipc {
            metadata: EventMetadata::new("gateway-tls-test"),
            message,
        });
        assert!(delivered > 0, "audit event must reach a subscription");
    }
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            let principal_epoch = state.revoked_at.read().unwrap().get(&alice).copied();
            let device_epoch = state
                .revoked_key_ids
                .read()
                .unwrap()
                .get(&astrid_storage::gateway_fences::device_address(
                    bob.as_str(),
                    key,
                ))
                .copied();
            if principal_epoch.is_some_and(|epoch| epoch >= issued)
                && device_epoch.is_some_and(|epoch| epoch >= paired)
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("both revocation watchers must update the serving TLS gateway");
    assert!(
        state.revoked_key_ids.read().unwrap().get(key).is_none(),
        "an unambiguous owner must not install a global device fence"
    );
    assert_streams_after_revocation(
        &mut [&mut alice_events, &mut device_events],
        &mut peer_events,
    )
    .await;
    eprintln!("TLS fixture: post-revocation authentication");
    for (token, expected) in [
        (&bearer, reqwest::StatusCode::UNAUTHORIZED),
        (&device, reqwest::StatusCode::UNAUTHORIZED),
        (&peer, reqwest::StatusCode::OK),
    ] {
        assert_eq!(
            client
                .get(&url)
                .bearer_auth(token)
                .timeout(std::time::Duration::from_secs(3))
                .send()
                .await
                .unwrap()
                .status(),
            expected
        );
    }
}

struct IdleEventBody {
    chunks: std::pin::Pin<Box<dyn futures::Stream<Item = Result<Vec<u8>, String>> + Send>>,
}

async fn open_idle_event_stream(client: &reqwest::Client, url: &str, token: &str) -> IdleEventBody {
    use futures::StreamExt;

    let response = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        client.get(url).bearer_auth(token).send(),
    )
    .await
    .expect("event stream response")
    .expect("event stream request");
    assert_eq!(
        response.status(),
        reqwest::StatusCode::OK,
        "authenticated events: {url}"
    );
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    assert!(
        content_type
            .split(';')
            .next()
            .is_some_and(|mime| { mime.trim().eq_ignore_ascii_case("text/event-stream") }),
        "live events must be an event stream, got {content_type}"
    );
    let mut chunks = Box::pin(response.bytes_stream().map(|chunk| {
        chunk
            .map(|bytes| bytes.to_vec())
            .map_err(|error| error.to_string())
    }));
    let mut collected = String::new();
    let deadline = tokio::time::Instant::now()
        .checked_add(std::time::Duration::from_secs(3))
        .expect("idle stream deadline");
    while !collected.contains("event: ready") {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "ready frame missing from {url}, saw {collected:?}"
        );
        let chunk = tokio::time::timeout(remaining, chunks.next())
            .await
            .expect("ready frame")
            .expect("event stream closed before ready")
            .expect("ready bytes");
        collected.push_str(&String::from_utf8_lossy(&chunk));
    }
    IdleEventBody { chunks }
}

async fn assert_streams_after_revocation(
    revoked: &mut [&mut IdleEventBody],
    survivor: &mut IdleEventBody,
) {
    let deadline = tokio::time::Instant::now()
        .checked_add(std::time::Duration::from_secs(3))
        .expect("idle stream deadline");
    let close_revoked = async {
        for body in revoked.iter_mut() {
            stream_ends_before(body, deadline).await;
        }
    };
    tokio::join!(close_revoked, stream_stays_open(survivor, deadline),);
}

async fn stream_ends_before(body: &mut IdleEventBody, deadline: tokio::time::Instant) {
    use futures::StreamExt;

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "revoked idle event stream stayed open"
        );
        match tokio::time::timeout(remaining, body.chunks.next()).await {
            Err(elapsed) => panic!("revoked idle event stream stayed open: {elapsed}"),
            Ok(None) => return,
            Ok(Some(Err(_error))) => return,
            Ok(Some(Ok(bytes))) => {
                let text = String::from_utf8_lossy(&bytes);
                assert!(
                    !text.contains("keep-alive"),
                    "revoked stream emitted a keepalive: {text}"
                );
            },
        }
    }
}

async fn stream_stays_open(body: &mut IdleEventBody, deadline: tokio::time::Instant) {
    use futures::StreamExt;

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return;
        }
        match tokio::time::timeout(remaining, body.chunks.next()).await {
            Err(_elapsed) => return,
            Ok(None) => panic!("unrelated bearer stream closed"),
            Ok(Some(Err(error))) => panic!("unrelated bearer stream closed: {error}"),
            Ok(Some(Ok(bytes))) => {
                let text = String::from_utf8_lossy(&bytes);
                assert!(
                    text.trim().is_empty(),
                    "unrelated stream produced {text:?} instead of staying idle"
                );
            },
        }
    }
}

fn http_gateway_state(
    addr: SocketAddr,
    session: astrid_core::SessionId,
    bus: Arc<astrid_events::EventBus>,
) -> Arc<GatewayState> {
    let cfg = GatewayConfig {
        enabled: true,
        listen: addr.to_string(),
        tls: None,
        ..GatewayConfig::default()
    };
    cfg.validate().expect("plain gateway config validates");
    Arc::new(GatewayState {
        config: cfg,
        signing: SigningMaterial::fresh(),
        distribution: Arc::new(DistributionInfo::single_tenant()),
        onboarding: Arc::new(OnboardingFields::default()),
        redeem_limiter: tokio::sync::Mutex::default(),
        metrics_handle: astrid_gateway::metrics::install_recorder().expect("recorder"),
        event_bus: Some(bus),
        storage_kv: None,
        revoked_at: std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
        revoked_key_ids: std::sync::Arc::new(std::sync::RwLock::new(
            std::collections::HashMap::new(),
        )),
        audit_log: None,
        session_id: Some(session),
        kernel_principal_fences: false,
        kernel_device_fences: true,
        active_registration: None,
        response_authority: None,
        principal_directory: None,
        gateway_route_uuid: uuid::Uuid::new_v4(),
        readiness_probe: None,
        topic_probe: None,
        registry_timeout: None,
    })
}

fn spawn_device_revoke_responder(
    bus: Arc<astrid_events::EventBus>,
    publisher: astrid_events::KernelReplyPublisher,
    source: uuid::Uuid,
    live_fences: astrid_storage::gateway_fences::DeviceFences,
) {
    use astrid_core::kernel_api::{AdminKernelResponse, AdminRequestKind, AdminResponseBody};
    use astrid_events::ipc::{IpcMessage, IpcPayload};
    use astrid_events::{AstridEvent, EventMetadata};

    let probe = AdminRequestKind::PairDeviceRevoke {
        principal: astrid_core::PrincipalId::new("bob").expect("principal"),
        key_id: "cafecafecafecafe".to_owned(),
    };
    let request_topic = astrid_uplink::request_topic(&probe);
    let response_topic = astrid_uplink::response_topic(&probe);
    let mut requests = bus.subscribe_topic_as(request_topic.as_str(), "device-delete-test");
    tokio::spawn(async move {
        let event = requests.recv().await.expect("device revoke request");
        let AstridEvent::Ipc { message, .. } = &*event else {
            panic!("device revoke request must be IPC");
        };
        let value = match &message.payload {
            IpcPayload::RawJson(value) => value.clone(),
            other => serde_json::to_value(other).expect("request payload"),
        };
        let request_id = value
            .get("request_id")
            .and_then(serde_json::Value::as_str)
            .expect("request id")
            .to_owned();
        live_fences
            .write()
            .expect("kernel owned device fence")
            .insert(
                astrid_storage::gateway_fences::device_address("bob", "cafecafecafecafe"),
                u64::MAX,
            );
        let body = AdminKernelResponse::for_request(
            Some(request_id),
            AdminResponseBody::PairDeviceRevoked {
                key_id: "cafecafecafecafe".to_owned(),
                retired_calling_device: false,
            },
        );
        let payload = serde_json::to_value(body).expect("response payload");
        let message = IpcMessage::new(response_topic, IpcPayload::RawJson(payload), source);
        let _ = publisher.publish(
            &bus,
            AstridEvent::Ipc {
                metadata: EventMetadata::new("gateway-tls-test"),
                message,
            },
        );
    });
}

async fn wait_until_gateway_serves(client: &reqwest::Client, url: &str) {
    let mut last_err = None;
    for _ in 0..50 {
        match client.get(url).send().await {
            Ok(response) if response.status().is_success() => return,
            Ok(response) => last_err = Some(format!("status {}", response.status())),
            Err(error) => last_err = Some(error.to_string()),
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("gateway never served {url}: {last_err:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_event_stream_closes_after_device_delete() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("ephemeral bind");
    let addr = listener.local_addr().expect("local addr");
    drop(listener);

    let session = astrid_core::SessionId::new();
    let source = session.0;
    let (bus, publisher) = astrid_events::EventBus::new_kernel();
    let state = http_gateway_state(addr, session, Arc::new(bus));
    spawn_device_revoke_responder(
        state.event_bus.clone().expect("event bus"),
        publisher,
        source,
        Arc::clone(&state.revoked_key_ids),
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let serving = Arc::clone(&state);
    let server = tokio::spawn(async move {
        astrid_gateway::run(serving, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    let root = format!("http://{addr}");
    wait_until_gateway_serves(&client, &format!("{root}/api/openapi.json")).await;

    let bob = astrid_core::PrincipalId::new("bob").expect("bob");
    let alice = astrid_core::PrincipalId::new("alice").expect("alice");
    let device = astrid_gateway::auth::mint_bearer_scoped(
        &state.signing.signer,
        &bob,
        "cafecafecafecafe",
        3600,
    );
    let administrator = astrid_gateway::auth::mint_bearer(&state.signing.signer, &bob, 3600);
    let peer = astrid_gateway::auth::mint_bearer(&state.signing.signer, &alice, 3600);
    let events = format!("{root}/api/events");
    let mut device_events = open_idle_event_stream(&client, &events, &device).await;
    let mut peer_events = open_idle_event_stream(&client, &events, &peer).await;

    let deleted = client
        .delete(format!(
            "{root}/api/sys/principals/bob/devices/cafecafecafecafe"
        ))
        .bearer_auth(&administrator)
        .send()
        .await
        .expect("delete device");
    let status = deleted.status();
    let body = deleted.text().await.expect("delete response body");
    assert_eq!(status, reqwest::StatusCode::NO_CONTENT, "{body}");
    assert_streams_after_revocation(&mut [&mut device_events], &mut peer_events).await;
    // The surviving stream is still open. Drop both clients before shutdown
    // so graceful stop is not held by the idle peer connection.
    drop(device_events);
    drop(peer_events);

    let _ = shutdown_tx.send(());
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .expect("server shut down within 5s");
}

#[tokio::test]
async fn missing_cert_path_refuses_boot() {
    // The validate() path is the one that catches this; double-check
    // the integration shape so a daemon-side regression (e.g. some
    // future refactor that drops the validate() call) is caught.
    let cfg = GatewayConfig {
        enabled: true,
        listen: "127.0.0.1:0".into(),
        tls: Some(TlsConfig {
            cert_path: PathBuf::from("/dev/null/does/not/exist.pem"),
            key_path: PathBuf::from("/dev/null/does/not/exist.key"),
        }),
        ..GatewayConfig::default()
    };
    let err = cfg.validate().expect_err("missing cert must refuse boot");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("cert-path"),
        "boot-refusal message must surface cert-path: {msg}"
    );
}

#[tokio::test]
async fn plain_http_path_still_works_when_no_tls_block() {
    // Regression: the TLS dispatch in `gateway::run` must not break
    // the existing plain-HTTP path. With `tls = None`, the gateway
    // boots over plain HTTP as before.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("ephemeral bind");
    let addr = listener.local_addr().expect("local addr");
    drop(listener);

    let cfg = GatewayConfig {
        enabled: true,
        listen: addr.to_string(),
        tls: None,
        ..GatewayConfig::default()
    };
    cfg.validate().expect("no-tls config validates");
    let state = Arc::new(GatewayState {
        config: cfg,
        signing: SigningMaterial::fresh(),
        distribution: Arc::new(DistributionInfo::single_tenant()),
        onboarding: Arc::new(OnboardingFields::default()),
        redeem_limiter: tokio::sync::Mutex::default(),
        metrics_handle: astrid_gateway::metrics::install_recorder().expect("recorder"),
        event_bus: None,
        storage_kv: None,
        revoked_at: std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
        revoked_key_ids: std::sync::Arc::new(std::sync::RwLock::new(
            std::collections::HashMap::new(),
        )),
        audit_log: None,
        session_id: None,
        kernel_principal_fences: false,
        kernel_device_fences: false,
        active_registration: None,
        response_authority: None,
        principal_directory: None,
        gateway_route_uuid: uuid::Uuid::new_v4(),
        readiness_probe: None,
        topic_probe: None,
        registry_timeout: None,
    });

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        astrid_gateway::run(state, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    let client = reqwest::Client::builder().build().expect("build reqwest");
    let url = format!("http://{addr}/api/openapi.json");
    let mut response = None;
    for _ in 0..50 {
        if let Ok(r) = client.get(&url).send().await {
            response = Some(r);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let _ = shutdown_tx.send(());
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .expect("server shut down within 5s");

    let response =
        response.unwrap_or_else(|| panic!("plain-HTTP gateway never responded at {url}"));
    assert!(
        response.status().is_success(),
        "openapi: {}",
        response.status()
    );
    // HSTS over plain HTTP is forbidden by RFC 6797 — browsers
    // ignore it on http:// origins, but emitting it would still be
    // a footgun if someone reverse-proxies this output back to
    // plain HTTP downstream. Pin the absence.
    assert!(
        response
            .headers()
            .get("strict-transport-security")
            .is_none(),
        "HSTS must NOT be set on plain HTTP responses (RFC 6797)"
    );
}
