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
    let server = tokio::spawn(async move {
        astrid_gateway::run(serving, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    // Wait for the listener to come up. axum-server doesn't expose a
    // ready-signal, so poll a short loop. The TLS handshake itself is
    // what proves readiness — pre-TLS the TCP accept may succeed but
    // the rustls layer would reject.
    let url = format!("https://localhost:{}/api/openapi.json", addr.port());
    let mut last_err: Option<reqwest::Error> = None;
    let mut response = None;
    for _ in 0..50 {
        match client.get(&url).send().await {
            Ok(r) => {
                response = Some(r);
                break;
            },
            Err(e) => last_err = Some(e),
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    if response.is_some() {
        check_live_revocations(&state, &client, addr).await;
    }
    // Drain the gateway *before* asserting so an assert-panic doesn't
    // leak the server task. `let _` on the send is fine — if shutdown
    // already happened (server exited early), the receiver is gone.
    let _ = shutdown_tx.send(());
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .expect("server shut down within 5s");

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
    let url = format!("https://localhost:{}/api/auth/me", addr.port());
    for token in [&bearer, &device] {
        assert_eq!(
            client
                .get(&url)
                .bearer_auth(token)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
    }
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
    for (token, expected) in [
        (&bearer, reqwest::StatusCode::UNAUTHORIZED),
        (&device, reqwest::StatusCode::UNAUTHORIZED),
        (&peer, reqwest::StatusCode::OK),
    ] {
        assert_eq!(
            client
                .get(&url)
                .bearer_auth(token)
                .send()
                .await
                .unwrap()
                .status(),
            expected
        );
    }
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
