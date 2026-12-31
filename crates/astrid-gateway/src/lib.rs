//! HTTP gateway for the Astrid admin API (issue #756).
//!
//! Translates HTTP requests into kernel IPC messages over the same
//! Unix-domain socket the CLI uses. The gateway is an uplink — it
//! reads `~/.astrid/run/system.token`, handshakes with the daemon,
//! and stamps every outbound message with the principal it
//! cryptographically verified on the inbound bearer.
//!
//! ## Trust shape
//!
//! Two facts make the gateway safe:
//!
//! * **Socket access is OS-gated.** Only the user that owns the
//!   daemon (and therefore the 0600 `system.token`) can connect at
//!   all. The gateway process inherits that posture.
//! * **HTTP principal claims are never trusted directly.** The
//!   gateway verifies the inbound `Authorization: Bearer ...` token
//!   against its boot-time ed25519 signing key, extracts the
//!   already-bound principal, and only THEN stamps it on the outbound
//!   `IpcMessage.principal`. The request body cannot influence the
//!   stamped principal.
//!
//! The kernel's existing Layer 5/6 capability gate does the rest.
//!
//! ## What this crate ships
//!
//! v1 implements the smallest cohesive surface that demonstrates the
//! invite + admin loop end-to-end: distribution discovery, invite
//! redemption (unauthenticated), session inspection, principal
//! listing, and invite issuance / listing for operators. Richer
//! routes (per-principal env writes, audit SSE, capsule topic
//! publishes) are tracked as follow-ups in the same issue — the
//! middleware, state, and error layers are pre-built so adding a
//! handler is a one-file change.

// Handlers return `GatewayResult<T>` with a single documented error
// type (`GatewayError`); per-fn `# Errors` sections would duplicate
// the enum's variant docs without adding signal.
#![allow(clippy::missing_errors_doc)]
// `routes::*::Foo` repeats the route family name in struct names;
// matches the rest of the workspace's style (see astrid-kernel).
#![allow(clippy::module_name_repetitions)]

pub mod auth;
pub mod bus_admin;
pub mod bus_kernel;
pub mod config;
pub mod error;
mod kernel_reply;
pub mod metrics;
pub mod openapi;
pub mod revocations;
pub mod routes;
mod startup;
pub mod state;
pub mod tls;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::net::TcpListener;
use tracing::info;

pub use config::GatewayConfig;
pub use state::GatewayState;

/// Run the gateway HTTP server until `shutdown` resolves.
///
/// Binds the configured listen address, attaches every defined route,
/// and serves over plain HTTP — unless `state.config.tls` is `Some`,
/// in which case rustls termination is layered in front of the same
/// router (see [`tls::serve_https`]). The default posture remains
/// "TLS upstream"; native TLS is an opt-in feature for single-box
/// installs that don't want to run a reverse proxy.
/// Audit views remain per-principal; co-located runtimes can use
/// [`run_with_capability_probe`] to enable exact firehose policy.
///
/// # Errors
/// Returns an error if the listener cannot bind, the rustls config
/// can't be loaded (TLS path), the daemon socket handshake fails, or
/// the HTTP server crashes.
pub async fn run(
    state: Arc<GatewayState>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    run_with_workspace_layout(
        state,
        shutdown,
        astrid_core::dirs::WorkspaceLayout::default(),
    )
    .await
}

/// Run the gateway with a borrowed in-process capability evaluator.
///
/// Fingerprint-only evaluators may grant firehose access to principal bearers.
/// Device bearers retain their own-principal view. Use a registration-aware
/// evaluator to grant broader access to a specific device registration.
///
/// # Errors
/// Returns the same startup and server errors as [`run`].
pub async fn run_with_capability_probe<F>(
    state: Arc<GatewayState>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    capability_probe: F,
) -> Result<()>
where
    F: Fn(&astrid_core::PrincipalId, Option<&str>, &str) -> bool + Send + Sync + 'static,
{
    let workspace_root = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    run_inner(
        state,
        shutdown,
        workspace_root,
        astrid_core::dirs::WorkspaceLayout::default(),
        routes::events::CapabilityProbe::legacy(capability_probe),
        None,
    )
    .await
}

/// Run the gateway with an explicit per-project runtime layout.
pub async fn run_with_workspace_layout(
    state: Arc<GatewayState>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    workspace_layout: astrid_core::dirs::WorkspaceLayout,
) -> Result<()> {
    let workspace_root = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    run_with_workspace(state, shutdown, workspace_root, workspace_layout).await
}

/// Run the gateway with explicit workspace inputs.
pub async fn run_with_workspace(
    state: Arc<GatewayState>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    workspace_root: std::path::PathBuf,
    workspace_layout: astrid_core::dirs::WorkspaceLayout,
) -> Result<()> {
    run_inner(
        state,
        shutdown,
        workspace_root,
        workspace_layout,
        routes::events::CapabilityProbe::deny_all(),
        None,
    )
    .await
}

/// Run the gateway with explicit workspace inputs and an in-process capability evaluator.
///
/// Fingerprint-only evaluators may grant firehose access to principal bearers.
/// Device bearers retain their own-principal view. Use a registration-aware
/// evaluator to grant broader access to a specific device registration.
///
/// # Errors
/// Returns the same startup and server errors as [`run`].
pub async fn run_with_workspace_and_capability_probe<F>(
    state: Arc<GatewayState>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    workspace_root: std::path::PathBuf,
    workspace_layout: astrid_core::dirs::WorkspaceLayout,
    capability_probe: F,
) -> Result<()>
where
    F: Fn(&astrid_core::PrincipalId, Option<&str>, &str) -> bool + Send + Sync + 'static,
{
    run_inner(
        state,
        shutdown,
        workspace_root,
        workspace_layout,
        routes::events::CapabilityProbe::legacy(capability_probe),
        None,
    )
    .await
}

/// Serve with the signed device registration available to the audit capability evaluator.
///
/// # Errors
/// Returns the same startup and server errors as [`run`].
pub async fn run_with_workspace_and_registration_probe<F>(
    state: Arc<GatewayState>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    workspace_root: std::path::PathBuf,
    workspace_layout: astrid_core::dirs::WorkspaceLayout,
    capability_probe: F,
) -> Result<()>
where
    F: Fn(&astrid_core::PrincipalId, astrid_events::ipc::DeviceStamp<'_>, &str) -> bool
        + Send
        + Sync
        + 'static,
{
    run_inner(
        state,
        shutdown,
        workspace_root,
        workspace_layout,
        routes::events::CapabilityProbe::new(capability_probe),
        None,
    )
    .await
}

/// Serve a co-located gateway whose revocation effects use the kernel's store lifetime.
/// The admission callback must refuse new effects once the kernel closes work admission.
///
/// # Errors
/// Returns the same startup and server errors as [`run`].
pub async fn run_with_host_revocation_admission<F>(
    state: Arc<GatewayState>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    workspace_root: std::path::PathBuf,
    workspace_layout: astrid_core::dirs::WorkspaceLayout,
    capability_probe: F,
    revocation_admission: revocations::RevocationWorkAdmission,
) -> Result<()>
where
    F: Fn(&astrid_core::PrincipalId, astrid_events::ipc::DeviceStamp<'_>, &str) -> bool
        + Send
        + Sync
        + 'static,
{
    run_inner(
        state,
        shutdown,
        workspace_root,
        workspace_layout,
        routes::events::CapabilityProbe::new(capability_probe),
        Some(revocation_admission),
    )
    .await
}

/// Run the gateway on an already-bound plain-HTTP listener.
///
/// Fingerprint-only evaluators may grant firehose access to principal bearers.
/// Device bearers retain their own-principal view. Use a registration-aware
/// evaluator to grant broader access to a specific device registration.
///
/// # Errors
/// Returns an error when native TLS is configured, the listener address is
/// unavailable, or the HTTP server fails.
#[doc(hidden)]
pub async fn run_with_capability_probe_on_listener<F>(
    state: Arc<GatewayState>,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
    capability_probe: F,
) -> Result<()>
where
    F: Fn(&astrid_core::PrincipalId, Option<&str>, &str) -> bool + Send + Sync + 'static,
{
    run_with_audit_probe_on_listener(
        state,
        listener,
        shutdown,
        routes::events::CapabilityProbe::legacy(capability_probe),
    )
    .await
}

/// Serve with the signed device registration available to the audit capability evaluator.
///
/// # Errors
/// Returns the same startup and server errors as [`run`].
pub async fn run_with_registration_probe_on_listener<F>(
    state: Arc<GatewayState>,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
    capability_probe: F,
) -> Result<()>
where
    F: Fn(&astrid_core::PrincipalId, astrid_events::ipc::DeviceStamp<'_>, &str) -> bool
        + Send
        + Sync
        + 'static,
{
    run_with_audit_probe_on_listener(
        state,
        listener,
        shutdown,
        routes::events::CapabilityProbe::new(capability_probe),
    )
    .await
}

type ReadyGateway<'a> = startup::Ready<'a, Arc<GatewayState>, Option<revocations::Subscriptions>>;

async fn hydrate_for_listener(
    state: &Arc<GatewayState>,
    admission: Option<revocations::RevocationWorkAdmission>,
) -> Result<ReadyGateway<'_>> {
    let observer_admission = admission.clone();
    let (pending, hydration) = startup::begin(
        state,
        |gateway| revocations::Subscriptions::capture(gateway, observer_admission),
        |gateway| hydrate_gateway(gateway, admission),
    );
    pending.finish(hydration.await)
}

async fn hydrate_gateway(
    state: &Arc<GatewayState>,
    admission: Option<revocations::RevocationWorkAdmission>,
) -> Result<()> {
    let Some(admit) = admission else {
        return state.hydrate_revocations().await;
    };
    let permit = admit().context("kernel is closing admission for gateway revocations")?;
    let state = Arc::clone(state);
    // Store hydration may await native storage work. A cancelled listener
    // must not release the kernel permit while that work can still finish.
    tokio::spawn(async move {
        let _permit = permit;
        state.hydrate_revocations().await
    })
    .await
    .context("gateway revocation hydration task stopped")?
}

async fn run_with_audit_probe_on_listener(
    state: Arc<GatewayState>,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
    capability_probe: routes::events::CapabilityProbe,
) -> Result<()> {
    if state.config.tls.is_some() {
        anyhow::bail!("an already-bound plain-HTTP listener cannot serve native TLS");
    }
    let addr = listener
        .local_addr()
        .context("failed to read pre-bound gateway listener address")?;
    warn_if_plaintext_non_loopback(addr);
    let ready = hydrate_for_listener(&state, None).await?;
    let workspace_root = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let stream_wake = revocations::StreamWake::new();
    serve_http_listener(
        ready,
        listener,
        shutdown,
        workspace_root,
        astrid_core::dirs::WorkspaceLayout::default(),
        capability_probe,
        stream_wake,
    )
    .await
}

async fn run_inner(
    state: Arc<GatewayState>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    workspace_root: std::path::PathBuf,
    workspace_layout: astrid_core::dirs::WorkspaceLayout,
    capability_probe: routes::events::CapabilityProbe,
    admission: Option<revocations::RevocationWorkAdmission>,
) -> Result<()> {
    let addr: SocketAddr = state.config.listen.parse().with_context(|| {
        format!(
            "gateway.listen {:?} is not a socket address",
            state.config.listen
        )
    })?;

    let stream_wake = revocations::StreamWake::new();

    if let Some(tls_cfg) = state.config.tls.as_ref() {
        let ready = hydrate_for_listener(&state, admission).await?;
        // TLS path: bind via axum-server, layer rustls in front of
        // the same router. The plain-HTTP TcpListener::bind dance
        // doesn't apply here — axum-server opens its own listener.
        info!(addr = %addr, scheme = "https", "astrid-gateway listening (TLS)");
        let rustls = tls::load_rustls_config(tls_cfg).await?;
        let (state, observers) = ready.start(|state, subscriptions| {
            revocations::Subscriptions::start(state, subscriptions, stream_wake.clone())
        });
        let router = tls::apply_hsts(
            routes::build_with_workspace_and_probe(
                Arc::clone(state),
                workspace_root,
                workspace_layout,
                capability_probe,
            )
            .layer(axum::Extension(stream_wake)),
        );
        return revocations::RunningObservers::serve(
            observers,
            tls::serve_https(addr, router, rustls, shutdown),
        )
        .await;
    }

    warn_if_plaintext_non_loopback(addr);

    let ready = hydrate_for_listener(&state, admission).await?;

    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind gateway listener on {addr}"))?;
    serve_http_listener(
        ready,
        listener,
        shutdown,
        workspace_root,
        workspace_layout,
        capability_probe,
        stream_wake,
    )
    .await
}

fn warn_if_plaintext_non_loopback(addr: SocketAddr) {
    if !addr.ip().is_loopback() {
        tracing::warn!(
            addr = %addr,
            "gateway is binding a non-loopback address without TLS; ensure a TLS-terminating reverse proxy fronts this listener, or enable [tls] in gateway-http.toml"
        );
    }
}

async fn serve_http_listener(
    ready: ReadyGateway<'_>,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
    workspace_root: std::path::PathBuf,
    workspace_layout: astrid_core::dirs::WorkspaceLayout,
    capability_probe: routes::events::CapabilityProbe,
    stream_wake: revocations::StreamWake,
) -> Result<()> {
    let bound = listener
        .local_addr()
        .context("failed to read bound gateway listener address")?;
    info!(addr = %bound, scheme = "http", "astrid-gateway listening");

    let (state, observers) = ready.start(|state, subscriptions| {
        revocations::Subscriptions::start(state, subscriptions, stream_wake.clone())
    });
    let router = routes::build_with_workspace_and_probe(
        Arc::clone(state),
        workspace_root,
        workspace_layout,
        capability_probe,
    )
    .layer(axum::Extension(stream_wake));
    // `into_make_service_with_connect_info::<SocketAddr>()` is what
    // populates the `ConnectInfo<SocketAddr>` request extension that
    // `routes::auth::post_redeem` extracts for per-IP rate limiting.
    // Without it, every redeem fails with a 500 "Missing request
    // extension". The plain `axum::serve(listener, router)` shape
    // works for every other route but quietly breaks the redeem
    // path — caught at runtime by exercising the live daemon.
    let serving = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown);
    revocations::RunningObservers::serve(observers, serving.into_future())
        .await
        .context("gateway HTTP server failed")
}

use std::future::{Future, IntoFuture};
