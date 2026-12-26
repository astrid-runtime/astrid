//! Astrid Daemon — shared library for the background kernel process.
//!
//! This crate provides the daemon entry point as a library function so it can
//! be reused by both the standalone `astrid-daemon` binary and the `astrid`
//! CLI binary (which ships both via `cargo install astrid`).

#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::all)]
#![deny(unreachable_pub)]
#![deny(clippy::unwrap_used)]

#[cfg(unix)]
use anyhow::Context;
use anyhow::Result;
use clap::Parser;

#[cfg(unix)]
mod native_containment;
#[cfg(unix)]
mod native_ingress;
/// Explicitly bound native secret responder; not enabled by default.
pub mod native_input;
#[cfg(any(target_os = "linux", all(test, unix)))]
mod native_launch_gate;
#[cfg(unix)]
use astrid_kernel::GatewayResponseAuthorization;
#[cfg(unix)]
use astrid_uplink::native::WriteScopeOutcome;
#[cfg(unix)]
mod native_scope_outcome;

#[cfg(unix)]
#[derive(Clone, Copy)]
enum StoreShutdown {
    Close,
    RetainForFinalization,
}

/// Run the daemon and finalize its durable home after all runtime tasks stop.
///
/// Both binary entry points use this path for API, signal, and idle shutdown.
/// The lifecycle fence outlives the task runtime and the final volume pack.
///
/// # Errors
/// Returns boot, shutdown, or durable-finalization errors without claiming a
/// successful retirement. Failed boots retain their recovery evidence.
pub fn run_to_completion() -> Result<()> {
    #[cfg(target_os = "linux")]
    if let Some(result) = native_launch_gate::intercept() {
        return result.context("Execute native MCP gate payload");
    }
    // Help/version must not acquire ownership of a running installation.
    run_to_completion_with_args(Args::parse())
}

fn run_to_completion_with_args(args: Args) -> Result<()> {
    if args.setup_sandbox_probe {
        anyhow::ensure!(
            astrid_workspace::sandbox::probe_native_process_sandbox(),
            "native-process sandbox setup probe failed"
        );
        return Ok(());
    }
    run_native_to_completion(args)
}

#[cfg(unix)]
fn acquire_native_lifecycle() -> Result<(
    astrid_core::dirs::AstridHome,
    astrid_storage::principal_state::RuntimeLifecycleGuard,
)> {
    let home = astrid_core::dirs::AstridHome::resolve()
        .context("Failed to resolve Astrid home")?
        .bind_runtime_dir()?;
    native_lifecycle::acquire_for_boot(
        home,
        |home| Ok(astrid_storage::principal_state::RuntimeLifecycleGuard::acquire(home)?),
        |lifecycle| {
            native_containment::reconcile(lifecycle)
                .context("Reconcile native containment before boot")
        },
    )
}

#[cfg(unix)]
mod native_lifecycle;

#[cfg(unix)]
fn run_native_to_completion(args: Args) -> Result<()> {
    let (home, lifecycle) = acquire_native_lifecycle()?;
    let pending = {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        let pending = runtime.block_on(run_with_args(
            args,
            home,
            &lifecycle,
            true,
            StoreShutdown::RetainForFinalization,
        ))?;
        // Runtime drop joins blocking work (including gateway KV commits) and
        // cancels remaining async tasks. Handoff must happen after this join.
        drop(runtime);
        pending.ok_or_else(|| anyhow::anyhow!("daemon did not retain finalization ownership"))?
    };
    tracing::info!("Runtime tasks stopped; transferring durable custody");
    let finalization = pending.handoff_for_finalization()?;
    tracing::info!("Durable custody transferred; finalizing durable home");
    lifecycle.finish_retained(finalization)?;
    // Tracing can recreate a retired log projection; stderr cannot reopen it.
    eprintln!("Astrid durable home finalized");
    Ok(())
}

#[cfg(unix)]
mod signal;

#[cfg(unix)]
const DAEMON_LOG_TARGET_ENV: &str = "ASTRID_DAEMON_LOG_TARGET";

/// Astrid Daemon - Background kernel process
#[derive(Parser)]
#[command(name = "astrid-daemon")]
#[command(author, version, about)]
pub struct Args {
    /// Run the disposable native-process setup probe before touching a home.
    #[arg(long, hide = true)]
    pub setup_sandbox_probe: bool,
    /// The session ID to bind the daemon to
    #[arg(short, long, default_value = "00000000-0000-0000-0000-000000000000")]
    pub session: String,

    /// Workspace root directory
    #[arg(short, long)]
    pub workspace: Option<std::path::PathBuf>,

    /// Enable ephemeral mode (shutdown when the last client disconnects)
    #[arg(long)]
    pub ephemeral: bool,

    /// Enable verbose logging
    #[arg(short, long)]
    pub verbose: bool,

    /// Override the async-I/O host-call concurrency ceiling for capsules
    /// (HTTP, `ipc::recv`). Highest-precedence override; defaults to a
    /// host-derived value (cores-scaled, file-descriptor-clamped).
    #[arg(long, value_parser = parse_nonzero_concurrency)]
    pub host_io_concurrency: Option<usize>,

    /// Override the blocking host-call concurrency ceiling for capsules (KV,
    /// fs, identity, sys, sockets). Highest-precedence override; defaults to a
    /// host-derived value (≈ cores - 2). Restart preparation and detached
    /// reload, unload, and removal admission derive from this ceiling and
    /// stay at least 2.
    #[arg(long, value_parser = parse_nonzero_concurrency)]
    pub host_blocking_concurrency: Option<usize>,

    /// Override the max size of each capsule's dynamic instance pool (concurrent
    /// interceptor invocations). Highest-precedence override; defaults to a
    /// host-derived value (cores-scaled, replacing the old fixed 16).
    #[arg(long)]
    pub instance_pool_size: Option<usize>,
}

/// Reject a concurrency ceiling of `0` at CLI parse time. `0` would otherwise
/// parse as `Some(0)` and be silently clamped to `1` by
/// `CapsuleRuntimeLimits::resolve`, diverging from the config layer (which
/// rejects an explicit zero) and quietly serialising the gate. Failing fast
/// keeps the two configuration surfaces consistent.
fn parse_nonzero_concurrency(s: &str) -> Result<usize, String> {
    match s.parse::<usize>() {
        Ok(0) => Err("must be >= 1 (a concurrency ceiling of 0 would wedge the gate)".to_string()),
        Ok(n) => Ok(n),
        Err(e) => Err(format!("not a valid concurrency value: {e}")),
    }
}

#[cfg(unix)]
fn daemon_log_config(
    verbose: bool,
    unified_cfg: Option<&astrid_config::Config>,
    astrid_home: &astrid_core::dirs::AstridHome,
    target_override: Option<&std::ffi::OsStr>,
) -> Result<astrid_telemetry::LogConfig> {
    let mut log_config = if let Some(cfg) = unified_cfg {
        let mut lc = astrid_telemetry::log_config_from(cfg);
        if verbose {
            "debug".clone_into(&mut lc.level);
        }
        lc
    } else {
        let level = if verbose { "debug" } else { "info" };
        astrid_telemetry::LogConfig::new(level).with_format(astrid_telemetry::LogFormat::Compact)
    };

    log_config.target = match target_override {
        None => astrid_telemetry::LogTarget::File(astrid_home.log_dir()),
        Some(target) if target == std::ffi::OsStr::new("file") => {
            astrid_telemetry::LogTarget::File(astrid_home.log_dir())
        },
        Some(target) if target == std::ffi::OsStr::new("stderr") => {
            log_config.ansi = false;
            astrid_telemetry::LogTarget::Stderr
        },
        Some(target) => {
            anyhow::bail!(
                "{DAEMON_LOG_TARGET_ENV} must be exactly 'file' or 'stderr', got {}",
                std::path::Path::new(target).display()
            )
        },
    };
    Ok(log_config)
}

#[cfg(unix)]
fn init_logging(log_config: &astrid_telemetry::LogConfig) {
    if let Err(e) = astrid_telemetry::setup_logging(log_config) {
        eprintln!("Failed to initialize logging: {e}");
    }
}

/// Resolve the capsule host-call concurrency ceilings from CLI flags, the
/// loaded config (which already folded in `ASTRID_CAPSULE_*` env), and the
/// host-derived defaults. Precedence: CLI flag > config file > env > host.
#[cfg(unix)]
fn resolve_capsule_limits(
    args: &Args,
    cfg: Option<&astrid_config::Config>,
) -> astrid_capsule::CapsuleRuntimeLimits {
    let capsule_cfg = cfg.map(|c| &c.capsule);
    let mut limits = astrid_capsule::CapsuleRuntimeLimits::resolve(
        args.host_blocking_concurrency
            .or_else(|| capsule_cfg.and_then(|c| c.host_blocking_concurrency)),
        args.host_io_concurrency
            .or_else(|| capsule_cfg.and_then(|c| c.host_io_concurrency)),
        args.instance_pool_size
            .or_else(|| capsule_cfg.and_then(|c| c.instance_pool_size)),
    );
    limits.restart_quiesce_timeout = std::time::Duration::from_secs(cfg.map_or_else(
        || astrid_config::TimeoutsSection::default().restart_quiesce_secs,
        |config| config.timeouts.restart_quiesce_secs,
    ));
    limits
}

/// Resolve the `astrid:http` operator host policy from the `[http]` config
/// section into the typed [`HttpLimits`](astrid_capsule::HttpLimits) the kernel
/// forwards to every capsule. The timeout fields are per-request DEFAULTS (a
/// caller may override with a larger value); `max_redirects` /
/// `max_concurrent_streams` are caller ceilings; `max_response_bytes` is a
/// caller ceiling that the request path further hard-clamps to
/// `MAX_GUEST_PAYLOAD_LEN`. An absent `[http]` section yields
/// `HttpSection::default`, which equals the host's historical hardcoded
/// constants — so this resolution changes nothing unless the operator set
/// explicit `[http]` values.
#[cfg(unix)]
fn resolve_http_limits(cfg: Option<&astrid_config::Config>) -> astrid_capsule::HttpLimits {
    let http = cfg.map(|c| c.http.clone()).unwrap_or_default();
    astrid_capsule::HttpLimits::from_config_values(
        http.default_timeout_secs,
        http.stream_connect_timeout_secs,
        http.stream_read_timeout_secs,
        http.header_deadline_secs,
        http.max_redirects,
        http.max_concurrent_streams,
        http.max_response_bytes,
    )
}

#[cfg(unix)]
fn claim_daemon_listener(
    kernel: &astrid_kernel::Kernel,
    ephemeral: bool,
) -> Result<astrid_capsule::context::UplinkListener> {
    if ephemeral {
        kernel.begin_ephemeral_startup();
    }
    let listener = kernel
        .claim_native_uplink_listener()
        .ok_or_else(|| anyhow::anyhow!("native local uplink listener is unavailable"))?;
    tracing::debug!(
        ephemeral = kernel.ephemeral.load(std::sync::atomic::Ordering::Relaxed),
        "Daemon claimed native listener"
    );
    Ok(listener)
}

#[cfg(unix)]
fn start_native_uplink(
    kernel: &std::sync::Arc<astrid_kernel::Kernel>,
    listener: astrid_capsule::context::UplinkListener,
    event_bus: std::sync::Arc<astrid_events::EventBus>,
    private_inputs: Option<
        std::sync::Arc<dyn astrid_uplink::native::private_elicit::PrivateElicitResponder>,
    >,
) -> tokio::task::JoinHandle<()> {
    let native_uplink = native_ingress::with_runtime_home(
        kernel,
        listener,
        event_bus,
        |kernel| kernel.native_runtime_home().clone(),
        |kernel, listener, event_bus, home| astrid_uplink::native::NativeUplink {
            listener,
            session_token: std::sync::Arc::clone(&kernel.session_token),
            home,
            event_bus,
            client_lifecycle: kernel.client_lifecycle_publisher(),
            shutdown: kernel.shutdown_tx.subscribe(),
        },
    );
    let lookup_directory = kernel.principal_directory().clone();
    let write_kernel = std::sync::Arc::clone(kernel);
    let audit_kernel = std::sync::Arc::clone(kernel);
    let authority = astrid_uplink::native::PrincipalAuthority::with_checked_device_scope(
        std::sync::Arc::new(move |principal| lookup_directory.bound_uid(principal, None).ok()),
        std::sync::Arc::new(move |principal, uid, stamp, operation| {
            native_scope_outcome::native_write_scope(
                write_kernel.check_native_socket_authority(principal, uid, stamp, operation),
            )
        }),
    )
    .with_audit_scope(std::sync::Arc::new(
        move |principal, uid, stamp, capability, operation| {
            audit_kernel.with_gateway_response_authority(
                principal,
                Some(uid),
                stamp,
                Some(capability),
                operation,
            );
        },
    ));
    native_uplink.spawn_with_principal_binding(
        kernel.capsule_ingress_readiness(),
        private_inputs,
        kernel.device_sessions(),
        authority,
    )
}

#[cfg(unix)]
fn write_readiness_then_arm_ephemeral<T, E>(
    ephemeral: bool,
    write_readiness: impl FnOnce() -> Result<T, E>,
    arm_ephemeral_fallback: impl FnOnce(),
) -> Result<T, E> {
    let result = write_readiness()?;
    if ephemeral {
        arm_ephemeral_fallback();
    }
    Ok(result)
}

/// Run the Astrid daemon with the given arguments.
///
/// Async service loop. Binary hosts use [`run_to_completion`] so task-runtime
/// teardown and durable finalization are also completed before process exit.
///
/// # Errors
///
/// Returns an error on unsupported hosts or if lifecycle ownership cannot be acquired, the kernel
/// fails to boot, or the listener and readiness files cannot be published.
/// The async entry owns the lifecycle lock until its service loop returns.
/// Use [`run_to_completion`] when the caller also needs native finalization.
#[cfg_attr(
    not(unix),
    expect(
        clippy::unused_async,
        reason = "preserve the public async API on unsupported hosts"
    )
)]
pub async fn run() -> Result<()> {
    let args = Args::parse();
    #[cfg(unix)]
    {
        let (home, lifecycle) = acquire_native_lifecycle()?;
        run_with_args(args, home, &lifecycle, false, StoreShutdown::Close)
            .await
            .map(|_| ())
    }
    #[cfg(not(unix))]
    {
        run_native_to_completion(args)
    }
}

#[cfg(unix)]
#[expect(
    clippy::too_many_lines,
    reason = "boot sequence: sequential config resolution + kernel/capsule setup that does not benefit from splitting"
)]
async fn run_with_args(
    args: Args,
    astrid_home: astrid_core::dirs::AstridHome,
    lifecycle: &astrid_storage::principal_state::RuntimeLifecycleGuard,
    executable_dispatch: bool,
    shutdown: StoreShutdown,
) -> Result<Option<astrid_storage::principal_state::PendingRuntimeFinalization>> {
    let workspace_layout = match std::env::var("ASTRID_WORKSPACE_STATE_DIR") {
        Ok(value) => astrid_core::dirs::WorkspaceLayout::new(value)
            .context("invalid ASTRID_WORKSPACE_STATE_DIR")?,
        Err(std::env::VarError::NotPresent) => astrid_core::dirs::WorkspaceLayout::default(),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("ASTRID_WORKSPACE_STATE_DIR must be valid UTF-8")
        },
    };
    let workspace_root = args.workspace.clone().unwrap_or_else(|| {
        std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."))
    });

    let daemon_log_target = std::env::var_os(DAEMON_LOG_TARGET_ENV);
    // Reject an invalid explicit target before acquiring or creating native state.
    daemon_log_config(
        args.verbose,
        None,
        &astrid_home,
        daemon_log_target.as_deref(),
    )?;
    let session_id = astrid_core::SessionId::from_uuid(
        uuid::Uuid::parse_str(&args.session)
            .map_err(|e| anyhow::anyhow!("Invalid UUID format: {e}"))?,
    );
    let (kernel, unified_cfg) = astrid_kernel::Kernel::boot_configured_in_home(
        astrid_home.clone(),
        session_id.clone(),
        workspace_root,
        std::collections::HashMap::new(),
        workspace_layout,
        |config| {
            let limits = resolve_capsule_limits(&args, Some(config));
            let http = resolve_http_limits(Some(config));
            let logging = daemon_log_config(
                args.verbose,
                Some(config),
                &astrid_home,
                daemon_log_target.as_deref(),
            )
            .map_err(std::io::Error::other)?;
            // Both targets are safe after layout admission and publication.
            // Start them before the kernel applies configured identity links,
            // so a skipped link is observable on the selected target.
            init_logging(&logging);
            tracing::info!(
                blocking_concurrency = limits.blocking_concurrency,
                io_concurrency = limits.io_concurrency,
                instance_pool_size = limits.instance_pool_size,
                restart_quiesce_secs = limits.restart_quiesce_timeout.as_secs(),
                http_timeout_secs = http.default_total_timeout.as_secs(),
                "Resolved native boot limits"
            );
            Ok((limits, http))
        },
    )
    .await
    .map_err(|e| anyhow::anyhow!("Failed to boot Kernel: {e}"))?;
    #[cfg(target_os = "linux")]
    {
        // Only the executable entry dispatches the payload gate argument.
        let gate = if executable_dispatch {
            match std::fs::File::open("/proc/self/exe") {
                Ok(gate) => Some(gate),
                Err(error) => {
                    tracing::warn!(%error, "Untrusted native MCP gate unavailable");
                    None
                },
            }
        } else {
            None
        };
        kernel
            .mcp
            .server_manager()
            .bind_linux_containment(
                astrid_home.clone(),
                lifecycle.native_containment_journal()?,
                gate,
            )
            .context("Bind native MCP containment before capsule activation")?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (lifecycle, executable_dispatch);
    let native_ingress = native_ingress::claim_for_ingress(&kernel, |kernel| {
        claim_daemon_listener(kernel, args.ephemeral)
    })?;
    let native_ingress = native_ingress.configure(|kernel| {
        let private_inputs = native_input::configure(kernel, &unified_cfg)?;
        kernel
            .bind_boot_local_egress(unified_cfg.security.capsule_local_egress.clone())
            .map_err(|error| anyhow::anyhow!("Failed to bind boot policy: {error}"))?;
        Ok::<_, anyhow::Error>(private_inputs)
    })?;
    kernel
        .set_system_capsules(
            unified_cfg
                .uplinks
                .iter()
                .map(|uplink| uplink.plugin.clone()),
        )
        .await;

    // Astrid owns its baseline control plane. Start it before loading optional
    // distribution capsules so no capsule can race the canonical listener or
    // make a clean runtime unbootable by being absent or broken.
    let (native_uplink_task, _) = native_ingress.start_on_bus(
        |kernel| std::sync::Arc::clone(&kernel.event_bus),
        |kernel, listener, event_bus, private_inputs| {
            start_native_uplink(kernel, listener, event_bus, private_inputs)
        },
    );

    // Load the boot-critical default view. Non-default profile principals warm
    // after readiness so a large tenant set cannot make daemon restart health
    // wait on every agent's capsule view.
    kernel.load_boot_capsules().await;

    // Refresh the daemon-canonical contracts baseline (#1165) from the
    // authenticated UID-owned package registry. The extracted native cache is
    // disposable and cannot supply authority. Best-effort: a failure only
    // degrades warn-only skew reporting, it must never break boot.
    let install_principal = astrid_capsule_install::paths::install_principal();
    match (
        kernel.principal_store(),
        kernel.principal_directory().uid_for(&install_principal),
    ) {
        (Some(store), Ok(owner)) => {
            if let Err(error) = astrid_capsule_install::refresh_canonical_contracts_from_registry(
                &astrid_home,
                store,
                owner,
            ) {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "failed to refresh canonical astrid-contracts.wit from durable registry; \
                     contracts skew checks may lack a current baseline"
                );
            }
        },
        (None, _) => {
            tracing::warn!(
                "durable principal store unavailable; canonical astrid-contracts.wit was not refreshed"
            );
        },
        (_, Err(error)) => {
            tracing::warn!(
                error = %error,
                principal = %install_principal,
                "install principal is not admitted; canonical astrid-contracts.wit was not refreshed"
            );
        },
    }

    // Early clients can already connect. Start the five-second handoff only at readiness.
    write_readiness_then_arm_ephemeral(
        args.ephemeral,
        || {
            astrid_kernel::socket::write_readiness_file_in(
                &astrid_home,
                &kernel.workspace_root,
                kernel.workspace_layout(),
            )
            .map_err(|e| {
                anyhow::anyhow!(
                    "Failed to write readiness file \
                     (daemon is useless without it): {e}"
                )
            })
        },
        || kernel.arm_ephemeral_startup_fallback(),
    )?;

    tracing::info!(
        session = %session_id.0,
        ephemeral = args.ephemeral,
        "Kernel booted successfully"
    );

    // Optionally spawn the HTTP gateway (issue #756). The gateway
    // reads `etc/gateway-http.toml`; missing file or `enabled = false`
    // → no-op so single-tenant deployments keep their old shape.
    let gateway_shutdown = match load_gateway_config(&astrid_home).await {
        Ok(Some(cfg)) if cfg.enabled => Some(spawn_gateway(cfg, &kernel)?),
        Ok(Some(_)) => {
            tracing::debug!("astrid-gateway config present but disabled — skipping");
            None
        },
        Ok(None) => None,
        Err(e) => {
            tracing::warn!(error = %e, "failed to load gateway config; gateway not started");
            None
        },
    };

    kernel.schedule_profile_principal_warm();

    // Wait for a termination signal or API shutdown request.
    let mut shutdown_rx = kernel.shutdown_tx.subscribe();
    let shutdown_deadline = std::sync::Arc::new(signal::ShutdownDeadline::default());

    #[cfg(unix)]
    {
        // SIGTERM/SIGINT/SIGHUP are owned by a dedicated OS-thread watchdog
        // (`signal::spawn_signal_watchdog`) scheduled by the OS, NOT a tokio
        // worker — so the daemon is killable even when every worker is pinned
        // by guest compute (the SIGTERM-deafness wedge). The watchdog requests
        // graceful shutdown through `shutdown_tx` and force-exits if the
        // graceful path itself wedges. That includes SIGHUP: the daemon detaches
        // into its own session at startup (`setsid`) so it has no controlling
        // terminal, but an explicit `kill -HUP` must still run graceful shutdown
        // rather than the default terminate-and-leak-run-files disposition.
        //
        // The async side therefore only waits on the watch channel, fed by the
        // watchdog AND by an in-process API shutdown request. No tokio signal
        // registration here — that avoids double-handling the same signals the
        // watchdog owns.
        signal::spawn_signal_watchdog(
            kernel.shutdown_tx.clone(),
            std::sync::Arc::clone(&shutdown_deadline),
        );
        shutdown_deadline.wait_for_shutdown(&mut shutdown_rx).await;
        tracing::info!("Shutdown requested, shutting down");
    }
    #[cfg(not(unix))]
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("Received SIGINT, shutting down");
            }
            _ = shutdown_rx.wait_for(|v| *v) => {
                tracing::info!("Received API shutdown request, shutting down");
            }
        }
    }

    // Converge every termination source onto the runtime-wide shutdown signal.
    // API requests and Unix signals have already set it; the non-Unix Ctrl-C
    // branch has not. `send_replace` is intentionally idempotent so the native
    // uplink and any future runtime-owned services always observe shutdown
    // before their tasks are awaited. The gateway listens on this same sticky
    // watch value; do not introduce a one-shot Notify on this path.
    kernel.shutdown_tx.send_replace(true);

    if let Some(gateway) = gateway_shutdown {
        // Abort accepts/handlers without awaiting open SSE/RPC bodies. In-flight
        // spawn_blocking KV commits remain owned by the task runtime and are
        // joined by runtime drop before deferred handoff.
        gateway.abort();
    }

    let finalization = if matches!(shutdown, StoreShutdown::RetainForFinalization) {
        Some(
            kernel
                .shutdown_retain_pending(Some("signal".to_string()))
                .await,
        )
    } else {
        kernel.shutdown(Some("signal".to_string())).await;
        None
    };
    if let Err(error) = native_uplink_task.await {
        tracing::warn!(%error, "native local uplink task did not exit cleanly");
    }

    tracing::info!("Kernel services and native uplink stopped");
    finalization.transpose().map_err(Into::into)
}

#[cfg(not(unix))]
fn run_native_to_completion(_args: Args) -> Result<()> {
    anyhow::bail!("native Astrid daemon startup is not yet supported on this platform")
}

/// Load `etc/gateway-http.toml`. Returns `Ok(None)` when the file
/// doesn't exist (single-tenant default).
#[cfg(unix)]
async fn load_gateway_config(
    home: &astrid_core::dirs::AstridHome,
) -> Result<Option<astrid_gateway::GatewayConfig>> {
    let path = home.etc_dir().join("gateway-http.toml");
    let text = match tokio::fs::read_to_string(&path).await {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(anyhow::anyhow!("read {}: {e}", path.display())),
    };
    let cfg: astrid_gateway::GatewayConfig =
        toml::from_str(&text).context("parse gateway-http.toml")?;
    cfg.validate().context("validate gateway-http.toml")?;
    Ok(Some(cfg))
}

#[cfg(unix)]
fn spawn_gateway(
    cfg: astrid_gateway::GatewayConfig,
    kernel: &std::sync::Arc<astrid_kernel::Kernel>,
) -> Result<tokio::task::JoinHandle<()>> {
    // Plumb four kernel handles into the gateway:
    //
    //   * the event bus, so the SSE audit stream and the bus-direct
    //     admin client can subscribe / publish locally without going
    //     back over the Unix socket;
    //   * the persistent audit log, so the new
    //     `GET /api/sys/audit` historical-query route has somewhere
    //     to read from;
    //   * the session id (paired with the audit log because the
    //     log indexes entries by session);
    //   * the agent-loop readiness probe, so the `POST /api/agent/prompt`
    //     fail-fast can read live daemon health in-process — without a
    //     per-principal capability check (serviceability is global health,
    //     not authorization) or a socket round-trip.
    let bus = std::sync::Arc::clone(&kernel.event_bus);
    let audit_log = std::sync::Arc::clone(&kernel.audit_log);
    let session_id = kernel.session_id.clone();
    let capability_kernel = std::sync::Arc::clone(kernel);
    let storage_kv = std::sync::Arc::clone(&kernel.kv);
    let readiness_probe = kernel.agent_readiness_probe();
    let topic_probe = kernel.capsule_topic_probe_with_warm();
    let workspace_root = kernel.workspace_root.clone();
    let workspace_layout = kernel.workspace_layout().clone();
    let mut state = astrid_gateway::GatewayState::new(
        cfg,
        Some(storage_kv),
        Some(bus),
        Some(audit_log),
        Some(session_id),
        Some(readiness_probe),
        Some(topic_probe),
    )
    .context("build gateway state")?;
    let registration_kernel = std::sync::Arc::clone(kernel);
    let unshared = std::sync::Arc::get_mut(&mut state)
        .context("gateway state shared before identity lookup was installed")?;
    unshared.use_kernel_revocation_fences(
        kernel.gateway_principal_fences(),
        kernel.gateway_device_fences(),
    );
    unshared.principal_directory = Some(kernel.principal_directory().clone());
    let response_kernel = std::sync::Arc::clone(kernel);
    unshared.response_authority =
        Some(std::sync::Arc::new(move |caller, capability, operation| {
            let decision = response_kernel.check_gateway_response_authority(
                &caller.principal,
                caller.principal_uid,
                caller.device_stamp(),
                capability,
                operation,
            );
            match decision {
                astrid_kernel::GatewayResponseAuthorization::ProfileContended => {
                    astrid_gateway::state::ResponseAuthorization::ProfileContended
                },
                _ => astrid_gateway::state::ResponseAuthorization::Complete,
            }
        }));
    unshared.active_registration = Some(std::sync::Arc::new(
        move |principal, fingerprint, registration| {
            registration_kernel.runtime_registration_is_active(principal, fingerprint, registration)
        },
    ));
    // Reuse the sticky kernel shutdown watch. A Notify published before the
    // gateway task parks can be lost; watch retains the shutdown value.
    let mut shutdown_rx = kernel.shutdown_tx.subscribe();
    let revocation_kernel = std::sync::Arc::clone(kernel);
    let admission: astrid_gateway::revocations::RevocationWorkAdmission =
        std::sync::Arc::new(move || {
            revocation_kernel
                .admit_gateway_revocation()
                .map(|permit| Box::new(permit) as Box<dyn Send>)
        });
    let handle = tokio::spawn(async move {
        let shutdown = async move {
            let _ = shutdown_rx.wait_for(|requested| *requested).await;
        };
        if let Err(e) = astrid_gateway::run_with_host_revocation_admission(
            state,
            shutdown,
            workspace_root,
            workspace_layout,
            move |principal, device, capability| {
                capability_kernel
                    .runtime_registration_capability_allows(principal, device, capability)
            },
            admission,
        )
        .await
        {
            tracing::error!(error = %e, "astrid-gateway exited with error");
        }
    });
    Ok(handle)
}

#[cfg(all(test, unix))]
mod tests {
    mod startup;

    use super::{DAEMON_LOG_TARGET_ENV, daemon_log_config, write_readiness_then_arm_ephemeral};
    use std::sync::Mutex;

    #[test]
    fn daemon_log_target_unset_defaults_to_file() {
        let home = astrid_core::dirs::AstridHome::from_path("/var/lib/astrid");
        let config = daemon_log_config(false, None, &home, None).expect("default target resolves");
        assert_eq!(
            config.target,
            astrid_telemetry::LogTarget::File(home.log_dir())
        );
        assert!(
            config.ansi,
            "the existing file-log default must be preserved"
        );
    }

    #[test]
    fn daemon_log_target_explicit_file_preserves_default() {
        let home = astrid_core::dirs::AstridHome::from_path("/var/lib/astrid");
        let config = daemon_log_config(false, None, &home, Some(std::ffi::OsStr::new("file")))
            .expect("file target resolves");
        assert_eq!(
            config.target,
            astrid_telemetry::LogTarget::File(home.log_dir())
        );
        assert!(
            config.ansi,
            "explicit file logging must preserve its format"
        );
    }

    #[test]
    fn daemon_log_target_stderr_disables_ansi() {
        let home = astrid_core::dirs::AstridHome::from_path("/var/lib/astrid");
        let config = daemon_log_config(false, None, &home, Some(std::ffi::OsStr::new("stderr")))
            .expect("stderr target resolves");
        assert_eq!(config.target, astrid_telemetry::LogTarget::Stderr);
        assert!(
            !config.ansi,
            "supervisor logs must not contain ANSI escapes"
        );
    }

    #[test]
    fn daemon_log_target_rejects_invalid_value() {
        let home = astrid_core::dirs::AstridHome::from_path("/var/lib/astrid");
        let error = daemon_log_config(false, None, &home, Some(std::ffi::OsStr::new("stdout")))
            .expect_err("stdout is not a supported daemon target");
        assert!(
            error.to_string().contains(&format!(
                "{DAEMON_LOG_TARGET_ENV} must be exactly 'file' or 'stderr'"
            )),
            "unexpected target error: {error}"
        );
    }

    #[test]
    fn ephemeral_fallback_is_armed_only_after_readiness_succeeds() {
        let steps = Mutex::new(Vec::new());
        write_readiness_then_arm_ephemeral(
            true,
            || {
                steps.lock().expect("steps lock").push("ready");
                Ok::<_, ()>(())
            },
            || steps.lock().expect("steps lock").push("armed"),
        )
        .expect("readiness succeeds");
        assert_eq!(*steps.lock().expect("steps lock"), ["ready", "armed"]);

        let steps = Mutex::new(Vec::new());
        let result = write_readiness_then_arm_ephemeral(
            true,
            || {
                steps.lock().expect("steps lock").push("ready-failed");
                Err::<(), _>("failed")
            },
            || steps.lock().expect("steps lock").push("armed"),
        );
        assert_eq!(result, Err("failed"));
        assert_eq!(*steps.lock().expect("steps lock"), ["ready-failed"]);
    }

    #[tokio::test]
    async fn gateway_shutdown_watch_is_sticky_and_abortible() {
        let (tx, mut rx) = tokio::sync::watch::channel(false);
        tx.send_replace(true);
        // Late subscribers must observe the already-published shutdown value.
        let mut late = tx.subscribe();
        assert!(*late.borrow());
        let mut wait = std::pin::pin!(late.wait_for(|requested| *requested));
        assert!(matches!(
            std::future::Future::poll(
                wait.as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop())
            ),
            std::task::Poll::Ready(_)
        ));
        let mut early_wait = std::pin::pin!(rx.wait_for(|requested| *requested));
        assert!(matches!(
            std::future::Future::poll(
                early_wait.as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop())
            ),
            std::task::Poll::Ready(_)
        ));

        // Retained JoinHandle must be abortible without awaiting serve completion.
        let handle = tokio::spawn(async {
            std::future::pending::<()>().await;
        });
        handle.abort();
        let join = handle.await.expect_err("aborted gateway task");
        assert!(join.is_cancelled());
    }
}
