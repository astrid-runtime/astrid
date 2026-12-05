//! `astrid mcp serve` — a Model Context Protocol stdio server.
//!
//! This subcommand turns the `astrid` CLI into a generic MCP server that
//! a third-party MCP client (Claude Desktop, an IDE, another agent
//! runtime) can launch over stdio. It is a thin **shim**: it speaks the
//! MCP wire protocol on stdin/stdout and translates every `tools/list`
//! and `tools/call` into the daemon's sanitized broker surface over a
//! single long-lived `astrid-cli` uplink.
//!
//! ## Topology
//!
//! ```text
//!   MCP client  <--stdio JSON-RPC-->  astrid mcp serve  <--Unix socket-->  daemon
//!                                       (this module)        (sage-mcp broker)
//! ```
//!
//! * `tools/list`  -> publish `astrid.v1.request.mcp.tools.list`,
//!   await `astrid.v1.response.<req_id>`, reshape to [`ListToolsResult`].
//! * `tools/call`  -> publish `astrid.v1.request.mcp.tool.call`,
//!   await `astrid.v1.response.<req_id>`, reshape to [`CallToolResult`].
//!
//! The broker (`sage-mcp`) mirrors `req_id` into the reply body and
//! publishes on the single-segment topic `astrid.v1.response.<req_id>`,
//! which the shim correlates by matching that exact topic. Each request
//! gets a fresh, charset-clean `req_id` so concurrent in-flight calls
//! never collide on the response topic.
//!
//! ## stdout discipline
//!
//! The MCP transport owns stdout: only JSON-RPC frames may be written
//! there. Every diagnostic in this module goes through `tracing` — never
//! `println!`. `bootstrap::init_logging` forces the log target off stdout
//! to stderr regardless of operator config, so a stray diagnostic can never
//! corrupt the protocol stream or materialize stopped-runtime sidecars.

// The persistent gateway uses Unix-domain sockets. Keep those implementations
// out of non-Unix builds while preserving the CLI command surface with an
// actionable unsupported-target error.
#[cfg(unix)]
mod attach;
#[cfg(not(unix))]
mod attach {
    use std::path::Path;
    use std::process::ExitCode;

    use anyhow::Result;

    pub(crate) async fn run(
        _principal: Option<&str>,
        _workspace: Option<&Path>,
    ) -> Result<ExitCode> {
        anyhow::bail!("MCP gateway attach is only supported on Unix hosts")
    }
}
mod consent_display;
mod elicit;
mod form_elicitation;
#[cfg(unix)]
mod gateway;
#[cfg(unix)]
mod idle;
#[cfg(not(unix))]
mod gateway {
    use std::process::ExitCode;

    use anyhow::Result;

    pub(crate) async fn run(_principal: Option<&str>, _broker: Option<&str>) -> Result<ExitCode> {
        anyhow::bail!("MCP gateway is only supported on Unix hosts")
    }
}
mod grant;
pub(crate) mod http;
mod ingress;
#[cfg(unix)]
mod lifecycle;
#[cfg(not(unix))]
mod lifecycle {
    use std::process::ExitCode;

    use anyhow::Result;

    pub(crate) async fn ready(_principal: Option<&str>, _format: &str) -> Result<ExitCode> {
        anyhow::bail!("MCP gateway readiness is only supported on Unix hosts")
    }

    pub(crate) async fn stop_gateway() -> Result<()> {
        Ok(())
    }

    pub(crate) fn gc() -> Result<ExitCode> {
        anyhow::bail!("MCP gateway cleanup is only supported on Unix hosts")
    }
}
mod mrtr;
// Parent-death detection reads `getppid()` (Unix-only); the module and its use
// site are target-gated so the CLI still compiles on non-Unix targets.
#[cfg(unix)]
mod parent_death;
mod readiness;
mod server;
mod session_guard;
mod terminal_failure;
mod watch;

#[allow(unused_imports)]
pub(crate) use attach::run as attach;
#[allow(unused_imports)]
pub(crate) use gateway::run as gateway;
#[allow(unused_imports)]
pub(crate) use lifecycle::{gc, ready, stop_gateway};

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result};
use rmcp::ServiceExt;
use tokio::sync::Mutex;
use tracing::info;
use uuid::Uuid;

use server::AstridMcpServer;

/// Refuse to serve the MCP bridge silently as the no-capability `anonymous`
/// identity.
///
/// `astrid --principal X mcp serve` connects, but if `X` has no keypair the
/// handshake falls to the legacy single-frame path and the daemon stamps the
/// connection `anonymous`. The bridge would then come up "successfully" yet
/// every `tools/call` fails the ingress-trust and capability checks — to a
/// client it just hangs/times out, with no hint why. This turns that silent,
/// confusing failure into a loud, actionable error at startup.
///
/// Requesting `anonymous` explicitly (`astrid --principal anonymous mcp serve`) is allowed:
/// serving unauthenticated is then a deliberate choice, not an accident.
fn require_authenticated_unless_anonymous(
    caller: &astrid_core::PrincipalId,
    authenticated: bool,
) -> Result<()> {
    if authenticated || *caller == astrid_core::PrincipalId::anonymous() {
        return Ok(());
    }
    anyhow::bail!(
        "could not authenticate as principal '{caller}' for `astrid mcp serve`: \
         no keypair found (keys/{caller}.key), so the daemon would bind this \
         connection to the no-capability `anonymous` identity. Every tool call \
         would then fail the ingress-trust and capability checks and appear to \
         hang. Refusing to serve the MCP bridge as `anonymous`.\n\n\
         Fix: run `astrid agent create {caller}` to mint its keypair (or \
         back-fill an existing keyless principal's), then retry. To serve \
         unauthenticated on purpose, pass `--principal anonymous` before `mcp serve`."
    );
}

/// Explicit `anonymous` MCP is a transport-only, no-capability mode and has no
/// broker capsule to prove. Named principals must always prove their broker
/// front door before stdio is exposed.
fn broker_readiness_required(caller: &astrid_core::PrincipalId) -> bool {
    *caller != astrid_core::PrincipalId::anonymous()
}

/// Daemon identity uses the explicit invocation selector or the original cwd.
///
/// AOS host plugins `cd` into the product runtime home, then pass the host
/// project as `--workspace`. The live daemon is that runtime-home process.
/// `--workspace` is project context after attach, not a second daemon.
pub(crate) fn mcp_serve_daemon_root(cwd: &Path, _workspace: Option<&Path>) -> Result<PathBuf> {
    crate::daemon_workspace::selected(Some(cwd))
}

/// Run the MCP stdio server until the client closes stdin (EOF), its launching
/// session dies (parent-death reaping), or the process is signalled.
///
/// `principal` is the `--principal` flag value; when absent it falls
/// back to the active CLI agent context (or the `default` principal).
/// The resolved principal is stamped onto every outbound IPC message so
/// the kernel scopes tool discovery and execution to that identity.
///
/// # Errors
///
/// Returns an error if the daemon socket is unreachable, the principal
/// is invalid, or the MCP transport fails to initialize.
pub(crate) async fn serve(
    principal: Option<&str>,
    workspace: Option<&std::path::Path>,
    broker: Option<&str>,
) -> Result<ExitCode> {
    // The subcommand `--principal` is an explicit per-invocation
    // override; when absent, fall back to the process-wide principal
    // (the global `--principal` / `ASTRID_PRINCIPAL`, already validated
    // at startup) so every uplink this CLI opens attributes to one
    // identity.
    let caller = match principal {
        Some(p) => astrid_core::PrincipalId::new(p)
            .with_context(|| format!("invalid principal for `astrid mcp serve`: {p}"))?,
        None => crate::principal::current(),
    };

    // `mcp serve` owns stdout for JSON-RPC, so daemon bootstrap must be quiet.
    // Attach to the daemon for *this* cwd (runtime home after the plugin `cd`),
    // not `--workspace` (the host project).
    let cwd = std::env::current_dir().context("failed to read mcp serve cwd")?;
    let daemon_root = mcp_serve_daemon_root(&cwd, workspace)?;
    let workspace_context = workspace
        .map(std::fs::canonicalize)
        .transpose()
        .with_context(|| {
            workspace.map_or_else(
                || "failed to resolve MCP workspace".to_owned(),
                |path| format!("failed to resolve MCP workspace {}", path.display()),
            )
        })?
        .unwrap_or_else(|| cwd.clone());
    crate::commands::daemon::ensure_daemon_quiet("mcp-serve", Some(&daemon_root))
        .await
        .context("failed to ensure Astrid daemon for `astrid mcp serve`")?;
    // AOS host plugins `cd` into the runtime home, then pass the project as
    // `--workspace`. Session-guard and the hot-reload watcher fingerprint cwd,
    // so chdir here before they spawn. Daemon attach already used runtime home.
    if let Some(root) = workspace {
        std::env::set_current_dir(root).with_context(|| {
            format!(
                "failed to attach MCP session to workspace {}",
                root.display()
            )
        })?;
    }

    // The shim holds ONE uplink connection for its whole lifetime. The
    // session id is ephemeral — it only scopes this transport's frames,
    // not a chat session; the kernel attributes work via the per-message
    // `principal`, not the session.
    let session = astrid_core::SessionId::from_uuid(Uuid::new_v4());
    let mut client =
        crate::socket_client::connect_for_workspace(session, caller.clone(), Some(&daemon_root))
            .await
            .context("Failed to connect to the Astrid daemon socket")?;

    // The uplink connected, but a non-`anonymous` principal with no keypair is
    // silently stamped `anonymous` by the daemon — every tool call would then
    // fail the ingress-trust / capability checks and appear to hang. Fail loud
    // instead of serving a broken bridge.
    require_authenticated_unless_anonymous(&caller, client.is_authenticated())?;

    // Global daemon readiness deliberately does not wait for every persisted
    // non-default principal to warm. Prove this principal's generic MCP broker
    // front door is responsive before exposing stdio; otherwise an immediate
    // client tools/list can be published before the broker subscribes and be
    // dropped forever by the non-durable event bus.
    if broker_readiness_required(&caller) {
        readiness::wait_for_selected_broker(&mut client, &caller, broker)
            .await
            .context("MCP broker readiness check failed")?;
    }

    info!(
        principal = %caller,
        "astrid mcp serve: uplink established, starting MCP stdio transport"
    );

    let session_guard = tokio::spawn(session_guard::run(caller.clone(), daemon_root.clone()));
    let daemon_pid =
        crate::commands::daemon_control::read_pid_file(&crate::socket_client::pid_path())
            .map(|(pid, _)| pid);

    let server = AstridMcpServer::new(
        Arc::new(Mutex::new(client)),
        caller.clone(),
        daemon_root.clone(),
        workspace_context,
    )
    .context("Failed to initialize the MCP request-state codec")?
    .with_broker(broker);

    // `rmcp::transport::stdio()` yields the (stdin, stdout) pair the MCP
    // transport drives. `serve` performs the MCP handshake and spawns the
    // request loop; `waiting()` blocks until the peer disconnects (EOF)
    // or the service is cancelled.
    let running = server
        .serve(rmcp::transport::stdio())
        .await
        .context("Failed to start MCP stdio transport")?;

    // Hot-reload bridge: read the kernel's `capsules_loaded` auto-broadcast
    // (delivered to every uplink; no explicit subscribe) on a dedicated
    // uplink and push `tools/list_changed` to the connected client whenever
    // the broker's tool surface changes. The held
    // peer (cloned from the running service) is the only handle the
    // background task needs; it never touches stdout. The task is session-owned —
    // if the watch uplink dies, tool-list pushes simply stop, but the server
    // keeps serving `tools/list`/`tools/call` on demand.
    let peer = running.peer().clone();
    let watcher = tokio::spawn(watch::run(
        peer,
        caller.to_string(),
        daemon_root,
        broker.map(str::to_owned),
    ));

    // Race the normal stdin-EOF quit against parent-death. `waiting()` only
    // returns when the client closes stdin; an MCP client that DIES without
    // closing stdin would otherwise leave this shim blocked forever, an orphan
    // pinning >=2 daemon uplinks (observed: a 4-day orphan). When the launching
    // session dies we drop `running` so the transport closes and those uplinks
    // are freed.
    // Parent-death detection is Unix-only (`getppid`); on other targets fall
    // back to a never-resolving future so the shim relies solely on stdin EOF.
    #[cfg(unix)]
    let parent_death_fut = parent_death::wait_for_parent_death();
    #[cfg(not(unix))]
    let parent_death_fut = std::future::pending::<()>();

    let result = tokio::select! {
        biased;
        () = parent_death_fut => {
            info!("astrid mcp serve: launching session ended (reparented); closing MCP bridge");
            // `running` (moved into the losing `waiting()` future) is dropped
            // here → transport closes → daemon uplinks freed.
            Ok(ExitCode::SUCCESS)
        }
        quit = running.waiting() => {
            quit.context("MCP stdio transport terminated abnormally").map(|quit_reason| {
                info!(?quit_reason, "astrid mcp serve: MCP transport closed");
                ExitCode::SUCCESS
            })
        }
    };
    session_guard.abort();
    watcher.abort();
    let _ = session_guard.await;
    let _ = watcher.await;
    crate::commands::daemon::retire_disconnected_projection(daemon_pid).await?;
    result
}

#[cfg(test)]
mod fail_loud_tests {
    use super::{broker_readiness_required, require_authenticated_unless_anonymous};
    use astrid_core::PrincipalId;

    #[test]
    fn authenticated_principal_is_allowed() {
        let p = PrincipalId::new("claude-code").unwrap();
        assert!(require_authenticated_unless_anonymous(&p, true).is_ok());
    }

    #[test]
    fn unauthenticated_non_anonymous_is_refused_with_actionable_message() {
        let p = PrincipalId::new("claude-code").unwrap();
        let err = require_authenticated_unless_anonymous(&p, false)
            .expect_err("an unauthenticated non-anonymous principal must be refused");
        let msg = err.to_string();
        assert!(
            msg.contains("anonymous"),
            "explains the anonymous fallback: {msg}"
        );
        assert!(msg.contains("claude-code"), "names the principal: {msg}");
        assert!(msg.contains("agent create"), "gives the fix: {msg}");
    }

    #[test]
    fn explicit_anonymous_is_allowed_even_unauthenticated() {
        // Serving unauthenticated on purpose is fine.
        assert!(require_authenticated_unless_anonymous(&PrincipalId::anonymous(), false).is_ok());
    }

    #[test]
    fn explicit_anonymous_does_not_wait_for_an_absent_broker() {
        assert!(!broker_readiness_required(&PrincipalId::anonymous()));
    }

    #[test]
    fn named_principal_must_prove_broker_readiness() {
        let principal = PrincipalId::new("codex-code").expect("principal");
        assert!(broker_readiness_required(&principal));
    }
}

#[cfg(test)]
mod daemon_root_tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn mcp_serve_daemon_root_is_cwd_not_host_project() {
        let runtime = Path::new("/tmp/aos-runtime");
        let project = Path::new("/tmp/host-project");
        let daemon_root = mcp_serve_daemon_root(runtime, Some(project)).expect("daemon root");
        assert_eq!(daemon_root.as_path(), runtime);
        assert_ne!(daemon_root.as_path(), project);
    }
}
