//! The synchronous process creation boundary and the asynchronous handshake.

use std::sync::Arc;

use rmcp::{ClientCacheConfig, ClientServiceExt};
use tokio::sync::mpsc;
use tracing::info;

use super::ServerManager;
use crate::capabilities::{AstridClientHandler, CapabilitiesHandler, ServerNotice};
use crate::config::ServerConfig;
use crate::error::{McpError, McpResult};
use crate::process_transport::OwnedProcessTransport;
use crate::server_process::{mcp_client_lifecycle, today_date_string, wrap_process_tree};
use crate::types::{ServerInfo, ToolDefinition};

/// One attempt to prepare and start the native process for the selected server.
#[must_use]
pub struct StdioStart<'a> {
    manager: &'a ServerManager,
    name: &'a str,
    config: &'a ServerConfig,
}

/// The process transport from a completed native start, before negotiation.
#[must_use]
pub struct StartedStdio(OwnedProcessTransport);

pub(crate) fn start_stdio(start: StdioStart<'_>) -> McpResult<StartedStdio> {
    start.run()
}

impl<'a> StdioStart<'a> {
    pub(super) fn new(manager: &'a ServerManager, name: &'a str, config: &'a ServerConfig) -> Self {
        Self {
            manager,
            name,
            config,
        }
    }

    /// Prepare command and log paths and create the owned process transport.
    ///
    /// Callers can hold admission across this synchronous operation. Protocol
    /// negotiation takes place after it returns.
    ///
    /// # Errors
    ///
    /// Returns an error when command preparation or native process creation fails.
    pub fn run(self) -> McpResult<StartedStdio> {
        let Self {
            manager,
            name,
            config,
        } = self;
        let command = config.command.as_ref().ok_or_else(|| {
            McpError::ConfigError(format!("No command specified for stdio server {name}"))
        })?;

        let mut cmd = manager.prepare_stdio_command(name, command, config)?;

        // Redirect capsule stderr to a per-capsule daily log file if configured.
        if let Some(ref log_dir) = manager.capsule_log_dir {
            let capsule_name = name.strip_prefix("capsule:").unwrap_or(name);
            let capsule_log_dir = log_dir.join(capsule_name);
            let _ = std::fs::create_dir_all(&capsule_log_dir);
            let today = today_date_string();
            let log_path = capsule_log_dir.join(format!("{today}.log"));
            if let Ok(file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
            {
                cmd.stderr(file);
                info!(server = name, log = %log_path.display(), "Redirecting capsule stderr to log file");
            }
        }

        // Create transport (spawns the child process)
        let transport = OwnedProcessTransport::new(wrap_process_tree(cmd)).map_err(|e| {
            McpError::ServerStartFailed {
                name: name.to_string(),
                reason: e.to_string(),
            }
        })?;

        Ok(StartedStdio(transport))
    }
}

impl ServerManager {
    pub(super) async fn handshake_stdio(
        &self,
        name: &str,
        StartedStdio(transport): StartedStdio,
        handler: Arc<CapabilitiesHandler>,
        notice_tx: Option<mpsc::UnboundedSender<ServerNotice>>,
    ) -> McpResult<()> {
        // Create the client handler and negotiate the newest lifecycle both
        // sides support, falling back only when the peer proves it is legacy.
        let mut client_handler = AstridClientHandler::new(name, handler);
        if let Some(tx) = notice_tx {
            client_handler = client_handler.with_notice_tx(tx);
        }
        let service = client_handler
            .serve_with_lifecycle(transport, mcp_client_lifecycle())
            .await
            .map_err(|e| {
                McpError::InitializationFailed(format!(
                    "MCP lifecycle negotiation failed for {name}: {e}"
                ))
            })?;

        // Astrid owns tool-inventory caching and invalidation. rmcp 3 enables
        // a response cache with stale-on-error fallback by default; disable it
        // so a server failure cannot resurrect a stale tool or capability view.
        service
            .peer()
            .set_response_cache_config(ClientCacheConfig::disabled())
            .await;

        // Read the protocol-neutral peer information negotiated by either the
        // legacy initialize handshake or modern server discovery lifecycle.
        let server_info = service
            .peer_info()
            .as_deref()
            .map(|info| ServerInfo::from_rmcp(info, name));

        // Fetch available tools
        let rmcp_tools = service.list_all_tools().await.map_err(McpError::from)?;
        let tools: Vec<ToolDefinition> = rmcp_tools
            .iter()
            .map(|t| ToolDefinition::from_rmcp(t, name))
            .collect();

        info!(
            server = name,
            tool_count = tools.len(),
            "MCP connection established"
        );

        // Store everything
        {
            let mut running = self.running.write().await;
            if let Some(server) = running.get_mut(name) {
                server.service = Some(service);
                server.info = server_info;
                server.tools = tools;
                server.ready = true;
            }
        }

        Ok(())
    }
}
