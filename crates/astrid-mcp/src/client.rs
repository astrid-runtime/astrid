//! MCP client implementation.
//!
//! Provides a high-level interface for interacting with MCP servers.

use rmcp::model::CallToolRequestParams;
use serde_json::Value;
use std::sync::Arc;
use tracing::{debug, info, warn};

use crate::capabilities::{CapabilitiesHandler, ServerNotice};
use crate::config::{ServerConfig, ServersConfig};
use crate::error::{McpError, McpResult};
use crate::server::tool_call::{RoutedCall, ToolCall};
use crate::server::{Registration, ServerManager, StartedStdio, StdioStart, start_stdio};
use crate::types::{ToolDefinition, ToolResult};

use tokio::sync::mpsc;

/// Opaque ownership of one manager registration.
#[derive(Clone)]
pub struct McpRegistration {
    manager: Arc<ServerManager>,
    registration: Arc<crate::server::Registration>,
}

impl McpRegistration {
    pub(crate) fn name(&self) -> &str {
        self.registration.key()
    }

    /// Refuse further native protocol writes for this exact registration.
    ///
    /// The owner still needs to disconnect and await the process receipt.
    pub fn begin_retirement(&self) {
        self.registration.cancel_negotiation();
    }

    /// Invoke a native capsule interceptor on this exact registration.
    ///
    /// # Errors
    ///
    /// Returns an error if this insertion is no longer connected or the hook fails.
    pub async fn call_hook(&self, action: &str, payload: Value) -> McpResult<ToolResult> {
        let call = ToolCall::hook(
            action,
            payload,
            |hook, payload| serde_json::json!({ "hook": hook, "payload": payload }),
        );
        let bound = self
            .manager
            .bind_registered_call(&self.registration, call)
            .await?;
        McpClient::send_bound(self.name(), bound).await
    }
}

/// MCP client for interacting with MCP servers.
pub struct McpClient {
    /// Server manager.
    servers: Arc<ServerManager>,
    /// Capabilities handler for server-initiated requests.
    capabilities: Arc<CapabilitiesHandler>,
    /// Sender for server notifications (tools changed, etc.).
    ///
    /// Cloned into every `AstridClientHandler` so that `on_tool_list_changed`
    /// can push refreshed tools back here.
    notice_tx: mpsc::UnboundedSender<ServerNotice>,
}

impl McpClient {
    pub(crate) fn registration_handle(&self, registration: Arc<Registration>) -> McpRegistration {
        McpRegistration {
            manager: Arc::clone(&self.servers),
            registration,
        }
    }

    /// Create a new MCP client.
    #[must_use]
    pub fn new(servers: ServerManager) -> Self {
        let servers = Arc::new(servers);

        let (notice_tx, notice_rx) = mpsc::unbounded_channel();

        let client = Self {
            servers: Arc::clone(&servers),
            capabilities: Arc::new(CapabilitiesHandler::new()),
            notice_tx,
        };

        // Spawn the background listener that processes server notifications.
        Self::spawn_notice_listener(notice_rx, Arc::clone(&servers));

        client
    }

    /// Create from default configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if the configuration cannot be loaded.
    pub fn from_default_config() -> McpResult<Self> {
        let servers = ServerManager::from_default_config()?;
        Ok(Self::new(servers))
    }

    /// Create with custom configuration.
    #[must_use]
    pub fn with_config(config: ServersConfig) -> Self {
        let servers = ServerManager::new(config);
        Self::new(servers)
    }

    /// Spawn a background task that listens for `ServerNotice` messages and
    /// updates the tool list of the notifying connection.
    fn spawn_notice_listener(
        mut rx: mpsc::UnboundedReceiver<ServerNotice>,
        servers: Arc<ServerManager>,
    ) {
        tokio::spawn(async move {
            while let Some(notice) = rx.recv().await {
                match notice {
                    ServerNotice::ToolsRefreshed {
                        server_name,
                        connection,
                        tools,
                    } => {
                        if servers
                            .apply_tool_notice(&server_name, &connection, tools)
                            .await
                        {
                            info!(server = %server_name, "Refreshed tools for the installed connection");
                        }
                    },
                    ServerNotice::UplinksRegistered { server_name, .. } => {
                        // Uplink registrations are handled by McpPlugin
                        // via its own notice channel. Log and move on.
                        tracing::debug!(
                            server = %server_name,
                            "Ignoring UplinksRegistered in McpClient listener"
                        );
                    },
                }
            }
        });
    }

    /// Start a server and connect via the MCP protocol.
    ///
    /// # Errors
    ///
    /// Returns an error if the server cannot be started or connected.
    pub async fn connect(&self, server_name: &str) -> McpResult<()> {
        let registration = match self.servers.registration(server_name).await {
            Some(registration) => registration,
            None => self.servers.start_registration(server_name).await?,
        };

        // Establish the actual MCP connection
        self.servers
            .connect_server(
                &registration,
                self.capabilities.clone(),
                Some(self.notice_tx.clone()),
            )
            .await?;

        info!(server = server_name, "MCP connection established");

        Ok(())
    }

    /// Dynamically connect a new server using a provided configuration.
    ///
    /// # Errors
    /// Returns an error if the server is already running or cannot be started.
    pub async fn connect_dynamic(&self, name: &str, config: ServerConfig) -> McpResult<()> {
        self.connect_dynamic_with_stdio_start(name, config, start_stdio)
            .await
    }

    pub(crate) async fn connect_dynamic_with_stdio_start(
        &self,
        name: &str,
        config: ServerConfig,
        start_stdio: impl FnOnce(StdioStart<'_>) -> McpResult<StartedStdio> + Send,
    ) -> McpResult<()> {
        self.connect_dynamic_observed(name, config, start_stdio, |_| {})
            .await
    }

    pub(crate) async fn connect_dynamic_observed(
        &self,
        name: &str,
        config: ServerConfig,
        start_stdio: impl FnOnce(StdioStart<'_>) -> McpResult<StartedStdio> + Send,
        registered: impl FnOnce(McpRegistration) + Send,
    ) -> McpResult<()> {
        let registration = self.servers.register(name, config).await?;
        // Publish the exact insertion to its owner before the next suspension.
        registered(self.registration_handle(Arc::clone(&registration)));
        self.servers
            .connect_server_with_stdio_start(
                &registration,
                self.capabilities.clone(),
                Some(self.notice_tx.clone()),
                start_stdio,
            )
            .await?;

        info!(server = name, "Dynamic MCP connection established");

        Ok(())
    }

    pub(crate) async fn stop_registration(&self, handle: &McpRegistration) -> McpResult<()> {
        if !Arc::ptr_eq(&self.servers, &handle.manager) {
            return Err(McpError::AuthorizationFailed {
                reason: "MCP registration belongs to a different manager".to_owned(),
            });
        }
        self.servers.stop_registration(&handle.registration).await
    }

    /// Disconnect from a server.
    ///
    /// # Errors
    ///
    /// Returns an error if the server cannot be stopped.
    pub async fn disconnect(&self, server_name: &str) -> McpResult<()> {
        self.servers.stop(server_name).await?;
        Ok(())
    }

    /// Connect to all auto-start servers.
    ///
    /// Returns the number of servers successfully connected.
    ///
    /// Logs connection failures and continues with each remaining server.
    ///
    /// # Errors
    ///
    /// The result is always a successful connection count.
    pub async fn connect_auto_servers(&self) -> McpResult<usize> {
        let names = self.servers.list_auto_start_names();
        let mut connected: usize = 0;

        for name in &names {
            match self.connect(name).await {
                Ok(()) => connected = connected.saturating_add(1),
                Err(e) => {
                    warn!(server = %name, error = %e, "Failed to auto-connect server");
                },
            }
        }

        Ok(connected)
    }

    /// Disconnect from all servers.
    ///
    /// # Errors
    ///
    /// Returns an error if servers cannot be stopped.
    pub async fn disconnect_all(&self) -> McpResult<()> {
        self.servers.stop_all().await
    }

    /// Seal this client against new registrations and drain its native children.
    ///
    /// # Errors
    ///
    /// Returns an error if disconnection fails.
    pub async fn shutdown(&self) -> McpResult<()> {
        self.servers.shutdown().await
    }

    /// List all available tools.
    ///
    /// # Errors
    ///
    /// Returns an error if tools cannot be listed (currently infallible).
    pub async fn list_tools(&self) -> McpResult<Vec<ToolDefinition>> {
        Ok(self.servers.all_tools().await)
    }

    /// Get a specific tool definition.
    ///
    /// # Errors
    ///
    /// Returns an error if the tool cannot be retrieved (currently infallible).
    pub async fn get_tool(&self, server: &str, tool: &str) -> McpResult<Option<ToolDefinition>> {
        Ok(self.servers.find_tool(server, tool).await)
    }

    /// Call a tool on a server.
    ///
    /// This is the low-level call without security checks.
    /// Use `SecureMcpClient` for authorized calls.
    ///
    /// # Errors
    ///
    /// Returns an error if the server is not running or the tool call fails.
    pub async fn call_tool(&self, server: &str, tool: &str, args: Value) -> McpResult<ToolResult> {
        self.call_request(server, ToolCall::new(tool, args)).await
    }

    async fn call_request(&self, server: &str, call: ToolCall<'_, Value>) -> McpResult<ToolResult> {
        let bound = self.servers.bind_call(server, call).await?;
        Self::send_bound(server, bound).await
    }

    async fn send_bound(
        server: &str,
        bound: RoutedCall<'_, rmcp::service::Peer<rmcp::service::RoleClient>, Value>,
    ) -> McpResult<ToolResult> {
        let tool = bound.tool();
        debug!(server = server, tool = tool, "Calling MCP tool");
        let result = bound
            .send(|peer, tool, args| async move {
                let arguments = match args {
                    Value::Object(map) => Some(map),
                    Value::Null => None,
                    other => {
                        // Wrap non-object values
                        let mut map = serde_json::Map::new();
                        map.insert("value".to_string(), other);
                        Some(map)
                    },
                };

                let mut params = CallToolRequestParams::new(tool.to_string());
                params.arguments = arguments;

                peer.call_tool(params).await
            })
            .await
            .map_err(|e| McpError::ToolCallFailed {
                server: server.to_string(),
                tool: tool.to_string(),
                reason: e.to_string(),
            })?;

        info!(server = server, tool = tool, "Tool call completed");

        Ok(ToolResult::from(result))
    }

    /// List running servers.
    pub async fn list_servers(&self) -> Vec<String> {
        self.servers.list_running().await
    }

    /// Check if a server is running.
    pub async fn is_server_running(&self, name: &str) -> bool {
        self.servers.is_running(name).await
    }

    /// Get the server manager.
    #[must_use]
    pub fn server_manager(&self) -> &ServerManager {
        &self.servers
    }

    /// Reconnect a server (stop → start → connect).
    ///
    /// # Errors
    ///
    /// Returns an error if the server fails to restart.
    pub async fn reconnect(&self, name: &str) -> McpResult<()> {
        self.servers
            .restart(
                name,
                self.capabilities.clone(),
                Some(self.notice_tx.clone()),
            )
            .await?;
        Ok(())
    }

    /// Atomically check the restart policy and reconnect if allowed.
    ///
    /// Returns `Ok(true)` if the server was restarted, `Ok(false)` if the
    /// restart policy forbids it.
    ///
    /// Prefer this over separate `should_restart()` + `reconnect()` calls to
    /// avoid TOCTOU races on the restart count.
    ///
    /// # Errors
    ///
    /// Returns an error if the restart itself fails.
    pub async fn try_reconnect(&self, name: &str) -> McpResult<bool> {
        let restarted = self
            .servers
            .restart_if_allowed(
                name,
                self.capabilities.clone(),
                Some(self.notice_tx.clone()),
            )
            .await?;
        Ok(restarted)
    }

    /// Send a custom JSON-RPC notification to a running MCP server.
    ///
    /// This is fire-and-forget — notifications have no response. Used by the
    /// `McpHostEngine` to deliver hook events (e.g. `notifications/astrid.hookEvent`)
    /// to Tier 2 capsule processes.
    ///
    /// # Errors
    ///
    /// Returns an error if the server is not running or the notification cannot be sent.
    pub async fn send_notification(
        &self,
        server: &str,
        method: &str,
        params: Option<Value>,
    ) -> McpResult<()> {
        let peer = self.servers.get_peer(server).await?;

        let notification = rmcp::model::CustomNotification::new(method.to_string(), params);

        peer.send_notification(notification.into())
            .await
            .map_err(|e| McpError::ToolCallFailed {
                server: server.to_string(),
                tool: method.to_string(),
                reason: format!("failed to send notification: {e}"),
            })?;

        debug!(
            server = server,
            method = method,
            "Sent custom notification to MCP server"
        );

        Ok(())
    }
}

/// `McpClient` is cheaply cloneable — all fields are `Arc`-wrapped (or
/// cloneable senders), so clones share the same underlying `ServerManager`,
/// capabilities handler, and notice channel.
impl Clone for McpClient {
    fn clone(&self) -> Self {
        Self {
            servers: Arc::clone(&self.servers),
            capabilities: Arc::clone(&self.capabilities),
            notice_tx: self.notice_tx.clone(),
        }
    }
}

impl std::fmt::Debug for McpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpClient")
            .field("servers", &self.servers)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_client_creation() {
        let config = ServersConfig::default();
        let client = McpClient::with_config(config);

        assert!(client.list_tools().await.unwrap().is_empty());
        assert!(client.list_servers().await.is_empty());
    }

    #[tokio::test]
    async fn test_tool_not_found() {
        let config = ServersConfig::default();
        let client = McpClient::with_config(config);

        let result = client.get_tool("server", "tool").await.unwrap();
        assert!(result.is_none());
    }
}
