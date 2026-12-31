//! Manager-owned tool and registration views.

use super::ServerManager;
use crate::capabilities::{ConnectionIdentity, ToolRefresh};
use crate::error::{McpError, McpResult};
use crate::types::ToolDefinition;

impl ServerManager {
    /// List running servers.
    pub async fn list_running(&self) -> Vec<String> {
        let running = self.running.read().await;
        running.keys().cloned().collect()
    }

    /// Check if a server is running.
    pub async fn is_running(&self, name: &str) -> bool {
        let running = self.running.read().await;
        running.contains_key(name)
    }

    /// Update server tools after connection.
    ///
    /// # Errors
    ///
    /// Returns an error if the server is not running.
    pub async fn set_server_tools(&self, name: &str, tools: Vec<ToolDefinition>) -> McpResult<()> {
        let mut running = self.running.write().await;
        let server = running
            .get_mut(name)
            .ok_or_else(|| McpError::ServerNotRunning {
                name: name.to_string(),
            })?;

        server
            .registration
            .while_live(tools, |tools| server.tools = tools)
            .map_err(|_| McpError::ServerNotRunning {
                name: name.to_string(),
            })
    }

    /// Get all tools from all running servers.
    pub async fn all_tools(&self) -> Vec<ToolDefinition> {
        let running = self.running.read().await;
        running
            .values()
            .flat_map(|server| {
                server
                    .registration
                    .while_live((), |()| server.tools.clone())
                    .unwrap_or_default()
            })
            .collect()
    }

    /// Apply a peer notification only to the installed session that issued it.
    pub(crate) async fn apply_tool_notice(
        &self,
        name: &str,
        connection: &ConnectionIdentity,
        tools: Vec<ToolDefinition>,
    ) -> bool {
        let mut running = self.running.write().await;
        let Some(server) = running.get_mut(name) else {
            return false;
        };
        server
            .registration
            .while_live(tools, |tools| {
                let installed = installed_connection(server.service.as_ref());
                super::catalog_update::publish(
                    installed,
                    connection,
                    &mut server.tools,
                    tools,
                    ConnectionIdentity::matches,
                )
            })
            .unwrap_or(false)
    }

    /// Admit catalog discovery only for the installed, live origin.
    pub(crate) async fn begin_tool_refresh<'a>(
        &self,
        name: &str,
        origin: &'a ConnectionIdentity,
    ) -> Option<ToolRefresh<'a>> {
        let running = self.running.read().await;
        let server = running.get(name)?;
        server
            .registration
            .while_live((), |()| {
                super::catalog_update::origin_matches(
                    installed_connection(server.service.as_ref()),
                    origin,
                    ConnectionIdentity::matches,
                )
                .then(|| origin.offer_refresh())
                .flatten()
            })
            .ok()
            .flatten()
    }

    pub(crate) async fn find_tool(&self, server: &str, tool: &str) -> Option<ToolDefinition> {
        let running = self.running.read().await;
        let installed = running.get(server)?;
        installed
            .registration
            .while_live((), |()| {
                installed
                    .tools
                    .iter()
                    .find(|entry| entry.server == server && entry.name == tool)
                    .cloned()
            })
            .ok()
            .flatten()
    }
}

fn installed_connection(service: Option<&super::McpService>) -> Option<&ConnectionIdentity> {
    service
        .filter(|service| !service.is_closed())
        .map(|service| service.service().connection())
}
