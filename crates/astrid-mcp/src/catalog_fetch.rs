//! Bounded paginated discovery shared by initial and refreshed MCP catalogs.

use std::io::{self, Write};

use rmcp::model::{ListToolsResult, PaginatedRequestParams};
use rmcp::service::{Peer, RoleClient};
use rmcp::transport::async_rw::DEFAULT_MAX_LINE_LENGTH;

use crate::catalog_budget::CatalogBudget;
use crate::error::{McpError, McpResult};
use crate::types::ToolDefinition;

#[cfg(test)]
tokio::task_local! {
    static TEST_FRAME_LIMIT: usize;
}

pub(crate) async fn fetch_catalog(
    peer: &Peer<RoleClient>,
    server: &str,
) -> McpResult<Vec<ToolDefinition>> {
    fetch_with_limit(peer, server, frame_limit()).await
}

// Production stays on the stdio frame ceiling. A test can narrow that ceiling
// on the task that awaits the fetch, which is how the startup path is shown
// to use this budget without allocating a full-size catalog.
fn frame_limit() -> usize {
    #[cfg(test)]
    if let Ok(limit) = TEST_FRAME_LIMIT.try_with(|&limit| limit) {
        return limit;
    }
    DEFAULT_MAX_LINE_LENGTH
}

#[cfg(test)]
pub(crate) async fn with_frame_limit<Fut>(limit: usize, future: Fut) -> Fut::Output
where
    Fut: std::future::Future,
{
    TEST_FRAME_LIMIT.scope(limit, future).await
}

async fn fetch_with_limit(
    peer: &Peer<RoleClient>,
    server: &str,
    limit: usize,
) -> McpResult<Vec<ToolDefinition>> {
    let mut catalog = Catalog::new(limit)?;
    let mut cursor = None;
    loop {
        if catalog.pages.remaining() == 0 {
            return Err(over_budget());
        }
        let page = peer
            .list_tools(Some(PaginatedRequestParams::default().with_cursor(cursor)))
            .await?;
        cursor = catalog.push(server, page)?;
        if cursor.is_none() {
            return Ok(catalog.tools);
        }
    }
}

struct Catalog {
    pages: CatalogBudget,
    retained: CatalogBudget,
    tools: Vec<ToolDefinition>,
}

impl Catalog {
    fn new(limit: usize) -> McpResult<Self> {
        let mut retained = CatalogBudget::new(limit);
        // The internal catalog is an array, even when it contains no tools.
        if !retained.charge(b"[]".len()) {
            return Err(over_budget());
        }
        Ok(Self {
            pages: CatalogBudget::new(limit),
            retained,
            tools: Vec::new(),
        })
    }

    fn push(&mut self, server: &str, page: ListToolsResult) -> McpResult<Option<String>> {
        // Every peer page draws from one aggregate frame-sized budget, including
        // empty pages and their cursors. Charge before retaining any of its tools.
        let before = self.pages.remaining();
        charge_encoded(&mut self.pages, &page)?;
        if self.pages.remaining() == before {
            return Err(McpError::SerializationError(
                "MCP tool page encoded to zero bytes".into(),
            ));
        }
        for tool in page.tools {
            let definition = ToolDefinition::from_rmcp(&tool, server);
            // Conversion repeats the server name for every row. Charge the
            // actual retained representation, including separators.
            if !self.tools.is_empty() && !self.retained.charge(b",".len()) {
                return Err(over_budget());
            }
            charge_encoded(&mut self.retained, &definition)?;
            self.tools.push(definition);
        }
        Ok(page.next_cursor)
    }
}

fn charge_encoded(budget: &mut CatalogBudget, value: &impl serde::Serialize) -> McpResult<()> {
    serde_json::to_writer(BudgetSink(budget), value).map_err(|error| {
        if error.is_io() {
            over_budget()
        } else {
            McpError::SerializationError(error.to_string())
        }
    })
}

fn over_budget() -> McpError {
    McpError::ProtocolError("MCP tool catalog exceeds the aggregate stdio frame budget".into())
}

struct BudgetSink<'a>(&'a mut CatalogBudget);

impl Write for BudgetSink<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() || self.0.charge(bytes.len()) {
            Ok(bytes.len())
        } else {
            Err(io::ErrorKind::FileTooLarge.into())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use rmcp::model::{ProtocolVersion, ServerCapabilities, ServerConfig, Tool};
    use rmcp::service::{RequestContext, RoleServer};
    use rmcp::{ClientServiceExt as _, ServiceExt as _};

    fn tool() -> Tool {
        serde_json::from_value(serde_json::json!({
            "name": "lookup",
            "inputSchema": {"type": "object"}
        }))
        .unwrap()
    }

    #[test]
    fn charges_the_converted_catalog_and_array_separators() {
        let page = ListToolsResult::with_all_items(vec![tool()]);
        let page_bytes = serde_json::to_vec(&page).unwrap().len();
        let long_server = "server".repeat(page_bytes);
        let mut catalog = Catalog::new(page_bytes).unwrap();
        assert!(catalog.push(&long_server, page).is_err());
        assert!(catalog.tools.is_empty());

        let page = ListToolsResult::with_all_items(vec![tool(), tool()]);
        let mut catalog = Catalog::new(4096).unwrap();
        let wire_size = serde_json::to_vec(&page).unwrap().len();
        assert!(catalog.push("fixture", page).unwrap().is_none());
        assert_eq!(catalog.pages.remaining(), 4096 - wire_size);
        assert_eq!(
            catalog.retained.remaining(),
            4096 - serde_json::to_vec(&catalog.tools).unwrap().len()
        );
    }

    #[derive(Clone)]
    struct PaginatedServer {
        requests: Arc<Mutex<Vec<Option<String>>>>,
    }

    fn open_page() -> ListToolsResult {
        let mut page = ListToolsResult::with_all_items(Vec::new());
        page.next_cursor = Some("next".to_owned());
        page
    }

    impl rmcp::ServerHandler for PaginatedServer {
        fn get_info(&self) -> ServerConfig {
            ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
                .with_protocol_version(ProtocolVersion::V_2026_07_28)
        }

        #[allow(
            clippy::unused_async_trait_impl,
            reason = "keep the implementation deferred until the trait future is polled"
        )]
        async fn list_tools(
            &self,
            params: Option<PaginatedRequestParams>,
            _context: RequestContext<RoleServer>,
        ) -> Result<ListToolsResult, rmcp::ErrorData> {
            self.requests
                .lock()
                .unwrap()
                .push(params.and_then(|params| params.cursor));
            Ok(open_page())
        }
    }

    #[tokio::test]
    async fn stops_before_requesting_another_page_when_budget_is_exhausted() {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (server_transport, client_transport) = tokio::io::duplex(8192);
        let fixture = PaginatedServer {
            requests: Arc::clone(&requests),
        };
        let server = tokio::spawn(async move {
            let service = fixture.serve(server_transport).await.unwrap();
            let _ = service.waiting().await;
        });
        let deadline = Duration::from_secs(2);
        let client = tokio::time::timeout(
            deadline,
            crate::capabilities::AstridClientHandler::new(
                "fixture",
                Arc::new(crate::capabilities::CapabilitiesHandler::new()),
            )
            .serve_with_lifecycle(
                client_transport,
                crate::server_process::mcp_client_lifecycle(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        client
            .peer()
            .set_response_cache_config(rmcp::ClientCacheConfig::disabled())
            .await;
        let limit = serde_json::to_vec(&open_page()).unwrap().len() * 2;
        let result =
            tokio::time::timeout(deadline, fetch_with_limit(client.peer(), "fixture", limit))
                .await
                .unwrap();
        assert!(matches!(result, Err(McpError::ProtocolError(_))));
        assert_eq!(*requests.lock().unwrap(), vec![None, Some("next".into())]);
        client.cancel().await.unwrap();
        tokio::time::timeout(deadline, server)
            .await
            .unwrap()
            .unwrap();
    }
}
