//! Manager lifetime admission and native child cleanup across registry removal.

use super::ServerManager;
use crate::error::{McpError, McpResult};
use crate::process_transport::ProcessTermination;

#[derive(Default)]
pub(super) struct Supervision {
    closed: bool,
    receipts: Vec<(String, ProcessTermination)>,
}

impl Supervision {
    pub(super) fn accepting(&self) -> bool {
        !self.closed
    }

    pub(super) fn record(&mut self, name: &str, receipt: ProcessTermination) {
        self.receipts
            .retain(|(_, prior)| !prior.finished_successfully());
        super::supervision_policy::remember(&mut self.receipts, (name.to_owned(), receipt));
    }
}

impl ServerManager {
    /// Seal the manager and await all native children it has launched.
    ///
    /// # Errors
    ///
    /// Returns any unconfirmed native termination or service close failure.
    pub async fn shutdown(&self) -> McpResult<()> {
        let (rows, receipts) = {
            // Startup holds the same registry lock through receipt recording.
            let mut running = self.running.write().await;
            let mut supervision = self
                .supervision
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Supervision { closed, receipts } = &mut *supervision;
            let (rows, receipts) =
                super::supervision_policy::seal_and_detach(closed, &mut running, receipts);
            (rows, receipts.to_vec())
        };

        // Signal every row before any await can suspend the caller.
        for server in rows.values() {
            server.registration.cancel_negotiation();
            if let Some(service) = server.service.as_ref() {
                service.cancellation_token().cancel();
            }
        }

        let mut result = Ok(());
        for (name, server) in rows {
            let stopped = self.stop_owned(&name, server).await;
            result = result.and(stopped);
        }
        for (name, receipt) in receipts {
            let terminated = receipt.wait().await.map_err(|error| {
                McpError::ConnectionFailed(format!(
                    "MCP shutdown could not confirm cleanup for {name}: {error}"
                ))
            });
            result = result.and(terminated);
        }
        result
    }
}
