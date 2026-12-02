//! Manager lifetime admission and native child cleanup across registry removal.

use std::sync::{Arc, Weak};

use super::{Registration, ServerManager};
use crate::error::{McpError, McpResult};
use crate::process_transport::ProcessTermination;

#[derive(Default)]
pub(super) struct Supervision {
    closed: bool,
    receipts: Vec<ChildReceipt>,
}

#[derive(Clone)]
struct ChildReceipt {
    registration: Weak<Registration>,
    name: String,
    termination: ProcessTermination,
}

impl Supervision {
    pub(super) fn accepting(&self) -> bool {
        !self.closed
    }

    pub(super) fn record(
        &mut self,
        registration: &Arc<Registration>,
        termination: ProcessTermination,
    ) {
        self.receipts
            .retain(|prior| !prior.termination.finished_successfully());
        super::supervision_policy::remember(
            &mut self.receipts,
            ChildReceipt {
                registration: Arc::downgrade(registration),
                name: registration.key().to_owned(),
                termination,
            },
        );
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

        // A detached registration may have a service held by a retirement
        // caller. Ask its actor directly so teardown need not make progress
        // in that caller before shutdown can finish.
        for receipt in &receipts {
            super::supervision_policy::request_detached(
                rows.get(&receipt.name),
                receipt,
                |row, record| {
                    record
                        .registration
                        .ptr_eq(&Arc::downgrade(&row.registration))
                },
                |record| record.termination.force(),
            );
        }

        let mut result = Ok(());
        for (name, server) in rows {
            let stopped = self.stop_owned(&name, server).await;
            result = result.and(stopped);
        }
        let mut native_result = Ok(());
        for ChildReceipt {
            name, termination, ..
        } in receipts
        {
            let terminated = termination.wait().await.map_err(|error| {
                McpError::ConnectionFailed(format!(
                    "MCP shutdown could not confirm cleanup for {name}: {error}"
                ))
            });
            native_result = native_result.and(terminated);
        }
        native_result.and(result)
    }
}
