//! Manager lifetime admission and native child cleanup across registry removal.

use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::sync::watch;

use super::{Registration, RunningServer, ServerManager};
use crate::error::{McpError, McpResult};
use crate::process_transport::ProcessTermination;

#[derive(Default)]
pub(super) struct Supervision {
    shutdown: Option<ShutdownCompletion>,
    receipts: Vec<ChildReceipt>,
}

type ShutdownCompletion = watch::Receiver<Option<Result<(), String>>>;

#[derive(Clone)]
struct ChildReceipt {
    registration: Weak<Registration>,
    name: String,
    termination: ProcessTermination,
}

impl Supervision {
    pub(super) fn accepting(&self) -> bool {
        self.shutdown.is_none()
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
    /// The sealed manager owns one drain task. Cancelling a waiter leaves the
    /// task running, and late callers observe its retained result.
    ///
    /// # Errors
    ///
    /// Returns any unconfirmed native termination or service close failure.
    pub async fn shutdown(&self) -> McpResult<()> {
        let mut completion = {
            // Startup holds the same registry lock through receipt recording.
            let mut running = self.running.write().await;
            let mut supervision = self
                .supervision
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Supervision { shutdown, receipts } = &mut *supervision;
            if let Some(prior) = shutdown.as_ref() {
                prior.clone()
            } else {
                let (outcome, completion) = watch::channel(None);
                let (rows, receipts) = super::supervision_policy::seal_and_detach(
                    shutdown,
                    completion.clone(),
                    &mut running,
                    receipts,
                );
                for receipt in receipts {
                    receipt.termination.seal_writes();
                }
                let receipts = receipts.to_vec();
                let timeout = self.shutdown_timeout;
                tokio::spawn(async move {
                    let result = Self::drain_shutdown(rows, receipts, timeout).await;
                    outcome.send_replace(Some(result));
                });
                completion
            }
        };

        let outcome = completion.wait_for(Option::is_some).await.map_err(|_| {
            McpError::ConnectionFailed("MCP shutdown ended without a result".into())
        })?;
        match outcome.as_ref() {
            Some(Ok(())) => Ok(()),
            Some(Err(error)) => Err(McpError::ConnectionFailed(error.clone())),
            None => Err(McpError::ConnectionFailed(
                "Missing MCP shutdown result".into(),
            )),
        }
    }

    #[cfg(test)]
    pub(super) fn shutdown_completion(&self) -> ShutdownCompletion {
        self.supervision
            .lock()
            .unwrap()
            .shutdown
            .clone()
            .expect("shutdown already sealed admission")
    }

    async fn drain_shutdown(
        rows: HashMap<String, RunningServer>,
        receipts: Vec<ChildReceipt>,
        shutdown_timeout: Duration,
    ) -> Result<(), String> {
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
            let stopped = Self::stop_owned_with_timeout(&name, server, shutdown_timeout).await;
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
        native_result.and(result).map_err(|error| match error {
            McpError::ConnectionFailed(reason) => reason,
            error => error.to_string(),
        })
    }
}
