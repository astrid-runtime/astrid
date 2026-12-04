//! Own native process cleanup through failure to establish a usable connection.

use crate::error::McpError;
use crate::process_transport::ProcessTermination;

pub(super) async fn startup_failure(
    name: &str,
    failure: McpError,
    termination: &ProcessTermination,
) -> McpError {
    match termination.wait().await {
        Ok(()) => failure,
        Err(error) => McpError::InitializationFailed(format!(
            "{failure}; native process cleanup for {name} is unconfirmed: {error}"
        )),
    }
}
