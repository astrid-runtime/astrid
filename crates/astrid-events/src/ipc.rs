//! IPC types — re-exported from `astrid-types` with runtime additions.

// Re-export everything from astrid-types::ipc
pub use astrid_types::ipc::*;
// `Topic` lives in `astrid_types::topic`, not `::ipc`, so re-export it here so
// kernel-side consumers can reach it through the familiar `ipc` namespace.
pub use astrid_types::topic::Topic;

pub use crate::rate_limiter::IpcRateLimiter;

/// Host event producer for the authenticated HTTP elicitation response endpoint.
pub const GATEWAY_ELICIT_REPLY_SOURCE: &str = "gateway::agent.elicit_response";

/// Host event producer for the authenticated native uplink transport.
pub const NATIVE_UPLINK_SOURCE: &str = "native_local_uplink";
