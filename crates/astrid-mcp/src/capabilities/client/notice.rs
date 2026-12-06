//! Identity and limits for an MCP server connection.

use std::sync::Arc;

use super::refresh::{RefreshSlot, ToolRefresh};

/// Maximum payload size for custom notifications (1 MB).
///
/// Checked against re-serialized JSON, which may differ from wire size
/// (e.g. due to Unicode escape compression). This is a best-effort
/// post-parse heuristic; the true wire-level bound would require
/// transport-layer enforcement.
pub(super) const MAX_NOTIFICATION_PAYLOAD_BYTES: usize = 1_024 * 1_024;

/// Maximum length for a platform user ID (512 bytes, truncated at
/// a valid UTF-8 character boundary).
pub(super) const MAX_PLATFORM_USER_ID_BYTES: usize = 512;

/// Maximum size for the opaque context JSON payload in inbound messages (64 KB).
pub(super) const MAX_CONTEXT_BYTES: usize = 64 * 1024;

/// Identity of one live or negotiating MCP connection.
#[derive(Clone, Default)]
pub(crate) struct ConnectionIdentity(Arc<RefreshSlot>);

impl ConnectionIdentity {
    pub(crate) fn matches(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    pub(crate) fn offer_refresh(&self) -> Option<ToolRefresh<'_>> {
        self.0.offer()
    }
}
