//! The capability required to disclose a native audit response.
use vstd::prelude::*;

verus! {

/// Return the capability for the exact administrative audit reply topic.
#[must_use]
pub fn audit_reply_capability(topic: &str) -> (capability: Option<&'static str>)
    ensures capability == if topic@ == "astrid.v1.admin.response.audit.export"@ {
        Some("audit:export")
    } else if topic@ == "astrid.v1.admin.response.audit.heads"@
        || topic@ == "astrid.v1.admin.response.audit.anchor_status"@ {
        Some("audit:heads")
    } else if topic@ == "astrid.v1.admin.response.audit.health"@ {
        Some("audit:health")
    } else if topic@ == "astrid.v1.admin.response.audit.stats"@ {
        Some("audit:stats")
    } else {
        None
    },
{
    if topic == "astrid.v1.admin.response.audit.export" {
        Some("audit:export")
    } else if topic == "astrid.v1.admin.response.audit.heads"
        || topic == "astrid.v1.admin.response.audit.anchor_status" {
        Some("audit:heads")
    } else if topic == "astrid.v1.admin.response.audit.health" {
        Some("audit:health")
    } else if topic == "astrid.v1.admin.response.audit.stats" {
        Some("audit:stats")
    } else {
        None
    }
}

}
