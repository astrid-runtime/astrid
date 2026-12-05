//! Choose which invocation authority can accompany a received record.
use vstd::prelude::*;

verus! {

pub(crate) enum RecvAuthority {
    Preserve,
    Restrict,
    FromPublisher,
}

/// A nested receive preserves its admitted interceptor authority. A native
/// hosted audit record carries attribution, so a run loop must drop any
/// prior publisher context before it observes the record.
pub(crate) fn select(
    interceptor: bool,
    hosted: bool,
    audit: bool,
) -> (selected: RecvAuthority)
    ensures
        (selected is Preserve) == interceptor,
        (selected is Restrict) == (!interceptor && hosted && audit),
        (selected is FromPublisher) == (!interceptor && (!hosted || !audit)),
{
    if interceptor {
        RecvAuthority::Preserve
    } else if hosted && audit {
        RecvAuthority::Restrict
    } else {
        RecvAuthority::FromPublisher
    }
}

}
