//! Match the immutable principal incarnation carried by a native connection.

use vstd::prelude::*;

verus! {

pub(super) fn same_uid(expected: &[u8; 32], observed: Option<&[u8; 32]>) -> (matches: bool)
    ensures matches == (observed matches Some(uid) && uid@ == expected@),
{
    let Some(uid) = observed else { return false; };
    if uid.as_slice() != expected.as_slice() { return false; }
    assert(uid@ =~= expected@);
    true
}

/// Admit a connection observation and optional reply address together.
pub(super) fn allows(
    captured: Option<&[u8; 32]>,
    live: Option<&[u8; 32]>,
    reply: Option<&[u8; 32]>,
    must_capture: bool,
) -> (allowed: bool)
    ensures allowed == match captured {
        Some(uid) => (live matches Some(current) && current@ == uid@)
            && (match reply { Some(target) => target@ == uid@, None => true }),
        None => !must_capture && reply.is_none(),
    },
{
    let Some(uid) = captured else { return !must_capture && reply.is_none(); };
    if !same_uid(uid, live) { return false; }
    match reply {
        Some(target) => same_uid(target, Some(uid)),
        None => true,
    }
}

/// A signed poll accepts only a captured fingerprint and its session generation.
pub(super) fn matches_session(
    has_fingerprint: bool,
    captured: Option<u128>,
    session: Option<u128>,
) -> (matches: bool)
    ensures matches == (has_fingerprint && captured == session),
{
    has_fingerprint && captured == session
}

/// Consume the pending effect so a scope cannot poll it twice.
pub(super) fn take_poll<F>(operation: &mut Option<F>) -> (claimed: Option<F>)
    ensures claimed == *old(operation), final(operation).is_none(),
{
    operation.take()
}

}
