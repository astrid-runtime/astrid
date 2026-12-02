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

/// Match the complete signed target to the session that gates this poll.
pub(super) fn matches_session(
    principal: &str,
    fingerprint: Option<&str>,
    captured: Option<u128>,
    session_principal: &str,
    session_fingerprint: &str,
    session_registration: Option<u128>,
) -> (matches: bool)
    ensures matches == (principal@ == session_principal@
        && (fingerprint matches Some(key) && key@ == session_fingerprint@)
        && captured == session_registration),
{
    principal == session_principal
        && match fingerprint { Some(key) => key == session_fingerprint, None => false }
        && captured == session_registration
}

/// Consume the pending effect so a scope cannot poll it twice.
pub(super) fn take_poll<F>(operation: &mut Option<F>) -> (claimed: Option<F>)
    ensures claimed == *old(operation), final(operation).is_none(),
{
    operation.take()
}

}
