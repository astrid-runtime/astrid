//! Choose the audit record offered to a single SSE subscriber.
use vstd::prelude::*;

verus! {
/// Select a record and retain the disclosure requirement derived from its actor.
pub(crate) fn select<'a, R, F>(record: &'a R, caller: &str, firehose: bool, owner: F)
    -> (out: Option<(&'a R, bool)>)
    where F: FnOnce(&'a R) -> Option<&'a str>,
    requires owner.requires((record,)),
    ensures
        exists |field: Option<&str>| owner.ensures((record,), field)
            && {
                let required = !(field matches Some(value) && value@ == caller@);
                out == if firehose || !required { Some((record, required)) } else { None }
            },
{
    let projected = owner(record);
    assert(owner.ensures((record,), projected));
    let required = requires_firehose(caller, projected);
    if firehose || !required { Some((record, required)) } else { None }
}
/// Carry firehose for the same actor projection into output release.
pub(crate) fn requires_firehose(caller: &str, actor: Option<&str>) -> (required: bool)
    ensures required == !(actor matches Some(principal) && principal@ == caller@),
{
    match actor { Some(principal) => principal != caller, None => true }
}

/// Select a hosted audit record only after authenticating its publication.
pub(crate) fn select_hosted<R>(
    record: &R,
    authenticated: bool,
    firehose: bool,
    requires_firehose: bool,
) -> (out: Option<(&R, bool)>)
    ensures out == if authenticated && (firehose || !requires_firehose) {
        Some((record, requires_firehose))
    } else {
        None
    },
{
    if authenticated && (firehose || !requires_firehose) {
        Some((record, requires_firehose))
    } else {
        None
    }
}
}
