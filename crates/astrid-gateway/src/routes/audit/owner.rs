//! Determine which historical audit rows require firehose authority.

use vstd::prelude::*;

verus! {

pub(super) fn requires_firehose(
    caller: &str,
    caller_uid: Option<&[u8; 32]>,
    row: Option<&str>,
    format_v2: bool,
    row_uid: Option<&[u8; 32]>,
) -> (required: bool)
    ensures !required == (
        (row matches Some(alias) && alias@ == caller@)
        && (!format_v2 || (caller_uid matches Some(captured)
            && row_uid matches Some(signed) && captured@ == signed@))
    ),
{
    if !matches!(row, Some(alias) if alias == caller) { return true; }
    if !format_v2 { return false; }
    !same_present_uid(caller_uid, row_uid)
}

fn same_present_uid(left: Option<&[u8; 32]>, right: Option<&[u8; 32]>) -> (matches: bool)
    ensures matches == (left matches Some(a) && right matches Some(b) && a@ == b@),
{
    match (left, right) {
        (Some(a), Some(b)) if a.as_slice() == b.as_slice() => {
            assert(a@ =~= b@);
            true
        },
        _ => false,
    }
}

/// Legacy cursors can resume only for a caller without a signed UID.
pub(super) fn cursor_matches(
    cursor: Option<&[u8;32]>, caller: Option<&[u8;32]>,
) -> (matches: bool)
    ensures matches == (cursor.is_none() && caller.is_none()
        || (cursor matches Some(a) && caller matches Some(b) && a@ == b@)),
{
    (cursor.is_none() && caller.is_none()) || same_present_uid(cursor, caller)
}

/// Relinquishing an audit capability cannot widen a response or allow a
/// self-only cursor to continue as a firehose cursor.
pub(super) fn continues_firehose(previous: bool, current: bool) -> (allowed: bool)
    ensures allowed == (!current || previous),
{
    !current || previous
}

}
