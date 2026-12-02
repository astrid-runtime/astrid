//! Choose the audit record offered to a single SSE subscriber.
use vstd::prelude::*;

verus! {
/// The principal projection and the returned reference belong to the same record.
pub(crate) fn select<'a, R, F>(record: &'a R, caller: &str, firehose: bool, owner: F)
    -> (out: Option<&'a R>)
    where F: FnOnce(&'a R) -> Option<&'a str>,
    requires !firehose ==> owner.requires((record,)),
    ensures
        out matches Some(selected) ==> selected == record,
        firehose ==> out.is_some(),
        !firehose ==> exists |field: Option<&str>| owner.ensures((record,), field)
            && (out.is_some() <==> (field matches Some(value) && value@ == caller@)),
{
    if firehose {
        return Some(record);
    }
    let projected = owner(record);
    assert(owner.ensures((record,), projected));
    match projected {
        Some(field) if field == caller => Some(record),
        _ => None,
    }
}
/// Carry firehose for the same actor projection into output release.
pub(crate) fn requires_firehose(caller: &str, actor: Option<&str>) -> (required: bool)
    ensures required == !(actor matches Some(principal) && principal@ == caller@),
{
    match actor { Some(principal) => principal != caller, None => true }
}
}
