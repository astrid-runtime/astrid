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
}
