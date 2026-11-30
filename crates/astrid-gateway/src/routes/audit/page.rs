//! Admit one rendered audit entry to the buffered HTTP response.
use vstd::prelude::*;

verus! {
/// Apply the inclusive request bounds to the rendered timestamp and method.
pub(super) fn eligible(
    ts: u64, method: Option<&str>, since: Option<u64>, until: Option<u64>,
    requested_method: Option<&str>,
) -> (included: bool)
    ensures included == (
        (since matches Some(s) ==> s <= ts)
        && (until matches Some(u) ==> ts <= u)
        && (requested_method matches Some(m) ==> method matches Some(actual) && actual@ == m@)
    ),
{
    if let Some(s) = since {
        if ts < s { return false; }
    }
    if let Some(u) = until {
        if ts > u { return false; }
    }
    match requested_method {
        Some(m) => match method { Some(actual) => actual == m, None => false },
        None => true,
    }
}

/// A caller without firehose access may only select their own principal.
pub(super) fn filter<'a, P: ?Sized>(subscriber: &'a P, requested: Option<&'a P>, firehose: bool)
    -> (scope: Option<&'a P>)
    ensures scope == if firehose { requested } else { Some(subscriber) },
{
    if firehose { requested } else { Some(subscriber) }
}

/// An unrestricted scope admits every candidate. A principal filter requires
/// the rendered record itself to name the selected principal.
pub(super) fn append<R, F: Fn(&R) -> Option<&str>>(
    page: &mut Vec<R>, record: R, filter: Option<&str>, owner: F,
) -> (added: bool)
    requires filter.is_some() ==> owner.requires((&record,)),
    ensures
        filter.is_none() ==> added,
        filter matches Some(p) ==> exists |field: Option<&str>| owner.ensures((&record,), field)
            && (added <==> (field matches Some(value) && value@ == p@)),
        final(page)@ == if added { old(page)@.push(record) } else { old(page)@ },
{
    if let Some(p) = filter {
        let projected = owner(&record);
        assert(owner.ensures((&record,), projected));
        match projected {
            Some(value) if value == p => {},
            _ => return false,
        }
    }
    page.push(record);
    true
}
}
