//! Admit one rendered audit entry to the buffered HTTP response.
use vstd::prelude::*;

verus! {
pub(super) const DEFAULT_LIMIT: usize = 100;
pub(super) const MAX_LIMIT: usize = 1000;

/// Resolve the public page-size request before reading the audit log.
pub(super) fn limit(request: Option<usize>) -> (resolved: Result<usize, usize>)
    ensures
        resolved == match request {
            None | Some(0) => Ok(DEFAULT_LIMIT),
            Some(n) => if n <= MAX_LIMIT { Ok(n) } else { Err(n) },
        },
        resolved matches Ok(n) ==> 0 < n <= MAX_LIMIT,
{
    match request {
        None | Some(0) => Ok(DEFAULT_LIMIT),
        Some(n) if n <= MAX_LIMIT => Ok(n),
        Some(n) => Err(n),
    }
}

pub(super) fn full<R>(page: &[R], limit: usize) -> (full: bool)
    ensures full == (page.len() >= limit),
{
    page.len() >= limit
}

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
    if matches!(since, Some(s) if ts < s) { return false; }
    if matches!(until, Some(u) if ts > u) { return false; }
    match requested_method {
        Some(m) => match method { Some(actual) => actual == m, None => false },
        None => true,
    }
}

/// Preserve a rendered record exactly when its timestamp and method satisfy the query.
pub(super) fn matching<R, F: Fn(&R) -> (u64, Option<&str>)>(
    rendered: Option<R>, since: Option<u64>, until: Option<u64>, method: Option<&str>, fields: F,
) -> (out: Option<R>)
    requires rendered matches Some(row) ==> fields.requires((&row,)),
    ensures
        rendered.is_none() ==> out.is_none(),
        rendered matches Some(row) ==> exists |ts:u64, m:Option<&str>|
            fields.ensures((&row,), (ts,m)) && ({
                let selected = (since matches Some(s) ==> s <= ts) && (until matches Some(u) ==> ts <= u)
                && (method matches Some(wanted) ==> m matches Some(actual) && actual@ == wanted@);
                out == if selected { Some(row) } else { None }
            }),
{
    let row = rendered?;
    let (ts, m) = fields(&row);
    assert(fields.ensures((&row,), (ts,m)));
    if eligible(ts,m,since,until,method) { Some(row) } else { None }
}

/// Bind the initial query scope before pagination observes changing policy.
pub(super) fn bind_requested<P, E, F: FnOnce() -> Result<Option<P>, E>>(
    subscriber: P, initial_firehose: bool, parse: F,
) -> (bound: Result<Option<P>, E>)
    requires initial_firehose ==> parse.requires(()),
    ensures !initial_firehose ==> bound == Ok(Some(subscriber)),
        initial_firehose ==> parse.ensures((), bound),
{
    if initial_firehose { parse() } else { Ok(Some(subscriber)) }
}

/// A row actor or cursor scope outside the caller's own view needs firehose.
pub(super) fn requires_firehose(subscriber: &str, owner: Option<&str>) -> (required: bool)
    ensures required == !(owner matches Some(principal) && principal@ == subscriber@),
{
    match owner { Some(principal) => principal != subscriber, None => true }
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
