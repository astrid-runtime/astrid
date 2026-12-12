//! Buffered history under a sequence of observed audit scopes.
use crate::audit_page;
use vstd::prelude::*;

verus! {
#[derive(Clone, Copy)]
struct Row<'a> {
    timestamp: u64,
    method: Option<&'a str>,
    principal: Option<&'a str>,
    target: Option<&'a str>,
    payload: &'a [u8],
}

fn actor<'a>(row: &'a Row) -> (p: Option<&'a str>)
    ensures p == row.principal,
{
    row.principal
}

spec fn matches_filter(filter: Option<&str>, row: Row) -> bool {
    match filter {
        None => true,
        Some(p) => row.principal matches Some(actor) && actor@ == p@,
    }
}

#[derive(Clone, Copy)]
struct Query<'a> {
    since: Option<u64>,
    until: Option<u64>,
    method: Option<&'a str>,
}

spec fn requested_row(q: Query, row: Row) -> bool {
    (q.since matches Some(s) ==> s <= row.timestamp)
    && (q.until matches Some(u) ==> row.timestamp <= u)
    && (q.method matches Some(m) ==> row.method matches Some(actual) && m@ == actual@)
}

spec fn collected<'a>(subscriber: &'a str, requested: Option<&'a str>, q: Query<'a>, limit: usize, observations: Seq<(bool, Row<'a>)>, n: int) -> Seq<Row<'a>>
    decreases n,
{
    if n <= 0 { Seq::empty() } else {
        let before = collected(subscriber, requested, q, limit, observations, n - 1);
        let (firehose, row) = observations[n - 1];
        let filter = if firehose { requested } else { Some(subscriber) };
        if before.len() < limit && requested_row(q, row) && matches_filter(filter, row) { before.push(row) } else { before }
    }
}

/// After any prefix, the page contains exactly the admitted records in order.
/// A record's target and payload are retained without conferring visibility.
fn history<'a>(subscriber: &'a str, requested: Option<&'a str>, q: Query<'a>, limit: usize, observations: &[(bool, Row<'a>)]) -> (out: Vec<Row<'a>>)
    ensures out.len() <= limit, out@ == collected(subscriber, requested, q, limit, observations@, observations.len() as int),
{
    let mut page = Vec::new();
    let mut i = 0;
    while i < observations.len()
        invariant i <= observations.len(), page.len() <= limit, page@ == collected(subscriber, requested, q, limit, observations@, i as int),
        decreases observations.len() - i,
    {
        let (firehose, row) = observations[i];
        if !audit_page::full(&page, limit) && audit_page::eligible(row.timestamp, row.method, q.since, q.until, q.method) {
            let filter = audit_page::filter(subscriber, requested, firehose);
            let added = audit_page::append(&mut page, row, filter, actor);
            assert(added == matches_filter(filter, row));
        }
        assert(page@ == collected(subscriber, requested, q, limit, observations@, i as int + 1));
        i += 1;
    }
    page
}
/// A later grant cannot widen an already bound self-only query.
fn granted_after_self_binding<'a, E>(
    subscriber: &'a str, parse_result: Result<Option<&'a str>, E>,
) -> (out: Option<&'a str>)
    ensures out == Some(subscriber),
{
    let bound = audit_page::bind_requested(subscriber, false, || parse_result);
    match bound {
        Ok(scope) => audit_page::filter(subscriber, scope, true),
        Err(_) => None,
    }
}

/// An initial firehose decision binds the exact parsed query or its error.
fn initial_firehose_binding<'a, E>(
    subscriber: &'a str, parsed: Result<Option<&'a str>, E>,
) -> (out: Result<Option<&'a str>, E>)
    ensures out == parsed,
{
    let bound = audit_page::bind_requested(subscriber, true, || -> (result: Result<Option<&'a str>, E>)
        ensures result == parsed,
    { parsed });
    match bound {
        Ok(scope) => Ok(audit_page::filter(subscriber, scope, true)),
        Err(error) => Err(error),
    }
}

/// An out-of-range request is refused; zero and omission use the documented default.
fn requested_history<'a>(subscriber: &'a str, requested: Option<&'a str>, q: Query<'a>,
    size: Option<usize>, rows: &[(bool, Row<'a>)]) -> (out: Option<Vec<Row<'a>>>)
    ensures
        out.is_none() == (size matches Some(n) && n > audit_page::MAX_LIMIT),
        out matches Some(page) ==> page.len() <= audit_page::MAX_LIMIT && page@ ==
            collected(subscriber, requested, q, match size {
                None | Some(0) => audit_page::DEFAULT_LIMIT, Some(n) => n,
            }, rows@, rows.len() as int),
{
    match audit_page::limit(size) {
        Ok(limit) => Some(history(subscriber, requested, q, limit, rows)),
        Err(_) => None,
    }
}

/// A foreign actor or an unrestricted cursor cannot release under self authority.
fn release_scope(subscriber: &str, owner: Option<&str>, firehose: bool) -> (allowed: bool)
    ensures allowed == (firehose || (owner matches Some(principal) && principal@ == subscriber@)),
{
    !crate::audit_disclosure::requires_firehose(subscriber, owner) || firehose
}

}
