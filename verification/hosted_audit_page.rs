//! Buffered history under a sequence of observed audit scopes.
use crate::audit_page;
use vstd::prelude::*;

verus! {
#[derive(Clone, Copy)]
struct Row<'a> {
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

spec fn collected<'a>(subscriber: &'a str, requested: Option<&'a str>, observations: Seq<(bool, Row<'a>)>, n: int) -> Seq<Row<'a>>
    decreases n,
{
    if n <= 0 { Seq::empty() } else {
        let before = collected(subscriber, requested, observations, n - 1);
        let (firehose, row) = observations[n - 1];
        let filter = if firehose { requested } else { Some(subscriber) };
        if matches_filter(filter, row) { before.push(row) } else { before }
    }
}

/// After any prefix, the page contains exactly the admitted records in order.
/// A record's target and payload are retained without conferring visibility.
fn history<'a>(subscriber: &'a str, requested: Option<&'a str>, observations: &[(bool, Row<'a>)]) -> (out: Vec<Row<'a>>)
    ensures out@ == collected(subscriber, requested, observations@, observations.len() as int),
{
    let mut page = Vec::new();
    let mut i = 0;
    while i < observations.len()
        invariant i <= observations.len(), page@ == collected(subscriber, requested, observations@, i as int),
        decreases observations.len() - i,
    {
        let (firehose, row) = observations[i];
        let filter = audit_page::filter(subscriber, requested, firehose);
        let added = audit_page::append(&mut page, row, filter, actor);
        assert(added == matches_filter(filter, row));
        assert(page@ == collected(subscriber, requested, observations@, i as int + 1));
        i += 1;
    }
    page
}
}
