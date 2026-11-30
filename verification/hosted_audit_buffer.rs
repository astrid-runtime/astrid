//! Cursor position, authorization, page capacity and outgoing anchor in one scan.
//! Inputs are the rendered, stable-filtered candidates and observed scopes.
use crate::{audit_buffer::{Buffer, Coordinate}, audit_position::Boundary};
use vstd::prelude::*;

verus! {
type Scope<'a> = Option<&'a str>;

#[derive(Clone, Copy)]
struct Row<'a> {
    actor: Scope<'a>,
    payload: &'a [u8],
}

fn actor<'a>(row: &'a Row) -> (out: Scope<'a>)
    ensures out == row.actor,
{
    row.actor
}

type Candidate<'a> = (Coordinate, Scope<'a>, Row<'a>);

struct Walk<'a> {
    boundary: Boundary,
    rows: Seq<Row<'a>>,
    anchor: Option<(Coordinate, Scope<'a>)>,
    continued: bool,
    stopped: bool,
    scope: Scope<'a>,
    refused: bool,
}

spec fn advance<'a>(previous: Walk<'a>, limit: usize, candidate: Candidate<'a>) -> Walk<'a> {
    let (at, scope, row) = candidate;
    let after = match previous.boundary {
        Boundary::Seeking(_) => false,
        Boundary::Legacy(t, n) => at.timestamp < t || (at.timestamp == t && at.offset > n),
        _ => true,
    };
    if previous.stopped || previous.refused { previous }
    else if previous.scope matches Some(p) && !(scope matches Some(c) && p@ == c@) {
        Walk { refused: true, ..previous }
    } else if !after {
        Walk { scope, boundary: match previous.boundary {
            Boundary::Seeking(id) if id == at.id => Boundary::AfterAnchor,
            other => other,
        }, ..previous }
    } else if previous.rows.len() >= limit {
        Walk { scope, stopped: true, continued: true, ..previous }
    } else if scope matches Some(p) && !(row.actor matches Some(v) && p@ == v@) {
        Walk { scope, continued: true, ..previous }
    } else {
        Walk { scope, rows: previous.rows.push(row), anchor: Some((at, scope)), ..previous }
    }
}

spec fn walk<'a>(start: Boundary, initial: Scope<'a>, limit: usize, candidates: Seq<Candidate<'a>>, n: int) -> Walk<'a>
    decreases n,
{
    if n <= 0 {
        Walk { boundary: start, rows: Seq::empty(), anchor: None, continued: false, stopped: false, scope: initial, refused: false }
    } else { advance(walk(start, initial, limit, candidates, n-1), limit, candidates[n-1]) }
}

fn scan<'a>(start: Boundary, initial: Scope<'a>, limit: usize, candidates: &[Candidate<'a>])
    -> (out: Option<(Vec<Row<'a>>, Option<(Coordinate, Scope<'a>)>)>)
    ensures ({
        let expected = walk(start, initial, limit, candidates@, candidates.len() as int);
        &&& out.is_none() == (expected.refused || expected.boundary is Seeking)
        &&& (out matches Some((rows, cursor)) ==> (rows@ == expected.rows && rows.len() <= limit &&
            cursor == if rows.len() == limit && expected.continued { expected.anchor } else { None }))
    }),
{
    let mut boundary = start;
    let mut buf = Buffer::new(limit, initial);
    let mut stopped = false;
    let mut refused = false;
    let mut i = 0;
    while i < candidates.len()
        invariant
            i <= candidates.len(), buf.limit == limit, buf.rows.len() <= limit,
            ({
                let expected = walk(start, initial, limit, candidates@, i as int);
                &&& buf.rows@ == expected.rows
                &&& buf.last == expected.anchor
                &&& buf.continuation == expected.continued
                &&& boundary == expected.boundary
                &&& refused == expected.refused
                &&& buf.scope == expected.scope
                &&& stopped == expected.stopped
            }),
        decreases candidates.len() - i,
    {
        if !stopped && !refused {
            let (at, scope, row) = candidates[i];
            match buf.consider(&mut boundary, at, row, scope, actor) {
                Err(()) => refused = true,
                Ok(done) => stopped = done,
            }
        }
        i += 1;
    }
    if refused || boundary.missing_anchor() { None } else { Some(buf.finish()) }
}
}
