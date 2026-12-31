//! Cursor position, authorization, page capacity and outgoing anchor in one scan.
//! Inputs retain non-renderable records, rendered query fields and observed scopes.
use crate::{audit_buffer::{Buffer, Coordinate}, audit_position::Boundary};
use crate::audit_visit::{self, Step};
use vstd::prelude::*;

verus! {
type Scope<'a> = Option<&'a str>;

#[derive(Clone, Copy)]
struct Row<'a> {
    actor: Scope<'a>,
    method: Scope<'a>,
    payload: &'a [u8],
}

fn actor<'a>(row: &'a Row) -> (out: Scope<'a>)
    ensures out == row.actor,
{
    row.actor
}

type Candidate<'a> = (u128, u64, Scope<'a>, Row<'a>);

type Record<'a> = Option<Candidate<'a>>;

#[derive(Clone, Copy)]
struct Query<'a> {
    since: Option<u64>,
    until: Option<u64>,
    method: Scope<'a>,
}

fn fields<'a>(record: &'a Candidate) -> (out: (u64, Scope<'a>))
    ensures out == (record.1, record.3.method),
{
    (record.1, record.3.method)
}

struct Walk<'a> {
    previous_ts: Option<u64>,
    position: usize,
    boundary: Boundary,
    rows: Seq<Row<'a>>,
    anchor: Option<(Coordinate, Scope<'a>)>,
    continued: bool,
    stopped: bool,
    scope: Scope<'a>,
    refused: bool,
}

spec fn advance<'a>(previous: Walk<'a>, limit: usize, candidate: Candidate<'a>) -> Walk<'a> {
    let (id, timestamp, scope, row) = candidate;
    let position = if previous.previous_ts != Some(timestamp) { 1usize }
        else if previous.position == usize::MAX { usize::MAX }
        else { (previous.position + 1) as usize };
    let at = Coordinate { id, timestamp, offset: position };
    let after = match previous.boundary {
        Boundary::Seeking(_) => false,
        Boundary::Legacy(t, n) => at.timestamp < t || (at.timestamp == t && at.offset > n),
        _ => true,
    };
    if previous.stopped || previous.refused { previous }
    else if previous.scope matches Some(p) && !(scope matches Some(c) && p@ == c@) {
        Walk { refused: true, ..previous }
    } else if !after {
        Walk { previous_ts: Some(timestamp), position, scope, boundary: match previous.boundary {
            Boundary::Seeking(id) if id == at.id => Boundary::AfterAnchor,
            other => other,
        }, ..previous }
    } else if previous.rows.len() >= limit {
        Walk { previous_ts: Some(timestamp), position, scope, stopped: true, continued: true, ..previous }
    } else if scope matches Some(p) && !(row.actor matches Some(v) && p@ == v@) {
        Walk { previous_ts: Some(timestamp), position, scope, continued: true, ..previous }
    } else {
        Walk { previous_ts: Some(timestamp), position, scope, rows: previous.rows.push(row), anchor: Some((at, scope)), ..previous }
    }
}

spec fn examine<'a>(previous: Walk<'a>, limit: usize, record: Record<'a>, q: Query<'a>) -> Walk<'a> {
    match record {
        Some(c) if (q.since matches Some(s) ==> s <= c.1) && (q.until matches Some(u) ==> c.1 <= u)
            && (q.method matches Some(m) ==> c.3.method matches Some(actual) && actual@ == m@)
            => advance(previous,limit,c),
        _ => previous,
    }
}

spec fn walk<'a>(start: Boundary, initial: Scope<'a>, limit: usize, q: Query<'a>, candidates: Seq<Record<'a>>, n: int) -> Walk<'a>
    decreases n,
{
    if n <= 0 {
        Walk { previous_ts: None, position: 0, boundary: start, rows: Seq::empty(), anchor: None, continued: false, stopped: false, scope: initial, refused: false }
    } else { examine(walk(start, initial, limit, q, candidates, n-1), limit, candidates[n-1], q) }
}

spec fn projection<'a>(b: Buffer<'a, Row<'a>>, stopped: bool) -> Walk<'a> {
    Walk { previous_ts: b.previous_ts, position: b.position, boundary: b.boundary, rows: b.rows@,
        anchor: b.last, continued: b.continuation, scope: b.scope, refused: false, stopped }
}

spec fn transition<'a>(b: Buffer<'a, Row<'a>>, q: Query<'a>, c: Record<'a>, op: Step<Buffer<'a, Row<'a>>>) -> bool {
    let after = examine(projection(b, false), b.limit, c, q);
    match op {
        Step::Next(next) => next.limit == b.limit && projection(next,false) == after,
        Step::Stop(end) => end.limit == b.limit && projection(end,true) == after,
        Step::Refused => after.refused,
    }
}

proof fn unchanged_after_stop<'a>(start: Boundary, initial: Scope<'a>, limit: usize, q: Query<'a>, rows: Seq<Record<'a>>, n:int, end:int)
    requires 0 <= n <= end <= rows.len(), ({
        let at = walk(start,initial,limit,q,rows,n); at.stopped || at.refused
    }),
    ensures walk(start,initial,limit,q,rows,end) == walk(start,initial,limit,q,rows,n),
    decreases end - n,
{
    if n < end { unchanged_after_stop(start,initial,limit,q,rows,n,end-1); }
}

proof fn prefix_sound<'a,F:Fn(Buffer<'a,Row<'a>>,Record<'a>)->Step<Buffer<'a,Row<'a>>>>(
    start: Boundary, initial: Scope<'a>, limit: usize, q: Query<'a>, rows: Seq<Record<'a>>,
    buf: Buffer<'a,Row<'a>>, apply:F, states:Seq<Buffer<'a,Row<'a>>>, i:int,
)
    requires
        audit_visit::prefix(rows,buf,apply,states), 0 <= i < states.len(),
        buf.limit == limit, projection(buf,false) == walk(start,initial,limit,q,rows,0),
        forall |b:Buffer<'a,Row<'a>>, c:Record<'a>, op:Step<Buffer<'a,Row<'a>>>|
            #[trigger] apply.ensures((b,c),op) ==> transition(b,q,c,op),
    ensures states[i].limit == limit, states[i].rows.len() <= limit,
        projection(states[i],false) == walk(start,initial,limit,q,rows,i),
    decreases i,
{
    if i > 0 {
        prefix_sound(start,initial,limit,q,rows,buf,apply,states,i-1);
        assert(apply.ensures((states[i-1],rows[i-1]),Step::Next(states[i])));
    }
}

fn scan<'a>(start: Boundary, initial: Scope<'a>, limit: usize, q: Query<'a>, candidates: Vec<Record<'a>>)
    -> (out: Option<(Vec<Row<'a>>, Option<(Coordinate, Scope<'a>)>)>)
    ensures ({
        let expected = walk(start, initial, limit, q, candidates@.reverse(), candidates.len() as int);
        &&& out.is_none() == (expected.refused || expected.boundary is Seeking)
        &&& (out matches Some((rows, cursor)) ==> (rows@ == expected.rows && rows.len() <= limit &&
            cursor == if rows.len() == limit && expected.continued { expected.anchor } else { None }))
    }),
{
    let buf = Buffer::new(limit, initial, start);
    let apply = |mut previous: Buffer<'a, Row<'a>>, c: Record<'a>| -> (s: Step<Buffer<'a, Row<'a>>>)
        ensures transition(previous,q,c,s),
    {
        let Some((id, ts, scope, row)) = crate::page::matching(c, q.since, q.until, q.method, fields)
            else { return Step::Next(previous); };
        match previous.consider(id, ts, row, scope, actor) {
            Err(()) => Step::Refused,
            Ok(true) => Step::Stop(previous),
            Ok(false) => Step::Next(previous),
        }
    };
    let ghost rows = candidates@.reverse();
    let result = audit_visit::newest_first(candidates, buf, apply);
    proof {
        let states = choose |states: Seq<Buffer<'a, Row<'a>>>|
            audit_visit::completed(rows, buf, apply, states, result);
        let i = states.len() - 1;
        prefix_sound(start, initial, limit, q, rows, buf, apply, states, i);
        if i < rows.len() {
            unchanged_after_stop(start, initial, limit, q, rows,i+1,rows.len() as int);
        }
    }
    match result { None => None, Some(end) => end.finish() }
}
}
