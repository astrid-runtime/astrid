//! Cursor position, authorization, page capacity and outgoing anchor in one scan.
//! Inputs are the rendered, stable-filtered candidates and observed scopes.
use crate::{audit_buffer::{Buffer, Coordinate}, audit_position::Boundary};
use crate::audit_visit::{self, Step};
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

type Candidate<'a> = (u128, u64, Scope<'a>, Row<'a>);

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

spec fn walk<'a>(start: Boundary, initial: Scope<'a>, limit: usize, candidates: Seq<Candidate<'a>>, n: int) -> Walk<'a>
    decreases n,
{
    if n <= 0 {
        Walk { previous_ts: None, position: 0, boundary: start, rows: Seq::empty(), anchor: None, continued: false, stopped: false, scope: initial, refused: false }
    } else { advance(walk(start, initial, limit, candidates, n-1), limit, candidates[n-1]) }
}

spec fn projection<'a>(b: Buffer<'a, Row<'a>>, stopped: bool) -> Walk<'a> {
    Walk { previous_ts: b.previous_ts, position: b.position, boundary: b.boundary, rows: b.rows@,
        anchor: b.last, continued: b.continuation, scope: b.scope, refused: false, stopped }
}

spec fn transition<'a>(b: Buffer<'a, Row<'a>>, c: Candidate<'a>, op: Step<Buffer<'a, Row<'a>>>) -> bool {
    let after = advance(projection(b, false), b.limit, c);
    match op {
        Step::Next(next) => next.limit == b.limit && projection(next,false) == after,
        Step::Stop(end) => end.limit == b.limit && projection(end,true) == after,
        Step::Refused => after.refused,
    }
}

proof fn unchanged_after_stop<'a>(start: Boundary, initial: Scope<'a>, limit: usize, rows: Seq<Candidate<'a>>, n:int, end:int)
    requires 0 <= n <= end <= rows.len(), ({
        let at = walk(start,initial,limit,rows,n); at.stopped || at.refused
    }),
    ensures walk(start,initial,limit,rows,end) == walk(start,initial,limit,rows,n),
    decreases end - n,
{
    if n < end { unchanged_after_stop(start,initial,limit,rows,n,end-1); }
}

proof fn prefix_sound<'a,F:Fn(Buffer<'a,Row<'a>>,Candidate<'a>)->Step<Buffer<'a,Row<'a>>>>(
    start: Boundary, initial: Scope<'a>, limit: usize, rows: Seq<Candidate<'a>>,
    buf: Buffer<'a,Row<'a>>, apply:F, states:Seq<Buffer<'a,Row<'a>>>, i:int,
)
    requires
        audit_visit::prefix(rows,buf,apply,states), 0 <= i < states.len(),
        buf.limit == limit, projection(buf,false) == walk(start,initial,limit,rows,0),
        forall |b:Buffer<'a,Row<'a>>, c:Candidate<'a>, op:Step<Buffer<'a,Row<'a>>>|
            #[trigger] apply.ensures((b,c),op) ==> transition(b,c,op),
    ensures states[i].limit == limit, states[i].rows.len() <= limit,
        projection(states[i],false) == walk(start,initial,limit,rows,i),
    decreases i,
{
    if i > 0 {
        prefix_sound(start,initial,limit,rows,buf,apply,states,i-1);
        assert(apply.ensures((states[i-1],rows[i-1]),Step::Next(states[i])));
    }
}

fn scan<'a>(start: Boundary, initial: Scope<'a>, limit: usize, candidates: Vec<Candidate<'a>>)
    -> (out: Option<(Vec<Row<'a>>, Option<(Coordinate, Scope<'a>)>)>)
    ensures ({
        let expected = walk(start, initial, limit, candidates@.reverse(), candidates.len() as int);
        &&& out.is_none() == (expected.refused || expected.boundary is Seeking)
        &&& (out matches Some((rows, cursor)) ==> (rows@ == expected.rows && rows.len() <= limit &&
            cursor == if rows.len() == limit && expected.continued { expected.anchor } else { None }))
    }),
{
    let buf = Buffer::new(limit, initial, start);
    let apply = |mut previous: Buffer<'a, Row<'a>>, c: Candidate<'a>| -> (s: Step<Buffer<'a, Row<'a>>>)
        ensures transition(previous,c,s),
    {
        let (id, ts, scope, row) = c;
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
        prefix_sound(start, initial, limit, rows, buf, apply, states, i);
        if i < rows.len() {
            unchanged_after_stop(start, initial, limit, rows,i+1,rows.len() as int);
        }
    }
    match result { None => None, Some(end) => end.finish() }
}
}
