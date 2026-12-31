//! Resume a sequence of stable-filtered rows under identity and legacy cursors.
use crate::audit_position::{self, Boundary};
use vstd::prelude::*;

verus! {
type Entry = (u128, u64);

spec fn seen(rows: Seq<Entry>, n: int, id: u128) -> bool {
    exists |i: int| 0 <= i < n && rows[i].0 == id
}

spec fn run(rows: Seq<Entry>, n: int) -> int
    decreases n,
{
    if n <= 0 { 0 } else if n == 1 || rows[n-2].1 != rows[n-1].1 { 1 }
    else { run(rows, n-1) + 1 }
}

proof fn run_bound(rows: Seq<Entry>, n: int)
    requires 0 <= n <= rows.len(),
    ensures 0 <= run(rows, n) <= n,
    decreases n,
{
    if n > 0 { run_bound(rows, n - 1); }
}

spec fn suffix(rows: Seq<Entry>, n: int, anchor: Option<u128>, ts: Option<u64>, offset: usize) -> Seq<Entry>
    decreases n,
{
    if n <= 0 { Seq::empty() } else {
        let before = suffix(rows, n-1, anchor, ts, offset);
        let entry = rows[n-1];
        let include = match anchor {
            Some(id) => seen(rows, n-1, id),
            None => match ts {
                Some(t) => entry.1 < t || (entry.1 == t && run(rows,n) > offset),
                None => true,
            },
        };
        if include { before.push(entry) } else { before }
    }
}

fn resume(rows: &[Entry], anchor: Option<u128>, ts: Option<u64>, offset: usize)
    -> (page: Option<Vec<Entry>>)
    ensures
        page.is_none() == (anchor matches Some(id) && !seen(rows@, rows.len() as int, id)),
        page matches Some(entries) ==> entries@ == suffix(rows@, rows.len() as int, anchor, ts, offset),
{
    let mut boundary = Boundary::new(anchor, ts, offset);
    let mut entries = Vec::new();
    let mut last = None;
    let mut count = 0;
    let mut i = 0;
    while i < rows.len()
        invariant
            i <= rows.len(),
            entries@ == suffix(rows@, i as int, anchor, ts, offset),
            count as int == run(rows@, i as int),
            last == if i == 0 { None } else { Some(rows@[i-1].1) },
            boundary == match anchor {
                Some(id) => if seen(rows@, i as int, id) { Boundary::AfterAnchor } else { Boundary::Seeking(id) },
                None => match ts { Some(t) => Boundary::Legacy(t, offset), None => Boundary::Beginning },
            },
        decreases rows.len() - i,
    {
        let row = rows[i];
        proof { run_bound(rows@, i as int); }
        count = audit_position::run_position(last, count, row.1);
        last = Some(row.1);
        if boundary.consider(row.0, row.1, count) { entries.push(row); }
        assert forall |id: u128| seen(rows@, i as int + 1, id)
            == (seen(rows@, i as int, id) || row.0 == id) by {
            if row.0 == id { assert(rows@[i as int].0 == id); }
        }
        i += 1;
    }
    if boundary.missing_anchor() { None } else { Some(entries) }
}
}
