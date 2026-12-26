//! Recognize complete storage acknowledgements before publishing signed IDs.
use vstd::prelude::*;

verus! {

pub(super) fn complete(acknowledgements: &[bool], expected: usize) -> (committed: bool)
    ensures committed == (acknowledgements@.len() == expected
        && forall|i: int| 0 <= i < acknowledgements@.len() ==> #[trigger] acknowledgements@[i]),
{
    if acknowledgements.len() != expected {
        return false;
    }
    let mut index = 0;
    while index < acknowledgements.len()
        invariant
            index <= acknowledgements@.len(),
            expected == acknowledgements@.len(),
            forall|i: int| 0 <= i < index ==> #[trigger] acknowledgements@[i],
        decreases acknowledgements@.len() - index,
    {
        if !acknowledgements[index] {
            return false;
        }
        index = index.saturating_add(1);
    }
    true
}

/// Number of records that fit a fixed overhead and per-record operation cost.
#[allow(clippy::arithmetic_side_effects, reason = "the verified overhead and divisor bounds prevent overflow")]
pub(crate) const fn bounded_audit_records(
    maximum:usize, overhead:usize, per_record:usize, entry_limit:usize,
) -> (records:usize)
    requires maximum >= overhead, per_record > 0,
    ensures records <= entry_limit,
        records as int * per_record as int + overhead as int <= maximum as int,
        records < entry_limit ==>
            (records as int + 1) * per_record as int + overhead as int > maximum as int,
{
    let available = maximum - overhead;
    let budget = available / per_record;
    proof {
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(available as int,per_record as int);
        vstd::arithmetic::div_mod::lemma_mod_bound(available as int,per_record as int);
        let q = budget as int;
        let d = per_record as int;
        let rem = available as int % d;
        assert(available as int == d*q + rem);
        assert(q*d == d*q) by(nonlinear_arith);
        assert(q*d <= available as int);
        assert((q+1)*d == q*d+d) by(nonlinear_arith);
        assert((q+1)*d > available as int);
    }
    if budget < entry_limit {
        budget
    } else {
        proof {
            let limit = entry_limit as int;
            let q = budget as int;
            let d = per_record as int;
            assert(limit*d <= q*d) by(nonlinear_arith)
                requires limit <= q, d > 0;
        }
        entry_limit
    }
}

/// Select the atomic path only when the batch fits and the backend supports it.
pub(crate) fn use_atomic_batch<Supports:FnOnce()->bool>(
    count:usize, limit:usize, supports:Supports,
) -> (atomic:bool)
    requires count <= limit ==> supports.requires(()),
    ensures if count <= limit { supports.ensures((),atomic) } else { !atomic },
{
    count <= limit && supports()
}

/// Start the next append using the entry and head at the result prefix length.
pub(crate) fn next_fallback_append<Entry:Copy,Head:Copy,R,Append:FnOnce(Entry,Head)->R>(
    entries:&[(Entry,Head)], completed:usize, append:Append,
) -> (out:Option<R>)
    requires completed < entries@.len() ==> append.requires((entries@[completed as int].0,entries@[completed as int].1)),
    ensures if completed < entries@.len() {
        out matches Some(pending) &&
            append.ensures((entries@[completed as int].0,entries@[completed as int].1),pending)
    } else { out.is_none() },
{
    if completed >= entries.len() { return None; }
    let (entry,head) = entries[completed];
    Some(append(entry,head))
}

/// Project the single atomic mutation result onto every submitted entry.
pub(crate) fn atomic_acknowledgements(count:usize, applied:bool) -> (out:Vec<bool>)
    ensures out@.len() == count,
        forall|i:int| 0 <= i < count ==> #[trigger] out@[i] == applied,
{
    let mut out = Vec::with_capacity(count);
    while out.len() < count
        invariant out@.len() <= count,
            forall|i:int| 0 <= i < out@.len() ==> #[trigger] out@[i] == applied,
        decreases count - out@.len(),
    {
        out.push(applied);
    }
    out
}

/// A storage error cannot yield any successful audit acknowledgement.
pub(crate) fn acknowledge_atomic_store<R,E,Applied:FnOnce(R)->bool>(
    count:usize,result:Result<R,E>,applied:Applied,
) -> (out:Result<Vec<bool>,E>)
    requires result matches Ok(receipt) ==> applied.requires((receipt,)),
    ensures match result {
        Err(error) => out == Err(error),
        Ok(receipt) => out matches Ok(acks) && acks.len() == count
            && exists|observed:bool| #[trigger] applied.ensures((receipt,),observed)
                && forall|i:int| 0 <= i < count ==> (#[trigger] acks@[i]) == observed,
    },
{
    Ok(atomic_acknowledgements(count,applied(result?)))
}

/// Return one receipt per signed entry, in the original submission order.
pub(super) fn receipts<Entry, Id, Error, Project: Fn(Entry) -> Id>(
    entries: Vec<Entry>, project: Project,
) -> (out: Vec<Result<Id, Error>>)
    requires forall|i: int| 0 <= i < entries@.len() ==> project.requires((entries@[i],)),
    ensures out@.len() == entries@.len(),
        forall|i: int| 0 <= i < out@.len() ==> ((#[trigger] out@[i]) matches Ok(id)
            && project.ensures((entries@[i],), id)),
{
    let ghost original = entries@;
    let mut out = Vec::with_capacity(entries.len());
    for entry in iter: entries
        invariant iter.seq() == original,
            out@.len() == iter.index(),
            forall|i: int| 0 <= i < original.len() ==> project.requires((original[i],)),
            forall|i: int| 0 <= i < out@.len() ==> ((#[trigger] out@[i]) matches Ok(id)
                && project.ensures((original[i],), id)),
    {
        out.push(Ok(project(entry)));
    }
    out
}

}
