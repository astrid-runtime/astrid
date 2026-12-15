//! Relate successive storage pages to one retained audit key sequence.
use vstd::prelude::*;
use vstd::string::StringSliceAdditionalSpecFns;

verus! {

/// At each nonempty page, the exact cursor separates the consumed suffix
/// from the remaining prefix. A bounded page can consume only that prefix.
proof fn retained_key_is_visited_at_its_page(
    keys:Seq<String>,position:int,remaining:int,cursor:&str,limit:nat,
)
    requires
        super::descending_index(keys),
        0 <= position < remaining < keys.len(),limit>0,
        cursor.spec_bytes() == vstd::utf8::encode_utf8(keys[remaining]@),
    ensures ({
        let page = crate::kv_page::page(keys,Some(cursor),limit);
        let next_remaining = remaining-page.len();
        (position >= next_remaining ==> page[remaining-1-position] == keys[position])
        && (position < next_remaining ==> 0 <= position < next_remaining < remaining
            && keys.take(next_remaining)[position] == keys[position])
    }),
{
    super::continued_index_page_preserves_every_selected_key(keys,remaining,cursor,limit);
    let page = crate::kv_page::page(keys,Some(cursor),limit);
    let next_remaining = remaining-page.len();
    if position >= next_remaining {
        assert(0 <= remaining-1-position < page.len());
        assert(page[remaining-1-position] == keys[position]);
    } else {
        assert(keys.take(next_remaining)[position] == keys[position]);
    }
}

/// Complete traversal of the supplied snapshot is the concatenation of
/// its pages. A positive budget guarantees that each recursive step makes
/// progress. Every retained key has an exact position in this traversal.
spec fn traversal_pages(keys:Seq<String>,limit:nat) -> Seq<String>
    decreases keys.len(),
{
    if keys.len() == 0 || limit == 0 {
        Seq::empty()
    } else {
        let count = if keys.len() <= limit { keys.len() } else { limit };
        crate::kv_page::page(keys,None,limit)
            + traversal_pages(keys.take(keys.len()-count),limit)
    }
}

proof fn every_retained_key_has_a_traversal_position(keys:Seq<String>,limit:nat)
    requires limit > 0,
    ensures
        traversal_pages(keys,limit).len() == keys.len(),
        forall|i:int| 0 <= i < keys.len()
            ==> #[trigger] traversal_pages(keys,limit)[i] == keys[keys.len()-1-i],
    decreases keys.len(),
{
    if keys.len() == 0 {
        return;
    }
    super::first_index_page_preserves_every_selected_key(keys,limit);
    let page = crate::kv_page::page(keys,None,limit);
    let rest = keys.take(keys.len()-page.len());
    assert(0 < page.len() <= keys.len());
    every_retained_key_has_a_traversal_position(rest,limit);
    assert(traversal_pages(keys,limit) == page + traversal_pages(rest,limit));
    assert forall|i:int| 0 <= i < keys.len()
        implies #[trigger] traversal_pages(keys,limit)[i] == keys[keys.len()-1-i] by {
        if i < page.len() {
            assert(page[i] == keys[keys.len()-1-i]);
        } else {
            let j = i-page.len();
            assert(traversal_pages(rest,limit)[j] == rest[rest.len()-1-j]);
            assert(rest[rest.len()-1-j] == keys[keys.len()-1-i]);
        }
    }
}


/// Settle all supplied pages in their original order against one legacy
/// replay set, and publish only after every page has succeeded.
fn settle_all_mixed_pages(
    pages:Vec<Vec<(u64,usize)>>,writes:&[Result<(),u8>],
    legacy_rows:&[(usize,Option<Result<(),u8>>)],
) -> (out:Result<u8,u8>)
    requires forall|p:int,i:int| 0 <= p < pages.len() && 0 <= i < pages@[p].len()
            ==> #[trigger] pages@[p]@[i].1 < writes.len(),
    ensures match super::applied_legacy_prefix(legacy_rows@,legacy_rows.len() as int) {
        Err(error) => out == Err(error),
        Ok(legacy) => out matches Ok(marker) ==> marker == b'1' &&
            forall|p:int,i:int| 0 <= p < pages.len() && 0 <= i < pages@[p].len()
                ==> writes@[(#[trigger] pages@[p]@[i]).1 as int].is_ok() || legacy.contains(pages@[p]@[i].1),
    },
{
    use vstd::std_specs::iter::IteratorSpec;
    let legacy = super::replayed_legacy_receipts(legacy_rows)?;
    let ghost settled_legacy = legacy@;
    let ghost original = pages@;
    let count = pages.len();
    let mut pending = pages.into_iter();
    let mut index = 0usize;
    assert(original.skip(0) =~= original);
    while index < count
        invariant
            index <= count,original == pages@,original.len() == count,
            pending.remaining() == original.skip(index as int),
            vstd::std_specs::hash::hash_set_inv(&legacy),legacy@ == settled_legacy,
            super::applied_legacy_prefix(legacy_rows@,legacy_rows.len() as int) == Ok(settled_legacy),
            forall|p:int,i:int| 0 <= p < original.len() && 0 <= i < original[p].len()
                ==> #[trigger] original[p]@[i].1 < writes.len(),
            forall|p:int,i:int| 0 <= p < index && 0 <= i < original[p].len()
                ==> writes@[(#[trigger] original[p]@[i]).1 as int].is_ok() || settled_legacy.contains(original[p]@[i].1),
        decreases count-index,
    {
        let Some(page) = pending.next() else {
            assert(false);
            return Err(1u8);
        };
        let ghost previous = index as int;
        assert(page == original[previous]);
        assert(pending.remaining() =~= original.skip(previous+1));
        let settled = super::settle_index_page(page,writes,&legacy);
        let _ = settled?;
        index += 1;
        assert forall|p:int,i:int| 0 <= p < index && 0 <= i < original[p].len()
            implies writes@[(#[trigger] original[p]@[i]).1 as int].is_ok() || settled_legacy.contains(original[p]@[i].1) by {
            if p == previous {
                assert(writes@[original[p]@[i].1 as int].is_ok() || settled_legacy.contains(original[p]@[i].1));
            }
        }
    }
    super::publish_rebuilt_pending_index(Ok(()))
}


/// The actual startup dispatch supplies the original session, exclusive
/// cursor and identical fixed bound for the initial and resumed reads.
fn startup_rebuild_page_address(session:u128,after:Option<&str>)
    -> (out:(u128,Option<&str>,usize))
    ensures out == (session,after,128usize),
{
    crate::audit_binding::request_rebuild_page(session,after,
        |owner:u128,cursor:Option<&str>,limit:usize| -> (request:(u128,Option<&str>,usize))
            ensures request == (owner,cursor,limit),
        { (owner,cursor,limit) })
}

/// A settled page's exact last cursor selects the next page. Only an
/// exhausted page returns no continuation.
fn next_settled_snapshot_page(
    session:u128,keys:Vec<String>,remaining:usize,previous:&str,limit:usize,
    settled:Result<Option<String>,u8>,
) -> (out:Result<Option<(u128,Vec<String>)>,u8>)
    requires
        super::descending_index(keys@),0 <= remaining < keys.len(),limit > 0,
        previous.spec_bytes() == vstd::utf8::encode_utf8(keys@[remaining as int]@),
        settled matches Ok(cursor) ==> {
            let page = crate::kv_page::page(keys@,Some(previous),limit as nat);
            cursor == if page.len() == 0 { None } else { Some(page.last()) }
        },
    ensures match settled {
        Err(error) => out == Err(error),
        Ok(None) => out == Ok(None) && remaining == 0,
        Ok(Some(_)) => out matches Ok(Some((owner,rows))) && owner == session
            && rows@ == crate::kv_page::page(keys@.take(
                remaining-crate::kv_page::page(keys@,Some(previous),limit as nat).len()
            ),None,limit as nat),
    },
{
    let cursor = settled?;
    proof { super::indexed_continuation_exhausted(keys@,remaining as int,previous,limit as nat); }
    let cursor = match &cursor {
        Some(key) => { let text:&str = key; Some(text) },
        None => None,
    };
    let ghost snapshot = keys@;
    let work = crate::audit_binding::continue_rebuild(session,cursor,
        |owner:u128,after:&str| -> (next:(u128,Vec<String>))
            requires cursor == Some(after),
            ensures next.0 == owner,
                next.1@ == crate::kv_page::page(snapshot,Some(after),limit as nat),
        { (owner,crate::kv_page::select(keys,Some(after),limit)) });
    proof {
        if let Some(after) = cursor {
            super::applied_index_page_advances_exactly(snapshot,remaining as int,previous,limit as nat,after);
        }
    }
    Ok(work)
}

/// Running the production page decoder state machine yields one receipt
/// per selected key, preserving its global offset in the supplied snapshot.
fn decode_page_at_snapshot_offset<Resolve>(
    keys:Vec<String>,session:u128,resolve:Resolve,
    Ghost(snapshot):Ghost<Seq<String>>,Ghost(limit):Ghost<nat>,Ghost(offset):Ghost<int>,
    Ghost(receipt):Ghost<spec_fn(String)->u128>,
) -> (out:Result<Vec<(String,u128)>,u8>)
    where Resolve:Copy+Fn(u128,&String)->Result<u128,u8>,
    requires
        limit>0,0 <= offset && offset+keys.len() <= snapshot.len(),
        forall|i:int| 0 <= i < keys.len()
            ==> #[trigger] keys@[i] == traversal_pages(snapshot,limit)[offset+i],
        forall|key:&String| keys@.contains(*key) ==> #[trigger] resolve.requires((session,key)),
        forall|key:&String,id:u128| #[trigger] resolve.ensures((session,key),Ok(id)) ==> id == receipt(*key),
    ensures out matches Ok(rows) ==>
        rows.len() == keys.len()
        && forall|i:int| 0 <= i < rows.len() ==> (#[trigger] rows@[i])
            == (traversal_pages(snapshot,limit)[offset+i],receipt(traversal_pages(snapshot,limit)[offset+i])),
{
    use crate::audit_binding::{SessionPage,SessionPageStep};
    proof { every_retained_key_has_a_traversal_position(snapshot,limit); }
    let ghost input = keys@;
    let mut left = keys.len();
    let mut page = SessionPage::start(keys);
    loop
        invariant
            page.linked(),page.input() == input,input == keys@,
            0 <= offset && offset+input.len() <= traversal_pages(snapshot,limit).len(),
            left <= input.len(),page.rows().len() == input.len()-left,
            forall|i:int| 0 <= i < input.len()
                ==> #[trigger] input[i] == traversal_pages(snapshot,limit)[offset+i],
            forall|i:int| 0 <= i < page.rows().len()
                ==> (#[trigger] page.rows()[i]).1 == receipt(input[i]),
            forall|key:&String| input.contains(*key) ==> #[trigger] resolve.requires((session,key)),
            forall|key:&String,id:u128| #[trigger] resolve.ensures((session,key),Ok(id)) ==> id == receipt(*key),
        decreases left,
    {
        let ghost previous = page.rows();
        let ghost index = previous.len() as int;
        match page.next() {
            SessionPageStep::Complete(rows) => return Ok(rows),
            SessionPageStep::Key(key) => {
                assert(index < input.len());
                assert(key.selected() == input[index]);
                assert(input.contains(key.selected()));
                let found = key.lookup(
                    |stored:&String| -> (result:Result<u128,u8>)
                        requires input.contains(*stored),
                        ensures result matches Ok(id) ==> id == receipt(*stored),
                    { resolve(session,stored) },
                );
                let id = found?;
                assert(id == receipt(input[index]));
                page = key.accept(id);
                left -= 1;
                assert forall|i:int| 0 <= i < page.rows().len()
                    implies (#[trigger] page.rows()[i]).1 == receipt(input[i]) by {
                    if i < index {
                        assert(page.rows()[i] == previous[i]);
                    }
                }
            },
        }
    }
}

/// A settled continuation supplies exact global row offsets. The rows in
/// this page and the next read refer to adjacent portions of one snapshot.
proof fn settled_continuation_has_exact_offsets(
    keys:Seq<String>,processed:int,cursor:&str,limit:nat,next:&str,
)
    requires super::descending_index(keys),0 < processed < keys.len(),limit > 0,
        cursor.spec_bytes() == vstd::utf8::encode_utf8(keys[keys.len()-processed]@),
        next.spec_bytes() == vstd::utf8::encode_utf8(
            crate::kv_page::page(keys,Some(cursor),limit).last()@),
    ensures ({
        let page = crate::kv_page::page(keys,Some(cursor),limit);
        let following = crate::kv_page::page(keys,Some(next),limit);
        let offset = processed+page.len();
        &&& 0 < page.len() && offset <= keys.len()
        &&& (following.len() == 0) == (offset == keys.len())
        &&& forall|i:int| 0 <= i < page.len()
            ==> #[trigger] page[i] == traversal_pages(keys,limit)[processed+i]
        &&& forall|i:int| 0 <= i < following.len()
            ==> #[trigger] following[i] == traversal_pages(keys,limit)[offset+i]
    }),
{
    let remaining = keys.len()-processed;
    every_retained_key_has_a_traversal_position(keys,limit);
    super::continued_index_page_preserves_every_selected_key(keys,remaining,cursor,limit);
    super::applied_index_page_advances_exactly(keys,remaining,cursor,limit,next);
    let page = crate::kv_page::page(keys,Some(cursor),limit);
    let following = crate::kv_page::page(keys,Some(next),limit);
    let offset = processed+page.len();
    let rest = keys.take(keys.len()-offset);
    super::first_index_page_preserves_every_selected_key(rest,limit);
    assert forall|i:int| 0 <= i < page.len()
        implies #[trigger] page[i] == traversal_pages(keys,limit)[processed+i] by {
        assert(page[i] == keys[remaining-1-i]);
    }
    assert forall|i:int| 0 <= i < following.len()
        implies #[trigger] following[i] == traversal_pages(keys,limit)[offset+i] by {
        assert(following[i] == rest[rest.len()-1-i]);
        assert(rest[rest.len()-1-i] == keys[keys.len()-1-offset-i]);
    }
}

/// Recover the exact page and row coordinates of a key in a transcript
/// whose offsets advance by the number of settled rows.
proof fn locate_settled_snapshot_row(
    keys:Seq<String>,pages:Seq<Vec<(u64,usize)>>,offsets:Seq<nat>,
    limit:nat,receipt:spec_fn(String)->usize,j:int,last:int,
) -> (where_at:(int,int))
    requires
        limit>0,0 < last < offsets.len(),offsets.len() == pages.len()+1,
        offsets[0] == 0,0 <= j < offsets[last], j < traversal_pages(keys,limit).len(),
        forall|p:int| 1 <= p < offsets.len() ==> #[trigger] offsets[p] == offsets[p-1]+pages[p-1].len(),
        forall|p:int,i:int| 0 <= p < pages.len() && 0 <= i < pages[p].len()
            ==> (#[trigger] pages[p]@[i]).1 == receipt(traversal_pages(keys,limit)[offsets[p]+i]),
    ensures
        0 <= where_at.0 < last,
        0 <= where_at.1 < pages[where_at.0].len(),
        offsets[where_at.0]+where_at.1 == j,
        pages[where_at.0]@[where_at.1].1 == receipt(traversal_pages(keys,limit)[j]),
    decreases last,
{
    assert(offsets[last] == offsets[last-1]+pages[last-1].len());
    if j < offsets[last-1] {
        assert(last > 1);
        locate_settled_snapshot_row(keys,pages,offsets,limit,receipt,j,last-1)
    } else {
        let i = j-offsets[last-1];
        assert(0 <= i < pages[last-1].len());
        assert(pages[last-1]@[i].1 == receipt(traversal_pages(keys,limit)[j]));
        (last-1,i)
    }
}

/// The supplied settled pages must represent the traversal of the same
/// ordered snapshot. Receipt IDs come from the logical key decoder.
fn publish_after_snapshot_settlement(
    pages:Vec<Vec<(u64,usize)>>,writes:&[Result<(),u8>],
    legacy_rows:&[(usize,Option<Result<(),u8>>)],
    Ghost(keys):Ghost<Seq<String>>,Ghost(limit):Ghost<nat>,
    Ghost(receipt):Ghost<spec_fn(String)->usize>,Ghost(offsets):Ghost<Seq<nat>>,
) -> (out:Result<u8,u8>)
    requires
        limit > 0,super::descending_index(keys),
        forall|p:int,i:int| 0 <= p < pages.len() && 0 <= i < pages@[p].len()
            ==> #[trigger] pages@[p]@[i].1 < writes.len(),
        offsets.len() == pages.len()+1,offsets[0] == 0,offsets[pages.len() as int] == keys.len(),
        forall|p:int| 1 <= p < offsets.len() ==> #[trigger] offsets[p] == offsets[p-1]+pages@[p-1].len(),
        forall|p:int,i:int| 0 <= p < pages.len() && 0 <= i < pages@[p].len()
            ==> (#[trigger] pages@[p]@[i]).1 == receipt(traversal_pages(keys,limit)[offsets[p]+i]),
    ensures match super::applied_legacy_prefix(legacy_rows@,legacy_rows.len() as int) {
        Err(error) => out == Err(error),
        Ok(legacy) => out matches Ok(marker) ==> marker == b'1' &&
            forall|i:int| 0 <= i < keys.len() ==> {
                let id = #[trigger] receipt(keys[i]);
                &&& id < writes.len()
                &&& writes@[id as int].is_ok() || legacy.contains(id)
            },
    },
{
    let ghost original = pages@;
    let result = settle_all_mixed_pages(pages,writes,legacy_rows);
    proof {
        if result.is_ok() {
            every_retained_key_has_a_traversal_position(keys,limit);
            let legacy = super::applied_legacy_prefix(legacy_rows@,legacy_rows.len() as int).unwrap();
            assert forall|i:int| 0 <= i < keys.len() implies {
                let id = #[trigger] receipt(keys[i]);
                &&& id < writes.len()
                &&& writes@[id as int].is_ok() || legacy.contains(id)
            } by {
                let j = keys.len()-1-i;
                assert(traversal_pages(keys,limit)[j] == keys[i]);
                let id = receipt(traversal_pages(keys,limit)[j]);
                assert(original.len() > 0);
                let (p,q) = locate_settled_snapshot_row(keys,original,offsets,limit,receipt,j,original.len() as int);
                assert(original[p]@[q].1 == id);
                assert(id < writes.len());
                assert(writes@[id as int].is_ok() || legacy.contains(id));
            }
        }
    }
    result
}

}
