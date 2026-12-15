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



/// The supplied settled pages must represent the traversal of the same
/// ordered snapshot. Receipt IDs come from the logical key decoder.
fn publish_after_snapshot_settlement(
    pages:Vec<Vec<(u64,usize)>>,writes:&[Result<(),u8>],
    legacy_rows:&[(usize,Option<Result<(),u8>>)],
    Ghost(keys):Ghost<Seq<String>>,Ghost(limit):Ghost<nat>,
    Ghost(receipt):Ghost<spec_fn(String)->usize>,
) -> (out:Result<u8,u8>)
    requires
        limit > 0,super::descending_index(keys),
        forall|p:int,i:int| 0 <= p < pages.len() && 0 <= i < pages@[p].len()
            ==> #[trigger] pages@[p]@[i].1 < writes.len(),
        forall|j:int| 0 <= j < traversal_pages(keys,limit).len()
            ==> ({
                let id = #[trigger] receipt(traversal_pages(keys,limit)[j]);
                exists|p:int,i:int| 0 <= p < pages.len() && 0 <= i < pages@[p].len()
                    && (#[trigger] pages@[p]@[i]).1 == id
            }),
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
                let (p,q) = choose|p:int,q:int| 0 <= p < original.len() && 0 <= q < original[p].len()
                    && (#[trigger] original[p]@[q]).1 == id;
                assert(id < writes.len());
                assert(writes@[id as int].is_ok() || legacy.contains(id));
            }
        }
    }
    result
}

}
