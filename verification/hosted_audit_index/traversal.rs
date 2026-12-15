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

}
