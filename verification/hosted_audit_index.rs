//! Session-index lookup binds both the primary identifier and the session to the returned payload.
use crate::audit_binding::{Coordinates, Index};
use vstd::prelude::*;
use vstd::string::StringSliceAdditionalSpecFns;

#[path = "hosted_audit_index/checkpoint_scan.rs"]
mod checkpoint_scan;
#[path = "hosted_audit_index/traversal.rs"]
mod traversal;

verus! {
struct Record<'a> {
    entry: u128,
    session: u128,
    owner: Option<&'a str>,
    payload: &'a [u8],
}

fn coordinates(row: &Record) -> (at: Coordinates)
    ensures at.entry == row.entry, at.session == row.session,
{
    Coordinates { entry: row.entry, session: row.session }
}

fn lookup<'a>(session: u128, entry: u128, decoded: Option<Record<'a>>) -> (out: Result<Option<Record<'a>>, ()>)
    ensures out == match decoded {
        None => Ok(None),
        Some(row) if row.entry == entry && row.session == session => Ok(Some(row)),
        Some(_) => Err(()),
    },
{
    let Some(row) = decoded else { return Ok(None); };
    let stored = Index::Entry(entry).bind(row, coordinates)?;
    let selected = Index::Session(session).bind(stored, coordinates)?;
    Ok(Some(selected))
}
fn signed_row_uses_its_own_key_and_encoding(row: &(u128, u64), serialized: Result<u64, u8>)
    -> (stored: Result<(u128, u64), u8>)
    ensures stored == match serialized { Ok(value) => Ok((row.0, value)), Err(error) => Err(error) },
{
    crate::audit_binding::encode_row(row,
        |entry: &(u128,u64)| -> (key: u128) requires entry == row ensures key == entry.0 { entry.0 },
        |entry: &(u128,u64)| -> (value: Result<u64,u8>) requires entry == row
            ensures value == serialized { serialized },
    )
}

fn principal_lookup<'a>(
    session: u128, entry: u128, owner: Option<&'a str>, decoded: Option<Record<'a>>,
) -> (out: Result<Option<Record<'a>>, ()>)
    ensures out == match decoded {
        None => Ok(None),
        Some(row) if row.entry != entry || row.session != session => Err(()),
        Some(row) if crate::audit_binding::principal_matches(row.owner, owner) => Ok(Some(row)),
        Some(_) => Ok(None),
    },
{
    let Some(row) = lookup(session, entry, decoded)? else { return Ok(None); };
    Ok(crate::audit_binding::bind_selected_row(row,
        |candidate: &Record<'a>| -> (selected: bool)
            ensures selected == crate::audit_binding::principal_matches(candidate.owner, owner)
        { crate::audit_binding::same_principal(candidate.owner, owner) },
    ))
}

fn replay_retains_only_the_recorded_signed_entry(row: u128, recorded: Option<u128>)
    -> (head: Option<u128>)
    ensures head == if recorded == Some(row) { Some(row) } else { None },
{
    crate::audit_binding::replay_head(row, recorded,
        |id: u128, head: u128| -> (matches: bool) ensures matches == (id == head)
        { id == head },
        |id: u128| -> (retained: u128) ensures retained == id { id },
    )
}

fn replay_checks_id_and_hash(
    row: (u128, u128), recorded: Option<(u128, u128)>,
) -> (head: Option<(u128, u128)>)
    ensures head == if recorded == Some(row) { Some(row) } else { None },
{
    crate::audit_binding::replay_head(row, recorded,
        |entry: (u128, u128), metadata: (u128, u128)| -> (matches: bool)
            ensures matches == (entry == metadata)
        { entry == metadata },
        |entry: (u128, u128)| -> (retained: (u128, u128)) ensures retained == entry
        { entry },
    )
}

/// A completed rebuild publishes the exact marker at the fixed metadata address.
fn publish_rebuilt_pending_index(rebuilt:Result<(),u8>) -> (out:Result<u8,u8>)
    ensures out == match rebuilt { Err(error) => Err(error), Ok(()) => Ok(b'1') },
{
    crate::audit_binding::publish_pending_version(rebuilt,"audit:http_pending_meta","version",b'1',
        |namespace:&str,key:&str,version:u8| -> (written:u8)
            requires namespace@ == "audit:http_pending_meta"@, key@ == "version"@, version == b'1',
            ensures written == b'1',
        { version })
}

/// A rebuild cursor belongs to the same row whose update succeeded.
fn rebuild_audit_row(row:(u64,u128),applied:Result<(),u8>) -> (out:Result<Option<u64>,u8>)
    ensures out == match applied { Ok(()) => Ok(Some(row.0)), Err(error) => Err(error) },
{
    let (cursor,result) = crate::audit_binding::pending_rebuild_row(row,
        |entry:u128| -> (result:Result<(),u8>)
            requires entry == row.1,
            ensures result == applied,
        { applied });
    crate::audit_binding::pending_rebuild_cursor(cursor,result)
}

/// A duplicate legacy receipt never reaches the second projection update.
fn rebuild_mixed_row(row:(u64,u128), legacy_id:Option<u128>, applied:Result<(),u8>)
    -> (out:Result<Option<u64>,u8>)
    ensures out == if legacy_id == Some(row.1) { Ok(Some(row.0)) }
        else { match applied { Ok(()) => Ok(Some(row.0)), Err(error) => Err(error) } },
{
    let update = crate::audit_binding::pending_rebuild_unseen(row,
        |entry:&u128| -> (seen:bool)
            ensures seen == (legacy_id == Some(*entry)),
        { legacy_id == Some(*entry) });
    let result = match update.1 { Some(_) => applied, None => Ok(()) };
    crate::audit_binding::pending_rebuild_cursor(update.0,result)
}

/// Only a successfully applied legacy receipt can suppress the same indexed
/// receipt. A failed legacy update stops replay before the indexed row.
fn legacy_update_before_mixed_row(
    legacy:u128, legacy_result:Result<(),u8>, row:(u64,u128), indexed_result:Result<(),u8>,
) -> (out:Result<Option<u64>,u8>)
    ensures out == match legacy_result {
        Err(error) => Err(error),
        Ok(()) if legacy == row.1 => Ok(Some(row.0)),
        Ok(()) => match indexed_result { Ok(()) => Ok(Some(row.0)), Err(error) => Err(error) },
    },
{
    let applied = crate::audit_binding::after_write(legacy,legacy_result,
        |id:u128| -> (selected:u128) ensures selected == id, { id })?;
    rebuild_mixed_row(row,Some(applied),indexed_result)
}

/// A fresh index publishes its version only after clearing and replaying an
/// addressed row. Each failure is carried to startup without publication.
fn rebuild_row_before_version(
    cleared:Result<(),u8>, listed:Result<(),u8>, row:(u64,u128), applied:Result<(),u8>,
) -> (out:Result<u8,u8>)
    ensures out == match (cleared,listed,applied) {
        (Err(error),_,_) => Err(error),
        (Ok(()),Err(error),_) => Err(error),
        (Ok(()),Ok(()),Err(error)) => Err(error),
        (Ok(()),Ok(()),Ok(())) => Ok(b'1'),
    },
{
    let listed = crate::audit_binding::after_write((),cleared,
        |_:()| -> (work:Result<(),u8>) ensures work == listed, { listed })?;
    let rebuilt = match listed {
        Err(error) => Err(error),
        Ok(()) => match rebuild_audit_row(row,applied) {
            Err(error) => Err(error),
            Ok(_) => Ok(()),
        },
    };
    publish_rebuilt_pending_index(rebuilt)
}

spec fn page_update_outcome(
    page:Seq<((u64,u128),Result<(),u8>)>, initial:Option<u64>, n:int,
) -> Result<Option<u64>,u8>
    decreases n,
{
    if n <= 0 {
        Ok(initial)
    } else {
        match page_update_outcome(page,initial,n-1) {
            Err(error) => Err(error),
            Ok(_) => match page[n-1].1 {
                Ok(()) => Ok(Some(page[n-1].0.0)),
                Err(error) => Err(error),
            },
        }
    }
}

/// Each successfully consumed prefix advances to its last applied row. An
/// empty page keeps the input cursor, and the first failing update stops replay.
fn rebuild_page(
    page:&[((u64,u128),Result<(),u8>)], initial:Option<u64>,
) -> (out:Result<Option<u64>,u8>)
    ensures out == page_update_outcome(page@,initial,page.len() as int),
{
    let mut after = Ok(initial);
    let mut i = 0;
    while i < page.len()
        invariant i <= page.len(), after == page_update_outcome(page@,initial,i as int),
        decreases page.len()-i,
    {
        let (row,updated) = page[i];
        if after.is_ok() {
            after = rebuild_audit_row(row,updated);
        }
        assert(after == page_update_outcome(page@,initial,i as int + 1));
        i += 1;
    }
    after
}

/// Continuing after a nonempty page keeps the selected session and uses the
/// cursor of the last successful update. A failed page cannot start a read.
fn continue_rebuilt_page(
    session:u128, page:&[((u64,u128),Result<(),u8>)], initial:Option<u64>,
) -> (out:Result<(u128,Option<u64>),u8>)
    requires page.len()>0,
    ensures out == match page_update_outcome(page@,initial,page.len() as int) {
        Ok(cursor) => Ok((session,cursor)), Err(error) => Err(error),
    },
{
    let cursor = rebuild_page(page,initial)?;
    Ok(crate::audit_binding::pending_rebuild_read(session,cursor,
        |session:u128,cursor:Option<u64>| -> (address:(u128,Option<u64>))
            ensures address == (session,cursor),
        { (session,cursor) }))
}

spec fn descending_index(keys:Seq<String>) -> bool {
    forall|low:int, high:int| 0 <= high < low < keys.len() ==>
        #[trigger] crate::byte_order::below(
            vstd::utf8::encode_utf8(keys[low]@),vstd::utf8::encode_utf8(keys[high]@))
}

/// The exact ordered snapshot page after a processed key equals a page of
/// the unprocessed prefix. The selected key and all earlier rows are excluded.
proof fn indexed_page_after_processed_key(
    keys:Seq<String>, processed:int, cursor:&str, limit:nat,
)
    requires descending_index(keys), 0 <= processed < keys.len(),
        cursor.spec_bytes() == vstd::utf8::encode_utf8(keys[processed]@),
    ensures crate::kv_page::page(keys,Some(cursor),limit)
        == crate::kv_page::page(keys.take(processed),None,limit),
    decreases keys.len(),
{
    use crate::kv_page::{eligible,page};
    if limit == 0 {
        return;
    }
    let bytes = vstd::utf8::encode_utf8(keys.last()@);
    let rest = keys.drop_last();
    if processed == keys.len()-1 {
        assert(bytes == cursor.spec_bytes());
        crate::byte_order::strict_order(bytes,bytes);
        assert(!eligible(keys.last(),Some(cursor)));
        assert(rest =~= keys.take(processed));
        assert forall|i:int| 0 <= i < rest.len() implies #[trigger] eligible(rest[i],Some(cursor)) by {
            assert(rest[i] == keys[i]);
            assert(crate::byte_order::below(cursor.spec_bytes(),vstd::utf8::encode_utf8(keys[i]@)));
        }
        indexed_prefix_needs_no_cursor(rest,cursor,limit);
    } else {
        assert(crate::byte_order::below(bytes,cursor.spec_bytes()));
        crate::byte_order::strict_order(bytes,cursor.spec_bytes());
        assert(!eligible(keys.last(),Some(cursor)));
        assert(descending_index(rest)) by {
            assert forall|low:int,high:int| 0 <= high < low < rest.len() implies
                #[trigger] crate::byte_order::below(
                    vstd::utf8::encode_utf8(rest[low]@),vstd::utf8::encode_utf8(rest[high]@)) by {
                assert(rest[low] == keys[low] && rest[high] == keys[high]);
            }
        }
        assert(rest.take(processed) =~= keys.take(processed));
        indexed_page_after_processed_key(rest,processed,cursor,limit);
    }
    assert(page(keys,Some(cursor),limit) == page(rest,Some(cursor),limit));
}

proof fn indexed_prefix_needs_no_cursor(keys:Seq<String>,cursor:&str,limit:nat)
    requires forall|i:int| 0 <= i < keys.len() ==> #[trigger] crate::kv_page::eligible(keys[i],Some(cursor)),
    ensures crate::kv_page::page(keys,Some(cursor),limit) == crate::kv_page::page(keys,None,limit),
    decreases keys.len(),
{
    use crate::kv_page::{eligible,page};
    if keys.len() == 0 || limit == 0 {
        return;
    }
    assert(eligible(keys.last(),Some(cursor)));
    let rest = keys.drop_last();
    assert forall|i:int| 0 <= i < rest.len() implies #[trigger] eligible(rest[i],Some(cursor)) by {
        assert(rest[i] == keys[i]);
    }
    indexed_prefix_needs_no_cursor(rest,cursor,(limit-1) as nat);
    assert(page(keys,Some(cursor),limit) == seq![keys.last()] + page(rest,Some(cursor),(limit-1) as nat));
    assert(page(keys,None,limit) == seq![keys.last()] + page(rest,None,(limit-1) as nat));
}

/// A page without a cursor visits an exact suffix of its descending snapshot,
/// in ascending order, capped only by the requested page size.
proof fn first_index_page_preserves_every_selected_key(keys:Seq<String>,limit:nat)
    ensures
        crate::kv_page::page(keys,None,limit).len() == if keys.len() <= limit { keys.len() } else { limit },
        forall|i:int| 0 <= i < crate::kv_page::page(keys,None,limit).len()
            ==> #[trigger] crate::kv_page::page(keys,None,limit)[i] == keys[keys.len()-1-i],
    decreases keys.len(),
{
    use crate::kv_page::{eligible,page};
    if keys.len() == 0 || limit == 0 {
        return;
    }
    let rest = keys.drop_last();
    let rest_limit = (limit-1) as nat;
    first_index_page_preserves_every_selected_key(rest,rest_limit);
    assert(eligible(keys.last(),None));
    assert(page(keys,None,limit) == seq![keys.last()] + page(rest,None,rest_limit));
    assert forall|i:int| 0 <= i < page(keys,None,limit).len()
        implies #[trigger] page(keys,None,limit)[i] == keys[keys.len()-1-i] by {
        if i == 0 {
            assert(keys.last() == keys[keys.len()-1]);
        } else {
            let previous = i-1;
            assert(0 <= previous < page(rest,None,rest_limit).len());
            assert(page(rest,None,rest_limit)[previous] == rest[rest.len()-1-previous]);
            assert(rest[rest.len()-1-previous] == keys[keys.len()-1-i]);
        }
    }
}

/// After processing a key, a successful continuation visits the next entire
/// bounded prefix in traversal order with no duplicate or omitted key.
proof fn continued_index_page_preserves_every_selected_key(
    keys:Seq<String>,remaining:int,cursor:&str,limit:nat,
)
    requires descending_index(keys),0 <= remaining < keys.len(),
        cursor.spec_bytes() == vstd::utf8::encode_utf8(keys[remaining]@),
    ensures
        crate::kv_page::page(keys,Some(cursor),limit).len()
            == if remaining <= limit { remaining } else { limit as int },
        forall|i:int| 0 <= i < crate::kv_page::page(keys,Some(cursor),limit).len()
            ==> #[trigger] crate::kv_page::page(keys,Some(cursor),limit)[i] == keys[remaining-1-i],
{
    use crate::kv_page::page;
    indexed_page_after_processed_key(keys,remaining,cursor,limit);
    let rest = keys.take(remaining);
    first_index_page_preserves_every_selected_key(rest,limit);
    assert forall|i:int| 0 <= i < page(keys,Some(cursor),limit).len()
        implies #[trigger] page(keys,Some(cursor),limit)[i] == keys[remaining-1-i] by {
        assert(page(rest,None,limit)[i] == rest[remaining-1-i]);
        assert(rest[remaining-1-i] == keys[remaining-1-i]);
    }
}

/// Once the current page has been applied, its last persisted key is the
/// exclusive cursor for the next page. Its position strictly decreases the
/// number of keys left on every nonempty step.
proof fn applied_index_page_advances_exactly(
    keys:Seq<String>,remaining:int,cursor:&str,limit:nat,next:&str,
)
    requires
        descending_index(keys),0 < remaining < keys.len(),limit > 0,
        cursor.spec_bytes() == vstd::utf8::encode_utf8(keys[remaining]@),
        next.spec_bytes() == vstd::utf8::encode_utf8(
            crate::kv_page::page(keys,Some(cursor),limit).last()@),
    ensures ({
        let count = crate::kv_page::page(keys,Some(cursor),limit).len();
        let next_remaining = remaining-count;
        0 <= next_remaining < remaining
        && crate::kv_page::page(keys,Some(next),limit)
            == crate::kv_page::page(keys.take(next_remaining),None,limit)
        && (crate::kv_page::page(keys,Some(next),limit).len() == 0) == (next_remaining == 0)
    }),
{
    use crate::kv_page::page;
    continued_index_page_preserves_every_selected_key(keys,remaining,cursor,limit);
    let visited = page(keys,Some(cursor),limit);
    let count = visited.len();
    let next_remaining = remaining-count;
    assert(0 < count <= remaining);
    assert(visited.last() == visited[count-1]);
    assert(visited[count-1] == keys[next_remaining]);
    indexed_page_after_processed_key(keys,next_remaining,next,limit);
    indexed_continuation_exhausted(keys,next_remaining,next,limit);
}

/// Drive the production page state with indexed outcomes in the order in
/// which the async startup loop awaits its updates.
fn settle_index_page(rows:Vec<(u64,usize)>,writes:&[Result<(),u8>],legacy:&std::collections::HashSet<usize>)
    -> (out:Result<Option<u64>,u8>)
    requires vstd::std_specs::hash::hash_set_inv(legacy),
        forall|i:int| 0 <= i < rows.len() ==> #[trigger] rows@[i].1 < writes.len(),
    ensures out matches Ok(cursor) ==> {
        &&& cursor == if rows.len() == 0 { None } else { Some(rows@.last().0) }
        &&& forall|i:int| 0 <= i < rows.len() ==> writes@[(#[trigger] rows@[i]).1 as int].is_ok() || legacy@.contains(rows@[i].1)
    },
{
    use crate::audit_binding::{RebuildPage,RebuildPageStep};
    broadcast use vstd::std_specs::hash::group_hash_axioms;
    let ghost input = rows@;
    let mut left = rows.len();
    let mut page = RebuildPage::start(rows);
    loop
        invariant page.settled(), page.input() == input, input == rows@,
            page.rows_left() == left, left <= input.len(),
            vstd::std_specs::hash::hash_set_inv(legacy),
            forall|i:int| 0 <= i < input.len() ==> #[trigger] input[i].1 < writes.len(),
            forall|i:int| 0 <= i < input.len()-left
                ==> writes@[(#[trigger] input[i]).1 as int].is_ok() || legacy@.contains(input[i].1),
        decreases left,
    {
        let ghost previous_left = left;
        let ghost index = input.len()-left;
        let ghost before = page.rows_left();
        match page.next() {
            RebuildPageStep::Complete(cursor) => {
                assert(before == 0);
                assert(cursor == if input.len() == 0 { None } else { Some(input.last().0) });
                assert forall|i:int| 0 <= i < input.len() implies writes@[(#[trigger] input[i]).1 as int].is_ok() || legacy@.contains(input[i].1) by {
                    assert(i < input.len()-previous_left);
                }
                return Ok(cursor);
            },
            RebuildPageStep::Apply(row) => {
                assert(row.row() == input[index]);
                let (pending,observed) = row.apply(
                    |id:&usize| -> (seen:bool)
                        ensures seen == legacy@.contains(*id)
                    { legacy.contains(id) },
                    |id:Option<usize>| -> (write:Result<(),u8>)
                        requires id matches Some(n) ==> n < writes.len(),
                        ensures write == match id { Some(n) => writes@[n as int],None => Ok(()) },
                    {
                        match id { Some(n) => writes[n],None => Ok(()) }
                    },
                );
                assert(observed == if legacy@.contains(input[index].1) { Ok(()) } else { writes@[input[index].1 as int] });
                let acknowledged = pending.acknowledge(observed);
                assert(acknowledged.is_ok() == observed.is_ok());
                page = match acknowledged {
                    Ok(settled) => settled,
                    Err(error) => return Err(error),
                };
                assert(observed.is_ok());
                left -= 1;
                assert forall|i:int| 0 <= i < input.len()-left implies writes@[(#[trigger] input[i]).1 as int].is_ok() || legacy@.contains(input[i].1) by {
                    if i < input.len()-previous_left {
                        assert(writes@[input[i].1 as int].is_ok() || legacy@.contains(input[i].1));
                    } else {
                        assert(i == index);
                    }
                }
            },
        }
    }
}

/// One session's legacy replay and indexed page both have to settle before
/// startup can reach the version write. IDs are shared by the two indexes.
fn settle_mixed_index_before_version(
    legacy_rows:&[(usize,Option<Result<(),u8>>)],
    indexed_rows:Vec<(u64,usize)>,writes:&[Result<(),u8>],
) -> (out:Result<u8,u8>)
    requires indexed_rows.len() == writes.len(),
        forall|i:int| 0 <= i < indexed_rows.len() ==> #[trigger] indexed_rows@[i].1 == i,
    ensures match applied_legacy_prefix(legacy_rows@,legacy_rows.len() as int) {
        Err(error) => out == Err(error),
        Ok(legacy) => out matches Ok(marker) ==> marker == b'1'
            && forall|i:int| 0 <= i < writes.len() ==> #[trigger] writes@[i].is_ok() || legacy.contains(i as usize),
    },
{
    let legacy = replayed_legacy_receipts(legacy_rows)?;
    let rebuilt = settle_index_page(indexed_rows,writes,&legacy);
    proof {
        if rebuilt.is_ok() {
            assert forall|i:int| 0 <= i < writes.len() implies #[trigger] writes@[i].is_ok() || legacy@.contains(i as usize) by {
                assert(indexed_rows@[i].1 == i);
            }
        }
    }
    publish_rebuilt_pending_index(rebuilt.map(|_| ()))
}

/// A positive-size continuation reports end-of-index exactly after the
/// final key in the supplied snapshot has been processed.
proof fn indexed_continuation_exhausted(
    keys:Seq<String>, remaining:int, cursor:&str, limit:nat,
)
    requires descending_index(keys), 0 <= remaining < keys.len(), limit > 0,
        cursor.spec_bytes() == vstd::utf8::encode_utf8(keys[remaining]@),
    ensures (crate::kv_page::page(keys,Some(cursor),limit).len() == 0) == (remaining == 0),
{
    use crate::kv_page::{eligible,page};
    indexed_page_after_processed_key(keys,remaining,cursor,limit);
    let rest = keys.take(remaining);
    if remaining > 0 {
        assert(eligible(rest.last(),None));
        assert(page(rest,None,limit)
            == seq![rest.last()] + page(rest.drop_last(),None,(limit-1) as nat));
    }
}

/// With no cursor, a positive-size first page is empty exactly when the
/// supplied snapshot is empty.
proof fn indexed_first_page_exhausted(keys:Seq<String>,limit:nat)
    requires limit > 0,
    ensures (crate::kv_page::page(keys,None,limit).len() == 0) == (keys.len() == 0),
{
    use crate::kv_page::{eligible,page};
    if keys.len() > 0 {
        assert(eligible(keys.last(),None));
        assert(page(keys,None,limit)
            == seq![keys.last()] + page(keys.drop_last(),None,(limit-1) as nat));
    }
}

/// A complete physical key for the requested audit prefix reaches the logical
/// scan with its entire logical suffix, including the session prefix.
proof fn scoped_index_retains_physical_key(
    namespace:&str,prefix:&str,full_prefix:&str,key:Seq<u8>,suffix:Seq<u8>,
)
    requires
        full_prefix.spec_bytes() == namespace.spec_bytes()+prefix.spec_bytes(),
        key == namespace.spec_bytes()+suffix,
        prefix.spec_bytes().len() <= suffix.len(),
        suffix.take(prefix.spec_bytes().len() as int) == prefix.spec_bytes(),
        vstd::utf8::is_char_boundary(key,namespace.spec_bytes().len() as int),
    ensures crate::audit_binding::projected_key(
        key,namespace.spec_bytes(),full_prefix.spec_bytes()) == Some(suffix),
{
    let ns = namespace.spec_bytes();
    let requested = prefix.spec_bytes();
    assert(key.take(ns.len() as int) =~= ns);
    assert(key.skip(ns.len() as int) =~= suffix);
    assert(key.take((ns.len()+requested.len()) as int) =~= full_prefix.spec_bytes()) by {
        assert forall|i:int| 0 <= i < ns.len()+requested.len() implies
            key.take((ns.len()+requested.len()) as int)[i] == full_prefix.spec_bytes()[i] by {
            if i >= ns.len() {
                assert(suffix[i-ns.len()] == requested[i-ns.len()]);
            }
        }
    }
}

/// The native read combinators carry a selected header and its derived
/// context together to a range scan. Capture failure never reaches the reader.
fn audit_range_at_captured_header<H,C,T,Capture,Context,Scan>(
    owner:u64,capture:Capture,context:Context,scan:Scan,
) -> (out:Result<T,u8>)
    where Capture:FnOnce(u64)->Result<H,u8>,Context:FnOnce(&H)->C,
        Scan:FnOnce(C,&H)->Result<T,u8>,
    requires capture.requires((owner,)),
        forall|header:&H| #[trigger] capture.ensures((owner,),Ok(*header))
            ==> context.requires((header,)),
        forall|header:&H,selected:C| #[trigger] capture.ensures((owner,),Ok(*header))
            && #[trigger] context.ensures((header,),selected) ==> scan.requires((selected,header)),
    ensures match out {
        Ok(rows) => exists|header:&H,selected:C|
            #[trigger] capture.ensures((owner,),Ok(*header))
            && #[trigger] context.ensures((header,),selected)
            && scan.ensures((selected,header),Ok(rows)),
        Err(error) => capture.ensures((owner,),Err(error))
            || exists|header:&H,selected:C|
                #[trigger] capture.ensures((owner,),Ok(*header))
                && #[trigger] context.ensures((header,),selected)
                && scan.ensures((selected,header),Err(error)),
    },
{
    let read = |header:&H| -> (result:Result<T,u8>)
        requires capture.ensures((owner,),Ok(*header)),
        ensures exists|selected:C| #[trigger] context.ensures((header,),selected)
            && scan.ensures((selected,header),result),
    {
        crate::root_capture::with_context(header,context,scan)
    };
    crate::root_capture::with_header(owner,capture,read)
}

/// The durable read retry loop and owned-record adapter preserve the
/// captured address on both a cache hit and a terminal backing read.
fn read_captured_audit_object<S,Probe,Read>(
    owner:&u64,id:crate::ObjectId,state:S,probe:Probe,read:Read,
    Ghost(records):Ghost<Map<(u64,crate::ObjectId),crate::ObjectRecord>>,
) -> (out:Result<Option<crate::ObjectRecord>,u8>)
    where
        Probe:Fn(S,&u64,crate::ObjectId)->Result<(S,Option<std::sync::Arc<crate::ObjectRecord>>),u8>,
        Read:Fn(S,&u64,crate::ObjectId)->Result<(S,crate::read_admission::Attempt<std::sync::Arc<crate::ObjectRecord>>),u8>,
    requires forall|s:S| #[trigger] probe.requires((s,owner,id)),
        forall|s:S| #[trigger] read.requires((s,owner,id)),
        forall|before:S,after:S,row:std::sync::Arc<crate::ObjectRecord>|
            #[trigger] probe.ensures((before,owner,id),Ok((after,Some(row))))
            ==> records.get((*owner,id)) == Some(*row),
        forall|before:S,after:S,row:std::sync::Arc<crate::ObjectRecord>|
            #[trigger] read.ensures((before,owner,id),Ok((after,crate::read_admission::Attempt::Found(row))))
            ==> records.get((*owner,id)) == Some(*row),
        forall|before:S,after:S|
            #[trigger] read.ensures((before,owner,id),Ok((after,crate::read_admission::Attempt::Missing)))
            ==> !records.contains_key((*owner,id)),
    ensures match out {
        Ok(Some(owned)) => records.contains_key((*owner,id)) && owned.same_contents(&records[(*owner,id)]),
        Ok(None) => !records.contains_key((*owner,id)),
        Err(_) => true,
    },
{
    let shared = crate::read_admission::read_until_current(owner,id,state,probe,read);
    let ghost observed = shared;
    proof {
        match observed {
            Ok(Some(row)) => {
                if !records.contains_key((*owner,id)) || !row.same_contents(&records[(*owner,id)]) {
                    assert forall|before:S,after:S|
                        !#[trigger] probe.ensures((before,owner,id),Ok((after,Some(row)))) by {}
                    assert forall|before:S,after:S|
                        !#[trigger] read.ensures((before,owner,id),Ok((after,crate::read_admission::Attempt::Found(row)))) by {}
                    assert(false);
                }
            },
            Ok(None) => {
                if records.contains_key((*owner,id)) {
                    assert forall|before:S,after:S|
                        !#[trigger] read.ensures((before,owner,id),Ok((after,crate::read_admission::Attempt::Missing))) by {}
                    assert(false);
                }
            },
            Err(_) => {},
        }
    }
    crate::read_admission::owned_read(shared)
}

/// Bind a scheduled checkpoint page to its exact record in the captured
/// owner's backing view, and preserve an absent record as a scan error.
fn load_captured_audit_checkpoint<F,Load>(
    staged:&std::collections::BTreeMap<crate::ObjectId,crate::ObjectRecord>,
    owner:&u64,
    page:&crate::checkpoint_range::Page<crate::ObjectId,crate::checkpoint_totals::NodeTotals>,
    version:crate::ObjectFormatVersion,load:Load,validate:F,
    Ghost(records):Ghost<Map<(u64,crate::ObjectId),crate::ObjectRecord>>,
) -> (out:Result<crate::checkpoint_walk::Contents<crate::ObjectId,
        crate::checkpoint_totals::NodeTotals,crate::checkpoint_value::ValueSlot>,
    crate::checkpoint_record::ScheduledError<u8>>)
    where F:Fn(&[u8])->Result<(),u8>+Copy,
        Load:FnOnce(&u64,crate::ObjectId)->Result<Option<crate::ObjectRecord>,u8>,
    requires
        vstd::std_specs::btree::btree_map_inv(staged),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::checkpoint_totals::NodeTotals>(),
        staged@.dom().is_empty(),
        load.requires((owner,crate::checkpoint_page::object(*page))),
        forall|p:&u64,id:crate::ObjectId| #[trigger] load.ensures((p,id),Ok(None))
            ==> !records.contains_key((*p,id)),
        forall|p:&u64,id:crate::ObjectId,record:crate::ObjectRecord|
            #[trigger] load.ensures((p,id),Ok(Some(record)))
            ==> records.get((*p,id)) == Some(record),
        forall|key:&[u8]| #[trigger] validate.requires((key,)),
    ensures ({
        let address = (*owner,crate::checkpoint_page::object(*page));
        match out {
            Err(crate::checkpoint_record::ScheduledError::Source(error)) =>
                load.ensures((owner,address.1),Err(error))
                || (!records.contains_key(address) && error == 1u8),
            _ => records.contains_key(address)
                && crate::checkpoint_record::scheduled_result(page,&records[address],version,validate,out),
        }
    }),
{
    let result = crate::checkpoint_record::owner_page(staged,owner,page,version,load,
        |_:crate::ObjectId| -> (error:u8) ensures error == 1u8 { 1u8 },validate);
    let ghost id = crate::checkpoint_page::object(*page);
    proof {
        if let Err(crate::checkpoint_record::ScheduledError::Source(error)) = result {
            if !load.ensures((owner,id),Err(error)) {
                assert(load.ensures((owner,id),Ok(None)));
                assert(!records.contains_key((*owner,id)));
            }
        } else {
            let record = choose|r:crate::ObjectRecord| #[trigger] load.ensures((owner,id),Ok(Some(r)))
                && crate::checkpoint_record::scheduled_result(page,&r,version,validate,result);
            assert(records.get((*owner,id)) == Some(record));
        }
    }
    result
}

/// Drive the scheduled page decoder through the actual durable retry and
/// owned-read functions, preserving the source record's canonical fields.
fn decode_durable_audit_checkpoint<S,Probe,Read,F>(
    staged:&std::collections::BTreeMap<crate::ObjectId,crate::ObjectRecord>,
    owner:&u64,
    page:&crate::checkpoint_range::Page<crate::ObjectId,crate::checkpoint_totals::NodeTotals>,
    id:crate::ObjectId,state:S,probe:Probe,read:Read,version:crate::ObjectFormatVersion,validate:F,
    Ghost(records):Ghost<Map<(u64,crate::ObjectId),crate::ObjectRecord>>,
) -> (out:Result<crate::checkpoint_walk::Contents<crate::ObjectId,
        crate::checkpoint_totals::NodeTotals,crate::checkpoint_value::ValueSlot>,
    crate::checkpoint_record::ScheduledError<u8>>)
    where
        Probe:Fn(S,&u64,crate::ObjectId)->Result<(S,Option<std::sync::Arc<crate::ObjectRecord>>),u8>,
        Read:Fn(S,&u64,crate::ObjectId)->Result<(S,crate::read_admission::Attempt<std::sync::Arc<crate::ObjectRecord>>),u8>,
        F:Fn(&[u8])->Result<(),u8>+Copy,
    requires
        vstd::std_specs::btree::btree_map_inv(staged),staged@.dom().is_empty(),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::checkpoint_totals::NodeTotals>(),
        forall|key:&[u8]| #[trigger] validate.requires((key,)),
        id == crate::checkpoint_page::object(*page),
        ({
            &&& forall|s:S| #[trigger] probe.requires((s,owner,id))
            &&& forall|s:S| #[trigger] read.requires((s,owner,id))
            &&& forall|before:S,after:S,row:std::sync::Arc<crate::ObjectRecord>|
                #[trigger] probe.ensures((before,owner,id),Ok((after,Some(row))))
                ==> records.get((*owner,id)) == Some(*row)
            &&& forall|before:S,after:S,row:std::sync::Arc<crate::ObjectRecord>|
                #[trigger] read.ensures((before,owner,id),Ok((after,crate::read_admission::Attempt::Found(row))))
                ==> records.get((*owner,id)) == Some(*row)
            &&& forall|before:S,after:S|
                #[trigger] read.ensures((before,owner,id),Ok((after,crate::read_admission::Attempt::Missing)))
                ==> !records.contains_key((*owner,id))
        }),
    ensures ({
        let address = (*owner,crate::checkpoint_page::object(*page));
        out matches Ok(_) ==> exists|owned:crate::ObjectRecord|
            #[trigger] crate::checkpoint_record::scheduled_result(page,&owned,version,validate,out)
            && records.contains_key(address) && owned.same_contents(&records[address])
    }),
{
    let fetch = |p:&u64,key:crate::ObjectId| -> (result:Result<Option<crate::ObjectRecord>,u8>)
        requires p == owner, key == id,
        ensures match result {
            Ok(Some(owned)) => records.contains_key((*p,key)) && owned.same_contents(&records[(*p,key)]),
            Ok(None) => !records.contains_key((*p,key)),
            Err(_) => true,
        },
    {
        assert forall|s:S| #[trigger] probe.requires((s,p,key)) by {
            assert(probe.requires((s,owner,id)));
        }
        assert forall|s:S| #[trigger] read.requires((s,p,key)) by {
            assert(read.requires((s,owner,id)));
        }
        read_captured_audit_object(p,key,state,probe,read,Ghost(records))
    };
    let out = crate::checkpoint_record::owner_page(staged,owner,page,version,fetch,
        |_:crate::ObjectId| -> (error:u8) ensures error == 1u8 { 1u8 },validate);
    proof {
        if out.is_ok() {
            let owned = choose|r:crate::ObjectRecord| #[trigger] fetch.ensures((owner,id),Ok(Some(r)))
                && crate::checkpoint_record::scheduled_result(page,&r,version,validate,out);
            assert(records.contains_key((*owner,id)));
            assert(owned.same_contents(&records[(*owner,id)]));
        }
    }
    out
}

/// Carry a retained checkpoint or overlay key through the exact range
/// selection, overlay merge, text collection and audit scope projection.
fn scan_retained_audit_index_key<I,T,V,Read,Decode>(
    checkpoint:Option<I>,read:Read,overlay:Option<&std::sync::Arc<crate::traversal::Node>>,
    scope:&[u8],namespace:&str,prefix:&str,full_prefix:&str,
    Ghost(logical):Ghost<Seq<u8>>,
    Ghost(present):Ghost<spec_fn(crate::checkpoint_range::Page<I,T>)->bool>,
    decode:Decode,
) -> (out:Result<Vec<String>,u8>)
    where Read:Fn(crate::checkpoint_range::Page<I,T>)->Result<crate::checkpoint_walk::Contents<I,T,V>,u8>,
        Decode:Copy+Fn(&[u8])->Result<String,u8>,
    requires
        crate::hosted_checkpoint_walk::readable(read),
        crate::traversal::ordered(crate::traversal::deref_option(overlay)),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),
        vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        scope.len() < usize::MAX,
        forall|tail:&[u8]| #[trigger] decode.requires((tail,)),
        full_prefix.spec_bytes() == namespace.spec_bytes()+prefix.spec_bytes(),
        prefix.spec_bytes().len() <= logical.len(),
        logical.take(prefix.spec_bytes().len() as int) == prefix.spec_bytes(),
        vstd::utf8::is_char_boundary(namespace.spec_bytes()+logical,namespace.spec_bytes().len() as int),
        ({
            let address = scope@+seq![0u8]+(namespace.spec_bytes()+logical);
            let start = scope@+seq![0u8]+full_prefix.spec_bytes();
            match crate::traversal::lookup_spec(crate::traversal::deref_option(overlay),address) {
                Some(value) => value.is_some(),
                None => checkpoint matches Some(id)
                    && present(crate::checkpoint_range::Page::Root(id))
                    && forall|end:Seq<u8>| #[trigger] crate::encoding::exact_interval(start,end)
                        ==> crate::hosted_checkpoint_walk::image(read,present,address,start,end),
            }
        }),
    ensures out matches Ok(rows) ==> rows@.map_values(|k:String| vstd::utf8::encode_utf8(k@)).contains(logical),
{
    let (start,end,_) = crate::encoding::projection_range(scope,full_prefix.as_bytes());
    let ghost address = scope@+seq![0u8]+(namespace.spec_bytes()+logical);
    let ghost root = crate::traversal::deref_option(overlay);
    let mut keys = crate::hosted_checkpoint_walk::scan_interval(checkpoint,&start,&end,read)?;
    proof {
        assert(crate::encoding::matches_prefix(address,start@)) by {
            assert forall|i:int| 0 <= i < start.len() implies address[i] == #[trigger] start@[i] by {
                let base = scope.len()+1+namespace.spec_bytes().len();
                if i >= base {
                    assert(logical[i-base] == prefix.spec_bytes()[i-base]);
                }
            }
        }
        assert(crate::encoding::range_contains(start@,end@,address));
        if crate::traversal::lookup_spec(root,address).is_none() {
            assert(crate::hosted_checkpoint_walk::image(read,present,address,start@,end@));
            assert(keys.deep_view().get(address) == Some(true));
        }
    }
    crate::hosted_overlay_range::apply_snapshot(overlay,&start,&end,&mut keys);
    assert(keys.deep_view().get(address) == Some(true));
    collect_visible_audit_index_key(&keys,scope,namespace,prefix,full_prefix,Ghost(logical),decode)
}

/// Compose the hosted KV text collector with the audit scope projection.
/// A visible physical entry in the supplied range map reaches the caller
/// as the complete logical audit index key.
fn collect_visible_audit_index_key<Decode>(
    keys:&std::collections::BTreeMap<Vec<u8>,bool>,storage_scope:&[u8],
    namespace:&str,prefix:&str,full_prefix:&str,Ghost(logical):Ghost<Seq<u8>>,
    decode:Decode,
) -> (out:Result<Vec<String>,u8>)
    where Decode:Copy+Fn(&[u8])->Result<String,u8>,
    requires
        vstd::std_specs::btree::btree_map_inv(keys),
        vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        vstd::std_specs::btree::btree_map_wf(keys),
        vstd::std_specs::btree::key_obeys_cmp_spec::<Vec<u8>>(),
        storage_scope.len() < usize::MAX,
        forall|tail:&[u8]| #[trigger] decode.requires((tail,)),
        full_prefix.spec_bytes() == namespace.spec_bytes()+prefix.spec_bytes(),
        prefix.spec_bytes().len() <= logical.len(),
        logical.take(prefix.spec_bytes().len() as int) == prefix.spec_bytes(),
        vstd::utf8::is_char_boundary(namespace.spec_bytes()+logical,namespace.spec_bytes().len() as int),
        keys.deep_view().get(storage_scope@+seq![0u8]+(namespace.spec_bytes()+logical)) == Some(true),
    ensures out matches Ok(rows) ==> rows@.map_values(|k:String| vstd::utf8::encode_utf8(k@)).contains(logical),
{
    use vstd::std_specs::btree::increasing_seq;
    let strip = storage_scope.len().saturating_add(1);
    let physical = crate::key_projection::collect_text(keys,strip,decode,
        || -> (error:u8) ensures error == 1u8 { 1u8 })?;
    let ghost scoped_key = namespace.spec_bytes()+logical;
    let ghost address = storage_scope@+seq![0u8]+scoped_key;
    proof {
        crate::hosted_key_projection::visible(keys,address);
        let key = choose|key:Vec<u8>| #[trigger] keys@.get(key) == Some(true) && key@ == address;
        let seen = choose|seen:Seq<Vec<u8>>|
            seen.no_duplicates() && increasing_seq(seen) && seen.len() == physical.len()
            && (forall|k:Vec<u8>| #[trigger] seen.contains(k) == (keys@.get(k) == Some(true)))
            && (forall|i:int| 0 <= i < seen.len() ==> {
                let k = #[trigger] seen[i];
                strip <= k.len() && vstd::utf8::encode_utf8(physical@[i]@) == k@.skip(strip as int)
            });
        assert(seen.contains(key));
        let at = seen.index_of(key);
        assert(seen[at] == key);
        assert(address.skip(strip as int) =~= scoped_key);
        assert(vstd::utf8::encode_utf8(physical@[at]@) == scoped_key);
        scoped_index_retains_physical_key(namespace,prefix,full_prefix,scoped_key,logical);
        let render = crate::audit_binding::system_page_render(namespace,full_prefix);
        assert(render(physical@[at]) == Some(logical));
        filter_map_contains_at(physical@,render,at,logical);
    }
    Ok(crate::audit_binding::project_system_page(physical,namespace,full_prefix))
}

/// A matching persisted key in the backend response has its complete
/// logical suffix in the actual checked projection of that response.
fn project_index_snapshot(
    keys:Vec<String>,namespace:&str,prefix:&str,full_prefix:&str,position:usize,Ghost(suffix):Ghost<Seq<u8>>,
) -> (out:Vec<String>)
    requires
        position < keys.len(),
        full_prefix.spec_bytes() == namespace.spec_bytes()+prefix.spec_bytes(),
        vstd::utf8::encode_utf8(keys@[position as int]@) == namespace.spec_bytes()+suffix,
        prefix.spec_bytes().len() <= suffix.len(),
        suffix.take(prefix.spec_bytes().len() as int) == prefix.spec_bytes(),
        vstd::utf8::is_char_boundary(
            vstd::utf8::encode_utf8(keys@[position as int]@),namespace.spec_bytes().len() as int),
    ensures out@.map_values(|k:String| vstd::utf8::encode_utf8(k@)).contains(suffix),
{
    let ghost selected = keys@[position as int];
    let ghost source = keys@;
    let ghost render = crate::audit_binding::system_page_render(namespace,full_prefix);
    proof {
        scoped_index_retains_physical_key(namespace,prefix,full_prefix,
            vstd::utf8::encode_utf8(selected@),suffix);
        assert(render(selected) == Some(suffix));
        filter_map_contains_at(source,render,position as int,suffix);
    }
    crate::audit_binding::project_system_page(keys,namespace,full_prefix)
}

proof fn filter_map_contains_at<A,B>(
    input:Seq<A>,render:spec_fn(A)->Option<B>,index:int,value:B,
)
    requires 0 <= index < input.len(),render(input[index]) == Some(value),
    ensures input.filter_map(render).contains(value),
    decreases input.len(),
{
    let n = (input.len()-1) as int;
    let before = input.take(n);
    input.lemma_filter_map_take_succ(render,n);
    assert(input.take(n+1) =~= input);
    if index == n {
        let mapped = before.filter_map(render);
        let appended = mapped + seq![value];
        assert(appended[mapped.len() as int] == value);
        assert(appended.contains(value));
    } else {
        assert(before[index] == input[index]);
        filter_map_contains_at(before,render,index,value);
        match render(input[n]) {
            Some(last) => {
                let at = before.filter_map(render).index_of(value);
                assert((before.filter_map(render) + seq![last])[at] == value);
            },
            None => {},
        }
    }
}

/// Full census reads project the exact requested namespace, retaining only
/// original backend keys with that prefix and keeping their order.
fn capture_census_source(index:usize, keys:Vec<String>) -> (out:Vec<String>)
    requires index < 3,
    ensures out@.map_values(|key:String| vstd::utf8::encode_utf8(key@))
        == keys@.filter_map(|key:String| crate::audit_binding::projected_key(
            vstd::utf8::encode_utf8(key@),
            vstd::utf8::encode_utf8(crate::audit_binding::SESSION_CENSUS_NAMESPACES[index as int]@ + seq![':']),
            vstd::utf8::encode_utf8(crate::audit_binding::SESSION_CENSUS_NAMESPACES[index as int]@ + seq![':']))),
{
    let namespace = crate::audit_binding::session_census_namespace(index);
    let empty = "";
    proof { reveal_strlit(""); }
    assert(empty@ =~= Seq::<char>::empty());
    let prefix = crate::audit_binding::system_key(namespace,empty);
    assert(prefix@ =~= namespace@ + seq![':'] + empty@);
    assert(prefix@ =~= namespace@ + seq![':']);
    crate::audit_binding::project_system_page(keys,&prefix,&prefix)
}

/// Preserve the complete ordered ID array decoded from the observed legacy
/// row. Absence is empty and either read or decode failure prevents replay.
fn decode_legacy_census_rows(
    raw:Result<Option<Vec<u8>>,u8>, expected:Vec<u8>, decoded:Result<Vec<u128>,u8>,
) -> (out:Result<Vec<u128>,u8>)
    requires raw matches Ok(Some(bytes)) ==> bytes == expected,
    ensures out matches Ok(ids) ==> match raw {
        Ok(Some(_)) => decoded == Ok(ids),
        Ok(None) => ids.len() == 0,
        Err(_) => false,
    },
        out matches Err(error) ==> match raw {
            Err(observed) => error == observed,
            Ok(Some(_)) => decoded == Err(error),
            Ok(None) => false,
        },
{
    let map = |error:u8| -> (mapped:u8) ensures mapped == error, { error };
    let decode = |bytes:&Vec<u8>| -> (out:Result<Vec<u128>,u8>)
        requires *bytes == expected,
        ensures out == decoded,
    { decoded };
    match crate::audit_binding::decode_intent_read(raw,map,decode)? {
        Some(ids) => Ok(ids),
        None => Ok(Vec::new()),
    }
}

/// Legacy replay applies only the record bound to the requested session and
/// receipt. Its missing-row compatibility path advances without an update.
fn apply_addressed_legacy_row<'a>(
    session:u128, entry:u128, decoded:Option<Record<'a>>,
) -> (out:Result<Option<Record<'a>>,()>)
    ensures out == match decoded {
        None => Ok(None),
        Some(row) if row.entry == entry && row.session == session => Ok(Some(row)),
        Some(_) => Err(()),
    },
{
    crate::audit_binding::apply_legacy_pending_row(lookup(session,entry,decoded),
        |row:Record<'a>| -> (selected:Record<'a>) ensures selected == row, { row })
}

spec fn applied_legacy_prefix(rows:Seq<(usize,Option<Result<(),u8>>)>, n:int)
    -> Result<Set<usize>,u8>
    decreases n,
{
    if n <= 0 {
        Ok(Set::empty())
    } else {
        match applied_legacy_prefix(rows,n-1) {
            Err(error) => Err(error),
            Ok(seen) => {
                let (id,updated) = rows[n-1];
                if seen.contains(id) {
                    Ok(seen)
                } else {
                    match updated {
                        None => Ok(seen),
                        Some(Ok(())) => Ok(seen.insert(id)),
                        Some(Err(error)) => Err(error),
                    }
                }
            },
        }
    }
}

/// The replay set is precisely the successful present receipts in the
/// observed prefix. Absent receipts and duplicate visits add nothing.
fn replayed_legacy_receipts(rows:&[(usize,Option<Result<(),u8>>)])
    -> (out:Result<std::collections::HashSet<usize>,u8>)
    ensures match out {
        Ok(seen) => vstd::std_specs::hash::hash_set_inv(&seen)
            && applied_legacy_prefix(rows@,rows.len() as int) == Ok(seen@),
        Err(error) => applied_legacy_prefix(rows@,rows.len() as int) == Err(error),
    },
{
    broadcast use vstd::std_specs::hash::group_hash_axioms;
    let mut replayed = std::collections::HashSet::new();
    let mut i = 0usize;
    while i < rows.len()
        invariant i <= rows.len(), vstd::std_specs::hash::hash_set_inv(&replayed),
            applied_legacy_prefix(rows@,i as int) == Ok(replayed@),
        decreases rows.len()-i,
    {
        let (id,updated) = rows[i];
        let ghost before = replayed@;
        if !replayed.contains(&id) {
            if let Some(result) = updated {
                if let Err(error) = crate::audit_binding::record_legacy_pending_update(&mut replayed,id,result) {
                    assert(applied_legacy_prefix(rows@,i as int+1) == Err(error));
                    proof { legacy_failure_persists(rows@,i as int+1,rows.len() as int,error); }
                    return Err(error);
                }
            }
        }
        assert(applied_legacy_prefix(rows@,i as int+1) == Ok(replayed@));
        i = i.saturating_add(1);
    }
    Ok(replayed)
}

proof fn legacy_failure_persists(
    rows:Seq<(usize,Option<Result<(),u8>>)>, first:int, end:int,error:u8,
)
    requires 0 < first <= end <= rows.len(), applied_legacy_prefix(rows,first) == Err(error),
    ensures applied_legacy_prefix(rows,end) == Err(error),
    decreases end-first,
{
    if first < end {
        legacy_failure_persists(rows,first,end-1,error);
    }
}

/// The legacy index reads the exact requested session key in the legacy
/// namespace and forwards the read without substituting its result.
fn legacy_census_read<'a>(key:&'a str, observed:Result<Option<Vec<u8>>,u8>)
    -> (out:Result<Option<Vec<u8>>,u8>)
    ensures out == observed,
{
    crate::audit_binding::intent_address("audit:session_index",key,
        |namespace:&str, session:&str| -> (read:Result<Option<Vec<u8>>,u8>)
            requires namespace == "audit:session_index", session == key,
            ensures read == observed,
        { observed })
}

/// Startup retains every verified receipt in the page and refuses a bad receipt.
fn verified_pending_receipts(entries:Vec<u64>,bad:u64) -> (out:Result<Vec<u64>,u8>)
    ensures out matches Ok(page) ==> page == entries && !entries@.contains(bad),
        out matches Err(error) ==> error == 7u8 && entries@.contains(bad),
{
    let check = |row:&u64| -> (out:Result<(),u8>)
        ensures out == if *row == bad { Err(7u8) } else { Ok(()) },
    { if *row == bad { Err(7u8) } else { Ok(()) } };
    let out = crate::audit_binding::validate_pending_page(entries,check);
    proof {
        if out.is_ok() && entries@.contains(bad) {
            let i = choose|i:int| 0 <= i < entries.len() && entries@[i] == bad;
            assert(check.ensures((&entries@[i],),Ok(())));
        }
        if let Err(error) = &out {
            let i = choose|i:int| 0 <= i < entries.len()
                && #[trigger] check.ensures((&entries@[i],),Err(*error));
            assert(entries@[i] == bad);
            assert(entries@.contains(entries@[i]));
        }
    }
    out
}

/// A pending index row must retain the exact addressed receipt and request kind.
fn pending_index_receipt<'a>(id:u128,row:Record<'a>,pending:bool)
    -> (out:Option<Record<'a>>)
    ensures out == if row.entry == id && pending { Some(row) } else { None },
{
    let Ok(bound) = Index::Entry(id).bind(row,coordinates) else { return None; };
    crate::audit_binding::bind_selected_row(bound,
        |entry:&Record<'a>| -> (out:bool)
            requires *entry == row,
            ensures out == pending,
        { pending })
}

/// Retirement consumes the exact response link and the matching request row.
fn retire_completed_request(
    target:u128,request:Option<u128>,sequence:u64,reply_sequence:u64,
    same_chain:bool,same_run:bool,same_uid:bool,same_actor:bool,
) -> (out:Option<u128>)
    ensures out == if request == Some(target) && sequence == reply_sequence
        && same_chain && same_run && same_uid && same_actor { Some(target) } else { None },
{
    let request_ref = request.as_ref();
    crate::audit_binding::pending_retirement(target,request_ref,
        |id:&u128| -> (out:u128) ensures out == *id, { *id },
        |id:&u128| -> (out:bool)
            ensures out == (*id == target && sequence == reply_sequence
                && same_chain && same_run && same_uid && same_actor),
        {
            same_chain && crate::http_recovery_binding::linked(
                *id,Some(target),sequence,reply_sequence,same_run,same_uid,same_actor)
        })
}

/// A canonical index key selects one identity across the lookup and receipt check.
fn decoded_pending_receipt(key:&[u8], requested:[u8;16], row:[u8;16], pending:bool)
    -> (out:Option<[u8;16]>)
    requires astrid_core::uuid_text::spells(requested@,key@),
    ensures out == if requested == row && pending { Some(row) } else { None },
{
    let decoded = crate::audit_binding::PendingKey::decode(key,
        |text:&[u8]| -> (legacy:Result<[u8;16],()>)
            ensures legacy == Err(()),
        { Err(()) });
    assert(decoded.is_ok());
    let address = decoded.unwrap();
    let lookup = address.lookup_id();
    assert(lookup == requested);
    address.retain(row,
        |entry:&[u8;16]| -> (id:[u8;16])
            ensures id == *entry,
        { *entry },
        |entry:&[u8;16]| -> (accepted:bool)
            ensures accepted == pending,
        { pending })
}

/// Pending deletion preserves its operation and key through system scoping.
fn scoped_pending_delete(key:&str) -> (out:(&'static str,String,bool))
    ensures out.0 == "system:control:audit",
        out.1@ == "audit:http_pending"@ + seq![':'] + key@, !out.2,
{
    crate::audit_binding::system_batch_item("audit:http_pending",key,false,
        |scope:&str,encoded:String,set:bool| -> (out:(&'static str,String,bool))
            requires scope == "system:control:audit",
            ensures out.0 == scope, out.1 == encoded, out.2 == set,
        { ("system:control:audit",encoded,set) })
}

/// Both vectors reach validation in full before the translated batch can be submitted.
fn translated_audit_batch(conditions:&[u64],mutations:&[u64],valid:bool)
    -> (out:Result<(Vec<u64>,Vec<u64>),u8>)
    ensures if valid {
        out matches Ok(batch) && batch.0@ == conditions@ && batch.1@ == mutations@
    } else { out == Err(1u8) },
{
    let preserve = |item:&u64| -> (value:u64) ensures value == *item, { *item };
    let physical_conditions = crate::audit_binding::translate_batch_items(conditions,preserve);
    let physical_mutations = crate::audit_binding::translate_batch_items(mutations,preserve);
    assert(physical_conditions@ =~= conditions@) by {
        assert forall|i:int| 0 <= i < conditions.len() implies physical_conditions@[i] == conditions@[i] by {
            assert(preserve.ensures((&conditions@[i],),physical_conditions@[i]));
        }
    }
    assert(physical_mutations@ =~= mutations@) by {
        assert forall|i:int| 0 <= i < mutations.len() implies physical_mutations@[i] == mutations@[i] by {
            assert(preserve.ensures((&mutations@[i],),physical_mutations@[i]));
        }
    }
    let validated = if valid { Ok((physical_conditions,physical_mutations)) } else { Err(1u8) };
    crate::audit_binding::after_commit(validated,
        |batch:(Vec<u64>,Vec<u64>)| -> (submitted:(Vec<u64>,Vec<u64>)) ensures submitted == batch, { batch })
}

/// A successful index row carries the original cursor and the receipt fetched
/// using the decoded ID and selected session.
fn load_addressed_sequence_receipt<'a>(
    key:String, session:u128, decoded:Result<u128,()>, stored:Option<Record<'a>>,
) -> (out:Result<(String,Record<'a>),()>)
    ensures match decoded {
        Err(error) => out == Err(error),
        Ok(id) => match stored {
            Some(row) if row.entry == id && row.session == session => out == Ok((key,row)),
            _ => out == Err(()),
        },
    },
{
    let (cursor,found) = crate::audit_binding::load_session_index_row(key,decoded,
        |id:u128| -> (found:Result<Option<Record<'a>>,()>)
            ensures found == match stored {
                None => Ok(None),
                Some(row) if row.entry == id && row.session == session => Ok(Some(row)),
                Some(_) => Err(()),
            },
        { lookup(session,id,stored) })?;
    Ok((cursor,found?.ok_or(())?))
}

/// The session continuation selects the physical audit prefix at the same
/// bounded page and exclusive cursor as the logical sequence-index request.
fn session_sequence_page_bounds(session:&str, after:Option<&str>, limit:usize)
    -> (out:((String,Option<String>),usize))
    ensures out.0.0@ == "audit:session_entries"@ + seq![':'] + session@ + seq![':'],
        out.1 == limit,
        match after {
            None => out.0.1.is_none(),
            Some(cursor) => out.0.1 matches Some(encoded)
                && encoded@ == "audit:session_entries"@ + seq![':'] + cursor@,
        },
{
    crate::audit_binding::read_session_index_page(session,after,limit,
        |namespace:&'static str,prefix:String,cursor:Option<&str>,bound:usize|
            -> (address:((String,Option<String>),usize))
            requires namespace@ == "audit:session_entries"@, prefix@ == session@ + seq![':'],
                cursor == after, bound == limit,
            ensures address.0.0@ == namespace@ + seq![':'] + prefix@,
                address.1 == bound,
                match cursor {
                    None => address.0.1.is_none(),
                    Some(key) => address.0.1 matches Some(encoded)
                        && encoded@ == namespace@ + seq![':'] + key@,
                },
        { (crate::audit_binding::system_page_bounds(namespace,&prefix,cursor),bound) })
}

/// A pending audit continuation stays in the same keyspace as its first page.
fn pending_page_bounds(after:Option<&str>) -> (out:(String,Option<String>))
    ensures out.0@ == "audit:http_pending"@ + seq![':'] + ""@,
        match after {
            None => out.1.is_none(),
            Some(cursor) => out.1 matches Some(encoded) && encoded@ == ("audit:http_pending"@ + seq![':']) + cursor@,
        },
{
    crate::audit_binding::system_page_bounds("audit:http_pending","",after)
}

}
