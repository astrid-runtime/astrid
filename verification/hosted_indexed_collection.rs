//! Collect authenticated indexed arena reads under their requested identities.
use crate::arena_frame as frame;
use vstd::prelude::*;

verus! {

type IndexedRow = (crate::ObjectId,frame::ArenaLocation);

/// The production indexed collector installs the authenticated bytes under their requested ID.
fn collect_indexed_frame<H,I>(table:&mut std::collections::BTreeMap<crate::ObjectId,crate::ObjectRecord>,
    span:&[u8],base:u64,row:(crate::ObjectId,frame::ArenaLocation),format:crate::indexed_frame::Format,
    hash:H,identify:I) -> (out:Result<(),crate::indexed_frame::Error>)
    where H:FnOnce([u8;8],u64,&[u8])->[u8;32], I:FnOnce(&crate::ObjectRecord)->[u8;32],
    requires vstd::std_specs::btree::btree_map_inv(old(table)),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|n:u64,p:&[u8]| #[trigger] hash.requires((format.magic,n,p)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures match out {
        Ok(()) => {
            let (id,loc) = row;
            let start = loc.offset as int - base + frame::WIDTH;
            let record = final(table)@[id];
            let body = span@.subrange(start,start+loc.payload_len);
            &&& final(table)@ == old(table)@.insert(id,record)
            &&& crate::indexed_frame::fits(span@,base,loc)
            &&& crate::verified_record::record_at(body,40,format.scheme,record)
            &&& body.subrange(8,40) == id.digest()
            &&& (exists|d:[u8;32]| #[trigger] identify.ensures((&record,),d) && d@ == id.digest())
        },
        Err(_) => final(table)@ == old(table)@,
    },
{
    let (id,loc) = row;
    let (record,body) = crate::indexed_frame::read(span,base,loc,id,format,hash,identify)?;
    let ghost payload_start = loc.offset as int - base + frame::WIDTH;
    assert(body@ == span@.subrange(payload_start,payload_start+loc.payload_len));
    crate::indexed_frame::collect_record(table,id,record);
    Ok(())
}

type IndexedTable = std::collections::BTreeMap<crate::ObjectId,crate::ObjectRecord>;

proof fn collected_trace<'a,D,A>(rows:Seq<IndexedRow>,states:Seq<IndexedTable>,decode:D,accept:A,n:int)
    where D:Fn(crate::ObjectId,frame::ArenaLocation)->Result<(crate::ObjectRecord,&'a [u8]),crate::indexed_frame::Error>,
        A:Fn(IndexedTable,crate::ObjectId,frame::ArenaLocation,crate::ObjectRecord,&'a [u8])
            ->Result<IndexedTable,crate::indexed_frame::Error>,
    requires 0 <= n <= rows.len(), rows.map(|_,row:IndexedRow| row.0).no_duplicates(),
        vstd::std_specs::btree::btree_map_inv(&states.first()),
        crate::indexed_frame::delivered(rows.take(n),states,decode,accept),
        forall|table:IndexedTable,id:crate::ObjectId,loc:frame::ArenaLocation,r:crate::ObjectRecord,p:&'a [u8],next:IndexedTable|
            #[trigger] accept.ensures((table,id,loc,r,p),Ok(next))
                ==> vstd::std_specs::btree::btree_map_inv(&next) && next@ == table@.insert(id,r),
    ensures vstd::std_specs::btree::btree_map_inv(&states.last()),
        states.last()@.dom() == states.first()@.dom().union(crate::journal_preload::selected(rows.take(n))),
        forall|id:crate::ObjectId| !crate::journal_preload::selected(rows.take(n)).contains(id)
            ==> #[trigger] states.last()@[id] == states.first()@[id],
        forall|j:int| 0 <= j < n ==> {
            let row = #[trigger] rows[j];
            states.last()@.contains_key(row.0) &&
                exists|p:&'a [u8]| #[trigger] decode.ensures((row.0,row.1),Ok((states.last()@[row.0],p)))
        },
    decreases n,
{
    if n == 0 {
        assert(states.first() == states.last());
        assert(rows.take(n) =~= Seq::empty());
        assert(crate::journal_preload::selected(rows.take(n)) =~= Set::empty());
        assert(states.first()@.dom().union(Set::empty()) =~= states.first()@.dom());
        return;
    }
    let prior = states.drop_last();
    let prefix = rows.take(n-1);
    assert forall|i:int| 0 <= i < prefix.len() implies
        crate::indexed_frame::sent(#[trigger] prefix[i],prior[i],prior[i+1],decode,accept) by {
        assert(prefix[i] == rows.take(n)[i]);
    };
    assert(crate::indexed_frame::delivered(prefix,prior,decode,accept));
    assert(prior.first() == states.first());
    collected_trace(rows,prior,decode,accept,n-1);
    crate::hosted_journal_history::split_ids(rows,n-1,n);
    assert(rows.subrange(n-1,n) =~= seq![rows[n-1]]);
    assert(rows.subrange(n-1,n).map(|_,row:IndexedRow|row.0) =~= seq![rows[n-1].0]);
    let singleton = rows.subrange(n-1,n).map(|_,row:IndexedRow|row.0);
    singleton.to_set_ensures();
    assert forall|id:crate::ObjectId| singleton.to_set().contains(id) == (id == rows[n-1].0) by {
        if singleton.contains(id) {
            let i = choose|i:int| 0 <= i < singleton.len() && singleton[i] == id;
            assert(i == 0);
        } else if id == rows[n-1].0 {
            assert(singleton[0] == id);
            assert(singleton.contains(id));
        }
    };
    assert(crate::journal_preload::selected(rows.subrange(n-1,n)) =~= set![rows[n-1].0]);
    let row = rows[n-1];
    assert(rows.take(n)[n-1] == row);
    assert(crate::indexed_frame::sent(row,prior.last(),states.last(),decode,accept));
    let (r,p) = choose|r:crate::ObjectRecord,p:&'a [u8]|
        #[trigger] decode.ensures((row.0,row.1),Ok((r,p)))
        && accept.ensures((prior.last(),row.0,row.1,r,p),Ok(states.last()));
    assert(states.last()@ == prior.last()@.insert(row.0,r));
    assert(states.last()@.dom() =~= states.first()@.dom().union(crate::journal_preload::selected(rows.take(n))));
    assert forall|id:crate::ObjectId| !crate::journal_preload::selected(rows.take(n)).contains(id)
        implies #[trigger] states.last()@[id] == states.first()@[id] by {
        assert(id != row.0);
        assert(!crate::journal_preload::selected(prefix).contains(id));
    };
    assert forall|j:int| 0 <= j < n implies {
        let earlier = #[trigger] rows[j];
        states.last()@.contains_key(earlier.0) &&
            exists|p:&'a [u8]| #[trigger] decode.ensures((earlier.0,earlier.1),Ok((states.last()@[earlier.0],p)))
    } by {
        if j < n-1 {
            assert(rows.map(|_,row:IndexedRow| row.0)[j] != rows.map(|_,row:IndexedRow| row.0)[n-1]);
            assert(states.last()@[rows[j].0] == prior.last()@[rows[j].0]);
        } else {
            assert(states.last()@[row.0] == r);
            assert(decode.ensures((row.0,row.1),Ok((r,p))));
        }
    };
}

/// Deliver every distinct indexed request in a span into the production collector.
fn collect_indexed_span<'a,H,I>(table:IndexedTable,rows:&[IndexedRow],span:&'a [u8],base:u64,
    format:crate::indexed_frame::Format,hash:H,identify:I)
    -> (out:Result<IndexedTable,crate::indexed_frame::Error>)
    where H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&crate::ObjectRecord)->[u8;32]+Copy,
    requires vstd::std_specs::btree::btree_map_inv(&table),rows@.map(|_,row:IndexedRow|row.0).no_duplicates(),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|n:u64,p:&[u8]| #[trigger] hash.requires((format.magic,n,p)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(records) ==> {
        &&& vstd::std_specs::btree::btree_map_inv(&records)
        &&& records@.dom() == table@.dom().union(crate::journal_preload::selected(rows@))
        &&& forall|id:crate::ObjectId| !crate::journal_preload::selected(rows@).contains(id)
            ==> #[trigger] records@[id] == table@[id]
        &&& forall|j:int| 0 <= j < rows.len() ==> {
            let row = #[trigger] rows@[j];
            let start = row.1.offset as int - base + frame::WIDTH;
            let body = span@.subrange(start,start+row.1.payload_len);
            &&& crate::indexed_frame::fits(span@,base,row.1)
            &&& row.1.payload_len <= usize::MAX
            &&& records@.contains_key(row.0)
            &&& crate::verified_record::tag(body,0,format.scheme)
            &&& crate::verified_record::record_at(body,40,format.scheme,records@[row.0])
            &&& body.subrange(8,40) == row.0.digest()
        }
    },
{
    let decode = |id:crate::ObjectId,loc:frame::ArenaLocation| -> (res:Result<(crate::ObjectRecord,&'a [u8]),crate::indexed_frame::Error>)
        ensures res matches Ok((r,p)) ==> {
            let start = loc.offset as int - base + frame::WIDTH;
            &&& crate::indexed_frame::fits(span@,base,loc)
            &&& p@ == span@.subrange(start,start+loc.payload_len)
            &&& p.len() == loc.payload_len
            &&& crate::verified_record::tag(p@,0,format.scheme)
            &&& crate::verified_record::record_at(p@,40,format.scheme,r)
            &&& p@.subrange(8,40) == id.digest()
        },
    {
        let (r,p) = crate::indexed_frame::read(span,base,loc,id,format,hash,identify)?;
        let ghost start = loc.offset as int - base + frame::WIDTH;
        assert(p@ == span@.subrange(start,start+loc.payload_len));
        assert(p@.subrange(8,40) == id.digest());
        Ok((r,p))
    };
    let accept = |mut t:IndexedTable,id:crate::ObjectId,_loc:frame::ArenaLocation,r:crate::ObjectRecord,_p:&'a [u8]|
        -> (res:Result<IndexedTable,crate::indexed_frame::Error>)
        requires vstd::std_specs::btree::btree_map_inv(&t),
        ensures res matches Ok(next) ==> vstd::std_specs::btree::btree_map_inv(&next) && next@ == t@.insert(id,r),
    {
        crate::indexed_frame::collect_record(&mut t,id,r);
        Ok(t)
    };
    assert forall|i:int,states:Seq<IndexedTable>,r:crate::ObjectRecord,p:&'a [u8]| 0 <= i < rows.len()
        && states.first() == table && #[trigger] crate::indexed_frame::delivered(rows@.take(i),states,decode,accept)
        && #[trigger] decode.ensures((rows@[i].0,rows@[i].1),Ok((r,p))) implies
        accept.requires((states.last(),rows@[i].0,rows@[i].1,r,p)) by {
        collected_trace(rows@,states,decode,accept,i);
    };
    let result = crate::indexed_frame::deliver(rows,table,decode,accept);
    proof {
        if let Ok(t) = &result {
            let states = choose|states:Seq<IndexedTable>| #[trigger] crate::indexed_frame::delivered(rows@,states,decode,accept)
                && states.first() == table && states.last() == *t;
            assert(rows@.take(rows.len() as int) =~= rows@);
            collected_trace(rows@,states,decode,accept,rows.len() as int);
            assert forall|j:int| 0 <= j < rows.len() implies {
                let row = #[trigger] rows@[j];
                let start = row.1.offset as int - base + frame::WIDTH;
                let body = span@.subrange(start,start+row.1.payload_len);
                &&& crate::indexed_frame::fits(span@,base,row.1)
                &&& row.1.payload_len <= usize::MAX
                &&& t@.contains_key(row.0)
                &&& crate::verified_record::tag(body,0,format.scheme)
                &&& crate::verified_record::record_at(body,40,format.scheme,t@[row.0])
                &&& body.subrange(8,40) == row.0.digest()
            } by {
                let row = rows@[j];
                let p = choose|p:&'a [u8]| #[trigger] decode.ensures((row.0,row.1),Ok((t@[row.0],p)));
            };
        }
    }
    result
}

/// Translate the span-relative payload to its absolute position on the same medium.
fn collect_physical_span<M,H,I>(table:IndexedTable,rows:&[IndexedRow],media:&M,start:u64,size:u64,
    format:crate::indexed_frame::Format,hash:H,identify:I)
    -> (out:Result<IndexedTable,crate::positional_read::SpanError<M::Error,crate::indexed_frame::Error>>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&crate::ObjectRecord)->[u8;32]+Copy,
    requires vstd::std_specs::btree::btree_map_inv(&table),rows@.map(|_,row:IndexedRow|row.0).no_duplicates(),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|n:u64,p:&[u8]| #[trigger] hash.requires((format.magic,n,p)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(records) ==> {
        &&& vstd::std_specs::btree::btree_map_inv(&records)
        &&& records@.dom() == table@.dom().union(crate::journal_preload::selected(rows@))
        &&& forall|id:crate::ObjectId| !crate::journal_preload::selected(rows@).contains(id)
            ==> #[trigger] records@[id] == table@[id]
        &&& forall|i:int| 0 <= i < rows.len() ==> {
            let row = #[trigger] rows@[i];
            &&& records@.contains_key(row.0)
            &&& crate::hosted_journal_history::media_record(media.image(),row,format.scheme,records@[row.0])
        }
    },
{
    let consume = |span:&[u8],base:u64| -> (result:Result<IndexedTable,crate::indexed_frame::Error>)
        requires base == start, crate::positional_read::interval(media,start,size,span),
        ensures result matches Ok(records) ==> {
            &&& vstd::std_specs::btree::btree_map_inv(&records)
            &&& records@.dom() == table@.dom().union(crate::journal_preload::selected(rows@))
            &&& forall|id:crate::ObjectId| !crate::journal_preload::selected(rows@).contains(id)
                ==> #[trigger] records@[id] == table@[id]
            &&& forall|i:int| 0 <= i < rows.len() ==> {
                let row = #[trigger] rows@[i];
                &&& records@.contains_key(row.0)
                &&& crate::hosted_journal_history::media_record(media.image(),row,format.scheme,records@[row.0])
            }
        },
    {
        let records = collect_indexed_span(table,rows,span,base,format,hash,identify)?;
        assert forall|i:int| 0 <= i < rows.len() implies {
            let row = #[trigger] rows@[i];
            &&& records@.contains_key(row.0)
            &&& crate::hosted_journal_history::media_record(media.image(),row,format.scheme,records@[row.0])
        } by {
            let row = rows@[i];
            let relative = row.1.offset as int - base + frame::WIDTH;
            let physical = row.1.offset as int + frame::WIDTH;
            assert(crate::indexed_frame::fits(span@,base,row.1));
            assert(size >= frame::WIDTH);
            assert(span@.subrange(relative,relative+row.1.payload_len)
                =~= media.image().subrange(physical,physical+row.1.payload_len));
            crate::hosted_journal_history::certify_media_record(media.image(),row,format.scheme,records@[row.0]);
        };
        Ok(records)
    };
    let out = crate::positional_read::with_span(media,start,size,consume);
    proof {
        if let Ok(records) = &out {
            let span = choose|span:&[u8]| crate::positional_read::interval(media,start,size,span)
                && #[trigger] consume.ensures((span,start),Ok(*records));
        }
    }
    out
}

spec fn preserves_physical_rows(image:Seq<u8>,rows:Seq<IndexedRow>,scheme:crate::root_wire::Scheme,
    table:IndexedTable) -> bool
{
    forall|i:int| 0 <= i < rows.len() ==> {
        let row = #[trigger] rows[i];
        table@.contains_key(row.0) &&
            crate::hosted_journal_history::media_record(image,row,scheme,table@[row.0])
    }
}

proof fn collected_dispatch<E,V:Fn(IndexedTable,&[IndexedRow],u64,u64)->Result<IndexedTable,E>>(
    rows:Seq<IndexedRow>,n:int,initial:IndexedTable,table:IndexedTable,limit:u64,visit:V,
    image:Seq<u8>,scheme:crate::root_wire::Scheme)
    requires 0 <= n <= rows.len(), rows.map(|_,row:IndexedRow|row.0).no_duplicates(),
        vstd::std_specs::btree::btree_map_inv(&initial), initial@.dom() == Set::<crate::ObjectId>::empty(),
        crate::indexed_frame::dispatched(rows,n,initial,table,limit,visit),
        forall|prior:IndexedTable,part:&[IndexedRow],base:u64,size:u64,next:IndexedTable|
            #[trigger] visit.ensures((prior,part,base,size),Ok(next)) ==> {
                &&& vstd::std_specs::btree::btree_map_inv(&next)
                &&& next@.dom() == prior@.dom().union(crate::journal_preload::selected(part@))
                &&& forall|id:crate::ObjectId| prior@.contains_key(id)
                    && !crate::journal_preload::selected(part@).contains(id) ==> #[trigger] next@[id] == prior@[id]
                &&& preserves_physical_rows(image,part@,scheme,next)
            },
    ensures vstd::std_specs::btree::btree_map_inv(&table),
        table@.dom() == crate::journal_preload::selected(rows.take(n)),
        preserves_physical_rows(image,rows.take(n),scheme,table),
    decreases n,
{
    if n == 0 {
        assert(rows.take(n) =~= Seq::empty());
        assert(crate::journal_preload::selected(rows.take(n)) =~= Set::empty());
        return;
    }
    let (lo,prior,part,size) = choose|lo:int,prior:IndexedTable,part:&[IndexedRow],size:u64|
        crate::indexed_frame::batch(rows,lo,n,limit) && part@ == rows.subrange(lo,n)
        && size as int == crate::indexed_frame::frame_end(rows[n-1].1)-rows[lo].1.offset
        && #[trigger] visit.ensures((prior,part,rows[lo].1.offset,size),Ok(table))
        && crate::indexed_frame::dispatched(rows,lo,initial,prior,limit,visit);
    collected_dispatch(rows,lo,initial,prior,limit,visit,image,scheme);
    crate::hosted_journal_history::split_ids(rows,lo,n);
    assert forall|i:int| 0 <= i < n implies {
        let row = #[trigger] rows.take(n)[i];
        table@.contains_key(row.0) &&
            crate::hosted_journal_history::media_record(image,row,scheme,table@[row.0])
    } by {
        let row = rows[i];
        assert(row == rows.take(n)[i]);
        if i < lo {
            assert(row == rows.take(lo)[i]);
            let keys = rows.take(lo).map(|_,r:IndexedRow|r.0);
            assert(keys[i] == row.0);
            assert(keys.contains(row.0));
            keys.to_set_ensures();
            assert(crate::journal_preload::selected(rows.take(lo)).contains(row.0));
            assert(!crate::journal_preload::selected(part@).contains(row.0));
            assert(table@[row.0] == prior@[row.0]);
        } else {
            assert(part@[i-lo] == row);
        }
    };
}

/// Collect the complete sorted request across all positional spans.
fn collect_physical_batch<M,H,I>(requested:&[IndexedRow],media:&M,target:u64,
    format:crate::indexed_frame::Format,hash:H,identify:I)
    -> (out:Result<IndexedTable,crate::indexed_frame::DispatchError<crate::positional_read::SpanError<M::Error,crate::indexed_frame::Error>>>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&crate::ObjectRecord)->[u8;32]+Copy,
    requires requested@.map(|_,row:IndexedRow|row.0).no_duplicates(),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|n:u64,p:&[u8]| #[trigger] hash.requires((format.magic,n,p)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(table) ==> vstd::std_specs::btree::btree_map_inv(&table)
        && table@.dom() == crate::journal_preload::selected(requested@)
        && preserves_physical_rows(media.image(),requested@,format.scheme,table),
{
    let ordered = crate::indexed_frame::ordered(requested);
    proof { crate::hosted_journal_history::permute_frontier(requested@,ordered@); }
    let initial = IndexedTable::new();
    assert(initial@.dom() =~= Set::<crate::ObjectId>::empty());
    let visit = |prior:IndexedTable,part:&[IndexedRow],base:u64,n:u64|
        -> (result:Result<IndexedTable,crate::positional_read::SpanError<M::Error,crate::indexed_frame::Error>>)
        requires vstd::std_specs::btree::btree_map_inv(&prior), part@.map(|_,row:IndexedRow|row.0).no_duplicates(),
        ensures result matches Ok(next) ==> {
            &&& vstd::std_specs::btree::btree_map_inv(&next)
            &&& next@.dom() == prior@.dom().union(crate::journal_preload::selected(part@))
            &&& forall|id:crate::ObjectId| prior@.contains_key(id)
                && !crate::journal_preload::selected(part@).contains(id) ==> #[trigger] next@[id] == prior@[id]
            &&& preserves_physical_rows(media.image(),part@,format.scheme,next)
        },
    { collect_physical_span(prior,part,media,base,n,format,hash,identify) };
    assert forall|lo:int,hi:int,t:IndexedTable,p:&[IndexedRow],n:u64|
        #[trigger] crate::indexed_frame::batch(ordered@,lo,hi,format.limit)
        && #[trigger] crate::indexed_frame::dispatched(ordered@,lo,initial,t,format.limit,visit)
        && p@ == ordered@.subrange(lo,hi)
        && n as int == crate::indexed_frame::frame_end(ordered@[hi-1].1)-ordered@[lo].1.offset
        implies #[trigger] visit.requires((t,p,ordered@[lo].1.offset,n)) by {
        collected_dispatch(ordered@,lo,initial,t,format.limit,visit,media.image(),format.scheme);
        crate::hosted_journal_history::split_ids(ordered@,lo,hi);
    };
    let out = crate::indexed_frame::dispatch(&ordered,target,format.limit,initial,visit);
    proof {
        if let Ok(table) = &out {
            collected_dispatch(ordered@,ordered.len() as int,initial,*table,format.limit,visit,media.image(),format.scheme);
            assert(ordered@.take(ordered.len() as int) =~= ordered@);
            requested@.to_multiset_ensures();
            ordered@.to_multiset_ensures();
            assert forall|i:int| 0 <= i < requested.len() implies {
                let row = #[trigger] requested@[i];
                table@.contains_key(row.0) &&
                    crate::hosted_journal_history::media_record(media.image(),row,format.scheme,table@[row.0])
            } by {
                let row = requested@[i];
                assert(requested@.contains(row));
                assert(requested@.to_multiset().count(row) > 0);
                assert(ordered@.to_multiset().count(row) > 0);
                assert(ordered@.contains(row));
                let j = choose|j:int| 0 <= j < ordered.len() && #[trigger] ordered@[j] == row;
            };
        }
    }
    out
}

/// A captured pending key never collides with an indexed key or another pending row.
proof fn merged_capture(base:Map<crate::ObjectId,crate::ObjectRecord>,
    pending:Seq<(crate::ObjectId,crate::ObjectRecord)>,n:int)
    requires 0 <= n <= pending.len(), pending.map(|_,r:(crate::ObjectId,crate::ObjectRecord)|r.0).no_duplicates(),
        base.dom().disjoint(pending.map(|_,r:(crate::ObjectId,crate::ObjectRecord)|r.0).to_set()),
    ensures
        forall|id:crate::ObjectId| #[trigger] base.contains_key(id) ==>
            crate::batch_slots::overlay(base,pending.take(n)).contains_key(id)
            && crate::batch_slots::overlay(base,pending.take(n))[id] == base[id],
        forall|i:int| 0 <= i < n ==> {
            let row = #[trigger] pending[i];
            let out = crate::batch_slots::overlay(base,pending.take(n));
            out.contains_key(row.0) && out[row.0] == row.1
        },
        forall|id:crate::ObjectId| #[trigger] crate::batch_slots::overlay(base,pending.take(n)).contains_key(id)
            ==> base.contains_key(id) || exists|i:int| 0 <= i < n && #[trigger] pending[i].0 == id,
    decreases n,
{
    if n == 0 {
        assert(pending.take(n) =~= Seq::empty());
        return;
    }
    merged_capture(base,pending,n-1);
    let key = pending[n-1].0;
    let ids = pending.map(|_,r:(crate::ObjectId,crate::ObjectRecord)|r.0);
    ids.to_set_ensures();
    assert(ids[n-1] == key);
    assert(ids.contains(key));
    assert(ids.to_set().contains(key));
    assert(!base.contains_key(key));
    assert(pending.take(n).drop_last() =~= pending.take(n-1));
    assert(pending.take(n).last() == pending[n-1]);
    assert forall|i:int| 0 <= i < n implies {
        let row = #[trigger] pending[i];
        let out = crate::batch_slots::overlay(base,pending.take(n));
        out.contains_key(row.0) && out[row.0] == row.1
    } by {
        if i < n-1 { assert(ids[i] != ids[n-1]); }
    };
    assert forall|id:crate::ObjectId| #[trigger] crate::batch_slots::overlay(base,pending.take(n)).contains_key(id)
        implies base.contains_key(id) || exists|i:int| 0 <= i < n && #[trigger] pending[i].0 == id by {
        if id == key {
            assert(pending[n-1].0 == id);
            assert(exists|i:int| 0 <= i < n && #[trigger] pending[i].0 == id);
        } else {
            assert(crate::batch_slots::overlay(base,pending.take(n-1)).contains_key(id));
            if !base.contains_key(id) {
                let i = choose|i:int| 0 <= i < n-1 && #[trigger] pending[i].0 == id;
                assert(exists|j:int| 0 <= j < n && #[trigger] pending[j].0 == id);
            }
        }
    };
}

/// Compose the production pending-first capture with the physical collection and overlay.
fn collect_projection_misses<M,H,I,P,X>(
    missing:&std::collections::BTreeMap<crate::ObjectId,Vec<usize>>,pending:P,index:X,
    media:&M,target:u64,format:crate::indexed_frame::Format,hash:H,identify:I)
    -> (out:Option<IndexedTable>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&crate::ObjectRecord)->[u8;32]+Copy,
        P:Fn(crate::ObjectId)->Option<crate::ObjectRecord>, X:Fn(crate::ObjectId)->Option<frame::ArenaLocation>,
    requires vstd::std_specs::btree::btree_map_inv(missing),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|id:crate::ObjectId| #[trigger] pending.requires((id,)),
        forall|id:crate::ObjectId| #[trigger] index.requires((id,)),
        forall|n:u64,p:&[u8]| #[trigger] hash.requires((format.magic,n,p)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Some(table) ==> {
        &&& vstd::std_specs::btree::btree_map_inv(&table)
        &&& forall|id:crate::ObjectId| #[trigger] table@.contains_key(id) ==> {
            &&& missing@.contains_key(id)
            &&& (pending.ensures((id,),Some(table@[id])) || (pending.ensures((id,),None)
                && exists|loc:frame::ArenaLocation| #[trigger] index.ensures((id,),Some(loc))
                    && crate::hosted_journal_history::media_record(media.image(),(id,loc),format.scheme,table@[id])))
        }
        &&& forall|id:crate::ObjectId| #[trigger] missing@.contains_key(id) && !table@.contains_key(id)
            ==> pending.ensures((id,),None) && index.ensures((id,),None)
    },
{
    let captured = crate::batch_slots::capture_misses(missing,pending,index);
    let Ok(mut table) = collect_physical_batch(&captured.locations,media,target,format,hash,identify)
        else { return None; };
    let ghost original = table;
    let ghost records = captured.pending@;
    let ghost locations = captured.locations@;
    proof { merged_capture(original@,records,records.len() as int); }
    crate::batch_slots::merge_pending(&mut table,captured.pending,Ghost(records));
    assert(records.take(records.len() as int) =~= records);
    assert forall|id:crate::ObjectId| #[trigger] table@.contains_key(id) implies {
        &&& missing@.contains_key(id)
        &&& (pending.ensures((id,),Some(table@[id])) || (pending.ensures((id,),None)
            && exists|loc:frame::ArenaLocation| #[trigger] index.ensures((id,),Some(loc))
                && crate::hosted_journal_history::media_record(media.image(),(id,loc),format.scheme,table@[id])))
    } by {
        if original@.contains_key(id) {
            let keys = locations.map(|_,row:IndexedRow|row.0);
            keys.to_set_ensures();
            assert(keys.contains(id));
            let i = choose|i:int| 0 <= i < locations.len() && #[trigger] locations[i].0 == id;
            let row = locations[i];
            assert(crate::hosted_journal_history::media_record(media.image(),row,format.scheme,original@[id]));
            assert(table@[id] == original@[id]);
        } else {
            let i = choose|i:int| 0 <= i < records.len() && #[trigger] records[i].0 == id;
            assert(table@[id] == records[i].1);
        }
    };
    assert forall|id:crate::ObjectId| #[trigger] missing@.contains_key(id) && !table@.contains_key(id)
        implies pending.ensures((id,),None) && index.ensures((id,),None) by {
        assert(crate::batch_slots::captured_key(id,records,locations,pending,index));
        if exists|r:crate::ObjectRecord| #[trigger] records.contains((id,r)) && pending.ensures((id,),Some(r)) {
            let r = choose|r:crate::ObjectRecord| #[trigger] records.contains((id,r)) && pending.ensures((id,),Some(r));
            let i = choose|i:int| 0 <= i < records.len() && #[trigger] records[i] == (id,r);
            assert(table@.contains_key(id));
        } else if !index.ensures((id,),None) {
            let loc = choose|loc:frame::ArenaLocation| #[trigger] locations.contains((id,loc)) && index.ensures((id,),Some(loc));
            let i = choose|i:int| 0 <= i < locations.len() && #[trigger] locations[i] == (id,loc);
            assert(preserves_physical_rows(media.image(),locations,format.scheme,original));
            assert(original@.contains_key(id));
            assert(table@.contains_key(id));
        }
    };
    Some(table)
}

/// Publish the exact collected table into the original slots after generation confirmation.
fn publish_projection_misses<P,F>(input:crate::batch_slots::Batch<crate::ObjectRecord>,
    owner:&P,ids:&[crate::ObjectId],loaded:Vec<(crate::ObjectId,crate::ObjectRecord)>,
    generations:(u64,u64,u64),insert:F,
    Ghost(witness):Ghost<(Map<crate::ObjectId,crate::ObjectRecord>,
        spec_fn(crate::ObjectId,std::sync::Arc<crate::ObjectRecord>)->bool)>)
    -> (out:Option<Vec<Option<std::sync::Arc<crate::ObjectRecord>>>>)
    where F:Fn(&P,crate::ObjectId,crate::ObjectRecord)->std::sync::Arc<crate::ObjectRecord>,
    requires
        vstd::std_specs::btree::btree_map_inv(&input.missing),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        crate::batch_slots::indexed(input.missing@,ids@), input.records.len() == ids.len(),
        crate::transaction_records::represents(witness.0,loaded@),
        forall|i:int| 0 <= i < ids.len() ==> (#[trigger] input.records@[i]).is_none()
            == crate::batch_slots::waiting(input.missing@,ids@[i],i),
        forall|id:crate::ObjectId,r:crate::ObjectRecord| #[trigger] insert.requires((owner,id,r)),
        forall|i:int| 0 <= i < ids.len() && (#[trigger] input.records@[i]).is_some()
            ==> (witness.1)(ids@[i],input.records@[i].unwrap()),
        forall|id:crate::ObjectId,r:crate::ObjectRecord,c:std::sync::Arc<crate::ObjectRecord>|
            #[trigger] insert.ensures((owner,id,r),c) && witness.0.contains_key(id) && r == witness.0[id]
                ==> (witness.1)(id,c),
    ensures out.is_some() == (generations.0 == generations.1 && generations.1 == generations.2),
        out matches Some(rows) ==> {
            &&& rows.len() == ids.len()
            &&& forall|i:int| 0 <= i < ids.len() && (#[trigger] rows@[i]).is_some()
                ==> (witness.1)(ids@[i],rows@[i].unwrap())
            &&& forall|i:int| 0 <= i < ids.len() && (#[trigger] input.records@[i]).is_some()
                ==> rows@[i] == input.records@[i]
            &&& forall|i:int| 0 <= i < ids.len() && witness.0.contains_key(#[trigger] ids@[i])
                ==> rows@[i].is_some()
        },
{
    let read = crate::batch_slots::BatchRead::begin(generations.0,generations.1)?;
    let permit = read.confirm(generations.2)?;
    let ghost initial = input;
    let mut batch = input;
    let ghost fetched = loaded@;
    assert forall|i:int,c:std::sync::Arc<crate::ObjectRecord>| 0 <= i < loaded.len()
        && #[trigger] insert.ensures((owner,loaded@[i].0,loaded@[i].1),c)
        implies (witness.1)(loaded@[i].0,c) by {
        let (id,r) = loaded@[i];
        assert(witness.0.contains_key(id) && r == witness.0[id]);
    };
    crate::batch_slots::publish_all(permit,&mut batch,owner,ids,loaded,insert,Ghost((fetched,witness.1)));
    assert forall|i:int| 0 <= i < ids.len() && witness.0.contains_key(#[trigger] ids@[i])
        implies batch.records@[i].is_some() by {
        if initial.records@[i].is_none() {
            let id = ids@[i];
            let row = choose|j:int| 0 <= j < fetched.len() && #[trigger] fetched[j].0 == id;
            assert(crate::batch_slots::waiting(initial.missing@,id,i));
            assert(crate::batch_slots::ready(initial.missing@,fetched,id,i));
        } else {
            assert(!crate::batch_slots::waiting(initial.missing@,ids@[i],i));
        }
    };
    Some(batch.records)
}

/// Cache retention receives the fetched record without choosing the publication result.
fn retain_projection_record<F>(record:crate::ObjectRecord,retain:F) -> (out:std::sync::Arc<crate::ObjectRecord>)
    where F:FnOnce(std::sync::Arc<crate::ObjectRecord>),
    requires forall|shared:std::sync::Arc<crate::ObjectRecord>| #[trigger] retain.requires((shared,)),
    ensures *out == record, retain.ensures((out,),()),
{
    crate::batch_slots::retain_fetched(record,retain)
}

/// Publish using the same map conversion and non-substituting cache admission as production.
fn publish_collected_table<P,F>(input:crate::batch_slots::Batch<crate::ObjectRecord>,
    owner:&P,ids:&[crate::ObjectId],table:IndexedTable,generations:(u64,u64,u64),retain:F,
    Ghost(hot):Ghost<spec_fn(crate::ObjectId,std::sync::Arc<crate::ObjectRecord>)->bool>)
    -> (out:Option<Vec<Option<std::sync::Arc<crate::ObjectRecord>>>>)
    where F:Fn(&P,crate::ObjectId,std::sync::Arc<crate::ObjectRecord>)+Copy,
    requires
        vstd::std_specs::btree::btree_map_inv(&input.missing),vstd::std_specs::btree::btree_map_inv(&table),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        crate::batch_slots::indexed(input.missing@,ids@), input.records.len() == ids.len(),
        forall|i:int| 0 <= i < ids.len() ==> (#[trigger] input.records@[i]).is_none()
            == crate::batch_slots::waiting(input.missing@,ids@[i],i),
        forall|id:crate::ObjectId,record:std::sync::Arc<crate::ObjectRecord>| #[trigger] retain.requires((owner,id,record)),
        forall|i:int| 0 <= i < ids.len() && (#[trigger] input.records@[i]).is_some()
            ==> hot(ids@[i],input.records@[i].unwrap()),
    ensures out.is_some() == (generations.0 == generations.1 && generations.1 == generations.2),
        out matches Some(rows) ==> {
            &&& rows.len() == ids.len()
            &&& forall|i:int| 0 <= i < ids.len() && (#[trigger] rows@[i]).is_some()
                ==> hot(ids@[i],rows@[i].unwrap())
                    || (table@.contains_key(ids@[i]) && *rows@[i].unwrap() == table@[ids@[i]])
            &&& forall|i:int| 0 <= i < ids.len() && (#[trigger] input.records@[i]).is_some()
                ==> rows@[i] == input.records@[i]
            &&& forall|i:int| 0 <= i < ids.len() && table@.contains_key(#[trigger] ids@[i])
                ==> rows@[i].is_some()
        },
{
    let ghost collected = table@;
    let loaded = crate::batch_slots::publication_rows(table,Ghost(collected));
    assert(crate::transaction_records::represents(collected,loaded@));
    let put = |p:&P,id:crate::ObjectId,record:crate::ObjectRecord| -> (out:std::sync::Arc<crate::ObjectRecord>)
        requires forall|shared:std::sync::Arc<crate::ObjectRecord>| #[trigger] retain.requires((p,id,shared)),
        ensures *out == record,
    {
        let keep = |shared:std::sync::Arc<crate::ObjectRecord>|
            requires retain.requires((p,id,shared)),
        { retain(p,id,shared); };
        retain_projection_record(record,keep)
    };
    assert forall|id:crate::ObjectId,r:crate::ObjectRecord| #[trigger] put.requires((owner,id,r)) by {};
    publish_projection_misses(input,owner,ids,loaded,generations,put,
        Ghost((collected,|id:crate::ObjectId,r:std::sync::Arc<crate::ObjectRecord>|
            hot(id,r) || (collected.contains_key(id) && *r == collected[id]))))
}

/// Combine the three permitted sources for a successful projection read.
spec fn projection_record<P,X>(id:crate::ObjectId,r:std::sync::Arc<crate::ObjectRecord>,
    hot:spec_fn(crate::ObjectId,std::sync::Arc<crate::ObjectRecord>)->bool,pending:P,index:X,
    image:Seq<u8>,scheme:crate::root_wire::Scheme) -> bool
    where P:Fn(crate::ObjectId)->Option<crate::ObjectRecord>, X:Fn(crate::ObjectId)->Option<frame::ArenaLocation>,
{
    ||| hot(id,r)
    ||| pending.ensures((id,),Some(*r))
    ||| pending.ensures((id,),None) && exists|loc:frame::ArenaLocation|
        #[trigger] index.ensures((id,),Some(loc))
            && crate::hosted_journal_history::media_record(image,(id,loc),scheme,*r)
}

type SharedRecord = std::sync::Arc<crate::ObjectRecord>;
type ProjectionRows = Vec<Option<SharedRecord>>;

/// Follow the keyed cache slots, captured misses, and same-generation publication together.
fn projection_read<M,H,I,P,X,C,F>(ids:&[crate::ObjectId],owner:&u64,
    lookup:C,pending:P,index:X,retain:F,media:&M,target:u64,generations:(u64,u64,u64),
    format:crate::indexed_frame::Format,hash:H,identify:I,
    Ghost(hot):Ghost<spec_fn(crate::ObjectId,SharedRecord)->bool>)
    -> (out:Option<ProjectionRows>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&crate::ObjectRecord)->[u8;32]+Copy,
        P:Fn(crate::ObjectId)->Option<crate::ObjectRecord>, X:Fn(crate::ObjectId)->Option<frame::ArenaLocation>,
        C:Fn(&u64,crate::ObjectId)->Option<SharedRecord>, F:Fn(&u64,crate::ObjectId,SharedRecord)+Copy,
    requires vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|id:crate::ObjectId| #[trigger] lookup.requires((owner,id)),
        forall|id:crate::ObjectId,r:SharedRecord| #[trigger] lookup.ensures((owner,id),Some(r)) ==> hot(id,r),
        forall|id:crate::ObjectId| #[trigger] pending.requires((id,)),
        forall|id:crate::ObjectId| #[trigger] index.requires((id,)),
        forall|id:crate::ObjectId,r:SharedRecord| #[trigger] retain.requires((owner,id,r)),
        forall|n:u64,p:&[u8]| #[trigger] hash.requires((format.magic,n,p)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Some(rows) ==> {
        &&& rows.len() == ids.len()
        &&& forall|i:int| 0 <= i < ids.len() ==> {
            let row = #[trigger] rows@[i];
            let id = ids@[i];
            match row {
                Some(r) => projection_record(id,r,hot,pending,index,media.image(),format.scheme),
                None => lookup.ensures((owner,id),None) && pending.ensures((id,),None) && index.ensures((id,),None),
            }
        }
    },
{
    let batch = crate::batch_slots::prepare(owner,ids,lookup);
    let ghost prepared = batch;
    assert forall|i:int| 0 <= i < ids.len() implies
        (#[trigger] batch.records@[i]).is_none() == crate::batch_slots::waiting(batch.missing@,ids@[i],i) by {
        assert(lookup.ensures((owner,ids@[i]),batch.records@[i]));
    };
    assert forall|i:int| 0 <= i < ids.len() && (#[trigger] batch.records@[i]).is_some()
        implies hot(ids@[i],batch.records@[i].unwrap()) by {
        assert(lookup.ensures((owner,ids@[i]),batch.records@[i]));
    };
    if batch.missing.is_empty() {
        assert forall|i:int| 0 <= i < ids.len() implies (#[trigger] batch.records@[i]).is_some() by {
            assert(!batch.missing@.contains_key(ids@[i]));
            assert(!crate::batch_slots::waiting(batch.missing@,ids@[i],i));
        };
        return Some(batch.records);
    }
    let table = collect_projection_misses(&batch.missing,pending,index,media,target,format,hash,identify)?;
    let ghost collected = table@;
    let rows = publish_collected_table(batch,owner,ids,table,generations,retain,Ghost(hot))?;
    assert forall|i:int| 0 <= i < ids.len() implies {
        let row = #[trigger] rows@[i];
        let id = ids@[i];
        match row {
            Some(r) => projection_record(id,r,hot,pending,index,media.image(),format.scheme),
            None => lookup.ensures((owner,id),None) && pending.ensures((id,),None) && index.ensures((id,),None),
        }
    } by {
        let id = ids@[i];
        if rows@[i].is_none() {
            assert(prepared.records@[i].is_none());
            assert(!collected.contains_key(id));
            assert(crate::batch_slots::waiting(prepared.missing@,id,i));
            assert(prepared.missing@.contains_key(id));
        } else {
            let r = rows@[i].unwrap();
            if !hot(id,r) {
                assert(collected.contains_key(id) && *r == collected[id]);
            }
        }
    };
    Some(rows)
}

/// Resolve the exact selected visits using the owner-scoped projection batch.
fn projection_child_visits<M,H,I,P,X,C,F>(tree:&crate::ObjectRecord,version:crate::ObjectFormatVersion,
    node:crate::child_range::Visit,fanout:usize,capacity:u64,bounds:(u32,u32),ends_file:bool,range:(u64,u64),
    owner:&u64,lookup:C,pending:P,index:X,retain:F,media:&M,target:u64,generations:(u64,u64,u64),
    format:crate::indexed_frame::Format,hash:H,identify:I,hot:Ghost<spec_fn(crate::ObjectId,SharedRecord)->bool>)
    -> (out:Option<Vec<(crate::child_range::Visit,SharedRecord)>>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&crate::ObjectRecord)->[u8;32]+Copy,
        P:Fn(crate::ObjectId)->Option<crate::ObjectRecord>, X:Fn(crate::ObjectId)->Option<frame::ArenaLocation>,
        C:Fn(&u64,crate::ObjectId)->Option<SharedRecord>, F:Fn(&u64,crate::ObjectId,SharedRecord)+Copy,
    requires vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|id:crate::ObjectId| #[trigger] lookup.requires((owner,id)),
        forall|id:crate::ObjectId,r:SharedRecord| #[trigger] lookup.ensures((owner,id),Some(r)) ==> (hot@)(id,r),
        forall|id:crate::ObjectId| #[trigger] pending.requires((id,)),
        forall|id:crate::ObjectId| #[trigger] index.requires((id,)),
        forall|id:crate::ObjectId,r:SharedRecord| #[trigger] retain.requires((owner,id,r)),
        forall|n:u64,p:&[u8]| #[trigger] hash.requires((format.magic,n,p)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Some(loaded) ==> {
        let plan = loaded@.map_values(|pair:(crate::child_range::Visit,SharedRecord)| pair.0);
        &&& (range.0 <= range.1 ==> crate::child_range::covered(plan,range.0,range.1)
            == crate::hosted_chunk_tree_range::contribution(node,range.0,range.1))
        &&& forall|i:int| 0 <= i < loaded.len() ==> {
            let pair = #[trigger] loaded@[i];
            &&& crate::hosted_chunk_tree_range::selected_child(*tree,pair.0,capacity,bounds,ends_file,range)
            &&& projection_record(pair.0.object,pair.1,hot@,pending,index,media.image(),format.scheme)
        }
    },
{
    let read = |ids:Vec<crate::ObjectId>| -> (out:Result<ProjectionRows,()>)
        ensures out matches Ok(rows) ==> rows.len() == ids.len()
            && forall|i:int| 0 <= i < ids.len() && (#[trigger] rows@[i]).is_some() ==>
                projection_record(ids@[i],rows@[i].unwrap(),hot@,pending,index,media.image(),format.scheme),
    {
        projection_read(&ids,owner,lookup,pending,index,retain,media,target,generations,format,hash,identify,hot).ok_or(())
    };
    crate::hosted_chunk_tree_range::load_admitted_tree(tree,version,node,fanout,capacity,bounds,ends_file,range,read,
        Ghost(|id:crate::ObjectId,r:SharedRecord|
            projection_record(id,r,hot@,pending,index,media.image(),format.scheme)))
}

/// Release a range assembled in order from the exact sourced child records.
fn projection_tree_range<M,H,I,P,X,C,F,A>(tree:&crate::ObjectRecord,version:crate::ObjectFormatVersion,
    node:crate::child_range::Visit,fanout:usize,capacity:u64,bounds:(u32,u32),depth:u32,ends_file:bool,
    range:(u64,u64),expected:usize,owner:&u64,lookup:C,pending:P,index:X,retain:F,media:&M,target:u64,
    generations:(u64,u64,u64),format:crate::indexed_frame::Format,hash:H,identify:I,append:A,
    hot:Ghost<spec_fn(crate::ObjectId,SharedRecord)->bool>,
    bytes_at:Ghost<spec_fn(crate::child_range::Visit,SharedRecord)->Seq<u8>>)
    -> (out:Option<Vec<u8>>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32]+Copy, I:FnOnce(&crate::ObjectRecord)->[u8;32]+Copy,
        P:Fn(crate::ObjectId)->Option<crate::ObjectRecord>, X:Fn(crate::ObjectId)->Option<frame::ArenaLocation>,
        C:Fn(&u64,crate::ObjectId)->Option<SharedRecord>, F:Fn(&u64,crate::ObjectId,SharedRecord)+Copy,
        A:Fn(Vec<u8>,crate::child_range::RangeNode<SharedRecord,(),crate::child_range::Visit>)->Result<Vec<u8>,crate::chunk_range::Error>+Copy,
    requires depth > 0, range.0 <= range.1,
        expected == crate::hosted_chunk_tree_range::contribution(node,range.0,range.1),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|id:crate::ObjectId| #[trigger] lookup.requires((owner,id)),
        forall|id:crate::ObjectId,r:SharedRecord| #[trigger] lookup.ensures((owner,id),Some(r)) ==> (hot@)(id,r),
        forall|id:crate::ObjectId| #[trigger] pending.requires((id,)),
        forall|id:crate::ObjectId| #[trigger] index.requires((id,)),
        forall|id:crate::ObjectId,r:SharedRecord| #[trigger] retain.requires((owner,id,r)),
        forall|n:u64,p:&[u8]| #[trigger] hash.requires((format.magic,n,p)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        forall|prior:Vec<u8>,node:crate::child_range::RangeNode<SharedRecord,(),crate::child_range::Visit>| #[trigger] append.requires((prior,node)),
        forall|prior:Vec<u8>,node:crate::child_range::RangeNode<SharedRecord,(),crate::child_range::Visit>,next:Vec<u8>|
            #[trigger] append.ensures((prior,node),Ok(next)) ==> next@ == prior@ + (bytes_at@)(node.path,node.record),
        forall|v:crate::child_range::Visit,r:SharedRecord|
            crate::hosted_chunk_tree_range::selected_child(*tree,v,capacity,bounds,ends_file,range)
            && projection_record(v.object,r,hot@,pending,index,media.image(),format.scheme)
            ==> (#[trigger] (bytes_at@)(v,r)).len() == crate::hosted_chunk_tree_range::contribution(v,range.0,range.1),
    ensures out matches Some(bytes) ==> bytes.len() == expected
        && exists|loaded:Seq<(crate::child_range::Visit,SharedRecord)>|
            #[trigger] crate::hosted_chunk_tree_range::sibling_bytes(loaded,bytes_at@) == bytes@
            && (forall|i:int| 0 <= i < loaded.len() ==> {
                let pair = #[trigger] loaded[i];
                &&& crate::hosted_chunk_tree_range::selected_child(*tree,pair.0,capacity,bounds,ends_file,range)
                &&& projection_record(pair.0.object,pair.1,hot@,pending,index,media.image(),format.scheme)
            }),
{
    let loaded = projection_child_visits(tree,version,node,fanout,capacity,bounds,ends_file,range,
        owner,lookup,pending,index,retain,media,target,generations,format,hash,identify,hot)?;
    let ghost rows = loaded@;
    assert forall|i:int| 0 <= i < rows.len() implies {
        let pair = #[trigger] rows[i];
        (bytes_at@)(pair.0,pair.1).len() == crate::hosted_chunk_tree_range::contribution(pair.0,range.0,range.1)
    } by {
        let pair = rows[i];
        assert(crate::hosted_chunk_tree_range::selected_child(*tree,pair.0,capacity,bounds,ends_file,range));
        assert(projection_record(pair.0.object,pair.1,hot@,pending,index,media.image(),format.scheme));
    };
    let bytes = crate::hosted_chunk_tree_range::release_child_range(
        loaded,(depth,ends_file,tree.references().len()),range,expected,append,bytes_at).ok()?;
    assert(crate::hosted_chunk_tree_range::sibling_bytes(rows,bytes_at@) == bytes@);
    Some(bytes)
}

}
