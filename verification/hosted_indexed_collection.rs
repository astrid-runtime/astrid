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
    requires 0 <= n <= rows.len(), rows.map_values(|row:IndexedRow| row.0).no_duplicates(),
        vstd::std_specs::btree::btree_map_inv(&states.first()),
        crate::indexed_frame::delivered(rows.take(n),states,decode,accept),
        forall|table:IndexedTable,id:crate::ObjectId,loc:frame::ArenaLocation,r:crate::ObjectRecord,p:&'a [u8],next:IndexedTable|
            #[trigger] accept.ensures((table,id,loc,r,p),Ok(next))
                ==> vstd::std_specs::btree::btree_map_inv(&next) && next@ == table@.insert(id,r),
    ensures vstd::std_specs::btree::btree_map_inv(&states.last()),
        forall|j:int| 0 <= j < n ==> {
            let row = #[trigger] rows[j];
            states.last()@.contains_key(row.0) &&
                exists|p:&'a [u8]| #[trigger] decode.ensures((row.0,row.1),Ok((states.last()@[row.0],p)))
        },
    decreases n,
{
    if n == 0 { assert(states.first() == states.last()); return; }
    let prior = states.drop_last();
    let prefix = rows.take(n-1);
    assert forall|i:int| 0 <= i < prefix.len() implies
        crate::indexed_frame::sent(#[trigger] prefix[i],prior[i],prior[i+1],decode,accept) by {
        assert(prefix[i] == rows.take(n)[i]);
    };
    assert(crate::indexed_frame::delivered(prefix,prior,decode,accept));
    collected_trace(rows,prior,decode,accept,n-1);
    let row = rows[n-1];
    assert(rows.take(n)[n-1] == row);
    assert(crate::indexed_frame::sent(row,prior.last(),states.last(),decode,accept));
    let (r,p) = choose|r:crate::ObjectRecord,p:&'a [u8]|
        #[trigger] decode.ensures((row.0,row.1),Ok((r,p)))
        && accept.ensures((prior.last(),row.0,row.1,r,p),Ok(states.last()));
    assert(states.last()@ == prior.last()@.insert(row.0,r));
    assert forall|j:int| 0 <= j < n implies {
        let earlier = #[trigger] rows[j];
        states.last()@.contains_key(earlier.0) &&
            exists|p:&'a [u8]| #[trigger] decode.ensures((earlier.0,earlier.1),Ok((states.last()@[earlier.0],p)))
    } by {
        if j < n-1 {
            assert(rows.map_values(|row:IndexedRow| row.0)[j] != rows.map_values(|row:IndexedRow| row.0)[n-1]);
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
    requires vstd::std_specs::btree::btree_map_inv(&table),rows@.map_values(|row:IndexedRow|row.0).no_duplicates(),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|n:u64,p:&[u8]| #[trigger] hash.requires((format.magic,n,p)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(records) ==> forall|j:int| 0 <= j < rows.len() ==> {
        let row = #[trigger] rows@[j];
        let start = row.1.offset as int - base + frame::WIDTH;
        let body = span@.subrange(start,start+row.1.payload_len);
        &&& crate::indexed_frame::fits(span@,base,row.1)
        &&& records@.contains_key(row.0)
        &&& crate::verified_record::record_at(body,40,format.scheme,records@[row.0])
        &&& body.subrange(8,40) == row.0.digest()
    },
{
    let decode = |id:crate::ObjectId,loc:frame::ArenaLocation| -> (res:Result<(crate::ObjectRecord,&'a [u8]),crate::indexed_frame::Error>)
        ensures res matches Ok((r,p)) ==> {
            let start = loc.offset as int - base + frame::WIDTH;
            &&& crate::indexed_frame::fits(span@,base,loc)
            &&& p@ == span@.subrange(start,start+loc.payload_len)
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
                &&& t@.contains_key(row.0)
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
    requires vstd::std_specs::btree::btree_map_inv(&table),rows@.map_values(|row:IndexedRow|row.0).no_duplicates(),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        forall|n:u64,p:&[u8]| #[trigger] hash.requires((format.magic,n,p)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(records) ==> forall|i:int| 0 <= i < rows.len() ==> {
        let row = #[trigger] rows@[i];
        &&& records@.contains_key(row.0)
        &&& crate::hosted_journal_history::media_record(media.image(),row,format.scheme,records@[row.0])
    },
{
    let consume = |span:&[u8],base:u64| -> (result:Result<IndexedTable,crate::indexed_frame::Error>)
        requires base == start, crate::positional_read::interval(media,start,size,span),
        ensures result matches Ok(records) ==> forall|i:int| 0 <= i < rows.len() ==> {
            let row = #[trigger] rows@[i];
            &&& records@.contains_key(row.0)
            &&& crate::hosted_journal_history::media_record(media.image(),row,format.scheme,records@[row.0])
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

}
