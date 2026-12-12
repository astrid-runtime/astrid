//! Staged bodies win at their own address. Misses retain the owner and requested ID.
use crate::{ObjectId,ObjectRecord,record_source as source};
use std::{collections::BTreeMap,sync::Arc};
use vstd::{prelude::*,laws_cmp::{obeys_cmp,obeys_cmp_concrete_eq},std_specs::btree::btree_map_inv};

verus! {
fn selection(staged:&BTreeMap<ObjectId,ObjectRecord>,owner:u64,allowed:u64,id:ObjectId,
    address:ObjectId,record:Arc<ObjectRecord>)
    requires btree_map_inv(staged),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
{
    let engine = |p:&u64,k:ObjectId| -> (out:Result<Option<Arc<ObjectRecord>>,u8>)
        ensures out == if *p != allowed {Err(7u8)} else if k == address {Ok(Some(record))} else {Ok(None)} {
        if *p != allowed {Err(7)} else if k.same(&address) {Ok(Some(record))} else {Ok(None)}
    };
    let shared = source::load(staged,&owner,id,source::shared,engine);
    proof {
        if staged@.contains_key(id) {
            assert(shared matches Ok(r) && r.same_contents(&staged@[id]));
        } else if owner != allowed {assert(shared == Err(source::Error::Source(7u8)));}
        else if id == address {assert(shared == Ok(record));}
        else {assert(shared == Err(source::Error::Missing(id)));}
    }
}

/// The tree's owned record is either the staged record at this ID or the
/// canonical record decoded from the matching durable frame. The consumer
/// exposes a retry as a marker to rule out success for a stale attempt.
fn indexed_fallback_preserves_record<M,H,I>(
    staged:&BTreeMap<ObjectId,ObjectRecord>, owner:u64, id:ObjectId,
    generation:u64, loc:crate::ArenaLocation, reader:&crate::read_admission::Reader<M>,
    format:crate::indexed_frame::Format, hash:H, identify:I,
) -> (out:Result<ObjectRecord,source::Error<Option<crate::indexed_frame::SingleError<M::Error>>>>)
    where M:crate::positional_read::Media,
        H:FnOnce([u8;8],u64,&[u8])->[u8;32], I:FnOnce(&ObjectRecord)->[u8;32],
    requires btree_map_inv(staged),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures if staged@.contains_key(id) {
        out matches Ok(record) && record.same_contents(&staged@[id])
    } else {
        &&& reader.generation != generation ==> out == Err(source::Error::Source(None))
        &&& out matches Ok(owned) ==> exists|record:ObjectRecord,bytes:Vec<u8>|
            #[trigger] owned.same_contents(&record) &&
            #[trigger] crate::verified_record::record_at(bytes@,40,format.scheme,record) &&
            bytes@ == reader.file.image().subrange(loc.offset as int+52,loc.offset as int+52+loc.payload_len) &&
            (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest) && digest@ == id.digest())
    },
{
    use crate::indexed_frame;
    let engine = |principal:&u64,key:ObjectId|
        -> (result:Result<Option<ObjectRecord>,Option<indexed_frame::SingleError<M::Error>>>)
        ensures reader.generation != generation ==> result == Err(None),
            result matches Ok(Some(owned)) ==> exists|record:ObjectRecord,bytes:Vec<u8>|
                #[trigger] owned.same_contents(&record) &&
                #[trigger] crate::verified_record::record_at(bytes@,40,format.scheme,record) &&
                bytes@ == reader.file.image().subrange(loc.offset as int+52,loc.offset as int+52+loc.payload_len) &&
                (exists|digest:[u8;32]| #[trigger] identify.ensures((&record,),digest) && digest@ == key.digest()),
    {
        match crate::hosted_batch_slots::indexed_attempt_preserves_authenticated_record(
            principal,key,generation,loc,reader,format,hash,identify,
        ) {
            Ok(attempt) => match crate::read_admission::finish_attempt(attempt) {
                core::ops::ControlFlow::Break(record) => Ok(record),
                core::ops::ControlFlow::Continue(()) => Err(None),
            },
            Err(error) => Err(Some(error)),
        }
    };
    source::load(staged,&owner,id,ObjectRecord::owned_record,engine)
}

fn durable_record_read_preserves_shared_selection<E>(
    selected: Result<Option<Arc<ObjectRecord>>,E>,
) -> (out: Result<Option<ObjectRecord>,E>)
    ensures match selected {
        Err(error) => out == Err(error),
        Ok(None) => out == Ok(None),
        Ok(Some(record)) => out matches Ok(Some(owned)) && owned.same_contents(&*record),
    },
{
    crate::read_admission::owned_read(selected)
}

fn copy_fields(record:&ObjectRecord,i:usize) {
    let copy = record.owned_record();
    let shared = source::shared(record);
    proof {
        let a = record.contents(); let b = copy.contents(); let c = shared.contents();
        assert((b.0,b.1,b.2,b.4,b.5) == (a.0,a.1,a.2,a.4,a.5));
        assert((c.0,c.1,c.2,c.4,c.5) == (a.0,a.1,a.2,a.4,a.5));
        assert(a.3.len() == b.3.len() && a.3.len() == c.3.len());
        if i < a.3.len() {
            assert(a.3[i as int].fields() == b.3[i as int].fields() && a.3[i as int].fields() == c.3[i as int].fields());
        }
    }
}
}
