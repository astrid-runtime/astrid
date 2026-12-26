//! Encode a KV delta with canonical mutation bytes and ordered owning references.
#[cfg(verus_keep_ghost)]
use super::ObjectReference;
use super::{
    ObjectClass, ObjectFormatVersion, ObjectId, ObjectKind, ObjectRecord,
    checkpoint_totals::NodeTotals,
    delta_batch, delta_header,
    delta_mutation::{Mutation, WriteError},
    projection_record::DELTA,
};
#[cfg(not(verus_keep_ghost))]
use crate::engine::transaction_records;
#[cfg(verus_keep_ghost)]
use crate::transaction_records;
use std::collections::BTreeMap;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq},
    laws_eq::obeys_concrete_eq,
    std_specs::{btree::btree_map_inv, iter::IteratorSpec},
};

verus! {
pub(super) enum EncodeError { Keys, Overflow, References, Row(WriteError) }

pub(super) open spec fn body_prefix(rows:Seq<Mutation>,n:nat) -> Seq<u8>
    decreases n,
{
    if n==0 {seq![]} else {body_prefix(rows,(n-1) as nat)+rows[n-1].payload()}
}

pub(super) open spec fn edge_prefix(previous:Option<ObjectId>,rows:Seq<Mutation>,n:nat)
    -> Seq<(Seq<u8>,ObjectId,super::ReferenceKind)> decreases n,
{
    if n==0 {match previous {None=>seq![],Some(id)=>seq![(delta_header::PREVIOUS@,id,super::ReferenceKind::Owns)]}}
    else {
        let prior=edge_prefix(previous,rows,(n-1) as nat);
        match rows[n-1].value {
            Some(super::checkpoint_value::ValueSlot::Spilled{object,..})=>
                prior.push((super::delta_mutation::label_bytes((n-1) as u32),object,super::ReferenceKind::Owns)),
            _=>prior,
        }
    }
}

pub(super) open spec fn invalid_row(row:Mutation,e:WriteError) -> bool {
    match e {
            WriteError::Overflow=>row.key.len()>u32::MAX,
            WriteError::Oversized=>row.value matches Some(super::checkpoint_value::ValueSlot::Inline(data)) && data.len()>super::checkpoint_value::INLINE_VALUE_MAX,
            WriteError::SmallSpill=>row.value matches Some(super::checkpoint_value::ValueSlot::Spilled{length,..}) && length<=super::checkpoint_value::INLINE_VALUE_MAX,
        }
}

pub(super) open spec fn ref_fields() -> spec_fn(ObjectReference)->(Seq<u8>,ObjectId,super::ReferenceKind) {|r:ObjectReference| r.fields()}

proof fn ordinal_before(a:u32,b:u32)
    requires a<b,
    ensures ObjectRecord::label_before(super::delta_mutation::label_bytes(a),super::delta_mutation::label_bytes(b)),
{
    let x=super::delta_mutation::label_bytes(a);
    let y=super::delta_mutation::label_bytes(b);
    assert(a<b ==> ((((a >> 24) & 255) as u8) < (((b >> 24) & 255) as u8) || ((((a >> 24) & 255) as u8) == (((b >> 24) & 255) as u8) &&
        ((((a >> 16) & 255) as u8) < (((b >> 16) & 255) as u8) || ((((a >> 16) & 255) as u8) == (((b >> 16) & 255) as u8) &&
        ((((a >> 8) & 255) as u8) < (((b >> 8) & 255) as u8) || ((((a >> 8) & 255) as u8) == (((b >> 8) & 255) as u8) &&
        (((a & 255) as u8) < ((b & 255) as u8))))))))) by (bit_vector);
    let i=if x[6]!=y[6] {6int} else if x[7]!=y[7] {7int} else if x[8]!=y[8] {8int} else {9int};
    assert(x[i]<y[i]);
    assert(x.take(i) =~= y.take(i));
}

pub(super) open spec fn encodes(
    r:ObjectRecord,version:ObjectFormatVersion,previous:Option<ObjectId>,
    depth:u64,bytes:u64,rows:Seq<Mutation>,totals:NodeTotals,
) -> bool {
    let f=r.contents();
    let charge=delta_batch::usage(rows,rows.len() as nat).0;
    let header=delta_header::Header{depth:(depth+1) as u64,delta_bytes:(bytes+charge) as u64,entries:totals.entries,
        quota_bytes:totals.quota_bytes,count:rows.len() as u32};
    &&& 0<rows.len()<=u32::MAX && delta_batch::ordered(rows) && depth<u64::MAX && bytes+charge<=u64::MAX
    &&& f.0 == ObjectKind::NamespaceMap && f.1 == version.number()
        && f.4 == totals.logical_bytes && f.5 == ObjectClass::Metadata
    &&& f.2 == seq![DELTA] + header.wire() + body_prefix(rows, rows.len() as nat)
    &&& ObjectRecord::labels_ordered(f.3)
    &&& f.3.map_values(ref_fields())==edge_prefix(previous,rows,rows.len() as nat)
}

pub(super) struct DeltaPredecessor {
    pub(super) head: Option<ObjectId>,
    pub(super) depth: u64,
    pub(super) bytes: u64,
}

pub(super) type RebaseBatch = (Vec<Mutation>, NodeTotals);

#[derive(Clone,Copy)]
pub(super) struct RebaseHead {
    pub(super) id: ObjectId,
    pub(super) depth: u64,
    pub(super) bytes: u64,
    pub(super) totals: NodeTotals,
}

pub(super) open spec fn ordered_rebase<S,E,Step:Fn(S,RebaseHead,RebaseBatch)->Result<(S,ObjectId),E>>(
    states:Seq<S>, heads:Seq<RebaseHead>, batches:Seq<RebaseBatch>, step:Step,
) -> bool {
    &&& states.len() == heads.len() && heads.len() == batches.len()+1
    &&& forall|i:int| 0 <= i < batches.len() ==> {
        let next = #[trigger] heads[i+1];
        let rows = batches[i].0;
        &&& step.ensures((states[i],heads[i],batches[i]),Ok((states[i+1],next.id)))
        &&& next.depth == heads[i].depth + 1
        &&& next.bytes == heads[i].bytes + delta_batch::usage(rows@,rows@.len()).0
        &&& next.totals == batches[i].1
    }
}

/// Follow the complete decoded tail in order from the newly staged checkpoint.
pub(super) fn rebase<S,E,Step,Overflow>(
    initial:S, checkpoint:ObjectId, totals:NodeTotals, batches:Vec<RebaseBatch>,
    step:Step, overflow:Overflow,
) -> (out:Result<(S,RebaseHead),E>)
    where Step:Fn(S,RebaseHead,RebaseBatch)->Result<(S,ObjectId),E>,
        Overflow:Fn()->E,
    requires forall|s:S,h:RebaseHead,b:RebaseBatch| #[trigger] step.requires((s,h,b)),
        overflow.requires(()),
    ensures out matches Ok((last,final_head)) ==> exists|states:Seq<S>,heads:Seq<RebaseHead>|
        #[trigger] ordered_rebase(states,heads,batches@,step)
        && states.first() == initial && states.last() == last
        && heads.first() == (RebaseHead {id:checkpoint,depth:0,bytes:0,totals})
        && heads.last() == final_head,
{
    let mut state = initial;
    let mut head = RebaseHead {id:checkpoint,depth:0,bytes:0,totals};
    let ghost mut states = seq![state];
    let ghost mut heads = seq![head];
    let mut iter = batches.into_iter();
    let ghost mut n:int = 0;
    loop
        invariant
            0 <= n <= batches@.len(), iter.remaining() == batches@.skip(n),
            ordered_rebase(states,heads,batches@.take(n),step),
            states.first() == initial && states.last() == state,
            heads.first() == (RebaseHead {id:checkpoint,depth:0,bytes:0,totals}) && heads.last() == head,
            forall|s:S,h:RebaseHead,b:RebaseBatch| #[trigger] step.requires((s,h,b)),
            overflow.requires(()),
        decreases batches@.len()-n,
    {
        let Some(batch) = iter.next() else {
            assert(n == batches@.len());
            assert(batches@.take(n) =~= batches@);
            assert(ordered_rebase(states,heads,batches@,step));
            assert(exists|finished:Seq<S>, chain:Seq<RebaseHead>|
                #[trigger] ordered_rebase(finished,chain,batches@,step)
                && finished.first() == initial && finished.last() == state
                && chain.first() == (RebaseHead {id:checkpoint,depth:0,bytes:0,totals})
                && chain.last() == head);
            return Ok((state,head));
        };
        let ghost prior = head;
        let ghost rows = batch.0@;
        let measured = delta_batch::measure(&batch.0);
        let totals = batch.1;
        let (new_state,id) = step(state,head,batch)?;
        let depth = head.depth.checked_add(1).ok_or_else(&overflow)?;
        let charge = measured.ok_or_else(&overflow)?.0;
        let bytes = head.bytes.checked_add(charge).ok_or_else(&overflow)?;
        head = RebaseHead {id,depth,bytes,totals};
        proof {
            assert(batch == batches@[n]);
            assert(step.ensures((states.last(),prior,batches@[n]),Ok((new_state,id))));
            let earlier_heads = heads;
            let earlier_states = states;
            heads = heads.push(head);
            states = states.push(new_state);
            assert forall|i:int| 0 <= i < n+1 implies {
                let next = #[trigger] heads[i+1];
                let b = batches@.take(n+1)[i];
                &&& step.ensures((states[i],heads[i],b),Ok((states[i+1],next.id)))
                &&& next.depth == heads[i].depth+1
                &&& next.bytes == heads[i].bytes+delta_batch::usage(b.0@,b.0@.len()).0
                &&& next.totals == b.1
            } by {
                assert(batches@.take(n+1)[i] == batches@[i]);
                if i < n {
                    assert(batches@.take(n)[i] == batches@[i]);
                    assert(heads[i+1] == earlier_heads[i+1]);
                    assert(states[i+1] == earlier_states[i+1]);
                } else {
                    assert(rows == batches@[n].0@);
                }
            }
            n = n+1;
        }
        state = new_state;
    }
}

pub(super) enum StageError { Encode(EncodeError), Collision(ObjectId) }

/// Bind a rebased delta to its exact predecessor and stage the encoded record at its identity.
pub(super) fn stage_rebased<F:FnOnce(&ObjectRecord)->ObjectId>(
    records:&mut BTreeMap<ObjectId,ObjectRecord>, version:ObjectFormatVersion,
    previous:&DeltaPredecessor, rows:&[Mutation], totals:NodeTotals, identify:F,
) -> (out:Result<ObjectId,StageError>)
    requires btree_map_inv(old(records)), obeys_cmp::<ObjectId>(),
        obeys_cmp_concrete_eq::<ObjectId>(), obeys_concrete_eq::<ObjectRecord>(),
        forall|r:&ObjectRecord| encodes(*r,version,previous.head,previous.depth,previous.bytes,rows@,totals)
            ==> #[trigger] identify.requires((r,)),
    ensures btree_map_inv(final(records)),
        match out {
            Ok(id) => final(records)@.contains_key(id)
                && encodes(final(records)@[id],version,previous.head,previous.depth,previous.bytes,rows@,totals)
                && identify.ensures((&final(records)@[id],),id)
                && final(records)@ == old(records)@.insert(id,final(records)@[id]),
            Err(_) => final(records)@ == old(records)@,
        },
{
    let encoded = record(version,previous.head,previous.depth,previous.bytes,rows,totals);
    let encoded = match encoded {
        Ok(encoded) => encoded,
        Err(error) => return Err(StageError::Encode(error)),
    };
    assert(encodes(encoded,version,previous.head,previous.depth,previous.bytes,rows@,totals));
    match transaction_records::stage(records,encoded,identify) {
        Ok(id) => Ok(id),
        Err(id) => Err(StageError::Collision(id)),
    }
}

pub(super) open spec fn encoding_failed<E,Map:FnOnce(&EncodeError)->E>(map:Map,error:E) -> bool {
    exists|cause:&EncodeError| #[trigger] map.ensures((cause,),error)
}

/// Stage the exact record produced from this attempt's complete delta.
pub(super) fn stage<T,E,Map,Insert>(
    version:ObjectFormatVersion,previous:&DeltaPredecessor,
    rows:&[Mutation],totals:NodeTotals,map_error:Map,insert:Insert,
) -> (out:Result<T,E>)
    where Map:FnOnce(&EncodeError)->E, Insert:FnOnce(ObjectRecord)->Result<T,E>,
    requires forall|error:&EncodeError| #[trigger] map_error.requires((error,)),
        forall|r:ObjectRecord| #[trigger] encodes(r,version,previous.head,previous.depth,previous.bytes,rows@,totals)
            ==> insert.requires((r,)),
    ensures match out {
        Ok(head) => exists|r:ObjectRecord| encodes(r,version,previous.head,previous.depth,previous.bytes,rows@,totals)
            && #[trigger] insert.ensures((r,),Ok(head)),
        Err(error) => (exists|r:ObjectRecord| encodes(r,version,previous.head,previous.depth,previous.bytes,rows@,totals)
            && #[trigger] insert.ensures((r,),Err(error)))
            || encoding_failed(map_error,error),
    },
{
    let r = match record(version,previous.head,previous.depth,previous.bytes,rows,totals) {
        Ok(r) => r,
        Err(cause) => {
            let error = map_error(&cause);
            assert(encoding_failed(map_error,error));
            return Err(error);
        },
    };
    assert(encodes(r,version,previous.head,previous.depth,previous.bytes,rows@,totals));
    let decision = insert(r);
    match decision {
        Ok(head) => {
            assert(exists|record:ObjectRecord| encodes(record,version,previous.head,previous.depth,previous.bytes,rows@,totals)
                && #[trigger] insert.ensures((record,),Ok(head)));
            Ok(head)
        },
        Err(error) => {
            assert(exists|record:ObjectRecord| encodes(record,version,previous.head,previous.depth,previous.bytes,rows@,totals)
                && #[trigger] insert.ensures((record,),Err(error)));
            Err(error)
        },
    }
}

pub(super) fn record(version:ObjectFormatVersion,previous:Option<ObjectId>,depth:u64,bytes:u64,rows:&[Mutation],totals:NodeTotals)
    -> (out:Result<ObjectRecord,EncodeError>)
    ensures out matches Ok(r) ==> {
        let f=r.contents();
        let charge=delta_batch::usage(rows@,rows.len() as nat).0;
        let header=delta_header::Header{depth:(depth+1) as u64,delta_bytes:(bytes+charge) as u64,entries:totals.entries,
            quota_bytes:totals.quota_bytes,count:rows.len() as u32};
        &&& 0<rows.len()<=u32::MAX && delta_batch::ordered(rows@) && depth<u64::MAX && bytes+charge<=u64::MAX
        &&& f.0==ObjectKind::NamespaceMap && f.1==version.number() && f.4==totals.logical_bytes && f.5==ObjectClass::Metadata
        &&& f.2==seq![DELTA]+header.wire()+body_prefix(rows@,rows.len() as nat)
        &&& ObjectRecord::labels_ordered(f.3)
        &&& f.3.map_values(ref_fields())==edge_prefix(previous,rows@,rows.len() as nat)
    },
        !(out matches Err(EncodeError::References)),
        (out matches Err(EncodeError::Keys)) == (rows.len()==0 || !delta_batch::ordered(rows@)),
        out matches Err(EncodeError::Overflow) ==> depth==u64::MAX || bytes+delta_batch::usage(rows@,rows.len() as nat).0>u64::MAX || rows.len()>u32::MAX,
        out matches Err(EncodeError::Row(e)) ==> exists|i:int| 0<=i<rows.len() && #[trigger] invalid_row(rows@[i],e),
{
    if rows.is_empty() || !delta_batch::keys_ordered(rows) {return Err(EncodeError::Keys);}
    let Some(next)=depth.checked_add(1) else {return Err(EncodeError::Overflow);};
    let Some((charge,_))=delta_batch::measure(rows) else {return Err(EncodeError::Overflow);};
    let Some(total)=bytes.checked_add(charge) else {return Err(EncodeError::Overflow);};
    let Ok(count)=u32::try_from(rows.len()) else {return Err(EncodeError::Overflow);};
    let h=delta_header::Header{depth:next,delta_bytes:total,entries:totals.entries,quota_bytes:totals.quota_bytes,count};
    let mut body=vec![DELTA];
    h.append(&mut body);
    let mut refs=delta_header::predecessor_edges(previous);
    assert(refs@.map_values(ref_fields()) =~= edge_prefix(previous,rows@,0));
    let mut i=0usize;
    while i<rows.len()
        invariant 0<rows.len()<=u32::MAX,i<=rows.len(),delta_batch::ordered(rows@),depth<u64::MAX,
            h.depth==depth+1,h.delta_bytes==bytes+delta_batch::usage(rows@,rows.len() as nat).0,
            h.entries==totals.entries,h.quota_bytes==totals.quota_bytes,h.count==rows.len(),
            body@==seq![DELTA]+h.wire()+body_prefix(rows@,i as nat),
            ObjectRecord::labels_ordered(refs@),
            refs.len()==0 || refs@.last().fields().0==delta_header::PREVIOUS@ ||
                exists|j:u32| j<i && #[trigger] super::delta_mutation::label_bytes(j)==refs@.last().fields().0,
            refs@.map_values(ref_fields())==edge_prefix(previous,rows@,i as nat),
        decreases rows.len()-i,
    {
        let ghost before=refs@;
        if let Err(e)=rows[i].append(i,&mut body,&mut refs) {assert(invalid_row(rows@[i as int],e));return Err(EncodeError::Row(e));}
        assert(body@ =~= seq![DELTA]+h.wire()+body_prefix(rows@,i as nat+1));
        assert(refs@.map_values(ref_fields()) =~= edge_prefix(previous,rows@,i as nat+1)) by {
            reveal_with_fuel(edge_prefix,2);
            if let Some(super::checkpoint_value::ValueSlot::Spilled{object,..})=rows@[i as int].value {
                assert(refs@.last().fields()==(super::delta_mutation::label_bytes(i as u32),object,super::ReferenceKind::Owns));
                assert(refs@.map_values(ref_fields()).last()==refs@.last().fields());
                assert(edge_prefix(previous,rows@,i as nat+1)==edge_prefix(previous,rows@,i as nat).push(refs@.last().fields()));
                assert(refs@.drop_last()==before);
                assert(refs@.map_values(ref_fields()).drop_last() =~= before.map_values(ref_fields()));
            } else {assert(refs@==before);}
        }
        proof {
            if refs.len()>before.len() {
                let name=super::delta_mutation::label_bytes(i as u32);
                assert(refs@.last().fields().0==name);
                if before.len()>0 {
                    let prior=before.last().fields().0;
                    if prior==delta_header::PREVIOUS@ {
                        assert(prior.take(0) =~= name.take(0));
                        assert(prior[0]<name[0]);
                    } else {
                        let j=choose|j:u32| j<i && #[trigger] super::delta_mutation::label_bytes(j)==prior;
                        ordinal_before(j,i as u32);
                    }
                    assert(ObjectRecord::label_before(prior,name));
                }
                assert forall|j:int| 0<j<refs.len() implies #[trigger] ObjectRecord::label_before(refs@[j-1].fields().0,refs@[j].fields().0) by {
                    if j<before.len() {assert(refs@[j]==before[j] && refs@[j-1]==before[j-1]);}
                }
            }
        }
        i=i.saturating_add(1);
    }
    match ObjectRecord::from_fields(ObjectKind::NamespaceMap,version,body,refs,totals.logical_bytes,ObjectClass::Metadata) {
        Some(record)=>Ok(record),None=>Err(EncodeError::References),
    }
}

}
