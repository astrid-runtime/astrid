//! Preserve owned decoder resources through the ordered indexed delivery loop.
use super::{ArenaLocation, ObjectId, ObjectRecord, Row};
#[cfg(verus_keep_ghost)]
use super::{delivered, sent};
use vstd::prelude::*;
verus! {
type DeliveryTrace<S> = Ghost<(Seq<S>,Seq<S>)>;
pub(in super::super) open spec fn sent_state<'a,S,E,D,A>(row:Row,before:S,decoded:S,after:S,decode:D,accept:A) -> bool
    where D:Fn(S,ObjectId,ArenaLocation)->Result<(S,ObjectRecord,&'a [u8]),E>,
        A:Fn(S,ObjectId,ArenaLocation,ObjectRecord,&'a [u8])->Result<S,E>,
{
    exists|record:ObjectRecord,payload:&'a [u8]|
        #[trigger] decode.ensures((before,row.0,row.1),Ok((decoded,record,payload)))
        && accept.ensures((decoded,row.0,row.1,record,payload),Ok(after))
}
pub(in super::super) open spec fn delivered_state<'a,S,E,D,A>(rows:Seq<Row>,states:Seq<S>,decoded:Seq<S>,decode:D,accept:A) -> bool
    where D:Fn(S,ObjectId,ArenaLocation)->Result<(S,ObjectRecord,&'a [u8]),E>,
        A:Fn(S,ObjectId,ArenaLocation,ObjectRecord,&'a [u8])->Result<S,E>,
{
    &&& states.len()==rows.len()+1
    &&& decoded.len()==rows.len()
    &&& forall|i:int| #![trigger rows[i]] 0<=i<rows.len() ==>
        sent_state(rows[i],states[i],decoded[i],states[i+1],decode,accept)
}
/// A decoder that preserves the caller's state projects to legacy delivery.
pub(in super::super) proof fn project<'a,S,E,D,R,A>(rows:Seq<Row>,states:Seq<S>,decoded:Seq<S>,decode:D,read:R,accept:A)
    where D:Fn(ObjectId,ArenaLocation)->Result<(ObjectRecord,&'a [u8]),E>,
        R:Fn(S,ObjectId,ArenaLocation)->Result<(S,ObjectRecord,&'a [u8]),E>,
        A:Fn(S,ObjectId,ArenaLocation,ObjectRecord,&'a [u8])->Result<S,E>,
    requires delivered_state(rows,states,decoded,read,accept),
        forall|state:S,id:ObjectId,loc:ArenaLocation,out:Result<(S,ObjectRecord,&'a [u8]),E>|
            #[trigger] read.ensures((state,id,loc),out) ==> match out {
                Ok((middle,record,payload))=>middle==state && decode.ensures((id,loc),Ok((record,payload))),
                Err(error)=>decode.ensures((id,loc),Err(error)),
            },
    ensures delivered(rows,states,decode,accept),
{
    assert forall|i:int| #![trigger rows[i]] 0<=i<rows.len() implies
        sent(rows[i],states[i],states[i+1],decode,accept) by {
        let row=rows[i];
        let (record,payload)=choose|record:ObjectRecord,payload:&'a [u8]|
            read.ensures((states[i],row.0,row.1),Ok((decoded[i],record,payload)))
            && accept.ensures((decoded[i],row.0,row.1,record,payload),Ok(states[i+1]));
        assert(decoded[i]==states[i]);
        assert(decode.ensures((row.0,row.1),Ok((record,payload))));
    }
}
/// Decode and accept each selected row before advancing to the next one.
/// Ghost traces record actual intermediate states; they are never input promises.
pub(in super::super) fn deliver_state<'a,S,E,D,A>(rows:&[Row],initial:S,decode:D,accept:A)
    -> (out:Result<(S,DeliveryTrace<S>),E>)
    where D:Fn(S,ObjectId,ArenaLocation)->Result<(S,ObjectRecord,&'a [u8]),E>,
        A:Fn(S,ObjectId,ArenaLocation,ObjectRecord,&'a [u8])->Result<S,E>,
    requires forall|state:S,id:ObjectId,loc:ArenaLocation| #[trigger] decode.requires((state,id,loc)),
        forall|i:int,states:Seq<S>,decoded:Seq<S>,middle:S,record:ObjectRecord,payload:&'a [u8]|
            0<=i<rows.len() && states.first()==initial
            && #[trigger] delivered_state(rows@.take(i),states,decoded,decode,accept)
            && #[trigger] decode.ensures((states.last(),rows@[i].0,rows@[i].1),Ok((middle,record,payload))) ==>
            accept.requires((middle,rows@[i].0,rows@[i].1,record,payload)),
    ensures match out {
        Ok((state,evidence))=>delivered_state(rows@,evidence@.0,evidence@.1,decode,accept)
            && evidence@.0.first()==initial && evidence@.0.last()==state,
        Err(error)=>exists|i:int,states:Seq<S>,decoded:Seq<S>|
            0<=i<rows.len() && states.first()==initial
            && #[trigger] delivered_state(rows@.take(i),states,decoded,decode,accept)
            && (decode.ensures((states.last(),rows@[i].0,rows@[i].1),Err(error))
                || exists|middle:S,record:ObjectRecord,payload:&'a [u8]|
                    #[trigger] decode.ensures((states.last(),rows@[i].0,rows@[i].1),Ok((middle,record,payload)))
                    && accept.ensures((middle,rows@[i].0,rows@[i].1,record,payload),Err(error))),
    },
{
    let mut state=initial;
    let mut i=0usize;
    let ghost mut states=seq![initial];
    let ghost mut decoded=Seq::<S>::empty();
    while i<rows.len()
        invariant i<=rows.len(),delivered_state(rows@.take(i as int),states,decoded,decode,accept),
            states.first()==initial,states.last()==state,
            forall|resource:S,id:ObjectId,loc:ArenaLocation| #[trigger] decode.requires((resource,id,loc)),
            forall|j:int,trace:Seq<S>,reads:Seq<S>,middle:S,record:ObjectRecord,payload:&'a [u8]|
                0<=j<rows.len() && trace.first()==initial
                && #[trigger] delivered_state(rows@.take(j),trace,reads,decode,accept)
                && #[trigger] decode.ensures((trace.last(),rows@[j].0,rows@[j].1),Ok((middle,record,payload))) ==>
                accept.requires((middle,rows@[j].0,rows@[j].1,record,payload)),
        decreases rows.len()-i,
    {
        let (id,location)=rows[i];
        let (middle,record,payload)=decode(state,id,location)?;
        let ghost observed=middle;
        state=accept(middle,id,location,record,payload)?;
        proof {
            let next=states.push(state);
            let reads=decoded.push(observed);
            let prefix=rows@.take(i as int+1);
            assert forall|j:int| #![trigger prefix[j]] 0<=j<prefix.len() implies
                sent_state(prefix[j],next[j],reads[j],next[j+1],decode,accept) by {
                if j<i {
                    assert(prefix[j]==rows@.take(i as int)[j]);
                    assert(next[j]==states[j] && next[j+1]==states[j+1] && reads[j]==decoded[j]);
                } else {
                    assert(prefix[j]==(id,location));
                    assert(next[j]==states.last() && reads[j]==observed && next[j+1]==state);
                }
            }
            assert(delivered_state(prefix,next,reads,decode,accept));
            states=next;decoded=reads;
        }
        i=i.saturating_add(1);
    }
    assert(rows@.take(i as int) =~= rows@);
    Ok((state,Ghost((states,decoded))))
}
}
