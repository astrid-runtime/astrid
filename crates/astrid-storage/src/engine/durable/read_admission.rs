//! Recheck a loaded record against the current arena before offering it to the cache.
use super::{ArenaLocation, ObjectId, ObjectRecord, ReadSnapshot, RootState};
use std::{collections::BTreeMap, sync::Arc};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq},
    std_specs::btree::btree_map_inv,
};

verus! {

/// A read may enter authoritative recovery at most once across its attempts.
pub(super) struct RecoveryScope {
    entered: bool,
}

impl RecoveryScope {
    pub(super) closed spec fn entered(&self) -> bool { self.entered }

    pub(super) fn try_enter(&mut self) -> (accepted:bool)
        ensures accepted == !old(self).entered(), final(self).entered(),
    {
        if self.entered { return false; }
        self.entered = true;
        true
    }

    pub(super) const fn new() -> (out:Self)
        ensures !out.entered(),
    {
        Self { entered:false }
    }
}

/// Preserve exactly the selected shared record when returning an owned result.
pub(super) fn owned_read<E>(
    selected: Result<Option<std::sync::Arc<super::ObjectRecord>>,E>,
) -> (out: Result<Option<super::ObjectRecord>,E>)
    ensures match selected {
        Err(error) => out == Err(error),
        Ok(None) => out == Ok(None),
        Ok(Some(record)) => out matches Ok(Some(owned)) && owned.same_contents(&*record),
    },
{
    let Some(record) = selected? else { return Ok(None); };
    Ok(Some(record.owned_record()))
}

pub(super) const LIFECYCLE_USABLE: u8 = 0;
pub(super) const LIFECYCLE_CLOSED: u8 = 2;

/// Serve a cached value only after lifecycle admission has succeeded.
pub(super) fn with_usable_cache<T,E,R,F>(
    observed:u8,closed:E,recover:R,probe:F,
) -> (out:Result<T,E>)
    where R:FnOnce()->Result<(),E>,F:FnOnce()->T,
    requires observed != LIFECYCLE_CLOSED && observed != LIFECYCLE_USABLE ==> recover.requires(()),
        (observed == LIFECYCLE_USABLE || observed != LIFECYCLE_CLOSED && recover.ensures((),Ok(()))) ==>
            probe.requires(()),
    ensures match out {
        Ok(value) => observed != LIFECYCLE_CLOSED &&
            (observed == LIFECYCLE_USABLE || recover.ensures((),Ok(()))) && probe.ensures((),value),
        Err(error) => observed == LIFECYCLE_CLOSED && error == closed ||
            observed != LIFECYCLE_CLOSED && observed != LIFECYCLE_USABLE && recover.ensures((),Err(error)),
    },
{
    match observed {
        LIFECYCLE_USABLE => {},
        LIFECYCLE_CLOSED => return Err(closed),
        _ => recover()?,
    }
    Ok(probe())
}

/// Bind an admitted cache hit to the exact requester and object supplied by the caller.
pub(super) fn probe_object<P,T,E,R,F>(
    observed:u8,closed:E,owner:&P,object:ObjectId,recover:R,probe:F,
) -> (out:Result<Option<T>,E>)
    where R:FnOnce()->Result<(),E>,F:FnOnce(&P,ObjectId)->Option<T>,
    requires observed != LIFECYCLE_CLOSED && observed != LIFECYCLE_USABLE ==> recover.requires(()),
        (observed == LIFECYCLE_USABLE || observed != LIFECYCLE_CLOSED && recover.ensures((),Ok(()))) ==>
            probe.requires((owner,object)),
    ensures match out {
        Ok(result) => observed != LIFECYCLE_CLOSED &&
            (observed == LIFECYCLE_USABLE || recover.ensures((),Ok(()))) &&
            probe.ensures((owner,object),result),
        Err(error) => observed == LIFECYCLE_CLOSED && error == closed ||
            observed != LIFECYCLE_CLOSED && observed != LIFECYCLE_USABLE && recover.ensures((),Err(error)),
    },
{
    let cached = || -> (out:Option<T>)
        requires probe.requires((owner,object)),
        ensures probe.ensures((owner,object),out),
    {
        probe(owner,object)
    };
    with_usable_cache(observed,closed,recover,cached)
}

/// The opened file and its generation are replaced together under the reader lock.
#[derive(Debug)]
pub(super) struct Reader<F> {
    pub(super) file:F,
    pub(super) generation:u64,
}

impl<F> Reader<F> {
    /// Pair the reopened file with the next generation of the writer state.
    pub(super) fn recovered(file: F, previous: u64) -> (reader: Self)
        ensures reader.file == file, reader.generation != previous,
            reader.generation == if previous == u64::MAX { 0 } else { previous + 1 },
    {
        let generation = previous.wrapping_add(1);
        Self { file, generation }
    }

    pub(super) fn generation(&self) -> (generation: u64)
        ensures generation == self.generation,
    {
        self.generation
    }

    pub(super) fn read<'a,R,E,D:FnOnce(&'a F,ObjectId,ArenaLocation)->Result<R,E>>(
        &'a self,expected:u64,id:ObjectId,location:ArenaLocation,decode:D,
    ) -> (out:Result<Option<R>,E>)
        requires self.generation == expected ==> decode.requires((&self.file,id,location)),
        ensures match out {
            Ok(None) => self.generation != expected,
            Ok(Some(r)) => self.generation == expected && decode.ensures((&self.file,id,location),Ok(r)),
            Err(e) => self.generation == expected && decode.ensures((&self.file,id,location),Err(e)),
        },
    {
        if self.generation != expected {return Ok(None);}
        Ok(Some(decode(&self.file,id,location)?))
    }
}

pub(super) fn retain<P,R,C,M,F>(principal:&P,id:ObjectId,observed:u64,current:u64,
    record:R,present:M,insert:F) -> (out:Option<C>)
    where M:FnOnce(ObjectId)->bool, F:FnOnce(&P,ObjectId,R)->C,
    requires observed == current ==> present.requires((id,)),
        observed == current && present.ensures((id,),true) ==> insert.requires((principal,id,record)),
    ensures match out {
        None => observed != current || present.ensures((id,),false),
        Some(kept) => observed == current && present.ensures((id,),true) &&
            insert.ensures((principal,id,record),kept),
    },
{
    if observed != current || !present(id) { return None; }
    Some(insert(principal,id,record))
}
/// Publish a loaded object only while the guarded generation and membership still agree.
pub(super) fn retain_indexed<P,L,W,R,C,F>(
    principal:&P,id:ObjectId,generations:(u64,u64),record:R,
    index:&BTreeMap<ObjectId,L>,pending:&BTreeMap<ObjectId,W>,insert:F,
) -> (out:Option<C>)
    where F:FnOnce(&P,ObjectId,R)->C,
    requires btree_map_inv(index),btree_map_inv(pending),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        generations.0 == generations.1 && (index@.contains_key(id) || pending@.contains_key(id)) ==>
            insert.requires((principal,id,record)),
    ensures out.is_some() == (generations.0 == generations.1 &&
        (index@.contains_key(id) || pending@.contains_key(id))),
        out matches Some(kept) ==> insert.ensures((principal,id,record),kept),
{
    let present = |key:ObjectId| -> (out:bool)
        ensures out == (index@.contains_key(key) || pending@.contains_key(key)),
    {
        index.contains_key(&key) || pending.contains_key(&key)
    };
    retain(principal,id,generations.0,generations.1,record,present,insert)
}

/// Bind retention to the exact acquired writer guard, address and candidate.
pub(super) fn retain_guarded<P,G,R,C,E,Keep>(
    acquired:Result<G,E>,principal:&P,id:ObjectId,generation:u64,record:R,keep:Keep,
) -> (out:Result<Option<C>,E>)
    where Keep:FnOnce(G,&P,ObjectId,u64,R)->Option<C>,
    requires acquired matches Ok(guard) ==> keep.requires((guard,principal,id,generation,record)),
    ensures match acquired {
        Err(error) => out == Err(error),
        Ok(guard) => out matches Ok(kept) && keep.ensures((guard,principal,id,generation,record),kept),
    },
{
    Ok(keep(acquired?,principal,id,generation,record))
}

pub(super) enum Attempt<C> { Missing, Retry, Found(C) }

/// Translate one attempt into a reply or another snapshot iteration.
pub(super) fn finish_attempt<T>(
    attempt: Attempt<T>,
) -> (out: core::ops::ControlFlow<Option<T>>)
    ensures out == match attempt {
        Attempt::Found(record) => core::ops::ControlFlow::Break(Some(record)),
        Attempt::Missing => core::ops::ControlFlow::Break(None),
        Attempt::Retry => core::ops::ControlFlow::Continue(()),
    },
{
    match attempt {
        Attempt::Found(record) => core::ops::ControlFlow::Break(Some(record)),
        Attempt::Missing => core::ops::ControlFlow::Break(None),
        Attempt::Retry => core::ops::ControlFlow::Continue(()),
    }
}

/// Each retry resumes with the state returned by that exact read attempt.
pub(super) open spec fn retry_trace<P,S,T,E,Probe,Read>(
    owner:&P,id:ObjectId,initial:S,current:S,probe:Probe,read:Read,steps:Seq<(S,S)>,
) -> bool
    where Probe:Fn(S,&P,ObjectId)->Result<(S,Option<T>),E>,
        Read:Fn(S,&P,ObjectId)->Result<(S,Attempt<T>),E>,
{
    &&& forall|i:int| 0 <= i < steps.len() ==> {
        let step = #[trigger] steps[i];
        let before = if i == 0 { initial } else { steps[i-1].1 };
        probe.ensures((before,owner,id),Ok((step.0,None)))
            && read.ensures((step.0,owner,id),Ok((step.1,Attempt::Retry)))
    }
    &&& current == if steps.len() == 0 { initial } else { steps.last().1 }
}

/// Run point reads until the exact owner and object have a terminal observation.
#[verifier::exec_allows_no_decreases_clause]
pub(super) fn read_until_current<P,S,T,E,Probe,Read>(
    owner:&P,id:ObjectId,state:S,probe:Probe,read:Read,
) -> (out:Result<Option<T>,E>)
    where Probe:Fn(S,&P,ObjectId)->Result<(S,Option<T>),E>,
        Read:Fn(S,&P,ObjectId)->Result<(S,Attempt<T>),E>,
    requires forall|s:S| #[trigger] probe.requires((s,owner,id)),
        forall|s:S| #[trigger] read.requires((s,owner,id)),
    ensures match out {
        Ok(Some(record)) => (exists|before:S,after:S,steps:Seq<(S,S)>|
            probe.ensures((before,owner,id),Ok((after,Some(record)))) && retry_trace(owner,id,state,before,probe,read,steps)) ||
            (exists|before:S,after_probe:S,after_read:S,steps:Seq<(S,S)>|
            probe.ensures((before,owner,id),Ok((after_probe,None))) && retry_trace(owner,id,state,before,probe,read,steps) &&
                read.ensures((after_probe,owner,id),Ok((after_read,Attempt::Found(record))))),
        Ok(None) => exists|before:S,after_probe:S,after_read:S,steps:Seq<(S,S)>|
            probe.ensures((before,owner,id),Ok((after_probe,None))) && retry_trace(owner,id,state,before,probe,read,steps) &&
            read.ensures((after_probe,owner,id),Ok((after_read,Attempt::Missing))),
        Err(error) => (exists|before:S,steps:Seq<(S,S)>|
            probe.ensures((before,owner,id),Err(error)) && retry_trace(owner,id,state,before,probe,read,steps)) ||
            (exists|before:S,after_probe:S,steps:Seq<(S,S)>|
            probe.ensures((before,owner,id),Ok((after_probe,None))) && retry_trace(owner,id,state,before,probe,read,steps) &&
                read.ensures((after_probe,owner,id),Err(error))),
    },
{
    let (_,record)=read_until_current_state(owner,id,state,probe,read)?;
    Ok(record)
}

/// Run point reads until the exact owner and object have a terminal observation.
#[verifier::exec_allows_no_decreases_clause]
pub(super) fn read_until_current_state<P,S,T,E,Probe,Read>(
    owner:&P,id:ObjectId,state:S,probe:Probe,read:Read,
) -> (out:Result<(S,Option<T>),E>)
    where Probe:Fn(S,&P,ObjectId)->Result<(S,Option<T>),E>,
        Read:Fn(S,&P,ObjectId)->Result<(S,Attempt<T>),E>,
    requires forall|s:S| #[trigger] probe.requires((s,owner,id)),
        forall|s:S| #[trigger] read.requires((s,owner,id)),
    ensures match out {
        Ok((terminal,Some(record))) => (exists|before:S,after:S,steps:Seq<(S,S)>|
            after==terminal && probe.ensures((before,owner,id),Ok((after,Some(record)))) && retry_trace(owner,id,state,before,probe,read,steps)) ||
            (exists|before:S,after_probe:S,after_read:S,steps:Seq<(S,S)>|
            probe.ensures((before,owner,id),Ok((after_probe,None))) && retry_trace(owner,id,state,before,probe,read,steps) &&
                after_read==terminal && read.ensures((after_probe,owner,id),Ok((after_read,Attempt::Found(record))))),
        Ok((terminal,None)) => exists|before:S,after_probe:S,after_read:S,steps:Seq<(S,S)>|
            probe.ensures((before,owner,id),Ok((after_probe,None))) && retry_trace(owner,id,state,before,probe,read,steps) &&
            after_read==terminal && read.ensures((after_probe,owner,id),Ok((after_read,Attempt::Missing))),
        Err(error) => (exists|before:S,steps:Seq<(S,S)>|
            probe.ensures((before,owner,id),Err(error)) && retry_trace(owner,id,state,before,probe,read,steps)) ||
            (exists|before:S,after_probe:S,steps:Seq<(S,S)>|
            probe.ensures((before,owner,id),Ok((after_probe,None))) && retry_trace(owner,id,state,before,probe,read,steps) &&
                read.ensures((after_probe,owner,id),Err(error))),
    },
{
    let mut current = state;
    let ghost mut steps = Seq::<(S,S)>::empty();
    loop
        invariant retry_trace(owner,id,state,current,probe,read,steps),
            forall|s:S| #[trigger] probe.requires((s,owner,id)),
            forall|s:S| #[trigger] read.requires((s,owner,id)),
    {
        let ghost before = current;
        let (after_probe,cached) = probe(current,owner,id)?;
        if let Some(record) = cached {
            return Ok((after_probe,Some(record)));
        }
        let ghost probed = after_probe;
        let (after_read,attempt) = read(after_probe,owner,id)?;
        assert(probe.ensures((before,owner,id),Ok((probed,None))));
        let ghost observed = attempt;
        let ghost finished = after_read;
        match finish_attempt(attempt) {
            core::ops::ControlFlow::Break(record) => {
                proof {
                    match record {
                        Some(_) => assert(observed == Attempt::Found(record.unwrap())),
                        None => assert(observed == Attempt::Missing),
                    }
                    assert(read.ensures((probed,owner,id),Ok((finished,observed))));
                }
                return Ok((after_read,record));
            },
            core::ops::ControlFlow::Continue(()) => {
                proof {
                    let next = steps.push((probed,finished));
                    assert forall|i:int| 0 <= i < next.len() implies {
                        let step = #[trigger] next[i];
                        let prior = if i == 0 { state } else { next[i-1].1 };
                        probe.ensures((prior,owner,id),Ok((step.0,None)))
                            && read.ensures((step.0,owner,id),Ok((step.1,Attempt::Retry)))
                    } by {
                        if i == steps.len() {
                            assert(observed == Attempt::Retry);
                            assert(read.ensures((probed,owner,id),Ok((finished,observed))));
                        } else {
                            assert(next[i] == steps[i]);
                        }
                    }
                    steps = next;
                }
                current = after_read;
            },
        }
    }
}

pub(super) open spec fn offered<R,L,E,D:FnOnce(u64,ObjectId,L)->Result<Option<R>,E>>(
    id:ObjectId,generation:u64,pending:Option<R>,location:Option<L>,read:D,r:R,
) -> bool {
    match pending {
        Some(p) => r == p,
        None => location matches Some(loc) && read.ensures((generation,id,loc),Ok(Some(r))),
    }
}

/// Bind the record to the exact resource state returned by a snapshot decode.
pub(super) open spec fn offered_state<S,E,D>(initial:S,after:S,
    snapshot:ReadSnapshot<ObjectId,ArenaLocation>,read:D,record:ObjectRecord) -> bool
    where D:FnOnce(S,u64,ObjectId,ArenaLocation)->Result<(S,Option<ObjectRecord>),E>,
{
    match snapshot.pending {
        Some(pending)=>after==initial && record==pending,
        None=>snapshot.location matches Some(loc)
            && read.ensures((initial,snapshot.generation,snapshot.id,loc),Ok((after,Some(record)))),
    }
}

/// Preserve owned decoding resources through pending, missing and retry paths.
pub(super) fn attempt_snapshot_state<P,S,C,E,D,F>(
    principal:&P,state:S,snapshot:ReadSnapshot<ObjectId,ArenaLocation>,read:D,retain:F,
) -> (out:Result<(S,Attempt<C>),E>)
    where D:FnOnce(S,u64,ObjectId,ArenaLocation)->Result<(S,Option<ObjectRecord>),E>,
        F:FnOnce(&P,ObjectId,u64,ObjectRecord)->Result<Option<C>,E>,
    requires snapshot.pending.is_none() ==> (snapshot.location matches Some(loc) ==>
        read.requires((state,snapshot.generation,snapshot.id,loc))),
        forall|after:S,r:ObjectRecord| #[trigger] offered_state(state,after,snapshot,read,r) ==>
            retain.requires((principal,snapshot.id,snapshot.generation,r)),
    ensures match out {
        Ok((after,Attempt::Missing))=>after==state && snapshot.pending.is_none() && snapshot.location.is_none(),
        Ok((after,Attempt::Found(value)))=>exists|r:ObjectRecord|
            #[trigger] offered_state(state,after,snapshot,read,r)
            && retain.ensures((principal,snapshot.id,snapshot.generation,r),Ok(Some(value))),
        Ok((after,Attempt::Retry))=>(snapshot.pending.is_none() && (snapshot.location matches Some(loc)
            && read.ensures((state,snapshot.generation,snapshot.id,loc),Ok((after,None)))))
            || exists|r:ObjectRecord| #[trigger] offered_state(state,after,snapshot,read,r)
                && retain.ensures((principal,snapshot.id,snapshot.generation,r),Ok(None)),
        Err(error)=>(snapshot.pending.is_none() && (snapshot.location matches Some(loc)
            && read.ensures((state,snapshot.generation,snapshot.id,loc),Err(error))))
            || exists|after:S,r:ObjectRecord| #[trigger] offered_state(state,after,snapshot,read,r)
                && retain.ensures((principal,snapshot.id,snapshot.generation,r),Err(error)),
    },
{
    let id=snapshot.id;
    let generation=snapshot.generation;
    let (after,record)=if let Some(record)=snapshot.pending { (state,record) } else {
        let Some(location)=snapshot.location else {return Ok((state,Attempt::Missing));};
        let (after,record)=read(state,generation,id,location)?;
        let Some(record)=record else {return Ok((after,Attempt::Retry));};
        (after,record)
    };
    assert(offered_state(state,after,snapshot,read,record));
    let kept=retain(principal,id,generation,record)?;
    Ok((after,match kept {Some(value)=>Attempt::Found(value),None=>Attempt::Retry}))
}

/// Route the captured object, generation and body through the same read attempt.
pub(super) fn attempt_snapshot<P,C,E,D,F>(
    principal:&P,snapshot:ReadSnapshot<ObjectId,ArenaLocation>,read:D,retain:F,
) -> (out:Result<Attempt<C>,E>)
    where D:FnOnce(u64,ObjectId,ArenaLocation)->Result<Option<ObjectRecord>,E>,
        F:FnOnce(&P,ObjectId,u64,ObjectRecord)->Result<Option<C>,E>,
    requires snapshot.pending.is_none() ==> (snapshot.location matches Some(loc) ==>
        read.requires((snapshot.generation,snapshot.id,loc))),
        forall|r:ObjectRecord| #[trigger] offered(snapshot.id,snapshot.generation,snapshot.pending,snapshot.location,read,r) ==>
            retain.requires((principal,snapshot.id,snapshot.generation,r)),
    ensures match out {
        Ok(Attempt::Missing) => snapshot.pending.is_none() && snapshot.location.is_none(),
        Ok(Attempt::Found(c)) => exists|r:ObjectRecord|
            #[trigger] offered(snapshot.id,snapshot.generation,snapshot.pending,snapshot.location,read,r) &&
            retain.ensures((principal,snapshot.id,snapshot.generation,r),Ok(Some(c))),
        Ok(Attempt::Retry) => (snapshot.pending.is_none() && (snapshot.location matches Some(loc) &&
            read.ensures((snapshot.generation,snapshot.id,loc),Ok(None)))) ||
            exists|r:ObjectRecord| #[trigger] offered(snapshot.id,snapshot.generation,snapshot.pending,snapshot.location,read,r) &&
                retain.ensures((principal,snapshot.id,snapshot.generation,r),Ok(None)),
        Err(e) => (snapshot.pending.is_none() && (snapshot.location matches Some(loc) &&
            read.ensures((snapshot.generation,snapshot.id,loc),Err(e)))) ||
            exists|r:ObjectRecord| #[trigger] offered(snapshot.id,snapshot.generation,snapshot.pending,snapshot.location,read,r) &&
                retain.ensures((principal,snapshot.id,snapshot.generation,r),Err(e)),
    },
{
    let decode=|():(),generation:u64,id:ObjectId,loc:ArenaLocation|
        -> (out:Result<((),Option<ObjectRecord>),E>)
        requires read.requires((generation,id,loc)),
        ensures match out {
            Ok(((),record))=>read.ensures((generation,id,loc),Ok(record)),
            Err(error)=>read.ensures((generation,id,loc),Err(error)),
        },
    { Ok(((),read(generation,id,loc)?)) };
    proof {
        assert forall|after:(),record:ObjectRecord| #[trigger] offered_state((),after,snapshot,decode,record)
            implies offered(snapshot.id,snapshot.generation,snapshot.pending,snapshot.location,read,record) by {
            if snapshot.pending.is_none() {
                let loc=snapshot.location.unwrap();
                assert(decode.ensures(((),snapshot.generation,snapshot.id,loc),Ok(((),Some(record)))));
            }
        }
    }
    let ((),attempt)=attempt_snapshot_state(principal,(),snapshot,decode,retain)?;
    Ok(attempt)
}

/// Select the requested snapshot while holding the acquired engine guard.
pub(super) fn capture_guarded<G,S,E,Select>(
    acquired:Result<G,E>,id:ObjectId,select:Select,
) -> (out:Result<S,E>)
    where Select:FnOnce(G,ObjectId)->S,
    requires acquired matches Ok(guard) ==> select.requires((guard,id)),
    ensures match acquired {
        Err(error) => out == Err(error),
        Ok(guard) => out matches Ok(snapshot) && select.ensures((guard,id),snapshot),
    },
{
    Ok(select(acquired?,id))
}

/// Capture the requested index entry and release only that entry to its reader.
pub(super) fn with_object_snapshot<State, S, T, E, Capture, Read>(
    id: ObjectId, state: State, capture: Capture, read: Read,
) -> (out: Result<T, E>)
    where Capture: FnOnce(State, ObjectId) -> Result<(State, S), E>,
        Read: FnOnce(State, S) -> Result<T, E>,
    requires capture.requires((state, id)),
        forall|after: State, snapshot: S| #[trigger] capture.ensures((state, id), Ok((after, snapshot)))
            ==> read.requires((after, snapshot)),
    ensures (out matches Err(error) && capture.ensures((state, id), Err(error)))
        || exists|after: State, snapshot: S| #[trigger] capture.ensures((state, id), Ok((after, snapshot)))
            && #[trigger] read.ensures((after, snapshot), out),
{
    let (after, snapshot) = capture(state, id)?;
    let result = read(after, snapshot);
    assert(capture.ensures((state, id), Ok((after, snapshot))));
    result
}

/// Retained after the durable frontier and root publication. Cache warming
/// must still match the principal's root, the arena generation and placement.
pub(super) struct PublishedCommitPayload {
    pub(super) root: RootState,
    pub(super) arena_generation: u64,
    pub(super) location: ArenaLocation,
    pub(super) payload: Arc<[u8]>,
}

impl PublishedCommitPayload {
    pub(super) open spec fn current<P>(&self,owner:P,generation:u64,roots:Map<P,RootState>,index:Map<ObjectId,ArenaLocation>) -> bool {
        &&& self.arena_generation == generation
        &&& roots.contains_key(owner) && roots[owner] == self.root
        &&& index.contains_key(self.root.commit) && index[self.root.commit] == self.location
    }

    pub(super) fn prepare<H,D>(&self,checksum:H,confirm:D) -> (out:Option<WarmRecord<'_>>)
        where H:FnOnce(u64,&[u8])->[u8;32],D:FnOnce(&[u8],ObjectId)->Option<ObjectRecord>,
        requires checksum.requires(((*self.payload).len() as u64,&*self.payload)),
            confirm.requires((&*self.payload,self.root.commit)),
        ensures ({
            let b = &*self.payload;
            match out {
                Some(w) => w.parts().0 == *self && b.len() == self.location.payload_len &&
                    checksum.ensures((self.location.payload_len,b),self.location.checksum) &&
                    confirm.ensures((b,self.root.commit),Some(w.parts().1)),
                None => b.len() != self.location.payload_len ||
                    (exists|s:[u8;32]| #[trigger] checksum.ensures((self.location.payload_len,b),s) && s != self.location.checksum) ||
                    confirm.ensures((b,self.root.commit),None),
            }
        }),
    {
        let bytes:&[u8] = &self.payload;
        let len = u64::try_from(bytes.len()).ok()?;
        if len != self.location.payload_len {return None;}
        let sum = checksum(len,bytes);
        if sum.as_slice() != self.location.checksum.as_slice() {return None;}
        assert(sum =~= self.location.checksum);
        Some(WarmRecord { published:self, record:confirm(bytes,self.root.commit)? })
    }
}

pub(super) struct WarmRecord<'a> {
    published:&'a PublishedCommitPayload,
    record:ObjectRecord,
}

impl WarmRecord<'_> {
    pub(super) closed spec fn parts(&self) -> (PublishedCommitPayload,ObjectRecord) {(*self.published,self.record)}

    pub(super) fn warm<P:Ord,C,F>(self,owner:&P,generation:u64,roots:&BTreeMap<P,RootState>,
        index:&BTreeMap<ObjectId,ArenaLocation>,insert:F) -> (out:Option<C>)
        where F:FnOnce(&P,ObjectId,ObjectRecord)->C,
        requires btree_map_inv(roots),btree_map_inv(index),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
            obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
            self.parts().0.current(*owner,generation,roots@,index@) ==> insert.requires((owner,self.parts().0.root.commit,self.parts().1)),
        ensures out.is_some() == self.parts().0.current(*owner,generation,roots@,index@),
            out matches Some(c) ==> insert.ensures((owner,self.parts().0.root.commit,self.parts().1),c),
    {
        let p = self.published;
        if generation != p.arena_generation {return None;}
        let published = roots.get(owner)?;
        if !p.root.same(*published) {return None;}
        let loc = index.get(&p.root.commit)?;
        if loc.offset != p.location.offset || loc.payload_len != p.location.payload_len ||
            loc.checksum.as_slice() != p.location.checksum.as_slice() {return None;}
        assert(loc.checksum =~= p.location.checksum);
        Some(insert(owner,p.root.commit,self.record))
    }
}
}
