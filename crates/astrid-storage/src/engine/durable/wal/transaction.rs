//! Accumulate descriptors until the scanner commits this exact transaction.
use super::commit_wire::{AdmittedCommit, WalCommitDescriptor};
use vstd::prelude::*;

verus! {

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(super) struct Origin {
    pub(super) sequence: u64,
    pub(super) offset: u64,
}

pub(super) struct Batch<O,R> {
    origin: Origin,
    pub(super) objects: Vec<O>,
    pub(super) roots: Vec<R>,
}

pub(super) enum Event<O,R> {
    Begin(Origin),
    Object(O),
    Root(R),
    Commit(AdmittedCommit,WalCommitDescriptor),
    Tail,
    Eof,
}

pub(super) enum Step<O,R> {
    Pending(Batch<O,R>),
    Committed(Batch<O,R>,WalCommitDescriptor),
    End,
}

pub(super) enum Error { Nested, ObjectBeforeBegin, RootBeforeBegin, CommitBeforeBegin, Mismatch, Unfinished }

#[cfg(verus_keep_ghost)]
pub(super) ghost struct Contents<O,R> {
    pub origin: Origin,
    pub objects: Seq<O>,
    pub roots: Seq<R>,
}

impl<O,R> Batch<O,R> {
    pub(super) fn objects(&self) -> (records:&[O])
        ensures records@ == self.contents().objects,
    { self.objects.as_slice() }

    pub(super) fn roots(&self) -> (records:&[R])
        ensures records@ == self.contents().roots,
    { self.roots.as_slice() }

    pub(super) closed spec fn contents(&self) -> Contents<O,R> {
        Contents { origin: self.origin, objects: self.objects@, roots: self.roots@ }
    }
}

pub(super) open spec fn matches_commit<O,R>(group: Contents<O,R>, origin: Origin, objects: u64, roots: u64) -> bool {
    group.origin == origin && roots > 0 && group.objects.len() == objects && group.roots.len() == roots
}

/// Reread through the scanner's own reader, then restore that reader to
/// the scanner frontier before returning the payload result.
pub(super) fn reread_payload<R,T,E>(
    reader:R,frontier:u64,
    read:impl FnOnce(R)->Result<(R,T),E>,
    restore:impl FnOnce(R,u64)->Result<R,E>,
) -> (out:Result<(R,T,Ghost<R>),E>)
    requires read.requires((reader,)),
        forall|r:R,t:T| #[trigger] read.ensures((reader,),Ok((r,t)))
            ==> restore.requires((r,frontier)),
    ensures out matches Ok((restored,value,after_read)) ==>
        read.ensures((reader,),Ok((after_read@,value)))
        && restore.ensures((after_read@,frontier),Ok(restored)),
{
    let (reader,value)=read(reader)?;
    let ghost after_read=reader;
    let restored=restore(reader,frontier)?;
    Ok((restored,value,Ghost(after_read)))
}

/// Carry the committed descriptor through seek, decoding and identity checking.
pub(super) fn reread_object<R,D:Copy,I,T,E>(
    reader:R,descriptor:D,
    seek:impl FnOnce(R,D)->Result<R,E>,
    decode:impl FnOnce(R,D)->Result<(I,T),E>,
    matches:impl FnOnce(D,&I)->bool,
    mismatch:impl FnOnce()->E,
) -> (out:Result<(I,T,Ghost<R>),E>)
    requires seek.requires((reader,descriptor)),
        forall|r:R| #[trigger] seek.ensures((reader,descriptor),Ok(r))
            ==> decode.requires((r,descriptor)),
        forall|r:R,id:I,value:T| #[trigger] decode.ensures((r,descriptor),Ok((id,value)))
            ==> matches.requires((descriptor,&id)),
        mismatch.requires(()),
    ensures out matches Ok((id,value,positioned)) ==>
        seek.ensures((reader,descriptor),Ok(positioned@))
        && decode.ensures((positioned@,descriptor),Ok((id,value)))
        && matches.ensures((descriptor,&id),true),
{
    let positioned=seek(reader,descriptor)?;
    let ghost at_record=positioned;
    let (id,value)=decode(positioned,descriptor)?;
    if !matches(descriptor,&id) {
        return Err(mismatch());
    }
    Ok((id,value,Ghost(at_record)))
}

pub(super) type CollectedBatch<S,O,R,E> = Result<(S,Option<(Batch<O,R>,WalCommitDescriptor)>,Ghost<(S,Event<O,R>)>),E>;

/// Obtain the next complete transaction without exposing an unfinished batch.
pub(super) fn collect_batch<S,O,R,E>(
    scanner:S,
    next:impl Fn(S)->Result<(S,Event<O,R>),E>,
    invalid:impl Fn(Error)->E,
    Ghost(remaining):Ghost<spec_fn(S)->nat>,
) -> (out:CollectedBatch<S,O,R,E>)
    requires
        forall|s:S| #[trigger] next.requires((s,)),
        forall|e:Error| #[trigger] invalid.requires((e,)),
        forall|s:S,n:S,e:Event<O,R>| #[trigger] next.ensures((s,),Ok((n,e)))
            ==> remaining(n)<remaining(s),
    ensures out matches Ok((scanner,batch,observed)) ==>
        next.ensures((observed@.0,),Ok((scanner,observed@.1)))
        && match batch {
            Some((b,descriptor)) => observed@.1 matches Event::Commit(commit,observed_descriptor)
                && descriptor==observed_descriptor
                && matches_commit(b.contents(),Origin {
                    offset:commit.begin(),sequence:commit.marker().counts.sequence,
                },commit.marker().counts.objects,commit.marker().counts.roots),
            None => (observed@.1 matches Event::Tail) || (observed@.1 matches Event::Eof),
        },
{
    let mut scanner=scanner;
    let mut pending=None;
    loop
        invariant
            forall|s:S| #[trigger] next.requires((s,)),
            forall|e:Error| #[trigger] invalid.requires((e,)),
            forall|s:S,n:S,e:Event<O,R>| #[trigger] next.ensures((s,),Ok((n,e)))
                ==> remaining(n)<remaining(s),
        decreases remaining(scanner),
    {
        let ghost before=scanner;
        let (advanced,event)=next(scanner)?;
        let ghost observed=event;
        let step=match advance(pending,event) {
            Ok(step)=>step,
            Err(error)=>return Err(invalid(error)),
        };
        match step {
            Step::Pending(batch) => {
                scanner=advanced;
                pending=Some(batch);
            },
            Step::Committed(batch,descriptor) => return Ok((advanced,Some((batch,descriptor)),Ghost((before,observed)))),
            Step::End => return Ok((advanced,None,Ghost((before,observed)))),
        }
    }
}

pub(super) fn advance<O,R>(pending: Option<Batch<O,R>>, event: Event<O,R>)
    -> (result: Result<Step<O,R>,Error>)
    ensures
        match event {
            Event::Begin(origin) => match pending {
                None => result matches Ok(Step::Pending(b)) && b.contents() == (Contents { origin, objects: Seq::empty(), roots: Seq::empty() }),
                Some(_) => result matches Err(Error::Nested),
            },
            Event::Object(object) => match pending {
                None => result matches Err(Error::ObjectBeforeBegin),
                Some(p) => result matches Ok(Step::Pending(b)) && b.contents() ==
                    (Contents { objects: p.contents().objects.push(object), ..p.contents() }),
            },
            Event::Root(root) => match pending {
                None => result matches Err(Error::RootBeforeBegin),
                Some(p) => result matches Ok(Step::Pending(b)) && b.contents() ==
                    (Contents { roots: p.contents().roots.push(root), ..p.contents() }),
            },
            Event::Commit(commit,descriptor) => match pending {
                None => result matches Err(Error::CommitBeforeBegin),
                Some(p) => if matches_commit(p.contents(), Origin { offset:commit.begin(), sequence: commit.marker().counts.sequence }, commit.marker().counts.objects, commit.marker().counts.roots) {
                    result matches Ok(Step::Committed(b,retained)) && b == p && retained==descriptor
                } else { result matches Err(Error::Mismatch) },
            },
            Event::Tail => result matches Ok(Step::End),
            Event::Eof => if pending.is_some() { result matches Err(Error::Unfinished) } else { result matches Ok(Step::End) },
        },
{
    match event {
        Event::Begin(origin) => {
            if pending.is_some() { return Err(Error::Nested); }
            Ok(Step::Pending(Batch { origin, objects: Vec::new(), roots: Vec::new() }))
        },
        Event::Object(object) => {
            let mut batch = pending.ok_or(Error::ObjectBeforeBegin)?;
            batch.objects.push(object);
            Ok(Step::Pending(batch))
        },
        Event::Root(root) => {
            let mut batch = pending.ok_or(Error::RootBeforeBegin)?;
            batch.roots.push(root);
            Ok(Step::Pending(batch))
        },
        Event::Commit(commit,descriptor) => {
            let (offset,marker)=commit.parts();
            let counts = marker.counts();
            let batch = pending.ok_or(Error::CommitBeforeBegin)?;
            if batch.origin.sequence != counts.sequence || batch.origin.offset != offset ||
                counts.roots == 0 || batch.objects.len() as u128 != u128::from(counts.objects) || batch.roots.len() as u128 != u128::from(counts.roots) {
                return Err(Error::Mismatch);
            }
            Ok(Step::Committed(batch,descriptor))
        },
        Event::Tail => Ok(Step::End),
        Event::Eof => if pending.is_some() { Err(Error::Unfinished) } else { Ok(Step::End) },
    }
}

}
