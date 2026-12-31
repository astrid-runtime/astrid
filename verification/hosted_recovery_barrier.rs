//! Track canonical media from replay through the next buffered WAL resize.
use crate::recovery_barrier::{self as barrier,Error,Files,Target};
use vstd::prelude::*;
use crate::{ObjectId,RootState,recovered_closure as closure};
use std::collections::{BTreeMap,BTreeSet};
use vstd::{laws_cmp::{obeys_cmp,obeys_cmp_concrete_eq},std_specs::btree::btree_map_inv};

verus! {

/// Carry the actual WAL state through stabilization. Every error identifies the last attempted sync.
fn handoff<M:Files,W,V,F:FnOnce(W)->V>(files:&mut M,wal:W,finish:F) -> (out:Result<V,Error<M::Error>>)
    requires finish.requires((wal,)),old(files).pending().contains_key(Target::Arena),
        old(files).pending().contains_key(Target::Roots),
        old(files).has_representations() ==> old(files).pending().contains_key(Target::Representations),
    ensures ({
        let a = Target::Arena; let r = Target::Roots; let x = Target::Representations;
        let first = old(files).calls().push(a); let second = first.push(r); let third = second.push(x);
        match out {
            Ok(result) => {
                &&& finish.ensures((wal,),result)
                &&& old(files).volume_id().is_none() ==> final(files).durable()[a] == old(files).pending()[a]
                &&& old(files).volume_id().is_none() ==> final(files).durable()[r] == old(files).pending()[r]
                &&& if old(files).has_representations() {
                    final(files).calls() == third && (old(files).volume_id().is_none() ==> final(files).durable()[x] == old(files).pending()[x])
                } else {final(files).calls() == second && (old(files).volume_id().is_none() ==> final(files).durable().get(x) == old(files).durable().get(x))}
            },
            Err(Error::Arena(_)) => final(files).calls() == first,
            Err(Error::Roots(_)) => final(files).calls() == second,
            Err(Error::Representations(_)) => old(files).has_representations() && final(files).calls() == third,
        }
    }),
{
    let stable = barrier::stabilize(files,wal)?;
    Ok(stable.finish(finish))
}
/// Match the WAL to its canonical files, then observe the images at the actual
/// truncate attempt. On a volume the buffered flush makes the canonical writes stable.
fn checkpoint_resize<M:Files,W:Copy,S:crate::group_frontier::ResizeWal,F:FnOnce(W,&M)->S>(
    files:&mut M,wal:W,bind:F,target:Ghost<spec_fn(W)->(int,Seq<u8>)>,wal_bytes:Ghost<Seq<u8>>,previous:Ghost<Seq<(u64,crate::group_frontier::CanonicalImages)>>,length:u64)
    -> (out:Result<(S,Result<(),S::Error>),Error<M::Error>>)
    requires length<=wal_bytes@.len(),old(files).pending().contains_key(Target::Arena),
        old(files).pending().contains_key(Target::Roots),
        old(files).has_representations() ==> old(files).pending().contains_key(Target::Representations),
        forall|m:&M| #[trigger] bind.requires((wal,m)),
        forall|m:&M,s:S| #[trigger] bind.ensures((wal,m),s) ==> s.wal_target()==(target@)(wal) && s.buffered_image()==wal_bytes@ &&
            s.resizes()==previous@ && s.volume_wal()==m.volume_id().is_some() &&
            (m.volume_id() matches Some(id) ==> id==s.wal_target().0) &&
            s.canonical_pending()==m.pending() && s.canonical_stable()==m.durable(),
    ensures out matches Ok((s,result)) ==> {
        let attempts=s.resizes().skip(previous@.len() as int);
        &&& s.resizes()==previous@+attempts
        &&& s.wal_target()==(target@)(wal)
        &&& old(files).volume_id() matches Some(id) ==> s.wal_target().0==id
        &&& attempts.len()<=1
        &&& length==0 && attempts.len()==1 ==> canonical_images_at_wal_retirement(
            &s,old(files).pending()[Target::Arena],old(files).pending()[Target::Roots],previous@.len())
        &&& (result.is_ok() ==> attempts.len()==1 && s.buffered_image()==wal_bytes@.take(length as int))
        &&& attempts.len()==1 ==> {
            let snapshot=attempts[0].1;
            &&& attempts[0].0==length
            &&& snapshot.contains_key(Target::Arena) && snapshot.contains_key(Target::Roots)
            &&& old(files).has_representations() ==> snapshot.contains_key(Target::Representations)
            &&& snapshot[Target::Arena]==old(files).pending()[Target::Arena]
            &&& snapshot[Target::Roots]==old(files).pending()[Target::Roots]
            &&& old(files).has_representations() ==> snapshot[Target::Representations]==old(files).pending()[Target::Representations]
            &&& result.is_ok() ==> s.canonical_stable()==snapshot
        }
    },
{
    let prepared=barrier::stabilize(files,wal)?;
    let original=prepared.finish(|w:W| -> (out:W) ensures out==w, {w});
    let mut sink=bind(original,files);
    let ghost before_resize=sink;
    let result=crate::group_frontier::resize_buffered(&mut sink,length);
    proof {
        let calls=sink.resizes();
        if calls.len()>previous@.len() {
            assert(calls.skip(previous@.len() as int) =~= seq![calls.last()]);
        } else {assert(calls.skip(previous@.len() as int) =~= Seq::empty());}
        assert(calls =~= previous@+calls.skip(previous@.len() as int));
        if length==0 && calls.len()>previous@.len() {
            let snapshot=calls.last().1;
            assert(snapshot.get(Target::Arena)==Some(before_resize.canonical_pending()[Target::Arena]));
            assert(snapshot.get(Target::Roots)==Some(before_resize.canonical_pending()[Target::Roots]));
        }
    }
    Ok((sink,result))
}

/// Preserve the committed bytes through the same resume and buffered resize used by the writer.
fn resume_committed_prefix<S:crate::group_frontier::ResizeWal,End,Seek,Short>(
    sink:S,offset:u64,end:End,seek:Seek,short:Short,
) -> (out:Result<S,S::Error>)
    where End:FnOnce(S)->Result<(S,u64),S::Error>,
        Seek:FnOnce(S,u64)->Result<S,S::Error>,
        Short:FnOnce()->S::Error,
    requires
        end.requires((sink,)),
        short.requires(()),
        forall|s:S| #[trigger] seek.requires((s,offset)),
        forall|s:S,len:u64| #[trigger] end.ensures((sink,),Ok((s,len))) ==>
            len==sink.buffered_image().len()
            && s.buffered_image()==sink.buffered_image()
            && s.wal_target()==sink.wal_target(),
        forall|s:S,ready:S| #[trigger] seek.ensures((s,offset),Ok(ready)) ==>
            ready.buffered_image()==s.buffered_image() && ready.wal_target()==s.wal_target(),
    ensures
        out matches Ok(ready) ==> offset<=sink.buffered_image().len()
            && ready.buffered_image()==sink.buffered_image().take(offset as int)
            && ready.wal_target()==sink.wal_target(),
{
    let resize=|mut s:S,length:u64| -> (out:Result<S,S::Error>)
        ensures out matches Ok(after) ==> after.wal_target()==s.wal_target()
            && (length<=s.buffered_image().len() ==>
                after.buffered_image()==s.buffered_image().take(length as int)),
    {
        crate::group_frontier::resize_buffered(&mut s,length)?;
        Ok(s)
    };
    let out=crate::group_frontier::resume_wal(sink,offset,end,resize,seek,short);
    if let Ok(ready)=&out {
        proof {
            let (observed,trimmed,len)=choose|observed:S,trimmed:S,len:u64|
                len>=offset
                && end.ensures((sink,),Ok((observed,len)))
                && resize.ensures((observed,offset),Ok(trimmed))
                && seek.ensures((trimmed,offset),Ok(*ready));
            assert(offset<=observed.buffered_image().len());
        }
    }
    out
}

/// Use the same terminal boundary as the production scanner when trimming a WAL.
fn resume_at_scan_boundary<S:crate::group_frontier::ResizeWal,End,Seek,Short>(
    sink:S,active_begin:Option<u64>,cursor:u64,damaged:bool,last_sequence:Option<u64>,
    end:End,seek:Seek,short:Short,
) -> (out:Result<(S,Option<u64>),S::Error>)
    where End:FnOnce(S)->Result<(S,u64),S::Error>,
        Seek:FnOnce(S,u64)->Result<S,S::Error>,
        Short:FnOnce()->S::Error,
    requires
        end.requires((sink,)),
        short.requires(()),
        forall|s:S,n:u64| #[trigger] seek.requires((s,n)),
        forall|s:S,len:u64| #[trigger] end.ensures((sink,),Ok((s,len))) ==>
            len==sink.buffered_image().len()
            && s.buffered_image()==sink.buffered_image()
            && s.wal_target()==sink.wal_target(),
        forall|s:S,n:u64,ready:S| #[trigger] seek.ensures((s,n),Ok(ready)) ==>
            ready.buffered_image()==s.buffered_image() && ready.wal_target()==s.wal_target(),
    ensures
        out matches Ok((ready,sequence)) ==> {
            let offset=match active_begin { Some(begin)=>begin, None=>cursor };
            &&& sequence==last_sequence
            &&& offset<=sink.buffered_image().len()
            &&& ready.buffered_image()==sink.buffered_image().take(offset as int)
            &&& ready.wal_target()==sink.wal_target()
        },
{
    use crate::wal_interior::{self,Boundary};
    let boundary=wal_interior::boundary(active_begin,cursor,damaged);
    let offset=match boundary { Boundary::End(end)=>end, Boundary::Tail(start)=>start };
    let (bound,append,sequence)=match wal_interior::bind_finished_stream(sink,true,Some(offset),last_sequence) {
        Ok(bound)=>bound,
        Err(_)=>{assert(false); return Err(short());},
    };
    let ready=resume_committed_prefix(bound,append,end,seek,short)?;
    Ok((ready,sequence))
}

/// A completed resize call records its requested length and the canonical images stable at that call.
spec fn resize_observed<S:crate::group_frontier::ResizeWal>(before:S,after:S) -> bool {
    let stable=if before.volume_wal() {before.canonical_pending()} else {before.canonical_stable()};
    &&& before.wal_target()==after.wal_target()
    &&& before.roots_target()==after.roots_target() && before.arena_target()==after.arena_target()
    &&& after.resizes()==before.resizes().push((0,stable))
}

/// Both successful retirement and an observed resize attempt protect
/// the canonical images. The latter can leave the WAL partly retained.
pub(crate) open spec fn canonical_images_at_wal_retirement<S:crate::group_frontier::ResizeWal>(
    sink:&S,arena:Seq<u8>,roots:Seq<u8>,prior_resizes:nat,
) -> bool {
    ||| sink.stable_image()==Seq::<u8>::empty()
        && sink.canonical_stable().get(Target::Arena)==Some(arena)
        && sink.canonical_stable().get(Target::Roots)==Some(roots)
    ||| sink.resizes().len()==prior_resizes+1 && sink.resizes().last().0==0
        && sink.resizes().last().1.get(Target::Arena)==Some(arena)
        && sink.resizes().last().1.get(Target::Roots)==Some(roots)
}

/// A retirement failure identifies the bytes protected before the destructive operation.
pub(super) closed spec fn stopped_retirement<S:crate::group_frontier::ResizeWal,R:FnOnce(S)->Result<S,S::Error>>(
    initial:S,rewind:R,error:crate::group_frontier::CheckpointError<S::Error>) -> bool {
    let stable=if initial.volume_wal() {initial.canonical_pending()} else {initial.canonical_stable()};
    match error {
        crate::group_frontier::CheckpointError::Truncate(e)=>crate::group_frontier::resize_failure(initial,0,e),
        crate::group_frontier::CheckpointError::Rewind(e)=>exists|t:S| resize_observed(initial,t) &&
            t.canonical_stable()==stable && t.buffered_image()==Seq::<u8>::empty() && #[trigger] rewind.ensures((t,),Err(e)),
        crate::group_frontier::CheckpointError::Sync(e)=>exists|t:S,r:S| resize_observed(initial,t) &&
            t.canonical_stable()==stable && t.buffered_image()==Seq::<u8>::empty() && #[trigger] rewind.ensures((t,),Ok(r)) &&
            r.canonical_stable()==stable && r.buffered_image()==Seq::<u8>::empty() &&
            (r.drain_error(e) || exists|d:S| !d.volume_wal() && d.wal_target()==initial.wal_target() &&
                d.roots_target()==initial.roots_target() && d.arena_target()==initial.arena_target() &&
                d.canonical_stable()==stable && d.file_image()==Seq::<u8>::empty() && #[trigger] d.sync_error(e)),
    }
}

fn truncate_wal<S:crate::group_frontier::ResizeWal>(input:S) -> (out:Result<S,S::Error>)
    ensures out matches Err(e) ==> crate::group_frontier::resize_failure(input,0,e),
        out matches Ok(t) ==> resize_observed(input,t) && t.volume_wal()==input.volume_wal() &&
            t.canonical_pending()==input.canonical_pending() && t.buffered_image()==Seq::<u8>::empty() &&
            t.canonical_stable()==(if input.volume_wal() {input.canonical_pending()} else {input.canonical_stable()}),
{
    let mut s=input;
    crate::group_frontier::resize_buffered(&mut s,0)?;
    assert(s.buffered_image() =~= Seq::<u8>::empty());
    Ok(s)
}

/// Complete the writer's final checkpoint on the prepared handle. A successful seek
/// to zero on this drained buffer moves the cursor and preserves the file images.
fn retire_wal<S:crate::group_frontier::ResizeWal,R:FnOnce(S)->Result<S,S::Error>>(sink:S,rewind:R)
    -> (out:Result<S,crate::group_frontier::CheckpointError<S::Error>>)
    requires forall|s:S| #[trigger] rewind.requires((s,)),
        forall|s:S,r:S| #[trigger] rewind.ensures((s,),Ok(r)) ==>
            r.roots_target()==s.roots_target() && r.arena_target()==s.arena_target() && r.wal_target()==s.wal_target() && r.volume_wal()==s.volume_wal() &&
            r.canonical_pending()==s.canonical_pending() && r.canonical_stable()==s.canonical_stable() &&
            r.buffered_image()==s.buffered_image(),
    ensures out matches Err(e) ==> stopped_retirement(sink,rewind,e),
        out matches Ok(s) ==> s.roots_target()==sink.roots_target() && s.arena_target()==sink.arena_target() && s.wal_target()==sink.wal_target() && s.stable_image()==Seq::<u8>::empty() &&
        s.canonical_stable()==(if sink.volume_wal() {sink.canonical_pending()} else {sink.canonical_stable()}),
{
    use crate::group_frontier::{checkpoint_io,publish_buffer};
    checkpoint_io(sink,truncate_wal::<S>,rewind,|mut s:S| -> (out:Result<S,S::Error>)
        ensures out matches Err(e) ==> s.drain_error(e) || exists|d:S| !d.volume_wal() && d.wal_target()==s.wal_target() &&
                d.roots_target()==s.roots_target() && d.arena_target()==s.arena_target() && d.canonical_stable()==s.canonical_stable() &&
                d.file_image()==s.buffered_image() && #[trigger] d.sync_error(e),
            out matches Ok(t) ==> t.roots_target()==s.roots_target() && t.arena_target()==s.arena_target() && t.wal_target()==s.wal_target() && t.stable_image()==s.buffered_image() &&
            t.canonical_stable()==(if s.volume_wal() {s.canonical_pending()} else {s.canonical_stable()}),
        {
            publish_buffer(&mut s)?;
            Ok(s)
        })
}

/// A canonical sync can stabilize more WAL bytes but must preserve its durable prefix.
pub(super) open spec fn stable_wal_prefix<S:crate::group_frontier::ResizeWal>(before:S,after:S) -> bool {
    before.stable_image().len()<=after.stable_image().len()
    && after.stable_image().take(before.stable_image().len() as int)==before.stable_image()
}

proof fn stable_wal_prefix_transitive<S:crate::group_frontier::ResizeWal>(a:S,b:S,c:S)
    requires stable_wal_prefix(a,b),stable_wal_prefix(b,c),
    ensures stable_wal_prefix(a,c),
{
    assert(c.stable_image().take(a.stable_image().len() as int)
        =~= c.stable_image().take(b.stable_image().len() as int).take(a.stable_image().len() as int));
}

/// Every sync acts on the same checkpoint and keeps its pending root and arena images.
pub(super) open spec fn same_fold<S:crate::group_frontier::ResizeWal>(before:S,after:S) -> bool {
    &&& after.arena_target()==before.arena_target() && after.roots_target()==before.roots_target()
    &&& after.wal_target()==before.wal_target() && after.volume_wal()==before.volume_wal()
    &&& after.canonical_pending()==before.canonical_pending() && after.buffered_image()==before.buffered_image()
    &&& stable_wal_prefix(before,after)
}

/// File sync installs only the selected canonical image. Volume durability comes from container sync.
pub(super) open spec fn synced<S:crate::group_frontier::ResizeWal>(before:S,after:S,which:Target) -> bool {
    &&& same_fold(before,after)
    &&& !before.volume_wal() ==> after.canonical_stable()==
        (if before.canonical_pending().contains_key(which) {
            before.canonical_stable().insert(which,before.canonical_pending()[which])
        } else {before.canonical_stable()})
}

pub(super) open spec fn live_phases<S,A,R,J,V,Seek>(initial:S,arena:A,representations:R,roots:J,volume:V,rewind:Seek) -> bool
    where S:crate::group_frontier::ResizeWal,A:FnOnce(S)->Result<S,S::Error>,R:FnOnce(S)->Result<S,S::Error>,
        J:FnOnce(S)->Result<S,S::Error>,V:FnOnce(S)->Result<S,S::Error>,Seek:FnOnce(S)->Result<S,S::Error>
{
    &&& initial.canonical_pending().contains_key(Target::Arena) && initial.canonical_pending().contains_key(Target::Roots)
    &&& arena.requires((initial,))
    &&& forall|s:S| #[trigger] representations.requires((s,))
    &&& forall|s:S| #[trigger] roots.requires((s,))
    &&& forall|s:S| #[trigger] volume.requires((s,))
    &&& forall|a:S| #[trigger] arena.ensures((initial,),Ok(a)) ==> synced(initial,a,Target::Arena)
    &&& forall|a:S,r:S| #[trigger] representations.ensures((a,),Ok(r)) ==> synced(a,r,Target::Representations)
    &&& forall|r:S,j:S| #[trigger] roots.ensures((r,),Ok(j)) ==> synced(r,j,Target::Roots)
    &&& forall|j:S,v:S| #[trigger] volume.ensures((j,),Ok(v)) ==> same_fold(j,v) &&
        v.canonical_stable()==(if j.volume_wal() {j.canonical_pending()} else {j.canonical_stable()})
    &&& forall|s:S| #[trigger] rewind.requires((s,))
    &&& forall|s:S,r:S| #[trigger] rewind.ensures((s,),Ok(r)) ==> same_fold(s,r) && r.canonical_stable()==s.canonical_stable()
}

/// Identify the last completed barrier before WAL retirement.
pub(super) open spec fn before_live_retirement<S,A,R,J,V>(
    initial:S,observed:S,arena:A,representations:R,roots:J,volume:V,
) -> bool
    where S:crate::group_frontier::ResizeWal,A:FnOnce(S)->Result<S,S::Error>,
        R:FnOnce(S)->Result<S,S::Error>,J:FnOnce(S)->Result<S,S::Error>,
        V:FnOnce(S)->Result<S,S::Error>,
{
    observed==initial || exists|a:S| #[trigger] arena.ensures((initial,),Ok(a)) &&
        (observed==a || exists|r:S| #[trigger] representations.ensures((a,),Ok(r)) &&
            (observed==r || exists|j:S| #[trigger] roots.ensures((r,),Ok(j)) &&
                (observed==j || volume.ensures((j,),Ok(observed)))))
}

/// Apply the physical observation of a retained prefix to the original
/// acknowledged bytes and file identity, even between canonical syncs.
pub(super) proof fn retained_wal_at_live_cut<S,A,R,J,V,Seek>(
    initial:S,observed:S,arena:A,representations:R,roots:J,volume:V,rewind:Seek,
    committed_end:nat,crash_wal:Seq<u8>,wal_target:(int,Seq<u8>),
)
    where S:crate::group_frontier::ResizeWal,A:FnOnce(S)->Result<S,S::Error>,
        R:FnOnce(S)->Result<S,S::Error>,J:FnOnce(S)->Result<S,S::Error>,
        V:FnOnce(S)->Result<S,S::Error>,Seek:FnOnce(S)->Result<S,S::Error>,
    requires
        live_phases(initial,arena,representations,roots,volume,rewind),
        before_live_retirement(initial,observed,arena,representations,roots,volume),
        wal_target==observed.wal_target(),
        committed_end<=crash_wal.len()<=observed.stable_image().len(),
        committed_end<=initial.stable_image().len(),
        crash_wal==observed.stable_image().take(crash_wal.len() as int),
    ensures
        wal_target==initial.wal_target(),
        crash_wal.take(committed_end as int)==initial.stable_image().take(committed_end as int),
{
    if observed!=initial {
        let a=choose|a:S| #[trigger] arena.ensures((initial,),Ok(a)) &&
            (observed==a || exists|r:S| #[trigger] representations.ensures((a,),Ok(r)) &&
                (observed==r || exists|j:S| #[trigger] roots.ensures((r,),Ok(j)) &&
                    (observed==j || volume.ensures((j,),Ok(observed)))));
        assert(same_fold(initial,a));
        if observed!=a {
            let r=choose|r:S| #[trigger] representations.ensures((a,),Ok(r)) &&
                (observed==r || exists|j:S| #[trigger] roots.ensures((r,),Ok(j)) &&
                    (observed==j || volume.ensures((j,),Ok(observed))));
            assert(same_fold(a,r));
            stable_wal_prefix_transitive(initial,a,r);
            if observed!=r {
                let j=choose|j:S| #[trigger] roots.ensures((r,),Ok(j)) &&
                    (observed==j || volume.ensures((j,),Ok(observed)));
                assert(same_fold(r,j));
                stable_wal_prefix_transitive(initial,r,j);
                if observed!=j {
                    assert(same_fold(j,observed));
                    stable_wal_prefix_transitive(initial,j,observed);
                }
            }
        }
    } else {
        assert(initial.stable_image().take(initial.stable_image().len() as int) =~= initial.stable_image());
    }
    assert(stable_wal_prefix(initial,observed));
    assert(observed.stable_image().take(committed_end as int)
        =~= observed.stable_image().take(initial.stable_image().len() as int).take(committed_end as int));
    assert(crash_wal.take(committed_end as int)
        =~= observed.stable_image().take(committed_end as int));
    assert(crash_wal.take(committed_end as int)
        =~= initial.stable_image().take(committed_end as int));
}

/// The I/O error came from one of these four ordered canonical operations.
pub(super) open spec fn fold_refused<S:crate::group_frontier::ResizeWal,A,R,J,V>(initial:S,arena:A,representations:R,roots:J,volume:V,e:S::Error) -> bool
    where A:FnOnce(S)->Result<S,S::Error>,R:FnOnce(S)->Result<S,S::Error>,J:FnOnce(S)->Result<S,S::Error>,V:FnOnce(S)->Result<S,S::Error>,
{
    arena.ensures((initial,),Err(e)) ||
        exists|a:S| #[trigger] arena.ensures((initial,),Ok(a)) && synced(initial,a,Target::Arena) &&
            (representations.ensures((a,),Err(e)) || exists|r:S| #[trigger] representations.ensures((a,),Ok(r)) &&
                synced(a,r,Target::Representations) && (roots.ensures((r,),Err(e)) || exists|j:S|
                    #[trigger] roots.ensures((r,),Ok(j)) && synced(r,j,Target::Roots) && volume.ensures((j,),Err(e))))
}

/// WAL retirement reached a stable copy of this particular checkpoint before attempting to discard the log.
pub(super) open spec fn retirement_refused<S:crate::group_frontier::ResizeWal,Seek:FnOnce(S)->Result<S,S::Error>>(
    initial:S,rewind:Seek,e:crate::group_frontier::CheckpointError<S::Error>) -> bool {
    exists|media:S| same_fold(initial,media) &&
        media.canonical_stable().get(Target::Roots)==initial.canonical_pending().get(Target::Roots) &&
        media.canonical_stable().get(Target::Arena)==initial.canonical_pending().get(Target::Arena) &&
        (initial.canonical_pending().contains_key(Target::Representations) ==>
            media.canonical_stable().get(Target::Representations)==initial.canonical_pending().get(Target::Representations)) &&
        #[trigger] stopped_retirement(media,rewind,e)
}

/// Use the live fold barrier before the production writer's WAL resize, rewind and final sync.
pub(super) fn retire_live_fold<S,A,R,J,V,Seek>(initial:S,arena:A,representations:R,roots:J,volume:V,rewind:Seek)
    -> (out:Result<Result<S,crate::group_frontier::CheckpointError<S::Error>>,S::Error>)
    where S:crate::group_frontier::ResizeWal,A:FnOnce(S)->Result<S,S::Error>,R:FnOnce(S)->Result<S,S::Error>,
        J:FnOnce(S)->Result<S,S::Error>,V:FnOnce(S)->Result<S,S::Error>,Seek:FnOnce(S)->Result<S,S::Error>,
    requires live_phases(initial,arena,representations,roots,volume,rewind),
    ensures out matches Err(e) ==> fold_refused(initial,arena,representations,roots,volume,e),
        out matches Ok(Err(e)) ==> retirement_refused(initial,rewind,e),
        out matches Ok(Ok(s)) ==> {
        &&& s.wal_target()==initial.wal_target() && s.roots_target()==initial.roots_target() && s.arena_target()==initial.arena_target()
        &&& s.stable_image()==Seq::<u8>::empty()
        &&& s.canonical_stable().get(Target::Roots)==initial.canonical_pending().get(Target::Roots)
        &&& s.canonical_stable().get(Target::Arena)==initial.canonical_pending().get(Target::Arena)
        &&& initial.canonical_pending().contains_key(Target::Representations) ==>
            s.canonical_stable().get(Target::Representations)==initial.canonical_pending().get(Target::Representations)
    },
{
    let stable=barrier::stabilize_fold(initial,arena,representations,roots,volume)?;
    let media=stable.finish(|s:S| -> (v:S) ensures v==s, {s});
    proof {
        let (a,r,j)=choose|a:S,r:S,j:S| #[trigger] arena.ensures((initial,),Ok(a)) &&
            #[trigger] representations.ensures((a,),Ok(r)) && #[trigger] roots.ensures((r,),Ok(j)) && volume.ensures((j,),Ok(media));
        stable_wal_prefix_transitive(initial,a,r);
        stable_wal_prefix_transitive(initial,r,j);
        stable_wal_prefix_transitive(initial,j,media);
        assert(same_fold(initial,media));
        assert(media.canonical_stable().get(Target::Roots)==initial.canonical_pending().get(Target::Roots));
    }
    let outcome=retire_wal(media,rewind);
    proof {if let Err(e)=&outcome {assert(stopped_retirement(media,rewind,*e));}}
    Ok(outcome)
}

/// Once truncation has taken effect, an interruption during rewind or
/// final sync still leaves the prepared canonical images as recovery input.
#[verifier::spinoff_prover]
proof fn canonical_images_after_interrupted_retirement<S,Seek>(
    initial:S,rewind:Seek,error:crate::group_frontier::CheckpointError<S::Error>,
)
    where S:crate::group_frontier::ResizeWal,Seek:FnOnce(S)->Result<S,S::Error>,
    requires retirement_refused(initial,rewind,error),
        !(error is Truncate),
    ensures exists|observed:S| (#[trigger] observed.resizes()).last().0==0
        && observed.wal_target()==initial.wal_target()
        && observed.arena_target()==initial.arena_target()
        && observed.roots_target()==initial.roots_target()
        && observed.buffered_image()==Seq::<u8>::empty()
        && observed.canonical_stable().get(Target::Arena)==initial.canonical_pending().get(Target::Arena)
        && observed.canonical_stable().get(Target::Roots)==initial.canonical_pending().get(Target::Roots)
        && (initial.canonical_pending().contains_key(Target::Representations) ==>
            observed.canonical_stable().get(Target::Representations)==initial.canonical_pending().get(Target::Representations)),
{
    let media=choose|media:S| same_fold(initial,media) &&
        media.canonical_stable().get(Target::Roots)==initial.canonical_pending().get(Target::Roots) &&
        media.canonical_stable().get(Target::Arena)==initial.canonical_pending().get(Target::Arena) &&
        (initial.canonical_pending().contains_key(Target::Representations) ==>
            media.canonical_stable().get(Target::Representations)==initial.canonical_pending().get(Target::Representations)) &&
        #[trigger] stopped_retirement(media,rewind,error);
    let stable=if media.volume_wal() {media.canonical_pending()} else {media.canonical_stable()};
    reveal(stopped_retirement);
    let observed=match error {
        crate::group_frontier::CheckpointError::Rewind(e)=>choose|t:S|
            resize_observed(media,t) && t.canonical_stable()==stable
            && t.buffered_image()==Seq::<u8>::empty() && #[trigger] rewind.ensures((t,),Err(e)),
        crate::group_frontier::CheckpointError::Sync(e)=>{
            let (t,r)=choose|t:S,r:S| resize_observed(media,t) && t.canonical_stable()==stable
                && t.buffered_image()==Seq::<u8>::empty() && #[trigger] rewind.ensures((t,),Ok(r))
                && r.canonical_stable()==stable && r.buffered_image()==Seq::<u8>::empty()
                && (r.drain_error(e) || exists|d:S| !d.volume_wal() && d.wal_target()==media.wal_target()
                    && d.roots_target()==media.roots_target() && d.arena_target()==media.arena_target()
                    && d.canonical_stable()==stable && d.file_image()==Seq::<u8>::empty()
                    && #[trigger] d.sync_error(e));
            t
        },
        crate::group_frontier::CheckpointError::Truncate(_)=>{assert(false); media},
    };
    assert(observed.resizes().last().0==0);
}

/// A refused truncation either stopped at the initial drain or reached the
/// zero-length request with the matching canonical fold already durable.
#[verifier::spinoff_prover]
proof fn canonical_images_before_failed_truncation<S,Seek>(
    initial:S,rewind:Seek,error:S::Error,
)
    where S:crate::group_frontier::ResizeWal,Seek:FnOnce(S)->Result<S,S::Error>,
    requires retirement_refused(initial,rewind,crate::group_frontier::CheckpointError::Truncate(error)),
    ensures exists|media:S| #[trigger] same_fold(initial,media) &&
        media.canonical_stable().get(Target::Arena)==initial.canonical_pending().get(Target::Arena) &&
        media.canonical_stable().get(Target::Roots)==initial.canonical_pending().get(Target::Roots) &&
        (initial.canonical_pending().contains_key(Target::Representations) ==>
            media.canonical_stable().get(Target::Representations)==initial.canonical_pending().get(Target::Representations)) &&
        (media.drain_error(error) || exists|at_resize:S|
            #[trigger] at_resize.resize_error(0,error)
            && at_resize.wal_target()==initial.wal_target()
            && at_resize.file_image()==initial.buffered_image()
            && at_resize.canonical_stable().get(Target::Arena)==initial.canonical_pending().get(Target::Arena)
            && at_resize.canonical_stable().get(Target::Roots)==initial.canonical_pending().get(Target::Roots)
            && (initial.canonical_pending().contains_key(Target::Representations) ==>
                at_resize.canonical_stable().get(Target::Representations)==initial.canonical_pending().get(Target::Representations))),
{
    let stage=crate::group_frontier::CheckpointError::Truncate(error);
    let media=choose|media:S| same_fold(initial,media) &&
        media.canonical_stable().get(Target::Roots)==initial.canonical_pending().get(Target::Roots) &&
        media.canonical_stable().get(Target::Arena)==initial.canonical_pending().get(Target::Arena) &&
        (initial.canonical_pending().contains_key(Target::Representations) ==>
            media.canonical_stable().get(Target::Representations)==initial.canonical_pending().get(Target::Representations)) &&
        #[trigger] stopped_retirement(media,rewind,stage);
    reveal(stopped_retirement);
    if !media.drain_error(error) {
        let canonical=if media.volume_wal() {media.canonical_pending()} else {media.canonical_stable()};
        let at_resize=choose|d:S| d.wal_target()==media.wal_target()
            && d.file_image()==media.buffered_image() && d.canonical_stable()==canonical
            && #[trigger] d.resize_error(0,error);
        assert(at_resize.resize_error(0,error));
        assert(at_resize.file_image()==initial.buffered_image());
    }
}

/// Reopen the canonical targets after a completed retirement and carry their
/// exact durable images to the restart consumer.
#[verifier::spinoff_prover]
fn reopen_after_live_retirement<S,A,R,J,V,Seek,M,Open>(
    initial:S,arena:A,representations:R,roots:J,volume:V,rewind:Seek,reopen:Open,
    Ghost(targets):Ghost<spec_fn(M)->((int,Seq<u8>),(int,Seq<u8>))>,
    Ghost(images):Ghost<spec_fn(M)->crate::group_frontier::CanonicalImages>,
) -> (out:Option<M>)
    where S:crate::group_frontier::ResizeWal,A:FnOnce(S)->Result<S,S::Error>,
        R:FnOnce(S)->Result<S,S::Error>,J:FnOnce(S)->Result<S,S::Error>,
        V:FnOnce(S)->Result<S,S::Error>,Seek:FnOnce(S)->Result<S,S::Error>,
        Open:FnOnce(S)->Option<M>,
    requires live_phases(initial,arena,representations,roots,volume,rewind),
        forall|s:S| #[trigger] reopen.requires((s,)),
        forall|s:S,m:M| #[trigger] reopen.ensures((s,),Some(m)) ==>
            targets(m)==(s.arena_target(),s.roots_target()) && images(m)==s.canonical_stable(),
    ensures out matches Some(m) ==> {
        &&& targets(m)==(initial.arena_target(),initial.roots_target())
        &&& images(m).get(Target::Arena)==initial.canonical_pending().get(Target::Arena)
        &&& images(m).get(Target::Roots)==initial.canonical_pending().get(Target::Roots)
        &&& (initial.canonical_pending().contains_key(Target::Representations) ==>
            images(m).get(Target::Representations)==initial.canonical_pending().get(Target::Representations))
        &&& exists|retired:S| #[trigger] reopen.ensures((retired,),Some(m))
            && retired.wal_target()==initial.wal_target() && retired.stable_image()==Seq::<u8>::empty()
    },
{
    let retired=retire_live_fold(initial,arena,representations,roots,volume,rewind).ok()?.ok()?;
    let reopened=reopen(retired);
    if let Some(m)=&reopened {
        assert(reopen.ensures((retired,),Some(*m)));
    }
    reopened
}

/// Every successful live flush has reset the writer carried through the
/// four canonical phases and published with the guard returned by that reset.
fn finish_live_checkpoint<W,G,T,E,A,R,J,V,U,I>(
    initial:W,wal_matches:bool,mismatch:E,arena:A,representations:R,roots:J,volume:V,reset:U,index:I,
) -> (out:Result<T,E>)
    where A:FnOnce(W)->Result<W,E>,R:FnOnce(W)->Result<W,E>,
        J:FnOnce(W)->Result<W,E>,V:FnOnce(W)->Result<W,E>,
        U:FnOnce(W)->Result<G,E>,I:FnOnce(&G)->Result<T,E>,
    requires arena.requires((initial,)),
        forall|w:W| #[trigger] representations.requires((w,)),
        forall|w:W| #[trigger] roots.requires((w,)),
        forall|w:W| #[trigger] volume.requires((w,)),
        forall|w:W| #[trigger] reset.requires((w,)),
        forall|g:&G| #[trigger] index.requires((g,)),
    ensures !wal_matches ==> out == Err(mismatch),
    out matches Ok(result) ==> wal_matches && (exists|a:W,r:W,j:W,w:W,g:G|
        #[trigger] arena.ensures((initial,),Ok(a)) &&
        #[trigger] representations.ensures((a,),Ok(r)) &&
        #[trigger] roots.ensures((r,),Ok(j)) &&
        #[trigger] volume.ensures((j,),Ok(w)) &&
        #[trigger] reset.ensures((w,),Ok(g)) &&
        index.ensures((&g,),Ok(result))),
{
    crate::durable_explicit_flush::validate_wal_backing(wal_matches,mismatch)?;
    let prepared=barrier::stabilize_fold(initial,arena,representations,roots,volume)?;
    prepared.checkpoint(reset,index)
}

/// Match the writer to the canonical handles that recovery just handed off.
pub(crate) fn recovered_checkpoint<M:Files,W:Copy,S:crate::group_frontier::ResizeWal,F:FnOnce(W,&M)->S,R:FnOnce(S)->Result<S,S::Error>>(
    files:&mut M,wal:W,bind:F,rewind:R,target:Ghost<spec_fn(W)->(int,Seq<u8>)>)
    -> (out:Result<Result<S,crate::group_frontier::CheckpointError<S::Error>>,Error<M::Error>>)
    requires old(files).pending().contains_key(Target::Arena),old(files).pending().contains_key(Target::Roots),
        old(files).has_representations() ==> old(files).pending().contains_key(Target::Representations),
        forall|m:&M| #[trigger] bind.requires((wal,m)),
        forall|m:&M,s:S| #[trigger] bind.ensures((wal,m),s) ==> s.wal_target()==(target@)(wal) &&
            s.roots_target()==m.roots_target() && s.arena_target()==m.arena_target() && s.volume_wal()==m.volume_id().is_some() && (m.volume_id() matches Some(id) ==> id==s.wal_target().0) &&
            s.canonical_pending()==m.pending() && s.canonical_stable()==m.durable(),
        forall|s:S| #[trigger] rewind.requires((s,)),
        forall|s:S,r:S| #[trigger] rewind.ensures((s,),Ok(r)) ==>
            r.roots_target()==s.roots_target() && r.arena_target()==s.arena_target() && r.wal_target()==s.wal_target() && r.volume_wal()==s.volume_wal() &&
            r.canonical_pending()==s.canonical_pending() && r.canonical_stable()==s.canonical_stable() &&
            r.buffered_image()==s.buffered_image(),
    ensures final(files).roots_target()==old(files).roots_target(),final(files).arena_target()==old(files).arena_target(),
        final(files).pending()==old(files).pending(),final(files).volume_id()==old(files).volume_id(),
        out matches Err(e) ==> final(files).calls()==match e {
            Error::Arena(_)=>old(files).calls().push(Target::Arena),
            Error::Roots(_)=>old(files).calls().push(Target::Arena).push(Target::Roots),
            Error::Representations(_)=>old(files).calls().push(Target::Arena).push(Target::Roots).push(Target::Representations),
        },
        out matches Ok(Err(e)) ==> exists|initial:S| #[trigger] bind.ensures((wal,&*final(files)),initial) &&
            stopped_retirement(initial,rewind,e) && (if initial.volume_wal() {initial.canonical_pending()} else {initial.canonical_stable()})
                .get(Target::Roots)==old(files).pending().get(Target::Roots),
        out matches Ok(Ok(s)) ==> {
        let stable=s.canonical_stable(); let pending=old(files).pending();
        &&& s.arena_target()==old(files).arena_target()
        &&& s.roots_target()==old(files).roots_target()
        &&& s.wal_target()==(target@)(wal) && s.stable_image()==Seq::<u8>::empty()
        &&& old(files).volume_id() matches Some(id) ==> s.wal_target().0==id
        &&& stable.get(Target::Arena)==pending.get(Target::Arena)
        &&& stable.get(Target::Roots)==pending.get(Target::Roots)
        &&& old(files).has_representations() ==> stable.get(Target::Representations)==pending.get(Target::Representations)
    },
{
    let prepared=barrier::stabilize(files,wal)?;
    let original=prepared.finish(|w:W| -> (out:W) ensures out==w, {w});
    let sink=bind(original,files);
    let outcome=retire_wal(sink,rewind);
    if let Err(e)=&outcome {
        assert(bind.ensures((wal,&*files),sink) && stopped_retirement(sink,rewind,*e));
    }
    Ok(outcome)
}

/// After a successful volume checkpoint, inspect only a reopen of its exact
/// stable canonical images and start with the same empty mount tables.
/// The readback adapter models the storage provider.
fn start_mount_from_retired_volume<S, Boot, Custody, Path, Pending, Live, Kernel, Listener, Policy, Bus, Task, Lease, Guard, Observation,
    Rewind, Open, Inspect, CaptureFloor, NewPending, NewLive, PendingEmpty, LiveEmpty, Install, Claim, Configure, Select, Start, ReadLive, Get, CopyLease, Authorize>(
    initial:S, rewind:Rewind, custody:Custody, path:&Path, open:Open, inspect:Inspect, capture_floor:CaptureFloor,
    new_pending:NewPending, new_live:NewLive, pending_empty:PendingEmpty, live_empty:LiveEmpty,
    tables_error:crate::group_frontier::CheckpointError<S::Error>, install:Install,
    claim:Claim, configure:Configure, select:Select, start:Start,
    old_id:u128, retired_namespace:u64, retired_sequence:u64, recovered_floor:u64,
    live_from_kernel:ReadLive, get:Get, copy_lease:CopyLease, authorize:Authorize,
    Ghost(startup_floor):Ghost<spec_fn(Observation)->u64>,
    Ghost(changes):Ghost<Seq<crate::hosted_mount_admission::hosted_mount_registry_history::MountRegistryChange<Lease>>>,
    Ghost(observed_after):Ghost<int>, Ghost(shard):Ghost<Map<u128,Lease>>,
    Ghost(value):Ghost<spec_fn(Guard)->Lease>,
    Ghost(container):Ghost<int>,
    Ghost(images):Ghost<spec_fn(Boot)->((int,Seq<u8>),Seq<u8>,(int,Seq<u8>),Seq<u8>)>,
) -> (out:Result<(Task,Option<Lease>,Ghost<(Boot,S,Pending,Live,Kernel,Listener,Policy,Bus,Observation)>),
    crate::group_frontier::CheckpointError<S::Error>>)
    where S:crate::group_frontier::ResizeWal, Rewind:FnOnce(S)->Result<S,S::Error>,
        Open:FnOnce(S)->Result<Boot,crate::group_frontier::CheckpointError<S::Error>>,
        Inspect:FnOnce(&Custody,&Path)->Result<(),crate::group_frontier::CheckpointError<S::Error>>,
        CaptureFloor:FnOnce(&Boot)->Result<Observation,crate::group_frontier::CheckpointError<S::Error>>,
        NewPending:FnOnce(&Custody)->Pending, NewLive:FnOnce(&Custody)->Live,
        PendingEmpty:FnOnce(&Pending)->bool, LiveEmpty:FnOnce(&Live)->bool,
        Install:FnOnce((Boot,Custody,Pending,Live,Observation))->Kernel,
        Claim:FnOnce(&Kernel)->Result<Listener,crate::group_frontier::CheckpointError<S::Error>>,
        Configure:FnOnce(&Kernel)->Result<Policy,crate::group_frontier::CheckpointError<S::Error>>,
        Select:FnOnce(&Kernel)->Bus, Start:FnOnce(Kernel,Listener,Bus,Policy)->Task,
        ReadLive:FnOnce(&Kernel)->Live, Get:FnOnce(&Live,&u128)->Option<Guard>,
        CopyLease:FnOnce(&Guard)->Lease,
        Authorize:FnOnce(Lease)->Result<Lease,crate::group_frontier::CheckpointError<S::Error>>,
    requires
        initial.volume_wal(),
        initial.canonical_pending().contains_key(Target::Roots),
        initial.canonical_pending().contains_key(Target::Arena),
        initial.roots_target().0==container && initial.arena_target().0==container
            && initial.wal_target().0==container,
        inspect.requires((&custody,path)),
        new_pending.requires((&custody,)), new_live.requires((&custody,)),
        forall|pending:Pending| #[trigger] new_pending.ensures((&custody,),pending) ==> pending_empty.requires((&pending,)),
        forall|live:Live| #[trigger] new_live.ensures((&custody,),live) ==> live_empty.requires((&live,)),
        forall|boot:Boot,pending:Pending,live:Live,observed:Observation|
            new_pending.ensures((&custody,),pending) && new_live.ensures((&custody,),live)
                && #[trigger] capture_floor.ensures((&boot,),Ok(observed)) ==> #[trigger] install.requires(((boot,custody,pending,live,observed),)),
        forall|boot:Boot,pending:Pending,live:Live,kernel:Kernel,observed:Observation|
            #[trigger] install.ensures(((boot,custody,pending,live,observed),),kernel) ==> claim.requires((&kernel,)) && live_from_kernel.requires((&kernel,)),
        forall|boot:Boot,pending:Pending,live:Live,kernel:Kernel,selected:Live,observed:Observation|
            #[trigger] install.ensures(((boot,custody,pending,live,observed),),kernel)
            && #[trigger] live_from_kernel.ensures((&kernel,),selected) ==> selected==live,
        (old_id >> 76) & 0xf == 8 ==> retired_sequence<=recovered_floor,
        (((old_id >> 80) << 10) | ((old_id >> 66) & 0x3ff)) == retired_namespace as u128,
        ((old_id & 0x3fff_ffff_ffff_ffff) | (((old_id >> 64) & 3) << 62)) == retired_sequence as u128,
        forall|i:int| 0<=i<changes.len() ==> match #[trigger] changes[i] {
            crate::hosted_mount_admission::hosted_mount_registry_history::MountRegistryChange::Publish(key,_) =>
                (key >> 76) & 0xf == 8
                && ((((key >> 80) << 10) | ((key >> 66) & 0x3ff)) != retired_namespace as u128
                    || ((key & 0x3fff_ffff_ffff_ffff) | (((key >> 64) & 3) << 62)) > recovered_floor as u128),
            crate::hosted_mount_admission::hosted_mount_registry_history::MountRegistryChange::RemoveObserved(..) => true,
        },
        0<=observed_after<=changes.len(),
        shard.get(old_id)==crate::hosted_mount_admission::hosted_mount_registry_history::mount_registry_after(
            Map::<u128,Lease>::empty(),changes.take(observed_after)).get(old_id),
        forall|table:Live| #[trigger] live_empty.ensures((&table,),true)
            ==> get.requires((&table,&old_id)),
        forall|table:&Live| #[trigger] get.ensures((table,&old_id),None)
            ==> !shard.contains_key(old_id),
        forall|table:&Live,guard:&Guard| #[trigger] get.ensures((table,&old_id),Some(*guard))
            ==> shard.get(old_id)==Some(value(*guard)) && copy_lease.requires((guard,)),
        forall|guard:&Guard,lease:Lease| #[trigger] copy_lease.ensures((guard,),lease)
            ==> lease==value(*guard),
        forall|kernel:Kernel,listener:Listener| #[trigger] claim.ensures((&kernel,),Ok(listener))
            ==> configure.requires((&kernel,)),
        forall|kernel:Kernel,policy:Policy| #[trigger] configure.ensures((&kernel,),Ok(policy))
            ==> select.requires((&kernel,)),
        forall|kernel:Kernel,listener:Listener,policy:Policy,bus:Bus|
            #![trigger claim.ensures((&kernel,),Ok(listener)), configure.ensures((&kernel,),Ok(policy)), select.ensures((&kernel,),bus)]
            claim.ensures((&kernel,),Ok(listener)) && configure.ensures((&kernel,),Ok(policy))
                && select.ensures((&kernel,),bus) ==> start.requires((kernel,listener,bus,policy)),
        forall|s:S| #[trigger] rewind.requires((s,)),
        forall|s:S,r:S| #[trigger] rewind.ensures((s,),Ok(r)) ==>
            r.roots_target()==s.roots_target() && r.arena_target()==s.arena_target()
                && r.wal_target()==s.wal_target() && r.volume_wal()==s.volume_wal()
                && r.canonical_pending()==s.canonical_pending() && r.canonical_stable()==s.canonical_stable()
                && r.buffered_image()==s.buffered_image(),
        forall|s:S| #[trigger] open.requires((s,)),
        forall|s:S,boot:Boot| #[trigger] open.ensures((s,),Ok(boot)) ==>
            capture_floor.requires((&boot,))
            && images(boot)==(s.roots_target(),s.canonical_stable()[Target::Roots],
                s.arena_target(),s.canonical_stable()[Target::Arena]),
        forall|s:S,boot:Boot,observed:Observation|
            #[trigger] open.ensures((s,),Ok(boot))
                && #[trigger] capture_floor.ensures((&boot,),Ok(observed))
                ==> startup_floor(observed)==recovered_floor,
    ensures
        out matches Ok((task,entry,witness)) ==> {
            let (boot,s,pending,live,kernel,listener,policy,bus,observed)=witness@;
            &&& entry.is_none()
            &&& live_from_kernel.ensures((&kernel,),live) && get.ensures((&live,&old_id),None)
            &&& capture_floor.ensures((&boot,),Ok(observed)) && startup_floor(observed)==recovered_floor
            &&& inspect.ensures((&custody,path),Ok(()))
            &&& install.ensures(((boot,custody,pending,live,observed),),kernel)
                && claim.ensures((&kernel,),Ok(listener)) && configure.ensures((&kernel,),Ok(policy))
                && select.ensures((&kernel,),bus) && start.ensures((kernel,listener,bus,policy),task)
                && new_pending.ensures((&custody,),pending) && new_live.ensures((&custody,),live)
                && pending_empty.ensures((&pending,),true) && live_empty.ensures((&live,),true)
                && open.ensures((s,),Ok(boot))
                && images(boot)==(initial.roots_target(),initial.canonical_pending()[Target::Roots],
                    initial.arena_target(),initial.canonical_pending()[Target::Arena])
                && s.stable_image()==Seq::<u8>::empty() && s.wal_target().0==container
                && s.canonical_stable()==initial.canonical_pending()
        },
{
    let retired=retire_wal(initial,rewind)?;
    let reopened=open(retired);
    let (boot,kept)=crate::native_recovered_store::require_inspection_after_recovery(
        reopened,custody,path,inspect,
    )?;
    assert(open.ensures((retired,),Ok(boot)));
    let observed=capture_floor(&boot)?;
    assert(startup_floor(observed)==recovered_floor);
    let tables=crate::storage_lease_requester::initialize_mount_tables_from_source(
        &kept,new_pending,new_live,pending_empty,live_empty,
    );
    let (pending,live,observed)=crate::storage_lease_requester::bind_fresh_mount_authority(
        tables.ok_or(tables_error),observed,
    )?;
    assert(new_pending.ensures((&custody,),pending) && new_live.ensures((&custody,),live));
    let kernel=install((boot,kept,pending,live,observed));
    let selected_live=live_from_kernel(&kernel);
    assert(selected_live==live);
    let claimed=crate::native_ingress::claim_for_ingress(kernel,claim)?;
    let ready=claimed.configure(configure)?;
    let ghost parts=ready.parts();
    let (task,Ghost(bus))=ready.start_on_bus(select,start);
    use crate::hosted_mount_admission::hosted_mount_registry_history::{
        observe_mount_shard, retired_lookup_after_mount_registry_history,
    };
    let lookup = |table: &Live, id: &u128| -> (entry: Option<Lease>)
        requires *table == selected_live, *id == old_id,
        ensures entry == shard.get(old_id), entry.is_none() ==> get.ensures((table,id),None),
    {
        observe_mount_shard(table,id,get,copy_lease,Ghost(shard),Ghost(value))
    };
    let entry=retired_lookup_after_mount_registry_history(
        old_id,retired_namespace,retired_sequence,recovered_floor,&selected_live,
        Ghost(Map::empty()),Ghost(changes),Ghost(observed_after),Ghost(shard),lookup,authorize,
    )?;
    assert(entry.is_none());
    assert(get.ensures((&selected_live,&old_id),None));
    proof {
        assert(parts.0.0==kernel);
        assert(claim.ensures((&kernel,),Ok(parts.0.1)));
        assert(configure.ensures((&kernel,),Ok(parts.1)));
        assert(select.ensures((&kernel,),bus));
        assert(start.ensures((kernel,parts.0.1,bus,parts.1),task));
        assert(install.ensures(((boot,custody,pending,live,observed),),kernel));
        assert(pending_empty.ensures((&pending,),true) && live_empty.ensures((&live,),true));
        assert(images(boot)==(initial.roots_target(),initial.canonical_pending()[Target::Roots],
            initial.arena_target(),initial.canonical_pending()[Target::Arena]));
        assert(inspect.ensures((&custody,path),Ok(())));
    }
    Ok((task,entry,Ghost((boot,retired,pending,live,kernel,parts.0.1,parts.1,bus,observed))))
}

/// A root and child enter the known set together only after the validator accepts their loaded records.
fn validate_pair(known:&mut std::collections::BTreeSet<u64>,commit:u64,child:u64,at:u64,readable:bool,accepted:bool)
    -> (out:Result<(),u8>)
    requires vstd::std_specs::btree::btree_set_inv(old(known)),
    ensures (match out {Ok(()) => readable && accepted,Err(e) => (!readable && e == 1) || (readable && !accepted && e == 2)}),
        final(known)@ == if out.is_ok() {old(known)@.insert(commit).insert(child)} else {old(known)@},
{
    use crate::recovered_closure as closure;
    let load = |id:u64,pos:u64| -> (out:Result<Vec<(u64,u64)>,u8>)
        ensures if readable && pos == at && id == commit {
            out matches Ok(v) && v@ == seq![(commit,child),(child,child)]
        } else {out == Err(1u8)},
    {
        if readable && pos == at && id == commit {Ok(vec![(commit,child),(child,child)])} else {Err(1)}
    };
    let validate = |rows:&Vec<(u64,u64)>,id:u64,pos:u64| -> (out:Result<(),u8>)
        ensures out == if accepted && pos == at && id == commit && rows@ == seq![(commit,child),(child,child)] {Ok(())} else {Err(2u8)},
    {
        if accepted && pos == at && id == commit && rows.len() == 2 &&
            rows[0].0 == commit && rows[0].1 == child && rows[1].0 == child && rows[1].1 == child {
            assert(rows@ =~= seq![(commit,child),(child,child)]);
            Ok(())
        } else {Err(2)}
    };
    let out = closure::check(known,commit,at,load,validate);
    if out.is_ok() {
        let ghost rows = choose|v:Vec<(u64,u64)>| #[trigger] load.ensures((commit,at),Ok(v)) &&
            validate.ensures((&v,commit,at),Ok(())) && known@ == old(known)@.union(closure::ids(v@));
        let ghost keys = rows@.map(|i:int,row:(u64,u64)| row.0);
        assert(keys =~= seq![commit,child]);
        assert(keys.to_set() =~= set![commit,child]) by {
            assert forall|k:u64| keys.contains(k) implies k == commit || k == child by {
                let i = keys.index_of(k); assert(keys[i] == k);
            }
        }
        assert(known@ =~= old(known)@.insert(commit).insert(child));
        assert(readable && accepted);
    } else {
        let ghost e = out.unwrap_err();
        assert(out == Err(e));
        proof {
            if load.ensures((commit,at),Err(e)) {assert(!readable && e == 1);}
            else {
                let rows = choose|v:Vec<(u64,u64)>| #[trigger] load.ensures((commit,at),Ok(v)) && validate.ensures((&v,commit,at),Err(e));
                assert(readable && rows@ == seq![(commit,child),(child,child)]);
                assert(!accepted && e == 2);
            }
            assert((!readable && e == 1) || (readable && !accepted && e == 2));
        }
    }
    out
}

/// Every journal owner has an accepted closure, and every returned ID came from such a closure.
fn validate_owners<P:Ord,R,E,L,V>(history:&BTreeMap<P,(RootState,u64)>,load:L,validate:V)
    -> (out:Result<BTreeSet<ObjectId>,E>)
    where L:Fn(ObjectId,u64)->Result<Vec<(ObjectId,R)>,E>,V:Fn(&Vec<(ObjectId,R)>,ObjectId,u64)->Result<(),E>,
    requires btree_map_inv(history),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        forall|k:ObjectId,at:u64| #[trigger] load.requires((k,at)),
        forall|r:Vec<(ObjectId,R)>,k:ObjectId,at:u64| #[trigger] validate.requires((&r,k,at)),
    ensures match out {
        Ok(known) => {
            &&& forall|p:P| #[trigger] history@.contains_key(p) ==> exists|r:Vec<(ObjectId,R)>|
                #[trigger] closure::accepted(history@[p],r,load,validate) && closure::ids(r@).subset_of(known@)
            &&& forall|k:ObjectId| #[trigger] known@.contains(k) ==> exists|p:P,r:Vec<(ObjectId,R)>|
                history@.contains_key(p) && #[trigger] closure::accepted(history@[p],r,load,validate) && closure::ids(r@).contains(k)
        },
        Err(e) => exists|p:P| #[trigger] history@.contains_key(p) && ({
            let (root,at) = history@[p];
            load.ensures((root.commit,at),Err(e)) || exists|r:Vec<(ObjectId,R)>| #[trigger] load.ensures((root.commit,at),Ok(r)) &&
                validate.ensures((&r,root.commit,at),Err(e))
        }),
    },
{
    let known = closure::check_all(history,load,validate)?;
    proof {
        let (entries,sets) = choose|es:Seq<(P,(RootState,u64))>,rs:Seq<Vec<(ObjectId,R)>>|
            es.to_set() == history@.kv_pairs() && es.len() == history.len() &&
                #[trigger] closure::complete(es,rs,known@,load,validate);
        assert forall|p:P| #[trigger] history@.contains_key(p) implies exists|r:Vec<(ObjectId,R)>|
            #[trigger] closure::accepted(history@[p],r,load,validate) && closure::ids(r@).subset_of(known@) by {
            let pair = (p,history@[p]);
            assert(entries.to_set().contains(pair));
            let i = entries.index_of(pair);
            assert(entries[i] == pair);
            assert(closure::accepted(entries[i].1,sets[i],load,validate));
            assert forall|k:ObjectId| #[trigger] closure::ids(sets[i]@).contains(k) implies known@.contains(k) by {
                assert(closure::recorded(sets,k));
            }
            assert(closure::ids(sets[i]@).subset_of(known@));
        }
        assert forall|k:ObjectId| #[trigger] known@.contains(k) implies exists|p:P,r:Vec<(ObjectId,R)>|
            history@.contains_key(p) && #[trigger] closure::accepted(history@[p],r,load,validate) && closure::ids(r@).contains(k) by {
            assert(closure::recorded(sets,k));
            let i = choose|i:int| 0 <= i < sets.len() && #[trigger] closure::ids(sets[i]@).contains(k);
            let (p,entry) = entries[i];
            assert(entries.to_set().contains((p,entry)));
            assert(history@.contains_key(p) && history@[p] == entry);
            assert(closure::accepted(entry,sets[i],load,validate));
        }
    }
    Ok(known)
}

}
