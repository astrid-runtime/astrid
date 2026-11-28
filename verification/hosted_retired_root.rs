//! Read the selected owner transition from the retired queue's stable journal.
use super::*;

verus! {

fn read_retired<B,M,S,H,F,A,R,D,O,V:crate::closure_walk::Source<ObjectId>>(history:&mut BTreeMap<u64,(crate::RootState,u64)>,
    older:crate::wal_root_history::BoundJournal<'_,u64>,objects:&mut V,known:std::collections::BTreeSet<ObjectId>,
    root:crate::wal_root_history::BoundJournal<'_,u64>,name:&[u8],prior:Option<crate::RootState>,next:crate::RootState,
    scheme:Scheme,file:&mut B,hash:&H,buffers:(Vec<u8>,Vec<ArenaLocation>),files:F,bind:A,rewind:R,
    wal_target:Ghost<(int,Seq<u8>)>,open:O,limit:u64)
    -> (out:Result<(S,D,Option<bool>),QueueFailure<B::Error,M,S>>)
    where B:frame::BatchFile,M:crate::recovery_barrier::Files,S:crate::group_frontier::ResizeWal,
        H:FrameDigest,F:FnOnce(&B)->M,A:FnOnce((),&M)->S,R:FnOnce(S)->Result<S,S::Error>,
        D:crate::positional_read::Media,O:FnOnce(&S)->D,
    requires old(objects).valid(),vstd::std_specs::btree::btree_set_inv(&known),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        known@.contains(older.binding().3.commit),known@.contains(next.commit),
        super::prepared::readable::<V>(old(objects).edges(),older.binding().3.commit),
        super::prepared::readable::<V>(old(objects).edges(),next.commit),
        btree_map_inv(old(history)),old(file).image().len()<=u64::MAX,buffers.0.len()==0,buffers.1.len()==0,
        root.binding().1==name@,root.binding().2==prior,root.binding().3==next,name.len()<u64::MAX,
        prior==(if old(history)@.contains_key(root.binding().0) {Some(old(history)@[root.binding().0].0)} else {None}),
        prior!=Some(next),crate::journal_transition::wire(name@,scheme,prior,next).len()<=limit,
        forall|s:&S| #[trigger] open.requires((s,)),
        forall|s:&S,d:D| #[trigger] open.ensures((s,),d) ==> d.target()==s.roots_target() &&
            s.canonical_stable().get(crate::recovery_barrier::Target::Roots)==Some(d.image()),
        forall|b:&B| #[trigger] files.requires((b,)),
        forall|b:&B,m:M| #[trigger] files.ensures((b,),m) ==> {
            &&& m.roots_target()==b.target() && m.pending().get(crate::recovery_barrier::Target::Roots)==Some(b.image())
            &&& m.pending().contains_key(crate::recovery_barrier::Target::Arena) && m.arena_target()!=b.target()
            &&& wal_target@!=m.arena_target() && wal_target@!=b.target()
            &&& m.has_representations() ==> m.pending().contains_key(crate::recovery_barrier::Target::Representations)
        },
        forall|m:&M| #[trigger] bind.requires(((),m)),
        forall|m:&M,s:S| #[trigger] bind.ensures(((),m),s) ==> s.wal_target()==wal_target@ &&
            s.roots_target()==m.roots_target() && s.arena_target()==m.arena_target() &&
            s.volume_wal()==m.volume_id().is_some() && (m.volume_id() matches Some(id) ==> id==s.wal_target().0) &&
            s.canonical_pending()==m.pending() && s.canonical_stable()==m.durable(),
        forall|s:S| #[trigger] rewind.requires((s,)),
        forall|s:S,r:S| #[trigger] rewind.ensures((s,),Ok(r)) ==>
            r.roots_target()==s.roots_target() && r.arena_target()==s.arena_target() && r.wal_target()==s.wal_target() &&
            r.volume_wal()==s.volume_wal() && r.canonical_pending()==s.canonical_pending() &&
            r.canonical_stable()==s.canonical_stable() && r.buffered_image()==s.buffered_image(),
    ensures out matches Err(QueueFailure::Write(QueueWriteError::Fold(_))) ==> false,
        out matches Err(QueueFailure::Stabilize(rows,m,prior_calls,e)) ==> {
            use crate::recovery_barrier::{Target,Error};
            &&& rows.len()==1 && m.roots_target()==old(file).target()
            &&& m.pending().get(Target::Roots)==Some(final(file).image())
            &&& m.calls()==match e {
                Error::Arena(_)=>prior_calls@.push(Target::Arena),
                Error::Roots(_)=>prior_calls@.push(Target::Arena).push(Target::Roots),
                Error::Representations(_)=>prior_calls@.push(Target::Arena).push(Target::Roots).push(Target::Representations),
            }
        },
        out matches Err(QueueFailure::Retire(rows,m,e)) ==> rows.len()==1 &&
            exists|initial:S| #[trigger] bind.ensures(((),&m),initial) && initial.wal_target()==wal_target@ &&
                crate::hosted_recovery_barrier::stopped_retirement(initial,rewind,e) &&
                (if initial.volume_wal() {initial.canonical_pending()} else {initial.canonical_stable()}).get(crate::recovery_barrier::Target::Roots)==Some(final(file).image()),
        out matches Ok((sink,d,found)) ==> {
        &&& sink.wal_target()==wal_target@ && sink.stable_image()==Seq::<u8>::empty()
        &&& d.target()==old(file).target() && d.image()==final(file).image()
        &&& d.image().take(old(file).image().len() as int)==old(file).image()
        &&& final(history)@==old(history)@.insert(root.binding().0,(next,root.binding().4))
        &&& found matches Some(hit) ==> hit
    },
{
    let ghost old_history=history@;
    let ghost base=file.image().len() as u64;
    let compute=|magic:[u8;8],n:u64,p:&[u8]| -> (sum:[u8;32]) ensures sum==hash.digest(magic,n,p@),
        {hash.calculate(magic,n,p)};
    let batch=super::prepared::cached_pair(objects,known,older,root);
    let ghost expected=crate::wal_root_history::batch::prefix(history@,batch@,1,scheme);
    proof {
        reveal_with_fuel(crate::wal_root_history::batch::prefix,2);
        assert(expected.journals =~= seq![crate::journal_transition::wire(name@,scheme,prior,next)]);
    }
    let (sink,rows)=retire_queue(history,batch,scheme,file,compute,buffers,files,bind,rewind,wal_target)?;
    let reopened=open(&sink);
    let row=rows.first().unwrap();
    let found=if let Some(end)=row.end() {
        proof {
            let source=Physical{media:&reopened,hash,magic:frame::ROOT_MAGIC,version:frame::FRAME_VERSION,limit};
            let wire=crate::journal_transition::wire(name@,scheme,prior,next);
            let stable=sink.canonical_stable()[crate::recovery_barrier::Target::Roots];
            assert(stable==reopened.image());
            assert(rows.len()==1 && expected.journals[0]==wire);
            assert(folded_journal(stable,base as int,rows@,0,expected.journals[0],compute,frame::ROOT_MAGIC,frame::FRAME_VERSION));
            assert(folded_journal(reopened.image(),base as int,rows@,0,wire,compute,frame::ROOT_MAGIC,frame::FRAME_VERSION));
            writer_frame(source,base,rows@,0,wire,compute);
        }
        folded_root_at(&reopened,hash,row.offset,end,limit,name,scheme,prior,next)
    } else {None};
    Ok((sink,reopened,found))
}

/// Exhausted scratch space after a valid fold cannot reach the file.
fn allocation_failure<B:frame::BatchFile,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy>(
    history:&mut BTreeMap<u64,(crate::RootState,u64)>,root:crate::wal_root_history::BoundJournal<'_,u64>,
    scheme:Scheme,file:&mut B,hash:H) -> (failed:bool)
    requires old(file).image().len()<=u64::MAX,btree_map_inv(old(history)),!old(history)@.contains_key(root.binding().0),
        root.binding().2.is_none(),root.binding().1.len()<u64::MAX,
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,b)),
    ensures failed,final(file).target()==old(file).target(),final(file).cursor()==old(file).cursor(),
        final(file).image()==old(file).image(),final(history)@==old(history)@.insert(root.binding().0,(root.binding().3,root.binding().4)),
{
    use crate::wal_root_history::publication;
    let pending=vec![root];
    let reserve=|_:&[Vec<u8>]| -> (out:Result<frame::FrameBatch,()>) ensures out==Err(()), {Err(())};
    proof {reveal_with_fuel(crate::wal_root_history::batch::prefix,2);}
    match publication::write(history,pending,scheme,file,hash,reserve) {
        Err(publication::Error::Reserve(()))=>true,
        _=>false,
    }
}

}
