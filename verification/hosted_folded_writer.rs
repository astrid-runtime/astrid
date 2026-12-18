//! Recover the first matching transition from a writer-certified journal prefix.
use super::*;
use crate::{arena_frame as frame,folded_scan,hosted_cold_journal::folded_journal};

#[path = "hosted_prepared_roots.rs"]
mod prepared;

#[path = "hosted_retired_root.rs"]
mod readback;

verus! {

/// Decode the writer's actual header on this stable positional image. The
/// writer hash and readback hash must implement the same digest contract.
proof fn writer_frame<M:crate::positional_read::Media,H:FrameDigest,W:Fn([u8;8],u64,&[u8])->[u8;32]>(
    source:Physical<M,H>,base:u64,rows:Seq<ArenaLocation>,i:int,body:Seq<u8>,write_hash:W)
    requires 0<=i<rows.len(),source.magic==frame::ROOT_MAGIC,source.version==frame::FRAME_VERSION,
        folded_journal(source.media.image(),base as int,rows,i,body,write_hash,source.magic,source.version),
        body.len()<=source.limit,
        forall|p:&[u8],sum:[u8;32]| #[trigger] write_hash.ensures((source.magic,p.len() as u64,p),sum)
            ==> sum==source.hash.digest(source.magic,p.len() as u64,p@),
    ensures source.valid(rows[i].offset),source.body(rows[i].offset)==body,
        source.size(rows[i].offset)==rows[i].payload_len==body.len(),
{
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    let image=source.media.image();
    let loc=rows[i];
    let at=loc.offset as int;
    let head=frame::header_bytes(source.magic,source.version,loc.payload_len,loc.checksum);
    assert(head.len()==frame::WIDTH);
    assert(image.subrange(at,at+52) =~= head);
    assert(head.take(8) =~= source.magic@);
    assert(head.subrange(8,10) =~= seq![source.version as u8,(source.version >> 8) as u8]);
    assert(head.subrange(12,20) =~= vstd::bytes::spec_u64_to_le_bytes(loc.payload_len));
    assert(head.subrange(20,52) =~= loc.checksum@);
    assert(image.subrange(at+12,at+20) =~= image.subrange(at,at+52).subrange(12,20));
    assert(source.size(loc.offset)==loc.payload_len);
    let span=image.subrange(at,at+52+body.len());
    assert(span==head+body);
    assert(span.skip(52) =~= body);
    assert(source.body(loc.offset) =~= span.skip(52));
    let p=choose|p:&[u8]| p@==body && #[trigger] write_hash.ensures((source.magic,body.len() as u64,p),loc.checksum);
    assert(write_hash.ensures((source.magic,p.len() as u64,p),loc.checksum));
    assert(source.hash.digest(source.magic,loc.payload_len,body)==loc.checksum);
    assert(crate::checkpoint_reader::header_matches(head,source.magic,source.version,loc));
}

/// Every frame up to the chosen transition comes from the checkpoint writer.
/// The runtime search receives no copy of the writer's offset table.
fn search_written<M:crate::positional_read::Media,H:FrameDigest,W:Fn([u8;8],u64,&[u8])->[u8;32]>(
    media:&M,hash:&H,base:u64,end:u64,limit:u64,name:&[u8],scheme:Scheme,prior:Option<crate::RootState>,
    replacement:crate::RootState,Ghost(rows):Ghost<Seq<ArenaLocation>>,Ghost(bodies):Ghost<Seq<Seq<u8>>>,
    Ghost(selected):Ghost<int>,write_hash:W) -> (out:Option<(bool,u64)>)
    requires base<=end,rows.len()==bodies.len(),0<=selected<rows.len(),
        bodies[selected]==crate::journal_transition::wire(name@,scheme,prior,replacement),
        forall|i:int| 0<=i<=selected ==> {
            let body=#[trigger] bodies[i];
            &&& folded_journal(media.image(),base as int,rows,i,body,write_hash,frame::ROOT_MAGIC,frame::FRAME_VERSION)
            &&& body.len()<=limit && rows[i].offset as int+frame::WIDTH+body.len()<=end
            &&& i<selected ==> body!=bodies[selected]
        },
        forall|p:&[u8],sum:[u8;32]| #[trigger] write_hash.ensures((frame::ROOT_MAGIC,p.len() as u64,p),sum)
            ==> sum==hash.digest(frame::ROOT_MAGIC,p.len() as u64,p@),
    ensures out matches Some((found,cursor)) ==> found &&
        cursor==rows[selected].offset as int+frame::WIDTH+rows[selected].payload_len,
{
    let ghost path=Seq::new((selected+1) as nat,|i:int| rows[i].offset);
    proof {
        let source=Physical{media,hash,magic:frame::ROOT_MAGIC,version:frame::FRAME_VERSION,limit};
        let frames=Media::frames(&source);
        assert forall|i:int| 0<=i<path.len() implies {
            let at=#[trigger] path[i];
            &&& at<end && frames.contains_key(at) && frames[at]==bodies[i]
            &&& if i<selected {frames[at]!=bodies[selected] &&
                path[i+1]==at as int+frame::WIDTH+frames[at].len()} else {rows[i].payload_len==bodies[i].len()}
        } by {
            writer_frame(source,base,rows,i,bodies[i],write_hash);
            if i<selected {
                assert(folded_journal(media.image(),base as int,rows,i+1,bodies[i+1],write_hash,frame::ROOT_MAGIC,frame::FRAME_VERSION));
            }
        }
        assert(folded_journal(media.image(),base as int,rows,0,bodies[0],write_hash,frame::ROOT_MAGIC,frame::FRAME_VERSION));
        folded_scan::certify_path(frames,path,base,rows[selected].offset,end,bodies[selected]);
    }
    find_known_root(media,hash,base,end,limit,name,scheme,prior,replacement,Ghost(rows[selected].offset),Ghost(path))
}

/// Follow an accepted root through the live batch append and a positional open
/// of its stabilized bytes. This exercises the production search on a batch
/// of arbitrary length; the executable scanner never receives its locations.
fn retained_root<S:frame::BatchFile,M:crate::positional_read::Media,H:FrameDigest,O:FnOnce(&S)->M>(
    file:&mut S,open:O,hash:&H,root:crate::root_transition::PreparedRoot<u64,crate::RootState>,
    earlier:Vec<crate::root_transition::PreparedRoot<u64,crate::RootState>>,
    writer:BTreeMap<u64,crate::RootState>,name:&[u8],scheme:Scheme,limit:u64,
    prior:Option<crate::RootState>,replacement:crate::RootState)
    -> (out:Option<(bool,u64)>)
    requires btree_map_inv(&writer), old(file).image().len()<=u64::MAX,
        (prior,replacement)==(root.binding().1,root.binding().2),
        root.binding().3@==crate::journal_transition::wire(name@,scheme,prior,replacement),
        root.binding().3.len()<=limit,
        forall|i:int| 0<=i<earlier.len() ==> {
            let row=#[trigger] earlier@[i];
            row.binding().3.len()<=limit && row.binding().3@!=root.binding().3@
        },
        forall|f:&S| #[trigger] open.requires((f,)),
        forall|f:&S,m:M| #[trigger] open.ensures((f,),m) ==> m.image()==f.image() && m.target()==f.target(),
    ensures final(file).target()==old(file).target(),
        out matches Some((found,cursor)) ==> found && cursor==final(file).image().len(),
{
    let ghost all=earlier@.push(root);
    let ghost bodies=Seq::new(all.len(),|i:int| all[i].binding().3@);
    let ghost base=file.image().len() as u64;
    let compute=|magic:[u8;8],n:u64,p:&[u8]| -> (sum:[u8;32])
        ensures sum==hash.digest(magic,n,p@),
    {hash.calculate(magic,n,p)};
    let (_,_,rows)=crate::hosted_live_checkpoint::retained_root_frame(root,earlier,writer,file,compute,
        frame::ROOT_MAGIC,frame::FRAME_VERSION).ok()?;
    let first=rows.first()?.offset;
    let last=rows.last()?;
    let end=last.end()?;
    let media=open(file);
    proof {
        let idx=rows.len() as int-1;
        assert(all[idx]==root);
        assert(folded_journal(file.image(),base as int,rows@,0,all[0].binding().3@,compute,frame::ROOT_MAGIC,frame::FRAME_VERSION));
        assert(first==base && base<=end);

        assert forall|i:int| 0<=i<=idx implies {
            let body=#[trigger] bodies[i];
            &&& folded_journal(media.image(),first as int,rows@,i,body,compute,frame::ROOT_MAGIC,frame::FRAME_VERSION)
            &&& body.len()<=limit && rows@[i].offset as int+frame::WIDTH+body.len()<=end
            &&& i<idx ==> body!=bodies[idx]
        } by {
            assert(folded_journal(file.image(),base as int,rows@,0,all[0].binding().3@,compute,frame::ROOT_MAGIC,frame::FRAME_VERSION));
            assert(folded_journal(file.image(),base as int,rows@,i,all[i].binding().3@,compute,frame::ROOT_MAGIC,frame::FRAME_VERSION));
            if i<idx {assert(all[i]==earlier@[i]);}
        }
    }
    search_written(&media,hash,first,end,limit,name,scheme,prior,replacement,Ghost(rows@),Ghost(bodies),Ghost(rows.len() as int-1),compute)
}

/// A historical frame may suppress a publication only after the replacement
/// commit passes the same owning-closure check used by ordinary recovery.
fn replay_checked_root<M:crate::positional_read::Media,H:FrameDigest,S:crate::closure_walk::Source<ObjectId>>(
    media:&M,hash:&H,bound:crate::wal_root_history::BoundJournal<'_,u64>,
    history:&mut BTreeMap<u64,(crate::RootState,u64)>,caught:&mut std::collections::BTreeSet<u64>,
    start:u64,end:u64,limit:u64,scheme:Scheme,objects:&mut S,known:&std::collections::BTreeSet<ObjectId>)
    -> (out:Option<(ReplayedRoot,std::collections::BTreeSet<ObjectId>,Option<Vec<u8>>)>)
    requires start<=end,btree_map_inv(old(history)),vstd::std_specs::btree::btree_set_inv(old(caught)),
        old(objects).valid(),vstd::std_specs::btree::btree_set_inv(known),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
    ensures ({
        let (owner,name,expected,replacement,offset)=bound.binding();
        let prior=old(history)@;
        let actual=if prior.contains_key(owner) {Some(prior[owner].0)} else {None};
        let wire=crate::journal_transition::wire(name,scheme,expected,replacement);
        let graph=old(objects).edges();
        &&& out.is_none() ==> final(history)@==prior
        &&& out matches Some((decision,seen,journal)) ==> {
            &&& old(objects).commit(replacement.commit)
            &&& crate::closure_walk::closed(replacement.commit,known@,graph,seen@)
            &&& crate::closure_walk::certified(graph,known@) ==> crate::closure_walk::certified(graph,known@.union(seen@))
            &&& match decision {
                ReplayedRoot::Refused(_) => false,
                ReplayedRoot::Historical(cursor) => {
                    let source=Physical{media,hash,magic:frame::ROOT_MAGIC,version:frame::FRAME_VERSION,limit};
                    &&& !old(caught)@.contains(owner) && (actual matches Some(r) && r.generation.value()>replacement.generation.value())
                    &&& journal.is_none() && final(history)@==prior
                    &&& exists|at:u64,path:Seq<u64>| start<=at && #[trigger] folded_scan::skipped(Media::frames(&source),path,start,at,wire)
                        && source.valid(at) && source.body(at)==wire && cursor==at as int+frame::WIDTH+wire.len() && cursor<=end
                },
                ReplayedRoot::Current => if actual==Some(replacement) {journal.is_none() && final(history)@==prior}
                    else {actual==expected && (journal matches Some(bytes) && bytes@==wire)
                        && final(history)@==prior.insert(owner,(replacement,offset))},
            }
        }
    }),
{
    use crate::wal_root_history::Decision;
    let decision=bound_root_search(media,hash,&bound,history,caught,start,end,limit,scheme)?;
    let historical=match decision {
        ReplayedRoot::Historical(_) => true,
        ReplayedRoot::Current => false,
        ReplayedRoot::Refused(_) => return None,
    };
    let (seen,publish)=bound.validate_replay(objects,known,historical).ok()?;
    let journal=match publish {
        Some(root) => match root.fold(history,scheme)? {
            Decision::AlreadyPublished => None,
            Decision::Applied(bytes) => Some(bytes),
            Decision::Conflict(_) => return None,
        },
        None => None,
    };
    Some((decision,seen,journal))
}

/// Apply two different owners' prepared roots to a single history, preserving
/// both offsets and the exact order of the journal records sent to the writer.
fn publish_pair(history:&mut BTreeMap<u64,(crate::RootState,u64)>,
    first:crate::wal_root_history::BoundJournal<'_,u64>,second:crate::wal_root_history::BoundJournal<'_,u64>,
    scheme:Scheme) -> (out:Result<Vec<Vec<u8>>,crate::wal_root_history::BatchError>)
    requires btree_map_inv(old(history)),first.binding().0!=second.binding().0,
        !old(history)@.contains_key(first.binding().0),!old(history)@.contains_key(second.binding().0),
        first.binding().2.is_none(),second.binding().2.is_none(),
        first.binding().1.len()<u64::MAX,second.binding().1.len()<u64::MAX,
    ensures ({
        let (a,an,ae,ar,ao)=first.binding();
        let (b,bn,be,br,bo)=second.binding();
        &&& final(history)@==old(history)@.insert(a,(ar,ao)).insert(b,(br,bo))
        &&& out matches Ok(bytes) && bytes.len()==2 &&
            bytes@[0].view()==crate::journal_transition::wire(an,scheme,ae,ar) &&
            bytes@[1].view()==crate::journal_transition::wire(bn,scheme,be,br)
    }),
{
    let rows=vec![first,second];
    let ghost before=history@;
    let ghost predicted=crate::wal_root_history::batch::prefix(before,rows@,2,scheme);
    let ghost (a,an,ae,ar,ao)=first.binding();
    let ghost (b,bn,be,br,bo)=second.binding();
    proof {
        reveal_with_fuel(crate::wal_root_history::batch::prefix,3);
        assert(rows@[0]==first && rows@[1]==second);
        assert(predicted.history==before.insert(a,(ar,ao)).insert(b,(br,bo)));
        assert(predicted.error.is_none());
        assert(predicted.journals =~= seq![crate::journal_transition::wire(an,scheme,ae,ar),
            crate::journal_transition::wire(bn,scheme,be,br)]);
    }
    let out=crate::wal_root_history::fold_batch(history,rows,scheme);
    if let Ok(bytes)=&out {
        assert(bytes@.map_values(|v:Vec<u8>| v@)[0]==bytes@[0]@);
        assert(bytes@.map_values(|v:Vec<u8>| v@)[1]==bytes@[1]@);
    }
    out
}

/// A conflicting later descriptor observes the accepted predecessor in the
/// private history. The caller receives the conflict before appending a batch.
fn reject_pair(history:&mut BTreeMap<u64,(crate::RootState,u64)>,
    first:crate::wal_root_history::BoundJournal<'_,u64>,second:crate::wal_root_history::BoundJournal<'_,u64>,
    scheme:Scheme) -> (out:Result<Vec<Vec<u8>>,crate::wal_root_history::BatchError>)
    requires btree_map_inv(old(history)),first.binding().0==second.binding().0,
        !old(history)@.contains_key(first.binding().0),first.binding().2.is_none(),
        first.binding().1.len()<u64::MAX,first.binding().3!=second.binding().3,
        second.binding().2!=Some(first.binding().3),
    ensures final(history)@==old(history)@.insert(first.binding().0,(first.binding().3,first.binding().4)),
        out matches Err(crate::wal_root_history::BatchError::Conflict{expected,actual}) &&
            expected==second.binding().2 && actual==Some(first.binding().3),
{
    let rows=vec![first,second];
    proof {reveal_with_fuel(crate::wal_root_history::batch::prefix,3);}
    crate::wal_root_history::fold_batch(history,rows,scheme)
}

enum QueueWriteError<E> { Fold(crate::wal_root_history::BatchError), Append(frame::BatchError<E>) }

/// Follow the complete staged queue into the coalesced root-journal write.
/// The private owner table can advance before a write fails.
fn write_queue<S:frame::BatchFile,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy>(
    history:&mut BTreeMap<u64,(crate::RootState,u64)>,pending:Vec<crate::wal_root_history::BoundJournal<'_,u64>>,
    scheme:Scheme,file:&mut S,hash:H,buffers:(Vec<u8>,Vec<ArenaLocation>))
    -> (out:Result<Vec<ArenaLocation>,QueueWriteError<S::Error>>)
    requires btree_map_inv(old(history)),old(file).image().len()<=u64::MAX,buffers.0.len()==0,buffers.1.len()==0,
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,b)),
    ensures final(file).target()==old(file).target(), ({
        let expected=crate::wal_root_history::batch::prefix(old(history)@,pending@,pending.len() as nat,scheme);
        let base=old(file).image().len() as int;
        &&& final(history)@==expected.history
        &&& match out {
            Err(QueueWriteError::Fold(e)) => expected.error==Some(e) && final(file).image()==old(file).image() && final(file).cursor()==old(file).cursor(),
            Err(QueueWriteError::Append(e)) => expected.error.is_none() && expected.journals.len()>0 && match e {
                frame::BatchError::Seek(f) => old(file).seek_failed(f) && final(file).image()==old(file).image(),
                frame::BatchError::Overflow => final(file).image()==old(file).image(),
                frame::BatchError::Write(f) => S::write_failed(old(file).target(),f),
            },
            Ok(rows) => {
                &&& expected.error.is_none() && rows.len()==expected.journals.len()
                &&& final(file).image().take(base)==old(file).image()
                &&& if rows.len()==0 {final(file).image()==old(file).image() && final(file).cursor()==old(file).cursor()}
                    else {final(file).cursor()==final(file).image().len() && rows@.first().offset==base &&
                        rows@.last().offset as int+frame::WIDTH+rows@.last().payload_len==final(file).image().len()}
                &&& forall|i:int| 0<=i<rows.len() ==> #[trigger] folded_journal(final(file).image(),base,rows@,i,
                    expected.journals[i],hash,frame::ROOT_MAGIC,frame::FRAME_VERSION)
            },
        }
    }),
{
    let ghost expected=crate::wal_root_history::batch::prefix(history@,pending@,pending.len() as nat,scheme);
    use crate::wal_root_history::publication;
    let reserve=|_:&[Vec<u8>]| -> (out:Result<frame::FrameBatch,()>) ensures out==Ok(buffers), {Ok(buffers)};
    let rows=match publication::write(history,pending,scheme,file,hash,reserve) {
        Ok(rows)=>rows,
        Err(publication::Error::Fold(e))=>return Err(QueueWriteError::Fold(e)),
        Err(publication::Error::Append(e))=>return Err(QueueWriteError::Append(e)),
        Err(publication::Error::Reserve(_))=>{assert(false);unreached()},
    };
    if rows.is_empty() {return Ok(rows);}
    proof {
        let magic=frame::ROOT_MAGIC; let version=frame::FRAME_VERSION;
        let base=old(file).image().len() as u64;
        let select=publication::payload;
        let (input,bytes)=choose|input:&[Vec<u8>],b:Seq<u8>| input@.map_values(|v:Vec<u8>| v@)==expected.journals &&
            file.image()==old(file).image()+b && #[trigger] frame::packed(input,select,hash,base,magic,version,Seq::empty(),b,rows@);
        assert forall|i:int| 0<=i<rows.len() implies #[trigger] folded_journal(file.image(),base as int,rows@,i,
            input@[i]@,hash,magic,version) by {
            crate::hosted_acknowledged_root::packed_row(input,select,hash,base,magic,version,Seq::empty(),bytes,rows@,i);
            let loc=rows@[i];let at=loc.offset as int-base;let end=at+frame::WIDTH+loc.payload_len;
            let selected=choose|b:&[u8]| #[trigger] select.ensures((&input@[i],),b) && b.len()==loc.payload_len &&
                hash.ensures((magic,loc.payload_len,b),loc.checksum) &&
                bytes.subrange(at,end)==frame::header_bytes(magic,version,loc.payload_len,loc.checksum)+b@;
            assert(frame::hashed(hash,magic,selected@,loc.checksum));
            assert(file.image().subrange(loc.offset as int,end+base) =~= bytes.subrange(at,end));
        }
        reveal_with_fuel(frame::packed,2);
        let last=rows@.last();
        let start=last.offset as int-base;
        let body=choose|b:&[u8]| #[trigger] select.ensures((&input@[rows.len() as int-1],),b) &&
            b.len()==last.payload_len && hash.ensures((magic,last.payload_len,b),last.checksum) &&
            bytes==bytes.take(start)+frame::header_bytes(magic,version,last.payload_len,last.checksum)+b@;
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(frame::header_bytes(magic,version,last.payload_len,last.checksum).len()==frame::WIDTH);
        assert(last.offset as int+frame::WIDTH+last.payload_len==file.image().len());
        assert(file.image().take(base as int) =~= old(file).image());
        assert forall|i:int| 0<=i<rows.len() implies #[trigger] folded_journal(file.image(),base as int,rows@,i,
            expected.journals[i],hash,magic,version) by {
            assert(input@.map_values(|v:Vec<u8>| v@)[i]==input@[i]@);
            assert(folded_journal(file.image(),base as int,rows@,i,input@[i]@,hash,magic,version));
        }
        assert(folded_journal(file.image(),base as int,rows@,0,expected.journals[0],hash,magic,version));
        assert(rows@.first().offset==base);
    }
    Ok(rows)
}

enum QueueFailure<E,M:crate::recovery_barrier::Files,S:crate::group_frontier::ResizeWal> {
    Write(QueueWriteError<E>),
    Stabilize(Vec<ArenaLocation>,M,Ghost<Seq<crate::recovery_barrier::Target>>,crate::recovery_barrier::Error<M::Error>),
    Retire(Vec<ArenaLocation>,M,crate::group_frontier::CheckpointError<S::Error>),
}

/// Follow the written queue through the recovery barrier and durable WAL
/// retirement. The handoff must preserve the actual journal handle and bytes.
fn retire_queue<B,M,S,H,F,A,R>(history:&mut BTreeMap<u64,(crate::RootState,u64)>,
    pending:Vec<crate::wal_root_history::BoundJournal<'_,u64>>,scheme:Scheme,file:&mut B,hash:H,
    buffers:(Vec<u8>,Vec<ArenaLocation>),files:F,bind:A,rewind:R,wal_target:Ghost<(int,Seq<u8>)>)
    -> (out:Result<(S,Vec<ArenaLocation>),QueueFailure<B::Error,M,S>>)
    where B:frame::BatchFile,M:crate::recovery_barrier::Files,S:crate::group_frontier::ResizeWal,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,F:FnOnce(&B)->M,A:FnOnce((),&M)->S,R:FnOnce(S)->Result<S,S::Error>,
    requires btree_map_inv(old(history)),old(file).image().len()<=u64::MAX,buffers.0.len()==0,buffers.1.len()==0,
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,b)),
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
    ensures final(file).target()==old(file).target(), ({
        let expected=crate::wal_root_history::batch::prefix(old(history)@,pending@,pending.len() as nat,scheme);
        &&& final(history)@==expected.history
        &&& out matches Err(QueueFailure::Write(e)) ==> match e {
            QueueWriteError::Fold(f)=>expected.error==Some(f) && final(file).image()==old(file).image() && final(file).cursor()==old(file).cursor(),
            QueueWriteError::Append(frame::BatchError::Seek(f))=>expected.error.is_none() && old(file).seek_failed(f) && final(file).image()==old(file).image(),
            QueueWriteError::Append(frame::BatchError::Overflow)=>expected.error.is_none() && final(file).image()==old(file).image(),
            QueueWriteError::Append(frame::BatchError::Write(f))=>expected.error.is_none() && B::write_failed(old(file).target(),f),
        }
        &&& out matches Err(QueueFailure::Stabilize(rows,m,prior,e)) ==> {
            use crate::recovery_barrier::{Target,Error};
            &&& expected.error.is_none() && m.roots_target()==old(file).target() && m.pending().get(Target::Roots)==Some(final(file).image())
            &&& rows.len()==expected.journals.len() && forall|i:int| 0<=i<rows.len() ==>
                #[trigger] folded_journal(final(file).image(),old(file).image().len() as int,rows@,i,expected.journals[i],hash,frame::ROOT_MAGIC,frame::FRAME_VERSION)
            &&& m.calls()==match e {
                Error::Arena(_)=>prior@.push(Target::Arena),
                Error::Roots(_)=>prior@.push(Target::Arena).push(Target::Roots),
                Error::Representations(_)=>prior@.push(Target::Arena).push(Target::Roots).push(Target::Representations),
            }
        }
        &&& out matches Err(QueueFailure::Retire(rows,m,e)) ==> {
            &&& expected.error.is_none() && m.roots_target()==old(file).target() && rows.len()==expected.journals.len()
            &&& forall|i:int| 0<=i<rows.len() ==> #[trigger] folded_journal(final(file).image(),old(file).image().len() as int,rows@,i,expected.journals[i],hash,frame::ROOT_MAGIC,frame::FRAME_VERSION)
            &&& exists|initial:S| #[trigger] bind.ensures(((),&m),initial) && initial.wal_target()==wal_target@ &&
                crate::hosted_recovery_barrier::stopped_retirement(initial,rewind,e) &&
                (if initial.volume_wal() {initial.canonical_pending()} else {initial.canonical_stable()}).get(crate::recovery_barrier::Target::Roots)==Some(final(file).image())
        }
        &&& out matches Ok((sink,rows)) ==> {
            let roots=crate::recovery_barrier::Target::Roots;
            let stable=sink.canonical_stable()[roots];
            let base=old(file).image().len() as int;
            &&& expected.error.is_none() && rows.len()==expected.journals.len()
            &&& sink.roots_target()==old(file).target() && sink.wal_target()==wal_target@
            &&& sink.roots_target()!=sink.arena_target() && sink.roots_target()!=sink.wal_target() && sink.arena_target()!=sink.wal_target()
            &&& sink.stable_image()==Seq::<u8>::empty() && sink.canonical_stable().get(roots)==Some(final(file).image())
            &&& stable.take(base)==old(file).image()
            &&& forall|i:int| 0<=i<rows.len() ==> #[trigger] folded_journal(stable,base,rows@,i,expected.journals[i],
                hash,frame::ROOT_MAGIC,frame::FRAME_VERSION)
        }
    }),
{
    let rows=match write_queue(history,pending,scheme,file,hash,buffers) {
        Ok(rows)=>rows,Err(e)=>return Err(QueueFailure::Write(e)),
    };
    let mut captured=files(file);
    let ghost prior=captured.calls();
    let outcome=crate::hosted_recovery_barrier::recovered_checkpoint(&mut captured,(),bind,rewind,
        Ghost(|_:()| wal_target@));
    match outcome {
        Ok(Ok(sink))=>Ok((sink,rows)),
        Err(e)=>Err(QueueFailure::Stabilize(rows,captured,Ghost(prior),e)),
        Ok(Err(e))=>Err(QueueFailure::Retire(rows,captured,e)),
    }
}

/// Bind the returned table from the production batch fold to the same
/// mount watermark lower bound as the recovered predecessor.
fn fold_preserving_mount_watermark<P:Ord>(
    history:&mut BTreeMap<P,(crate::RootState,u64)>,
    rows:Vec<crate::wal_root_history::BoundJournal<'_,P>>,scheme:Scheme,
    Ghost(owner):Ghost<P>,Ghost(values):Ghost<Map<crate::RootState,Seq<u8>>>,
    namespace:u64,minimum:u64,
) -> (out:Result<Vec<Vec<u8>>,crate::wal_root_history::BatchError>)
    requires
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        btree_map_inv(old(history)),
        old(history)@.contains_key(owner),values.contains_key(old(history)@[owner].0),
        crate::mount_watermark_codec::decoded_mount_watermark(values[old(history)@[owner].0])
            matches Some((ns,sequence)) && ns==namespace && sequence>=minimum,
        forall|i:int| 0<=i<rows.len() && (#[trigger] rows@[i].binding()).0==owner ==>
            values.contains_key(rows@[i].binding().3)
            && (crate::mount_watermark_codec::decoded_mount_watermark(values[rows@[i].binding().3])
                matches Some((ns,sequence)) && ns==namespace && sequence>=minimum),
    ensures out.is_ok() ==> {
        &&& final(history)@.contains_key(owner)
        &&& values.contains_key(final(history)@[owner].0)
        &&& crate::mount_watermark_codec::decoded_mount_watermark(values[final(history)@[owner].0])
            matches Some((ns,sequence)) && ns==namespace && sequence>=minimum
    },
{
    proof {
        crate::wal_root_history::batch::preserves_owner_watermark(
            history@,rows@,rows.len() as nat,scheme,owner,values,namespace,minimum);
    }
    crate::wal_root_history::fold_batch(history,rows,scheme)
}

/// Follow the folded watermark through the production journal append.
/// Durability and a cold decoder are separate obligations.
fn publish_preserved_mount_watermark<P:Ord,S:frame::BatchFile,H,A,E>(
    history:&mut BTreeMap<P,(crate::RootState,u64)>,
    rows:Vec<crate::wal_root_history::BoundJournal<'_,P>>,scheme:Scheme,
    file:&mut S,hash:H,reserve:A,
    Ghost(owner):Ghost<P>,Ghost(values):Ghost<Map<crate::RootState,Seq<u8>>>,
    namespace:u64,minimum:u64,
) -> (out:Result<Vec<ArenaLocation>,crate::wal_root_history::publication::Error<E,S::Error>>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        A:FnOnce(&[Vec<u8>])->Result<frame::FrameBatch,E>,
    requires
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        btree_map_inv(old(history)),old(file).image().len()<=u64::MAX,
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,b)),
        forall|rows:&[Vec<u8>]| #[trigger] reserve.requires((rows,)),
        forall|rows:&[Vec<u8>],scratch:frame::FrameBatch|
            #[trigger] reserve.ensures((rows,),Ok(scratch)) ==> scratch.0.len()==0 && scratch.1.len()==0,
        old(history)@.contains_key(owner),values.contains_key(old(history)@[owner].0),
        crate::mount_watermark_codec::decoded_mount_watermark(values[old(history)@[owner].0])
            matches Some((ns,sequence)) && ns==namespace && sequence>=minimum,
        forall|i:int| 0<=i<rows.len() && (#[trigger] rows@[i].binding()).0==owner ==>
            values.contains_key(rows@[i].binding().3)
            && (crate::mount_watermark_codec::decoded_mount_watermark(values[rows@[i].binding().3])
                matches Some((ns,sequence)) && ns==namespace && sequence>=minimum),
    ensures out matches Ok(locations) ==> {
        let folded=crate::wal_root_history::batch::prefix(old(history)@,rows@,rows.len() as nat,scheme);
        &&& final(history)@==folded.history
        &&& final(history)@.contains_key(owner)
        &&& values.contains_key(final(history)@[owner].0)
        &&& (crate::mount_watermark_codec::decoded_mount_watermark(values[final(history)@[owner].0])
            matches Some((ns,sequence)) && ns==namespace && sequence>=minimum)
        &&& final(file).target()==old(file).target()
        &&& locations.len()==folded.journals.len()
        &&& if locations.len()==0 {final(file).image()==old(file).image()}
            else { exists|input:&[Vec<u8>],bytes:Seq<u8>|
                input@.map_values(|v:Vec<u8>|v@)==folded.journals
                && final(file).image()==old(file).image()+bytes
                && #[trigger] frame::packed(input,crate::wal_root_history::publication::payload,hash,
                    old(file).image().len() as u64,frame::ROOT_MAGIC,frame::FRAME_VERSION,
                    Seq::empty(),bytes,locations@)
            }
    },
{
    proof {
        crate::wal_root_history::batch::preserves_owner_watermark(
            history@,rows@,rows.len() as nat,scheme,owner,values,namespace,minimum);
    }
    crate::wal_root_history::publication::write(history,rows,scheme,file,hash,reserve)
}

/// Carry the bounded System root into the stable journal before retiring WAL.
fn retire_queue_preserving_mount_watermark<B,M,S,H,F,A,R>(history:&mut BTreeMap<u64,(crate::RootState,u64)>,
    pending:Vec<crate::wal_root_history::BoundJournal<'_,u64>>,scheme:Scheme,file:&mut B,hash:H,
    buffers:(Vec<u8>,Vec<ArenaLocation>),files:F,bind:A,rewind:R,wal_target:Ghost<(int,Seq<u8>)>,
    Ghost(owner):Ghost<u64>,Ghost(values):Ghost<Map<crate::RootState,Seq<u8>>>,
    namespace:u64,minimum:u64)
    -> (out:Result<(S,Vec<ArenaLocation>),QueueFailure<B::Error,M,S>>)
    where B:frame::BatchFile,M:crate::recovery_barrier::Files,S:crate::group_frontier::ResizeWal,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,F:FnOnce(&B)->M,A:FnOnce((),&M)->S,R:FnOnce(S)->Result<S,S::Error>,
    requires btree_map_inv(old(history)),old(file).image().len()<=u64::MAX,buffers.0.len()==0,buffers.1.len()==0,
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,b)),
        forall|b:&B| #[trigger] files.requires((b,)),
        forall|b:&B,m:M| #[trigger] files.ensures((b,),m) ==> {
            &&& Some(b.image())==m.pending().get(crate::recovery_barrier::Target::Roots) && b.target()==m.roots_target()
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
        old(history)@.contains_key(owner),values.contains_key(old(history)@[owner].0),
        crate::mount_watermark_codec::decoded_mount_watermark(values[old(history)@[owner].0])
            matches Some((ns,sequence)) && ns==namespace && sequence>=minimum,
        forall|i:int| 0<=i<pending.len() && (#[trigger] pending@[i].binding()).0==owner ==>
            values.contains_key(pending@[i].binding().3)
            && (crate::mount_watermark_codec::decoded_mount_watermark(values[pending@[i].binding().3])
                matches Some((ns,sequence)) && ns==namespace && sequence>=minimum),
    ensures out matches Ok((sink,rows)) ==> {
        let roots=crate::recovery_barrier::Target::Roots;
        let folded=crate::wal_root_history::batch::prefix(old(history)@,pending@,pending.len() as nat,scheme);
        &&& final(history)@==folded.history
        &&& final(history)@.contains_key(owner)
        &&& values.contains_key(final(history)@[owner].0)
        &&& (crate::mount_watermark_codec::decoded_mount_watermark(values[final(history)@[owner].0])
            matches Some((ns,sequence)) && ns==namespace && sequence>=minimum)
        &&& sink.roots_target()==old(file).target() && sink.wal_target()==wal_target@
        &&& sink.stable_image()==Seq::<u8>::empty()
        &&& sink.canonical_stable().get(roots)==Some(final(file).image())
        &&& rows.len()==folded.journals.len()
        &&& forall|i:int| 0<=i<rows.len() ==>
            #[trigger] folded_journal(sink.canonical_stable()[roots],old(file).image().len() as int,
                rows@,i,folded.journals[i],hash,frame::ROOT_MAGIC,frame::FRAME_VERSION)
    },
{
    proof {
        crate::wal_root_history::batch::preserves_owner_watermark(
            history@,pending@,pending.len() as nat,scheme,owner,values,namespace,minimum);
    }
    retire_queue(history,pending,scheme,file,hash,buffers,files,bind,rewind,wal_target)
}


}
