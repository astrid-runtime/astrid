//! Recover the first matching transition from a writer-certified journal prefix.
use super::*;
use crate::{arena_frame as frame,folded_scan,hosted_cold_journal::folded_journal};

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

}
