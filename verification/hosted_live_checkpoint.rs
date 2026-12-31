//! Follow a live WAL checkpoint from retained roots to physical journal frames and cold replay.
use crate::hosted_cold_journal::{self as cold,folded_journal};
use crate::{owner_codec::Owner, root_transition::PreparedRoot, root_wire};
use std::collections::BTreeMap;
use vstd::laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq};
use vstd::pervasive::obeys_clone_eq;
use vstd::prelude::*;
use vstd::std_specs::{btree::btree_map_inv, iter::IteratorSpec};

verus! {
type WriterRoots=BTreeMap<u64,crate::RootState>;

fn journal_bytes<'a>(row:&'a &[u8]) -> (bytes:&'a [u8])
    ensures bytes@==(*row)@,
{ *row }

/// Fold an accepted root after an arbitrary pending prefix. The last physical frame
/// contains that transition's journal; the receipt names its replacement at the same owner.
pub(crate) fn retained_root_frame<S:crate::arena_frame::BatchFile,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy>(
    root:PreparedRoot<u64,crate::RootState>,initial_pending:Vec<PreparedRoot<u64,crate::RootState>>,
    initial_writer:WriterRoots,file:&mut S,hash:H,magic:[u8;8],version:u16)
    -> (out:Result<(WriterRoots,crate::RootState,Vec<crate::arena_frame::ArenaLocation>),crate::arena_frame::BatchError<S::Error>>)
    requires btree_map_inv(&initial_writer),obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),obeys_clone_eq::<u64>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((magic,n,b)),
        old(file).image().len()<=u64::MAX,
    ensures final(file).target()==old(file).target(),
        out matches Ok((roots,ack,rows)) ==> {
            let desc=root.binding();
            &&& ack==desc.2 && roots@==initial_writer@.insert(desc.0,ack)
            &&& final(file).image().take(old(file).image().len() as int)==old(file).image()
            &&& rows@.last().offset as int+crate::arena_frame::WIDTH+rows@.last().payload_len==final(file).image().len()
            &&& rows.len()==initial_pending.len()+1
            &&& forall|i:int| 0<=i<rows.len() ==> #[trigger] folded_journal(final(file).image(),old(file).image().len() as int,
                rows@,i,initial_pending@.push(root)[i].binding().3@,hash,magic,version)
            &&& final(file).image().len()>=old(file).image().len()+crate::arena_frame::WIDTH+desc.3.len()
            &&& final(file).image().skip(final(file).image().len()-desc.3.len())==desc.3@
        },
{
    use crate::arena_frame as frame;
    let mut pending=initial_pending;
    let mut writer=initial_writer;
    let ghost prior=pending@;
    root.retain(&mut pending);
    let (ack,())=root.publish(&mut writer,|_,_,_| (),|_,_,_| ());
    let project=PreparedRoot::<u64,crate::RootState>::journal_bytes;
    let retained=pending.as_slice();
    let payloads=crate::group_frontier::journals(retained,project);
    let select=journal_bytes;
    let input=payloads.as_slice();
    let rows=frame::append_batch(file,input,select,hash,magic,version,(Vec::new(),Vec::new()))?;
    proof {
        let base=old(file).image().len() as u64;
        let bytes=choose|b:Seq<u8>| file.image()==old(file).image()+b &&
            #[trigger] frame::packed(input,select,hash,base,magic,version,Seq::empty(),b,rows@);
        assert forall|j:int| 0<=j<rows.len() implies #[trigger] folded_journal(file.image(),base as int,rows@,j,
            prior.push(root)[j].binding().3@,hash,magic,version) by {
            crate::hosted_acknowledged_root::packed_row(input,select,hash,base,magic,version,Seq::empty(),bytes,rows@,j);
            assert(project.ensures((&retained@[j],),payloads@[j]));
            if j<prior.len() {assert(pending@.drop_last()[j]==pending@[j]);}
            let loc=rows@[j];
            let at=loc.offset as int-base;
            let end=at+frame::WIDTH+loc.payload_len;
            let selected=choose|b:&[u8]| #[trigger] select.ensures((&input@[j],),b) && b.len()==loc.payload_len &&
                hash.ensures((magic,loc.payload_len,b),loc.checksum) &&
                bytes.subrange(at,end)==frame::header_bytes(magic,version,loc.payload_len,loc.checksum)+b@;
            assert(frame::hashed(hash,magic,selected@,loc.checksum));
            assert(file.image().subrange(loc.offset as int,end+base) =~= bytes.subrange(at,end));
        }
        reveal_with_fuel(frame::packed,2);
        let i=rows.len() as int-1;
        let loc=rows@[i];
        let start=loc.offset as int-base;
        assert(project.ensures((&retained@[i],),payloads@[i]));
        assert(input@[i]@==root.binding().3@);
        let body=choose|b:&[u8]| #[trigger] select.ensures((&input@[i],),b) &&
            b.len()==loc.payload_len && hash.ensures((magic,loc.payload_len,b),loc.checksum) &&
            bytes==bytes.take(start)+frame::header_bytes(magic,version,loc.payload_len,loc.checksum)+b@;
        assert(frame::hashed(hash,magic,root.binding().3@,loc.checksum));
        let prefix=bytes.take(start);
        assert(file.image().take(old(file).image().len() as int) =~= old(file).image());
        assert(file.image() =~= old(file).image()+prefix+frame::header_bytes(magic,version,loc.payload_len,loc.checksum)+body@);
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(frame::header_bytes(magic,version,loc.payload_len,loc.checksum).len()==frame::WIDTH);
        assert(file.image().skip(file.image().len()-root.binding().3.len()) =~= root.binding().3@);
    };
    Ok((writer,ack,rows))
}

spec fn selected_wire(s:crate::root_transition::SelectedRoot<u64>,names:spec_fn(u64)->Seq<u8>,scheme:root_wire::Scheme) -> Seq<u8> {
    let (key,prior,next)=s.binding();
    crate::journal_transition::wire(names(key),scheme,prior,next)
}

/// Prepare an arbitrary retained prefix with the production journal encoder at each owner.
fn prepare_checkpoint_prefix<N:Fn(&u64)->Owner+Copy>(selected:Vec<crate::root_transition::SelectedRoot<u64>>,
    name:N,names:Ghost<spec_fn(u64)->Seq<u8>>,scheme:root_wire::Scheme)
    -> (out:Vec<PreparedRoot<u64,crate::RootState>>)
    requires forall|p:&u64| #[trigger] name.requires((p,)),
        forall|p:&u64,o:Owner| #[trigger] name.ensures((p,),o) ==> o.bytes()==(names@)(*p),
    ensures out.len()==selected.len(),forall|i:int| 0<=i<selected.len() ==> {
        let b=(#[trigger] out@[i]).binding();
        &&& (b.0,b.1,b.2)==selected@[i].binding()
        &&& b.3@==selected_wire(selected@[i],names@,scheme)
    },
{
    let mut out:Vec<PreparedRoot<u64,crate::RootState>>=Vec::with_capacity(selected.len());
    let mut it=selected.into_iter();
    loop
        invariant out.len()<=selected.len(),it.remaining()==selected@.skip(out.len() as int),
            forall|p:&u64| #[trigger] name.requires((p,)),
            forall|p:&u64,o:Owner| #[trigger] name.ensures((p,),o) ==> o.bytes()==(names@)(*p),
            forall|i:int| 0<=i<out.len() ==> {
                let b=(#[trigger] out@[i]).binding();
                &&& (b.0,b.1,b.2)==selected@[i].binding()
                &&& b.3@==selected_wire(selected@[i],names@,scheme)
            },
        decreases selected.len()-out.len(),
    {
        let Some(s)=it.next() else {assert(out.len()==selected.len());return out;};
        assert(s==selected@[out.len() as int]);
        let prepared=s.encode_journal(scheme,|p:&u64| -> (bytes:Vec<u8>)
            ensures bytes@==(names@)(*p),bytes.len()<u64::MAX, {name(p).encode()}).unwrap();
        out.push(prepared);
        assert(it.remaining() =~= selected@.skip(out.len() as int));
    }
}

enum LiveFoldError<F,E> {
    Append(crate::arena_frame::BatchError<F>),
    Barrier(E),
    Retirement(crate::group_frontier::CheckpointError<E>,Ghost<Seq<crate::arena_frame::ArenaLocation>>),
    FrameLimit(usize),
}

/// Retire the actual WAL bound to the newly appended journal. The selected media
/// must expose that file's target and pending bytes before the barrier starts.
#[verifier::loop_isolation(false)]
fn checkpoint_retained_roots<File,Hash,S,Bind,A,R,J,V,Seek,Read,Open,Name,Key>(selected:crate::root_transition::SelectedRoot<u64>,
    earlier:Vec<crate::root_transition::SelectedRoot<u64>>,writer:WriterRoots,file:&mut File,hash:Hash,
    receipt:crate::commit_outcome::CommitOutcome,
    bind:Bind,arena:A,representations:R,roots:J,volume:V,rewind:Seek,
    owner:Owner,scheme:root_wire::Scheme,owners:Ghost<spec_fn(u64)->Owner>,name_of:Name,key_of:Key,
    open:Open,limit:u64,first:cold::InitialSnapshot<u64>,prior_rows:Ghost<Seq<cold::Row<u64>>>)
    -> (out:Result<(S,WriterRoots,crate::hosted_acknowledged_root::JournalCommit,Vec<crate::arena_frame::ArenaLocation>,Result<BTreeMap<u64,(crate::RootState,u64)>,crate::hosted_cold_snapshot::JournalFailure<Read::Error>>,Result<BTreeMap<u64,(crate::RootState,u64)>,crate::hosted_journal_scan::ScanError<u64,Read::Error>>),LiveFoldError<File::Error,S::Error>>)
    where File:crate::arena_frame::BatchFile, Hash:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        S:crate::group_frontier::ResizeWal,Bind:FnOnce(&File)->S,
        A:FnOnce(S)->Result<S,S::Error>,R:FnOnce(S)->Result<S,S::Error>,J:FnOnce(S)->Result<S,S::Error>,
        V:FnOnce(S)->Result<S,S::Error>,Seek:FnOnce(S)->Result<S,S::Error>,
        Read:crate::frame_repair::FrameReader,Open:Fn(&S,u64)->(Read,u64),
        Name:Fn(&u64)->Owner+Copy,Key:Fn(Owner)->u64+Copy,
    requires btree_map_inv(&writer),obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),obeys_clone_eq::<u64>(),
        receipt.binding().0==selected.binding().2,
        old(file).image().len()<=u64::MAX,
        (first.is_none() && old(file).image().len()==0 && prior_rows@.len()==0) ||
            cold::certified(first,prior_rows@,old(file).image(),|p:u64| (owners@)(p).bytes(),scheme,limit,hash),
        forall|p:&u64| #[trigger] name_of.requires((p,)),
        forall|p:&u64,o:Owner| #[trigger] name_of.ensures((p,),o) ==> o.bytes()==(owners@)(*p).bytes(),
        forall|o:Owner| #[trigger] name_of.ensures((&selected.binding().0,),o) ==> o.bytes()==owner.bytes(),
        forall|o:Owner| #[trigger] key_of.requires((o,)),
        forall|p:u64,o:Owner,k:u64| o.bytes()==(#[trigger] (owners@)(p)).bytes() && #[trigger] key_of.ensures((o,),k) ==> k==p,
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@ && #[trigger] hash.ensures((crate::arena_frame::ROOT_MAGIC,n,a),d) &&
            #[trigger] hash.ensures((crate::arena_frame::ROOT_MAGIC,n,b),e) ==> d==e,
        forall|s:S,at:u64| #[trigger] open.requires((&s,at)),
        forall|s:S,at:u64,pair:(Read,u64)| #[trigger] open.ensures((&s,at),pair) ==>
            pair.0.target()==s.roots_target() && pair.0.position()==at && pair.1==pair.0.image().len() &&
            s.canonical_stable().get(crate::recovery_barrier::Target::Roots)==Some(pair.0.image()),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
        forall|f:&File| #[trigger] bind.requires((f,)),
        forall|f:&File,s:S| #[trigger] bind.ensures((f,),s) ==> s.roots_target()==f.target() &&
            s.wal_target()!=s.roots_target() && s.arena_target()!=s.roots_target() &&
            s.canonical_pending().get(crate::recovery_barrier::Target::Roots)==Some(f.image()) &&
            crate::hosted_recovery_barrier::live_phases(s,arena,representations,roots,volume,rewind),
    ensures out matches Err(LiveFoldError::Barrier(e)) ==> exists|s:S| #[trigger] bind.ensures((final(file),),s) &&
        s.roots_target()==final(file).target() && s.canonical_pending().get(crate::recovery_barrier::Target::Roots)==Some(final(file).image()) &&
        crate::hosted_recovery_barrier::fold_refused(s,arena,representations,roots,volume,e),
        out matches Err(LiveFoldError::Retirement(e,locs)) ==> {
            let names=|p:u64| (owners@)(p).bytes();
            let transitions=earlier@.push(selected).map(|_:int,s:crate::root_transition::SelectedRoot<u64>| s.binding());
            &&& exists|s:S| #[trigger] bind.ensures((final(file),),s) && s.roots_target()==final(file).target() &&
                s.canonical_pending().get(crate::recovery_barrier::Target::Roots)==Some(final(file).image()) &&
                crate::hosted_recovery_barrier::retirement_refused(s,rewind,e)
            &&& locs@.len()==transitions.len()>0
            &&& (forall|i:int| 0<=i<locs@.len() ==> (#[trigger] locs@[i]).payload_len<=limit) ==>
                cold::certified(first,prior_rows@+cold::checkpoint_rows(transitions,names,locs@),final(file).image(),names,scheme,limit,hash)
        },
        out matches Err(LiveFoldError::FrameLimit(i)) ==> 0<=i<earlier.len()+1 &&
        selected_wire(earlier@.push(selected)[i as int],|p:u64| (owners@)(p).bytes(),scheme).len()>limit,
        out matches Ok((media,installed,committed,rows,replayed,native)) ==> {
        let (key,prior,next)=selected.binding();
        let ack=committed.outcome.binding().0;
        let image=media.canonical_stable()[crate::recovery_barrier::Target::Roots];
        let loc=rows@.last();
        let names=|p:u64| (owners@)(p).bytes();
        let transitions=earlier@.push(selected).map(|_:int,s:crate::root_transition::SelectedRoot<u64>| s.binding());
        let physical=prior_rows@+cold::checkpoint_rows(transitions,names,rows@);
        &&& media.canonical_stable().contains_key(crate::recovery_barrier::Target::Roots)
        &&& media.roots_target()==old(file).target() && media.wal_target()!=media.roots_target()
        &&& media.stable_image()==Seq::<u8>::empty() && image==final(file).image()
        &&& committed.outcome==receipt && committed.offset==loc.offset
        &&& committed.target@==media.roots_target()
        &&& committed.payload@==crate::journal_transition::wire(owner.bytes(),scheme,prior,next)
        &&& ack==next && installed@==writer@.insert(key,ack)
        &&& image.take(old(file).image().len() as int)==old(file).image()
        &&& loc.offset as int+crate::arena_frame::WIDTH+loc.payload_len==image.len()
        &&& rows.len()==earlier.len()+1
        &&& forall|i:int| 0<=i<earlier.len() ==> #[trigger] folded_journal(image,old(file).image().len() as int,
            rows@,i,selected_wire(earlier@[i],names,scheme),hash,crate::arena_frame::ROOT_MAGIC,crate::arena_frame::FRAME_VERSION)
        &&& folded_journal(image,old(file).image().len() as int,rows@,earlier.len() as int,
            crate::journal_transition::wire(owner.bytes(),scheme,prior,next),hash,crate::arena_frame::ROOT_MAGIC,crate::arena_frame::FRAME_VERSION)
        &&& cold::certified(first,physical,image,names,scheme,limit,hash)
        &&& first.is_some()==(vstd::bytes::spec_u64_from_le_bytes(image.subrange(52,60))==crate::journal_snapshot::SENTINEL)
        &&& first.is_some() ==> image.len()>=69 && image[60]==crate::journal_snapshot::RECORD
        &&& native matches Ok(t) ==> btree_map_inv(&t) && t@.get(key)==Some((ack,loc.offset)) &&
            (replayed matches Ok(reference) ==> t@==reference@) &&
            match first {None=>t@==cold::prefix(physical,physical.len()) && cold::consecutive(physical,physical.len()),
                Some(img)=>crate::hosted_cold_snapshot::matches_history(img@,physical,t@)}
        &&& match replayed {
            Ok(table)=>btree_map_inv(&table) && table@.get(key)==Some((ack,loc.offset)) &&
                match first {None=>table@==cold::prefix(physical,physical.len()) && cold::consecutive(physical,physical.len()),
                    Some(img)=>crate::hosted_cold_snapshot::matches_history(img@,physical,table@)},
            Err(crate::hosted_cold_snapshot::JournalFailure::Transition(at,e))=>match first {
                None=>cold::failed::<Read,u64>(physical,image,media.roots_target(),at,e),
                Some(img)=>crate::hosted_cold_snapshot::transition_failure::<u64,Read>(img@,physical,image,media.roots_target(),at,e)},
            Err(crate::hosted_cold_snapshot::JournalFailure::Snapshot(e))=>first matches Some(img) &&
                crate::hosted_cold_snapshot::read_failure::<Read,u64>(img@,image,media.roots_target(),e),

        }
    },
{
    use crate::arena_frame::{ROOT_MAGIC,FRAME_VERSION};
    let ghost names=|p:u64| (owners@)(p).bytes();
    proof {
        if first.is_none() && old(file).image().len()==0 && prior_rows@.len()==0 {
            assert(old(file).image() =~= Seq::empty());
            assert(prior_rows@ =~= Seq::empty());
            cold::empty_checkpoint(names,scheme,limit,hash);
        }
    }
    let ghost all_selected=earlier@.push(selected);
    let ghost transitions=all_selected.map(|_:int,s:crate::root_transition::SelectedRoot<u64>| s.binding());
    let ghost desc=selected.binding();
    let root=selected.encode_journal(scheme,|p:&u64| -> (n:Vec<u8>)
        requires *p==desc.0,ensures n@==owner.bytes() && n@==names(*p), {name_of(p).encode()}).unwrap();
    assert(names(desc.0)==owner.bytes());
    let ghost wire=crate::journal_transition::wire(owner.bytes(),scheme,desc.1,desc.2);
    assert(root.binding().3@==wire);
    let pending=prepare_checkpoint_prefix(earlier,name_of,Ghost(names),scheme);
    let (installed,ack,rows)=match retained_root_frame(root,pending,writer,file,hash,ROOT_MAGIC,FRAME_VERSION) {
        Ok(result)=>result,Err(error)=>return Err(LiveFoldError::Append(error)),
    };
    proof {
        let all=pending@.push(root);
        let last=pending.len() as int;
        let base=old(file).image().len() as int;
        assert(folded_journal(file.image(),base,rows@,last,all[last].binding().3@,hash,ROOT_MAGIC,FRAME_VERSION));
        assert(all[last]==root);
        assert forall|i:int| 0<=i<pending.len() implies #[trigger] folded_journal(file.image(),base,rows@,i,
            selected_wire(earlier@[i],names,scheme),hash,ROOT_MAGIC,FRAME_VERSION) by {
            assert(folded_journal(file.image(),base,rows@,i,all[i].binding().3@,hash,ROOT_MAGIC,FRAME_VERSION));
            assert(all[i]==pending@[i]);
        }
    }
    let ghost image=file.image();
    assert forall|i:int| 0<=i<rows.len() implies #[trigger] folded_journal(image,old(file).image().len() as int,rows@,i,
        crate::journal_transition::wire(names(transitions[i].0),scheme,transitions[i].1,transitions[i].2),hash,ROOT_MAGIC,FRAME_VERSION) by {
        if i<earlier.len() {
            assert(all_selected[i]==earlier@[i]);
            assert(transitions[i]==earlier@[i].binding());
            assert(folded_journal(image,old(file).image().len() as int,rows@,i,selected_wire(earlier@[i],names,scheme),hash,ROOT_MAGIC,FRAME_VERSION));
        } else {
            assert(all_selected[i]==selected && transitions[i]==desc);
            assert(folded_journal(image,old(file).image().len() as int,rows@,i,wire,hash,ROOT_MAGIC,FRAME_VERSION));
        }
    }
    assert(folded_journal(image,old(file).image().len() as int,rows@,0,
        crate::journal_transition::wire(names(transitions[0].0),scheme,transitions[0].1,transitions[0].2),hash,ROOT_MAGIC,FRAME_VERSION));
    let physical=Ghost(prior_rows@+cold::checkpoint_rows(transitions,names,rows@));
    let ghost within_limit=forall|i:int| 0<=i<rows.len() ==> (#[trigger] rows@[i]).payload_len<=limit;
    assert(within_limit ==> cold::certified(first,physical@,image,names,scheme,limit,hash)) by {
        if within_limit {
            assert forall|i:int| 0<=i<transitions.len() implies (#[trigger] names(transitions[i].0)).len()<u64::MAX by {
                match (owners@)(transitions[i].0) {Owner::System=>{},Owner::Principal(_)=>{},Owner::Fleet(_)=>{}}
            }
            cold::certify_append(first,prior_rows@,old(file).image(),transitions,names,rows@,image,
                old(file).image().len() as u64,scheme,limit,hash);
        }
    }
    let initial=bind(file);
    let media=match crate::hosted_recovery_barrier::retire_live_fold(initial,arena,representations,roots,volume,rewind) {
        Ok(Ok(media))=>media,
        Ok(Err(error))=>{
            assert(within_limit ==> cold::certified(first,physical@,file.image(),names,scheme,limit,hash));
            return Err(LiveFoldError::Retirement(error,Ghost(rows@)));
        },
        Err(error)=>return Err(LiveFoldError::Barrier(error)),
    };
    let start=rows[0].offset;
    let (mut reader,end)=open(&media,0);
    assert(image==reader.image());
    let mut i=0;
    while i<rows.len()
        invariant i<=rows.len(),forall|j:int| 0<=j<i ==> (#[trigger] rows@[j]).payload_len<=limit,
        decreases rows.len()-i,
    {
        if rows[i].payload_len>limit {
            assert(folded_journal(image,start as int,rows@,i as int,
                crate::journal_transition::wire(names(transitions[i as int].0),scheme,transitions[i as int].1,transitions[i as int].2),hash,ROOT_MAGIC,FRAME_VERSION));
            return Err(LiveFoldError::FrameLimit(i));
        }
        i+=1;
    }
    let decode=|b:&[u8]| -> (out:Option<u64>)
        ensures forall|p:u64| b@==#[trigger] names(p) ==> out==Some(p),
    {
        let decoded=crate::owner_codec::decode(b);
        let result=decoded.map(|o:Owner| -> (key:u64) ensures key_of.ensures((o,),key), {key_of(o)});
        assert forall|p:u64| b@==#[trigger] names(p) implies result==Some(p) by {
            let expected=(owners@)(p);
            match expected {Owner::System=>{},Owner::Principal(id)=>{},Owner::Fleet(id)=>{}}
            assert(decoded is Some);
            assert(key_of.ensures((decoded.unwrap(),),result.unwrap()));
        }
        result
    };
    let recode=|p:&u64| -> (bytes:Vec<u8>) ensures bytes@==names(*p), {name_of(p).encode()};
    assert(within_limit);
    assert(cold::certified(first,physical@,reader.image(),names,scheme,limit,hash));
    let replayed=cold::scan_checkpoint(&mut reader,end,scheme,limit,hash,decode,recode,
        first,prior_rows,Ghost(transitions),Ghost(names),Ghost(rows@));
    let (mut native_reader,native_end)=open(&media,0u64);
    let native=cold::native_checkpoint::recover_checkpoint(&mut native_reader,native_end,limit,scheme,decode,recode,hash,first,physical,Ghost(names));
    proof {
        if let Ok(t)=&native {
            cold::checkpoint_ack(first,prior_rows@,transitions,rows@,names,t@);
            if let (Some(img),Ok(reference))=(first,&replayed) {
                crate::hosted_cold_snapshot::unique_history(img@,physical@,t@,reference@);
            }
        }
    }
    let committed = crate::hosted_acknowledged_root::JournalCommit {
        outcome:receipt,offset:rows[rows.len()-1].offset,target:Ghost(media.roots_target()),
        payload:Ghost(wire),
    };
    Ok((media,installed,committed,rows,replayed,native))
}

}
