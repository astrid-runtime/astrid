//! Bind a root released by a checked Commit to its byte position and replay decision.
use super::*;
use crate::{hosted_decoded_wal_root::{resolve_and_fold, Replay}, root_wire::Scheme,
    wal_root_history::Decision, RootState};
use std::collections::BTreeMap;
use vstd::std_specs::btree::btree_map_inv;

verus! {

// Filtering by kind retains the selected record from the original sequence.
proof fn selected_row(rows:Seq<Record>, i:int)
    requires 0 <= i < selected(rows,WalRecordKind::Root).len(),
    ensures rows.contains(selected(rows,WalRecordKind::Root)[i]),
        selected(rows,WalRecordKind::Root)[i].kind is Root,
    decreases rows.len(),
{
    reveal_with_fuel(selected,2);
    if i < selected(rows.drop_last(),WalRecordKind::Root).len() {
        selected_row(rows.drop_last(),i);
        let r = selected(rows,WalRecordKind::Root)[i];
        let j = choose|j:int| 0<=j<rows.drop_last().len() && rows.drop_last()[j]==r;
        assert(rows[j]==r);
    } else {assert(rows[rows.len()-1]==selected(rows,WalRecordKind::Root)[i]);}
}

proof fn position(stream:Seq<u8>,start:usize,rows:Seq<Record>,limit:u64,
    checksum:spec_fn(Seq<u8>)->[u8;32],r:Record)
    requires data_chain(stream,start,rows,limit,checksum), rows.contains(r), r.kind is Root,
    ensures 0 < r.ordinal < rows.len(), rows[r.ordinal as int]==r,
        at_record(stream,rows[r.ordinal as int-1].next as int,r,limit,checksum),
    decreases rows.len(),
{
    reveal(data_chain);
    if r != rows.last() {
        let j = choose|j:int| 0<=j<rows.len() && rows[j]==r;
        assert(rows.drop_last()[j]==r);
        position(stream,start,rows.drop_last(),limit,checksum,r);
        assert(rows[r.ordinal as int]==rows.drop_last()[r.ordinal as int]);
        assert(rows[r.ordinal as int-1]==rows.drop_last()[r.ordinal as int-1]);
    } else {
        assert(rows.len()>1); // The first record is Begin.
        assert(r.ordinal==rows.drop_last().len());
        assert(rows[r.ordinal as int]==r);
        assert(rows[r.ordinal as int-1]==rows.drop_last().last());
        assert(at_record(stream,rows.drop_last().last().next as int,r,limit,checksum));
    }
}

/// A Scan with this receipt is returned by scan_transaction on the stable image.
/// The executable path selects by index in the released batch and derives the
/// record start from its verified end and body width.
fn replay_member(history:&mut BTreeMap<u64,(RootState,u64)>, scan:&Scan, index:usize,
    Ghost(stream):Ghost<Seq<u8>>,start:usize,limit:u64,
    Ghost(checksum):Ghost<spec_fn(Seq<u8>)->[u8;32]>,Ghost(digest):Ghost<spec_fn(Seq<u8>)->[u8;32]>,
    scheme:Scheme,name:&[u8],prior:Option<RootState>,next:RootState,decoded:Option<u64>,encoded:Vec<u8>)
    -> (out:Option<Replay>)
    requires btree_map_inv(old(history)), released(*scan,start),
        receipt(stream,start,limit,checksum,digest,scan.end,scan.marker,scan.trace@.0,scan.trace@.1),
    ensures btree_map_inv(final(history)), out.is_some()==(index<scan.batch.contents().roots.len()),
        index < scan.batch.contents().roots.len() ==> ({
            let body=scan.batch.contents().roots[index as int].body@;
            let successor=match prior {None=>0int,Some(old)=>old.generation.value() as int+1};
            let accepted=next.generation.value()==successor && name.len()<u64::MAX &&
                body==crate::journal_transition::wire(name@,scheme,prior,next) &&
                decoded.is_some() && encoded@==name@;
            let actual=match decoded {Some(owner) if old(history)@.contains_key(owner)=>Some(old(history)@[owner].0), _=>None};
            &&& (out matches Some(Replay::Decided(_))) == accepted
            &&& (out matches Some(Replay::Decided(Decision::Applied(_)))) ==
                (accepted && actual==prior && actual!=Some(next))
        }),
        match out {
            Some(Replay::Decided(Decision::Applied(bytes)))=>{
                let r=scan.batch.contents().roots[index as int];
                let offset=scan.trace@.0[r.ordinal as int-1].next;
                &&& decoded.is_some() && encoded@==name@
                &&& bytes@==stream.subrange(offset as int+physical::WIDTH+logical::HEADER_LEN,r.next as int)
                &&& bytes@==crate::journal_transition::wire(name@,scheme,prior,next)
                &&& final(history)@==old(history)@.insert(decoded.unwrap(),(next,offset as u64))
            },
            _=> final(history)@==old(history)@,
        },
{
    let roots=scan.batch.roots();
    if index>=roots.len() {return None;}
    let r=&roots[index];
    let ghost rows=scan.trace@.0;
    proof {
        reveal(receipt);
        assert(*r==selected(rows,WalRecordKind::Root)[index as int]);
        selected_row(rows,index as int);
        position(stream,start,rows,limit,checksum,*r);
        reveal(at_record);
        let at=rows[r.ordinal as int-1].next as int;
        assert(r.flags==0);
        assert(r.next as int==at+physical::WIDTH+logical::HEADER_LEN+r.body.len());
        let data=seq![tag(r.kind),r.flags,0u8,0u8] + vstd::bytes::spec_u64_to_le_bytes(r.sequence)
            + vstd::bytes::spec_u64_to_le_bytes(r.ordinal) + r.body@;
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        let frame=physical::Envelope {version:1,size:data.len() as u64,checksum:checksum(data)};
        assert(frame.wire().len()==physical::WIDTH);
        assert(stream.subrange(at,r.next as int)==frame.wire()+data);
        assert((frame.wire()+data).skip((physical::WIDTH+logical::HEADER_LEN) as int) =~= r.body@);
        assert(stream.subrange(at+physical::WIDTH+logical::HEADER_LEN,r.next as int) =~= r.body@);
    }
    let offset=r.next-r.body.len()-logical::HEADER_LEN-physical::WIDTH;
    assert(offset==rows[r.ordinal as int-1].next);
    Some(resolve_and_fold(history,r.body,scheme,name,prior,next,offset as u64,decoded,encoded))
}

/// Starting at the transaction cursor, read through Commit before exposing a
/// root to replay. The expected publication marker is independent of the
/// scanner, which derives and checks its own marker from the stored bytes.
fn scan_and_replay<'a,H,F>(stream:&'a [u8],start:usize,limit:u64,chunk_size:usize,hash:H,
    checksum:Ghost<spec_fn(Seq<u8>)->[u8;32]>,finish:F,digest:Ghost<spec_fn(Seq<u8>)->[u8;32]>,
    history:&mut BTreeMap<u64,(RootState,u64)>,index:usize,publication:(u64,Option<u64>,commit_wire::Marker),scheme:Scheme,name:&[u8],
    prior:Option<RootState>,next:RootState,decoded:Option<u64>,encoded:Vec<u8>,witness:Ghost<Option<Layout<'a>>>)
    -> (out:Option<Replay>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,F:FnOnce(&[u8])->[u8;32],
    requires btree_map_inv(old(history)),
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|p:&[u8],v:[u8;32]| #[trigger] hash.ensures((physical::MAGIC,p.len() as u64,p),v) ==> v==(checksum@)(p@),
        forall|p:&[u8]| #[trigger] finish.requires((p,)),
        forall|p:&[u8],v:[u8;32]| #[trigger] finish.ensures((p,),v) ==> v==(digest@)(p@),
        witness@ matches Some(w) ==> complete(w,stream@,start,limit,checksum@,digest@),
    ensures btree_map_inv(final(history)),
        witness@ matches Some(w) ==> ({
            let roots=selected(w.rows,WalRecordKind::Root);
            let successor=match prior {None=>0int,Some(old)=>old.generation.value() as int+1};
            let actual=match decoded {Some(owner) if old(history)@.contains_key(owner)=>Some(old(history)@[owner].0), _=>None};
            let marker=commit_wire::Marker {counts:w.states.last(),digest:(digest@)(transcript(w.rows))};
            &&& out.is_some()==(publication==(start as u64,Some(w.commit.next as u64),marker) && index<roots.len())
            &&& (out matches Some(Replay::Decided(Decision::Applied(_)))) ==
                (publication==(start as u64,Some(w.commit.next as u64),marker) && index<roots.len() && next.generation.value()==successor && name.len()<u64::MAX &&
                 roots[index as int].body@==crate::journal_transition::wire(name@,scheme,prior,next) &&
                 decoded.is_some() && encoded@==name@ && actual==prior && actual!=Some(next))
        }),
        match out {
            Some(Replay::Decided(Decision::Applied(bytes)))=>{
                &&& decoded.is_some() && encoded@==name@
                &&& bytes@==crate::journal_transition::wire(name@,scheme,prior,next)
                &&& exists|s:Scan| #[trigger] receipt(stream@,start,limit,checksum@,digest@,s.end,
                    s.marker,s.trace@.0,s.trace@.1) && publication==(start as u64,Some(s.end as u64),s.marker.marker()) && released(s,start) && index<s.batch.contents().roots.len() && ({
                    let r=s.batch.contents().roots[index as int];
                    let at=s.trace@.0[r.ordinal as int-1].next;
                    &&& final(history)@==old(history)@.insert(decoded.unwrap(),(next,at as u64))
                    &&& bytes@==stream@.subrange(at as int+physical::WIDTH+logical::HEADER_LEN,r.next as int)
                })
            },
            _=>final(history)@==old(history)@,
        },
{
    if start as u64 != publication.0 {return None;}
    let scan=scan_transaction(stream,start,limit,chunk_size,hash,checksum,finish,digest,witness)?;
    if publication.1 != Some(scan.end as u64) {return None;}
    if !scan.marker.matches_publication(&publication.2) {return None;}
    let result=replay_member(history,&scan,index,Ghost(stream@),start,limit,checksum,digest,scheme,
        name,prior,next,decoded,encoded);
    assert(receipt(stream@,start,limit,checksum@,digest@,scan.end,scan.marker,scan.trace@.0,scan.trace@.1));
    result
}

/// A validated write receipt and stable WAL replay agree on the committed
/// root. Replay checks the publication marker before selecting a member.
fn replay_acknowledged_kv_root<'a,H,F,M:crate::positional_read::Media, I:FnOnce(&M)->u64>(
    media:&M, stream: &'a [u8], expected_media:u64, identify:I, start: usize, limit: u64, chunk_size: usize, hash: H,
    checksum: Ghost<spec_fn(Seq<u8>)->[u8;32]>, finish: F, digest: Ghost<spec_fn(Seq<u8>)->[u8;32]>,
    history: &mut BTreeMap<u64,(RootState,u64)>, index: usize, scheme: Scheme, name: &[u8],
    prior: Option<RootState>, commit: crate::ObjectId,
    acknowledged: crate::commit_outcome::Acknowledged<commit_wire::WalCommitDescriptor>,
    expected_target:Ghost<(int,Seq<u8>)>,
    decoded: Option<u64>, encoded: Vec<u8>, witness: Ghost<Option<Layout<'a>>>,
) -> (out: Option<Replay>)
    where H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy, F: FnOnce(&[u8])->[u8;32],
    requires btree_map_inv(old(history)), stream.len()<=media.image().len(),
        stream@==media.image().take(stream.len() as int),
        identify.requires((media,)),
        forall|id:u64| #[trigger] identify.ensures((media,),id) ==>
            (id==expected_media)==(media.target()==expected_target@),
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|p:&[u8],v:[u8;32]| #[trigger] hash.ensures((physical::MAGIC,p.len() as u64,p),v) ==> v==(checksum@)(p@),
        forall|p:&[u8]| #[trigger] finish.requires((p,)),
        forall|p:&[u8],v:[u8;32]| #[trigger] finish.ensures((p,),v) ==> v==(digest@)(p@),
        witness@ matches Some(w) ==> complete(w,stream@,start,limit,checksum@,digest@),
    ensures btree_map_inv(final(history)),
        ({
        let receipt_root = acknowledged.binding().0.binding().0;
        let publication = match acknowledged.binding().1 {
            Some(d) => Some((d.begin,
                if d.offset as int + d.length <= u64::MAX {Some((d.offset as int + d.length) as u64)} else {None},
                d.marker)), None => None,
        };
        &&& witness@ matches Some(w) ==> ({
            let roots = selected(w.rows,WalRecordKind::Root);
            let successor = match prior {None=>0int,Some(old)=>old.generation.value() as int+1};
            let actual = match decoded {
                Some(owner) if old(history)@.contains_key(owner) => Some(old(history)@[owner].0),
                _ => None,
            };
            let marker=commit_wire::Marker {counts:w.states.last(),digest:(digest@)(transcript(w.rows))};
            (out matches Some(Replay::Decided(Decision::Applied(_)))) ==
                (media.target()==expected_target@ && publication==Some((start as u64,Some(w.commit.next as u64),marker)) && receipt_root.commit == commit && receipt_root.generation.value() == successor
                    && index < roots.len() && name.len() < u64::MAX
                    && roots[index as int].body@ == crate::journal_transition::wire(name@,scheme,prior,receipt_root)
                    && decoded.is_some() && encoded@ == name@ && actual == prior && actual != Some(receipt_root))
        })
        &&& match out {
            Some(Replay::Decided(Decision::Applied(bytes))) => {
                &&& media.target()==expected_target@
                &&& decoded.is_some()
                &&& receipt_root.commit == commit
                &&& receipt_root.generation.value() as int == match prior {
                    Some(old) => old.generation.value() as int + 1, None => 0int,
                }
                &&& bytes@ == crate::journal_transition::wire(name@,scheme,prior,receipt_root)
                &&& final(history)@.contains_key(decoded.unwrap())
                &&& final(history)@[decoded.unwrap()].0 == receipt_root
                &&& final(history)@.remove(decoded.unwrap()) == old(history)@.remove(decoded.unwrap())
                &&& exists|s:Scan| #[trigger] receipt(stream@,start,limit,checksum@,digest@,s.end,
                    s.marker,s.trace@.0,s.trace@.1) && publication==Some((start as u64,Some(s.end as u64),s.marker.marker())) && released(s,start) && index<s.batch.contents().roots.len() && {
                    let member = s.batch.contents().roots[index as int];
                    let at = s.trace@.0[member.ordinal as int-1].next;
                    &&& final(history)@[decoded.unwrap()].1 == at
                    &&& member.next<=stream.len() && stream.len()<=media.image().len()
                    &&& bytes@ == media.image().subrange(at as int+physical::WIDTH+logical::HEADER_LEN,member.next as int)
                }
            },
            _ => final(history)@ == old(history)@,
        }
        }),
{
    let media=crate::group_frontier::bind_recovery_wal(Some(media),
        |opened:&&M| -> (out:Result<bool,()>)
            requires *opened==media,
            ensures exists|id:u64| #[trigger] identify.ensures((media,),id) && out==Ok(id==expected_media),
        { Ok(identify(*opened)==expected_media) }
    ).ok()?;
    assert(media.target()==expected_target@);
    let (committed, publication) = acknowledged.into_parts();
    let publication = publication?.publication();
    let receipt_root = committed.root();
    let Ok(acknowledged) = crate::kv_commit_receipt::validate(prior, commit, receipt_root) else {
        return None;
    };
    let replayed = scan_and_replay(stream,start,limit,chunk_size,hash,checksum,finish,digest,
        history,index,publication,scheme,name,prior,acknowledged,decoded,encoded,witness);
    if let Some(Replay::Decided(Decision::Applied(bytes))) = &replayed {
        let owner = decoded.unwrap();
        proof {
            assert(history@.remove(owner) =~= old(history)@.remove(owner));
            let scan=choose|scan:Scan|
                #[trigger] receipt(stream@,start,limit,checksum@,digest@,scan.end,scan.marker,scan.trace@.0,scan.trace@.1)
                && publication==(start as u64,Some(scan.end as u64),scan.marker.marker())
                && released(scan,start) && index<scan.batch.contents().roots.len() && {
                    let member=scan.batch.contents().roots[index as int];
                    let at=scan.trace@.0[member.ordinal as int-1].next;
                    &&& history@[owner].1==at
                    &&& bytes@==stream@.subrange(at as int+physical::WIDTH+logical::HEADER_LEN,member.next as int)
                };
            reveal(receipt);
            let member=scan.batch.contents().roots[index as int];
            let at=scan.trace@.0[member.ordinal as int-1].next as int;
            let last=member.next as int;
            selected_row(scan.trace@.0,index as int);
            position(stream@,start,scan.trace@.0,limit,checksum@,member);
            reveal(at_record);
            assert(0<=at && at+physical::WIDTH+logical::HEADER_LEN<=last<=stream.len());
            assert(stream.len()<=media.image().len());
            let payload_at=at+physical::WIDTH+logical::HEADER_LEN;
            assert forall|j:int| 0<=j<last-payload_at implies #[trigger] stream@[payload_at+j]==media.image()[payload_at+j] by {
                assert(0<=payload_at+j<stream.len());
            }
            assert(stream@.subrange(at+physical::WIDTH+logical::HEADER_LEN,last)
                =~= media.image().subrange(at+physical::WIDTH+logical::HEADER_LEN,last));
        }
    }
    replayed
}

/// Read the bounded prefix from the recovery handle before decoding its
/// acknowledged transaction. Relate those bytes to the WAL before folding.
#[verifier::spinoff_prover]
fn reread_acknowledged_kv_root<H,F,M:crate::positional_read::Media,I:FnOnce(&M)->u64,
    S,A,R,J,V,Seek>(
    media:&M, expected_media:u64, identify:I, max_prefix:usize, start:usize, limit:u64,
    chunk_size:usize, hash:H, checksum:Ghost<spec_fn(Seq<u8>)->[u8;32]>,
    finish:F, digest:Ghost<spec_fn(Seq<u8>)->[u8;32]>, history:&mut BTreeMap<u64,(RootState,u64)>,
    index:usize, scheme:Scheme, name:&[u8], prior:Option<RootState>, commit:crate::ObjectId,
    acknowledged:crate::commit_outcome::Acknowledged<commit_wire::WalCommitDescriptor>,
    expected_target:Ghost<(int,Seq<u8>)>, decoded:Option<u64>, encoded:Vec<u8>,
    Ghost(initial):Ghost<S>, Ghost(observed):Ghost<S>, Ghost(arena):Ghost<A>,
    Ghost(representations):Ghost<R>, Ghost(roots):Ghost<J>, Ghost(volume):Ghost<V>, Ghost(rewind):Ghost<Seek>,
) -> (out:Option<Replay>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,F:FnOnce(&[u8])->[u8;32],
        S:crate::group_frontier::ResizeWal,A:FnOnce(S)->Result<S,S::Error>,
        R:FnOnce(S)->Result<S,S::Error>,J:FnOnce(S)->Result<S,S::Error>,
        V:FnOnce(S)->Result<S,S::Error>,Seek:FnOnce(S)->Result<S,S::Error>,
    requires btree_map_inv(old(history)), identify.requires((media,)),
        crate::hosted_recovery_barrier::live_phases(initial,arena,representations,roots,volume,rewind),
        crate::hosted_recovery_barrier::before_live_retirement(initial,observed,arena,representations,roots,volume),
        expected_target@==initial.wal_target(),
        media.target()==observed.wal_target(),
        media.image().len()<=observed.stable_image().len(),
        media.image()==observed.stable_image().take(media.image().len() as int),
        acknowledged.binding().1 matches Some(d) ==> d.offset as int+d.length<=initial.stable_image().len(),
        forall|id:u64| #[trigger] identify.ensures((media,),id) ==>
            (id==expected_media)==(media.target()==expected_target@),
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|p:&[u8],v:[u8;32]| #[trigger] hash.ensures((physical::MAGIC,p.len() as u64,p),v) ==> v==(checksum@)(p@),
        forall|p:&[u8]| #[trigger] finish.requires((p,)),
        forall|p:&[u8],v:[u8;32]| #[trigger] finish.ensures((p,),v) ==> v==(digest@)(p@),
    ensures btree_map_inv(final(history)),
        match out {
            Some(Replay::Decided(Decision::Applied(bytes)))=>{
                let root=acknowledged.binding().0.binding().0;
                &&& media.target()==expected_target@ && decoded.is_some() && root.commit==commit
                &&& final(history)@.remove(decoded.unwrap())==old(history)@.remove(decoded.unwrap())
                &&& final(history)@.contains_key(decoded.unwrap()) && final(history)@[decoded.unwrap()].0==root
                &&& bytes@==crate::journal_transition::wire(name@,scheme,prior,root)
                &&& exists|d:commit_wire::WalCommitDescriptor| acknowledged.binding().1==Some(d)
                    && start==d.begin && d.offset as int+d.length<=max_prefix
                    && d.offset as int+d.length<=media.image().len()
                    && media.image().take(d.offset as int+d.length)
                        ==initial.stable_image().take(d.offset as int+d.length)
            },
            _=>final(history)@==old(history)@,
        },
{
    let publication=acknowledged.publication_ref();
    let (begin,end,_)=publication.as_ref()?.publication();
    let length=usize::try_from(end?).ok()?;
    if start as u64!=begin || start>=length || length>max_prefix {return None;}
    let mut buffer=Vec::new();
    buffer.try_reserve_exact(length).ok()?;
    buffer.resize(length,0u8);
    crate::positional_read::exact(media,0,buffer.as_mut_slice()).ok()?;
    assert(buffer@ =~= media.image().take(length as int));
    proof {
        let descriptor=publication.unwrap();
        assert(length==descriptor.offset as int+descriptor.length);
        assert(length<=media.image().len());
        crate::hosted_recovery_barrier::retained_wal_at_live_cut(
            initial,observed,arena,representations,roots,volume,rewind,
            length as nat,media.image(),media.target(),
        );
    }
    replay_acknowledged_kv_root(media,buffer.as_slice(),expected_media,identify,start,limit,chunk_size,
        hash,checksum,finish,digest,history,index,scheme,name,prior,commit,acknowledged,expected_target,
        decoded,encoded,Ghost(None))
}

}
