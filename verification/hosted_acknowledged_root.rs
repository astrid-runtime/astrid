//! Compare a published root with restart replay of the same framed journal payload.
use crate::{ObjectId, RootState, arena_frame, journal_history as history, journal_transition as journal,
    owner_codec::{self,Owner},root_transition::PreparedRoot,root_wire};
use std::collections::BTreeMap;
use vstd::{prelude::*,laws_cmp::{obeys_cmp,obeys_cmp_concrete_eq},pervasive::obeys_clone_eq,std_specs::btree::btree_map_inv};

verus! {
/// Decode a canonical transition directly from the recovered bytes. All
/// expected fields used to establish the round trip are erased.
pub(super) fn parse_transition(body:&[u8],scheme:root_wire::Scheme,
    Ghost(name):Ghost<Seq<u8>>,Ghost(prior):Ghost<Option<root_wire::Root>>,Ghost(replacement):Ghost<root_wire::Root>)
    -> (out:journal::Record)
    requires name.len()<u64::MAX,body@==vstd::bytes::spec_u64_to_le_bytes(name.len() as u64)+name+
        root_wire::prior(prior,scheme)+replacement.wire(scheme),
    ensures out.principal@==name && history::represents(replacement,out.replacement) &&
        match (prior,out.expected) {(None,None)=>true,(Some(a),Some(b))=>history::represents(a,b),_=>false},
{
    let mut cursor=0usize;
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(body@.take(8) =~= vstd::bytes::spec_u64_to_le_bytes(name.len() as u64));
    }
    let ghost pos=8+name.len() as int;
    assert(body@.subrange(8,pos) =~= name);
    assert(body@.skip(pos) =~= root_wire::prior(prior,scheme)+replacement.wire(scheme));
    assert(root_wire::tail(body@,pos,scheme,prior,replacement));
    assert(body.len()>=8);
    assert(vstd::bytes::spec_u64_from_le_bytes(body@.take(8))==name.len());
    let decoded=crate::journal_payload::decode(body,&mut cursor,scheme);
    assert(root_wire::tail(body@,8+vstd::bytes::spec_u64_from_le_bytes(body@.take(8)) as int,scheme,prior,replacement));
    let ghost tag=crate::journal_payload::tag(body@);
    assert(tag==name.len() && tag<=usize::MAX && tag!=crate::journal_snapshot::SENTINEL);
    assert(root_wire::tail(body@,8+tag as int,scheme,prior,replacement));
    assert(decoded matches Ok(crate::journal_payload::Record::Transition(_)));
    let out=match decoded {
        Ok(crate::journal_payload::Record::Transition(r))=>r,_=>{assert(false);unreached()}
    };
    proof {
        let (e,r)=choose|e:Option<root_wire::Root>,r:root_wire::Root|
            #[trigger] root_wire::tail(body@,pos,scheme,e,r) && history::represents(r,out.replacement) &&
            match (e,out.expected) {(None,None)=>true,(Some(a),Some(b))=>history::represents(a,b),_=>false};
        root_wire::unique_tail(body@,pos,scheme,e,r,prior,replacement);
        assert(r.generation =~= replacement.generation);assert(r.commit =~= replacement.commit);
        if let Some(a)=e {
            assert(a.generation =~= prior.unwrap().generation);assert(a.commit =~= prior.unwrap().commit);
        }
    }
    out
}

/// Parse the production journal header and transition body from the bytes emitted by preparation.
pub(super) fn parse_written(body:&[u8],name:&[u8],scheme:root_wire::Scheme,expected:Option<RootState>,next:RootState)
    -> (out:journal::Record)
    requires name.len()<u64::MAX,body@==journal::wire(name@,scheme,expected,next),
    ensures out.principal@==name@ && out.expected==expected && out.replacement==next,
{
    let prior=match expected {Some(r)=>Some(history::to_wire(r)),None=>None};
    let replacement=history::to_wire(next);
    let out=parse_transition(body,scheme,Ghost(name@),Ghost(prior),Ghost(replacement));
    proof {
        history::unique(replacement,out.replacement,next);
        if let Some(a)=prior {history::unique(a,out.expected.unwrap(),expected.unwrap());}
    }
    out
}

/// Scan from the physical cursor. The writer's location and payload are ghost
/// witnesses only. Even a checksum failure must be inconsistent with these bytes.
#[verifier::spinoff_prover]
pub(crate) fn scan_written<R:crate::frame_repair::FrameReader,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy>(
    reader:&mut R,offset:u64,end:u64,limit:u64,magic:[u8;8],hash:H,
    Ghost(loc):Ghost<crate::ArenaLocation>,Ghost(raw):Ghost<Seq<u8>>)
    -> (out:Result<crate::frame_repair::ScannedFrame,crate::frame_repair::FrameError<R::Error>>)
    requires old(reader).position()==offset,offset==loc.offset,end==old(reader).image().len(),loc.payload_len<=limit,
        loc.payload_len==raw.len(),offset as int+52+loc.payload_len<=end,
        old(reader).image().subrange(offset as int,offset as int+52+loc.payload_len)==
            crate::arena_frame::header_bytes(magic,crate::arena_frame::FRAME_VERSION,loc.payload_len,loc.checksum)+raw,
        crate::arena_frame::hashed(hash,magic,raw,loc.checksum),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((magic,n,b)),
        forall|a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@ &&
            #[trigger] hash.ensures((magic,loc.payload_len,a),d) &&
            #[trigger] hash.ensures((magic,loc.payload_len,b),e) ==> d==e,
    ensures final(reader).image()==old(reader).image(),final(reader).target()==old(reader).target(),
        match out {
            Ok(f)=>final(reader).position()==f.end && f.end==offset as int+52+loc.payload_len && f.body@==raw,
            Err(crate::frame_repair::FrameError::Io(e))=>old(reader).failed(offset as int,52,e) ||
                exists|r:R| r.image()==old(reader).image() && r.target()==old(reader).target() &&
                    r.position()==offset as int+52 && #[trigger] r.failed(offset as int+52,loc.payload_len,e),
            _=>false,
        },
{
    use crate::{arena_frame as frame,frame_repair as scan};
    let ghost image=reader.image();
    let result=scan::next_frame(reader,offset,end,magic,frame::FRAME_VERSION,limit,hash);
    proof {
        let start=offset as int;
        let next=start+52+loc.payload_len;
        let header=frame::header_bytes(magic,frame::FRAME_VERSION,loc.payload_len,loc.checksum);
        let h=scan::header_at(image,offset);
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(image.subrange(start,next)==header+raw);
        assert(h =~= header);
        assert(h.take(8) =~= magic@);
        assert(h.subrange(12,20) =~= vstd::bytes::spec_u64_to_le_bytes(loc.payload_len));
        assert(h.subrange(20,52) =~= loc.checksum@);
        assert(header.len()==52);
        assert forall|j:int| 0<=j<raw.len() implies image[start+52+j]==#[trigger] raw[j] by {
            assert(image.subrange(start,next)[52+j]==(header+raw)[52+j]);
        }
        assert(image.subrange(start+52,next) =~= raw);
        if result matches Err(scan::FrameError::Tail(scan::TailError::Checksum)) {
            let written=choose|b:&[u8]| b@==raw && #[trigger] hash.ensures((magic,loc.payload_len,b),loc.checksum);
            let (bytes,sum)=choose|b:&[u8],sum:[u8;32]| b@==image.subrange(start+52,next) && sum@!=h.subrange(20,52) &&
                #[trigger] hash.ensures((magic,loc.payload_len,b),sum);
            assert(sum==loc.checksum);
        }
    }
    result
}

/// Consume the final canonical frame from the buffered reader at its actual
/// offset. The restart history may disagree with the history used for WAL replay.
pub(crate) fn read_recovered_root<R:crate::frame_repair::FrameReader,P:Ord+Copy,K:FnOnce(Owner)->P,N:FnOnce(&P)->Owner,
    H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy>(reader:&mut R,start:u64,end:u64,limit:u64,
    owner:Owner,key:P,key_of:K,name_of:N,scheme:root_wire::Scheme,expected:Option<RootState>,next:RootState,
    hash:H,digest:Ghost<spec_fn(Seq<u8>)->[u8;32]>,recorded:Ghost<[u8;32]>,restart:&mut BTreeMap<P,(RootState,u64)>) -> (result:Option<bool>)
    requires old(reader).position()==start,end==old(reader).image().len(),({
        let payload=journal::wire(owner.bytes(),scheme,expected,next);
        let header=arena_frame::header_bytes(arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,payload.len() as u64,recorded@);
        &&& start as int+52+payload.len()==end && payload.len()<=limit
        &&& old(reader).image().subrange(start as int,end as int)==header+payload
    }),
        forall|r:R,e:R::Error| r.target()==old(reader).target() ==>
            !#[trigger] r.failed(start as int,52,e),
        forall|r:R,e:R::Error| r.target()==old(reader).target() ==> !#[trigger] r.failed(start as int+52,journal::wire(owner.bytes(),scheme,expected,next).len() as u64,e),
        btree_map_inv(old(restart)),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        forall|o:Owner| o.bytes()==owner.bytes() ==> #[trigger] key_of.requires((o,)),
        forall|o:Owner,p:P| o.bytes()==owner.bytes() && #[trigger] key_of.ensures((o,),p) ==> p==key,
        name_of.requires((&key,)),forall|o:Owner| #[trigger] name_of.ensures((&key,),o) ==> o.bytes()==owner.bytes(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((arena_frame::ROOT_MAGIC,n,b)),
        forall|b:&[u8],sum:[u8;32]| #[trigger] hash.ensures((arena_frame::ROOT_MAGIC,b.len() as u64,b),sum) ==> sum==(digest@)(b@),
    ensures btree_map_inv(final(restart)),final(reader).target()==old(reader).target(),
        final(reader).position()==end && final(reader).image()==old(reader).image(), ({
            let prior=old(restart)@;
            let actual=if prior.contains_key(key) {Some(prior[key].0)} else {None};
            let generation=match actual {None=>0int,Some(r)=>r.generation.value() as int+1};
            &&& result.is_none()==(recorded@!=(digest@)(journal::wire(owner.bytes(),scheme,expected,next)))
            &&& result matches Some(accepted) ==> accepted==(actual==expected && next.generation.value()==generation)
            &&& final(restart)@==if result==Some(true) {prior.insert(key,(next,start))} else {prior}
        }),
{
    use crate::arena_frame::{FRAME_VERSION,ROOT_MAGIC};
    let ghost wire=journal::wire(owner.bytes(),scheme,expected,next);
    let ghost hdr=arena_frame::header_bytes(ROOT_MAGIC,FRAME_VERSION,wire.len() as u64,recorded@);
    proof {vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();assert(hdr.len()==52);}
    let ghost before=*reader;
    let h=match reader.header() {Ok(h)=>h,Err(e)=>{assert(before.failed(start as int,52,e));assert(false);unreached()}};
    proof {
        assert(h@ =~= hdr);
        assert(h@.take(8) =~= ROOT_MAGIC@);
        assert(h@.subrange(12,20) =~= vstd::bytes::spec_u64_to_le_bytes(wire.len() as u64));
        assert(h@.subrange(20,52) =~= recorded@@);
    }
    if !arena_frame::magic_matches(&h,ROOT_MAGIC) {assert(false);unreached()}
    let decoded=match arena_frame::decode_header(&h,FRAME_VERSION) {Ok(d)=>d,Err(_)=>{assert(false);unreached()}};
    assert(decoded.checksum =~= recorded@);
    let frame_end=match crate::frame_repair::extent(start,end,decoded.payload_len,limit) {
        crate::frame_repair::Extent::Complete(at)=>at,_=>{assert(false);unreached()}
    };
    proof {
        assert(decoded.payload_len==wire.len());
        assert(frame_end==end);
        let tail=reader.image().subrange(start as int,end as int);
        assert(tail.skip(52) =~= wire);
        assert(reader.image().subrange(start as int+52,frame_end as int) =~= tail.skip(52));
    }
    let bytes=match crate::frame_repair::read_payload(reader,decoded,ROOT_MAGIC,hash) {
        Ok(Some(v))=>v,Ok(None)=>return None,Err(_)=>{assert(false);unreached()}
    };
    proof {
        let b=choose|b:&[u8]| b@==bytes@ && #[trigger] hash.ensures((ROOT_MAGIC,decoded.payload_len,b),decoded.checksum);
        assert(b@==wire);
        assert(hash.ensures((ROOT_MAGIC,b.len() as u64,b),decoded.checksum));
        assert(decoded.checksum==(digest@)(b@));
        assert(recorded@==(digest@)(wire));
    }
    let name=owner.encode();
    let record=parse_written(&bytes,&name,scheme,expected,next);
    let decode=|n:&[u8]| -> (r:Option<P>) requires n@==name@, ensures r==Some(key),
        {Some(key_of(owner_codec::decode(n).unwrap()))};
    let recode=|p:&P| -> (r:Vec<u8>) requires *p==key, ensures r@==name@, {name_of(p).encode()};
    Some(record.replay(restart,scheme,start,&bytes,decode,recode).is_ok())
}

spec fn stored(name:Seq<u8>,scheme:root_wire::Scheme,e:Option<RootState>,r:RootState,magic:[u8;8],version:u16,
    digest:spec_fn([u8;8],u64,Seq<u8>)->[u8;32]) -> Seq<u8> {
    let payload=journal::wire(name,scheme,e,r);
    arena_frame::header_bytes(magic,version,payload.len() as u64,digest(magic,payload.len() as u64,payload))+payload
}

use crate::group_frontier::{JournalContainer,JournalFlush};
enum Failure<E> { Journal(E), Frontier(E) }

/// An arbitrary selected row occupies its own recorded interval in the completed batch.
pub(super) proof fn packed_row<'a,T:'a,F:Fn(&'a T)->&'a [u8],H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    input:&'a [T],select:F,hash:H,base:u64,magic:[u8;8],version:u16,initial:Seq<u8>,encoded:Seq<u8>,
    rows:Seq<arena_frame::ArenaLocation>,i:int)
    requires 0<=i<rows.len(), arena_frame::packed(input,select,hash,base,magic,version,initial,encoded,rows),
    ensures ({
        let loc=rows[i];
        let start=loc.offset as int-base;
        &&& start==if i==0 {initial.len() as int} else {rows[i-1].offset as int-base+52+rows[i-1].payload_len}
        &&& 0<=start && start+52+loc.payload_len<=encoded.len()
        &&& exists|b:&[u8]| #[trigger] select.ensures((&input@[i],),b) && b.len()==loc.payload_len &&
            hash.ensures((magic,loc.payload_len,b),loc.checksum) &&
            encoded.subrange(start,start+52+loc.payload_len)==arena_frame::header_bytes(magic,version,loc.payload_len,loc.checksum)+b@
    }),
    decreases rows.len(),
{
    reveal_with_fuel(arena_frame::packed,3);
    let last=rows.last();
    let begin=last.offset as int-base;
    let earlier=encoded.take(begin);
    let rest=rows.drop_last();
    let body=choose|b:&[u8]| #[trigger] select.ensures((&input@[rows.len()-1],),b) &&
        b.len()==last.payload_len && hash.ensures((magic,last.payload_len,b),last.checksum) &&
        encoded==earlier+arena_frame::header_bytes(magic,version,last.payload_len,last.checksum)+b@;
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    assert(arena_frame::header_bytes(magic,version,last.payload_len,last.checksum).len()==52);
    if i==rows.len()-1 {
        if rest.len()>0 {
            let prev=rest.last();
            let at=prev.offset as int-base;
            let prior=choose|b:&[u8]| #[trigger] select.ensures((&input@[rest.len()-1],),b) &&
                b.len()==prev.payload_len && hash.ensures((magic,prev.payload_len,b),prev.checksum) &&
                earlier==earlier.take(at)+arena_frame::header_bytes(magic,version,prev.payload_len,prev.checksum)+b@;
            assert(arena_frame::header_bytes(magic,version,prev.payload_len,prev.checksum).len()==52);
            assert(begin==at+52+prior.len());
        }
        assert(encoded.subrange(begin,begin+52+last.payload_len) =~= arena_frame::header_bytes(magic,version,last.payload_len,last.checksum)+body@);
    } else {
        packed_row(input,select,hash,base,magic,version,initial,earlier,rest,i);
        let lo=rows[i].offset as int-base;
        let hi=lo+52+rows[i].payload_len;
        assert(rest[i]==rows[i]);
        if i>0 {assert(rest[i-1]==rows[i-1]);}
        let loc=rows[i];
        let earlier_body=choose|b:&[u8]| #[trigger] select.ensures((&input@[i],),b) && b.len()==loc.payload_len &&
            hash.ensures((magic,loc.payload_len,b),loc.checksum) &&
            earlier.subrange(lo,hi)==arena_frame::header_bytes(magic,version,loc.payload_len,loc.checksum)+b@;
        assert(encoded.subrange(lo,hi) =~= earlier.subrange(lo,hi));
        assert(encoded.subrange(lo,hi)==arena_frame::header_bytes(magic,version,loc.payload_len,loc.checksum)+earlier_body@);
    }
}

/// Read one selected transition from an arbitrary completed coalesced write.
fn read_group_transition<'a,T:'a,F:Fn(&'a T)->&'a [u8],H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,M:crate::positional_read::Media>(
    input:&'a [T],select:F,hash:H,base:u64,magic:[u8;8],version:u16,initial:Ghost<Seq<u8>>,encoded:&[u8],
    rows:&[arena_frame::ArenaLocation],index:usize,media:&M,name:&[u8],scheme:root_wire::Scheme,
    expected:Option<RootState>,next:RootState,digest:Ghost<spec_fn([u8;8],u64,Seq<u8>)->[u8;32]>)
    -> (out:(journal::Record,Vec<u8>))
    requires index<rows.len(),rows.len()==input.len(),name.len()<u64::MAX,
        arena_frame::packed(input,select,hash,base,magic,version,initial@,encoded@,rows@),
        crate::storage_fields::at(media.image(),base as int,encoded@),
        forall|b:&[u8]| #[trigger] select.ensures((&input@[index as int],),b) ==> b@==journal::wire(name@,scheme,expected,next),
        rows@[index as int].offset as int+52+rows@[index as int].payload_len<=u64::MAX,
        forall|at:u64,err:M::Error| rows@[index as int].offset<=at<rows@[index as int].offset as int+52+rows@[index as int].payload_len
            ==> !#[trigger] media.io_error(at,err),
        forall|m:[u8;8],n:u64,b:&[u8]| #[trigger] hash.requires((m,n,b)),
        forall|m:[u8;8],n:u64,b:&[u8],sum:[u8;32]| #[trigger] hash.ensures((m,n,b),sum) ==> sum==(digest@)(m,n,b@),
    ensures out.0.principal@==name@ && out.0.expected==expected && out.0.replacement==next,
        out.1.len()>=52 && out.1@.skip(52)==journal::wire(name@,scheme,expected,next),
        crate::storage_fields::at(media.image(),rows@[index as int].offset as int,stored(name@,scheme,expected,next,magic,version,digest@)),
{
    let loc=rows[index];
    let ghost wire=journal::wire(name@,scheme,expected,next);
    proof {
        packed_row(input,select,hash,base,magic,version,initial@,encoded@,rows@,index as int);
        let start=loc.offset as int-base;
        let body=choose|b:&[u8]| #[trigger] select.ensures((&input@[index as int],),b) && b.len()==loc.payload_len &&
            hash.ensures((magic,loc.payload_len,b),loc.checksum) &&
            encoded@.subrange(start,start+52+loc.payload_len)==arena_frame::header_bytes(magic,version,loc.payload_len,loc.checksum)+b@;
        assert(body@==wire);
        assert(media.image().subrange(loc.offset as int,loc.offset as int+52+loc.payload_len) =~= encoded@.subrange(start,start+52+loc.payload_len));
    }
    assert(52int+loc.payload_len<=encoded.len());
    assert(52int+loc.payload_len<=usize::MAX);
    let length=usize::try_from(loc.payload_len).unwrap();
    let mut bytes=vec![0u8;52+length];
    match crate::positional_read::exact(media,loc.offset,&mut bytes) {Ok(())=>{},Err(_)=>{assert(false);unreached()}}
    let mut header=[0u8;52];
    header.copy_from_slice(&bytes[..52]);
    let body=&bytes[52..];
    assert(header@ =~= arena_frame::header_bytes(magic,version,loc.payload_len,loc.checksum));
    assert(body@ =~= wire);
    let valid=crate::hosted_arena_append::physical_frame(&header,magic,version,body,hash,digest);
    assert(valid);
    let record=parse_written(body,name,scheme,expected,next);
    (record,bytes)
}

pub(crate) fn select_body<'a>(body:&'a &'a [u8]) -> (out:&'a [u8]) ensures out==*body { *body }

/// Model evidence for the journal-backed publication at its written offset.
pub(crate) struct JournalCommit {
    pub(crate) outcome:crate::commit_outcome::CommitOutcome,
    pub(crate) offset:u64,
    pub(crate) target:Ghost<(int,Seq<u8>)>,
    pub(crate) payload:Ghost<Seq<u8>>,
}

/// The prior recovered history is independent of the live writer. A stale history must reject
/// the otherwise intact frame and leave every owner unchanged.
fn legacy_replay_published<J:crate::group_frontier::JournalSink,M:crate::positional_read::Media,Open:FnOnce(&J)->M,V:FnOnce(&J::Container)->M,A:FnOnce()->Result<(),J::Error>,P:Ord+Copy,K:FnOnce(Owner)->P,N:Fn(&P)->Owner+Copy,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy>(writer:&mut BTreeMap<P,RootState>,
    recovered:&mut BTreeMap<P,(RootState,u64)>,owner:Owner,key:P,key_of:K,name_of:N,expected:Option<RootState>,next:RootState,
    prefix:Vec<u8>,base:u64,magic:[u8;8],version:u16,scheme:root_wire::Scheme,hash:H,sink:&mut J,reopen:Open,reopen_volume:V,advance:A,target:Ghost<spec_fn(M)->(int,Seq<u8>)>,digest:Ghost<spec_fn([u8;8],u64,Seq<u8>)->[u8;32]>)
    -> (out:Result<(JournalCommit,bool,M),Failure<J::Error>>)
    requires btree_map_inv(old(writer)),btree_map_inv(old(recovered)),obeys_cmp::<P>(),
        obeys_cmp_concrete_eq::<P>(),obeys_clone_eq::<P>(),
        name_of.requires((&key,)),forall|o:Owner| #[trigger] name_of.ensures((&key,),o) ==> o.bytes()==owner.bytes(),
        forall|o:Owner| o.bytes()==owner.bytes() ==> #[trigger] key_of.requires((o,)),
        forall|o:Owner,p:P| o.bytes()==owner.bytes() && #[trigger] key_of.ensures((o,),p) ==> p==key,
        base as int==old(sink).pending().len(),old(sink).position()==base,
        forall|s:&J| #[trigger] reopen.requires((s,)),
        forall|s:&J,m:M| #[trigger] reopen.ensures((s,),m) ==> (target@)(m)==s.journal_target() && m.image()==s.durable() &&
            forall|at:u64,err:M::Error| base as int+prefix.len()<=at<base as int+prefix.len()+stored(owner.bytes(),scheme,expected,next,magic,version,digest@).len()
                ==> !#[trigger] m.io_error(at,err),
        advance.requires(()),
        forall|c:&J::Container| #[trigger] reopen_volume.requires((c,)),
        forall|c:&J::Container,m:M| #[trigger] reopen_volume.ensures((c,),m) ==> (target@)(m)==(c.container_id(),c.region_id()) && m.image()==c.durable_image() &&
            forall|at:u64,err:M::Error| base as int+prefix.len()<=at<base as int+prefix.len()+stored(owner.bytes(),scheme,expected,next,magic,version,digest@).len()
                ==> !#[trigger] m.io_error(at,err),
        base as int+prefix.len()+stored(owner.bytes(),scheme,expected,next,magic,version,digest@).len()<=u64::MAX,
        forall|m:[u8;8],n:u64,b:&[u8],sum:[u8;32]| #[trigger] hash.ensures((m,n,b),sum) ==> sum==(digest@)(m,n,b@),
        base as int+prefix.len()<=u64::MAX,prefix.len()+200<=isize::MAX,
        forall|m:[u8;8],n:u64,b:&[u8]| #[trigger] hash.requires((m,n,b)),
    ensures ({
        let batch=prefix@+stored(owner.bytes(),scheme,expected,next,magic,version,digest@);
        match out {
            Err(Failure::Journal(e))=>crate::group_frontier::journal_completed(old(sink).journal_calls(),final(sink).journal_calls(),batch,Err(e)),
            _=>exists|receipt:JournalFlush<J::Container>| #[trigger] crate::group_frontier::journal_completed(
                old(sink).journal_calls(),final(sink).journal_calls(),batch,Ok(receipt)) &&
                match out {Err(Failure::Frontier(e))=>advance.ensures((),Err(e)) || (advance.ensures((),Ok(())) &&
                    (receipt matches JournalFlush::AwaitingContainer(c) && c.sync_failed(e))),_=>advance.ensures((),Ok(()))},
        }
    }),
        out.is_err() ==> final(writer)@==old(writer)@ && final(recovered)@==old(recovered)@,
        out matches Ok((committed,applied,media)) ==> ({
        let ack=committed.outcome.binding().0;
        let actual=if old(recovered)@.contains_key(key) {Some(old(recovered)@[key].0)} else {None};
        let generation=match actual {None=>0int,Some(r)=>r.generation.value() as int+1};
        &&& committed.target@ == old(sink).journal_target()
        &&& committed.offset == base as int + prefix.len()
        &&& committed.payload@ == journal::wire(owner.bytes(),scheme,expected,ack)
        &&& (target@)(media)==committed.target@
        &&& crate::storage_fields::at(media.image(),base as int+prefix.len(),
            stored(owner.bytes(),scheme,expected,next,magic,version,digest@))
        &&& ack==next
        &&& final(writer)@==old(writer)@.insert(key,ack)
        &&& applied==(actual==expected && next.generation.value()==generation)
        &&& final(recovered)@==if applied {old(recovered)@.insert(key,(ack,(base as int+prefix.len()) as u64))} else {old(recovered)@}
    }),
{
    let name=owner.encode();
    let encode=|p:&P,e:Option<RootState>,n:RootState| -> (r:Result<Vec<u8>,()>)
        requires *p==key,
        ensures r matches Ok(v) && v@==journal::wire(owner.bytes(),scheme,e,n),
    {Ok(journal::encode(&name_of(p).encode(),scheme,e,n).unwrap())};
    let prepared=PreparedRoot::encode(key,expected,next,encode).unwrap();
    let payload=prepared.write_wal(|_:&P,_:Option<RootState>,_:RootState,bytes:&Vec<u8>| -> (v:Vec<u8>)
        ensures v@==bytes@, {bytes.clone()});
    let start=prefix.len();
    let ghost original=prefix@;
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(journal::root(next,scheme).len()==48);
        if let Some(prior)=expected {assert(journal::root(prior,scheme).len()==48);}
        assert(name.len()<=33 && payload.len()<=138);
    }
    let batch=[payload.as_slice()];
    let pick=select_body;
    let (prefix,locations)=match arena_frame::encode_batch(&batch,pick,hash,base,magic,version,(prefix,Vec::new())) {
        Some(out)=>out,None=>{
            proof {
                let (prior,rows,body)=choose|prior:Seq<u8>,rows:Seq<arena_frame::ArenaLocation>,body:&[u8]|
                    #[trigger] arena_frame::refused_at(&batch,pick,hash,base,magic,version,original,prior,rows,body);
                assert(rows.len()==0 && prior==original && body@==payload@);
                assert(false);
            }
            unreached()
        }
    };
    let frame=locations[0];
    proof {
        assert(locations.len()==1);
        packed_row(&batch,pick,hash,base,magic,version,original,prefix@,locations@,0);
        let begin=frame.offset as int-base;
        assert(locations@.drop_last().len()==0);
        assert(arena_frame::packed(&batch,pick,hash,base,magic,version,original,prefix@.take(begin),locations@.drop_last()));
        assert(prefix@.take(begin)==original);
        assert(frame.offset==base as int+start);
    }
    assert(arena_frame::header_bytes(magic,version,frame.payload_len,frame.checksum).len()==52);
    let ghost bytes=stored(owner.bytes(),scheme,expected,next,magic,version,digest@);
    assert(prefix@.skip(start as int) =~= bytes);
    assert(prefix@ =~= original+bytes);
    let ghost prior=sink.pending();
    let receipt=match crate::group_frontier::persist_journal(sink,&prefix) {
        Ok(r)=>r, Err(e)=>return Err(Failure::Journal(e)),
    };
    let completion=match crate::group_frontier::finish_journal(receipt,advance) {
        Ok(c)=>c, Err(e)=>return Err(Failure::Frontier(e)),
    };
    let (outcome,_)=prepared.publish_outcome(writer,0,|_,_,_|(),|_,_,_|());
    let ack=outcome.complete(
        |root:RootState,_:u64| -> (ack:RootState) ensures ack==root { root },
    );
    let media=match completion {None=>reopen(sink),Some(c)=>reopen_volume(&c)};
    assert(media.image()==prior+prefix@);
    assert(media.image().subrange(base as int,base as int+prefix.len()) =~= prefix@);
    let (parsed,observed)=read_group_transition(&batch,pick,hash,base,magic,version,Ghost(original),&prefix,&locations,0,&media,&name,scheme,expected,ack,digest);
    let decode=|n:&[u8]| -> (r:Option<P>)
        requires n@==name@, ensures r==Some(key),
    {Some(key_of(owner_codec::decode(n).unwrap()))};
    let recode=|p:&P| -> (r:Vec<u8>) requires *p==key, ensures r@==owner.bytes(), {name_of(p).encode()};
    let result=parsed.replay(recovered,scheme,frame.offset,&observed[52..],decode,recode);
    let committed = JournalCommit { outcome,offset:frame.offset,target:Ghost(sink.journal_target()),
        payload:Ghost(payload@) };
    Ok((committed,result.is_ok(),media))
}
/// Compose the two production phases and retain the exact flush image with
/// the frame coordinates used for journal acknowledgements.
#[verifier::spinoff_prover]
fn finish_native_journal_batch<'a,S,H,MapError,Advance>(
    sink:&mut S,payloads:&'a [&'a [u8]],hash:H,buffers:(Vec<u8>,Vec<arena_frame::ArenaLocation>),
    map_error:MapError,advance:Advance,
) -> (out:Result<(Vec<arena_frame::ArenaLocation>,Ghost<((int,Seq<u8>),Seq<u8>,Seq<u8>)>),<S as crate::group_frontier::JournalSink>::Error>)
    where S:crate::group_frontier::JournalSink+arena_frame::BatchFile<Error=<S as crate::group_frontier::JournalSink>::Error>,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        MapError:FnOnce(arena_frame::BatchError<<S as crate::group_frontier::JournalSink>::Error>)
            -><S as crate::group_frontier::JournalSink>::Error,
        Advance:FnOnce()->Result<(),<S as crate::group_frontier::JournalSink>::Error>,
    requires
        buffers.0.len()==0,buffers.1.len()==0,
        old(sink).target()==old(sink).journal_target(),old(sink).image()==old(sink).pending(),old(sink).image().len()<=u64::MAX,
        forall|s:S| s.target()==old(sink).target() && s.image()==old(sink).image()
            && s.cursor()==old(sink).image().len() ==> s.journal_target()==old(sink).journal_target()
                && s.pending()==old(sink).pending() && s.position()==s.cursor()
                && s.journal_calls()==old(sink).journal_calls(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((arena_frame::ROOT_MAGIC,n,b)),
        forall|e:arena_frame::BatchError<<S as crate::group_frontier::JournalSink>::Error>|
            #[trigger] map_error.requires((e,)),
        advance.requires(()),
    ensures out matches Ok((rows,witness)) ==> {
        &&& witness@.0==old(sink).journal_target()
        &&& advance.ensures((),Ok(()))
        &&& rows.len()==payloads.len()
        &&& arena_frame::packed(payloads,select_body,hash,
            old(sink).image().len() as u64,arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,
            Seq::empty(),witness@.2,rows@)
        &&& witness@.1==old(sink).image()+witness@.2
    },
{
    use crate::group_frontier::{self,JournalContainer};
    let batch=group_frontier::persist_root_batch(
        sink,payloads,arena_frame::ROOT_MAGIC,hash,buffers,map_error,select_body,
    )?;
    let ghost flush=batch.binding().0;
    let ghost locations=batch.binding().1;
    let (rows,stable)=group_frontier::finish_root_batch(batch,advance)?;
    let ghost completed=match &stable {
        Some(media)=>( (media.container_id(),media.region_id()),media.durable_image()),
        None=>(sink.journal_target(),sink.durable()),
    };
    let ghost encoded=choose|encoded:Seq<u8>|
            #[trigger] arena_frame::packed(payloads,select_body,hash,old(sink).image().len() as u64,
                arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,Seq::empty(),encoded,locations)
            && match flush {
                JournalFlush::StableFile=>sink.durable()==old(sink).pending()+encoded,
                JournalFlush::AwaitingContainer(c)=>
                    (c.container_id(),c.region_id())==old(sink).journal_target()
                    && c.journal_image()==old(sink).pending()+encoded,
            };
    proof {
        assert(completed==(old(sink).journal_target(),old(sink).image()+encoded));
        assert(rows@==locations);
        assert(rows.len()==payloads.len());
        assert(advance.ensures((),Ok(())));
        assert(arena_frame::packed(payloads,select_body,hash,old(sink).image().len() as u64,
            arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,Seq::empty(),encoded,rows@));
    }
    Ok((rows,Ghost((completed.0,completed.1,encoded))))
}

/// Select a frame from the actual completed batch coordinates.
/// Recover the exact payload and the end of the protected journal prefix.
#[verifier::spinoff_prover]
pub(crate) proof fn native_batch_frame<'a,H>(
    payloads:&'a [&'a [u8]],hash:H,prior:Seq<u8>,durable:Seq<u8>,encoded:Seq<u8>,
    rows:Seq<arena_frame::ArenaLocation>,index:int,limit:u64,
) -> (out:(arena_frame::ArenaLocation,int,Seq<u8>))
    where H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires
        0<=index<rows.len(),rows.len()==payloads.len(),prior.len()<=u64::MAX,
        durable==prior+encoded,
        arena_frame::packed(payloads,select_body,hash,prior.len() as u64,arena_frame::ROOT_MAGIC,
            arena_frame::FRAME_VERSION,Seq::empty(),encoded,rows),
        rows[index].payload_len<=limit,
    ensures
        out.0==rows[index],out.0.payload_len==out.2.len(),
        out.1==out.0.offset as int+52+out.0.payload_len<=durable.len(),
        out.2==payloads@[index]@,
        arena_frame::hashed(hash,arena_frame::ROOT_MAGIC,out.2,out.0.checksum),
        crate::frame_scan::authentic(durable,out.0.offset,out.2,arena_frame::ROOT_MAGIC,
            arena_frame::FRAME_VERSION,limit,hash),
        durable.subrange(out.0.offset as int,out.1)==arena_frame::header_bytes(arena_frame::ROOT_MAGIC,
            arena_frame::FRAME_VERSION,out.0.payload_len,out.0.checksum)+out.2,
{
    packed_row(payloads,select_body,hash,prior.len() as u64,arena_frame::ROOT_MAGIC,
        arena_frame::FRAME_VERSION,Seq::empty(),encoded,rows,index);
    let location=rows[index];
    let start=location.offset as int-prior.len();
    let finish=start+52+location.payload_len;
    let payload=choose|body:&[u8]| #[trigger] select_body.ensures((&payloads@[index],),body)
        && body.len()==location.payload_len
        && hash.ensures((arena_frame::ROOT_MAGIC,location.payload_len,body),location.checksum)
        && encoded.subrange(start,finish)==arena_frame::header_bytes(arena_frame::ROOT_MAGIC,
            arena_frame::FRAME_VERSION,location.payload_len,location.checksum)+body@;
    assert(0<=start && finish<=encoded.len());
    assert(payload==payloads@[index]);
    assert(durable.subrange(location.offset as int,prior.len()+finish) =~= encoded.subrange(start,finish));
    (location,prior.len()+finish,payload@)
}

type JournalPublication = crate::group_receipt::Publication<arena_frame::ArenaLocation,()>;
type JournalAck = crate::commit_outcome::Acknowledged<JournalPublication>;
type AcceptedJournal<P,R,B> = crate::group_receipt::Accepted<PreparedRoot<P,RootState>,R,B>;

/// Release the frame coordinates to the same submitters that supplied the
/// packed payloads, through the native descriptor pairing and receipt queue.
#[verifier::spinoff_prover]
fn release_journal_acknowledgements<P:Ord+Clone,R,B>(
    group:crate::group_frontier::Published<Vec<AcceptedJournal<P,R,B>>>,
    locations:Vec<arena_frame::ArenaLocation>,writer:BTreeMap<P,RootState>,
) -> (out:Result<(BTreeMap<P,RootState>,Vec<(R,Result<JournalAck,()>)>),Vec<AcceptedJournal<P,R,B>>>)
    requires btree_map_inv(&writer),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),obeys_clone_eq::<P>(),
    ensures match out {
        Err(entries)=>entries==group.batch() && locations.len()!=entries.len(),
        Ok((roots,done))=>{
            let entries=group.batch();
            &&& btree_map_inv(&roots)
            &&& locations.len()==entries.len() && done.len()==entries.len()
            &&& forall|i:int| 0<=i<entries.len() ==> {
                let completed=#[trigger] done@[i];
                &&& completed.0==entries@[i].receipt
                &&& completed.1 matches Ok(ack)
                &&& ack.binding().0.binding().0==entries@[i].prepared.binding().2
                &&& ack.binding().1==Some(JournalPublication::Journal(locations@[i]))
            }
        },
    },
{
    use crate::group_receipt::{self,Publications};
    let ghost entries=group.batch();
    let ghost frames=locations@;
    let descriptors=Publications::<arena_frame::ArenaLocation,()>::Journal(locations).into_entries();
    assert(descriptors@==frames.map_values(|frame:arena_frame::ArenaLocation| JournalPublication::Journal(frame)));
    let paired=group_receipt::pair_publications(group,Some(descriptors))?;
    let ghost bound=paired.batch();
    let publish=|mut roots:BTreeMap<P,RootState>,(prepared,publication):(PreparedRoot<P,RootState>,Option<JournalPublication>)|
        -> (out:(BTreeMap<P,RootState>,JournalAck))
        requires btree_map_inv(&roots),
        ensures btree_map_inv(&out.0),out.1.binding().0.binding().0==prepared.binding().2,
            out.1.binding().1==publication,
    {
        let (ack,())=prepared.acknowledge(&mut roots,0,publication,|_,_,_|(),|_,_,_|());
        (roots,ack)
    };
    let mut done:Vec<(R,Result<JournalAck,()>)>=Vec::new();
    let ghost valid=|roots:BTreeMap<P,RootState>| btree_map_inv(&roots);
    assert(group_receipt::preserves(valid,publish));
    let roots=group_receipt::release(paired,&mut done,writer,publish);
    proof {
        assert(done@.skip(0) =~= done@);
        let states=choose|states:Seq<BTreeMap<P,RootState>>|
            #[trigger] group_receipt::completed(bound@,writer,states,done@,publish) && states.last()==roots;
        assert forall|i:int| 0<=i<entries.len() implies {
            let completed=#[trigger] done@[i];
            &&& completed.0==entries@[i].receipt
            &&& completed.1 matches Ok(ack)
            &&& ack.binding().0.binding().0==entries@[i].prepared.binding().2
            &&& ack.binding().1==Some(JournalPublication::Journal(frames[i]))
        } by {
            let row=bound@[i];
            let ack=choose|ack:JournalAck| done@[i].1==Ok(ack);
            assert(publish.ensures((states[i],row.prepared),(states[i+1],ack)));
        }
        if done.len()>0 {
            let i=done.len() as int-1;
            let ack=choose|ack:JournalAck| done@[i].1==Ok(ack);
            assert(states[i+1]==roots);
            assert(publish.ensures((states[i],bound@[i].prepared),(roots,ack)));
        } else {
            assert(states.len()==1 && roots==writer);
        }
    }
    Ok((roots,done))
}

/// Each durable queue entry may publish only its own optional checkpoint
/// token, after descriptor pairing and before that entry's acknowledgement.
#[verifier::spinoff_prover]
fn release_checkpoint_tokens<R,B,W>(
    group:crate::group_frontier::Published<Vec<crate::group_receipt::Accepted<
        (PreparedRoot<u64,RootState>,Option<ObjectId>),R,B>>>,
    descriptors:Vec<W>, writer:BTreeMap<u64,RootState>,
) -> (out:Option<Vec<(R,Result<(crate::commit_outcome::Acknowledged<W>,Option<(ObjectId,RootState)>),()>)>>)
    requires btree_map_inv(&writer),obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),obeys_clone_eq::<u64>(),
    ensures out.is_some()==(descriptors.len()==group.batch().len()),
        out matches Some(done) ==> {
        let entries=group.batch();
        &&& done.len()==entries.len() && descriptors.len()==entries.len()
        &&& forall|i:int| 0<=i<entries.len() ==> {
            let entry=entries@[i];
            let delivered=#[trigger] done@[i];
            &&& delivered.0==entry.receipt
            &&& delivered.1 matches Ok((ack,token))
            &&& ack.binding().0.binding().0==entry.prepared.0.binding().2
            &&& ack.binding().1==Some(descriptors@[i])
            &&& token==match entry.prepared.1 {
                Some(commit) if commit==entry.prepared.0.binding().2.commit =>
                    Some((commit,entry.prepared.0.binding().2)),
                _=>None,
            }
        }
    },
{
    use crate::group_receipt;
    let ghost entries=group.batch();
    let ghost receipt_descriptors=descriptors@;
    let paired=group_receipt::pair_publications(group,Some(descriptors)).ok()?;
    let ghost bound=paired.batch();
    let publish=|mut roots:BTreeMap<u64,RootState>,
        ((prepared,token),publication):((PreparedRoot<u64,RootState>,Option<ObjectId>),Option<W>)|
        -> (out:(BTreeMap<u64,RootState>,(crate::commit_outcome::Acknowledged<W>,Option<(ObjectId,RootState)>)))
        requires btree_map_inv(&roots),
        ensures btree_map_inv(&out.0),out.1.0.binding().0.binding().0==prepared.binding().2,
            out.1.0.binding().1==publication,
            out.1.1==match token {
                Some(commit) if commit==prepared.binding().2.commit => Some((commit,prepared.binding().2)),
                _=>None,
            },
    {
        let memo=|_:&BTreeMap<u64,RootState>,_:&u64,root:RootState| -> (out:Option<(ObjectId,RootState)>)
            ensures out==match token {
                Some(commit) if commit==root.commit => Some((commit,root)),
                _=>None,
            },
        {
            crate::root_transition::publish_checkpoint(token,root,
                |commit:ObjectId,selected:RootState| -> (out:Option<(ObjectId,RootState)>)
                    ensures out==if commit==selected.commit {Some((commit,selected))} else {None},
                { if commit.same(&selected.commit) {Some((commit,selected))} else {None} },
            )
        };
        let pair=prepared.acknowledge(&mut roots,0,publication,memo,|_,_,_|());
        (roots,pair)
    };
    let mut done:Vec<(R,Result<(crate::commit_outcome::Acknowledged<W>,Option<(ObjectId,RootState)>),()>)>=Vec::new();
    let ghost valid=|roots:BTreeMap<u64,RootState>| btree_map_inv(&roots);
    assert(group_receipt::preserves(valid,publish));
    let roots=group_receipt::release(paired,&mut done,writer,publish);
    proof {
        assert(done@.skip(0) =~= done@);
        let states=choose|states:Seq<BTreeMap<u64,RootState>>|
            #[trigger] group_receipt::completed(bound@,writer,states,done@,publish) && states.last()==roots;
        assert forall|i:int| 0<=i<entries.len() implies {
            let entry=entries@[i];
            let delivered=#[trigger] done@[i];
            &&& delivered.0==entry.receipt
            &&& delivered.1 matches Ok((ack,token))
            &&& ack.binding().0.binding().0==entry.prepared.0.binding().2
            &&& ack.binding().1==Some(receipt_descriptors[i])
            &&& token==match entry.prepared.1 {
                Some(commit) if commit==entry.prepared.0.binding().2.commit =>
                    Some((commit,entry.prepared.0.binding().2)),
                _=>None,
            }
        } by {
            let row=bound@[i];
            let pair=choose|pair:(crate::commit_outcome::Acknowledged<W>,Option<(ObjectId,RootState)>)| done@[i].1==Ok(pair);
            assert(publish.ensures((states[i],row.prepared),(states[i+1],pair)));
        }
    }
    Some(done)
}

type CheckpointEntry<R,B> = crate::group_receipt::Accepted<
    (PreparedRoot<u64,RootState>,Option<ObjectId>),R,B>;
type CheckpointReplies<R> = Vec<(R,Result<(JournalAck,Option<(ObjectId,RootState)>),()>)>;

/// Publication is reachable only from the successful durability frontier,
/// with the same token-bearing batch submitted to the persistence callback.
#[verifier::spinoff_prover]
fn persist_and_release_checkpoint_tokens<R,B,D,Persist,Advance>(
    batch:Vec<CheckpointEntry<R,B>>, writer:BTreeMap<u64,RootState>,
    persist:Persist,advance:Advance,
) -> (out:Result<Option<CheckpointReplies<R>>,(Vec<CheckpointEntry<R,B>>,u8)>)
    where Persist:FnOnce(&Vec<CheckpointEntry<R,B>>)->Result<D,u8>,
        Advance:FnOnce(D)->Result<Vec<arena_frame::ArenaLocation>,u8>,
    requires btree_map_inv(&writer),obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),obeys_clone_eq::<u64>(),
        persist.requires((&batch,)),
        forall|durable:D| #[trigger] persist.ensures((&batch,),Ok(durable)) ==> advance.requires((durable,)),
    ensures match out {
        Err((original,error)) => original==batch && (persist.ensures((&batch,),Err(error))
            || exists|durable:D| #[trigger] persist.ensures((&batch,),Ok(durable))
                && advance.ensures((durable,),Err(error))),
        Ok(replies) => exists|durable:D,locations:Vec<arena_frame::ArenaLocation>|
            persist.ensures((&batch,),Ok(durable)) && #[trigger] advance.ensures((durable,),Ok(locations))
            && replies.is_some()==(locations.len()==batch.len())
            && (replies matches Some(done) ==> done.len()==batch.len() && locations.len()==batch.len()
                && forall|i:int| 0<=i<batch.len() ==> {
                    let entry=batch@[i];
                    let delivery=#[trigger] done@[i];
                    &&& delivery.0==entry.receipt
                    &&& delivery.1 matches Ok((ack,token))
                    &&& ack.binding().1==Some(JournalPublication::Journal(locations@[i]))
                    &&& ack.binding().0.binding().0==entry.prepared.0.binding().2
                    &&& token==match entry.prepared.1 {
                        Some(commit) if commit==entry.prepared.0.binding().2.commit =>
                            Some((commit,entry.prepared.0.binding().2)),
                        _=>None,
                    }
                }),
    },
{
    let group=crate::group_frontier::PersistedGroup::persist(batch,persist)?;
    let ghost durable=group.binding().1;
    let (published,locations)=group.publish(advance)?;
    let ghost frontier=locations;
    let descriptors=crate::group_receipt::Publications::<arena_frame::ArenaLocation,()>::Journal(locations).into_entries();
    let replies=release_checkpoint_tokens(published,descriptors,writer);
    proof {
        assert(persist.ensures((&batch,),Ok(durable)));
        assert(advance.ensures((durable,),Ok(frontier)));
    }
    Ok(replies)
}

/// Pair WAL descriptors without changing their transaction positions or tokens.
#[verifier::spinoff_prover]
fn release_wal_checkpoint_tokens<R,B,W>(
    group:crate::group_frontier::Published<Vec<CheckpointEntry<R,B>>>,
    wal:Vec<W>,writer:BTreeMap<u64,RootState>,
) -> (out:Option<Vec<(R,Result<(crate::commit_outcome::Acknowledged<
    crate::group_receipt::Publication<(),W>>,Option<(ObjectId,RootState)>),()>)>>)
    requires btree_map_inv(&writer),obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),obeys_clone_eq::<u64>(),
    ensures out.is_some()==(wal.len()==group.batch().len()),
        out matches Some(done) ==> {
            let entries=group.batch();
            &&& done.len()==entries.len() && wal.len()==entries.len()
            &&& forall|i:int| 0<=i<entries.len() ==> {
                let entry=entries@[i];
                let delivery=#[trigger] done@[i];
                &&& delivery.0==entry.receipt
                &&& delivery.1 matches Ok((ack,token))
                &&& ack.binding().0.binding().0==entry.prepared.0.binding().2
                &&& ack.binding().1==Some(crate::group_receipt::Publication::Wal(wal@[i]))
                &&& token==match entry.prepared.1 {
                    Some(commit) if commit==entry.prepared.0.binding().2.commit =>
                        Some((commit,entry.prepared.0.binding().2)),
                    _=>None,
                }
            }
        },
{
    let descriptors=crate::group_receipt::Publications::<(),W>::Wal(wal).into_entries();
    release_checkpoint_tokens(group,descriptors,writer)
}

fn checkpoint_journal_payload<'a,R,B>(entry:&'a CheckpointEntry<R,B>) -> (payload:&'a [u8])
    ensures payload@==entry.prepared.0.binding().3@,
{
    entry.prepared.0.journal().as_slice()
}

/// Select the receipt for the very entry whose prepared bytes were flushed.
#[verifier::spinoff_prover]
fn checkpoint_at_native_journal_frame<S,H,MapError,Advance,R,B>(
    sink:&mut S,hash:H,buffers:(Vec<u8>,Vec<arena_frame::ArenaLocation>),
    map_error:MapError,advance:Advance,entries:Vec<CheckpointEntry<R,B>>,
    writer:BTreeMap<u64,RootState>,selected:usize,limit:u64,
) -> (out:Option<((R,JournalAck,Option<(ObjectId,RootState)>),Ghost<((int,Seq<u8>),Seq<u8>)>)>)
    where S:crate::group_frontier::JournalSink+arena_frame::BatchFile<Error=<S as crate::group_frontier::JournalSink>::Error>,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        MapError:FnOnce(arena_frame::BatchError<<S as crate::group_frontier::JournalSink>::Error>)
            -><S as crate::group_frontier::JournalSink>::Error,
        Advance:FnOnce()->Result<(),<S as crate::group_frontier::JournalSink>::Error>,
    requires
        buffers.0.len()==0,buffers.1.len()==0,
        old(sink).target()==old(sink).journal_target(),old(sink).image()==old(sink).pending(),
        old(sink).image().len()<=u64::MAX,
        forall|s:S| s.target()==old(sink).target() && s.image()==old(sink).image()
            && s.cursor()==old(sink).image().len() ==> s.journal_target()==old(sink).journal_target()
                && s.pending()==old(sink).pending() && s.position()==s.cursor()
                && s.journal_calls()==old(sink).journal_calls(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((arena_frame::ROOT_MAGIC,n,b)),
        forall|e:arena_frame::BatchError<<S as crate::group_frontier::JournalSink>::Error>|
            #[trigger] map_error.requires((e,)),
        advance.requires(()), selected<entries.len(),
        btree_map_inv(&writer),obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),obeys_clone_eq::<u64>(),
    ensures out matches Some(((receipt,ack,token),witness)) ==> {
        let entry=entries@[selected as int];
        let (target,image)=witness@;
        &&& target==old(sink).journal_target()
        &&& receipt==entry.receipt
        &&& ack.binding().0.binding().0==entry.prepared.0.binding().2
        &&& ack.binding().1 matches Some(JournalPublication::Journal(frame))
        &&& crate::frame_scan::authentic(image,frame.offset,entry.prepared.0.binding().3@,
            arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,limit,hash)
        &&& token==match entry.prepared.1 {
            Some(commit) if commit==entry.prepared.0.binding().2.commit =>
                Some((commit,entry.prepared.0.binding().2)),
            _=>None,
        }
    },
{
    let select=checkpoint_journal_payload::<R,B>;
    let payloads=crate::group_frontier::journals(entries.as_slice(),select);
    let payloads=payloads.as_slice();
    assert forall|i:int| 0<=i<entries.len() implies (#[trigger] payloads@[i])@==entries@[i].prepared.0.binding().3@ by {
        assert(select.ensures((&entries@[i],),payloads@[i]));
    }
    let (frames,certificate)=finish_native_journal_batch(sink,payloads,hash,buffers,map_error,advance).ok()?;
    let frame=frames[selected];
    if frame.payload_len>limit { return None; }
    let ghost (target,image,encoded)=certificate@;
    let ghost (_,_,body)=native_batch_frame(
        payloads,hash,old(sink).image(),image,encoded,frames@,selected as int,limit,
    );
    assert(body==entries@[selected as int].prepared.0.binding().3@);
    let group=crate::group_frontier::Published::from_bound_batch(entries);
    let descriptors=crate::group_receipt::Publications::<arena_frame::ArenaLocation,()>::Journal(frames).into_entries();
    let mut done=release_checkpoint_tokens(group,descriptors,writer)?;
    let (receipt,result)=done.remove(selected);
    let (ack,token)=result.ok()?;
    Some(((receipt,ack,token),Ghost((target,image))))
}

fn prepared_journal_payload<'a,P,R,B>(entry:&'a AcceptedJournal<P,R,B>) -> (payload:&'a [u8])
    ensures payload@==entry.prepared.binding().3@,
{
    entry.prepared.journal().as_slice()
}

/// Use one set of native flush coordinates for both packing evidence and
/// the receipt released to the accepted submitter at that position.
#[verifier::spinoff_prover]
fn publish_native_journal_acknowledgement<S,H,MapError,Advance,P:Ord+Clone,R,B>(
    sink:&mut S,hash:H,buffers:(Vec<u8>,Vec<arena_frame::ArenaLocation>),
    map_error:MapError,advance:Advance,entries:Vec<AcceptedJournal<P,R,B>>,writer:BTreeMap<P,RootState>,
    selected:usize,limit:u64,
) -> (out:Option<((R,JournalAck),Ghost<((int,Seq<u8>),Seq<u8>,arena_frame::ArenaLocation,int)>)>)
    where S:crate::group_frontier::JournalSink+arena_frame::BatchFile<Error=<S as crate::group_frontier::JournalSink>::Error>,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        MapError:FnOnce(arena_frame::BatchError<<S as crate::group_frontier::JournalSink>::Error>)
            -><S as crate::group_frontier::JournalSink>::Error,
        Advance:FnOnce()->Result<(),<S as crate::group_frontier::JournalSink>::Error>,
    requires
        buffers.0.len()==0,buffers.1.len()==0,
        old(sink).target()==old(sink).journal_target(),old(sink).image()==old(sink).pending(),
        old(sink).image().len()<=u64::MAX,
        forall|s:S| s.target()==old(sink).target() && s.image()==old(sink).image()
            && s.cursor()==old(sink).image().len() ==> s.journal_target()==old(sink).journal_target()
                && s.pending()==old(sink).pending() && s.position()==s.cursor()
                && s.journal_calls()==old(sink).journal_calls(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((arena_frame::ROOT_MAGIC,n,b)),
        forall|e:arena_frame::BatchError<<S as crate::group_frontier::JournalSink>::Error>|
            #[trigger] map_error.requires((e,)),
        advance.requires(()),
        btree_map_inv(&writer),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),obeys_clone_eq::<P>(),
        selected<entries.len(),
    ensures out matches Some(((submitter,ack),witness)) ==> {
        let (target,durable,frame,end)=witness@;
        let entry=entries@[selected as int];
        &&& target==old(sink).journal_target()
        &&& submitter==entry.receipt
        &&& ack.binding().0.binding().0==entry.prepared.binding().2
        &&& ack.binding().1==Some(JournalPublication::Journal(frame))
        &&& end==frame.offset as int+52+frame.payload_len<=durable.len()
        &&& frame.payload_len==entry.prepared.binding().3@.len()
        &&& durable.subrange(frame.offset as int,end)==arena_frame::header_bytes(
            arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,frame.payload_len,frame.checksum)
            +entry.prepared.binding().3@
        &&& crate::frame_scan::authentic(durable,frame.offset,entry.prepared.binding().3@,
            arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,limit,hash)
    },
{
    let select=prepared_journal_payload::<P,R,B>;
    let payloads=crate::group_frontier::journals(entries.as_slice(),select);
    let payloads=payloads.as_slice();
    assert forall|i:int| 0<=i<entries.len() implies (#[trigger] payloads@[i])@==entries@[i].prepared.binding().3@ by {
        assert(select.ensures((&entries@[i],),payloads@[i]));
    }
    let (frames,certificate)=finish_native_journal_batch(sink,payloads,hash,buffers,map_error,advance).ok()?;
    let ghost locations=frames@;
    let frame=frames[selected];
    if frame.payload_len>limit {
        return None;
    }
    let ghost (target,durable,encoded)=certificate@;
    let ghost location=frames@[selected as int];
    let ghost end=location.offset as int+52+location.payload_len;
    let ghost (_,_,body)=native_batch_frame(
        payloads,hash,old(sink).image(),durable,encoded,locations,selected as int,limit,
    );
    assert(body==entries@[selected as int].prepared.binding().3@);
    let group=crate::group_frontier::Published::from_bound_batch(entries);
    let (_,mut done)=release_journal_acknowledgements(group,frames,writer).ok()?;
    let (submitter,ack)=done.remove(selected);
    let ack=ack.ok()?;
    Some(((submitter,ack),Ghost((target,durable,location,end))))
}

/// Carry the receipt from the selected flushed System entry into replacement publication.
#[verifier::spinoff_prover]
fn publish_mount_from_native_journal_batch<S,H,MapError,Advance,R,B>(
    sink: &mut S, hash: H, buffers: (Vec<u8>,Vec<arena_frame::ArenaLocation>),
    map_error: MapError, advance: Advance,
    entries: Vec<AcceptedJournal<crate::owner_codec::Owner,R,B>>,
    writer: BTreeMap<crate::owner_codec::Owner,RootState>, selected: usize, limit: u64,
    live: &mut std::collections::HashMap<u128,u64>, retired: u128, retired_sequence: u64,
    boot: (u64,u64), current: (u64,u64), observed: Option<Vec<u8>>,
    graph: &crate::hosted_kv_root_publication::Graph<crate::owner_codec::Owner>,
    previous: RootState, scheme: crate::root_wire::Scheme, delivered: bool,
    predecessor: &crate::delta_writer::DeltaPredecessor, totals: crate::checkpoint_totals::NodeTotals,
    version: crate::ObjectFormatVersion, Ghost(rows): Ghost<Seq<crate::delta_mutation::Mutation>>,
    allocation: u64, pending: bool,
) -> (out: Result<Option<(R,u128)>,u8>)
    where S:crate::group_frontier::JournalSink+arena_frame::BatchFile<Error=<S as crate::group_frontier::JournalSink>::Error>,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        MapError:FnOnce(arena_frame::BatchError<<S as crate::group_frontier::JournalSink>::Error>)
            -><S as crate::group_frontier::JournalSink>::Error,
        Advance:FnOnce()->Result<(),<S as crate::group_frontier::JournalSink>::Error>,
    requires buffers.0.len()==0,buffers.1.len()==0,
        old(sink).target()==old(sink).journal_target(),old(sink).image()==old(sink).pending(),
        old(sink).image().len()<=u64::MAX,
        forall|s:S| s.target()==old(sink).target() && s.image()==old(sink).image()
            && s.cursor()==old(sink).image().len() ==> s.journal_target()==old(sink).journal_target()
                && s.pending()==old(sink).pending() && s.position()==s.cursor()
                && s.journal_calls()==old(sink).journal_calls(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((arena_frame::ROOT_MAGIC,n,b)),
        forall|e:arena_frame::BatchError<<S as crate::group_frontier::JournalSink>::Error>|
            #[trigger] map_error.requires((e,)),
        advance.requires(()), btree_map_inv(&writer),
        obeys_cmp::<crate::owner_codec::Owner>(), obeys_cmp_concrete_eq::<crate::owner_codec::Owner>(),
        obeys_clone_eq::<crate::owner_codec::Owner>(),
        selected < entries.len(),
        entries@[selected as int].prepared.binding().0 == crate::owner_codec::Owner::System,
        entries@[selected as int].prepared.binding().3@ == crate::journal_transition::wire(
            crate::owner_codec::Owner::System.bytes(),scheme,Some(previous),
            entries@[selected as int].prepared.binding().2),
        vstd::std_specs::hash::hash_map_inv(old(live)), !old(live)@.contains_key(retired),
        retired_sequence <= boot.1, current.1 < u64::MAX, current.0 < (1u64 << 58),
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
        graph.records@.contains_key(graph.component),
        graph.links(crate::owner_codec::Owner::System,Some(previous),graph.records@[graph.component],version),
        crate::delta_writer::encodes(graph.records@[graph.component],version,
            predecessor.head,predecessor.depth,predecessor.bytes,rows,totals),
        rows.len() == 1 && rows[0].key@ == crate::hosted_mount_generation::mount_watermark_address(),
        rows[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(bytes))
            && crate::mount_watermark_codec::decoded_mount_watermark(bytes@)
                == Some((current.0,(current.1 + 1) as u64)),
    ensures vstd::std_specs::hash::hash_map_inv(final(live)), !final(live)@.contains_key(retired),
        out matches Ok(Some((submitter,id))) ==> submitter == entries@[selected as int].receipt
            && id != retired && final(live)@.get(id) == Some(allocation) && delivered,
        !(out matches Ok(Some(_))) ==> final(live)@ == old(live)@,
{
    let ghost expected_submitter = entries@[selected as int].receipt;
    let Some(((submitter,ack),witness)) = publish_native_journal_acknowledgement(
        sink,hash,buffers,map_error,advance,entries,writer,selected,limit,
    ) else { return Ok(None); };
    assert(submitter == expected_submitter);
    let ghost (_,durable,frame,_) = witness@;
    let Some(crate::group_receipt::Publication::Journal(location)) = ack.publication_ref() else {
        return Err(4);
    };
    let location = *location;
    assert(location == frame);
    let result = crate::hosted_mount_restart_lookup::publish_after_journal_watermark_flush::<H>(
        live,retired,retired_sequence,boot,graph,previous,current,observed,ack,location,delivered,
        Ghost(durable),Ghost(hash),scheme,limit,predecessor,totals,version,Ghost(rows),allocation,pending,
    )?;
    match result {
        Some(id) => Ok(Some((submitter,id))),
        None => Ok(None),
    }
}

}
