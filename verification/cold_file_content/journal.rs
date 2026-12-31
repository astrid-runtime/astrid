//! Executable successful journal sink for the supported cold-start witness.
use vstd::prelude::*;
use crate::{arena_frame,group_frontier as frontier};

verus! {
/// A byte-backed sink witnesses the existing append and stable-file contracts.
/// It is not a replacement for the production file or volume implementation.
pub(crate) struct StableJournal<C:frontier::JournalContainer<Error=()>> {
    pub(crate) bytes:Vec<u8>,pub(crate) stable:Vec<u8>,pub(crate) identity:u64,
    pub(crate) calls:Ghost<Seq<frontier::JournalCall<C,()>>>,
    pub(crate) marker:std::marker::PhantomData<C>,
}
impl<C:frontier::JournalContainer<Error=()>> StableJournal<C> {
    pub(crate) fn open(bytes:&[u8],identity:u64) -> (out:Self)
        ensures arena_frame::BatchFile::image(&out)==bytes@,
            out.bytes@==bytes@,out.stable@==bytes@,out.identity==identity,
            frontier::JournalSink::durable(&out)==bytes@,
            arena_frame::BatchFile::target(&out)==(identity as int,Seq::<u8>::empty()),
            frontier::JournalSink::journal_target(&out)==(identity as int,Seq::<u8>::empty()),
            frontier::JournalSink::journal_calls(&out)==Seq::<frontier::JournalCall<C,()>>::empty(),
    {
        let mut saved=Vec::new();saved.extend_from_slice(bytes);
        let mut stable=Vec::new();stable.extend_from_slice(bytes);
        Self {bytes:saved,stable,identity,calls:Ghost(Seq::empty()),marker:std::marker::PhantomData}
    }
}
impl<C:frontier::JournalContainer<Error=()>> arena_frame::BatchFile for StableJournal<C> {
    type Error=();
    open spec fn image(&self) -> Seq<u8> {self.bytes@}
    open spec fn target(&self) -> (int,Seq<u8>) {(self.identity as int,Seq::empty())}
    open spec fn cursor(&self) -> int {self.bytes.len() as int}
    open spec fn seek_failed(&self,_error:()) -> bool {false}
    open spec fn write_failed(_target:(int,Seq<u8>),_error:()) -> bool {false}
    open spec fn same_seek_state(&self,after:&Self) -> bool {
        self.bytes@==after.bytes@ && self.identity==after.identity
            && self.calls@==after.calls@ && self.stable@==after.stable@
    }
    fn seek_end(&mut self) -> (out:Result<u64,()>)
        ensures out==Ok(old(self).bytes.len() as u64),
            final(self).bytes@==old(self).bytes@,final(self).identity==old(self).identity,
            final(self).calls@==old(self).calls@,final(self).stable@==old(self).stable@,
    {Ok(self.bytes.len() as u64)}
    fn write_bytes(&mut self,bytes:&[u8]) -> (out:Result<(),()>)
        ensures out.is_ok(),final(self).bytes@==old(self).bytes@+bytes@,
            final(self).identity==old(self).identity,final(self).calls@==old(self).calls@,
            final(self).stable@==old(self).stable@,
    {self.bytes.extend_from_slice(bytes);Ok(())}
}
impl<C:frontier::JournalContainer<Error=()>> frontier::JournalSink for StableJournal<C> {
    type Error=();
    type Container=C;
    open spec fn pending(&self) -> Seq<u8> {self.bytes@}
    open spec fn durable(&self) -> Seq<u8> {self.stable@}
    open spec fn position(&self) -> int {self.bytes.len() as int}
    open spec fn journal_target(&self) -> (int,Seq<u8>) {(self.identity as int,Seq::empty())}
    open spec fn journal_calls(&self) -> Seq<frontier::JournalCall<C,()>> {self.calls@}
    open spec fn journal_write_failed(_target:(int,Seq<u8>),_error:()) -> bool {false}
    open spec fn journal_flush_failed(_target:(int,Seq<u8>),_error:()) -> bool {false}
    open spec fn uses_stable_file() -> bool {true}
    fn write_batch(&mut self,bytes:&[u8]) -> (out:Result<(),()>)
        ensures out.is_ok(),final(self).bytes@==old(self).bytes@+bytes@,
            final(self).identity==old(self).identity,final(self).stable@==old(self).stable@,
            final(self).calls@==old(self).calls@.push(frontier::JournalCall::Write(bytes@,out)),
    {
        self.bytes.extend_from_slice(bytes);
        proof {self.calls=Ghost(self.calls@.push(frontier::JournalCall::Write(bytes@,Ok(()))));}
        Ok(())
    }
    fn flush_batch(&mut self) -> (out:Result<frontier::JournalFlush<C>,()>)
        ensures out matches Ok(frontier::JournalFlush::StableFile),
            final(self).bytes@==old(self).bytes@,final(self).stable@==old(self).bytes@,
            final(self).identity==old(self).identity,
            final(self).calls@==old(self).calls@.push(frontier::JournalCall::Sync(out)),
    {
        let mut stable=Vec::new();stable.extend_from_slice(self.bytes.as_slice());
        self.stable=stable;
        proof {self.calls=Ghost(self.calls@.push(frontier::JournalCall::Sync(Ok(frontier::JournalFlush::StableFile))));}
        Ok(frontier::JournalFlush::StableFile)
    }
}
/// Run the same generic persistence function used by grouped publication on
/// the executable stable sink; no callback supplies its desired success result.
pub(crate) fn persist_stable_batch(bytes:&[u8],identity:u64)
    -> (out:StableJournal<ByteContainer>)
    ensures frontier::JournalSink::durable(&out)==bytes@,
        frontier::JournalSink::journal_target(&out)==(identity as int,Seq::<u8>::empty()),
{
    use frontier::JournalSink;
    let mut sink=StableJournal::<ByteContainer>::open(&[],identity);
    let receipt=frontier::persist_journal(&mut sink,bytes);
    proof {
        match receipt {
            Ok(frontier::JournalFlush::StableFile)=>{},
            Ok(frontier::JournalFlush::AwaitingContainer(_))=>{assert(false);},
            Err(error)=>{assert(false);},
        }
    }
    sink
}

/// A concrete container type makes the native-file sink instantiation inhabited.
/// The native StableFile branch never constructs or synchronizes this handle.
pub(crate) struct ByteContainer {
    pub(crate) bytes:Vec<u8>,pub(crate) stable:Vec<u8>,pub(crate) identity:u64,
    pub(crate) attempts:Ghost<Seq<Result<(),()>>>,
}
impl frontier::JournalContainer for ByteContainer {
    type Error=();
    open spec fn sync_attempts(&self) -> Seq<Result<(),()>> {self.attempts@}
    open spec fn journal_image(&self) -> Seq<u8> {self.bytes@}
    open spec fn durable_image(&self) -> Seq<u8> {self.stable@}
    open spec fn container_id(&self) -> int {self.identity as int}
    open spec fn region_id(&self) -> Seq<u8> {Seq::empty()}
    open spec fn sync_failed(&self,_error:()) -> bool {false}
    fn sync_container(&mut self) -> Result<(),()> {
        let mut saved=Vec::new();saved.extend_from_slice(self.bytes.as_slice());
        self.stable=saved;
        proof {self.attempts=Ghost(self.attempts@.push(Ok(())));}
        Ok(())
    }
}

/// Inhabit the actual grouped owner-publication success path with the
/// executable sink. The receipt is produced by the production publication
/// function, not constructed by a success adapter.
pub(crate) fn publish_stable_owner<H>(
    initial:&[u8],identity:u64,owner:u64,predecessor:crate::RootState,
    commit:crate::ObjectId,file:crate::ObjectId,name:&[u8],scheme:crate::root_wire::Scheme,
    limit:u64,hash:H,
) -> (out:(StableJournal<ByteContainer>,crate::hosted_acknowledged_root::owner_publication::PublishedOwnerJournal))
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires predecessor.generation.value()<u64::MAX,name.len()<u64::MAX,
        name.len() as int+105<=limit,52+limit as int<=isize::MAX,
        initial.len() as int+52+limit<=u64::MAX,
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((arena_frame::ROOT_MAGIC,n,b)),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        vstd::pervasive::obeys_clone_eq::<u64>(),
    ensures out.1.durable@==frontier::JournalSink::durable(&out.0),
        out.1.commit.offset==initial.len(),
        exists|sum:[u8;32]| out.1.durable@==initial@
            +arena_frame::header_bytes(arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,
                out.1.commit.payload@.len() as u64,sum)+out.1.commit.payload@
            && arena_frame::hashed(hash,arena_frame::ROOT_MAGIC,out.1.commit.payload@,sum),
        out.1.file==file,out.1.commit.outcome.binding().0.commit==commit,
        out.1.commit.outcome.binding().0.generation.value()==predecessor.generation.value()+1,
        out.1.commit.target@==(identity as int,Seq::<u8>::empty()),
        out.1.commit.payload@==crate::journal_transition::wire(name@,scheme,Some(predecessor),
            out.1.commit.outcome.binding().0),
        crate::frame_scan::authentic(out.1.durable@,out.1.commit.offset,out.1.commit.payload@,
            arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,limit,hash),
{
    use arena_frame::BatchFile;
    use frontier::JournalSink;
    let mut sink=StableJournal::<ByteContainer>::open(initial,identity);
    let pending=std::collections::BTreeMap::new();
    let mut writer=std::collections::BTreeMap::new();writer.insert(owner,predecessor);
    let encode=|_:&u64| -> (out:Vec<u8>) ensures out@==name@ {
        let mut bytes=Vec::new();bytes.extend_from_slice(name);assert(bytes@ =~= name@);bytes
    };
    let advance=|| -> (out:Result<(),()>) ensures out==Ok(()) {Ok(())};
    let map_error=|_:arena_frame::BatchError<()>| -> () {()};
    proof {
        assert forall|other:StableJournal<ByteContainer>| sink.same_seek_state(&other) && other.target()==sink.target()
            && other.image()==sink.image() && other.cursor()==sink.image().len() implies
            other.journal_target()==sink.journal_target() && other.pending()==sink.pending()
                && other.position()==other.cursor() && other.journal_calls()==sink.journal_calls() by {
            assert(other.identity==sink.identity);
        }
    }
    let peers:Vec<crate::hosted_acknowledged_root::AcceptedJournal<u64,(),()>>=Vec::new();
    proof {
        assert(pending@.is_empty());
        assert(writer@.get(owner)==Some(predecessor));
        assert((forall|error:()| !sink.seek_failed(error)
            && !StableJournal::<ByteContainer>::journal_write_failed(sink.journal_target(),error)
            && !StableJournal::<ByteContainer>::journal_flush_failed(sink.journal_target(),error)));
        assert((forall|error:()| !(#[trigger] advance.ensures((),Err(error)))));
        assert((forall|i:int| 0<=i<peers.len() ==> (#[trigger] peers@[i]).prepared.binding().3@.len()<=limit));
        assert(StableJournal::<ByteContainer>::uses_stable_file());
        assert(peers.len()==0);
        assert(52+limit as int<=isize::MAX);
        assert((peers.len()+1)*(52+limit as int)<=isize::MAX) by(nonlinear_arith)
            requires peers.len()==0,52+limit as int<=isize::MAX;
    }
    match crate::hosted_acknowledged_root::owner_publication::publish_owner_journal(
        &mut sink,hash,(Vec::new(),Vec::new()),map_error,advance,&pending,writer,peers,(),(),
        owner,predecessor,commit,file,name,scheme,encode,limit,
    ) {
        Some(((),published))=>(sink,published),None=>{assert(false);unreached()},
    }
}

/// Cold opening consumes the journal bytes produced by grouped publication.
/// The reader starts at zero; the receipt is not used to position it at a
/// successful frame or to synthesize an independent journal image.
pub(crate) fn open_published_stable_journal(
    sink:&StableJournal<ByteContainer>,
    published:&crate::hosted_acknowledged_root::owner_publication::PublishedOwnerJournal,
) -> (reader:super::media::SequentialBytes)
    requires published.durable@==frontier::JournalSink::durable(sink),
    ensures crate::frame_repair::FrameReader::position(&reader)==0,
        crate::frame_repair::FrameReader::image(&reader)==published.durable@,
        crate::frame_repair::FrameReader::target(&reader)==(sink.identity as int,Seq::<u8>::empty()),
{
    super::media::SequentialBytes::open(sink.stable.as_slice(),sink.identity)
}

/// Reopen both cold-start views from the concrete stable journal returned by
/// publication. Neither view is constructed from a ghost receipt image.
pub(crate) fn open_stable_restart<H:crate::frame_probe::HashState>(
    sink:&StableJournal<ByteContainer>,
) -> (out:(super::media::SequentialBytes,super::media::RepairBytes<H>,u64))
    ensures crate::frame_repair::FrameReader::position(&out.0)==0,
        crate::frame_repair::FrameReader::target(&out.0)==frontier::JournalSink::journal_target(sink),
        crate::frame_probe::Media::target(&out.1)==frontier::JournalSink::journal_target(sink),
        crate::frame_repair::FrameReader::image(&out.0)==frontier::JournalSink::durable(sink),
        crate::frame_probe::Media::bytes(&out.1)==frontier::JournalSink::durable(sink),
        crate::frame_probe::Media::durable(&out.1)==frontier::JournalSink::durable(sink),
        crate::frame_probe::Media::syncs_file(&out.1),
        out.2==frontier::JournalSink::durable(sink).len(),
{
    let reader=super::media::SequentialBytes::open(sink.stable.as_slice(),sink.identity);
    let media=super::media::RepairBytes::<H>::open(sink.stable.as_slice(),sink.identity);
    (reader,media,sink.stable.len() as u64)
}

/// Fold the very image returned by grouped publication, starting at physical
/// zero. The row certificate describes media and codec behavior; the returned
/// owner table is produced by the real intact journal fold.
pub(crate) fn recover_published_stable_journal<H,D,C>(
    sink:&StableJournal<ByteContainer>,
    published:&crate::hosted_acknowledged_root::owner_publication::PublishedOwnerJournal,
    scheme:crate::root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C,
    Ghost(rows):Ghost<Seq<crate::hosted_cold_journal::Row<u64>>>,
) -> (table:std::collections::BTreeMap<u64,(crate::RootState,u64)>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        D:Fn(&[u8])->Option<u64>+Copy,C:Fn(&u64)->Vec<u8>+Copy,
    requires published.durable@==frontier::JournalSink::durable(sink),
        crate::hosted_cold_journal::readable(rows,published.durable@,sink.stable.len() as u64,
            scheme,limit,hash,decode,recode),
        crate::hosted_cold_journal::consecutive(rows,rows.len()),
    ensures vstd::std_specs::btree::btree_map_inv(&table),
        table@==crate::hosted_cold_journal::prefix(rows,rows.len()),
{
    use crate::frame_repair::FrameReader;
    let mut reader=open_published_stable_journal(sink,published);
    assert forall|r:super::media::SequentialBytes,at:int,size:u64,error:()|
        r.image()==published.durable@ && 0<=at<=at+size<=sink.stable.len()
            implies !#[trigger] r.failed(at,size,error) by {}
    crate::hosted_cold_journal::recover_intact(&mut reader,sink.stable.len() as u64,
        scheme,limit,hash,decode,recode,Ghost(rows))
}

/// Reopen publisher-produced bytes through the live startup scanner used by
/// owner restart, including its real visitor and repair continuation.
pub(crate) fn recover_published_live_journal<HS,H,D,C>(
    sink:&StableJournal<ByteContainer>,
    published:&crate::hosted_acknowledged_root::owner_publication::PublishedOwnerJournal,
    scheme:crate::root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C,
    Ghost(rows):Ghost<Seq<crate::hosted_cold_journal::Row<u64>>>,
) -> (table:std::collections::BTreeMap<u64,(crate::RootState,u64)>)
    where HS:crate::frame_probe::HashState,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        D:Fn(&[u8])->Option<u64>+Copy,C:Fn(&u64)->Vec<u8>+Copy,
    requires published.durable@==frontier::JournalSink::durable(sink),
        crate::hosted_cold_journal::readable(rows,published.durable@,sink.stable.len() as u64,
            scheme,limit,hash,decode,recode),
        crate::hosted_cold_journal::consecutive(rows,rows.len()),
    ensures vstd::std_specs::btree::btree_map_inv(&table),
        table@==crate::hosted_cold_journal::prefix(rows,rows.len()),
{
    use crate::frame_repair::FrameReader;
    let mut reader=open_published_stable_journal(sink,published);
    let mut media=super::media::RepairBytes::<HS>::open(sink.stable.as_slice(),sink.identity);
    assert forall|r:super::media::SequentialBytes,at:int,size:u64,error:()|
        r.image()==published.durable@ && 0<=at<=at+size<=sink.stable.len()
            implies !#[trigger] r.failed(at,size,error) by {}
    crate::hosted_cold_journal::native_checkpoint::intact::recover_live_intact(
        &mut reader,&mut media,sink.stable.len() as u64,0,limit,scheme,decode,recode,hash,Ghost(rows))
}

/// Publish on an already readable journal, then cold-fold the actual resulting
/// stable bytes from zero. The old row trace is a media/codec certificate; the
/// new row and owner-table update follow from the native publisher receipt.
#[verifier::spinoff_prover]
pub(crate) fn publish_and_recover_owner<HS,H,D,C>(
    initial:&[u8],identity:u64,owner:u64,predecessor:crate::RootState,
    commit:crate::ObjectId,file:crate::ObjectId,name:&[u8],scheme:crate::root_wire::Scheme,
    limit:u64,hash:H,decode:D,recode:C,
    Ghost(rows):Ghost<Seq<crate::hosted_cold_journal::Row<u64>>>,
) -> (out:(std::collections::BTreeMap<u64,(crate::RootState,u64)>,
    crate::hosted_acknowledged_root::owner_publication::PublishedOwnerJournal))
    where HS:crate::frame_probe::HashState,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        D:Fn(&[u8])->Option<u64>+Copy,C:Fn(&u64)->Vec<u8>+Copy,
    requires predecessor.generation.value()<u64::MAX,name.len()<u64::MAX,
        name.len() as int+105<=limit,52+limit as int<=isize::MAX,
        initial.len() as int+52+limit<=u64::MAX,
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        vstd::pervasive::obeys_clone_eq::<u64>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((arena_frame::ROOT_MAGIC,n,b)),
        crate::hosted_cold_journal::readable(rows,initial@,initial.len() as u64,
            scheme,limit,hash,decode,recode),
        crate::hosted_cold_journal::consecutive(rows,rows.len()),
        crate::hosted_cold_journal::prefix(rows,rows.len()).get(owner) matches Some((root,_))
            && root==predecessor,
        forall|n:&[u8],p:Option<u64>| n@==name@ && #[trigger] decode.ensures((n,),p) ==> p==Some(owner),
        forall|v:Vec<u8>| #[trigger] recode.ensures((&owner,),v) ==> v@==name@,
    ensures vstd::std_specs::btree::btree_map_inv(&out.0),
        out.1.file==file,out.1.commit.outcome.binding().0.commit==commit,
        out.1.commit.outcome.binding().0.generation.value()==predecessor.generation.value()+1,
        out.1.commit.offset==initial.len(),
        out.1.durable@.len()<=u64::MAX,
        out.1.durable@.len()==out.1.commit.offset as int+52+out.1.commit.payload@.len(),
        out.1.commit.payload@==crate::journal_transition::wire(name@,scheme,Some(predecessor),out.1.commit.outcome.binding().0),
        out.1.commit.target@==(identity as int,Seq::<u8>::empty()),
        out.0@==crate::hosted_cold_journal::prefix(rows,rows.len()).insert(owner,
            (out.1.commit.outcome.binding().0,initial.len() as u64)),
{
    use crate::hosted_cold_journal as cold;
    let (sink,published)=publish_stable_owner(initial,identity,owner,predecessor,commit,file,name,scheme,limit,hash);
    let next=published.commit.outcome.root();
    let body=match crate::journal_transition::encode(name,scheme,Some(predecessor),next) {
        Some(body)=>body,None=>{assert(false);unreached()},
    };
    let ghost sum=choose|sum:[u8;32]| published.durable@==initial@
        +arena_frame::header_bytes(arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,
            published.commit.payload@.len() as u64,sum)+published.commit.payload@
        && arena_frame::hashed(hash,arena_frame::ROOT_MAGIC,published.commit.payload@,sum);
    cold::attest_append(Ghost(initial@),Ghost(published.durable@),scheme,hash,owner,name,
        Some(predecessor),next,body.as_slice(),Ghost(sum));
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(arena_frame::header_bytes(arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,
            body.len() as u64,sum).len()==52);
        assert(published.durable@.len()==initial.len()+52+body.len());
        cold::extend_readable(rows,initial@,published.durable@,scheme,limit,hash,decode,recode,
            owner,name@,Some(predecessor),next);
    }
    let ghost extended=choose|extended:Seq<cold::Row<u64>>| #[trigger] cold::readable(
        extended,published.durable@,published.durable@.len() as u64,scheme,limit,hash,decode,recode)
        && cold::consecutive(extended,extended.len())
        && cold::prefix(extended,extended.len())==cold::prefix(rows,rows.len()).insert(owner,
            (next,initial.len() as u64));
    let table=recover_published_live_journal::<HS,H,D,C>(&sink,&published,scheme,limit,hash,decode,recode,Ghost(extended));
    (table,published)
}

/// Construct the predecessor journal from empty media before exercising the
/// real grouped successor publisher and cold fold. Thus the earlier readable
/// trace required by that composition is inhabited by encoded native frames.
#[verifier::spinoff_prover]
pub(crate) fn initial_owner_publication_restart<HS,H,D,C>(
    identity:u64,owner:u64,predecessor:crate::RootState,
    commit:crate::ObjectId,file:crate::ObjectId,name:&[u8],scheme:crate::root_wire::Scheme,
    limit:u64,hash:H,decode:D,recode:C,
) -> (out:(std::collections::BTreeMap<u64,(crate::RootState,u64)>,
    crate::hosted_acknowledged_root::owner_publication::PublishedOwnerJournal))
    where HS:crate::frame_probe::HashState,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        D:Fn(&[u8])->Option<u64>+Copy,C:Fn(&u64)->Vec<u8>+Copy,
    requires predecessor.generation.value()==0,name.len()<u64::MAX,
        name.len() as int+105<=limit,52+limit as int<=isize::MAX,
        2*(52+limit as int)<=u64::MAX,
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        vstd::pervasive::obeys_clone_eq::<u64>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((arena_frame::ROOT_MAGIC,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@
            && #[trigger] hash.ensures((arena_frame::ROOT_MAGIC,n,a),d)
            && #[trigger] hash.ensures((arena_frame::ROOT_MAGIC,n,b),e) ==> d==e,
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|b:&[u8],p:Option<u64>| b@==name@ && #[trigger] decode.ensures((b,),p) ==> p==Some(owner),
        forall|p:&u64| #[trigger] recode.requires((p,)),
        forall|v:Vec<u8>| #[trigger] recode.ensures((&owner,),v) ==> v@==name@,
    ensures vstd::std_specs::btree::btree_map_inv(&out.0),
        out.1.file==file,out.1.commit.outcome.binding().0.commit==commit,
        out.1.commit.outcome.binding().0.generation.value()==1,
        out.1.durable@.len()<=u64::MAX,
        out.1.durable@.len()==out.1.commit.offset as int+52+out.1.commit.payload@.len(),
        out.1.commit.payload@==crate::journal_transition::wire(name@,scheme,Some(predecessor),out.1.commit.outcome.binding().0),
        out.1.commit.target@==(identity as int,Seq::<u8>::empty()),
        out.0@==Map::<u64,(crate::RootState,u64)>::empty().insert(owner,
            (out.1.commit.outcome.binding().0,out.1.commit.offset)),
{
    use frontier::JournalSink;
    use crate::hosted_cold_journal as cold;
    let mut sink=StableJournal::<ByteContainer>::open(&[],identity);
    let location=append_transition(&mut sink,name,scheme,None,predecessor,hash);
    let body=match crate::journal_transition::encode(name,scheme,None,predecessor) {
        Some(body)=>body,None=>{assert(false);unreached()},
    };
    cold::attest_append(Ghost(Seq::empty()),Ghost(sink.durable()),scheme,hash,owner,
        name,None,predecessor,body.as_slice(),Ghost(location.checksum));
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(arena_frame::header_bytes(arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,
            location.payload_len,location.checksum).len()==52);
        assert(scheme.algorithm@.len()==2 && scheme.construction@.len()==2);
        assert(predecessor.commit.digest().len()==32);
        assert(body.len()==name.len()+57);
        assert(sink.stable.len()==52+body.len());
        cold::empty_readable::<u64,H,D,C>(scheme,limit,hash,decode,recode);
        cold::extend_readable(Seq::empty(),Seq::empty(),sink.durable(),scheme,limit,hash,
            decode,recode,owner,name@,None,predecessor);
    }
    let ghost rows=choose|rows:Seq<cold::Row<u64>>| #[trigger] cold::readable(rows,sink.durable(),
        sink.stable.len() as u64,scheme,limit,hash,decode,recode)
        && cold::consecutive(rows,rows.len())
        && cold::prefix(rows,rows.len())==Map::<u64,(crate::RootState,u64)>::empty().insert(owner,(predecessor,0u64));
    publish_and_recover_owner::<HS,H,D,C>(sink.stable.as_slice(),identity,owner,predecessor,commit,file,name,
        scheme,limit,hash,decode,recode,Ghost(rows))
}

/// A canonical append on this supported byte sink really reaches its stable
/// image. The frame and location come from the production append primitive.
pub(crate) fn append_stable_frame<H>(payload:&[u8],identity:u64,magic:[u8;8],hash:H)
    -> (out:(StableJournal<ByteContainer>,crate::ArenaLocation))
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires payload.len()<=u64::MAX,
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((magic,n,b)),
    ensures out.1.offset==0,out.1.payload_len==payload.len(),
        out.0.stable@==frontier::JournalSink::durable(&out.0),
        frontier::JournalSink::durable(&out.0).len()==52+payload.len(),
        frontier::JournalSink::durable(&out.0)==arena_frame::header_bytes(
            magic,arena_frame::FRAME_VERSION,payload.len() as u64,out.1.checksum)+payload@,
        arena_frame::hashed(hash,magic,payload@,out.1.checksum),
{
    use frontier::JournalSink;
    let mut sink=StableJournal::<ByteContainer>::open(&[],identity);
    let location=match arena_frame::append_one(&mut sink,magic,arena_frame::FRAME_VERSION,payload,hash) {
        Ok(location)=>location,Err(_)=>{assert(false);unreached()},
    };
    let _flush=sink.flush_batch();
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(arena_frame::header_bytes(magic,arena_frame::FRAME_VERSION,
            payload.len() as u64,location.checksum).len()==52);
    }
    assert(arena_frame::hashed(hash,magic,payload@,location.checksum));
    (sink,location)
}

/// The supported native-file witness can encode, stably append and cold-read
/// a canonical frame. Both writer and reader use production frame primitives.
pub(crate) fn stable_frame_restart<H>(payload:&[u8],identity:u64,magic:[u8;8],limit:u64,hash:H)
    -> (out:crate::frame_repair::ScannedFrame)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires payload.len()<=limit,payload.len() as int+52<=isize::MAX,
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((magic,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@
            && #[trigger] hash.ensures((magic,n,a),d) && #[trigger] hash.ensures((magic,n,b),e) ==> d==e,
    ensures out.body@==payload@,out.end==52+payload.len(),
{
    use frontier::JournalSink;
    use crate::frame_repair::FrameReader;
    let (sink,location)=append_stable_frame(payload,identity,magic,hash);
    let mut reader=super::media::SequentialBytes::open(sink.stable.as_slice(),identity);
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(arena_frame::header_bytes(magic,arena_frame::FRAME_VERSION,
            location.payload_len,location.checksum).len()==52);
        assert(sink.durable().len()==52+payload.len());
        assert(sink.durable().subrange(0,52+location.payload_len as int) =~= sink.durable());
    }
    let result=crate::hosted_acknowledged_root::scan_written(&mut reader,0,
        sink.stable.len() as u64,limit,magic,hash,Ghost(location),Ghost(payload@));
    match result {
        Ok(frame)=>frame,
        Err(crate::frame_repair::FrameError::Io(_))=>{
            assert(!reader.failed(0,52,()));
            assert forall|r:super::media::SequentialBytes| r.image()==sink.durable() && r.position()==52
                implies !#[trigger] r.failed(52,location.payload_len,()) by {}
            assert(false);unreached()
        },
        Err(_)=>{assert(false);unreached()},
    }
}

/// A first owner transition really reaches the recovered table. The row
/// certificate is derived from the written frame, never supplied as a table.
#[verifier::spinoff_prover]
pub(crate) fn first_owner_restart<P:Ord,H,D,C>(
    name:&[u8],owner:P,replacement:crate::RootState,identity:u64,
    scheme:crate::root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C,
) -> (table:std::collections::BTreeMap<P,(crate::RootState,u64)>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,
    requires name.len()<u64::MAX,replacement.generation.value()==0,
        crate::journal_transition::wire(name@,scheme,None,replacement).len()<=limit,
        crate::journal_transition::wire(name@,scheme,None,replacement).len()+52<=isize::MAX,
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((arena_frame::ROOT_MAGIC,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@
            && #[trigger] hash.ensures((arena_frame::ROOT_MAGIC,n,a),d)
            && #[trigger] hash.ensures((arena_frame::ROOT_MAGIC,n,b),e) ==> d==e,
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|b:&[u8],p:Option<P>| b@==name@ && #[trigger] decode.ensures((b,),p) ==> p==Some(owner),
        forall|p:&P| #[trigger] recode.requires((p,)),
        forall|v:Vec<u8>| #[trigger] recode.ensures((&owner,),v) ==> v@==name@,
    ensures vstd::std_specs::btree::btree_map_inv(&table),
        table@==Map::<P,(crate::RootState,u64)>::empty().insert(owner,(replacement,0u64)),
{
    use frontier::JournalSink;
    use crate::hosted_cold_journal as cold;
    let body=match crate::journal_transition::encode(name,scheme,None,replacement) {
        Some(body)=>body,None=>{assert(false);unreached()},
    };
    let (sink,location)=append_stable_frame(body.as_slice(),identity,arena_frame::ROOT_MAGIC,hash);
    cold::attest_append(Ghost(Seq::empty()),Ghost(sink.durable()),scheme,hash,owner,name,
        None,replacement,body.as_slice(),Ghost(location.checksum));
    proof {
        assert(sink.durable().len()==52+body.len());
        assert(sink.durable().len()<=u64::MAX);
        cold::empty_readable::<P,H,D,C>(scheme,limit,hash,decode,recode);
        cold::extend_readable(Seq::empty(),Seq::empty(),sink.durable(),scheme,limit,hash,
            decode,recode,owner,name@,None,replacement);
    }
    let ghost rows=choose|rows:Seq<cold::Row<P>>| #[trigger] cold::readable(rows,sink.durable(),
        sink.durable().len() as u64,scheme,limit,hash,decode,recode)
        && cold::consecutive(rows,rows.len())
        && cold::prefix(rows,rows.len())==Map::<P,(crate::RootState,u64)>::empty().insert(owner,(replacement,0u64));
    super::media::recover_intact_rows(sink.stable.as_slice(),identity,scheme,limit,hash,decode,recode,Ghost(rows))
}

/// Append a further owner transition to a byte journal and preserve the prior
/// durable prefix. This is the executable step used for the system/principal
/// restart witness, rather than choosing a final journal image in advance.
pub(crate) fn append_transition<H>(
    sink:&mut StableJournal<ByteContainer>,name:&[u8],scheme:crate::root_wire::Scheme,
    expected:Option<crate::RootState>,replacement:crate::RootState,hash:H,
) -> (location:crate::ArenaLocation)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires name.len()<u64::MAX,
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((arena_frame::ROOT_MAGIC,n,b)),
    ensures location.offset==old(sink).bytes.len(),
        location.payload_len==crate::journal_transition::wire(name@,scheme,expected,replacement).len(),
        final(sink).stable@==final(sink).bytes@,
        frontier::JournalSink::durable(final(sink))==final(sink).stable@,
        final(sink).stable@==old(sink).bytes@+arena_frame::header_bytes(arena_frame::ROOT_MAGIC,
            arena_frame::FRAME_VERSION,location.payload_len,location.checksum)
            +crate::journal_transition::wire(name@,scheme,expected,replacement),
        arena_frame::hashed(hash,arena_frame::ROOT_MAGIC,
            crate::journal_transition::wire(name@,scheme,expected,replacement),location.checksum),
        final(sink).identity==old(sink).identity,
{
    use frontier::JournalSink;
    let body=match crate::journal_transition::encode(name,scheme,expected,replacement) {
        Some(body)=>body,None=>{assert(false);unreached()},
    };
    let location=match arena_frame::append_one(sink,arena_frame::ROOT_MAGIC,
        arena_frame::FRAME_VERSION,body.as_slice(),hash) {
        Ok(location)=>location,Err(_)=>{assert(false);unreached()},
    };
    let _flush=sink.flush_batch();
    assert(arena_frame::hashed(hash,arena_frame::ROOT_MAGIC,body@,location.checksum));
    location
}

/// An intact two-owner journal preserves the system row when the principal
/// transition is appended. Both rows are constructed from actual encodings.
#[verifier::spinoff_prover]
pub(crate) fn two_owner_restart<H,D,C>(
    names:(&[u8],&[u8]),owners:(u64,u64),roots:(crate::RootState,crate::RootState),
    identity:u64,scheme:crate::root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C,
) -> (table:std::collections::BTreeMap<u64,(crate::RootState,u64)>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        D:Fn(&[u8])->Option<u64>+Copy,C:Fn(&u64)->Vec<u8>+Copy,
    requires owners.0!=owners.1,names.0.len()<u64::MAX,names.1.len()<u64::MAX,
        roots.0.generation.value()==0,roots.1.generation.value()==0,
        crate::journal_transition::wire(names.0@,scheme,None,roots.0).len()<=limit,
        crate::journal_transition::wire(names.1@,scheme,None,roots.1).len()<=limit,
        crate::journal_transition::wire(names.0@,scheme,None,roots.0).len()
            +crate::journal_transition::wire(names.1@,scheme,None,roots.1).len()+104<=isize::MAX,
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((arena_frame::ROOT_MAGIC,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@
            && #[trigger] hash.ensures((arena_frame::ROOT_MAGIC,n,a),d)
            && #[trigger] hash.ensures((arena_frame::ROOT_MAGIC,n,b),e) ==> d==e,
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|b:&[u8],p:Option<u64>| b@==names.0@ && #[trigger] decode.ensures((b,),p) ==> p==Some(owners.0),
        forall|b:&[u8],p:Option<u64>| b@==names.1@ && #[trigger] decode.ensures((b,),p) ==> p==Some(owners.1),
        forall|p:&u64| #[trigger] recode.requires((p,)),
        forall|v:Vec<u8>| #[trigger] recode.ensures((&owners.0,),v) ==> v@==names.0@,
        forall|v:Vec<u8>| #[trigger] recode.ensures((&owners.1,),v) ==> v@==names.1@,
    ensures vstd::std_specs::btree::btree_map_inv(&table),
        table@.get(owners.0)==Some((roots.0,0u64)),
        table@.get(owners.1)==Some((roots.1,
            (52+crate::journal_transition::wire(names.0@,scheme,None,roots.0).len()) as u64)),
{
    use frontier::JournalSink;
    use crate::hosted_cold_journal as cold;
    let mut sink=StableJournal::<ByteContainer>::open(&[],identity);
    let first=append_transition(&mut sink,names.0,scheme,None,roots.0,hash);
    let ghost first_image=sink.durable();
    let first_body=match crate::journal_transition::encode(names.0,scheme,None,roots.0) {
        Some(body)=>body,None=>{assert(false);unreached()},
    };
    cold::attest_append(Ghost(Seq::empty()),Ghost(first_image),scheme,hash,owners.0,
        names.0,None,roots.0,first_body.as_slice(),Ghost(first.checksum));
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(arena_frame::header_bytes(arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,
            first.payload_len,first.checksum).len()==52);
        assert(first_image.len()==52+first_body.len());
        cold::empty_readable::<u64,H,D,C>(scheme,limit,hash,decode,recode);
        cold::extend_readable(Seq::empty(),Seq::empty(),first_image,scheme,limit,hash,
            decode,recode,owners.0,names.0@,None,roots.0);
    }
    let ghost first_rows=choose|rows:Seq<cold::Row<u64>>| #[trigger] cold::readable(rows,first_image,
        first_image.len() as u64,scheme,limit,hash,decode,recode)
        && cold::consecutive(rows,rows.len())
        && cold::prefix(rows,rows.len())==Map::<u64,(crate::RootState,u64)>::empty().insert(owners.0,(roots.0,0u64));
    let second=append_transition(&mut sink,names.1,scheme,None,roots.1,hash);
    let second_body=match crate::journal_transition::encode(names.1,scheme,None,roots.1) {
        Some(body)=>body,None=>{assert(false);unreached()},
    };
    cold::attest_append(Ghost(first_image),Ghost(sink.durable()),scheme,hash,owners.1,
        names.1,None,roots.1,second_body.as_slice(),Ghost(second.checksum));
    proof {
        assert(arena_frame::header_bytes(arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,
            second.payload_len,second.checksum).len()==52);
        assert(sink.durable().len()==first_image.len()+52+second_body.len());
        cold::extend_readable(first_rows,first_image,sink.durable(),scheme,limit,hash,
            decode,recode,owners.1,names.1@,None,roots.1);
    }
    let ghost expected=Map::<u64,(crate::RootState,u64)>::empty().insert(owners.0,(roots.0,0u64))
        .insert(owners.1,(roots.1,first_image.len() as u64));
    let ghost rows=choose|rows:Seq<cold::Row<u64>>| #[trigger] cold::readable(rows,sink.durable(),
        sink.durable().len() as u64,scheme,limit,hash,decode,recode)
        && cold::consecutive(rows,rows.len()) && cold::prefix(rows,rows.len())==expected;
    super::media::recover_intact_rows(sink.stable.as_slice(),identity,scheme,limit,hash,decode,recode,Ghost(rows))
}

}
