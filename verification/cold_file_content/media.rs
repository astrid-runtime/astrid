//! Executable stable byte image for supported persistence witnesses.
use vstd::prelude::*;
use crate::positional_read::Media;
use crate::frame_repair::FrameReader;

verus! {
/// This is a proof witness for the explicit stable-media contract, not a model
/// of host flush reliability. Its owned bytes are exactly what persistence took.
pub(crate) struct StableBytes {
    pub(crate) bytes:Vec<u8>,
    pub(crate) identity:u64,
}

impl StableBytes {
    pub(crate) fn persist(bytes:&[u8],identity:u64) -> (out:Self)
        ensures out.image()==bytes@,out.target()==(identity as int,Seq::<u8>::empty()),
    {
        let mut saved=Vec::new();saved.extend_from_slice(bytes);
        Self {bytes:saved,identity}
    }
}

impl Media for StableBytes {
    type Error=();
    open spec fn image(&self) -> Seq<u8> {self.bytes@}
    open spec fn target(&self) -> (int,Seq<u8>) {(self.identity as int,Seq::empty())}
    open spec fn io_error(&self,_offset:u64,_error:()) -> bool {false}

    fn read_at(&self,offset:u64,buffer:&mut [u8]) -> (out:Result<usize,()>)
        ensures out.is_ok(),final(buffer).len()==old(buffer).len(),
            out matches Ok(n) ==> n<=old(buffer).len()
                && (n==0)==(old(buffer).len()==0 || offset>=self.image().len())
                && (n>0 ==> offset as int+n<=self.image().len()
                    && final(buffer)@.take(n as int)==self.image().subrange(offset as int,offset as int+n)),
    {
        if offset>=self.bytes.len() as u64 || buffer.len()==0 {return Ok(0);}
        let start=offset as usize;
        let count=buffer.len().min(self.bytes.len()-start);
        buffer[..count].copy_from_slice(&self.bytes[start..start+count]);
        Ok(count)
    }
}
/// A cold journal reader starts at zero and reads the persisted byte image.
pub(crate) struct SequentialBytes {
    pub(crate) bytes:Vec<u8>,pub(crate) identity:u64,pub(crate) cursor:usize,
}
impl SequentialBytes {
    pub(crate) fn open(bytes:&[u8],identity:u64) -> (out:Self)
        ensures crate::frame_repair::FrameReader::image(&out)==bytes@,
            crate::frame_repair::FrameReader::position(&out)==0,
            crate::frame_repair::FrameReader::target(&out)==(identity as int,Seq::<u8>::empty()),
    {
        let mut saved=Vec::new();saved.extend_from_slice(bytes);
        Self {bytes:saved,identity,cursor:0}
    }
}
impl crate::frame_repair::FrameReader for SequentialBytes {
    type Error=();
    open spec fn image(&self) -> Seq<u8> {self.bytes@}
    open spec fn position(&self) -> int {self.cursor as int}
    open spec fn target(&self) -> (int,Seq<u8>) {(self.identity as int,Seq::empty())}
    open spec fn failed(&self,at:int,size:u64,_error:()) -> bool {
        at<0 || at+size>self.bytes.len() || at+size>usize::MAX
    }
    fn header(&mut self) -> (out:Result<[u8;52],()>) {
        let end=match self.cursor.checked_add(52) {Some(end)=>end,None=>return Err(())};
        if end>self.bytes.len() {return Err(());}
        let mut bytes=[0u8;52];
        bytes.copy_from_slice(&self.bytes[self.cursor..end]);
        self.cursor=end;
        Ok(bytes)
    }
    fn payload(&mut self,size:u64) -> (out:Result<Vec<u8>,()>) {
        let count=match usize::try_from(size) {Ok(count)=>count,Err(_)=>return Err(())};
        let end=match self.cursor.checked_add(count) {Some(end)=>end,None=>return Err(())};
        if end>self.bytes.len() {return Err(());}
        let mut bytes=Vec::new();bytes.extend_from_slice(&self.bytes[self.cursor..end]);
        self.cursor=end;
        Ok(bytes)
    }
}

/// Stable repair medium for an intact supported journal. Hash initialization
/// may refuse probing; intact journals never enter the damaged-suffix probe.
pub(crate) struct RepairBytes<H:crate::frame_probe::HashState> {
    pub(crate) bytes:Vec<u8>,pub(crate) stable:Vec<u8>,pub(crate) identity:u64,pub(crate) cursor:usize,
    pub(crate) events:Ghost<Seq<crate::frame_repair::Event>>,
    pub(crate) marker:std::marker::PhantomData<H>,
}
impl<H:crate::frame_probe::HashState> RepairBytes<H> {
    pub(crate) fn open(bytes:&[u8],identity:u64) -> (out:Self)
        ensures crate::frame_probe::Media::bytes(&out)==bytes@,
            crate::frame_probe::Media::durable(&out)==bytes@,
            crate::frame_probe::Media::target(&out)==(identity as int,Seq::<u8>::empty()),
            crate::frame_probe::Media::syncs_file(&out),
    {
        let mut saved=Vec::new();saved.extend_from_slice(bytes);
        let mut stable=Vec::new();stable.extend_from_slice(bytes);
        Self {bytes:saved,stable,identity,cursor:0,events:Ghost(Seq::empty()),marker:std::marker::PhantomData}
    }
}
impl<H:crate::frame_probe::HashState> crate::frame_probe::Media for RepairBytes<H> {
    type Error=();
    type Hasher=H;
    open spec fn target(&self) -> (int,Seq<u8>) {(self.identity as int,Seq::empty())}
    open spec fn bytes(&self) -> Seq<u8> {self.bytes@}
    open spec fn calls(&self) -> Seq<crate::frame_repair::Event> {self.events@}
    open spec fn durable(&self) -> Seq<u8> {self.stable@}
    open spec fn syncs_file(&self) -> bool {true}
    open spec fn cursor(&self) -> int {self.cursor as int}
    fn prepare_hash(_magic:[u8;8],_length:u64) -> Result<(H,Vec<u8>),()> {Err(())}
    fn read_window(&mut self,at:u64,buf:&mut [u8]) -> Result<(),()>
    {
        let start=match usize::try_from(at) {Ok(start)=>start,Err(_)=>return Err(())};
        let end=match start.checked_add(buf.len()) {Some(end)=>end,None=>return Err(())};
        if end>self.bytes.len() {return Err(());}
        buf.copy_from_slice(&self.bytes[start..end]);
        Ok(())
    }
    fn header(&mut self,at:u64) -> Result<[u8;52],()>
    {
        let start=match usize::try_from(at) {Ok(start)=>start,Err(_)=>return Err(())};
        let end=match start.checked_add(52) {Some(end)=>end,None=>return Err(())};
        if end>self.bytes.len() {return Err(());}
        let mut header=[0u8;52];
        header.copy_from_slice(&self.bytes[start..end]);
        self.cursor=end;
        Ok(header)
    }
    fn read_chunk(&mut self,buf:&mut [u8]) -> Result<(),()>
    {
        let end=match self.cursor.checked_add(buf.len()) {Some(end)=>end,None=>return Err(())};
        if end>self.bytes.len() {return Err(());}
        buf.copy_from_slice(&self.bytes[self.cursor..end]);
        self.cursor=end;
        Ok(())
    }
}
impl<H:crate::frame_probe::HashState> crate::frame_repair::Medium for RepairBytes<H> {
    fn begin_probe(&mut self,offset:u64) -> Result<Vec<u8>,()> {
        proof {self.events=Ghost(self.events@.push(crate::frame_repair::Event::Probe(offset)));}
        Err(())
    }
    fn resize(&mut self,offset:u64) -> Result<(),()> {
        proof {self.events=Ghost(self.events@.push(crate::frame_repair::Event::Resize(offset)));}
        if offset<=self.bytes.len() as u64 {self.bytes.truncate(offset as usize);}
        Ok(())
    }
    fn flush(&mut self) -> Result<(),()> {
        proof {self.events=Ghost(self.events@.push(crate::frame_repair::Event::Flush));}
        let mut stable=Vec::new();stable.extend_from_slice(self.bytes.as_slice());
        self.stable=stable;
        Ok(())
    }
}

/// The stable-media witness actually fills a cold positional buffer. Errors
/// are excluded from the concrete image, rather than postulating a good read.
pub(crate) fn persisted_readback(bytes:&[u8],identity:u64) -> (out:Vec<u8>)
    ensures out@==bytes@,
{
    let media=StableBytes::persist(bytes,identity);
    let mut output=Vec::new();output.resize(bytes.len(),0u8);
    let result=crate::positional_read::exact(&media,0,output.as_mut_slice());
    proof {
        match result {
            Ok(())=>{},
            Err(crate::positional_read::Error::Io(error))=>{
                let at=choose|at:u64| 0<=at<bytes.len() && #[trigger] media.io_error(at,error);
                assert(!media.io_error(at,error));
                assert(false);
            },
            _=>{assert(false);},
        }
        assert(output@==bytes@);
    }
    output
}

/// Prepared bytes reach the same shared span reader used by native batches.
/// This constructs an inhabited resource and derives successful media delivery;
/// it does not supply a successful-read callback or decoded record.
pub(crate) fn prepared_span_readback(bytes:&[u8],identity:u64) -> (out:Vec<u8>)
    ensures out@==bytes@,
{
    let media=StableBytes::persist(bytes,identity);
    let mut scratch=Vec::new();scratch.resize(bytes.len(),0u8);
    let consume=|data:&[u8],base:u64| -> (out:Result<Vec<u8>,()>)
        requires base==0,crate::positional_read::interval(&media,0,bytes.len() as u64,data),
        ensures out matches Ok(v) && v@==bytes@,
    {
        assert(data.len()==bytes.len());
        if bytes.len()>0 {
            assert(data@==media.image().subrange(0,bytes.len() as int));
            assert(media.image().subrange(0,bytes.len() as int) =~= bytes@);
        } else {assert(data@ =~= bytes@);}
        let mut copied=Vec::new();copied.extend_from_slice(data);
        assert(copied@ =~= bytes@);
        Ok(copied)
    };
    let result=crate::positional_read::with_span_using(&media,0,bytes.len() as u64,&mut scratch,consume);
    match result {
        Ok(out)=>out,
        Err(error)=>{
            proof {
                match error {
                    crate::positional_read::SpanError::Read(crate::positional_read::Error::Io(e))=>{
                        let at=choose|at:u64| 0<=at<bytes.len() && #[trigger] media.io_error(at,e);
                        assert(!media.io_error(at,e));
                    },
                    crate::positional_read::SpanError::Consumer(e)=>{
                        let (data,base)=choose|data:&[u8],base:u64|
                            crate::positional_read::interval(&media,0,bytes.len() as u64,data)
                            && base==0 && #[trigger] consume.ensures((data,base),Err(e));
                        assert(false);
                    },
                    _=>{},
                }
                assert(false);
            }
            vstd::pervasive::unreached()
        },
    }
}

/// A frame emitted by the production encoder can be read from zero on the
/// executable stable image. This witnesses cold frame success without assuming
/// the scanner's return value or recovered content equality.
pub(crate) fn encoded_frame_readback<H>(
    payload:Vec<u8>,identity:u64,magic:[u8;8],limit:u64,hash:H,
) -> (out:crate::frame_repair::ScannedFrame)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires payload.len()<=limit,payload.len() as int+52<=isize::MAX,
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((magic,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@
            && #[trigger] hash.ensures((magic,n,a),d) && #[trigger] hash.ensures((magic,n,b),e) ==> d==e,
    ensures out.body@==payload@,out.end==52+payload.len(),
{
    let mut encoded=Vec::new();
    let location=match crate::arena_frame::extend_batch(&mut encoded,0,magic,
        crate::arena_frame::FRAME_VERSION,payload.as_slice(),hash) {
        Some(location)=>location,None=>{assert(false);unreached()},
    };
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(crate::arena_frame::header_bytes(magic,crate::arena_frame::FRAME_VERSION,
            location.payload_len,location.checksum).len()==52);
        assert(encoded.len()==52+payload.len());
        assert(encoded@==crate::arena_frame::header_bytes(magic,crate::arena_frame::FRAME_VERSION,
            location.payload_len,location.checksum)+payload@);
        assert(encoded@.subrange(0,52+location.payload_len as int) =~= encoded@);
        assert(crate::arena_frame::hashed(hash,magic,payload@,location.checksum));
    }
    let mut reader=SequentialBytes::open(encoded.as_slice(),identity);
    let result=crate::hosted_acknowledged_root::scan_written(&mut reader,0,
        encoded.len() as u64,limit,magic,hash,Ghost(location),Ghost(payload@));
    match result {
        Ok(frame)=>frame,
        Err(crate::frame_repair::FrameError::Io(_))=>{
            assert(!reader.failed(0,52,()));
            assert forall|r:SequentialBytes| r.image()==encoded@ && r.position()==52
                implies !#[trigger] r.failed(52,location.payload_len,()) by {}
            assert(false);unreached()
        },
        Err(_)=>{assert(false);unreached()},
    }
}

/// The persistence callback required by the restart consumer is satisfiable
/// for every encoded slice and returns a new media object each time.
pub(crate) fn persist_encoded(bytes:&[u8],identity:u64) -> (out:Result<StableBytes,u8>)
    ensures out matches Ok(media) && media.image()==bytes@
        && media.target()==(identity as int,Seq::<u8>::empty()),
{
    Ok(StableBytes::persist(bytes,identity))
}

/// Cold frame reading feeds the actual root-journal decoder, preserving the
/// owner name, expected root and replacement root written by production.
pub(crate) fn journal_transition_readback<H>(
    name:&[u8],scheme:crate::root_wire::Scheme,expected:Option<crate::RootState>,
    replacement:crate::RootState,identity:u64,limit:u64,hash:H,
) -> (out:crate::journal_transition::Record)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires name.len()<u64::MAX,
        crate::journal_transition::wire(name@,scheme,expected,replacement).len()<=limit,
        crate::journal_transition::wire(name@,scheme,expected,replacement).len()+52<=isize::MAX,
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ROOT_MAGIC,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@
            && #[trigger] hash.ensures((crate::arena_frame::ROOT_MAGIC,n,a),d)
            && #[trigger] hash.ensures((crate::arena_frame::ROOT_MAGIC,n,b),e) ==> d==e,
    ensures out.principal@==name@,out.expected==expected,out.replacement==replacement,
{
    let body=match crate::journal_transition::encode(name,scheme,expected,replacement) {
        Some(body)=>body,None=>{assert(false);unreached()},
    };
    let frame=encoded_frame_readback(body,identity,crate::arena_frame::ROOT_MAGIC,limit,hash);
    crate::hosted_acknowledged_root::parse_written(frame.body.as_slice(),name,scheme,expected,replacement)
}

/// Instantiate the intact journal fold with executable sequential reads. The
/// certificate concerns on-media rows and codec behavior, never a supplied
/// recovered table or a desired file-byte equality.
pub(crate) fn recover_intact_rows<P:Ord,H,D,C>(
    bytes:&[u8],identity:u64,scheme:crate::root_wire::Scheme,limit:u64,
    hash:H,decode:D,recode:C,Ghost(rows):Ghost<Seq<crate::hosted_cold_journal::Row<P>>>,
) -> (table:std::collections::BTreeMap<P,(crate::RootState,u64)>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,
    requires crate::hosted_cold_journal::readable(rows,bytes@,bytes.len() as u64,scheme,limit,hash,decode,recode),
        crate::hosted_cold_journal::consecutive(rows,rows.len()),
    ensures table@==crate::hosted_cold_journal::prefix(rows,rows.len()),
        vstd::std_specs::btree::btree_map_inv(&table),
{
    let mut reader=SequentialBytes::open(bytes,identity);
    assert forall|r:SequentialBytes,at:int,size:u64,e:()| r.image()==bytes@
        && 0<=at<=at+size<=bytes.len() implies !#[trigger] r.failed(at,size,e) by {}
    crate::hosted_cold_journal::recover_intact(&mut reader,bytes.len() as u64,
        scheme,limit,hash,decode,recode,Ghost(rows))
}

}
