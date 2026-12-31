//! Reconstruct root-journal transitions using only the physical reader and codec.
use crate::hosted_cold_snapshot as snapshot;
use crate::{ArenaLocation,RootState,arena_frame as frame,frame_repair as scan,journal_history as history,
    journal_transition as journal,root_wire};
use std::collections::BTreeMap;
use vstd::{prelude::*,laws_cmp::{obeys_cmp,obeys_cmp_concrete_eq},std_specs::btree::btree_map_inv};

verus! {
pub(crate) struct Row<P> {
    name:Seq<u8>,key:P,prior:Option<RootState>,root:RootState,
    prior_wire:Option<root_wire::Root>,root_wire:root_wire::Root,loc:ArenaLocation,
}

impl<P> Row<P> {
    pub(crate) closed spec fn binding(self) -> (P,Option<RootState>,RootState) {
        (self.key,self.prior,self.root)
    }

    pub(crate) closed spec fn publication_address(self) -> (Seq<u8>,u64) {
        (self.name,self.loc.offset)
    }

    pub(crate) closed spec fn publication_end(self) -> int {
        self.loc.offset as int+52+self.loc.payload_len
    }

    pub(crate) proof fn publication_end_follows_start(self)
        ensures self.publication_address().1<self.publication_end(),
    {}

    /// Canonical transition bytes selected by this physical row certificate.
    pub(crate) closed spec fn payload(self,scheme:root_wire::Scheme) -> Seq<u8> {
        journal::wire(self.name,scheme,self.prior,self.root)
    }
    pub(crate) closed spec fn frames<H:Fn([u8;8],u64,&[u8])->[u8;32]>(self,image:Seq<u8>,scheme:root_wire::Scheme,limit:u64,hash:H) -> bool {
        let raw=self.payload(scheme);let at=self.loc.offset as int;
        &&& self.name.len()<u64::MAX && history::represents(self.root_wire,self.root)
        &&& match (self.prior_wire,self.prior) {(None,None)=>true,(Some(w),Some(r))=>history::represents(w,r),_=>false}
        &&& self.loc.payload_len==raw.len() && raw.len()<=limit && at+52+raw.len()<=image.len()
        &&& image.subrange(at,at+52+raw.len())==frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,self.loc.payload_len,self.loc.checksum)+raw
        &&& frame::hashed(hash,frame::ROOT_MAGIC,raw,self.loc.checksum)
    }
    /// Retaining bytes through the frame end preserves the prepared row.
    pub(crate) proof fn frame_in_retained_prefix<H:Fn([u8;8],u64,&[u8])->[u8;32]>(
        self,written:Seq<u8>,end:u64,scheme:root_wire::Scheme,limit:u64,hash:H,
    )
        requires self.frames(written,scheme,limit,hash),
            self.publication_end()<=end<=written.len(),
        ensures self.frames(written.take(end as int),scheme,limit,hash),
    {
        let start=self.loc.offset as int;
        let finish=self.publication_end();
        assert(written.take(end as int).subrange(start,finish) =~= written.subrange(start,finish));
    }

    spec fn admitted(self,prior:Map<P,(RootState,u64)>) -> bool {
        let actual=if prior.contains_key(self.key) {Some(prior[self.key].0)} else {None};
        actual==self.prior && self.root.generation.value()==match actual {None=>0int,Some(r)=>r.generation.value() as int+1}
    }
}

pub(crate) open spec fn folded_journal<H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    image:Seq<u8>,base:int,rows:Seq<crate::arena_frame::ArenaLocation>,i:int,
    bytes:Seq<u8>,hash:H,magic:[u8;8],version:u16) -> bool {
    let loc=rows[i];
    let start=loc.offset as int;
    let end=start+crate::arena_frame::WIDTH+bytes.len();
    &&& start==if i==0 {base} else {rows[i-1].offset as int+crate::arena_frame::WIDTH+rows[i-1].payload_len}
    &&& end<=image.len() && loc.payload_len==bytes.len()
    &&& crate::arena_frame::hashed(hash,magic,bytes,loc.checksum)
    &&& image.subrange(start,end)==crate::arena_frame::header_bytes(magic,version,loc.payload_len,loc.checksum)+bytes
}

pub(crate) type Transition<P> = (P,Option<RootState>,RootState);

spec fn wire_root(root:RootState) -> root_wire::Root {
    let g=vstd::bytes::spec_u64_to_le_bytes(root.generation.value());
    root_wire::Root {generation:[g[0],g[1],g[2],g[3],g[4],g[5],g[6],g[7]],commit:root.commit.raw()}
}

proof fn represents_wire_root(root:RootState)
    ensures history::represents(wire_root(root),root),
{
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    assert(wire_root(root).generation@ =~= vstd::bytes::spec_u64_to_le_bytes(root.generation.value()));
}

pub(crate) closed spec fn checkpoint_rows<P>(transitions:Seq<Transition<P>>,names:spec_fn(P)->Seq<u8>,
    locations:Seq<ArenaLocation>) -> Seq<Row<P>> {
    Seq::new(transitions.len(),|i:int| {
        let (key,prior,root)=transitions[i];
        Row {key,name:names(key),prior,root,loc:locations[i],root_wire:wire_root(root),
            prior_wire:match prior {Some(r)=>Some(wire_root(r)),None=>None}}
    })
}

/// A packed row supplies the physical fields of its canonical journal frame.
proof fn certify_packed_transition<P,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    row:Row<P>,image:Seq<u8>,scheme:root_wire::Scheme,limit:u64,hash:H,
)
    requires row.name.len()<u64::MAX,
        row.prior_wire==match row.prior {Some(r)=>Some(wire_root(r)),None=>None},
        row.root_wire==wire_root(row.root),
        row.loc.payload_len==row.payload(scheme).len()<=limit,
        row.loc.offset as int+52+row.loc.payload_len<=image.len(),
        image.subrange(row.loc.offset as int,row.loc.offset as int+52+row.loc.payload_len)
            ==frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,row.loc.payload_len,row.loc.checksum)
                +row.payload(scheme),
        frame::hashed(hash,frame::ROOT_MAGIC,row.payload(scheme),row.loc.checksum),
    ensures row.frames(image,scheme,limit,hash),
{
    represents_wire_root(row.root);
    if let Some(prior)=row.prior {
        represents_wire_root(prior);
    }
}

/// Export canonical frame authentication from the row's concrete wire fields.
/// This connects the row certificate to the scanner used by live startup.
pub(crate) proof fn authenticated_row<P,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    row:Row<P>,image:Seq<u8>,scheme:root_wire::Scheme,limit:u64,hash:H,
)
    requires row.frames(image,scheme,limit,hash),
    ensures crate::frame_scan::authentic(image,row.publication_address().1,
        row.payload(scheme),frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
{
    let raw=row.payload(scheme);
    let bytes=choose|bytes:&[u8]| bytes@==raw
        && #[trigger] hash.ensures((frame::ROOT_MAGIC,raw.len() as u64,bytes),row.loc.checksum);
    assert(crate::frame_scan::authentic(image,row.loc.offset,raw,
        frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash));
}

/// The physical transition trace follows directly from readable row framing.
/// This exports scanner inputs, never a supplied scan result or owner table.
pub(crate) proof fn readable_scan_trace<P:Ord,H,D,C>(
    rows:Seq<Row<P>>,image:Seq<u8>,end:u64,scheme:root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C,
) -> (calls:Seq<crate::frame_scan::Call>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32],D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,
    requires readable(rows,image,end,scheme,limit,hash,decode,recode),
    ensures calls.len()==rows.len(),
        crate::frame_scan::traversed(calls,0,end as int,image,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash),
        forall|n:u64,a:&[u8],b:&[u8],x:[u8;32],y:[u8;32]| a@==b@
            && #[trigger] hash.ensures((frame::ROOT_MAGIC,n,a),x)
            && #[trigger] hash.ensures((frame::ROOT_MAGIC,n,b),y) ==> x==y,
        forall|i:int| 0<=i<rows.len() ==> (#[trigger] calls[i])==(rows[i].publication_address().1,rows[i].payload(scheme)),
        forall|i:int| 0<=i<rows.len() ==> (#[trigger] calls[i]).1.len()>=8
            && crate::journal_payload::tag(calls[i].1)==rows[i].publication_address().0.len()
            && crate::journal_payload::tag(calls[i].1)<u64::MAX,
{
    let calls=Seq::new(rows.len(),|i:int| (rows[i].loc.offset,rows[i].payload(scheme)));
    assert forall|i:int| 0<=i<rows.len() implies (#[trigger] calls[i]).0==
        crate::frame_scan::boundary(calls,i as nat,0)
        && crate::frame_scan::authentic(image,calls[i].0,calls[i].1,
            frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash) by {
        authenticated_row(rows[i],image,scheme,limit,hash);
        if i>0 {
            assert(rows[i].loc.offset==rows[i-1].publication_end());
        }
    }
    assert forall|i:int| 0<=i<rows.len() implies (#[trigger] calls[i]).1.len()>=8
        && crate::journal_payload::tag(calls[i].1)==rows[i].name.len()
        && crate::journal_payload::tag(calls[i].1)<u64::MAX by {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        let raw=rows[i].payload(scheme);
        assert(raw.take(8) =~= vstd::bytes::spec_u64_to_le_bytes(rows[i].name.len() as u64));
    }
    if rows.len()>0 {assert(rows.last().publication_end()==end);}
    assert(crate::frame_scan::traversed(calls,0,end as int,image,frame::ROOT_MAGIC,frame::FRAME_VERSION,limit,hash));
    calls
}

pub(crate) enum Failure<E> {Frame(scan::FrameError<E>),Transition(journal::Error)}

#[verifier::spinoff_prover]
fn replay<R:scan::FrameReader,P:Ord,H,D,C>(reader:&mut R,offset:u64,end:u64,history:&mut BTreeMap<P,(RootState,u64)>,
    scheme:root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C,Ghost(row):Ghost<Row<P>>) -> (out:Result<u64,Failure<R::Error>>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,
    requires row.frames(old(reader).image(),scheme,limit,hash),old(reader).position()==offset==row.loc.offset,
        end==old(reader).image().len(),btree_map_inv(old(history)),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,b)),
        forall|a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@ &&
            #[trigger] hash.ensures((frame::ROOT_MAGIC,row.loc.payload_len,a),d) &&
            #[trigger] hash.ensures((frame::ROOT_MAGIC,row.loc.payload_len,b),e) ==> d==e,
        forall|n:&[u8]| n@==row.name ==> #[trigger] decode.requires((n,)),
        forall|n:&[u8],p:Option<P>| n@==row.name && #[trigger] decode.ensures((n,),p) ==> p==Some(row.key),
        recode.requires((&row.key,)),forall|v:Vec<u8>| #[trigger] recode.ensures((&row.key,),v) ==> v@==row.name,
    ensures btree_map_inv(final(history)),final(reader).image()==old(reader).image(),final(reader).target()==old(reader).target(),
        match out {
            Ok(next)=>row.admitted(old(history)@) && next==offset as int+52+row.loc.payload_len &&
                final(reader).position()==next && final(history)@==old(history)@.insert(row.key,(row.root,offset)),
            Err(Failure::Frame(scan::FrameError::Io(e)))=>final(history)@==old(history)@ && (
                old(reader).failed(offset as int,52,e) || exists|r:R| r.image()==old(reader).image() && r.target()==old(reader).target() &&
                    r.position()==offset as int+52 && #[trigger] r.failed(offset as int+52,row.loc.payload_len,e)),
            Err(Failure::Transition(journal::Error::History(_)))=>!row.admitted(old(history)@) && final(history)@==old(history)@,
            _=>false,
        },
{
    let f=match crate::hosted_acknowledged_root::scan_written(reader,offset,end,limit,frame::ROOT_MAGIC,hash,Ghost(row.loc),Ghost(row.payload(scheme))) {
        Ok(f)=>f,Err(e)=>return Err(Failure::Frame(e)),
    };
    let r=crate::hosted_acknowledged_root::parse_transition(&f.body,scheme,Ghost(row.name),Ghost(row.prior_wire),Ghost(row.root_wire));
    proof {
        history::unique(row.root_wire,row.root,r.replacement);
        if let Some(w)=row.prior_wire {history::unique(w,row.prior.unwrap(),r.expected.unwrap());}
    }
    match r.replay(history,scheme,offset,&f.body,decode,recode) {
        Ok(())=>Ok(f.end),Err(e)=>Err(Failure::Transition(e)),
    }
}

pub(crate) closed spec fn boundary<P>(start:u64,rows:Seq<Row<P>>,n:nat) -> int {
    if n==0 {start as int} else {let loc=rows[n-1].loc;loc.offset as int+52+loc.payload_len}
}

spec fn extent<P>(rows:Seq<Row<P>>,n:nat) -> int {
    boundary(0,rows,n)
}

pub(crate) closed spec fn applied<P>(base:Map<P,(RootState,u64)>,rows:Seq<Row<P>>,n:nat) -> Map<P,(RootState,u64)>
    decreases n,
{
    if n==0 {base} else {let r=rows[n-1];applied(base,rows,(n-1) as nat).insert(r.key,(r.root,r.loc.offset))}
}

pub(crate) closed spec fn prefix<P>(rows:Seq<Row<P>>,n:nat) -> Map<P,(RootState,u64)> {
    applied(Map::empty(),rows,n)
}

/// The last physical row supplies its owner's final folded root and offset.
pub(crate) proof fn prefix_last_publication<P>(rows:Seq<Row<P>>)
    requires rows.len()>0,
    ensures prefix(rows,rows.len()).get(rows.last().binding().0)==Some((rows.last().binding().2,rows.last().publication_address().1)),
{
    reveal(prefix);reveal(applied);
    reveal(Row::binding);reveal(Row::publication_address);
    assert(rows[rows.len()-1]==rows.last());
}

pub(crate) closed spec fn accepted<P>(base:Map<P,(RootState,u64)>,rows:Seq<Row<P>>,n:nat) -> bool {
    forall|i:int| 0<=i<n ==> (#[trigger] rows[i]).admitted(applied(base,rows,i as nat))
}

pub(crate) closed spec fn consecutive<P>(rows:Seq<Row<P>>,n:nat) -> bool {
    accepted(Map::empty(),rows,n)
}

pub(crate) proof fn applied_owner_step<P>(
    base:Map<P,(RootState,u64)>,rows:Seq<Row<P>>,i:nat,owner:P,
)
    requires i<rows.len(),accepted(base,rows,rows.len()),applied(base,rows,i).contains_key(owner),
    ensures applied(base,rows,i+1).contains_key(owner),
        rows[i as int].binding().0!=owner ==> applied(base,rows,i+1)[owner]==applied(base,rows,i)[owner],
        rows[i as int].binding().0==owner ==> applied(base,rows,i+1)[owner].0.generation.value() as int
            ==applied(base,rows,i)[owner].0.generation.value() as int+1,
        rows[i as int].binding().0==owner ==> rows[i as int].binding().1==Some(applied(base,rows,i)[owner].0)
            && applied(base,rows,i+1)[owner].0==rows[i as int].binding().2,
{
    let row=rows[i as int];
    assert(row.admitted(applied(base,rows,i)));
    assert(applied(base,rows,i+1)==applied(base,rows,i).insert(row.key,(row.root,row.loc.offset)));
}

pub(crate) proof fn applied_zero<P>(base:Map<P,(RootState,u64)>,rows:Seq<Row<P>>)
    ensures applied(base,rows,0)==base,
{}

spec fn refused_at<R:scan::FrameReader,P>(image:Seq<u8>,target:(int,Seq<u8>),r:Row<P>,prior:Map<P,(RootState,u64)>,f:Failure<R::Error>) -> bool {
    let at=r.loc.offset as int;
    match f {
        Failure::Transition(journal::Error::History(_))=>!r.admitted(prior),
        Failure::Frame(scan::FrameError::Io(e))=>
            (exists|c:R| c.image()==image && c.target()==target && c.position()==at && #[trigger] c.failed(at,52,e)) ||
            (exists|c:R| c.image()==image && c.target()==target && c.position()==at+52 && #[trigger] c.failed(at+52,r.loc.payload_len,e)),
        _=>false,
    }
}

pub(crate) closed spec fn describes_suffix<P,H:Fn([u8;8],u64,&[u8])->[u8;32]>(start:u64,rows:Seq<Row<P>>,image:Seq<u8>,scheme:root_wire::Scheme,limit:u64,hash:H) -> bool {
        &&& boundary(start,rows,rows.len())==image.len()
        &&& forall|i:int| 0<=i<rows.len() ==> (#[trigger] rows[i]).frames(image,scheme,limit,hash) &&
            rows[i].loc.offset==boundary(start,rows,i as nat)
}

pub(crate) closed spec fn describes<P,H:Fn([u8;8],u64,&[u8])->[u8;32]>(rows:Seq<Row<P>>,image:Seq<u8>,scheme:root_wire::Scheme,limit:u64,hash:H) -> bool {
    describes_suffix(0,rows,image,scheme,limit,hash)
}

pub(crate) closed spec fn appended<P,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    prior_image:Seq<u8>,image:Seq<u8>,scheme:root_wire::Scheme,hash:H,
    key:P,name:Seq<u8>,expected:Option<RootState>,next:RootState) -> bool {
    exists|r:Row<P>| r.key==key && r.name==name && r.prior==expected && r.root==next &&
        r.loc.offset==prior_image.len() && r.loc.payload_len==r.payload(scheme).len() &&
        forall|rows:Seq<Row<P>>,limit:u64| #[trigger] describes(rows,prior_image,scheme,limit,hash) && r.loc.payload_len<=limit ==>
            describes(rows.push(r),image,scheme,limit,hash)
}

pub(crate) proof fn attest_append_bytes<P,H:Fn([u8;8],u64,&[u8])->[u8;32]>(prior_image:Seq<u8>,image:Seq<u8>,
    scheme:root_wire::Scheme,hash:H,key:P,name:Seq<u8>,expected:Option<RootState>,next:RootState,body:Seq<u8>,sum:[u8;32])
    requires prior_image.len()<=u64::MAX,name.len()<u64::MAX,body.len()<=u64::MAX,body==journal::wire(name,scheme,expected,next),
        image==prior_image+frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,body.len() as u64,sum)+body,
        frame::hashed(hash,frame::ROOT_MAGIC,body,sum),
    ensures appended(prior_image,image,scheme,hash,key,name,expected,next),
{
    let prior=match expected {Some(r)=>Some(wire_root(r)),None=>None};
    let root=wire_root(next);
    represents_wire_root(next);
    if let Some(r)=expected {represents_wire_root(r);}
    {
        let loc=ArenaLocation {offset:prior_image.len() as u64,payload_len:body.len() as u64,checksum:sum};
        let row=Row {name:name,key,prior:expected,root:next,prior_wire:prior,root_wire:root,loc};
        let hdr=frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,loc.payload_len,sum);
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(hdr.len()==52);
        assert(image.subrange(prior_image.len() as int,image.len() as int) =~= hdr+body);
        assert forall|rows:Seq<Row<P>>,limit:u64| #[trigger] describes(rows,prior_image,scheme,limit,hash) && row.loc.payload_len<=limit implies
            describes(rows.push(row),image,scheme,limit,hash) by {
            let result=rows.push(row);
            assert(row.frames(image,scheme,limit,hash));
            assert forall|i:int| 0<=i<result.len() implies (#[trigger] result[i]).frames(image,scheme,limit,hash) &&
                result[i].loc.offset==extent(result,i as nat) by {
                if i<rows.len() {
                    let old=rows[i];
                    assert(old.frames(prior_image,scheme,limit,hash));
                    let at=old.loc.offset as int;let end=at+52+old.loc.payload_len;
                    assert(image.subrange(at,end) =~= prior_image.subrange(at,end));
                }
                if i>0 {assert(result[i-1]==rows[i-1]);}
            }
        }
    }
}

pub(crate) fn attest_append<P,H:Fn([u8;8],u64,&[u8])->[u8;32]>(Ghost(prior_image):Ghost<Seq<u8>>,Ghost(image):Ghost<Seq<u8>>,
    scheme:root_wire::Scheme,hash:H,key:P,name:&[u8],expected:Option<RootState>,next:RootState,body:&[u8],Ghost(sum):Ghost<[u8;32]>)
    requires prior_image.len()<=u64::MAX,name.len()<u64::MAX,body@==journal::wire(name@,scheme,expected,next),
        image==prior_image+frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,body.len() as u64,sum)+body@,
        frame::hashed(hash,frame::ROOT_MAGIC,body@,sum),
    ensures appended(prior_image,image,scheme,hash,key,name@,expected,next),
{
    proof {attest_append_bytes(prior_image,image,scheme,hash,key,name@,expected,next,body@,sum);}
}

pub(crate) closed spec fn readable_suffix<P:Ord,H,D,C>(start:u64,rows:Seq<Row<P>>,image:Seq<u8>,end:u64,scheme:root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C) -> bool
    where H:Fn([u8;8],u64,&[u8])->[u8;32],D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,
{
        &&& describes_suffix(start,rows,image,scheme,limit,hash)
        &&& end==image.len()
        &&& obeys_cmp::<P>() && obeys_cmp_concrete_eq::<P>()
        &&& forall|n:u64,b:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,b))
        &&& forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@ && #[trigger] hash.ensures((frame::ROOT_MAGIC,n,a),d) &&
            #[trigger] hash.ensures((frame::ROOT_MAGIC,n,b),e) ==> d==e
        &&& forall|n:&[u8]| #[trigger] decode.requires((n,))
        &&& forall|i:int,n:&[u8],p:Option<P>| 0<=i<rows.len() && n@==(#[trigger] rows[i]).name && #[trigger] decode.ensures((n,),p) ==> p==Some(rows[i].key)
        &&& forall|p:&P| #[trigger] recode.requires((p,))
        &&& forall|i:int,v:Vec<u8>| 0<=i<rows.len() && #[trigger] recode.ensures((&rows[i].key,),v) ==> v@==rows[i].name
}

pub(crate) closed spec fn readable<P:Ord,H,D,C>(rows:Seq<Row<P>>,image:Seq<u8>,end:u64,scheme:root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C) -> bool
    where H:Fn([u8;8],u64,&[u8])->[u8;32],D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,
{
    readable_suffix(0,rows,image,end,scheme,limit,hash,decode,recode)
}

proof fn prefix_push<P>(rows:Seq<Row<P>>,row:Row<P>,n:nat)
    requires n<=rows.len(),
    ensures prefix(rows.push(row),n)==prefix(rows,n),
    decreases n,
{
    if n>0 {
        prefix_push(rows,row,(n-1) as nat);
        assert(rows.push(row)[n-1]==rows[n-1]);
    }
}

/// A WAL-applied transition extends the scan contract for every certified
/// prefix, including a journal containing other owners and earlier generations.
pub(crate) proof fn extend_readable<P:Ord,H,D,C>(rows:Seq<Row<P>>,old_image:Seq<u8>,image:Seq<u8>,
    scheme:root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C,
    key:P,name:Seq<u8>,expected:Option<RootState>,next:RootState)
    where H:Fn([u8;8],u64,&[u8])->[u8;32],D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,
    requires readable(rows,old_image,old_image.len() as u64,scheme,limit,hash,decode,recode),
        consecutive(rows,rows.len()),image.len()<=u64::MAX,journal::wire(name,scheme,expected,next).len()<=limit,
        appended(old_image,image,scheme,hash,key,name,expected,next),
        expected==(if prefix(rows,rows.len()).contains_key(key) {Some(prefix(rows,rows.len())[key].0)} else {None}),
        next.generation.value()==match expected {None=>0int,Some(r)=>r.generation.value() as int+1},
        forall|n:&[u8],p:Option<P>| n@==name && #[trigger] decode.ensures((n,),p) ==> p==Some(key),
        forall|v:Vec<u8>| #[trigger] recode.ensures((&key,),v) ==> v@==name,
    ensures exists|extended:Seq<Row<P>>| #[trigger] readable(extended,image,image.len() as u64,scheme,limit,hash,decode,recode) &&
        consecutive(extended,extended.len()) && prefix(extended,extended.len())==prefix(rows,rows.len()).insert(key,(next,old_image.len() as u64))
        && extended.len()==rows.len()+1 && extended.last().binding()==(key,expected,next)
        && extended.last().publication_address()==(name,old_image.len() as u64),
{
    let row=choose|r:Row<P>| r.key==key && r.name==name && r.prior==expected && r.root==next &&
        r.loc.offset==old_image.len() && r.loc.payload_len==r.payload(scheme).len() &&
        forall|rs:Seq<Row<P>>,lim:u64| #[trigger] describes(rs,old_image,scheme,lim,hash) && r.loc.payload_len<=lim ==>
            describes(rs.push(r),image,scheme,lim,hash);
    let extended=rows.push(row);
    assert(describes(rows,old_image,scheme,limit,hash));
    assert(row.loc.payload_len<=limit);
    assert(describes(extended,image,scheme,limit,hash));
    assert forall|i:int,n:&[u8],p:Option<P>| 0<=i<extended.len() && n@==(#[trigger] extended[i]).name && #[trigger] decode.ensures((n,),p) implies p==Some(extended[i].key) by {
        if i<rows.len() {assert(extended[i]==rows[i]);}
    }
    assert forall|i:int,v:Vec<u8>| 0<=i<extended.len() && #[trigger] recode.ensures((&extended[i].key,),v) implies v@==extended[i].name by {
        if i<rows.len() {assert(extended[i]==rows[i]);}
    }
    assert(readable(extended,image,image.len() as u64,scheme,limit,hash,decode,recode));
    assert forall|i:int| 0<=i<extended.len() implies (#[trigger] extended[i]).admitted(prefix(extended,i as nat)) by {
        prefix_push(rows,row,i as nat);
        if i<rows.len() {assert(rows[i].admitted(prefix(rows,i as nat)));}
    }
    prefix_push(rows,row,rows.len());
    assert(prefix(extended,extended.len())==prefix(rows,rows.len()).insert(key,(next,old_image.len() as u64)));
}

proof fn last_applied<P>(base:Map<P,(RootState,u64)>,rows:Seq<Row<P>>)
    requires rows.len()>0,
    ensures applied(base,rows,rows.len()).get(rows.last().key)==Some((rows.last().root,rows.last().loc.offset)),
{reveal_with_fuel(applied,2);}

pub(crate) proof fn checkpoint_ack<P>(first:InitialSnapshot<P>,prior:Seq<Row<P>>,batch:Seq<Transition<P>>,locs:Seq<ArenaLocation>,
    names:spec_fn(P)->Seq<u8>,table:Map<P,(RootState,u64)>)
    requires batch.len()==locs.len()>0,({
        let rows=prior+checkpoint_rows(batch,names,locs);
        match first {None=>table==prefix(rows,rows.len()),Some(img)=>snapshot::matches_history(img@,rows,table)}
    }),
    ensures table.get(batch.last().0)==Some((batch.last().2,locs.last().offset)),
{
    let suffix=checkpoint_rows(batch,names,locs);let rows=prior+suffix;
    let base=match first {None=>Map::empty(),Some(img)=>snapshot::applied_base(img@,rows,table)};
    assert(rows.last()==suffix[batch.len()-1]);
    last_applied(base,rows);
}

pub(crate) closed spec fn failed_suffix<R:scan::FrameReader,P>(base:Map<P,(RootState,u64)>,rows:Seq<Row<P>>,image:Seq<u8>,target:(int,Seq<u8>),at:u64,f:Failure<R::Error>) -> bool {
    exists|i:int| 0<=i<rows.len() && (#[trigger] rows[i]).loc.offset==at && accepted(base,rows,i as nat) &&
                refused_at::<R,P>(image,target,rows[i],applied(base,rows,i as nat),f)
}

pub(crate) closed spec fn failed<R:scan::FrameReader,P>(rows:Seq<Row<P>>,image:Seq<u8>,target:(int,Seq<u8>),at:u64,f:Failure<R::Error>) -> bool {
    failed_suffix::<R,P>(Map::empty(),rows,image,target,at,f)
}

/// Extend the accepted physical-row prefix after one actual replay succeeds.
#[verifier::spinoff_prover]
proof fn accept_next_row<P>(base:Map<P,(RootState,u64)>,rows:Seq<Row<P>>,n:nat)
    requires n<rows.len(),accepted(base,rows,n),rows[n as int].admitted(applied(base,rows,n)),
    ensures accepted(base,rows,n+1),
{
    reveal(accepted);
    assert forall|i:int| 0<=i<n+1 implies (#[trigger] rows[i]).admitted(applied(base,rows,i as nat)) by {
        if i<n {assert(rows[i].admitted(applied(base,rows,i as nat)));}
        else {assert(i==n);}
    }
}

#[verifier::spinoff_prover]
#[verifier::loop_isolation(false)]
#[verifier::rlimit(70)]
pub(crate) fn scan_suffix<R:scan::FrameReader,P:Ord,H,D,C>(reader:&mut R,start:u64,end:u64,mut history:BTreeMap<P,(RootState,u64)>,scheme:root_wire::Scheme,limit:u64,
    hash:H,decode:D,recode:C,Ghost(rows):Ghost<Seq<Row<P>>>) -> (out:Result<BTreeMap<P,(RootState,u64)>,(u64,Failure<R::Error>)>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,
    requires btree_map_inv(&history),start<=end,old(reader).position()==start,end==old(reader).image().len(),readable_suffix(start,rows,old(reader).image(),end,scheme,limit,hash,decode,recode),
    ensures final(reader).image()==old(reader).image(),final(reader).target()==old(reader).target(),
        match out {
            Ok(table)=>btree_map_inv(&table) && table@==applied(history@,rows,rows.len()) && accepted(history@,rows,rows.len()) && final(reader).position()==end,
            Err((at,f))=>failed_suffix::<R,P>(history@,rows,old(reader).image(),old(reader).target(),at,f),
        },
{
    assert(boundary(start,rows,rows.len())==end);
    assert forall|i:int| 0<=i<rows.len() implies (#[trigger] rows[i]).frames(reader.image(),scheme,limit,hash) &&
        rows[i].loc.offset==boundary(start,rows,i as nat) by {}
    let ghost base=history@;
    let mut at=start;
    let ghost mut n:nat=0;
    while at<end
        invariant at<=end,n<=rows.len(),at==boundary(start,rows,n),reader.position()==at,reader.image()==old(reader).image(),
            reader.target()==old(reader).target(),btree_map_inv(&history),history@==applied(base,rows,n),accepted(base,rows,n),
        decreases end-at,
    {
        assert(n<rows.len());
        let ghost row=rows[n as int];
        assert(row.frames(reader.image(),scheme,limit,hash));
        assert(row.loc.offset==at);
        let ghost cursor=*reader;
        match replay(reader,at,end,&mut history,scheme,limit,hash,decode,recode,Ghost(row)) {
            Ok(next)=>{
                assert(history@==applied(base,rows,n+1));
                proof {accept_next_row(base,rows,n);}
                at=next;
                proof {n=n+1;}
            },
            Err(e)=>{
                proof {
                    if let Failure::Frame(scan::FrameError::Io(io))=&e {
                        let ghost witness=if cursor.failed(at as int,52,*io) {cursor} else {
                            choose|r:R| r.image()==cursor.image() && r.target()==cursor.target() && r.position()==at as int+52 &&
                                #[trigger] r.failed(at as int+52,row.loc.payload_len,*io)
                        };
                        assert(witness.image()==old(reader).image());
                    }
                }
                assert(refused_at::<R,P>(cursor.image(),cursor.target(),row,applied(base,rows,n),e));
                assert(exists|i:int| 0<=i<rows.len() && (#[trigger] rows[i]).loc.offset==at && accepted(base,rows,i as nat) &&
                    refused_at::<R,P>(cursor.image(),cursor.target(),rows[i],applied(base,rows,i as nat),e));
                return Err((at,e));
            }
        }
    }
    proof {
        if n<rows.len() {assert(rows[n as int].frames(reader.image(),scheme,limit,hash));}
        assert(n==rows.len());
    }
    Ok(history)
}

/// The certificate indexes physical transition frames and their canonical key names.
pub(crate) type InitialSnapshot<P> = Option<Ghost<snapshot::Image<P>>>;

spec fn first_transition<P>(first:InitialSnapshot<P>) -> u64 {
    match first {Some(img)=>(52+img@.bytes.len()) as u64,None=>0}
}

pub(crate) closed spec fn certified<P,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    first:InitialSnapshot<P>,rows:Seq<Row<P>>,image:Seq<u8>,names:spec_fn(P)->Seq<u8>,scheme:root_wire::Scheme,limit:u64,hash:H) -> bool {
    &&& first matches Some(img) ==> snapshot::certified(img@,image,scheme,limit,hash,names) && 52+img@.bytes.len()<=u64::MAX
    &&& describes_suffix(first_transition(first),rows,image,scheme,limit,hash)
    &&& forall|i:int| 0<=i<rows.len() ==> (#[trigger] rows[i]).name==names(rows[i].key)
}

proof fn transition_tag<P,H:Fn([u8;8],u64,&[u8])->[u8;32]>(row:Row<P>,image:Seq<u8>,scheme:root_wire::Scheme,
    limit:u64,hash:H)
    requires row.frames(image,scheme,limit,hash),row.loc.offset==0,
    ensures image.len()>=60,vstd::bytes::spec_u64_from_le_bytes(image.subrange(52,60))==row.name.len()<u64::MAX,
{
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    let body=row.payload(scheme);
    let hdr=frame::header_bytes(frame::ROOT_MAGIC,frame::FRAME_VERSION,row.loc.payload_len,row.loc.checksum);
    assert(hdr.len()==52);
    assert(body.take(8) =~= vstd::bytes::spec_u64_to_le_bytes(row.name.len() as u64));
    assert(image.take(52+body.len() as int) =~= image.subrange(0,52+row.loc.payload_len));
    snapshot::first_body_tag(image,hdr,body);
    assert(vstd::bytes::spec_u64_from_le_bytes(body.take(8))==row.name.len() as u64);
}

/// The layout witness agrees with the discriminator observed by journal dispatch.
pub(crate) proof fn physical_start<P,H:Fn([u8;8],u64,&[u8])->[u8;32]>(first:InitialSnapshot<P>,rows:Seq<Row<P>>,
    image:Seq<u8>,names:spec_fn(P)->Seq<u8>,scheme:root_wire::Scheme,limit:u64,hash:H)
    requires certified(first,rows,image,names,scheme,limit,hash),rows.len()>0,
    ensures image.len()>=60,first.is_some()==(vstd::bytes::spec_u64_from_le_bytes(image.subrange(52,60))==crate::journal_snapshot::SENTINEL),
        first.is_some() ==> image.len()>=69 && image[60]==crate::journal_snapshot::RECORD,
{
    hide(crate::arena_frame::header_bytes);
    match first {
        Some(img)=>{
            snapshot::snapshot_tag(img@,image,scheme,limit,hash,names);
            vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        },
        None=>{
            assert(rows[0].frames(image,scheme,limit,hash) && rows[0].loc.offset==0);
            transition_tag(rows[0],image,scheme,limit,hash);
        },
    }
}

/// A compaction snapshot forms a complete starting journal with no later transitions.
pub(crate) proof fn compacted_checkpoint<P,H:Fn([u8;8],u64,&[u8])->[u8;32]>(img:snapshot::Image<P>,image:Seq<u8>,
    names:spec_fn(P)->Seq<u8>,scheme:root_wire::Scheme,limit:u64,hash:H)
    requires snapshot::certified(img,image,scheme,limit,hash,names),52+img.bytes.len()==image.len()<=u64::MAX,
    ensures certified(Some(Ghost(img)),Seq::<Row<P>>::empty(),image,names,scheme,limit,hash),
{}

pub(crate) proof fn empty_checkpoint<P,H:Fn([u8;8],u64,&[u8])->[u8;32]>(
    names:spec_fn(P)->Seq<u8>,scheme:root_wire::Scheme,limit:u64,hash:H)
    ensures certified(None,Seq::<Row<P>>::empty(),Seq::empty(),names,scheme,limit,hash),
{}

/// The append certificate depends on the emitted bytes, independently of subsequent sync I/O.
#[verifier::spinoff_prover]
#[verifier::rlimit(15)]
pub(crate) proof fn certify_append<P,H:Fn([u8;8],u64,&[u8])->[u8;32]>(first:InitialSnapshot<P>,earlier:Seq<Row<P>>,
    before:Seq<u8>,transitions:Seq<Transition<P>>,names:spec_fn(P)->Seq<u8>,locs:Seq<ArenaLocation>,image:Seq<u8>,
    start:u64,scheme:root_wire::Scheme,limit:u64,hash:H)
    requires certified(first,earlier,before,names,scheme,limit,hash),before.len()==start<=image.len(),image.take(start as int)==before,
        locs.len()==transitions.len()>0,locs.last().offset as int+52+locs.last().payload_len==image.len(),
        forall|i:int| 0<=i<transitions.len() ==> {
            &&& names(transitions[i].0).len()<u64::MAX && locs[i].payload_len<=limit
            &&& #[trigger] folded_journal(image,start as int,locs,i,journal::wire(names(transitions[i].0),scheme,
                transitions[i].1,transitions[i].2),hash,frame::ROOT_MAGIC,frame::FRAME_VERSION)
        },
    ensures certified(first,earlier+checkpoint_rows(transitions,names,locs),image,names,scheme,limit,hash),
{
    let rows=checkpoint_rows(transitions,names,locs);let combined=earlier+rows;let origin=first_transition(first);
    if let Some(img)=first {snapshot::preserve_prefix(img@,before,image,scheme,limit,hash,names);}
    assert forall|i:int| 0<=i<rows.len() implies (#[trigger] rows[i]).frames(image,scheme,limit,hash) &&
        rows[i].loc.offset==boundary(start,rows,i as nat) by {
        let (key,prior,next)=transitions[i];
        assert(folded_journal(image,start as int,locs,i,journal::wire(names(key),scheme,prior,next),hash,frame::ROOT_MAGIC,frame::FRAME_VERSION));
        represents_wire_root(next);
        if let Some(r)=prior {represents_wire_root(r);}
        if i>0 {assert(rows[i-1].loc==locs[i-1]);}
    }
    assert(rows.last().loc==locs.last());
    assert(describes_suffix(start,rows,image,scheme,limit,hash));
    assert forall|i:int| 0<=i<combined.len() implies (#[trigger] combined[i]).frames(image,scheme,limit,hash) &&
        combined[i].loc.offset==boundary(origin,combined,i as nat) && combined[i].name==names(combined[i].key) by {
        if i<earlier.len() {
            let row=earlier[i];
            assert(row.frames(before,scheme,limit,hash));
            let at=row.loc.offset as int;
            let hi=at+52+row.loc.payload_len;
            assert(image.subrange(at,hi) =~= before.subrange(at,hi));
            if i>0 {assert(combined[i-1]==earlier[i-1]);}
        } else {
            let j=i-earlier.len();
            assert(combined[i]==rows[j]);
            assert(rows[j].frames(image,scheme,limit,hash));
            if j>0 {assert(combined[i-1]==rows[j-1]);}
            else if i>0 {assert(combined[i-1]==earlier.last());assert(boundary(origin,earlier,earlier.len())==start);}
            else {assert(start==origin);}
        }
    }
    assert(combined.last()==rows.last());
    assert(certified(first,combined,image,names,scheme,limit,hash));
}

/// Scan the old prefix and the new group from physical zero. The initial table is empty.
#[verifier::spinoff_prover]
pub(crate) fn scan_checkpoint<R:scan::FrameReader,P:Ord,H,D,C>(reader:&mut R,end:u64,
    scheme:root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C,
    first:InitialSnapshot<P>,Ghost(earlier):Ghost<Seq<Row<P>>>,Ghost(transitions):Ghost<Seq<Transition<P>>>,Ghost(names):Ghost<spec_fn(P)->Seq<u8>>,Ghost(locs):Ghost<Seq<ArenaLocation>>)
    -> (out:Result<BTreeMap<P,(RootState,u64)>,snapshot::JournalFailure<R::Error>>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,
    requires old(reader).position()==0,old(reader).image().len()==end,
        locs.len()==transitions.len()>0,
        certified(first,earlier+checkpoint_rows(transitions,names,locs),old(reader).image(),names,scheme,limit,hash),
        obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@ && #[trigger] hash.ensures((frame::ROOT_MAGIC,n,a),d) &&
            #[trigger] hash.ensures((frame::ROOT_MAGIC,n,b),e) ==> d==e,
        forall|n:&[u8]| #[trigger] decode.requires((n,)),
        forall|p:P,n:&[u8],v:Option<P>| n@==#[trigger] names(p) && #[trigger] decode.ensures((n,),v) ==> v==Some(p),
        forall|p:&P| #[trigger] recode.requires((p,)),
        forall|p:&P,v:Vec<u8>| #[trigger] recode.ensures((p,),v) ==> v@==names(*p),
    ensures final(reader).image()==old(reader).image(),final(reader).target()==old(reader).target(),({
        let rows=earlier+checkpoint_rows(transitions,names,locs);
        &&& certified(first,rows,old(reader).image(),names,scheme,limit,hash)
        &&& first.is_some()==(vstd::bytes::spec_u64_from_le_bytes(old(reader).image().subrange(52,60))==crate::journal_snapshot::SENTINEL)
        &&& first.is_some() ==> old(reader).image().len()>=69 && old(reader).image()[60]==crate::journal_snapshot::RECORD
        &&& match out {
            Ok(table)=>btree_map_inv(&table) && final(reader).position()==end &&
                table@.get(transitions.last().0)==Some((transitions.last().2,locs.last().offset)) &&
                match first {None=>table@==prefix(rows,rows.len()) && consecutive(rows,rows.len()),
                    Some(img)=>snapshot::matches_history(img@,rows,table@)},
            Err(snapshot::JournalFailure::Transition(at,e))=>match first {
                None=>failed::<R,P>(rows,old(reader).image(),old(reader).target(),at,e),
                Some(img)=>snapshot::transition_failure::<P,R>(img@,rows,old(reader).image(),old(reader).target(),at,e)},
            Err(snapshot::JournalFailure::Snapshot(e))=>first matches Some(img) &&
                snapshot::read_failure::<R,P>(img@,old(reader).image(),old(reader).target(),e),

        }
    }),
{
    let ghost rows=checkpoint_rows(transitions,names,locs);
    let ghost combined=earlier+rows;
    let ghost origin=first_transition(first);
    proof {
        assert(combined.last()==rows.last());
        assert(rows.last().key==transitions.last().0 && rows.last().root==transitions.last().2 && rows.last().loc==locs.last());
        physical_start(first,combined,reader.image(),names,scheme,limit,hash);
        assert forall|i:int,n:&[u8],p:Option<P>| 0<=i<combined.len() && n@==(#[trigger] combined[i]).name &&
            #[trigger] decode.ensures((n,),p) implies p==Some(combined[i].key) by {
            assert(names(combined[i].key)==n@);
        }
        assert forall|i:int,v:Vec<u8>| 0<=i<combined.len() && #[trigger] recode.ensures((&combined[i].key,),v)
            implies v@==combined[i].name by {assert(combined[i].name==names(combined[i].key));}
        assert(readable_suffix(origin,combined,reader.image(),end,scheme,limit,hash,decode,recode));
    }
    match first {
        None=>{
            let result=recover(reader,end,scheme,limit,hash,decode,recode,Ghost(combined));
            proof {
                last_applied(Map::empty(),combined);
            }
            match result {Ok(table)=>Ok(table),Err((at,e))=>Err(snapshot::JournalFailure::Transition(at,e))}
        },
        Some(img)=>{
            proof {snapshot::certified_readable(img@,reader.image(),end,scheme,limit,hash,decode,recode,names);}
            let result=snapshot::recover_compacted(reader,end,scheme,limit,hash,decode,recode,img,Ghost(combined));
            proof {
                if let Ok(table)=&result {
                    let base=snapshot::applied_base(img@,combined,table@);
                    last_applied(base,combined);
                }
            }
            result
        },
    }
}

pub(crate) fn recover<R:scan::FrameReader,P:Ord,H,D,C>(reader:&mut R,end:u64,scheme:root_wire::Scheme,limit:u64,
    hash:H,decode:D,recode:C,Ghost(rows):Ghost<Seq<Row<P>>>) -> (out:Result<BTreeMap<P,(RootState,u64)>,(u64,Failure<R::Error>)>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,
    requires old(reader).position()==0,end==old(reader).image().len(),readable(rows,old(reader).image(),end,scheme,limit,hash,decode,recode),
    ensures final(reader).image()==old(reader).image(),final(reader).target()==old(reader).target(),
        match out {
            Ok(history)=>btree_map_inv(&history) && history@==prefix(rows,rows.len()) && consecutive(rows,rows.len()) && final(reader).position()==end,
            Err((at,f))=>failed::<R,P>(rows,old(reader).image(),old(reader).target(),at,f),
        },
{
    scan_suffix(reader,0,end,BTreeMap::new(),scheme,limit,hash,decode,recode,Ghost(rows))
}

/// Reopen the complete file after one accepted publication on a certified
/// prefix. Key and root witnesses are erased; decoding starts at physical zero.
#[verifier::spinoff_prover]
fn recover_appended<R:scan::FrameReader,P:Ord,H,D,C>(reader:&mut R,end:u64,scheme:root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C,
    Ghost(rows):Ghost<Seq<Row<P>>>,Ghost(before):Ghost<Seq<u8>>,Ghost(key):Ghost<P>,Ghost(name):Ghost<Seq<u8>>,
    Ghost(expected):Ghost<Option<RootState>>,Ghost(next):Ghost<RootState>)
    -> (out:Result<BTreeMap<P,(RootState,u64)>,(u64,Failure<R::Error>)>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,
    requires old(reader).position()==0,end==old(reader).image().len(),
        readable(rows,before,before.len() as u64,scheme,limit,hash,decode,recode),consecutive(rows,rows.len()),
        appended(before,old(reader).image(),scheme,hash,key,name,expected,next),
        journal::wire(name,scheme,expected,next).len()<=limit,
        expected==(if prefix(rows,rows.len()).contains_key(key) {Some(prefix(rows,rows.len())[key].0)} else {None}),
        next.generation.value()==match expected {None=>0int,Some(r)=>r.generation.value() as int+1},
        forall|n:&[u8],p:Option<P>| n@==name && #[trigger] decode.ensures((n,),p) ==> p==Some(key),
        forall|v:Vec<u8>| #[trigger] recode.ensures((&key,),v) ==> v@==name,
    ensures final(reader).image()==old(reader).image(),final(reader).target()==old(reader).target(),
        match out {
            Ok(table)=>btree_map_inv(&table) && final(reader).position()==end &&
                table@==prefix(rows,rows.len()).insert(key,(next,before.len() as u64)),
            Err((at,Failure::Frame(scan::FrameError::Io(e))))=>at<end &&
                exists|r:R,n:u64| r.image()==old(reader).image() && r.target()==old(reader).target() &&
                    (r.position()==at && n==52 || r.position()==at as int+52 && r.position()+n<=end) &&
                    #[trigger] r.failed(r.position(),n,e),
            _=>false,
        },
{
    let ghost image=reader.image();
    proof {extend_readable(rows,before,image,scheme,limit,hash,decode,recode,key,name,expected,next);}
    let ghost full=choose|rs:Seq<Row<P>>| #[trigger] readable(rs,image,end,scheme,limit,hash,decode,recode) && consecutive(rs,rs.len()) &&
        prefix(rs,rs.len())==prefix(rows,rows.len()).insert(key,(next,before.len() as u64));
    let out=recover(reader,end,scheme,limit,hash,decode,recode,Ghost(full));
    proof {
        if let Err((at,e))=&out {
            let i=choose|i:int| 0<=i<full.len() && (#[trigger] full[i]).loc.offset==*at && consecutive(full,i as nat) &&
                refused_at::<R,P>(image,reader.target(),full[i],prefix(full,i as nat),*e);
            let row=full[i];
            assert(row.admitted(prefix(full,i as nat)));
            assert(row.frames(image,scheme,limit,hash));
            if let Failure::Frame(scan::FrameError::Io(io))=e {
                if exists|r:R| r.image()==image && r.target()==reader.target() && r.position()==*at && #[trigger] r.failed(*at as int,52,*io) {
                    let r=choose|r:R| r.image()==image && r.target()==reader.target() && r.position()==*at && #[trigger] r.failed(*at as int,52,*io);
                    assert(r.failed(r.position(),52,*io));
                } else {
                    let r=choose|r:R| r.image()==image && r.target()==reader.target() && r.position()==*at as int+52 && #[trigger] r.failed(*at as int+52,row.loc.payload_len,*io);
                    assert(r.failed(r.position(),row.loc.payload_len,*io));
                }
            }
        }
    }
    out
}
/// Carry the certificate for the packed append to the stable journal
/// that cold replay will open, including any initial compacted snapshot.
proof fn certify_retired_checkpoint<P,H>(
    before:Seq<u8>,image:Seq<u8>,stable:Seq<u8>,
    first:InitialSnapshot<P>,earlier:Seq<Row<P>>,transitions:Seq<Transition<P>>,
    names:spec_fn(P)->Seq<u8>,locs:Seq<ArenaLocation>,scheme:root_wire::Scheme,limit:u64,hash:H,
)
    where H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires
        stable==image,before.len()<image.len(),
        locs.len()==transitions.len()>0,
        certified(first, earlier+checkpoint_rows(transitions,names,locs), image, names,scheme,limit,hash),
    ensures certified(first,earlier+checkpoint_rows(transitions,names,locs),stable,names,scheme,limit,hash),
{
    let certified_image=image;
    assert(certified_image==stable);
    assert(certified(first,earlier+checkpoint_rows(transitions,names,locs),
        certified_image,names,scheme,limit,hash));
}

/// Reopen the journal stabilized by WAL retirement and select the
/// actual winning System row, including its physical offset.
fn recover_retired_watermark<R:scan::FrameReader,P:Ord,H,D,C,S:crate::group_frontier::ResizeWal>(
    reader:&mut R,sink:&S,end:u64,scheme:root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C,
    Ghost(rows):Ghost<Seq<Row<P>>>,Ghost(owner):Ghost<P>,
    Ghost(folded):Ghost<Map<P,RootState>>,Ghost(values):Ghost<Map<RootState,Seq<u8>>>,
    namespace:u64,minimum:u64,
) -> (out:Result<BTreeMap<P,(RootState,u64)>,(u64,Failure<R::Error>)>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,
    requires
        sink.stable_image()==Seq::<u8>::empty(),
        old(reader).target()==sink.roots_target(),
        sink.canonical_stable().get(crate::recovery_barrier::Target::Roots)==Some(old(reader).image()),
        old(reader).position()==0,end==old(reader).image().len(),
        readable(rows,old(reader).image(),end,scheme,limit,hash,decode,recode),
        folded==prefix(rows,rows.len()).map_values(|entry:(RootState,u64)| entry.0),
        folded.contains_key(owner),values.contains_key(folded[owner]),
        crate::mount_watermark_codec::decoded_mount_watermark(values[folded[owner]])
            matches Some((ns,sequence)) && ns==namespace && sequence>=minimum,
    ensures out matches Ok(table) ==> {
        &&& table@.contains_key(owner) && table@[owner].0==folded[owner]
        &&& crate::mount_watermark_codec::decoded_mount_watermark(values[table@[owner].0])
            matches Some((ns,sequence)) && ns==namespace && sequence>=minimum
        &&& final(reader).target()==sink.roots_target()
        &&& sink.canonical_stable().get(crate::recovery_barrier::Target::Roots)==Some(final(reader).image())
        &&& exists|i:int| 0<=i<rows.len() && (#[trigger] rows[i]).key==owner
            && rows[i].root==table@[owner].0 && rows[i].loc.offset==table@[owner].1
            && rows[i].frames(final(reader).image(),scheme,limit,hash)
    },
{
    let out=recover(reader,end,scheme,limit,hash,decode,recode,Ghost(rows));
    proof {
        if let Ok(table)=&out {
            assert(table@.contains_key(owner));
            assert(table@[owner].0==folded[owner]);
            let i=last_owner_row(rows,rows.len(),owner);
            assert(rows[i].frames(reader.image(),scheme,limit,hash));
        }
    }
    out
}

proof fn last_owner_row<P>(rows:Seq<Row<P>>,n:nat,owner:P) -> (i:int)
    requires n<=rows.len(),prefix(rows,n).contains_key(owner),
    ensures 0<=i<n,rows[i].key==owner,
        prefix(rows,n)[owner]==(rows[i].root,rows[i].loc.offset),
    decreases n,
{
    assert(n>0);
    if rows[n-1].key==owner { (n-1) as int }
    else {last_owner_row(rows,(n-1) as nat,owner)}
}

/// The empty physical journal is the base case for constructed append traces.
pub(crate) proof fn empty_readable<P:Ord,H,D,C>(scheme:root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C)
    where H:Fn([u8;8],u64,&[u8])->[u8;32],D:Fn(&[u8])->Option<P>,C:Fn(&P)->Vec<u8>,
    requires obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@
            && #[trigger] hash.ensures((frame::ROOT_MAGIC,n,a),d)
            && #[trigger] hash.ensures((frame::ROOT_MAGIC,n,b),e) ==> d==e,
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|p:&P| #[trigger] recode.requires((p,)),
    ensures readable(Seq::<Row<P>>::empty(),Seq::<u8>::empty(),0,scheme,limit,hash,decode,recode),
        consecutive(Seq::<Row<P>>::empty(),0),
        prefix(Seq::<Row<P>>::empty(),0)==Map::<P,(RootState,u64)>::empty(),
{}

/// Intact certified transition rows with consecutive generations and reliable
/// bounded reads reach a successful fold. This is a supported success witness,
/// not a claim that arbitrary crash images or host I/O always recover.
#[verifier::spinoff_prover]
pub(crate) fn recover_intact<R:scan::FrameReader,P:Ord,H,D,C>(
    reader:&mut R,end:u64,scheme:root_wire::Scheme,limit:u64,hash:H,decode:D,recode:C,
    Ghost(rows):Ghost<Seq<Row<P>>>,
) -> (table:BTreeMap<P,(RootState,u64)>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,
    requires old(reader).position()==0,end==old(reader).image().len(),
        readable(rows,old(reader).image(),end,scheme,limit,hash,decode,recode),
        consecutive(rows,rows.len()),
        forall|r:R,at:int,size:u64,e:R::Error| r.image()==old(reader).image()
            && 0<=at<=at+size<=end ==> !#[trigger] r.failed(at,size,e),
    ensures btree_map_inv(&table),table@==prefix(rows,rows.len()),
        final(reader).image()==old(reader).image(),final(reader).target()==old(reader).target(),
        final(reader).position()==end,
{
    let result=recover(reader,end,scheme,limit,hash,decode,recode,Ghost(rows));
    match result {
        Ok(table)=>table,
        Err((at,f))=>{
            proof {
                let i=choose|i:int| 0<=i<rows.len() && (#[trigger] rows[i]).loc.offset==at
                    && consecutive(rows,i as nat)
                    && refused_at::<R,P>(old(reader).image(),old(reader).target(),rows[i],prefix(rows,i as nat),f);
                let row=rows[i];
                assert(row.admitted(prefix(rows,i as nat)));
                assert(row.frames(old(reader).image(),scheme,limit,hash));
                match &f {
                    Failure::Frame(scan::FrameError::Io(error))=>{
                        if exists|r:R| r.image()==old(reader).image() && r.target()==old(reader).target()
                            && r.position()==at && #[trigger] r.failed(at as int,52,*error) {
                            let r=choose|r:R| r.image()==old(reader).image() && r.target()==old(reader).target()
                                && r.position()==at && #[trigger] r.failed(at as int,52,*error);
                            assert(!r.failed(at as int,52,*error));
                        } else {
                            let r=choose|r:R| r.image()==old(reader).image() && r.target()==old(reader).target()
                                && r.position()==at as int+52 && #[trigger] r.failed(at as int+52,row.loc.payload_len,*error);
                            assert(!r.failed(at as int+52,row.loc.payload_len,*error));
                        }
                    },
                    _=>{},
                }
                assert(false);
            }
            unreached()
        },
    }
}

}

#[path = "hosted_native_checkpoint.rs"]
pub(crate) mod native_checkpoint;
