//! Bind ordered engine-prepared object declarations to their selected WAL storage encoding.
use super::*;
use crate::wal_object_storage as storage;
use crate::closure_walk::Source;
use crate::frontier::JournalContainer;
use vstd::std_specs::btree::btree_set_inv;
#[path = "hosted_wal_recovered_arena.rs"]
mod recovered_arena;
#[path = "hosted_wal_arena_reopen.rs"]
mod arena_reopen;
use arena_reopen::ArenaReceipt;
use recovered_arena::{ArenaError,append_fresh_arena,arena_contains,arena_entry,same_extent};
verus! {

enum Payload<'a> { Plain(&'a [u8]), Lz4(Vec<u8>) }
enum Error { Identity(usize), Order(usize), Limit(usize), Envelope(usize), Io }

impl Payload<'_> {
    spec fn bytes(&self) -> Seq<u8> {
        match self {Self::Plain(b)=>b@,Self::Lz4(b)=>b@}
    }

    fn descriptor(&self) -> (d:Stored<'_>)
        ensures d.body@==self.bytes(),d.encoding.flag()==if self is Plain {0u8} else {1u8},
    {
        match self {
            Self::Plain(b)=>Stored{encoding:ObjectEncoding::Plain,body:b},
            Self::Lz4(b)=>Stored{encoding:ObjectEncoding::Lz4,body:b.as_slice()},
        }
    }
}

spec fn ordered(rows:Seq<(ObjectId,Vec<u8>)>,count:nat) -> bool {
    forall|j:int,k:int| 0<=j<k<count ==> #[trigger] ObjectId::digest_before(rows[j].0.digest(),rows[k].0.digest())
}

spec fn packed(canonical:Seq<u8>,compression:spec_fn(Seq<u8>)->Seq<u8>,payload:Payload) -> bool {
    if compression(canonical).len()+8<canonical.len() {
        payload is Lz4 && payload.bytes()==vstd::bytes::spec_u64_to_le_bytes(canonical.len() as u64)+compression(canonical)
    } else {payload is Plain && payload.bytes()==canonical}
}

spec fn admitted(rows:Seq<(ObjectId,Vec<u8>)>,scheme:root_wire::Scheme,limit:u64,c:spec_fn(Seq<u8>)->Seq<u8>,p:Seq<Payload>,i:int) -> bool {
    &&& crate::verified_record::declared(rows[i].1@,scheme,rows[i].0)
    &&& rows[i].1.len()<=limit
    &&& packed(rows[i].1@,c,p[i])
}

fn pack_rows<'a,C:Fn(&[u8])->Vec<u8>>(rows:&'a [(ObjectId,Vec<u8>)],scheme:root_wire::Scheme,limit:u64,
    encode:C,compression:Ghost<spec_fn(Seq<u8>)->Seq<u8>>)
    -> (out:Result<Vec<Payload<'a>>,Error>)
    requires forall|r:&[u8]| #[trigger] encode.requires((r,)),
        forall|r:&[u8],v:Vec<u8>| #[trigger] encode.ensures((r,),v) ==> v@==(compression@)(r@),
    ensures out matches Ok(p) ==> p.len()==rows.len() && ordered(rows@,rows.len() as nat) &&
        forall|i:int| 0<=i<p.len() ==> #[trigger] admitted(rows@,scheme,limit,compression@,p@,i),
        out matches Err(Error::Identity(i)) ==> i<rows.len() && !crate::verified_record::declared(rows@[i as int].1@,scheme,rows@[i as int].0),
        out matches Err(Error::Limit(i)) ==> i<rows.len() && rows@[i as int].1.len()>limit,
        out matches Err(Error::Order(i)) ==> 0<i<rows.len() && !ObjectId::digest_before(rows@[i as int-1].0.digest(),rows@[i as int].0.digest()),
        out matches Err(Error::Envelope(i)) ==> i<rows.len() && (compression@)(rows@[i as int].1@).len()+8>usize::MAX,
{
    let mut out=Vec::with_capacity(rows.len());
    let mut i=0usize;
    while i<rows.len()
        invariant i<=rows.len(),out.len()==i,ordered(rows@,i as nat),
            forall|r:&[u8]| #[trigger] encode.requires((r,)),
            forall|r:&[u8],v:Vec<u8>| #[trigger] encode.ensures((r,),v) ==> v@==(compression@)(r@),
            forall|j:int| 0<=j<i ==> #[trigger] admitted(rows@,scheme,limit,compression@,out@,j),
        decreases rows.len()-i,
    {
        let (id,body)=&rows[i];
        if !crate::verified_record::declares(body,scheme,*id) {return Err(Error::Identity(i));}
        if body.len() as u64>limit {return Err(Error::Limit(i));}
        let prior=if i==0 {None} else {Some(rows[i-1].0)};
        if !id.follows(prior) {return Err(Error::Order(i));}
        proof {
            assert forall|j:int,k:int| 0<=j<k<=i implies #[trigger] ObjectId::digest_before(rows@[j].0.digest(),rows@[k].0.digest()) by {
                if k==i && j<i-1 {
                    assert(ObjectId::digest_before(rows@[j].0.digest(),rows@[i as int-1].0.digest()));
                    assert(ObjectId::digest_before(rows@[i as int-1].0.digest(),id.digest()));
                    ObjectId::digest_order_transitive(rows@[j].0.digest(),rows@[i as int-1].0.digest(),id.digest());
                }
            }
        }
        let raw=body.as_slice();
        let compressed=encode(raw);
        let n=match storage::allocation(raw.len(),compressed.len()) {Ok(v)=>v,Err(())=>return Err(Error::Envelope(i))};
        let payload=if let Some(size)=n {
            let mut envelope=Vec::with_capacity(size);
            storage::pack(&mut envelope,raw.len() as u64,&compressed);
            Payload::Lz4(envelope)
        } else {Payload::Plain(raw)};
        assert(packed(body@,compression@,payload));
        let ghost previous=out@;
        out.push(payload);
        assert forall|j:int| 0<=j<=i implies #[trigger] admitted(rows@,scheme,limit,compression@,out@,j) by {
            if j<i {assert(admitted(rows@,scheme,limit,compression@,previous,j));}
        }
        i+=1;
    }
    Ok(out)
}

fn descriptors<'a>(payloads:&'a [Payload]) -> (rows:Vec<Stored<'a>>)
    ensures rows.len()==payloads.len(),forall|i:int| 0<=i<rows.len() ==> {
        let r=#[trigger] rows@[i];
        &&& r.body@==payloads@[i].bytes()
        &&& r.encoding.flag()==if payloads@[i] is Plain {0u8} else {1u8}
    },
{
    let mut rows:Vec<Stored>=Vec::with_capacity(payloads.len());
    let mut i=0usize;
    while i<payloads.len()
        invariant i<=payloads.len(),i==rows.len(),forall|j:int| 0<=j<i ==> {
            let r=#[trigger] rows@[j];
            &&& r.body@==payloads@[j].bytes()
            &&& r.encoding.flag()==if payloads@[j] is Plain {0u8} else {1u8}
        },
        decreases payloads.len()-i,
    {
        rows.push(payloads[i].descriptor());
        i+=1;
    }
    rows
}

spec fn raw_extent(rows:Seq<(ObjectId,Vec<u8>)>,count:nat) -> nat
    decreases count,
{
    if count==0 {0} else {raw_extent(rows,(count-1) as nat)+72nat+rows[count-1].1.len() as nat}
}

proof fn fits(rows:Seq<(ObjectId,Vec<u8>)>,stored:Seq<Stored>,n:nat)
    requires n<=rows.len()==stored.len(),forall|i:int| 0<=i<n ==> (#[trigger] stored[i]).body.len()<=rows[i].1.len(),
    ensures extent(stored,n)<=raw_extent(rows,n),
    decreases n,
{
    if n>0 {fits(rows,stored,(n-1) as nat);}
}

spec fn storage_bytes(raw:Seq<u8>,c:spec_fn(Seq<u8>)->Seq<u8>) -> Seq<u8> {
    if c(raw).len()+8<raw.len() {vstd::bytes::spec_u64_to_le_bytes(raw.len() as u64)+c(raw)} else {raw}
}

spec fn bound(o:Captured,id:ObjectId,raw:Seq<u8>,scheme:root_wire::Scheme,limit:u64,
    c:spec_fn(Seq<u8>)->Seq<u8>,image:Seq<u8>) -> bool {
    &&& crate::verified_record::declared(raw,scheme,id) && raw.len()<=limit
    &&& o.body@==storage_bytes(raw,c)
    &&& o.flags==(if c(raw).len()+8<raw.len() {1u8} else {0u8})
    &&& image.subrange(o.start as int+72,o.start as int+72+o.body.len())==o.body@
}

#[verifier::spinoff_prover]
#[verifier::rlimit(30)]
fn submit<M:crate::positional_read::Media,S:crate::group_frontier::BufferedWal,H,F,Open,C:Fn(&[u8])->Vec<u8>>(
    sequence:u64,begin:&[u8],rows:&[(ObjectId,Vec<u8>)],root:&[u8],scheme:root_wire::Scheme,limit:u64,
    encode:C,compression:Ghost<spec_fn(Seq<u8>)->Seq<u8>>,sink:S,base:u64,chunk_size:usize,hash:H,
    checksum:Ghost<spec_fn(Seq<u8>)->[u8;32]>,finish:F,digest:Ghost<spec_fn(Seq<u8>)->[u8;32]>,
    reopen:Open,target:Ghost<spec_fn(M)->(int,Seq<u8>)>) -> (out:Result<Released<M>,SubmitError<M>>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,F:Fn(&[u8])->[u8;32]+Copy,Open:FnOnce(&S)->M,
    requires sequence!=0,sink.at_end(),sink.buffered_image().len()==base,
        288+begin.len()+raw_extent(rows@,rows.len() as nat)+root.len()<=usize::MAX,
        base as int+288+begin.len()+raw_extent(rows@,rows.len() as nat)+root.len()<=u64::MAX,
        forall|r:&[u8]| #[trigger] encode.requires((r,)),
        forall|r:&[u8],v:Vec<u8>| #[trigger] encode.ensures((r,),v) ==> v@==(compression@)(r@),
            forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
            forall|p:&[u8],v:[u8;32]| #[trigger] hash.ensures((physical::MAGIC,p.len() as u64,p),v) ==> v==(checksum@)(p@),
            forall|p:&[u8]| #[trigger] finish.requires((p,)),
            forall|p:&[u8],v:[u8;32]| #[trigger] finish.ensures((p,),v) ==> v==(digest@)(p@),
            forall|s:&S| #[trigger] reopen.requires((s,)),
            forall|s:&S,m:M| #[trigger] reopen.ensures((s,),m) ==> m.image()==s.stable_image() && (target@)(m)==s.wal_target(),
    ensures out matches Ok(r) ==> {
        &&& (target@)(r.media)==sink.wal_target() && r.media.image().take(base as int)==sink.buffered_image()
        &&& r.descriptor.begin==base && r.descriptor.offset as int+r.descriptor.length==r.media.image().len()
        &&& r.descriptor.marker==r.marker.marker()
        &&& ordered(rows@,rows.len() as nat) && r.objects.len()==rows.len() && r.roots.len()==1
        &&& r.marker.marker().counts.sequence==sequence && r.marker.marker().counts.objects==rows.len() && r.marker.marker().counts.roots==1
        &&& r.roots@[0].body@==root@ && r.media.image().subrange(r.roots@[0].start as int+72,r.roots@[0].start as int+72+root.len())==root@
        &&& forall|i:int| 0<=i<rows.len() ==> #[trigger] bound(r.objects@[i],rows@[i].0,rows@[i].1@,scheme,limit,compression@,r.media.image())
    },
    out matches Err(SubmitError::Rejected(Error::Identity(i))) ==> i<rows.len() && !crate::verified_record::declared(rows@[i as int].1@,scheme,rows@[i as int].0),
    out matches Err(SubmitError::Rejected(Error::Limit(i))) ==> i<rows.len() && rows@[i as int].1.len()>limit,
    out matches Err(SubmitError::Rejected(Error::Order(i))) ==> 0<i<rows.len() && !ObjectId::digest_before(rows@[i as int-1].0.digest(),rows@[i as int].0.digest()),
    out matches Err(SubmitError::Rejected(Error::Envelope(i))) ==> i<rows.len() && (compression@)(rows@[i as int].1@).len()+8>usize::MAX,
    out matches Err(SubmitError::StableReadback(stable)) ==>
        (target@)(stable.media)==sink.wal_target()
        && stable.media.image().take(base as int)==sink.buffered_image()
        && stable.descriptor.begin==base
        && stable.descriptor.offset as int+stable.descriptor.length==stable.media.image().len()
        && stable.descriptor.marker.counts.sequence==sequence
        && stable.descriptor.marker.counts.roots==1,
{
    let packed_rows=match pack_rows(rows,scheme,limit,encode,compression) {
        Ok(packed) => packed,
        Err(error) => return Err(SubmitError::Rejected(error)),
    };
    let stored=descriptors(&packed_rows);
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert forall|i:int| 0<=i<rows.len() implies (#[trigger] stored@[i]).body.len()<=rows@[i].1.len() by {
            assert(admitted(rows@,scheme,limit,compression@,packed_rows@,i));
        }
        fits(rows@,stored@,rows.len() as nat);
    }
    let r=match write_group(sequence,begin,&stored,root,sink,base,chunk_size,hash,checksum,finish,digest,reopen,target) {
        Ok(released) => released,
        Err(SealedWalError::Unconfirmed) => return Err(SubmitError::Rejected(Error::Io)),
        Err(SealedWalError::StableReadback(stable)) => return Err(SubmitError::StableReadback(stable)),
    };
    proof {
        assert forall|i:int| 0<=i<rows.len() implies #[trigger] bound(r.objects@[i],rows@[i].0,rows@[i].1@,scheme,limit,compression@,r.media.image()) by {
            assert(r.objects@[i].body@==stored@[i].body@);
            assert(admitted(rows@,scheme,limit,compression@,packed_rows@,i));
            assert(stored@[i].body@==packed_rows@[i].bytes());
        }
    }
    Ok(r)
}

fn fits_wal(begin:usize,root:usize,rows:&[(ObjectId,Vec<u8>)],base:u64) -> (fits:bool)
    ensures fits==(288+begin+root+raw_extent(rows@,rows.len() as nat)<=usize::MAX &&
        base as int+288+begin+root+raw_extent(rows@,rows.len() as nat)<=u64::MAX),
{
    let Some(start)=begin.checked_add(288) else {return false;};
    let Some(mut size)=start.checked_add(root) else {return false;};
    let mut i=0usize;
    while i<rows.len()
        invariant i<=rows.len(),size as int==288+begin+root+raw_extent(rows@,i as nat),
        decreases rows.len()-i,
    {
        proof {raw_extent_le(rows@,(i+1) as nat,rows.len() as nat);}
        let Some(head)=size.checked_add(72) else {return false;};
        let Some(next)=head.checked_add(rows[i].1.len()) else {return false;};
        size=next;
        i+=1;
    }
    base.checked_add(size as u64).is_some()
}

proof fn raw_extent_le(rows:Seq<(ObjectId,Vec<u8>)>,i:nat,n:nat)
    requires i<=n<=rows.len(),ensures raw_extent(rows,i)<=raw_extent(rows,n),
    decreases n-i,
{
    if i<n {raw_extent_le(rows,i,(n-1) as nat);}
}

spec fn refused(rows:Seq<(ObjectId,Vec<u8>)>,scheme:root_wire::Scheme,limit:u64,c:spec_fn(Seq<u8>)->Seq<u8>,error:Error) -> bool {
    match error {
        Error::Identity(i)=>i<rows.len() && !crate::verified_record::declared(rows[i as int].1@,scheme,rows[i as int].0),
        Error::Limit(i)=>i<rows.len() && rows[i as int].1.len()>limit,
        Error::Order(i)=>0<i<rows.len() && !ObjectId::digest_before(rows[i as int-1].0.digest(),rows[i as int].0.digest()),
        Error::Envelope(i)=>i<rows.len() && c(rows[i as int].1@).len()+8>usize::MAX,
        Error::Io=>true,
    }
}

enum SubmitError<M> { Rejected(Error), StableReadback(SyncedWal<M>) }
enum GraphError<M> { Closure(crate::closure_walk::Failure<ObjectId,ObjectId>), Capacity, Batch(Error), StableReadback(SyncedWal<M>) }

struct Publication<M> {
    wal_target:Ghost<(int,Seq<u8>)>, group:Released<M>, journal:crate::journal_transition::Record, rows:Ghost<Seq<(ObjectId,Vec<u8>)>>,
}

/// Journal all fresh declarations with the root chosen by the publication CAS.
/// Additional retained dependencies in the walk may already live on disk.
#[verifier::spinoff_prover]
#[verifier::rlimit(30)]
fn publish_fresh<M:crate::positional_read::Media,S:crate::group_frontier::BufferedWal,H,F,Open,C:Fn(&[u8])->Vec<u8>>(
    graph:&crate::hosted_kv_root_publication::Graph<Vec<u8>>,table:&BTreeMap<ObjectId,ObjectRecord>,version:crate::ObjectFormatVersion,
    owner:Owner,expected:Option<RootState>,prepared:&crate::root_transition::PreparedRoot<u64,RootState>,
    owner_name:Ghost<spec_fn(u64)->Seq<u8>>,scheme:root_wire::Scheme,
    sequence:u64,begin:&[u8],limit:u64,
    encode:C,compression:Ghost<spec_fn(Seq<u8>)->Seq<u8>>,sink:S,base:u64,chunk_size:usize,hash:H,
    checksum:Ghost<spec_fn(Seq<u8>)->[u8;32]>,finish:F,digest:Ghost<spec_fn(Seq<u8>)->[u8;32]>,
    reopen:Open,target:Ghost<spec_fn(M)->(int,Seq<u8>)>) -> (out:Result<Publication<M>,GraphError<M>>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,F:Fn(&[u8])->[u8;32]+Copy,Open:FnOnce(&S)->M,
    requires sequence!=0,sink.at_end(),sink.buffered_image().len()==base,graph.selected.binding().0@==owner.bytes(),
        graph.links(graph.selected.binding().0,prepared.binding().1,graph.records@[graph.component],version),
        (owner_name@)(prepared.binding().0)==owner.bytes(),
        prepared.binding().1==expected, prepared.binding().2==graph.selected.binding().2,
        prepared.binding().3@==crate::journal_transition::wire(owner.bytes(),scheme,expected,prepared.binding().2),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),vstd::laws_eq::obeys_concrete_eq::<ObjectRecord>(),
        btree_map_inv(table),btree_map_inv(&graph.records),
        forall|id:ObjectId| #[trigger] graph.records@.contains_key(id) ==> table@.contains_key(id) && table@[id]==graph.records@[id],
        forall|r:&[u8]| #[trigger] encode.requires((r,)),
        forall|r:&[u8],v:Vec<u8>| #[trigger] encode.ensures((r,),v) ==> v@==(compression@)(r@),
            forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
            forall|p:&[u8],v:[u8;32]| #[trigger] hash.ensures((physical::MAGIC,p.len() as u64,p),v) ==> v==(checksum@)(p@),
            forall|p:&[u8]| #[trigger] finish.requires((p,)),
            forall|p:&[u8],v:[u8;32]| #[trigger] finish.ensures((p,),v) ==> v==(digest@)(p@),
            forall|s:&S| #[trigger] reopen.requires((s,)),
            forall|s:&S,m:M| #[trigger] reopen.ensures((s,),m) ==> m.image()==s.stable_image() && (target@)(m)==s.wal_target(),
    ensures out matches Ok(p) ==> {
        let r=p.group;
        let replacement=graph.selected.binding().2;
        &&& (target@)(r.media)==sink.wal_target() && r.media.image().take(base as int)==sink.buffered_image()
        &&& r.descriptor.begin==base && r.descriptor.offset as int+r.descriptor.length==r.media.image().len()
        &&& r.descriptor.marker==r.marker.marker()
        &&& wal_mount_flush_matches(&p,prepared,owner_name@,sink.wal_target())
        &&& p.wal_target@==sink.wal_target() && ordered(p.rows@,p.rows@.len())
        &&& p.journal.principal@==owner.bytes() && p.journal.expected==prepared.binding().1 && p.journal.replacement==replacement
        &&& r.marker.marker().counts.sequence==sequence && r.marker.marker().counts.objects==graph.records.len() && r.marker.marker().counts.roots==1
        &&& r.roots.len()==1 && r.roots@[0].body@==crate::journal_transition::wire(owner.bytes(),scheme,prepared.binding().1,replacement)
        &&& r.media.image().subrange(r.roots@[0].start as int+72,r.roots@[0].start as int+72+r.roots@[0].body.len())==r.roots@[0].body@
        &&& r.objects.len()==graph.records.len()
        &&& crate::hosted_kv_root_publication::canonical_rows(graph,p.rows@,scheme)
        &&& forall|i:int| 0<=i<p.rows@.len() ==> #[trigger] bound(r.objects@[i],p.rows@[i].0,p.rows@[i].1@,scheme,limit,compression@,r.media.image())
    },
    out matches Err(GraphError::Closure(crate::closure_walk::Failure::Source(k,e))) ==> k==e && !table@.contains_key(k),
    out matches Err(GraphError::Closure(crate::closure_walk::Failure::Cycle(k))) ==> crate::closure_walk::reaches(
        table@.map_values(|r:ObjectRecord| crate::closure_walk::children(r.contents().3)),Set::empty(),k,k),
    !(out matches Err(GraphError::Closure(crate::closure_walk::Failure::Root(_)))),
    out matches Err(GraphError::Capacity) ==> exists|rs:Seq<(ObjectId,Vec<u8>)>| #[trigger] crate::hosted_kv_root_publication::canonical_rows(graph,rs,scheme) && {
        let root=crate::journal_transition::wire(owner.bytes(),scheme,prepared.binding().1,graph.selected.binding().2);
        let size=288+begin.len()+root.len()+raw_extent(rs,rs.len());
        size>usize::MAX || base as int+size>u64::MAX
    },
    !(out matches Err(GraphError::Batch(Error::Identity(_)))),
    out matches Err(GraphError::Batch(e)) ==> exists|rs:Seq<(ObjectId,Vec<u8>)>| #[trigger] crate::hosted_kv_root_publication::canonical_rows(graph,rs,scheme) &&
        refused(rs,scheme,limit,compression@,e),
    out matches Err(GraphError::StableReadback(stable)) ==>
        (target@)(stable.media)==sink.wal_target()
        && stable.media.image().take(base as int)==sink.buffered_image()
        && stable.descriptor.begin==base
        && stable.descriptor.offset as int+stable.descriptor.length==stable.media.image().len()
        && stable.descriptor.marker.counts.sequence==sequence
        && stable.descriptor.marker.counts.roots==1,
{
    let rows=match crate::hosted_kv_root_publication::fresh_rows(graph,table,version,scheme) {Ok(r)=>r,Err(e)=>return Err(GraphError::Closure(e))};
    let name=owner.encode();
    let replacement = graph.selected.replacement();
    let root = prepared.journal().as_slice();
    if !fits_wal(begin.len(),root.len(),&rows,base) {
        assert(crate::hosted_kv_root_publication::canonical_rows(graph,rows@,scheme));
        return Err(GraphError::Capacity);
    }
    let ghost wal_target=sink.wal_target();
    let r=match submit(sequence,begin,&rows,root,scheme,limit,encode,compression,sink,base,chunk_size,hash,checksum,finish,digest,reopen,target) {
        Ok(r)=>r, Err(SubmitError::StableReadback(media))=>return Err(GraphError::StableReadback(media)),
        Err(SubmitError::Rejected(e))=>{
            proof {match e {Error::Identity(i)=>{
                    let (k,raw)=rows@[i as int];
                    assert(raw@==crate::recovered_record::encoding(scheme,k,graph.records@[k]));
                    assert(raw@.subrange(0,2) =~= scheme.algorithm@);
                    assert(raw@.subrange(2,4) =~= scheme.construction@);
                    assert(raw@.subrange(4,8) =~= seq![32u8,0,0,0]);
                    assert(raw@.subrange(8,40) =~= k.digest());
                    assert(false);
                },Error::Limit(_)=>{},Error::Order(_)=>{},Error::Envelope(_)=>{},Error::Io=>{}}
                assert(refused(rows@,scheme,limit,compression@,e));
                assert(crate::hosted_kv_root_publication::canonical_rows(graph,rows@,scheme));}
            return Err(GraphError::Batch(e));
        },
    };
    let journal=crate::hosted_acknowledged_root::parse_written(&r.roots[0].body,&name,scheme,expected,replacement);
    Ok(Publication{wal_target:Ghost(wal_target),group:r,journal,rows:Ghost(rows@)})
}

/// Publish the exact prepared root whose journal was released by the WAL flush.
fn acknowledge_published_root<M:crate::positional_read::Media>(
    publication:&Publication<M>, prepared:&crate::root_transition::PreparedRoot<u64,RootState>,
    owner_name:Ghost<spec_fn(u64)->Seq<u8>>,
    writer:&mut BTreeMap<u64,RootState>, objects_inserted:u64,
) -> (out:crate::commit_outcome::Acknowledged<commit_wire::WalCommitDescriptor>)
    requires btree_map_inv(old(writer)),obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),
        vstd::pervasive::obeys_clone_eq::<u64>(),
        (owner_name@)(prepared.binding().0)==publication.journal.principal@,
        prepared.binding().1==publication.journal.expected,
        prepared.binding().2==publication.journal.replacement,
        publication.group.roots.len()==1,
        prepared.binding().3@==publication.group.roots@[0].body@,
    ensures btree_map_inv(final(writer)),
        out.binding().0.binding()==(publication.journal.replacement,objects_inserted),
        out.binding().1==Some(publication.group.descriptor),
        final(writer)@==old(writer)@.insert(prepared.binding().0,publication.journal.replacement),
{
    let (outcome,())=prepared.publish_outcome(writer,objects_inserted,|_,_,_|(),|_,_,_|());
    crate::commit_outcome::Acknowledged::new(outcome,Some(publication.group.descriptor))
}

/// Select the exact submitter and descriptor from the production batch pairing.
fn select_wal_mount_submission<P, R, W>(
    batch: crate::group_frontier::Published<Vec<crate::group_receipt::Accepted<P, R, ()>>>,
    descriptors: Vec<W>, index: usize,
) -> (out: Option<crate::group_receipt::Accepted<(P, Option<W>), R, ()>>)
    requires index < batch.batch().len(),
    ensures
        out.is_some() == (descriptors.len() == batch.batch().len()),
        out matches Some(row) ==> row.receipt == batch.batch()@[index as int].receipt
            && row.prepared == (batch.batch()@[index as int].prepared, Some(descriptors@[index as int])),
{
    let paired = crate::group_receipt::pair_publications(batch, Some(descriptors)).ok()?;
    let mut entries = paired.into_batch();
    let row = entries.remove(index);
    Some(row)
}

/// Observe ordered worker notifications and complete only the selected slot.
struct MountReceiptDelivery<T> {
    target: u64,
    slot: crate::group_receipt::Slot<T>,
}

impl<T> MountReceiptDelivery<T> {
    fn notify(&mut self, receipt: u64, result: T)
        ensures
            final(self).target == old(self).target,
            final(self).slot == if receipt == old(self).target
                && (old(self).slot is Waiting || old(self).slot is Promoted) {
                crate::group_receipt::Slot::Ready(result)
            } else { old(self).slot },
    {
        if receipt == self.target {
            let _ = self.slot.complete(result);
        }
    }
}

struct MountNotifications<T> {
    notifications: Vec<(u64, T)>,
}

impl<T> crate::group_receipt::Delivery<u64, T> for MountNotifications<T> {
    closed spec fn sent(&self) -> Seq<(u64, T)> { self.notifications@ }

    fn send(&mut self, receipt: u64, result: T) {
        self.notifications.push((receipt, result));
    }
}

/// Route a successful acknowledgement amid rejected peers through the
/// modeled notification sink. The caller slot cannot consume a peer result.
fn deliver_mount_ack_with_peers<T>(
    target: u64, before: u64, after: u64, ack: T, delivered: bool,
) -> (out: Option<T>)
    requires before != target, after != target,
    ensures out == if delivered { Some(ack) } else { None },
{
    use crate::group_receipt::{Action, Slot};
    use vstd::std_specs::iter::IteratorSpec;

    let mut channel = MountReceiptDelivery {
        target, slot: Slot::Waiting,
    };
    let mut batch = vec![(before, Err::<T, u8>(1))];
    if delivered {
        batch.push((target, Ok(ack)));
    }
    batch.push((after, Err(2)));
    let ghost submitted = batch@;
    let mut sink = MountNotifications { notifications: Vec::new() };
    crate::group_receipt::deliver(&mut sink, batch);
    assert(sink.notifications@ =~= submitted);
    let mut notices = sink.notifications.into_iter();
    let (recipient, result) = notices.next().unwrap();
    channel.notify(recipient, result);
    if delivered {
        let (recipient, result) = notices.next().unwrap();
        channel.notify(recipient, result);
    }
    let (recipient, result) = notices.next().unwrap();
    channel.notify(recipient, result);
    let Some(Action::Complete(Ok(received))) = channel.slot.poll() else { return None; };
    assert(channel.slot is Consumed);
    let repeated = channel.slot.poll();
    assert(repeated.is_none());
    Some(received)
}

spec fn watermark_observation_bytes(row: Result<Option<Vec<u8>>, u8>) -> Result<Option<Seq<u8>>, u8> {
    match row {
        Err(error) => Err(error),
        Ok(None) => Ok(None),
        Ok(Some(bytes)) => Ok(Some(bytes@)),
    }
}

spec fn decode_watermark_observation(row: Result<Option<Seq<u8>>, u8>) -> Result<Option<(u64, u64)>, u8> {
    match row {
        Err(error) => Err(error),
        Ok(None) => Ok(None),
        Ok(Some(bytes)) => Ok(crate::mount_watermark_codec::decoded_mount_watermark(bytes)),
    }
}

type WatermarkPoint = crate::memo_projection::PointProjection<Option<crate::ObjectId>>;

fn watermark_header_overlay<'a>(
    header: &'a (u64, RootState, &WatermarkPoint),
) -> (rows: &'a crate::overlay::OverlayMap)
    ensures rows == &header.2.overlay,
{
    &header.2.overlay
}

fn read_recovered_wal_record(
    recovered: &crate::hosted_recovered_roots::Loaded<u64>, id: crate::ObjectId,
    Ghost(media): Ghost<&Seq<u8>>, Ghost(locations): Ghost<&Map<crate::ObjectId, crate::ArenaLocation>>,
    scheme: crate::root_wire::Scheme,
) -> (out: Result<crate::ObjectRecord, u8>)
    requires
        crate::hosted_recovered_roots::retained(recovered, *media, *locations, scheme),
        obeys_cmp::<crate::ObjectId>(), obeys_cmp_concrete_eq::<crate::ObjectId>(),
    ensures out matches Ok(record) ==> recovered.records@.contains_key(id)
        && crate::hosted_journal_history::media_record(*media, (id, (*locations)[id]), scheme, record),
{
    let source = recovered.records.get(&id).ok_or(3u8)?;
    let copied = source.owned_record();
    proof {
        assert(crate::hosted_journal_history::media_record(*media, (id, (*locations)[id]), scheme, *source));
        crate::hosted_journal_history::copy_media_record(*media, (id, (*locations)[id]), scheme, source, &copied);
    }
    Ok(copied)
}

spec fn wal_mount_current(
    pending: Map<u64, RootState>, published: Map<u64, RootState>, system: u64,
) -> Option<RootState> {
    if pending.contains_key(system) { pending.get(system) } else { published.get(system) }
}

fn admit_wal_mount_root(
    pending: &BTreeMap<u64, RootState>, writer: &BTreeMap<u64, RootState>,
    system: u64, previous: RootState,
) -> (out: Result<(), u8>)
    requires btree_map_inv(pending), btree_map_inv(writer),
        obeys_cmp::<u64>(), obeys_cmp_concrete_eq::<u64>(),
    ensures
        out.is_ok() == (wal_mount_current(pending@, writer@, system) == Some(previous)
            && previous.generation.value() != u64::MAX),
        out == Err(4) <==> wal_mount_current(pending@, writer@, system) != Some(previous),
        out == Err(5) <==> wal_mount_current(pending@, writer@, system) == Some(previous)
            && previous.generation.value() == u64::MAX,
{
    match crate::root_transition::admit_current(pending, writer, &system, Some(previous)).1 {
        crate::root_transition::Advance::Conflict => Err(4),
        crate::root_transition::Advance::Overflow => Err(5),
        crate::root_transition::Advance::Next(_) => Ok(()),
    }
}

spec fn wal_mount_flush_matches<M: crate::positional_read::Media>(
    publication: &Publication<M>, prepared: &crate::root_transition::PreparedRoot<u64, RootState>,
    owner_name: spec_fn(u64) -> Seq<u8>, wal_target: (int, Seq<u8>),
) -> bool {
    &&& publication.wal_target@ == wal_target
    &&& owner_name(prepared.binding().0) == publication.journal.principal@
    &&& prepared.binding().1 == publication.journal.expected
    &&& prepared.binding().2 == publication.journal.replacement
    &&& publication.group.roots.len() == 1
    &&& prepared.binding().3@ == publication.group.roots@[0].body@
}

/// Release the advancing watermark only through the root and descriptor
/// returned by the checked WAL publication.
#[verifier::spinoff_prover]
#[verifier::rlimit(25)]
fn acknowledge_wal_mount_watermark<M: crate::positional_read::Media, S: crate::group_frontier::BufferedWal, H, F, Open, C, K, Check, V, Validate>(
    wal_graph: &crate::hosted_kv_root_publication::Graph<Vec<u8>>,
    table: &BTreeMap<ObjectId, ObjectRecord>, owner: Owner, wal_sequence: u64,
    begin: &[u8], limit: u64, encode: C, compression: Ghost<spec_fn(Seq<u8>) -> Seq<u8>>,
    sink: S, base: u64, chunk_size: usize, hash: H, checksum: Ghost<spec_fn(Seq<u8>) -> [u8; 32]>,
    finish: F, digest: Ghost<spec_fn(Seq<u8>) -> [u8; 32]>,
    reopen: Open, target: Ghost<spec_fn(M) -> (int, Seq<u8>)>,
    prepared: &crate::root_transition::PreparedRoot<u64, RootState>,
    owner_name: Ghost<spec_fn(u64) -> Seq<u8>>, writer: &mut BTreeMap<u64, RootState>,
    pending: &BTreeMap<u64, RootState>,
    graph: &crate::hosted_kv_root_publication::Graph<u64>, system: u64, previous: RootState,
    namespace: u64, sequence: u64, delivered: bool,
    point: &WatermarkPoint, validate: Validate,
    Ghost(projected): Ghost<Result<Option<Seq<u8>>, u8>>,
    retained: &crate::hosted_recovered_roots::Loaded<u64>,
    Ghost(media): Ghost<Seq<u8>>, Ghost(locations): Ghost<Map<crate::ObjectId, crate::ArenaLocation>>,
    scheme: crate::root_wire::Scheme, leaf: crate::ObjectId,
    Ghost(head): Ghost<crate::ObjectId>, Ghost(steps): Ghost<Seq<crate::delta_chain::Step>>,
    Ghost(end): Ghost<Option<crate::ObjectId>>, Ghost(check): Ghost<Check>,
    Ghost(levels): Ghost<Seq<Seq<crate::checkpoint_descent::Loaded>>>, Ghost(route): Ghost<Seq<int>>,
    Ghost(built): Ghost<Map<crate::ObjectId, crate::ObjectRecord>>,
    Ghost(source): Ghost<Seq<crate::checkpoint_entries::Row>>,
    stable_readback: &mut Option<SyncedWal<M>>,
    predecessor: &crate::delta_writer::DeltaPredecessor, totals: crate::checkpoint_totals::NodeTotals,
    version: crate::ObjectFormatVersion, Ghost(rows): Ghost<Seq<crate::delta_mutation::Mutation>>,
) -> (out: Result<Option<u64>, u8>)
    where Check: Fn(&[u8]) -> Option<K>, Validate: Fn(&[u8]) -> Result<(), V> + Copy,
        C: Fn(&[u8]) -> Vec<u8>, H: Fn([u8; 8], u64, &[u8]) -> [u8; 32] + Copy,
        F: Fn(&[u8]) -> [u8; 32] + Copy, Open: FnOnce(&S) -> M,
    requires
        btree_map_inv(pending), old(stable_readback).is_none(),
        wal_sequence!=0,sink.at_end(),sink.buffered_image().len()==base,wal_graph.selected.binding().0@==owner.bytes(),
        wal_graph.links(wal_graph.selected.binding().0,prepared.binding().1,wal_graph.records@[wal_graph.component],version),
        (owner_name@)(prepared.binding().0)==owner.bytes(),
        wal_graph.component == graph.component,
        wal_graph.records@ == graph.records@,
        prepared.binding().2==wal_graph.selected.binding().2,
        prepared.binding().3@==crate::journal_transition::wire(owner.bytes(),scheme,Some(previous),prepared.binding().2),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),vstd::laws_eq::obeys_concrete_eq::<ObjectRecord>(),
        btree_map_inv(table),btree_map_inv(&wal_graph.records),
        forall|id:ObjectId| #[trigger] wal_graph.records@.contains_key(id) ==> table@.contains_key(id) && table@[id]==wal_graph.records@[id],
        forall|r:&[u8]| #[trigger] encode.requires((r,)),
        forall|r:&[u8],v:Vec<u8>| #[trigger] encode.ensures((r,),v) ==> v@==(compression@)(r@),
            forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
            forall|p:&[u8],v:[u8;32]| #[trigger] hash.ensures((physical::MAGIC,p.len() as u64,p),v) ==> v==(checksum@)(p@),
            forall|p:&[u8]| #[trigger] finish.requires((p,)),
            forall|p:&[u8],v:[u8;32]| #[trigger] finish.ensures((p,),v) ==> v==(digest@)(p@),
            forall|s:&S| #[trigger] reopen.requires((s,)),
            forall|s:&S,m:M| #[trigger] reopen.ensures((s,),m) ==> m.image()==s.stable_image() && (target@)(m)==s.wal_target(),
        match point.overlay.value_at(crate::hosted_mount_generation::mount_watermark_address()) {
            None => {
                &&& retained.history@.get(system) matches Some(entry) && entry.0 == previous
                &&& projected matches Ok(Some(bytes)) ==> {
                    &&& crate::hosted_checkpoint_compaction::recovered_kv_head(retained, system, head)
                    &&& crate::hosted_checkpoint_compaction::authenticated_chain(
                        retained, media, locations, scheme, head, point.tree, steps.len() as u64,
                        version, check, crate::checkpoint_fold::chain_slots(steps), steps, end,
                    )
                    &&& !crate::checkpoint_fold::chain_slots(steps)
                        .contains_key(crate::hosted_mount_generation::mount_watermark_address())
                    &&& point.tree matches Some(tree)
                        && crate::hosted_checkpoint_cold_slot::retained_watermark_route(
                            retained, tree, leaf, levels, route, validate,
                        )
                    &&& crate::hosted_checkpoint_cold_slot::retained_watermark_row(
                        retained, media, locations, scheme, version, leaf, bytes,
                    )
                }
                &&& crate::hosted_recovered_roots::retained(retained, media, locations, scheme)
                &&& projected.is_ok()
                &&& point.tree matches Some(tree)
                    && crate::hosted_checkpoint_cold_slot::retained_watermark_route(
                        retained, tree, leaf, levels, route, validate,
                    )
                &&& obeys_cmp::<crate::ObjectId>() && obeys_cmp_concrete_eq::<crate::ObjectId>()
                &&& forall|address: &[u8]| #[trigger] validate.requires((address,))
                &&& forall|d: int| 0 <= d < route.len() ==> {
                    let page = #[trigger] levels[d][route[d]];
                    let id = page.object;
                    &&& retained.records@.contains_key(id) && built.contains_key(id)
                    &&& retained.records@[id].same_contents(&built[id])
                    &&& crate::checkpoint_record::parsed(&built[id], page.node, validate)
                }
                &&& built.contains_key(leaf)
                &&& crate::checkpoint_leaf_record::encoded(built[leaf], version, source)
                &&& crate::hosted_checkpoint_cold_slot::contains_watermark(source, namespace, 0)
                &&& forall|i: int| 0 <= i < source.len()
                    && (#[trigger] source[i]).key@ == crate::hosted_mount_generation::mount_watermark_address()
                    && source[i].value is Inline
                    ==> projected == Ok(Some(source[i].value->Inline_0@))
            },
            Some(None) => projected == Ok(None),
            Some(Some(value)) => projected == Ok(Some(value@)),
        },
        btree_map_inv(old(writer)), obeys_cmp::<u64>(), obeys_cmp_concrete_eq::<u64>(),
        vstd::pervasive::obeys_clone_eq::<u64>(),
        prepared.binding().0 == system,
        prepared.binding().1 == Some(previous),
        graph.links(system, Some(previous), graph.records@[graph.component], version),
        graph.selected.binding().2 == prepared.binding().2,
        sequence < u64::MAX, namespace < (1u64 << 58),
        crate::delta_writer::encodes(graph.records@[graph.component], version,
            predecessor.head, predecessor.depth, predecessor.bytes, rows, totals),
        rows.len() == 1, rows[0].key@ == crate::hosted_mount_generation::mount_watermark_address(),
        rows[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(bytes))
            && crate::mount_watermark_codec::decoded_mount_watermark(bytes@)
                == Some((namespace, (sequence + 1) as u64)),
    ensures
        btree_map_inv(final(writer)),
        final(stable_readback).is_some() == (out == Err(7)),
        *final(stable_readback) matches Some(stable) ==>
            (target@)(stable.media) == sink.wal_target()
            && stable.media.image().take(base as int) == sink.buffered_image()
            && stable.descriptor.begin == base
            && stable.descriptor.offset as int + stable.descriptor.length == stable.media.image().len()
            && stable.descriptor.marker.counts.sequence == wal_sequence
            && stable.descriptor.marker.counts.roots == 1,
        out matches Ok(Some(_)) ==> exists|publication: Publication<M>|
            #[trigger] wal_mount_flush_matches(&publication, prepared, owner_name@, sink.wal_target())
            && (target@)(publication.group.media) == sink.wal_target()
            && publication.group.descriptor.begin == base,
        out.is_ok() && out != Ok(None)
            && point.overlay.value_at(crate::hosted_mount_generation::mount_watermark_address()).is_none()
            ==> (projected matches Ok(Some(bytes))
                && (retained.history@.get(system) matches Some(entry) && entry.0 == previous)
                && crate::hosted_checkpoint_compaction::recovered_kv_head(retained, system, head)
                && crate::hosted_checkpoint_compaction::authenticated_chain(
                    retained, media, locations, scheme, head, point.tree, steps.len() as u64,
                    version, check, crate::checkpoint_fold::chain_slots(steps), steps, end,
                )
                && !crate::checkpoint_fold::chain_slots(steps)
                    .contains_key(crate::hosted_mount_generation::mount_watermark_address())
                && (point.tree matches Some(tree)
                    && crate::hosted_checkpoint_cold_slot::retained_watermark_route(
                        retained, tree, leaf, levels, route, validate,
                    ))
                && crate::hosted_checkpoint_cold_slot::retained_watermark_row(
                    retained, media, locations, scheme, version, leaf, bytes,
                )),
        final(writer)@ == if out.is_ok()
            && decode_watermark_observation(projected) == Ok(Some((namespace, sequence))) {
            old(writer)@.insert(system, prepared.binding().2)
        } else { old(writer)@ },
        out == if wal_mount_current(pending@, old(writer)@, system) != Some(previous) {
            Err(4)
        } else if previous.generation.value() == u64::MAX {
            Err(5)
        } else if out == Err(3) {
            Err(3)
        } else if (out == Err(6) || out == Err(7))
            && decode_watermark_observation(projected) == Ok(Some((namespace, sequence))) {
            out
        } else { match decode_watermark_observation(projected) {
            Err(error) => Err(error),
            Ok(current) => if delivered && current == Some((namespace, sequence)) {
                Ok(Some((sequence + 1) as u64))
            } else { Ok(None) },
        } },
{
    hide(crate::hosted_checkpoint_recovered_closure::row_route);
    hide(crate::checkpoint_record::parsed);
    hide(crate::hosted_checkpoint_cold_slot::retained_watermark_row);
    match admit_wal_mount_root(pending, writer, system, previous) {
        Ok(()) => {},
        Err(error) => return Err(error),
    }
    let address = crate::encoding::composite(b"system:control:mount-watermark", b"sequence-v1");
    assert(address@ == crate::hosted_mount_generation::mount_watermark_address());
    let key = address.as_slice();
    let header = (system, previous, point);
    let select_overlay = watermark_header_overlay;
    let ghost disk = &media;
    let ghost index = &locations;
    let ghost pages = &levels;
    let ghost path = &route;
    let ghost originals = &built;
    let ghost rows_on_disk = &source;
    let ghost expected_bytes = &projected;
    let checkpoint = |owner: &u64, root: RootState, tree: Option<crate::ObjectId>, key: &[u8]|
        -> (out: Result<Option<Vec<u8>>, u8>)
        requires *owner == system, root == previous, tree == point.tree,
            key@ == crate::hosted_mount_generation::mount_watermark_address(),
            point.overlay.value_at(key@).is_none(),
        ensures out == Err(3) || watermark_observation_bytes(out) == *expected_bytes,
    {
        let Some(tree) = tree else { return Err(3); };
        let load = |_: &u64, id: crate::ObjectId| -> (out: Result<crate::ObjectRecord, u8>)
            ensures out matches Ok(record) ==> retained.records@.contains_key(id)
                && crate::hosted_journal_history::media_record(*disk, (id, (*index)[id]), scheme, record),
        { read_recovered_wal_record(retained, id, Ghost(disk), Ghost(index), scheme) };
        let Ok(bytes) = crate::hosted_checkpoint_cold_slot::read_routed_mount_bytes(
            retained, owner, tree, key, version, scheme, load, validate,
            Ghost(disk), Ghost(index), Ghost(*pages), Ghost(*path),
            Ghost(*originals), Ghost(*rows_on_disk), namespace, 0,
        ) else { return Err(3); };
        proof {
            let row = choose|i: int| 0 <= i < rows_on_disk.len()
                && (#[trigger] (*rows_on_disk)[i]).key@ == key@
                && ((*rows_on_disk)[i].value matches crate::checkpoint_value::ValueSlot::Inline(value)
                    && value@ == bytes@);
            let stored = (*rows_on_disk)[row].value->Inline_0;
            assert(*expected_bytes == Ok(Some(stored@)));
        }
        Ok(Some(bytes))
    };
    let read_checkpoint = |header: &(u64, RootState, &WatermarkPoint), key: &[u8]|
        -> (out: Result<Option<Vec<u8>>, u8>)
        requires header.0 == system, header.1 == previous, header.2 == point,
            key@ == crate::hosted_mount_generation::mount_watermark_address(),
            point.overlay.value_at(key@).is_none(),
        ensures out == Err(3) || watermark_observation_bytes(out) == projected,
    {
        crate::related_selection::read_checkpoint(
            (), header.2.tree, header.2.boundary, key,
            |certificate: &Option<crate::ObjectId>| -> (root: Option<crate::ObjectId>)
                ensures root == *certificate,
            { *certificate },
            |_: (), tree: Option<crate::ObjectId>, key: &[u8], _: Option<crate::ObjectId>|
                -> (out: Result<Option<Vec<u8>>, u8>)
                requires checkpoint.requires((&header.0, header.1, tree, key)),
                ensures checkpoint.ensures((&header.0, header.1, tree, key), out),
            { checkpoint(&header.0, header.1, tree, key) },
            |_: (), tree: Option<crate::ObjectId>, key: &[u8]| -> (out: Result<Option<Vec<u8>>, u8>)
                requires checkpoint.requires((&header.0, header.1, tree, key)),
                ensures checkpoint.ensures((&header.0, header.1, tree, key), out),
            { checkpoint(&header.0, header.1, tree, key) },
        )
    };
    let observed = crate::related_selection::read_captured_projection(
        &header, key, select_overlay, read_checkpoint,
    );
    proof {
        let actual = choose|rows: &crate::overlay::OverlayMap|
            #[trigger] select_overlay.ensures((&header,), rows)
            && match rows.value_at(key@) {
                None => read_checkpoint.ensures((&header, key), observed),
                Some(None) => observed == Ok(None),
                Some(Some(value)) => observed matches Ok(Some(bytes)) && bytes@ == value@,
            };
        assert(actual == &point.overlay);
        match point.overlay.value_at(address@) {
            None => {
                assert(key@ == crate::hosted_mount_generation::mount_watermark_address());
                assert(read_checkpoint.ensures((&header, key), observed));
                assert(observed == Err(3) || watermark_observation_bytes(observed) == projected);
            },
            Some(None) => {
                assert(observed == Ok(None));
                assert(watermark_observation_bytes(observed) == projected);
            },
            Some(Some(value)) => {
                assert(observed matches Ok(Some(bytes)) && bytes@ == value@);
                assert(watermark_observation_bytes(observed) == projected);
            },
        }
    }
    let observed = observed?;
    let current = match &observed {
        Some(bytes) => crate::mount_watermark_codec::read_mount_watermark_bytes(bytes.as_slice()),
        None => None,
    };
    if current != Some((namespace, sequence)) { return Ok(None); }

    let ghost wal_target = sink.wal_target();
    let publication = match publish_fresh(
        wal_graph, table, version, owner, Some(previous), prepared, owner_name, scheme,
        wal_sequence, begin, limit, encode, compression, sink, base, chunk_size,
        hash, checksum, finish, digest, reopen, target,
    ) {
        Ok(flushed) => flushed,
        Err(GraphError::StableReadback(media)) => {
            *stable_readback = Some(media);
            return Err(7);
        },
        Err(_) => return Err(6),
    };
    proof {
        assert(wal_mount_flush_matches(&publication, prepared, owner_name@, wal_target));
        assert(exists|flushed: Publication<M>|
            #[trigger] wal_mount_flush_matches(&flushed, prepared, owner_name@, wal_target)
            && (target@)(flushed.group.media) == wal_target
            && flushed.group.descriptor.begin == base);
    }

    let submissions = vec![crate::group_receipt::Accepted {
        prepared, receipt: system, observer: (),
    }];
    let batch = crate::group_frontier::Published::from_bound_batch(submissions);
    let descriptors = vec![publication.group.descriptor];
    let selected = select_wal_mount_submission(batch, descriptors, 0).unwrap();
    assert(selected.receipt == system && selected.prepared.0 == prepared);
    let descriptor = selected.prepared.1.unwrap();
    let ack = acknowledge_published_root(&publication, selected.prepared.0, owner_name, writer, 0);
    let peer = if selected.receipt == 0 { 1 } else { 0 };
    let Some(received) = deliver_mount_ack_with_peers(selected.receipt, peer, peer, ack, delivered)
    else { return Ok(None); };
    crate::hosted_kv_root_publication::finish_watermark_from_durable_ack(
        graph, &system, previous, namespace, sequence, received, descriptor,
        true, observed,
        predecessor, totals, version, Ghost(rows),
    )
}

spec fn table_wal_object<D: Fn(&[u8], usize) -> Option<Vec<u8>>>(
    captured: Captured, records: Map<ObjectId, ObjectRecord>, scheme: root_wire::Scheme,
    limit: u64, decode: D,
) -> bool {
    exists|id: ObjectId| {
        let body = crate::recovered_record::encoding(scheme, id, records[id]);
        &&& #[trigger] records.contains_key(id)
        &&& body.len() <= limit
        &&& (captured.flags == 0 && body == captured.body@
            || captured.flags == 1 && captured.body.len() >= 8
                && captured.body@.take(8) == vstd::bytes::spec_u64_to_le_bytes(body.len() as u64)
                && exists|block: &[u8], expanded: Vec<u8>|
                    block@ == captured.body@.skip(8) && expanded@ == body
                    && #[trigger] decode.ensures((block, body.len() as usize), Some(expanded)))
    }
}

/// Confirm that an existing index entry names these exact canonical bytes
/// before replay skips appending the object.
#[verifier::spinoff_prover]
fn retained_arena_matches<M, H>(
    media: &M, loc: crate::ArenaLocation, canonical: &[u8], hash: H,
) -> (out: bool)
    where M: crate::positional_read::Media, H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires hash.requires((crate::arena_frame::ARENA_MAGIC, canonical.len() as u64, canonical)),
    ensures out ==> arena_entry(loc, canonical@, media.image(), 0)
        && crate::arena_frame::hashed(hash, crate::arena_frame::ARENA_MAGIC, canonical@, loc.checksum),
{
    use crate::arena_frame as frame;
    if canonical.len() as u64 != loc.payload_len { return false; }
    let checksum = hash(frame::ARENA_MAGIC, loc.payload_len, canonical);
    if checksum.as_slice() != loc.checksum.as_slice() { return false; }
    let Some(size) = 52usize.checked_add(canonical.len()) else { return false; };
    let mut observed = Vec::new();
    if observed.try_reserve_exact(size).is_err() { return false; }
    observed.resize(size, 0u8);
    if crate::positional_read::exact(media, loc.offset, observed.as_mut_slice()).is_err() {
        return false;
    }
    let header = frame::header(frame::ARENA_MAGIC, frame::FRAME_VERSION, loc.payload_len, checksum);
    if &observed[..52] != header.as_slice() || &observed[52..] != canonical { return false; }
    proof {
        assert(checksum =~= loc.checksum);
        assert(observed@ == frame::header_bytes(
            frame::ARENA_MAGIC, frame::FRAME_VERSION, loc.payload_len, loc.checksum,
        ) + canonical@) by {
            assert(observed@.take(52) =~= header@);
            assert(observed@.skip(52) =~= canonical@);
            assert(observed@ =~= observed@.take(52) + observed@.skip(52));
        }
        assert(crate::arena_frame::hashed(hash, frame::ARENA_MAGIC, canonical@, loc.checksum));
    }
    true
}

#[verifier::spinoff_prover]
fn validate_scanned_mount_objects<D, I, M, H>(
    captures: &[Captured], records: &BTreeMap<ObjectId, ObjectRecord>,
    present: &BTreeMap<ObjectId, crate::ArenaLocation>, media: &M, arena_hash: H,
    scheme: root_wire::Scheme, limit: u64, decode: D, identify: I,
) -> (out: Option<(Vec<(ObjectId, Vec<u8>)>, Ghost<Set<ObjectId>>)>)
    where D: Fn(&[u8], usize) -> Option<Vec<u8>>, I: Fn(&ObjectRecord) -> ObjectId + Copy,
        M: crate::positional_read::Media, H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires
        btree_map_inv(present),
        crate::closure_load::Preload(records).valid(),
        forall|bytes: &[u8]| #[trigger] arena_hash.requires((crate::arena_frame::ARENA_MAGIC, bytes.len() as u64, bytes)),
        forall|bytes: &[u8], size: usize| #[trigger] decode.requires((bytes, size)),
        forall|record: &ObjectRecord| #[trigger] identify.requires((record,)),
    ensures out matches Some((rows, reused)) ==> {
        &&& forall|id: ObjectId| #[trigger] reused@.contains(id) ==> records@.contains_key(id)
            && present@.contains_key(id) && arena_entry(present@[id],
                crate::recovered_record::encoding(scheme, id, records@[id]), media.image(), 0)
        &&& forall|i: int| 0 <= i < captures.len()
            ==> #[trigger] table_wal_object(captures@[i], records@, scheme, limit, decode)
        &&& forall|i: int, j: int| 0 <= i < j < rows.len()
            ==> (#[trigger] rows@[i].0) != (#[trigger] rows@[j].0)
        &&& forall|i: int| 0 <= i < rows.len() ==> {
            let row = #[trigger] rows@[i];
            records@.contains_key(row.0) && !present@.contains_key(row.0)
                && row.1@ == crate::recovered_record::encoding(scheme, row.0, records@[row.0])
        }
    },
{
    let mut seen = std::collections::BTreeSet::new();
    let ghost mut reused = Set::<ObjectId>::empty();
    let mut missing = Vec::<(ObjectId, Vec<u8>)>::new();
    let mut i = 0;
    while i < captures.len()
        invariant
            btree_map_inv(present), btree_set_inv(&seen),
            forall|id: ObjectId| #[trigger] reused.contains(id) ==> records@.contains_key(id)
                && present@.contains_key(id) && arena_entry(present@[id],
                    crate::recovered_record::encoding(scheme, id, records@[id]), media.image(), 0),
            forall|j: int, k: int| 0 <= j < k < missing.len()
                ==> (#[trigger] missing@[j].0) != (#[trigger] missing@[k].0),
            forall|j: int| 0 <= j < missing.len() ==> {
                let row = #[trigger] missing@[j];
                records@.contains_key(row.0) && seen@.contains(row.0) && !present@.contains_key(row.0)
                    && row.1@ == crate::recovered_record::encoding(scheme, row.0, records@[row.0])
            },
            i <= captures.len(), crate::closure_load::Preload(records).valid(),
            forall|bytes: &[u8]| #[trigger] arena_hash.requires((crate::arena_frame::ARENA_MAGIC, bytes.len() as u64, bytes)),
            forall|bytes: &[u8], size: usize| #[trigger] decode.requires((bytes, size)),
            forall|record: &ObjectRecord| #[trigger] identify.requires((record,)),
            forall|j: int| 0 <= j < i
                ==> #[trigger] table_wal_object(captures@[j], records@, scheme, limit, decode),
        decreases captures.len() - i,
    {
        let frame = &captures[i];
        let expanded;
        let bytes = match frame.flags {
            0 => frame.body.as_slice(),
            1 => {
                let (size, block) = storage::split(&frame.body)?;
                if size > limit { return None; }
                let size = usize::try_from(size).ok()?;
                expanded = decode(block, size)?;
                if expanded.len() != size { return None; }
                proof {
                    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
                    assert(frame.body@.take(8) == vstd::bytes::spec_u64_to_le_bytes(size as u64));
                    assert(exists|b: &[u8], v: Vec<u8>|
                        b@ == frame.body@.skip(8) && v@ == expanded@
                        && #[trigger] decode.ensures((b, expanded.len()), Some(v)));
                }
                expanded.as_slice()
            },
            _ => return None,
        };
        if bytes.len() as u64 > limit { return None; }
        let (id, _) = crate::recovered_record::recover(bytes, scheme, identify).ok()?;
        let existing = records.get(&id)?;
        let canonical = crate::verified_record::encode(scheme, id, existing).ok()?;
        if canonical.as_slice() != bytes { return None; }
        assert(canonical@ =~= bytes@);
        assert(table_wal_object(captures@[i as int], records@, scheme, limit, decode));
        let ghost prior_seen = seen@;
        let ghost prior_missing = missing@;
        if seen.contains(&id) { return None; }
        assert(!prior_seen.contains(id));
        seen.insert(id);
        assert(seen@ == prior_seen.insert(id));
        if let Some(location) = present.get(&id) {
            if !retained_arena_matches(media, *location, canonical.as_slice(), arena_hash) {
                return None;
            }
            proof { reused = reused.insert(id); }
        } else {
            missing.push((id, canonical));
            proof {
                assert forall|j: int| 0 <= j < prior_missing.len()
                    implies (#[trigger] prior_missing[j]).0 != id by {
                    assert(prior_seen.contains(prior_missing[j].0));
                }
            }
        }
        i += 1;
    }
    Some((missing, Ghost(reused)))
}

/// The closure walk can expand a record only from the synchronized replay
/// batch or from an exact read of its retained arena location.
struct MountReplaySource<'a, M, H> {
    records: &'a BTreeMap<ObjectId, ObjectRecord>,
    fresh: &'a BTreeMap<ObjectId, crate::ArenaLocation>,
    present: &'a BTreeMap<ObjectId, crate::ArenaLocation>,
    retained: &'a M,
    scheme: root_wire::Scheme,
    hash: H,
    checked: Ghost<Set<ObjectId>>,
}

impl<M: crate::positional_read::Media, H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy>
    Source<ObjectId> for MountReplaySource<'_, M, H>
{
    type Error = ObjectId;
    type View = (Map<ObjectId,ObjectRecord>,Map<ObjectId,crate::ArenaLocation>,
        Map<ObjectId,crate::ArenaLocation>, Seq<u8>, root_wire::Scheme);
    closed spec fn view_identity(&self) -> Self::View {
        (self.records@, self.fresh@, self.present@, self.retained.image(), self.scheme)
    }
    closed spec fn tracks_expansion(&self) -> bool { true }
    closed spec fn expanded(&self) -> Set<ObjectId> { self.checked@ }
    closed spec fn edges(&self) -> Map<ObjectId, Set<ObjectId>> {
        crate::closure_load::Preload(self.records).edges()
    }
    closed spec fn valid(&self) -> bool {
        &&& crate::closure_load::Preload(self.records).valid()
        &&& btree_map_inv(self.fresh)
        &&& btree_map_inv(self.present)
        &&& forall|bytes: &[u8]| #[trigger] self.hash.requires((
            crate::arena_frame::ARENA_MAGIC, bytes.len() as u64, bytes,
        ))
        &&& forall|id: ObjectId| #[trigger] self.checked@.contains(id)
            ==> self.records@.contains_key(id) && (self.fresh@.contains_key(id)
                || self.present@.contains_key(id) && arena_entry(self.present@[id],
                    crate::recovered_record::encoding(self.scheme, id, self.records@[id]),
                    self.retained.image(), 0))
    }
    closed spec fn failed(_graph: Map<ObjectId, Set<ObjectId>>, id: ObjectId, error: ObjectId) -> bool {
        error == id
    }
    closed spec fn commit(&self, _root: ObjectId) -> bool { true }
    closed spec fn root_failed(&self, _root: ObjectId, _error: ObjectId) -> bool { false }

    fn check_root(&mut self, _root: ObjectId) -> Result<(), ObjectId> { Ok(()) }

    fn expand(&mut self, id: ObjectId, stack: &mut Vec<crate::closure_walk::Work<ObjectId>>)
        -> (out: Result<(), ObjectId>)
    {
        let record = self.records.get(&id).ok_or(id)?;
        if !self.fresh.contains_key(&id) {
            let loc = self.present.get(&id).ok_or(id)?;
            let canonical = crate::verified_record::encode(self.scheme, id, record).map_err(|_| id)?;
            if !retained_arena_matches(self.retained, *loc, canonical.as_slice(), self.hash) {
                return Err(id);
            }
        }
        self.checked = Ghost(self.checked@.insert(id));
        crate::closure_walk::schedule(record.references(), stack);
        Ok(())
    }
}

/// Startup may sample the watermark only for the exact System root retained
/// by replay. This retains the row witness until the point read is checked.
struct ReplayedMountStartup {
    root: RootState,
    floor: crate::hosted_mount_generation::RecoveredMountFloor,
    row: Ghost<Seq<u8>>,
}

impl ReplayedMountStartup {
    spec fn valid(&self) -> bool {
        crate::mount_watermark_codec::decoded_mount_watermark(self.row@)
            == Some((self.floor.namespace,self.floor.sequence))
    }

    fn observe<H,E:Copy,Capture,Root,Read>(
        self, system: u64, capture: Capture, root: Root, read: Read, corrupt: E,
    ) -> (out: Result<crate::hosted_mount_generation::RecoveredMountFloor,E>)
        where Capture:FnOnce(u64)->Result<H,E>,
            Root:FnOnce(&H)->Option<RootState>,
            Read:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,E>,
        requires self.valid(), capture.requires((system,)),
            forall|header:&H| #[trigger] capture.ensures((system,),Ok(*header))
                ==> root.requires((header,)),
            forall|header:&H,key:&[u8]| key@==crate::hosted_mount_generation::mount_watermark_address()
                ==> #[trigger] read.requires((header,key)),
        ensures out matches Ok(floor) ==>
            floor.namespace==self.floor.namespace && floor.sequence==self.floor.sequence
            && exists|header:&H,key:&[u8],bytes:Vec<u8>|
                #[trigger] capture.ensures((system,),Ok(*header))
                && root.ensures((header,),Some(self.root))
                && key@==crate::hosted_mount_generation::mount_watermark_address()
                && #[trigger] read.ensures((header,key),Ok(Some(bytes))) && bytes@==self.row@,
    {
        crate::hosted_mount_generation::read_startup_mount_floor(
            system,self.root,self.floor,capture,root,read,corrupt,self.row,
        )
    }
}

/// Apply the single authenticated journal row if it is the exact prepared
/// mount transition. A conflicting recovered root leaves history untouched.
#[verifier::spinoff_prover]
fn fold_synced_mount_root<M:crate::positional_read::Media,H,F,D,I,A,Sum,Read,Open,K,Check,Journal>(
    stable: &SyncedWal<M>, prepared: &crate::root_transition::PreparedRoot<u64,RootState>,
    history: &mut BTreeMap<u64,(RootState,u64)>, records: &BTreeMap<ObjectId,ObjectRecord>,
    arena: &mut A, present: &BTreeMap<ObjectId, crate::ArenaLocation>, retained: &Read, arena_sum: Sum,
    journal: &mut Journal, caught: &mut std::collections::BTreeSet<u64>,
    journal_cursor: &mut u64, captured_end: u64,
    open_synced: Open, version: crate::ObjectFormatVersion, check: Check,
    namespace: u64, acknowledged: u64,
    system: u64, name: &[u8],
    prior: RootState, replacement: RootState, scheme: root_wire::Scheme,
    limit: u64, decode: D, identify: I,
    chunk_size: usize, hash: H, checksum: Ghost<spec_fn(Seq<u8>)->[u8;32]>,
    finish: F, digest: Ghost<spec_fn(Seq<u8>)->[u8;32]>,
) -> (out: Option<(bool, Ghost<(Seq<Captured>, Set<ObjectId>, Set<ObjectId>)>, BTreeMap<ObjectId,crate::ArenaLocation>, Option<A::Container>, (ObjectId,ObjectId,u64), Option<(RootState,ObjectId,ObjectId,u64)>, ReplayedMountStartup)>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy, F:FnOnce(&[u8])->[u8;32],
        D: Fn(&[u8], usize) -> Option<Vec<u8>>, I: Fn(&ObjectRecord) -> ObjectId + Copy,
        A: crate::arena_frame::ReplayArena, Read: crate::positional_read::Media, Open: FnOnce(&A, &Option<A::Container>) -> Option<Read>,
        Sum: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        Check: Fn(&[u8])->Option<K>+Copy,
        Journal: crate::folded_scan::Reader,
    requires
        *old(journal_cursor)<=captured_end, btree_set_inv(old(caught)),
        vstd::pervasive::obeys_clone_eq::<u64>(),
        forall|key: &[u8]| #[trigger] check.requires((key,)),
        forall|arena: &A, container: &Option<A::Container>|
            #[trigger] open_synced.requires((arena,container)),
        forall|arena: &A, container: &Option<A::Container>, media: Read|
            #[trigger] open_synced.ensures((arena,container),Some(media)) ==>
                media.target()==arena.target() && media.image()==arena.image(),
        obeys_cmp::<Vec<u8>>(), vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        btree_map_inv(present),
        retained.target() == old(arena).target(), retained.image() == old(arena).stable(),
        old(arena).image().len() <= u64::MAX, old(arena).target() != stable.media.target(),
        forall|n: u64, b: &[u8]| #[trigger] arena_sum.requires((crate::arena_frame::ARENA_MAGIC,n,b)),
        forall|bytes: &[u8], size: usize| #[trigger] decode.requires((bytes, size)),
        forall|record: &ObjectRecord| #[trigger] identify.requires((record,)),
        btree_map_inv(old(history)), obeys_cmp::<u64>(), obeys_cmp_concrete_eq::<u64>(),
        crate::closure_load::Preload(records).valid(), name.len()<u64::MAX,
        prepared.binding().0==system, prepared.binding().1==Some(prior), prepared.binding().2==replacement,
        prepared.binding().3@==crate::journal_transition::wire(name@,scheme,Some(prior),replacement),
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|p:&[u8],v:[u8;32]| #[trigger] hash.ensures((physical::MAGIC,p.len() as u64,p),v)
            ==> v==(checksum@)(p@),
        forall|p:&[u8]| #[trigger] finish.requires((p,)),
        forall|p:&[u8],v:[u8;32]| #[trigger] finish.ensures((p,),v) ==> v==(digest@)(p@),
    ensures
        btree_map_inv(final(history)), btree_set_inv(final(caught)),
        final(journal).frames()==old(journal).frames(),
        *old(journal_cursor)<=*final(journal_cursor)<=captured_end,
        out matches Some((_, _, successor_index, _, (_,_,historical_sequence), Some((successor,state,head,sequence)), startup)) ==> {
            let needle = prepared.binding().3@;
            let frames = old(journal).frames();
            &&& final(history)@ == old(history)@
            &&& old(history)@.get(system) matches Some(entry)
                && entry.0==successor && successor.generation.value()>replacement.generation.value()
            &&& sequence >= historical_sequence
            &&& startup.floor.namespace==namespace && startup.floor.sequence==sequence
            &&& startup.root==successor
            &&& replayed_header_record(successor.commit, records@, successor_index@, present@, scheme, final(arena).image())
            &&& crate::header_graph::state_edge(records@[successor.commit]) matches Some(edge)
                && edge.fields() == (b"state"@,state,crate::ReferenceKind::Owns)
            &&& crate::header_graph::kv_edge(records@[state]) matches Some(edge)
                && edge.fields() == (b"kv"@,head,crate::ReferenceKind::Owns)
            &&& exists|path: Seq<u64>, at: u64|
                #[trigger] crate::folded_scan::skipped(frames,path,*old(journal_cursor),at,needle)
                && frames.contains_key(at) && frames[at]==needle
                && *final(journal_cursor)==at as int+crate::arena_frame::WIDTH+needle.len()
        },
        final(arena).target() == old(arena).target(),
        out matches Some((_, _, index, container, (state, head, sequence), historical, startup)) ==> {
            &&& match container {
                None => final(arena).stable() == final(arena).image(),
                Some(handle) => (handle.container_id(), handle.region_id()) == final(arena).target()
                    && handle.durable_image() == final(arena).image(),
            }
            &&& acknowledged <= sequence
            &&& startup.floor.namespace==namespace && startup.floor.sequence>=acknowledged
            &&& startup.valid()
            &&& final(history)@.get(system) matches Some(entry) && entry.0==startup.root
            &&& historical.is_none() ==> startup.floor.sequence==sequence && startup.root==replacement
            &&& historical.is_none() ==> (final(history)@.get(system) matches Some(entry) && entry.0 == replacement)
            &&& crate::header_graph::state_edge(records@[replacement.commit]) matches Some(edge)
                && edge.fields() == (b"state"@,state,crate::ReferenceKind::Owns)
            &&& crate::header_graph::kv_edge(records@[state]) matches Some(edge)
                && edge.fields() == (b"kv"@,head,crate::ReferenceKind::Owns)
            &&& replayed_header_record(replacement.commit, records@, index@, present@, scheme, final(arena).image())
            &&& replayed_header_record(state, records@, index@, present@, scheme, final(arena).image())
            &&& replayed_header_record(head, records@, index@, present@, scheme, final(arena).image())
            &&& forall|id: ObjectId| #[trigger] index@.contains_key(id) ==> records@.contains_key(id)
                && !present@.contains_key(id) && arena_entry(index@[id],
                    crate::recovered_record::encoding(scheme, id, records@[id]),
                    final(arena).image(), old(arena).image().len())
        },
        final(history)@ == if (out matches Some((true, _, _, _, _, None, _))) {
            old(history)@.insert(system,(replacement,stable.descriptor.offset))
        } else { old(history)@ },
        (out matches Some((true, _, _, _, _, None, _))) ==> (old(history)@.get(system) matches Some(entry) && entry.0==prior),
        (out matches Some((false, _, _, _, _, None, _))) ==> (old(history)@.get(system) matches Some(entry) && entry.0==replacement),
        out matches Some((_, evidence, _, _, _, _, _)) ==> {
            &&& forall|i: int| 0 <= i < evidence@.0.len()
                ==> #[trigger] table_wal_object(evidence@.0[i], records@, scheme, limit, decode)
            &&& forall|id: ObjectId| #[trigger] evidence@.1.contains(id) ==> records@.contains_key(id)
                && present@.contains_key(id) && arena_entry(present@[id],
                    crate::recovered_record::encoding(scheme, id, records@[id]), old(arena).stable(), 0)
        },
        out matches Some((_, evidence, index, _, _, _, _)) ==> {
            &&& crate::closure_walk::closed(replacement.commit, Set::empty(),
                crate::closure_load::Preload(records).edges(), evidence@.2)
            &&& forall|id: ObjectId| #[trigger] evidence@.2.contains(id)
                ==> records@.contains_key(id) && (index@.contains_key(id)
                    || present@.contains_key(id) && arena_entry(present@[id],
                        crate::recovered_record::encoding(scheme, id, records@[id]), old(arena).stable(), 0))
        },
{
    let (_, body, objects) = scan_synced_wal(stable,chunk_size,hash,checksum,finish,digest)?;
    if body.as_slice() != prepared.journal().as_slice() { return None; }
    let (missing, reused) = validate_scanned_mount_objects(objects.as_slice(), records, present, retained, arena_sum, scheme, limit, decode, identify)?;
    let (index, flush) = append_fresh_arena(arena, missing.as_slice(), arena_sum).ok()?;
    let container = crate::arena_frame::finish_replayed(arena, flush).ok()?;
    assert(body@ =~= prepared.binding().3@);
    let record = crate::hosted_acknowledged_root::parse_written(
        body.as_slice(),name,scheme,Some(prior),replacement,
    );
    let descriptor = stable.descriptor;
    let bound = crate::wal_root_history::BoundJournal::bind(
        record.principal.as_slice(), record.expected, record.replacement, descriptor.offset,
        |encoded: &[u8]| -> (out: Option<u64>)
            ensures encoded@ == name@ ==> out==Some(system),
        { Some(system) },
        |_: &u64| -> (out: Vec<u8>) ensures out@==name@,
        {
            let mut canonical = Vec::new();
            canonical.extend_from_slice(name);
            assert(canonical@ =~= name@);
            canonical
        },
    )?;
    let mut source = MountReplaySource {
        records, fresh: &index, present, retained, scheme, hash: arena_sum, checked: Ghost(Set::empty()),
    };
    let ghost initial_view = source.view_identity();
    let known = std::collections::BTreeSet::new();
    let ghost original_cursor = *journal_cursor;
    let ghost original_frames = journal.frames();
    let historical = bound.historical(history,caught,journal,journal_cursor,captured_end,scheme).ok()?;
    proof {
        if historical {
            let needle = prepared.binding().3@;
            assert(exists|at: u64| #[trigger] original_frames.contains_key(at)
                && original_frames[at] == needle && original_cursor <= at
                && *journal_cursor == at as int + crate::arena_frame::WIDTH + needle.len());
        }
    }
    let Ok((seen, validated)) = bound.validate_replay(&mut source,&known,historical)
        else { return None; };
    proof {
        assert(known@ == Set::<ObjectId>::empty());
        assert(source.view_identity() == initial_view);
        assert(source.checked@ =~= seen@);
    }
    let reopened = open_synced(arena, &container)?;
    let mut candidate = BTreeMap::new();
    candidate.insert(system, (replacement, descriptor.offset));
    let selected = read_replayed_mount_head(
        &candidate, system, replacement, &index, present, records, &reopened, version, scheme, arena_sum,
    )?;
    let (sequence,row) = read_replayed_mount_watermark(
        selected.1, &index, present, records, &reopened, version, scheme, arena_sum,
        check, namespace, acknowledged,
    )?;
    let projection = (selected.0, selected.1, sequence);
    let Some(validated) = validated else {
        let successor = history.get(&system)?.0;
        let (state, head, effective, effective_row) = read_successor_mount_watermark(
            history, system, successor, &index, present, records, &reopened,
            version, scheme, arena_sum, check, namespace, sequence,
        )?;
        return Some((false, Ghost((objects@, reused@, seen@)), index, container,
            projection, Some((successor,state,head,effective)),
            ReplayedMountStartup { root:successor, floor:crate::hosted_mount_generation::RecoveredMountFloor { namespace, sequence:effective }, row:effective_row }));

    };
    let startup = ReplayedMountStartup { root:replacement, floor:crate::hosted_mount_generation::RecoveredMountFloor { namespace,sequence }, row };
    match validated.fold(history,scheme)? {
        crate::wal_root_history::Decision::Applied(_) => Some((true, Ghost((objects@, reused@, seen@)), index, container, projection, None, startup)),
        crate::wal_root_history::Decision::AlreadyPublished => Some((false, Ghost((objects@, reused@, seen@)), index, container, projection, None, startup)),
        crate::wal_root_history::Decision::Conflict(_) => None,
    }
}

/// Select the recovered System root from the folded history and reload its
/// header graph from the synchronized arena used by replay.
#[verifier::spinoff_prover]
fn read_replayed_mount_head<M, H>(
    history: &BTreeMap<u64,(RootState,u64)>, system: u64, expected: RootState,
    fresh: &BTreeMap<ObjectId,crate::ArenaLocation>,
    retained: &BTreeMap<ObjectId,crate::ArenaLocation>,
    records: &BTreeMap<ObjectId,ObjectRecord>, media: &M,
    version: crate::ObjectFormatVersion, scheme: root_wire::Scheme, hash: H,
) -> (out: Option<(ObjectId,ObjectId)>)
    where M: crate::positional_read::Media, H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires btree_map_inv(history), btree_map_inv(fresh), btree_map_inv(retained),
        crate::closure_load::Preload(records).valid(),
        obeys_cmp::<u64>(), obeys_cmp_concrete_eq::<u64>(),
        forall|n: u64, bytes: &[u8]| #[trigger] hash.requires((crate::arena_frame::ARENA_MAGIC,n,bytes)),
    ensures out matches Some((state, head)) ==> {
        &&& history@.get(system) matches Some(entry) && entry.0 == expected
        &&& crate::header_graph::state_edge(records@[expected.commit])
            matches Some(edge) && edge.fields() == (b"state"@,state,crate::ReferenceKind::Owns)
        &&& crate::header_graph::kv_edge(records@[state])
            matches Some(edge) && edge.fields() == (b"kv"@,head,crate::ReferenceKind::Owns)
        &&& replayed_header_record(expected.commit, records@, fresh@, retained@, scheme, media.image())
        &&& replayed_header_record(state, records@, fresh@, retained@, scheme, media.image())
        &&& replayed_header_record(head, records@, fresh@, retained@, scheme, media.image())
    },
{
    let selected = history.get(&system)?.0;
    if !selected.same(expected) { return None; }
    let load = |_: &u64, id: ObjectId| -> (out: Result<std::sync::Arc<ObjectRecord>, ()>)
        ensures out matches Ok(record) ==> record.same_contents(&records@[id])
            && replayed_header_record(id, records@, fresh@, retained@, scheme, media.image()),
    {
        let record = records.get(&id).ok_or(())?;
        let location = match fresh.get(&id) {
            Some(location) => location,
            None => retained.get(&id).ok_or(())?,
        };
        let canonical = crate::verified_record::encode(scheme, id, record)?;
        if !retained_arena_matches(media, *location, canonical.as_slice(), hash) { return Err(()); }
        Ok(std::sync::Arc::new(record.owned_record()))
    };
    let (graph, head) = crate::header_graph::read_kv(&system, selected, version, load).ok()?;
    let head = head?;
    let _component = load(&system, head).ok()?;
    proof {
        use crate::header_graph::{self, KV, STATE};
        use crate::hosted_kv_root_publication::same_selected_reference;
        assert(load.ensures((&system,expected.commit),Ok(graph.commit)));
        assert(load.ensures((&system,graph.state_id),Ok(graph.state)));
        same_selected_reference(graph.commit.contents().3, records@[expected.commit].contents().3,
            STATE@, 0, graph.commit.contents().3.len() as int);
        same_selected_reference(graph.state.contents().3, records@[graph.state_id].contents().3,
            KV@, 0, graph.state.contents().3.len() as int);
        assert(header_graph::state_edge(records@[expected.commit]) matches Some(edge)
            && edge.fields() == (STATE@, graph.state_id, crate::ReferenceKind::Owns));
        assert(header_graph::kv_edge(records@[graph.state_id]) matches Some(edge)
            && edge.fields() == (KV@, head, crate::ReferenceKind::Owns));
    }
    Some((graph.state_id, head))
}

spec fn replayed_header_record(
    id: ObjectId, records: Map<ObjectId,ObjectRecord>,
    fresh: Map<ObjectId,crate::ArenaLocation>, retained: Map<ObjectId,crate::ArenaLocation>,
    scheme: root_wire::Scheme, image: Seq<u8>,
) -> bool {
    let raw = crate::recovered_record::encoding(scheme, id, records[id]);
    &&& records.contains_key(id)
    &&& if fresh.contains_key(id) {
        arena_entry(fresh[id], raw, image, 0)
    } else {
        retained.contains_key(id) && arena_entry(retained[id], raw, image, 0)
    }
}

/// Read the watermark written by the exact replayed update. A reservation
/// writes one inline delta row at the System mount-watermark address.
#[verifier::spinoff_prover]
fn read_replayed_mount_watermark<M,H,K,Check>(
    head: ObjectId, fresh: &BTreeMap<ObjectId,crate::ArenaLocation>,
    retained: &BTreeMap<ObjectId,crate::ArenaLocation>,
    records: &BTreeMap<ObjectId,ObjectRecord>, media: &M,
    version: crate::ObjectFormatVersion, scheme: root_wire::Scheme, hash: H, check: Check,
    namespace: u64, acknowledged: u64,
) -> (out: Option<(u64,Ghost<Seq<u8>>)>)
    where M: crate::positional_read::Media, H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        Check: Fn(&[u8])->Option<K>+Copy,
    requires btree_map_inv(fresh), btree_map_inv(retained),
        crate::closure_load::Preload(records).valid(),
        forall|key: &[u8]| #[trigger] check.requires((key,)),
        forall|n: u64, bytes: &[u8]| #[trigger] hash.requires((crate::arena_frame::ARENA_MAGIC,n,bytes)),
    ensures out matches Some((sequence,row)) ==> {
        &&& acknowledged <= sequence
        &&& replayed_header_record(head, records@, fresh@, retained@, scheme, media.image())
        &&& exists|record: ObjectRecord, decoded: crate::delta_chain::Head|
            #[trigger] crate::projection_record::valid(
                &record, version, crate::projection_record::ROOT_LABEL, check, Ok(decoded),
            ) && record.same_contents(&records@[head])
            && match decoded {
                crate::delta_chain::Head::Delta { mutations, .. } =>
                    mutations.len()==1
                    && mutations@[0].key@==crate::hosted_mount_generation::mount_watermark_address()
                    && (mutations@[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(bytes))
                        && bytes@ == row@
                        && crate::mount_watermark_codec::decoded_mount_watermark(row@)==Some((namespace,sequence))),
                _ => false,
            }
    },
{
    let load = |_: &(), id: ObjectId| -> (out: Result<ObjectRecord, ()>)
        ensures out matches Ok(record) ==> record.same_contents(&records@[id])
            && replayed_header_record(id, records@, fresh@, retained@, scheme, media.image()),
    {
        let record = records.get(&id).ok_or(())?;
        let location = match fresh.get(&id) {
            Some(location) => location,
            None => retained.get(&id).ok_or(())?,
        };
        let canonical = crate::verified_record::encode(scheme, id, record)?;
        if !retained_arena_matches(media, *location, canonical.as_slice(), hash) { return Err(()); }
        Ok(record.owned_record())
    };
    let decoded = crate::projection_record::read_owned_at(
        &(), head, version, crate::projection_record::ROOT_LABEL, load, check,
    ).ok()?;
    let ghost selected = decoded;
    let crate::delta_chain::Head::Delta { mutations, .. } = decoded else { return None; };
    if mutations.len() != 1 { return None; }
    let address = crate::encoding::composite(b"system:control:mount-watermark", b"sequence-v1");
    let row = &mutations[0];
    if row.key.as_slice() != address.as_slice() { return None; }
    let Some(crate::checkpoint_value::ValueSlot::Inline(bytes)) = &row.value else { return None; };
    let (recovered_namespace, sequence) = crate::mount_watermark_codec::read_mount_watermark_bytes(bytes.as_slice())?;
    if recovered_namespace != namespace || sequence < acknowledged { return None; }
    assert(address@ == crate::hosted_mount_generation::mount_watermark_address());
    assert(row.key@ =~= address@);
    proof {
        let record = choose|record: ObjectRecord| #[trigger] load.ensures((&(),head),Ok(record))
            && crate::projection_record::valid(
                &record, version, crate::projection_record::ROOT_LABEL, check, Ok(selected),
            );
        assert(load.ensures((&(),head),Ok(record)));
        assert(crate::projection_record::valid(
            &record, version, crate::projection_record::ROOT_LABEL, check, Ok(selected),
        ));
    }
    Some((sequence,Ghost(bytes@)))
}

/// Resolve the latest watermark using newest-first delta precedence and
/// the checkpoint reached by that same component's predecessor chain.
#[verifier::spinoff_prover]
fn read_effective_replay_watermark<Read, Page>(
    system: u64, head: ObjectId, read: Read, page: Page, namespace: u64, floor: u64,
) -> (out: Option<(u64,Ghost<(Option<ObjectId>,Seq<crate::delta_chain::Step>,Option<ObjectId>,Seq<u8>)>)>)
    where Read: Fn(&u64,ObjectId)->Result<crate::delta_chain::Head,()>+Copy,
        Page: Fn((),ObjectId)->Result<((),crate::checkpoint_descent::Loaded),()>,
    requires obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<Vec<u8>>(), vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        forall|owner: &u64,id: ObjectId| #[trigger] read.requires((owner,id)),
        forall|state: (),id: ObjectId| #[trigger] page.requires((state,id)),
    ensures out matches Some((sequence,witness)) ==> {
        let (tree,steps,end,bytes) = witness@;
        let key = crate::hosted_mount_generation::mount_watermark_address();
        let updates = crate::checkpoint_fold::chain_slots(steps);
        &&& floor <= sequence
        &&& crate::mount_watermark_codec::decoded_mount_watermark(bytes)==Some((namespace,sequence))
        &&& exists|owner: &u64| *owner==system
            && #[trigger] crate::checkpoint_fold::follows(owner,Some(head),steps,end,read)
            && crate::checkpoint_fold::ends_at(owner,steps,end,tree,read)
        &&& if updates.contains_key(key) {
            updates[key]==Some(Ok(bytes))
        } else {
            tree matches Some(root) && exists|value:Vec<u8>| value@==bytes
                && #[trigger] crate::checkpoint_descent::finished((),root,key,page,
                    Ok(Some(crate::checkpoint_value::ValueSlot::Inline(value))))
        }
    },
{
    use crate::checkpoint_value::ValueSlot;
    broadcast use vstd::std_specs::btree::group_btree_axioms;
    let chain = crate::delta_chain::walk(&system,head,read).ok()?;
    let depth = u64::try_from(chain.newest_first.len()).ok()?;
    let updates = crate::checkpoint_fold::collect(&system,Some(head),chain.tree,depth,read).ok()?;
    let address = crate::encoding::composite(b"system:control:mount-watermark",b"sequence-v1");
    assert(address@==crate::hosted_mount_generation::mount_watermark_address());
    let slot;
    let overlay = updates.get(&address);
    let selected = match overlay {
        Some(row) => row.as_ref(),
        None => {
            slot = crate::checkpoint_descent::lookup((),chain.tree,address.as_slice(),page).ok()?;
            slot.as_ref()
        },
    };
    let Some(ValueSlot::Inline(bytes)) = selected else { return None; };
    let (observed, sequence) = crate::mount_watermark_codec::read_mount_watermark_bytes(bytes.as_slice())?;
    if observed != namespace || sequence < floor { return None; }
    let ghost (steps,end) = choose|steps:Seq<crate::delta_chain::Step>,end:Option<ObjectId>|
        #[trigger] crate::checkpoint_fold::follows(&system,Some(head),steps,end,read)
        && crate::checkpoint_fold::ends_at(&system,steps,end,chain.tree,read)
        && steps.len()==depth && updates.deep_view()==crate::checkpoint_fold::chain_slots(steps);
    proof {
        vstd::std_specs::btree::lemma_btree_map_deepview_dom(updates);
        assert(address.deep_view() =~= address@);
        let key = address@;
        let folded = crate::checkpoint_fold::chain_slots(steps);
        assert(updates.deep_view() == folded);
        if let Some(row) = overlay {
            assert(row matches Some(ValueSlot::Inline(data)) && data@ == bytes@);
            if let Some(value) = row {
                value.view_matches_slot();
            }
            assert(updates.deep_view()[key]==Some(Ok(bytes@)));
        } else {
            assert(!folded.contains_key(key));
            assert(chain.tree.is_some());
            assert(slot matches Some(ValueSlot::Inline(data)) && data@==bytes@);
        }
    }
    Some((sequence,Ghost((chain.tree,steps,end,bytes@))))
}

/// Read the selected successor rather than returning the historical
/// reservation as the live mount allocator floor.
#[verifier::spinoff_prover]
fn read_successor_mount_watermark<M,H,K,Check>(
    history: &BTreeMap<u64,(RootState,u64)>, system: u64, successor: RootState,
    fresh: &BTreeMap<ObjectId,crate::ArenaLocation>,
    retained: &BTreeMap<ObjectId,crate::ArenaLocation>,
    records: &BTreeMap<ObjectId,ObjectRecord>, media: &M,
    version: crate::ObjectFormatVersion, scheme: root_wire::Scheme, hash: H, check: Check,
    namespace: u64, floor: u64,
) -> (out: Option<(ObjectId,ObjectId,u64,Ghost<Seq<u8>>)>)
    where M: crate::positional_read::Media, H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        Check: Fn(&[u8])->Option<K>+Copy,
    requires btree_map_inv(history), btree_map_inv(fresh), btree_map_inv(retained),
        crate::closure_load::Preload(records).valid(),
        obeys_cmp::<u64>(), obeys_cmp_concrete_eq::<u64>(),
        obeys_cmp::<Vec<u8>>(), vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        forall|key: &[u8]| #[trigger] check.requires((key,)),
        forall|n: u64, bytes: &[u8]| #[trigger] hash.requires((crate::arena_frame::ARENA_MAGIC,n,bytes)),
    ensures out matches Some((state,head,sequence,row)) ==> {
        &&& sequence>=floor
        &&& crate::mount_watermark_codec::decoded_mount_watermark(row@)==Some((namespace,sequence))
        &&& history@.get(system) matches Some(entry) && entry.0==successor
        &&& replayed_header_record(successor.commit,records@,fresh@,retained@,scheme,media.image())
        &&& crate::header_graph::state_edge(records@[successor.commit])
            matches Some(edge) && edge.fields()==(b"state"@,state,crate::ReferenceKind::Owns)
        &&& crate::header_graph::kv_edge(records@[state])
            matches Some(edge) && edge.fields()==(b"kv"@,head,crate::ReferenceKind::Owns)
    },
{
    let (state,head) = read_replayed_mount_head(
        history,system,successor,fresh,retained,records,media,version,scheme,hash,
    )?;
    let load = |_: &u64,id:ObjectId| -> (out: Result<ObjectRecord,()>)
        ensures out matches Ok(record) ==> record.same_contents(&records@[id])
            && replayed_header_record(id,records@,fresh@,retained@,scheme,media.image()),
    {
        let record=records.get(&id).ok_or(())?;
        let location=match fresh.get(&id) {
            Some(location)=>location,
            None=>retained.get(&id).ok_or(())?,
        };
        let canonical=crate::verified_record::encode(scheme,id,record)?;
        if !retained_arena_matches(media,*location,canonical.as_slice(),hash) {return Err(());}
        Ok(record.owned_record())
    };
    let read=|owner:&u64,id:ObjectId| -> Result<crate::delta_chain::Head,()> {
        crate::projection_record::read_owned_at(
            owner,id,version,crate::projection_record::ROOT_LABEL,load,check,
        ).map_err(|_| ())
    };
    let validate=|key:&[u8]| -> Result<(),()> { check(key).map(|_| ()).ok_or(()) };
    let page=|_:(),id:ObjectId| -> Result<((),crate::checkpoint_descent::Loaded),()> {
        let record=load(&system,id)?;
        let handle=crate::checkpoint_record::read(id,&record,version,validate).map_err(|_| ())?;
        Ok(((),handle))
    };
    let (sequence,witness) = read_effective_replay_watermark(system,head,read,page,namespace,floor)?;
    Some((state,head,sequence,Ghost(witness@.3)))
}

enum RecoveryError<E,A,C> { Arena(ArenaError<A>), Compression(usize,E), References(usize), Closure(crate::frontier::JournalFlush<C>,crate::closure_walk::Failure<ObjectId,ObjectId>) }

spec fn codec_failure<E,D:Fn(&[u8],usize)->Result<Vec<u8>,E>>(block:Seq<u8>,size:usize,decode:D,error:E) -> bool {
    exists|b:&[u8]| b@==block && #[trigger] decode.ensures((b,size),Err(error))
}

proof fn same_children(a:Seq<crate::ObjectReference>,b:Seq<crate::ObjectReference>)
    requires a.len()==b.len(),forall|i:int| 0<=i<a.len() ==> #[trigger] a[i].fields()==b[i].fields(),
    ensures crate::closure_walk::children(a)==crate::closure_walk::children(b),
    decreases a.len(),
{
    if a.len()>0 {
        assert(a[0].fields()==b[0].fields());
        assert forall|i:int| 0<=i<a.skip(1).len() implies #[trigger] a.skip(1)[i].fields()==b.skip(1)[i].fields() by {
            assert(a.skip(1)[i]==a[i+1] && b.skip(1)[i]==b[i+1]);
        }
        same_children(a.skip(1),b.skip(1));
    }
}

/// Reconstruct the freshly declared part of the object table from the bodies
/// captured during stable WAL readback. Name each entry from its decoded fields.
#[verifier::spinoff_prover]
#[verifier::rlimit(35)]
#[verifier::loop_isolation(false)]
fn recover_closure<M:crate::positional_read::Media,E,D,H,A:crate::arena_frame::ReplayArena,F:Fn([u8;8],u64,&[u8])->[u8;32]+Copy>(
    p:&Publication<M>,Ghost(graph):Ghost<&crate::hosted_kv_root_publication::Graph<Vec<u8>>>,
    version:crate::ObjectFormatVersion,scheme:root_wire::Scheme,limit:u64,compression:Ghost<spec_fn(Seq<u8>)->Seq<u8>>,
    decode:D,hash:H,arena:&mut A,checksum:F)
    -> (out:Result<(BTreeMap<ObjectId,ObjectRecord>,ArenaReceipt<A::Container>),RecoveryError<E,A::Error,A::Container>>)
    where D:Fn(&[u8],usize)->Result<Vec<u8>,E>,H:Fn(&ObjectRecord)->[u8;32]+Copy,
    requires old(arena).image().len()<=u64::MAX,old(arena).target()!=p.wal_target@,
        ordered(p.rows@,p.rows@.len()),
        forall|n:u64,b:&[u8]| #[trigger] checksum.requires((crate::arena_frame::ARENA_MAGIC,n,b)),
        p.journal.replacement==graph.selected.binding().2,
        graph.links(graph.selected.binding().0,graph.selected.binding().1,graph.records@[graph.component],version),
        crate::hosted_kv_root_publication::canonical_rows(graph,p.rows@,scheme),
        p.group.objects.len()==p.rows@.len(),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        scheme.algorithm@!=seq![0u8,0u8],scheme.construction@!=seq![0u8,0u8],
        forall|i:int| 0<=i<p.rows@.len() ==> #[trigger] bound(p.group.objects@[i],p.rows@[i].0,p.rows@[i].1@,scheme,limit,compression@,p.group.media.image()),
        forall|id:ObjectId| #[trigger] graph.records@.contains_key(id) ==> ObjectRecord::labels_ordered(graph.records@[id].contents().3),
        forall|r:&ObjectRecord| #[trigger] hash.requires((r,)),
        forall|k:ObjectId,r:&ObjectRecord,d:[u8;32]| #[trigger] graph.records@.contains_key(k) &&
            crate::hosted_record_roundtrip::same_fields(*r,graph.records@[k]) && #[trigger] hash.ensures((r,),d) ==> d@==k.digest(),
        forall|b:&[u8],n:usize| #[trigger] decode.requires((b,n)),
        forall|i:int,b:&[u8],v:Vec<u8>| 0<=i<p.rows@.len() && b@==(compression@)(p.rows@[i].1@) &&
            #[trigger] decode.ensures((b,p.rows@[i].1.len()),Ok(v)) ==> v@==p.rows@[i].1@,
    ensures final(arena).target()==old(arena).target(),
        out matches Err(RecoveryError::Arena(ArenaError::Sync(e))) ==> A::sync_failed(old(arena).target(),e),
        ((out matches Ok((_,r)) && r.flush is StableFile) || (out matches Err(RecoveryError::Closure(crate::frontier::JournalFlush::StableFile,_)))) ==> final(arena).stable()==final(arena).image(),
        out matches Ok((t,receipt)) ==> receipt.covers(graph.records@,scheme,limit,checksum) &&
        receipt.target@==final(arena).target() && receipt.image@==final(arena).image() && receipt.start@==old(arena).image().len() &&
        final(arena).image().take(old(arena).image().len() as int)==old(arena).image() &&
        crate::closure_walk::closed(p.journal.replacement.commit,Set::empty(),
            crate::hosted_kv_root_publication::owning_edges(t@),t@.dom()) &&
        (exists|rank:Map<ObjectId,nat>| rank.dom()==t@.dom() && #[trigger] crate::closure_walk::ranked(
            crate::hosted_kv_root_publication::owning_edges(t@),Set::empty(),rank)) &&
        t@.dom()==graph.records@.dom() &&
        forall|k:ObjectId| #[trigger] t@.contains_key(k) ==> crate::hosted_record_roundtrip::same_fields(t@[k],graph.records@[k]),
        ((out matches Err(RecoveryError::References(_))) || (out matches Err(RecoveryError::Compression(_,_)))) ==> final(arena).image()==old(arena).image(),
        out matches Err(RecoveryError::Closure(_,_)) ==> final(arena).image().take(old(arena).image().len() as int)==old(arena).image() &&
            forall|i:int| 0<=i<p.rows@.len() ==> #[trigger] arena_contains(p.rows@[i].1@,final(arena).image(),old(arena).image().len()),
        out matches Err(RecoveryError::Arena(ArenaError::Append(crate::arena_frame::BatchError::Write(e)))) ==> A::write_failed(old(arena).target(),e),
        out matches Err(RecoveryError::Arena(ArenaError::Append(crate::arena_frame::BatchError::Seek(e)))) ==> old(arena).seek_failed(e) && final(arena).image()==old(arena).image(),
        out matches Err(RecoveryError::Arena(ArenaError::Append(crate::arena_frame::BatchError::Overflow))) ==> final(arena).image()==old(arena).image() &&
            (raw_extent(p.rows@,p.rows@.len())>isize::MAX || old(arena).image().len()+raw_extent(p.rows@,p.rows@.len())>u64::MAX),
        out matches Err(RecoveryError::Closure(_,crate::closure_walk::Failure::Source(k,e))) ==> k==e && !graph.records@.contains_key(k),
        out matches Err(RecoveryError::Closure(_,crate::closure_walk::Failure::Cycle(k))) ==> crate::closure_walk::reaches(
            graph.records@.map_values(|r:ObjectRecord| crate::closure_walk::children(r.contents().3)),Set::empty(),k,k),
        !(out matches Err(RecoveryError::Closure(_,crate::closure_walk::Failure::Root(_)))),
        out matches Err(RecoveryError::References(i)) ==> i<p.rows@.len() && graph.records@[p.rows@[i as int].0].contents().3.len()>0,
        out matches Err(RecoveryError::Compression(i,e)) ==> i<p.rows@.len() && p.group.objects@[i as int].flags==1 &&
            codec_failure((compression@)(p.rows@[i as int].1@),p.rows@[i as int].1.len(),decode,e),
{
    let mut table=BTreeMap::new();
    let mut payloads:Vec<(ObjectId,Vec<u8>)>=Vec::new();
    let mut i=0;
    while i<p.group.objects.len()
        invariant i<=p.rows@.len(),btree_map_inv(&table),payloads.len()==i,
            forall|j:int| 0<=j<i ==> (#[trigger] payloads@[j]).0==p.rows@[j].0 && payloads@[j].1@==p.rows@[j].1@,
            forall|k:ObjectId| #[trigger] table@.contains_key(k) ==> graph.records@.contains_key(k) &&
                crate::hosted_record_roundtrip::same_fields(table@[k],graph.records@[k]),
            forall|j:int| 0<=j<i ==> table@.contains_key(#[trigger] p.rows@[j].0),
        decreases p.rows@.len()-i,
    {
        let ghost id=p.rows@[i as int].0;
        let ghost witness=p.rows@[i as int].1;
        let ghost source=&graph.records@[id];
        let capture=&p.group.objects[i];
        assert(bound(*capture,id,witness@,scheme,limit,compression@,p.group.media.image()));
        let expanded;
        let bytes=if capture.flags==0 {capture.body.as_slice()} else {
            proof {
                vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
                assert(capture.flags==1);
                assert(capture.body@==vstd::bytes::spec_u64_to_le_bytes(witness.len() as u64)+(compression@)(witness@));
                assert(capture.body.len()>=8);
            }
            let (size,block)=storage::split(&capture.body).unwrap();
            proof {
                vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
                assert(capture.body@.take(8) =~= vstd::bytes::spec_u64_to_le_bytes(witness.len() as u64));
                assert(capture.body@.skip(8) =~= (compression@)(witness@));
            }
            expanded=match decode(block,size as usize) {
                Ok(v)=>v, Err(e)=>{
                    assert(decode.ensures((block,witness.len()),Err(e)));
                    assert(exists|b:&[u8]| b@==(compression@)(witness@) && #[trigger] decode.ensures((b,witness.len()),Err(e)));
                    assert(p.group.objects@[i as int].flags==1);
                    assert(exists|b:&[u8]| b@==(compression@)(p.rows@[i as int].1@) && #[trigger] decode.ensures((b,p.rows@[i as int].1.len()),Err(e)));
                    assert(codec_failure((compression@)(witness@),witness.len(),decode,e));
                    return Err(RecoveryError::Compression(i,e))
                },
            };
            expanded.as_slice()
        };
        proof {crate::hosted_record_roundtrip::canonical_shape(bytes@,*source,scheme,id);}
        let (key,record)=match crate::hosted_record_roundtrip::scan_written(bytes,Ghost(source),scheme,Ghost(id),hash) {
            Ok(row)=>row,Err(_)=>return Err(RecoveryError::References(i)),
        };
        table.insert(key,record);
        let mut payload=Vec::new();
        payload.extend_from_slice(bytes);
        payloads.push((key,payload));
        i+=1;
    }
    assert(table@.dom() =~= graph.records@.dom());
    proof {
        assert forall|j:int,k:int| 0<=j<k<payloads.len() implies (#[trigger] payloads@[j].0)!=(#[trigger] payloads@[k].0) by {
            assert(ObjectId::digest_before(p.rows@[j].0.digest(),p.rows@[k].0.digest()));
        }
    }
    proof {same_extent(payloads@,p.rows@,p.rows@.len());}
    let (index,flush)=match append_fresh_arena(arena,&payloads,checksum) {Ok(index)=>index,Err(e)=>return Err(RecoveryError::Arena(e))};
    proof {
        assert forall|k:ObjectId| #[trigger] index@.contains_key(k) == table@.contains_key(k) by {
            if index@.contains_key(k) {
                let j=choose|i:int| 0<=i<payloads.len() && #[trigger] payloads@[i].0==k;
                assert(p.rows@[j].0==k);
            }
            if table@.contains_key(k) {
                assert(graph.records@.contains_key(k));
                let j=choose|i:int| 0<=i<p.rows@.len() && #[trigger] p.rows@[i].0==k;
                assert(payloads@[j].0==k);
            }
        }
        assert(index@.dom() =~= table@.dom());
        assert forall|i:int| 0<=i<p.rows@.len() implies #[trigger] arena_contains(p.rows@[i].1@,arena.image(),old(arena).image().len()) by {
            let row=payloads@[i];
            assert(arena_entry(index@[row.0],row.1@,arena.image(),old(arena).image().len()));
        }
    }
    let receipt=ArenaReceipt{index,flush,target:Ghost(arena.target()),image:Ghost(arena.image()),
        start:Ghost(old(arena).image().len() as u64),order:Ghost(recovered_arena::keys(payloads@))};
    proof {
        assert forall|k:ObjectId| #[trigger] receipt.index@.contains_key(k) implies {
            let loc=receipt.index@[k];let src=graph.records@[k];let raw=crate::recovered_record::encoding(scheme,k,src);
            &&& ObjectRecord::labels_ordered(src.contents().3) && loc.payload_len<=limit
            &&& arena_entry(loc,raw,receipt.image@,0)
            &&& crate::arena_frame::hashed(checksum,crate::arena_frame::ARENA_MAGIC,raw,loc.checksum)
        } by {
            assert(graph.records@.contains_key(k));
            let i=choose|i:int| 0<=i<p.rows@.len() && #[trigger] p.rows@[i].0==k;
            let row=payloads@[i];
            assert(row.0==k && row.1@==p.rows@[i].1@);
            assert(bound(p.group.objects@[i],k,row.1@,scheme,limit,compression@,p.group.media.image()));
            assert(arena_entry(receipt.index@[k],row.1@,arena.image(),old(arena).image().len()));
            assert(crate::arena_frame::hashed(checksum,crate::arena_frame::ARENA_MAGIC,row.1@,receipt.index@[k].checksum));
        }
        assert(receipt.covers(graph.records@,scheme,limit,checksum));
    }
    let root=p.journal.replacement.commit;
    let ghost edges=table@.map_values(|r:ObjectRecord| crate::closure_walk::children(r.contents().3));
    proof {
        assert forall|k:ObjectId| #[trigger] table@.contains_key(k) implies
            crate::closure_walk::children(table@[k].contents().3)==crate::closure_walk::children(graph.records@[k].contents().3) by {
            same_children(table@[k].contents().3,graph.records@[k].contents().3);
        }
        assert(edges =~= graph.records@.map_values(|r:ObjectRecord| crate::closure_walk::children(r.contents().3)));
    }
    let rows=match crate::hosted_kv_root_publication::materialize::<Vec<u8>>(Ghost(graph),&table,root,version) {
        Ok(rows)=>rows,Err(e)=>return Err(RecoveryError::Closure(receipt.flush,e)),
    };
    proof {
        let ids=crate::closure_load::row_ids(rows@).to_set();
        assert(ids =~= table@.dom());
    }
    Ok((table,receipt))
}
}
