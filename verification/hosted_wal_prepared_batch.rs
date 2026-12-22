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
#[path = "hosted_wal_mount_restart.rs"]
mod wal_mount_restart;
#[path = "hosted_wal_checkpoint_readbacks.rs"]
mod checkpoint_readbacks;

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
    live: &mut std::collections::HashMap<u128,u64>, retired: u128,
    retired_sequence: u64, boot_floor: u64, allocation: u64, pending_id: bool,
) -> (out: Result<Option<u64>, u8>)
    where Check: Fn(&[u8]) -> Option<K>, Validate: Fn(&[u8]) -> Result<(), V> + Copy,
        C: Fn(&[u8]) -> Vec<u8>, H: Fn([u8; 8], u64, &[u8]) -> [u8; 32] + Copy,
        F: Fn(&[u8]) -> [u8; 32] + Copy, Open: FnOnce(&S) -> M,
    requires
        btree_map_inv(pending), old(stable_readback).is_none(),
        vstd::std_specs::hash::hash_map_inv(old(live)), !old(live)@.contains_key(retired),
        retired_sequence <= boot_floor <= sequence,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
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
        vstd::std_specs::hash::hash_map_inv(final(live)), !final(live)@.contains_key(retired),
        !(out matches Ok(Some(_))) ==> final(live)@ == old(live)@,
        out matches Ok(Some(next)) ==> final(live)@ == old(live)@
            || exists|id: u128| #[trigger] final(live)@.contains_key(id)
                && !pending_id && !old(live)@.contains_key(id)
                && final(live)@ == old(live)@.insert(id,allocation)
                && (id & 0x3fff_ffff_ffff_ffff) | (((id >> 64) & 3) << 62) == next as u128
                && (((id >> 80) << 10) | ((id >> 66) & 0x3ff)) == namespace as u128,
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
    let reserved = crate::hosted_kv_root_publication::finish_watermark_from_durable_ack(
        graph, &system, previous, namespace, sequence, received, descriptor,
        true, observed,
        predecessor, totals, version, Ghost(rows),
    )?;
    if let Some(next) = reserved {
        let id = crate::mount_watermark_codec::mount_namespaced_uuid(next,namespace);
        let published = crate::hosted_mount_id_history::publish_after_recovering_mount_sequence(
            live,retired,retired_sequence,boot_floor,next,id,allocation,pending_id,
        );
        if published {
            assert(live@ == old(live)@.insert(id,allocation));
        }
    }
    Ok(reserved)
}
/// Pair exactly the WAL descriptors covered by a successful group flush.
#[verifier::spinoff_prover]
pub(super) fn release_wal_checkpoint_tokens<R,B,W,Sync:FnOnce()->Result<u64,u8>>(
    group:crate::group_frontier::Published<Vec<crate::hosted_acknowledged_root::CheckpointEntry<R,B>>>,
    wal:Vec<W>,writer:BTreeMap<u64,RootState>,sync:Sync,
) -> (out:Option<Vec<(R,Result<(crate::commit_outcome::Acknowledged<
    crate::group_receipt::Publication<(),W>>,Option<(ObjectId,RootState)>),()>)>>)
    requires sync.requires(()),vstd::std_specs::btree::btree_map_inv(&writer),vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),vstd::pervasive::obeys_clone_eq::<u64>(),
    ensures wal.len()==group.batch().len()
            && (forall|result:Result<u64,u8>| #[trigger] sync.ensures((),result) ==> result==Ok(wal.len() as u64))
            ==> out.is_some(),
        out matches Some(done) ==> {
            let entries=group.batch();
            &&& sync.ensures((),Ok(wal.len() as u64))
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
    let accepted=group.into_batch();
    let count=accepted.len();
    let synced=crate::group_frontier::sync_descriptors(wal,count,sync).ok()??;
    let descriptors=crate::group_receipt::Publications::<(),W>::Wal(synced).into_entries();
    crate::hosted_acknowledged_root::release_checkpoint_tokens(crate::group_frontier::Published::from_bound_batch(accepted),descriptors,writer)
}


/// Use the commit descriptor from verified WAL readback for the checkpoint
/// receipt of the same prepared journal root.
#[verifier::spinoff_prover]
fn release_checkpoint_from_wal_readback<M:crate::positional_read::Media,R,B>(
    readback:&Publication<M>,
    entry:crate::hosted_acknowledged_root::CheckpointEntry<R,B>,
    writer:BTreeMap<u64,RootState>,
    Ghost(owner_name):Ghost<spec_fn(u64)->Seq<u8>>,
) -> (out:Option<(R,crate::commit_outcome::Acknowledged<
    crate::group_receipt::Publication<(),commit_wire::WalCommitDescriptor>>,
    Option<(ObjectId,RootState)>)>)
    requires btree_map_inv(&writer),obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),
        vstd::pervasive::obeys_clone_eq::<u64>(),
        wal_mount_flush_matches(readback,&entry.prepared.0,owner_name,readback.wal_target@),
    ensures out matches Some((receipt,ack,token)) ==>
        receipt==entry.receipt
        && ack.binding().0.binding().0==readback.journal.replacement
        && ack.binding().1==Some(crate::group_receipt::Publication::Wal(readback.group.descriptor))
        && token==match entry.prepared.1 {
            Some(commit) if commit==readback.journal.replacement.commit =>
                Some((commit,readback.journal.replacement)),
            _=>None,
        },
    out.is_some(),
{
    let batch=crate::group_frontier::Published::from_bound_batch(vec![entry]);
    let descriptor=readback.group.descriptor;
    let mut done=release_wal_checkpoint_tokens(batch,vec![descriptor],writer,
        || -> (out:Result<u64,u8>) ensures out==Ok(1u64), {Ok(1u64)},
    )?;
    let (receipt,result)=done.remove(0);
    let (ack,token)=result.ok()?;
    Some((receipt,ack,token))
}


}
