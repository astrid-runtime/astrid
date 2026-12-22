//! Bind each checkpoint completion to its own transaction on one reopened WAL.
use super::*;
use crate::hosted_acknowledged_root::CheckpointEntry;

verus! {

type Descriptor = commit_wire::WalCommitDescriptor;
type Receipt = crate::commit_outcome::Acknowledged<crate::group_receipt::Publication<(),Descriptor>>;
type Completion<R> = (R,Result<(Receipt,Option<(ObjectId,RootState)>),()>);

/// Collect readback descriptors in the order of the original prepared entries.
fn readback_descriptors<M:crate::positional_read::Media>(
    rows:&[Publication<M>],
) -> (out:Vec<Descriptor>)
    ensures out@==rows@.map_values(|row:Publication<M>| row.group.descriptor),
{
    let mut out=Vec::with_capacity(rows.len());
    let mut i=0;
    while i<rows.len()
        invariant i<=rows.len(),out.len()==i,
            forall|j:int| 0<=j<i ==> #[trigger] out@[j]==rows@[j].group.descriptor,
        decreases rows.len()-i,
    {
        out.push(rows[i].group.descriptor);
        i+=1;
    }
    assert(out@ =~= rows@.map_values(|row:Publication<M>| row.group.descriptor));
    out
}

#[verifier::spinoff_prover]
fn release_matched_readbacks<M:crate::positional_read::Media,R,B>(
    rows:&[Publication<M>],entries:Vec<CheckpointEntry<R,B>>,
    writer:BTreeMap<u64,RootState>,
    Ghost(name):Ghost<spec_fn(u64)->Seq<u8>>,Ghost(target):Ghost<(int,Seq<u8>)>,
    Ghost(image):Ghost<Seq<u8>>,
) -> (out:Option<Vec<Completion<R>>>)
    requires btree_map_inv(&writer),obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),
        vstd::pervasive::obeys_clone_eq::<u64>(),
        rows.len()==entries.len(),
        forall|i:int| 0<=i<rows.len() ==> wal_mount_flush_matches(
            &#[trigger] rows@[i],&entries@[i].prepared.0,name,target,
        ) && rows@[i].group.media.image()==image
            && rows@[i].group.media.target()==target
            && rows@[i].group.descriptor.offset as int+rows@[i].group.descriptor.length<=image.len(),
    ensures out.is_some(),
        out matches Some(done) ==> done.len()==entries.len()
        && forall|i:int| 0<=i<done.len() ==> {
            let row=rows@[i];
            let entry=entries@[i];
            let delivery=#[trigger] done@[i];
            &&& delivery.0==entry.receipt
            &&& delivery.1 matches Ok((ack,token))
            &&& ack.binding().0.binding().0==row.journal.replacement
            &&& ack.binding().1==Some(crate::group_receipt::Publication::Wal(row.group.descriptor))
            &&& row.group.media.target()==target && row.group.media.image()==image
            &&& row.group.descriptor.offset as int+row.group.descriptor.length<=image.len()
            &&& token==match entry.prepared.1 {
                Some(commit) if commit==row.journal.replacement.commit => Some((commit,row.journal.replacement)),
                _=>None,
            }
        },
{
    let descriptors=readback_descriptors(rows);
    let count=descriptors.len() as u64;
    let batch=crate::group_frontier::Published::from_bound_batch(entries);
    release_wal_checkpoint_tokens(batch,descriptors,writer,
        || -> (out:Result<u64,u8>) ensures out==Ok(count), {Ok(count)},
    )
}

/// Derive a descriptor's root bytes by scanning the reopened transaction,
/// then compare those bytes with the prepared entry before accepting it.
#[verifier::spinoff_prover]
fn scan_matching_checkpoint_root<M:crate::positional_read::Media,H,F>(
    stable:&SyncedWal<M>,prepared:&crate::root_transition::PreparedRoot<u64,RootState>,
    chunk_size:usize,hash:H,checksum:Ghost<spec_fn(Seq<u8>)->[u8;32]>,
    finish:F,digest:Ghost<spec_fn(Seq<u8>)->[u8;32]>,
) -> (out:Option<Vec<u8>>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,F:FnOnce(&[u8])->[u8;32],
    requires
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|p:&[u8],v:[u8;32]| #[trigger] hash.ensures((physical::MAGIC,p.len() as u64,p),v)
            ==> v==(checksum@)(p@),
        forall|p:&[u8]| #[trigger] finish.requires((p,)),
        forall|p:&[u8],v:[u8;32]| #[trigger] finish.ensures((p,),v) ==> v==(digest@)(p@),
    ensures out matches Some(bytes) ==> {
        let descriptor=stable.descriptor;
        &&& descriptor.begin<descriptor.offset
        &&& descriptor.offset as int+descriptor.length<=stable.media.image().len()
        &&& bytes@==stable.media.image().subrange(descriptor.begin as int,descriptor.offset as int+descriptor.length)
        &&& exists|rows:Seq<Record>,commit:Record,checked:CheckedMarker|
            #[trigger] receipt(bytes@,0,u64::MAX,checksum@,digest@,bytes.len(),checked,rows,commit)
            && checked.marker()==descriptor.marker
            && rows.last().next as int==descriptor.offset as int-descriptor.begin
            && selected(rows,WalRecordKind::Root).len()==1
            && selected(rows,WalRecordKind::Root)[0].body@==prepared.binding().3@
    },
{
    let (bytes,body,_)=scan_synced_wal(stable,chunk_size,hash,checksum,finish,digest)?;
    if body.as_slice()!=prepared.journal().as_slice() { return None; }
    assert(body@==prepared.binding().3@);
    Some(bytes)
}

}
