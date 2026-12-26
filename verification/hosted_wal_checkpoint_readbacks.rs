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

spec fn checkpoint_root_readback(
    bytes:&Vec<u8>,descriptor:Descriptor,image:Seq<u8>,journal:Seq<u8>,
    checksum:spec_fn(Seq<u8>)->[u8;32],digest:spec_fn(Seq<u8>)->[u8;32],
) -> bool {
    &&& descriptor.begin<descriptor.offset
    &&& descriptor.offset as int+descriptor.length<=image.len()
    &&& bytes@==image.subrange(descriptor.begin as int,descriptor.offset as int+descriptor.length)
    &&& exists|rows:Seq<Record>,commit:Record,checked:CheckedMarker|
        #[trigger] receipt(bytes@,0,u64::MAX,checksum,digest,bytes.len(),checked,rows,commit)
        && checked.marker()==descriptor.marker
        && rows.last().next as int==descriptor.offset as int-descriptor.begin
        && selected(rows,WalRecordKind::Root).len()==1
        && selected(rows,WalRecordKind::Root)[0].body@==journal
}

/// Derive a descriptor's root bytes by scanning the reopened transaction,
/// then compare those bytes with the prepared entry before accepting it.
#[verifier::spinoff_prover]
fn scan_matching_checkpoint_root<M:crate::positional_read::Media,H,F>(
    media:&M,descriptor:Descriptor,prepared:&crate::root_transition::PreparedRoot<u64,RootState>,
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
        &&& descriptor.begin<descriptor.offset
        &&& descriptor.offset as int+descriptor.length<=media.image().len()
        &&& bytes@==media.image().subrange(descriptor.begin as int,descriptor.offset as int+descriptor.length)
        &&& exists|rows:Seq<Record>,commit:Record,checked:CheckedMarker|
            #[trigger] receipt(bytes@,0,u64::MAX,checksum@,digest@,bytes.len(),checked,rows,commit)
            && checked.marker()==descriptor.marker
            && rows.last().next as int==descriptor.offset as int-descriptor.begin
            && selected(rows,WalRecordKind::Root).len()==1
            && selected(rows,WalRecordKind::Root)[0].body@==prepared.binding().3@
    },
{
    let (bytes,body,_)=scan_synced_wal(media,descriptor,chunk_size,hash,checksum,finish,digest)?;
    if body.as_slice()!=prepared.journal().as_slice() { return None; }
    assert(body@==prepared.binding().3@);
    Some(bytes)
}

/// Scan all prepared entries against one reopened image. Each result retains
/// the transaction range validated for that position in the submitted batch.
#[verifier::spinoff_prover]
fn scan_checkpoint_batch<M:crate::positional_read::Media,R,B,H,F>(
    media:&M,transactions:&[Descriptor],entries:&[CheckpointEntry<R,B>],
    Ghost(target):Ghost<(int,Seq<u8>)>,Ghost(image):Ghost<Seq<u8>>,
    chunk_size:usize,hash:H,checksum:Ghost<spec_fn(Seq<u8>)->[u8;32]>,
    finish:F,digest:Ghost<spec_fn(Seq<u8>)->[u8;32]>,
) -> (out:Option<Vec<(Descriptor,Vec<u8>)>>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,F:FnOnce(&[u8])->[u8;32]+Copy,
    requires
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|p:&[u8],v:[u8;32]| #[trigger] hash.ensures((physical::MAGIC,p.len() as u64,p),v)
            ==> v==(checksum@)(p@),
        forall|p:&[u8]| #[trigger] finish.requires((p,)),
        forall|p:&[u8],v:[u8;32]| #[trigger] finish.ensures((p,),v) ==> v==(digest@)(p@),
        media.image()==image,media.target()==target,
    ensures out matches Some(rows) ==> transactions.len()==entries.len() && rows.len()==entries.len()
        && forall|i:int| 0<=i<rows.len() ==> {
            let row=#[trigger] rows@[i];
            &&& row.0==transactions@[i]
            &&& checkpoint_root_readback(
                &row.1,row.0,image,entries@[i].prepared.0.binding().3@,checksum@,digest@,
            )
            &&& (i>0 ==> rows@[i-1].0.offset as int+rows@[i-1].0.length<=row.0.begin)
        },
{
    if transactions.len()!=entries.len() { return None; }
    let mut rows:Vec<(Descriptor,Vec<u8>)>=Vec::with_capacity(entries.len());
    let mut i=0;
    let mut last_end=0u64;
    while i<entries.len()
        invariant i<=entries.len(),transactions.len()==entries.len(),rows.len()==i,
            forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
            forall|p:&[u8],v:[u8;32]| #[trigger] hash.ensures((physical::MAGIC,p.len() as u64,p),v)
                ==> v==(checksum@)(p@),
            forall|p:&[u8]| #[trigger] finish.requires((p,)),
            forall|p:&[u8],v:[u8;32]| #[trigger] finish.ensures((p,),v) ==> v==(digest@)(p@),
            media.image()==image,
            i>0 ==> last_end as int==rows@[i-1].0.offset as int+rows@[i-1].0.length,
            forall|j:int| 0<=j<i ==> {
                let row=#[trigger] rows@[j];
                &&& row.0==transactions@[j]
                &&& checkpoint_root_readback(
                    &row.1,row.0,image,entries@[j].prepared.0.binding().3@,checksum@,digest@,
                )
                &&& (j>0 ==> rows@[j-1].0.offset as int+rows@[j-1].0.length<=row.0.begin)
            },
        decreases entries.len()-i,
    {
        let descriptor=transactions[i];
        if descriptor.begin<last_end { return None; }
        let end=descriptor.offset.checked_add(descriptor.length)?;
        let bytes=scan_matching_checkpoint_root(
            media,descriptor,&entries[i].prepared.0,chunk_size,hash,checksum,finish,digest,
        )?;
        assert(checkpoint_root_readback(
            &bytes,descriptor,image,entries@[i as int].prepared.0.binding().3@,checksum@,digest@,
        ));
        rows.push((descriptor,bytes));
        last_end=end;
        i+=1;
    }
    Some(rows)
}

/// Release a batch only after every prepared root was read back at its own
/// transaction range. Keep the readback witnesses with the completions.
#[verifier::spinoff_prover]
fn release_scanned_checkpoint_batch<M:crate::positional_read::Media,R,B,H,F>(
    media:&M,transactions:&[Descriptor],entries:Vec<CheckpointEntry<R,B>>,
    writer:BTreeMap<u64,RootState>,
    Ghost(target):Ghost<(int,Seq<u8>)>,Ghost(image):Ghost<Seq<u8>>,
    chunk_size:usize,hash:H,checksum:Ghost<spec_fn(Seq<u8>)->[u8;32]>,
    finish:F,digest:Ghost<spec_fn(Seq<u8>)->[u8;32]>,
) -> (out:Option<(Vec<Completion<R>>,Vec<(Descriptor,Vec<u8>)>)>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,F:FnOnce(&[u8])->[u8;32]+Copy,
    requires btree_map_inv(&writer),obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),
        vstd::pervasive::obeys_clone_eq::<u64>(),
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|p:&[u8],v:[u8;32]| #[trigger] hash.ensures((physical::MAGIC,p.len() as u64,p),v)
            ==> v==(checksum@)(p@),
        forall|p:&[u8]| #[trigger] finish.requires((p,)),
        forall|p:&[u8],v:[u8;32]| #[trigger] finish.ensures((p,),v) ==> v==(digest@)(p@),
        media.image()==image,media.target()==target,
    ensures out matches Some((done,rows)) ==>
        done.len()==entries.len() && rows.len()==entries.len() && transactions.len()==entries.len()
        && forall|i:int| 0<=i<done.len() ==> {
            let entry=entries@[i];
            let row=rows@[i];
            let completion=#[trigger] done@[i];
            let replacement=entry.prepared.0.binding().2;
            &&& row.0==transactions@[i]
            &&& checkpoint_root_readback(
                &row.1,row.0,image,entry.prepared.0.binding().3@,checksum@,digest@,
            )
            &&& (i>0 ==> rows@[i-1].0.offset as int+rows@[i-1].0.length<=row.0.begin)
            &&& completion.0==entry.receipt
            &&& completion.1 matches Ok((ack,token))
            &&& ack.binding().0.binding().0==replacement
            &&& ack.binding().1==Some(crate::group_receipt::Publication::Wal(row.0))
            &&& token==match entry.prepared.1 {
                Some(commit) if commit==replacement.commit => Some((commit,replacement)),
                _=>None,
            }
        },
{
    let rows=scan_checkpoint_batch(
        media,transactions,&entries,Ghost(target),Ghost(image),chunk_size,hash,checksum,finish,digest,
    )?;
    let mut descriptors=Vec::with_capacity(rows.len());
    let mut i=0;
    while i<rows.len()
        invariant i<=rows.len(),descriptors.len()==i,
            forall|j:int| 0<=j<i ==> #[trigger] descriptors@[j]==rows@[j].0,
        decreases rows.len()-i,
    {
        descriptors.push(rows[i].0);
        i+=1;
    }
    let count=descriptors.len() as u64;
    let group=crate::group_frontier::Published::from_bound_batch(entries);
    let done=release_wal_checkpoint_tokens(group,descriptors,writer,
        || -> (out:Result<u64,u8>) ensures out==Ok(count), {Ok(count)},
    )?;
    Some((done,rows))
}

/// Publish the buffered WAL, reopen that same target, and release the batch
/// only if every receipt can be traced to a scanned transaction in the append.
#[verifier::spinoff_prover]
fn publish_and_release_checkpoint_batch<
    S:crate::group_frontier::BufferedWal,M:crate::positional_read::Media,R,B,H,F,Open,
>(
    sink:S,submitted:&[u8],base:u64,transactions:&[Descriptor],
    entries:Vec<CheckpointEntry<R,B>>,writer:BTreeMap<u64,RootState>,reopen:Open,
    Ghost(before):Ghost<Seq<u8>>,chunk_size:usize,hash:H,
    checksum:Ghost<spec_fn(Seq<u8>)->[u8;32]>,
    finish:F,digest:Ghost<spec_fn(Seq<u8>)->[u8;32]>,
) -> (out:Option<(Vec<Completion<R>>,Vec<(Descriptor,Vec<u8>)>)>)
    where Open:FnOnce(&S)->M,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        F:FnOnce(&[u8])->[u8;32]+Copy,
    requires before.len()==base,base as int+submitted.len()<=u64::MAX,
        sink.buffered_image()==before+submitted@,
        forall|s:&S| #[trigger] reopen.requires((s,)),
        forall|s:&S,m:M| #[trigger] reopen.ensures((s,),m) ==>
            m.image()==s.stable_image() && m.target()==s.wal_target(),
        forall|i:int| 0<=i<transactions.len() ==> base<=(#[trigger] transactions@[i]).begin,
        btree_map_inv(&writer),obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),
        vstd::pervasive::obeys_clone_eq::<u64>(),
        forall|m:[u8;8],n:u64,p:&[u8]| #[trigger] hash.requires((m,n,p)),
        forall|p:&[u8],v:[u8;32]| #[trigger] hash.ensures((physical::MAGIC,p.len() as u64,p),v)
            ==> v==(checksum@)(p@),
        forall|p:&[u8]| #[trigger] finish.requires((p,)),
        forall|p:&[u8],v:[u8;32]| #[trigger] finish.ensures((p,),v) ==> v==(digest@)(p@),
    ensures out matches Some((done,rows)) ==>
        0<transactions.len() && done.len()==entries.len()
        && rows.len()==entries.len() && transactions.len()==entries.len()
        && forall|i:int| 0<=i<done.len() ==> {
            let entry=entries@[i];
            let row=rows@[i];
            let completion=#[trigger] done@[i];
            let replacement=entry.prepared.0.binding().2;
            &&& row.0==transactions@[i]
            &&& base<=row.0.begin
            &&& checkpoint_root_readback(
                &row.1,row.0,before+submitted@,entry.prepared.0.binding().3@,checksum@,digest@,
            )
            &&& (i>0 ==> rows@[i-1].0.offset as int+rows@[i-1].0.length<=row.0.begin)
            &&& completion.0==entry.receipt
            &&& completion.1 matches Ok((ack,token))
            &&& ack.binding().0.binding().0==replacement
            &&& ack.binding().1==Some(crate::group_receipt::Publication::Wal(row.0))
            &&& token==match entry.prepared.1 {
                Some(commit) if commit==replacement.commit => Some((commit,replacement)),
                _=>None,
            }
        },
{
    if transactions.is_empty() || transactions.len()!=entries.len() { return None; }
    let count=transactions.len() as u64;
    let ghost target=sink.wal_target();
    let (media,_)=sync_and_read_status(
        sink,count,submitted,base,reopen,Ghost(|m:M| m.target()),Ghost(before),
    ).ok()?;
    release_scanned_checkpoint_batch(
        &media,transactions,entries,writer,Ghost(target),Ghost(before+submitted@),
        chunk_size,hash,checksum,finish,digest,
    )
}

/// Each acknowledged transaction stays bound to its prepared journal across
/// recovery cuts that preserve the committed prefix on the original target.
#[verifier::spinoff_prover]
proof fn checkpoint_batch_retained_after_cut<S,A,R,J,V,Seek,Rc,B>(
    initial:S,observed:S,arena:A,representations:R,roots:J,volume:V,rewind:Seek,
    rows:Seq<(Descriptor,Vec<u8>)>,entries:Seq<CheckpointEntry<Rc,B>>,
    committed_end:nat,crash_wal:Seq<u8>,wal_target:(int,Seq<u8>),
    checksum:spec_fn(Seq<u8>)->[u8;32],digest:spec_fn(Seq<u8>)->[u8;32],
)
    where S:crate::group_frontier::ResizeWal,A:FnOnce(S)->Result<S,S::Error>,
        R:FnOnce(S)->Result<S,S::Error>,J:FnOnce(S)->Result<S,S::Error>,
        V:FnOnce(S)->Result<S,S::Error>,Seek:FnOnce(S)->Result<S,S::Error>,
    requires
        crate::hosted_recovery_barrier::live_phases(initial,arena,representations,roots,volume,rewind),
        crate::hosted_recovery_barrier::before_live_retirement(initial,observed,arena,representations,roots,volume),
        wal_target==observed.wal_target(),
        committed_end<=crash_wal.len()<=observed.stable_image().len(),
        committed_end<=initial.stable_image().len(),
        crash_wal==observed.stable_image().take(crash_wal.len() as int),
        rows.len()==entries.len(),
        forall|i:int| 0<=i<rows.len() ==> {
            let row=#[trigger] rows[i];
            row.0.offset as int+row.0.length<=committed_end
            && checkpoint_root_readback(
                &row.1,row.0,initial.stable_image(),entries[i].prepared.0.binding().3@,checksum,digest,
            )
        },
    ensures wal_target==initial.wal_target(),
        forall|i:int| 0<=i<rows.len() ==> {
            let row=#[trigger] rows[i];
            checkpoint_root_readback(
                &row.1,row.0,crash_wal,entries[i].prepared.0.binding().3@,checksum,digest,
            )
        },
{
    crate::hosted_recovery_barrier::retained_wal_at_live_cut(
        initial,observed,arena,representations,roots,volume,rewind,
        committed_end,crash_wal,wal_target,
    );
    assert forall|i:int| 0<=i<rows.len() implies {
        let row=#[trigger] rows[i];
        checkpoint_root_readback(
            &row.1,row.0,crash_wal,entries[i].prepared.0.binding().3@,checksum,digest,
        )
    } by {
        let row=rows[i];
        let begin=row.0.begin as int;
        let end=row.0.offset as int+row.0.length;
        assert forall|j:int| 0<=j<end-begin implies
            #[trigger] crash_wal.subrange(begin,end)[j]==initial.stable_image().subrange(begin,end)[j] by {
            assert(crash_wal.take(committed_end as int)[begin+j]
                ==initial.stable_image().take(committed_end as int)[begin+j]);
        }
        assert(crash_wal.subrange(begin,end) =~= initial.stable_image().subrange(begin,end));
    }
}

}
