//! Wire encoding and admission of the hosted volume's durability boundary.
#[cfg(not(verus_keep_ghost))]
use crate::engine::hosted_positional as positional;
#[cfg(verus_keep_ghost)]
use crate::hosted_volume_region_key as volume_region_key_alias;
#[cfg(verus_keep_ghost)]
use crate::positional_read as positional;
#[cfg(not(verus_keep_ghost))]
use crate::volume::region_key as volume_region_key_alias;
use vstd::prelude::*;

#[path = "footer/record.rs"]
mod record;

pub(super) use record::{
    PayloadHash, PayloadReadError, PayloadSpan, RecordSpan, ScanPayloadError, SelectedPayloadError,
    TailWriteSpanError, decode_fixed_record, read_fixed_record, read_record_name,
    read_scan_payload, select_tail_write_span, verify_streamed_payload,
};

#[cfg(verus_keep_ghost)]
pub(super) use record::{final_hash_prefix, record_fields, record_span, record_word};

#[path = "footer/replay.rs"]
mod replay;

pub(super) use replay::{
    AuthenticatedReplayError, CheckpointTailError, ScanApplyError, TailRecordBounds,
    TailReplayError, apply_commit_payload, apply_scan_record, finish_checkpoint,
    has_checkpoint_magic, replay_authenticated_record, replay_tail, scanned_checkpoint,
};

verus! {

pub(super) const MAGIC: [u8;8] = [b'A',b'S',b'T',b'F',b'T',b'R',b'1',0];
pub(super) const WIDTH: usize = 64;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum FlushState {
    Required,
    Confirmed,
}

impl FlushState {
    /// Record confirmation only after the supplied backing has been flushed.
    pub(super) fn confirm<S,E,F:FnOnce(&S)->Result<(),E>>(&mut self,backing:&S,flush:F)
        -> (out:Result<(),E>)
        requires flush.requires((backing,)),
        ensures match out {
            Ok(())=>*final(self)==Self::Confirmed && flush.ensures((backing,),Ok(())),
            Err(error)=>*final(self)==*old(self) && flush.ensures((backing,),Err(error)),
        },
    {
        flush(backing)?;
        *self=Self::Confirmed;
        Ok(())
    }
}

/// A cold-open repair returns its backing only after the selected length is flushed.
pub(super) fn persist_recovered_length<S,E,T,F>(
    backing:S,length:u64,truncate:T,flush:F,
) -> (out:Result<S,E>)
    where T:FnOnce(S,u64)->Result<S,E>, F:FnOnce(&S)->Result<(),E>,
    requires truncate.requires((backing,length)),
        forall|shortened:S| truncate.ensures((backing,length),Ok(shortened))
            ==> #[trigger] flush.requires((&shortened,)),
    ensures match out {
        Ok(shortened)=>truncate.ensures((backing,length),Ok(shortened))
            && flush.ensures((&shortened,),Ok(())),
        Err(error)=>truncate.ensures((backing,length),Err(error))
            || (exists|shortened:S| #[trigger] truncate.ensures((backing,length),Ok(shortened))
                && flush.ensures((&shortened,),Err(error))),
    },
{
    let shortened=truncate(backing,length)?;
    let flushed=flush(&shortened);
    flushed?;
    assert(flushed==Ok(()));
    assert(flush.ensures((&shortened,),Ok(())));
    Ok(shortened)
}

/// Persist the records and resulting footer on the same borrowed backing.
pub(super) fn confirm_prepared<S,E,B,P,F>(
    state:&mut FlushState,backing:&S,barrier:B,prepare:P,flush:F,
) -> (out:Result<(),E>)
    where B:FnOnce(&S)->Result<(),E>, P:FnOnce(&S)->Result<(),E>, F:FnOnce(&S)->Result<(),E>,
    requires barrier.requires((backing,)),
        barrier.ensures((backing,),Ok(())) ==> prepare.requires((backing,)),
        prepare.ensures((backing,),Ok(())) ==> flush.requires((backing,)),
    ensures
        out.is_ok() ==> *final(state)==FlushState::Confirmed
            && barrier.ensures((backing,),Ok(()))
            && prepare.ensures((backing,),Ok(()))
            && flush.ensures((backing,),Ok(())),
        out.is_err() ==> *final(state)==*old(state),
{
    let persisted=barrier(backing);
    persisted?;
    assert(barrier.ensures((backing,),Ok(())));
    let prepared=prepare(backing);
    prepared?;
    assert(prepare.ensures((backing,),Ok(())));
    state.confirm(backing,flush)
}

pub(super) struct Boundary {
    pub(super) checkpoint: u64,
    pub(super) end: u64,
    pub(super) sequence: u64,
}

impl Boundary {
    pub(super) open spec fn fields(&self) -> Seq<u8> {
        vstd::bytes::spec_u64_to_le_bytes(self.checkpoint) + vstd::bytes::spec_u64_to_le_bytes(self.end)
            + vstd::bytes::spec_u64_to_le_bytes(self.sequence)
    }

    pub(super) fn prefix(&self) -> (out:[u8;32])
        ensures out@ == MAGIC@ + self.fields(),
    {
        proof { vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes(); }
        let mut prefix=[0;32];
        prefix[..8].copy_from_slice(&MAGIC);
        prefix[8..16].copy_from_slice(&crate::storage_words::little_endian(self.checkpoint));
        prefix[16..24].copy_from_slice(&crate::storage_words::little_endian(self.end));
        prefix[24..32].copy_from_slice(&crate::storage_words::little_endian(self.sequence));
        assert(prefix@ =~= MAGIC@ + self.fields());
        prefix
    }
}

/// Decode only the checkpoint selected by the admitted footer.
pub(super) fn load_checkpoint<H,P,V,E,R,D>(
    boundary:&Boundary,read:R,decode:D,
) -> (out:Result<Option<V>,E>)
    where R:FnOnce(u64,u64)->Result<Option<(H,P)>,E>, D:FnOnce(u64,H,P)->Result<V,E>,
    requires read.requires((boundary.checkpoint,boundary.end)),
        forall|h:H,p:P| read.ensures((boundary.checkpoint,boundary.end),Ok(Some((h,p))))
            ==> #[trigger] decode.requires((boundary.checkpoint,h,p)),
    ensures match out {
        Ok(Some(value))=>exists|header:H,payload:P|
            #[trigger] read.ensures((boundary.checkpoint,boundary.end),Ok(Some((header,payload))))
            && decode.ensures((boundary.checkpoint,header,payload),Ok(value)),
        Ok(None)=>read.ensures((boundary.checkpoint,boundary.end),Ok(None)),
        Err(error)=> read.ensures((boundary.checkpoint,boundary.end),Err(error))
            || (exists|header:H,payload:P|
                #[trigger] read.ensures((boundary.checkpoint,boundary.end),Ok(Some((header,payload))))
                && decode.ensures((boundary.checkpoint,header,payload),Err(error))),
    },
{
    let Some((header,payload))=read(boundary.checkpoint,boundary.end)? else {
        return Ok(None);
    };
    let value=decode(boundary.checkpoint,header,payload)?;
    Ok(Some(value))
}

pub(super) enum ScanEntry { Footer, Short, Record }

/// Classify a scanned entry after the marker read, prior to header decoding.
pub(super) fn classify_scan_entry(
    marker:[u8;8],remaining:u64,fixed:u64,
) -> (out:ScanEntry)
    ensures
        out is Footer <==> marker@==MAGIC@,
        out is Short <==> marker@!=MAGIC@ && remaining<fixed,
        out is Record <==> marker@!=MAGIC@ && remaining>=fixed,
{
    if volume_region_key_alias::identical_journal_bytes(&marker,&MAGIC) { ScanEntry::Footer }
    else if remaining<fixed { ScanEntry::Short }
    else { ScanEntry::Record }
}

pub(super) struct RecordProgress {
    pub(super) sequence: u64,
    pub(super) end: u64,
}

/// Admit one contiguous record and its exact ending offset.
pub(super) fn recover_record_progress(
    previous:u64,observed:u64,offset:u64,total:u64,physical_end:u64,
) -> (out:Result<RecordProgress,ProgressError>)
    ensures match out {
        Ok(progress)=>observed as int==(if previous==u64::MAX {u64::MAX as int} else {previous as int+1})
            && progress.sequence==observed && progress.end as int==offset as int+total
            && offset<progress.end<=physical_end,
        Err(ProgressError::Sequence)=>observed as int!=(if previous==u64::MAX {u64::MAX as int} else {previous as int+1}),
        Err(ProgressError::Offset)=>offset as int+total>u64::MAX,
        Err(ProgressError::Extent)=>total==0 || offset as int+total>physical_end,
    },
{
    if observed!=previous.saturating_add(1) {
        return Err(ProgressError::Sequence);
    }
    let Some(end)=offset.checked_add(total) else { return Err(ProgressError::Offset); };
    if end<=offset || end>physical_end { return Err(ProgressError::Extent); }
    Ok(RecordProgress {sequence:observed,end})
}

pub(super) enum ProgressError { Sequence, Offset, Extent }

/// Advance the committed frontier only after an applied Commit record.
pub(super) fn advance_commit_frontier(
    previous:(u64,u64),progress:&RecordProgress,is_commit:bool,
) -> (out:(u64,u64))
    ensures out == (if is_commit { (progress.end,progress.sequence) } else { previous }),
        previous.0<=progress.end ==> previous.0<=out.0<=progress.end,
{
    if is_commit { (progress.end,progress.sequence) } else { previous }
}

/// Keep the exact committed end, sequence, and namespace together through
/// the recovery handoff. The replay callback receives the entire boundary.
pub(super) fn select_committed_namespace<T,E,R>(
    scanned:T,offset:u64,committed:(u64,u64),replay:R,
) -> (out:Result<((u64,u64),T),E>)
    where R:FnOnce(u64,u64)->Result<T,E>,
    requires offset!=committed.0 ==> replay.requires((committed.0,committed.1)),
    ensures match out {
        Ok((boundary,state))=>boundary==committed && (
            if offset==committed.0 { state==scanned }
            else { replay.ensures((committed.0,committed.1),Ok(state)) }
        ),
        Err(error)=>offset!=committed.0 && replay.ensures((committed.0,committed.1),Err(error)),
    },
{
    let state=if offset==committed.0 { scanned } else { replay(committed.0,committed.1)? };
    Ok((committed,state))
}

/// Check every complete magic window in the chunk and preserve the first hit.
pub(super) fn inspect_record_chunk<E,F>(
    bytes:&[u8],start:u64,magic:[u8;8],candidate:F,
) -> (out:Result<Option<u64>,E>)
    where F:Fn(u64)->Result<bool,E>,
    requires start as int+bytes.len()<=u64::MAX,
        forall|at:u64| start<=at && at as int+8<=start as int+bytes.len()
            ==> #[trigger] candidate.requires((at,)),
    ensures match out {
        Ok(None)=>forall|i:int| 0<=i && i+8<=bytes.len()
            && #[trigger] bytes@.subrange(i,i+8)==magic@
            ==> candidate.ensures(((start as int+i) as u64,),Ok(false)),
        Ok(Some(at))=>start<=at && at as int+8<=start as int+bytes.len()
            && bytes@.subrange(at as int-start,at as int-start+8)==magic@
            && candidate.ensures((at,),Ok(true)),
        Err(_)=>true,
    },
{
    if bytes.len()<8 {
        return Ok(None);
    }
    let windows=bytes.len().saturating_sub(7);
    let mut i=0usize;
    while i<windows
        invariant i<=windows, windows==bytes.len()-7,
            start as int+bytes.len()<=u64::MAX,
            forall|at:u64| start<=at && at as int+8<=start as int+bytes.len()
                ==> #[trigger] candidate.requires((at,)),
            forall|j:int| 0<=j<i && #[trigger] bytes@.subrange(j,j+8)==magic@
                ==> candidate.ensures(((start as int+j) as u64,),Ok(false)),
        decreases windows-i,
    {
        let end=i.saturating_add(8);
        if bytes[i..end]==magic {
            let at=start.saturating_add(i as u64);
            match candidate(at) {
                Ok(true)=>return Ok(Some(at)),
                Ok(false)=>{},
                Err(error)=>return Err(error),
            }
        }
        i=i.saturating_add(1);
    }
    Ok(None)
}

/// Advance to the first magic start not entirely contained in this chunk.
pub(super) fn next_record_chunk(start:u64,length:usize) -> (next:u64)
    requires length>=8, start as int+length<=u64::MAX,
    ensures next as int==start as int+length-7, start<next,
{
    start.saturating_add(length.saturating_sub(7) as u64)
}

/// Treat a failed record as a torn tail only after excluding a later record.
pub(super) fn uncommitted_tail<E,P>(
    failed:u64,committed_end:u64,physical_end:u64,protects:P,
) -> (out:Result<bool,E>)
    where P:FnOnce(u64,u64)->Result<bool,E>,
    requires failed>=committed_end ==> protects.requires((failed.saturating_add(1),physical_end)),
    ensures match out {
        Ok(true)=>failed>=committed_end && protects.ensures((failed.saturating_add(1),physical_end),Ok(false)),
        Ok(false)=>failed<committed_end || protects.ensures((failed.saturating_add(1),physical_end),Ok(true)),
        Err(error)=>failed>=committed_end && protects.ensures((failed.saturating_add(1),physical_end),Err(error)),
    },
{
    if failed<committed_end {
        return Ok(false);
    }
    match protects(failed.saturating_add(1),physical_end) {
        Ok(protected)=>Ok(!protected),
        Err(error)=>Err(error),
    }
}

/// Admit truncation only when the suffix scan excludes a protective candidate
/// from the byte after the failed record through the end of the image.
pub(super) fn scanned_uncommitted_tail<E,R,F>(
    failed:u64,committed_end:u64,end:u64,scratch:(Vec<u8>,[u8;8]),
    read:R,candidate:F,image:Ghost<Seq<u8>>,
) -> (out:Result<bool,E>)
    where R:Fn(u64,usize,Vec<u8>)->Result<Vec<u8>,E>, F:Fn(u64)->Result<bool,E>+Copy,
    requires scratch.0.len()>=8, end<=image@.len(),
        forall|at:u64,n:usize,buf:Vec<u8>|
            failed.saturating_add(1)<=at && at as int+n<=end && n<=buf.len()
            ==> #[trigger] read.requires((at,n,buf)),
        forall|at:u64,n:usize,buf:Vec<u8>,next:Vec<u8>|
            failed.saturating_add(1)<=at && at as int+n<=end && n<=buf.len()
            && #[trigger] read.ensures((at,n,buf),Ok(next))
            ==> next.len()==buf.len() && next@.take(n as int)==image@.subrange(at as int,at as int+n),
        forall|at:u64| failed.saturating_add(1)<=at && at as int+8<=end
            ==> #[trigger] candidate.requires((at,)),
    ensures out matches Ok(true) ==> failed>=committed_end
        && (forall|at:u64| failed.saturating_add(1)<=at && at as int+8<=end
            && #[trigger] image@.subrange(at as int,at as int+8)==scratch.1@
            ==> candidate.ensures((at,),Ok(false))),
{
    uncommitted_tail(failed,committed_end,end,|start:u64,limit:u64| -> (scanned:Result<bool,E>)
        requires start==failed.saturating_add(1), limit==end,
        ensures scanned matches Ok(false) ==> forall|at:u64| failed.saturating_add(1)<=at
            && at as int+8<=end && #[trigger] image@.subrange(at as int,at as int+8)==scratch.1@
            ==> candidate.ensures((at,),Ok(false)),
    {
        search_record_suffix(start,limit,scratch.0,scratch.1,read,candidate,image)
    })
}

/// Decide whether the candidate conservatively protects later bytes from truncation.
pub(super) fn protects_suffix<H,E,R,W,P>(
    at:u64,end:u64,read_header:R,is_write:W,read_payload:P,
) -> (out:Result<bool,E>)
    where R:FnOnce(u64,u64)->Result<Option<H>,E>, W:FnOnce(&H)->bool,
        P:FnOnce(&H)->Result<Option<Vec<u8>>,E>,
    requires read_header.requires((at,end)),
        forall|header:H| read_header.ensures((at,end),Ok(Some(header)))
            ==> #[trigger] is_write.requires((&header,)),
        forall|header:H| read_header.ensures((at,end),Ok(Some(header)))
            && is_write.ensures((&header,),false) ==> #[trigger] read_payload.requires((&header,)),
    ensures match out {
        Ok(true)=>exists|header:H| #[trigger] read_header.ensures((at,end),Ok(Some(header)))
            && (is_write.ensures((&header,),true) || is_write.ensures((&header,),false)
                && exists|payload:Vec<u8>| #[trigger] read_payload.ensures((&header,),Ok(Some(payload)))),
        Ok(false)=>read_header.ensures((at,end),Ok(None))
            || (exists|header:H| #[trigger] read_header.ensures((at,end),Ok(Some(header)))
                && is_write.ensures((&header,),false) && read_payload.ensures((&header,),Ok(None))),
        Err(error)=>read_header.ensures((at,end),Err(error))
            || (exists|header:H| #[trigger] read_header.ensures((at,end),Ok(Some(header)))
                && is_write.ensures((&header,),false) && read_payload.ensures((&header,),Err(error))),
    },
{
    let Some(header)=read_header(at,end)? else { return Ok(false); };
    if is_write(&header) {
        return Ok(true);
    }
    match read_payload(&header) {
        Ok(Some(_payload))=>{
            assert(read_payload.ensures((&header,),Ok(Some(_payload))));
            Ok(true)
        },
        Ok(None)=>Ok(false),
        Err(error)=>Err(error),
    }
}

/// Search every eligible start using overlapping reads of one image.
pub(super) fn search_record_suffix<E,R,F>(
    start:u64,end:u64,mut buffer:Vec<u8>,magic:[u8;8],read:R,candidate:F,_image:Ghost<Seq<u8>>,
) -> (out:Result<bool,E>)
    where R:Fn(u64,usize,Vec<u8>)->Result<Vec<u8>,E>, F:Fn(u64)->Result<bool,E>+Copy,
    requires buffer.len()>=8, end<=_image@.len(),
        forall|at:u64,n:usize,buf:Vec<u8>| start<=at && at as int+n<=end && n<=buf.len()
            ==> #[trigger] read.requires((at,n,buf)),
        forall|at:u64,n:usize,buf:Vec<u8>,next:Vec<u8>|
            start<=at && at as int+n<=end && n<=buf.len()
            && #[trigger] read.ensures((at,n,buf),Ok(next))
            ==> next.len()==buf.len() && next@.take(n as int)==_image@.subrange(at as int,at as int+n),
        forall|at:u64| start<=at && at as int+8<=end ==> #[trigger] candidate.requires((at,)),
    ensures match out {
        Ok(false)=>forall|at:u64| start<=at && at as int+8<=end
            && #[trigger] _image@.subrange(at as int,at as int+8)==magic@
            ==> candidate.ensures((at,),Ok(false)),
        Ok(true)=>exists|at:u64| start<=at && at as int+8<=end
            && _image@.subrange(at as int,at as int+8)==magic@
            && #[trigger] candidate.ensures((at,),Ok(true)),
        Err(_)=>true,
    },
{
    let mut offset=start;
    while end.saturating_sub(offset)>=8
        invariant start<=offset, offset<=end || offset==start, buffer.len()>=8, end<=_image@.len(),
            forall|at:u64,n:usize,buf:Vec<u8>| start<=at && at as int+n<=end && n<=buf.len()
                ==> #[trigger] read.requires((at,n,buf)),
            forall|at:u64,n:usize,buf:Vec<u8>,next:Vec<u8>|
                start<=at && at as int+n<=end && n<=buf.len()
                && #[trigger] read.ensures((at,n,buf),Ok(next))
                ==> next.len()==buf.len() && next@.take(n as int)==_image@.subrange(at as int,at as int+n),
            forall|at:u64| start<=at && at as int+8<=end ==> #[trigger] candidate.requires((at,)),
            forall|at:u64| start<=at && at<offset && at as int+8<=end
                && #[trigger] _image@.subrange(at as int,at as int+8)==magic@
                ==> candidate.ensures((at,),Ok(false)),
        decreases end as int-offset,
    {
        let length=usize::try_from(end.saturating_sub(offset)).unwrap_or(usize::MAX).min(buffer.len());
        let ghost old_buffer=buffer;
        buffer=read(offset,length,buffer)?;
        assert(read.ensures((offset,length,old_buffer),Ok(buffer)));
        assert(buffer.len()==old_buffer.len());
        let window=&buffer[..length];
        assert(window@==_image@.subrange(offset as int,offset as int+length));
        let hit=inspect_record_chunk(window,offset,magic,candidate)?;
        if let Some(_at)=hit {
            proof {
                crate::storage_fields::subfield(_image@,offset as int,window@,_at as int-offset,8);
                assert(exists|found:u64| start<=found && found as int+8<=end
                    && _image@.subrange(found as int,found as int+8)==magic@
                    && #[trigger] candidate.ensures((found,),Ok(true)));
            }
            return Ok(true);
        }
        let next=next_record_chunk(offset,length);
        assert forall|at:u64| start<=at && at<next && at as int+8<=end
            && #[trigger] _image@.subrange(at as int,at as int+8)==magic@
            implies candidate.ensures((at,),Ok(false)) by {
            if at>=offset {
                let local=at as int-offset;
                crate::storage_fields::subfield(_image@,offset as int,window@,local,8);
                assert(window@.subrange(local,local+8)==magic@);
            }
        }
        offset=next;
    }
    Ok(false)
}

pub(super) trait Output {
    type Error;
    spec fn image(&self) -> Seq<u8>;
    spec fn position(&self) -> int;
    spec fn backing(&self) -> int;

    fn truncate(&mut self,end:u64) -> (out:Result<(),Self::Error>)
        requires end<=old(self).image().len(),
        ensures final(self).backing()==old(self).backing(),
            out.is_ok() ==> final(self).image()==old(self).image().take(end as int),
            final(self).image().len()>=end,
            final(self).image().take(end as int)==old(self).image().take(end as int);

    fn seek_to(&mut self,end:u64) -> (out:Result<(),Self::Error>)
        ensures final(self).backing()==old(self).backing(),
            out.is_ok() ==> final(self).position()==end,
            final(self).image()==old(self).image();

    fn write_bytes(&mut self,bytes:&[u8]) -> (out:Result<(),Self::Error>)
        requires old(self).position()==old(self).image().len(),
        ensures final(self).backing()==old(self).backing(),
            out.is_ok() ==> final(self).image()==old(self).image()+bytes@
                && final(self).position()==final(self).image().len(),
            final(self).image().len()>=old(self).image().len(),
            final(self).image().take(old(self).image().len() as int)==old(self).image();
}

/// Replace the old tail with the footer belonging to the selected boundary.
pub(super) fn write<S:Output,F:FnOnce(&[u8;32])->[u8;32]>(sink:&mut S,boundary:&Boundary,hash:F)
    -> (out:Result<(),S::Error>)
    requires boundary.end<=old(sink).image().len(),
        forall|prefix:&[u8;32]| #[trigger] hash.requires((prefix,)),
    ensures final(sink).backing()==old(sink).backing(),
        final(sink).image().len()>=boundary.end,
        final(sink).image().take(boundary.end as int)==old(sink).image().take(boundary.end as int),
        out.is_ok() ==> exists|prefix:[u8;32],digest:[u8;32]| #[trigger] hash.ensures((&prefix,),digest)
            && prefix@==MAGIC@+boundary.fields()
            && final(sink).image()==old(sink).image().take(boundary.end as int)+prefix@+digest@
            && final(sink).position()==boundary.end as int+WIDTH,
{
    let prefix=boundary.prefix();
    let digest=hash(&prefix);
    sink.truncate(boundary.end)?;
    sink.seek_to(boundary.end)?;
    sink.write_bytes(&prefix)?;
    let result=sink.write_bytes(&digest);
    assert(sink.image().take(boundary.end as int) =~= old(sink).image().take(boundary.end as int));
    result
}

/// Retrying a footer edit cannot change the selected record prefix, regardless
/// of which attempt was interrupted. Each observed image holds that prefix.
pub(super) proof fn footer_retry_preserves_records(
    images:Seq<Seq<u8>>,end:nat,
)
    requires images.len()>0,
        forall|i:int| 0<=i<images.len() ==> (#[trigger] images[i]).len()>=end,
        forall|i:int| 0<i<images.len() ==> (#[trigger] images[i]).take(end as int)
            ==images[i-1].take(end as int),
    ensures forall|i:int| 0<=i<images.len() ==> (#[trigger] images[i]).take(end as int)
        ==images[0].take(end as int),
    decreases images.len(),
{
    if images.len()>1 {
        let prior=images.drop_last();
        assert forall|i:int| 0<i<prior.len() implies (#[trigger] prior[i]).take(end as int)
            ==prior[i-1].take(end as int) by {
            assert(prior[i]==images[i] && prior[i-1]==images[i-1]);
        }
        footer_retry_preserves_records(prior,end);
        assert forall|i:int| 0<=i<images.len() implies (#[trigger] images[i]).take(end as int)
            ==images[0].take(end as int) by {
            if i<prior.len() { assert(prior[i]==images[i]); }
            else { assert(prior[i-1]==images[i-1]); }
        }
    }
}

fn word(footer:&[u8;WIDTH],at:usize) -> (out:u64)
    requires at as int+8<=WIDTH,
    ensures out==vstd::bytes::spec_u64_from_le_bytes(footer@.subrange(at as int,at as int+8)),
{
    let mut bytes=[0;8];
    bytes.copy_from_slice(&footer[at..at.saturating_add(8)]);
    u64::from_le_bytes(bytes)
}

/// Recover a boundary only at its declared position and with matching checksum.
pub(super) fn admit<F:FnOnce(&[u8;32])->[u8;32]>(footer:&[u8;WIDTH],offset:u64,first:u64,hash:F)
    -> (out:Option<Boundary>)
    requires forall|prefix:&[u8;32]| #[trigger] hash.requires((prefix,)),
    ensures
        (match out {
        Some(b)=>b.end==offset && first<=b.checkpoint<b.end
            && footer@.take(32)==MAGIC@+b.fields()
            && (exists|prefix:[u8;32],digest:[u8;32]| #[trigger] hash.ensures((&prefix,),digest)
                && prefix@==footer@.take(32) && digest@==footer@.skip(32)),
        None=>true,
        }),
        forall|expected:Boundary,prefix:[u8;32],digest:[u8;32]|
            #[trigger] hash.ensures((&prefix,),digest)
            && expected.end==offset && first<=expected.checkpoint<expected.end
            && prefix@==MAGIC@+#[trigger] expected.fields()
            && footer@==prefix@+digest@
            && (forall|other:[u8;32],other_digest:[u8;32]|
                #[trigger] hash.ensures((&other,),other_digest) && other@==prefix@
                ==> other_digest@==digest@)
            ==> (out matches Some(found) && found.checkpoint==expected.checkpoint
                && found.end==expected.end && found.sequence==expected.sequence),
{
    if footer[..8] != MAGIC {
        assert(footer@.take(8)!=MAGIC@);
        return None;
    }
    let boundary=Boundary {checkpoint:word(footer,8),end:word(footer,16),sequence:word(footer,24)};
    let prefix=boundary.prefix();
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(prefix@ =~= footer@.take(32));
    }
    let digest=hash(&prefix);
    let out=if footer[32..]!=digest || boundary.end!=offset
        || boundary.checkpoint<first || boundary.checkpoint>=boundary.end
    {
        None
    } else {
        assert(digest@ =~= footer@.skip(32));
        Some(boundary)
    };
    proof {
        assert forall|expected:Boundary,encoded:[u8;32],checksum:[u8;32]|
            #[trigger] hash.ensures((&encoded,),checksum)
            && expected.end==offset && first<=expected.checkpoint<expected.end
            && encoded@==MAGIC@+#[trigger] expected.fields() && footer@==encoded@+checksum@
            && (forall|other:[u8;32],other_digest:[u8;32]|
                #[trigger] hash.ensures((&other,),other_digest) && other@==encoded@
                ==> other_digest@==checksum@)
        implies (out matches Some(found) && found.checkpoint==expected.checkpoint
            && found.end==expected.end && found.sequence==expected.sequence) by {
            assert(prefix@ =~= encoded@);
            assert(digest@==checksum@);
            assert(footer@.skip(32) =~= digest@);
            assert(footer@.subrange(8,16) =~= vstd::bytes::spec_u64_to_le_bytes(expected.checkpoint));
            assert(footer@.subrange(16,24) =~= vstd::bytes::spec_u64_to_le_bytes(expected.end));
            assert(footer@.subrange(24,32) =~= vstd::bytes::spec_u64_to_le_bytes(expected.sequence));
        }
    }
    out
}

/// Read exactly the selected footer interval from the retained media.
pub(super) fn read_footer_bytes<M:positional::Media>(media:&M,offset:u64)
    -> (out:Result<[u8;WIDTH],positional::Error<M::Error>>)
    ensures out matches Ok(bytes) ==> offset as int+WIDTH<=media.image().len()
        && bytes@==media.image().subrange(offset as int,offset as int+WIDTH),
{
    let mut bytes=[0u8;WIDTH];
    positional::exact(media,offset,&mut bytes[..])?;
    Ok(bytes)
}

/// Read and check the footer at the selected physical offset.
pub(super) fn read<R,E,H>(offset:u64,physical_len:u64,first:u64,read_at:R,hash:H)
    -> (out:Result<Option<Boundary>,E>)
    where R:FnOnce(u64)->Result<[u8;WIDTH],E>, H:FnOnce(&[u8;32])->[u8;32],
    requires physical_len as int-offset>=WIDTH ==> read_at.requires((offset,)),
        forall|prefix:&[u8;32]| #[trigger] hash.requires((prefix,)),
    ensures physical_len as int-offset<WIDTH ==> out matches Ok(None),
        out matches Err(error) ==> read_at.ensures((offset,),Err(error)),
        out matches Ok(Some(b)) ==> b.end==offset && first<=b.checkpoint<b.end
            && offset as int+WIDTH<=physical_len
            && exists|bytes:[u8;WIDTH]| #[trigger] read_at.ensures((offset,),Ok(bytes))
                && bytes@.take(32)==MAGIC@+b.fields(),
{
    if physical_len.saturating_sub(offset)<WIDTH as u64 {
        return Ok(None);
    }
    let bytes=read_at(offset)?;
    Ok(admit(&bytes,offset,first,hash))
}

/// Carry the footer's checkpoint offset and durable limit directly into
/// the checkpoint loader. No checkpoint read follows a refused footer.
pub(super) fn read_and_load_checkpoint<R,H,C,D,E,K,P,V>(
    offset:u64,physical_len:u64,first:u64,read_at:R,hash:H,checkpoint:C,decode:D,
) -> (out:Result<Option<(Boundary,V)>,E>)
    where R:FnOnce(u64)->Result<[u8;WIDTH],E>, H:FnOnce(&[u8;32])->[u8;32],
        C:FnOnce(u64,u64)->Result<Option<(K,P)>,E>, D:FnOnce(u64,K,P)->Result<V,E>,
    requires
        physical_len as int-offset>=WIDTH ==> read_at.requires((offset,)),
        forall|prefix:&[u8;32]| #[trigger] hash.requires((prefix,)),
        forall|at:u64| first<=at<offset ==> #[trigger] checkpoint.requires((at,offset)),
        forall|at:u64,k:K,p:P| first<=at<offset
            && #[trigger] checkpoint.ensures((at,offset),Ok(Some((k,p))))
            ==> decode.requires((at,k,p)),
    ensures
        physical_len as int-offset<WIDTH ==> out matches Ok(None),
        out matches Ok(Some((boundary,value))) ==> boundary.end==offset
            && first<=boundary.checkpoint<boundary.end && offset as int+WIDTH<=physical_len
            && (exists|bytes:[u8;WIDTH]| #[trigger] read_at.ensures((offset,),Ok(bytes))
                && bytes@.take(32)==MAGIC@+boundary.fields())
            && (exists|header:K,payload:P|
                #[trigger] checkpoint.ensures((boundary.checkpoint,boundary.end),Ok(Some((header,payload))))
                && decode.ensures((boundary.checkpoint,header,payload),Ok(value))),
{
    let Some(boundary)=read(offset,physical_len,first,read_at,hash)? else { return Ok(None); };
    let Some(value)=load_checkpoint(&boundary,checkpoint,decode)? else { return Ok(None); };
    Ok(Some((boundary,value)))
}

/// Select the last complete footer-sized interval without reading past EOF.
pub(super) fn eof_footer_offset(physical_len:u64) -> (out:Option<u64>)
    ensures out.is_some()==(physical_len>=WIDTH),
        out matches Some(offset) ==> offset as int+WIDTH==physical_len,
{
    physical_len.checked_sub(WIDTH as u64)
}

/// A short footer suffix cannot publish the selected record boundary.
/// At its actual start the reader has too few bytes. At the EOF candidate,
/// an admitted footer must instead declare that earlier candidate offset.
pub(super) proof fn partial_footer_cannot_publish<R,E,H>(
    record_end:u64,physical_len:u64,first:u64,read_at:R,hash:H,
    boundary_read:Result<Option<Boundary>,E>, eof_read:Result<Option<Boundary>,E>,
)
    where R:FnOnce(u64)->Result<[u8;WIDTH],E>, H:FnOnce(&[u8;32])->[u8;32],
    requires
        record_end<=physical_len,
        (physical_len as int)<record_end as int+WIDTH,
        physical_len>=WIDTH,
        read.ensures((record_end,physical_len,first,read_at,hash),boundary_read),
        read.ensures(((physical_len as int-WIDTH) as u64,physical_len,first,read_at,hash),eof_read),
    ensures
        boundary_read matches Ok(None),
        eof_read matches Ok(Some(b)) ==> b.end<record_end,
{
    let candidate=(physical_len as int-WIDTH) as u64;
    assert(candidate as int+WIDTH==physical_len);
    assert(candidate<record_end);
}

/// After the record barrier, a crash can preserve any footer bytes, including
/// a full-width torn footer. An admitted EOF footer cannot put any of those
/// bytes inside the record interval it publishes.
pub(super) proof fn retained_footer_keeps_checkpoint_in_records<R,E,H>(
    stable:Seq<u8>, recovered:Seq<u8>, record_end:u64, physical_len:u64, first:u64,
    read_at:R, hash:H, eof_read:Result<Option<Boundary>,E>,
)
    where R:FnOnce(u64)->Result<[u8;WIDTH],E>, H:FnOnce(&[u8;32])->[u8;32],
    requires
        record_end<=stable.len(),
        record_end<=physical_len,
        WIDTH<=physical_len,
        physical_len as int<=record_end as int+WIDTH,
        recovered.len()==physical_len,
        recovered.take(record_end as int)==stable.take(record_end as int),
        read.ensures(((physical_len as int-WIDTH) as u64,physical_len,first,read_at,hash),eof_read),
    ensures eof_read matches Ok(Some(b)) ==> b.end<=record_end
        && recovered.subrange(b.checkpoint as int,b.end as int)
            ==stable.subrange(b.checkpoint as int,b.end as int),
{
    if let Ok(Some(b))=eof_read {
        let candidate=(physical_len as int-WIDTH) as u64;
        assert(candidate as int+WIDTH==physical_len);
        assert(b.end==candidate && b.end<=record_end);
        assert forall|i:int| b.checkpoint<=i<b.end implies
            #[trigger] recovered[i]==stable[i] by {
            assert(recovered.take(record_end as int)[i]==recovered[i]);
            assert(stable.take(record_end as int)[i]==stable[i]);
        }
        assert(recovered.subrange(b.checkpoint as int,b.end as int)
            =~= stable.subrange(b.checkpoint as int,b.end as int));
    }
}

pub(super) enum CheckpointReplayError { Overflow, Extent, Sequence }

/// Find the exact next record, or confirm the checkpoint itself ends replay.
pub(super) fn checkpoint_replay(boundary:&Boundary,length:u64,sequence:u64)
    -> (out:Result<(u64,bool),CheckpointReplayError>)
    ensures match out {
        Ok((next,replay))=>next==boundary.checkpoint as int+length
            && next<=boundary.end && replay==(next<boundary.end)
            && (!replay ==> sequence==boundary.sequence),
        Err(CheckpointReplayError::Overflow)=>boundary.checkpoint as int+length>u64::MAX,
        Err(CheckpointReplayError::Extent)=>boundary.checkpoint as int+length>boundary.end,
        Err(CheckpointReplayError::Sequence)=>boundary.checkpoint as int+length==boundary.end
            && sequence!=boundary.sequence,
    },
{
    let Some(next)=boundary.checkpoint.checked_add(length) else {
        return Err(CheckpointReplayError::Overflow);
    };
    if next>boundary.end {
        return Err(CheckpointReplayError::Extent);
    }
    if next==boundary.end && sequence!=boundary.sequence {
        return Err(CheckpointReplayError::Sequence);
    }
    Ok((next,next<boundary.end))
}

pub(super) enum TailError { Sequence, Overflow, Extent }

/// Check a tail record's sequence and physical interval before applying it.
fn step_tail(offset:u64,previous:u64,length:u64,observed:u64,limit:u64)
    -> (out:Result<u64,TailError>)
    ensures match out {
        Ok(end)=>observed==(if previous==u64::MAX {u64::MAX as int} else {previous as int+1})
            && end==offset as int+length && end<=limit,
        Err(TailError::Sequence)=>observed!=(if previous==u64::MAX {u64::MAX as int} else {previous as int+1}),
        Err(TailError::Overflow)=>offset as int+length>u64::MAX,
        Err(TailError::Extent)=>offset as int+length>limit,
    },
{
    if observed!=previous.saturating_add(1) {
        return Err(TailError::Sequence);
    }
    let end=offset.checked_add(length).ok_or(TailError::Overflow)?;
    if end>limit {
        return Err(TailError::Extent);
    }
    Ok(end)
}

pub(super) enum PrefixError<E> { Read(E), Truncated, Boundary(TailError), Apply(E), Overrun, Terminal }

pub(super) open spec fn prefix_trace<T,S,E,R,A>(
    trace:Seq<(u64,u64,S)>,first:u64,initial:S,end:u64,read:R,apply:A,
) -> bool
    where R:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>, A:Fn(S,T)->Result<S,E>,
{
    &&& trace.len()>0 && trace[0]==(first,0,initial)
    &&& trace.last().0==end
    &&& forall|i:int| 0<=i<trace.len()-1 ==> {
        let (offset,sequence,state)=#[trigger] trace[i];
        let (next,next_sequence,next_state)=trace[i+1];
        &&& offset<next && next<=end
        &&& next_sequence as int==(if sequence==u64::MAX {u64::MAX as int} else {sequence as int+1})
        &&& exists|record:T,length:u64|
            #[trigger] read.ensures((offset,end),Ok(Some((record,length,next_sequence))))
            && offset as int+length==next && apply.ensures((state,record),Ok(next_state))
    }
}

pub(super) open spec fn prefix_row<T,E,R>(
    read:R,offset:u64,end:u64,row:(T,u64,u64),
) -> bool where R:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E> {
    read.ensures((offset,end),Ok(Some(row)))
}

pub(super) open spec fn prefix_apply<T,S,E,A>(
    apply:A,state:S,record:T,next:S,
) -> bool where A:Fn(S,T)->Result<S,E> {
    apply.ensures((state,record),Ok(next))
}

/// Two successful replays through the same committed boundary agree when
/// the readers agree on each record and the state transition is deterministic.
pub(super) proof fn committed_prefix_agrees<T,S,E,R,Q,A>(
    left:Seq<(u64,u64,S)>,right:Seq<(u64,u64,S)>,first:u64,initial:S,end:u64,
    read_left:R,read_right:Q,apply:A,
)
    where R:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>,
        Q:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>, A:Fn(S,T)->Result<S,E>,
    requires prefix_trace(left,first,initial,end,read_left,apply),
        prefix_trace(right,first,initial,end,read_right,apply),
        forall|at:u64,l:(T,u64,u64),r:(T,u64,u64)|
            #[trigger] prefix_row(read_left,at,end,l)
            && #[trigger] prefix_row(read_right,at,end,r) ==> l==r,
        forall|state:S,record:T,l:S,r:S|
            #[trigger] prefix_apply(apply,state,record,l)
            && #[trigger] prefix_apply(apply,state,record,r) ==> l==r,
    ensures left==right,
{
    let i=if left.len()<right.len() { left.len() } else { right.len() } as int;
    assert forall|j:int| 0<=j<i implies #[trigger] left[j]==right[j] by {
        committed_prefix_step(left,right,first,initial,end,read_left,read_right,apply,j);
    }
    if i<left.len() {
        assert(i==right.len() && i>0);
        assert(left[i-1]==right.last());
        assert(left[i-1].0<left[i].0 && left[i].0<=end);
    }
    if i<right.len() {
        assert(i==left.len() && i>0);
        assert(right[i-1]==left.last());
        assert(right[i-1].0<right[i].0 && right[i].0<=end);
    }
    assert(left =~= right);
}

proof fn committed_prefix_step<T,S,E,R,Q,A>(
    left:Seq<(u64,u64,S)>,right:Seq<(u64,u64,S)>,first:u64,initial:S,end:u64,
    read_left:R,read_right:Q,apply:A,i:int,
)
    where R:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>,
        Q:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>, A:Fn(S,T)->Result<S,E>,
    requires prefix_trace(left,first,initial,end,read_left,apply),
        prefix_trace(right,first,initial,end,read_right,apply),
        forall|at:u64,l:(T,u64,u64),r:(T,u64,u64)|
            #[trigger] prefix_row(read_left,at,end,l)
            && #[trigger] prefix_row(read_right,at,end,r) ==> l==r,
        forall|state:S,record:T,l:S,r:S|
            #[trigger] prefix_apply(apply,state,record,l)
            && #[trigger] prefix_apply(apply,state,record,r) ==> l==r,
        0<=i<left.len(), 0<=i<right.len(),
    ensures left[i]==right[i],
    decreases i,
{
    if i>0 {
        committed_prefix_step(left,right,first,initial,end,read_left,read_right,apply,i-1);
        let (at,_,old_state)=left[i-1];
        let (l_next,l_seq,l_state)=left[i];
        let (r_next,r_seq,r_state)=right[i];
        assert(right[i-1]==left[i-1]);
        let (l_record,l_len)=choose|record:T,len:u64|
            #[trigger] read_left.ensures((at,end),Ok(Some((record,len,l_seq))))
            && at as int+len==l_next && apply.ensures((old_state,record),Ok(l_state));
        let (r_record,r_len)=choose|record:T,len:u64|
            #[trigger] read_right.ensures((at,end),Ok(Some((record,len,r_seq))))
            && at as int+len==r_next && apply.ensures((old_state,record),Ok(r_state));
        assert(prefix_row(read_left,at,end,(l_record,l_len,l_seq)));
        assert(prefix_row(read_right,at,end,(r_record,r_len,r_seq)));
        assert((l_record,l_len,l_seq)==(r_record,r_len,r_seq));
        assert(prefix_apply(apply,old_state,l_record,l_state));
        assert(prefix_apply(apply,old_state,l_record,r_state));
        assert(l_state==r_state);
    }
    assert(left[i]==right[i]);
}

closed spec fn terminal_prefix_application<T,S,E,A>(
    terminal:Option<(u64,T,u64,S)>,state:S,apply:A,
) -> bool where A:Fn(S,T)->Result<S,E> {
    terminal matches Some((_,record,_,predecessor))
        && apply.ensures((predecessor,record),Ok(state))
}

type CommittedPrefix<S,T,E> = Result<(u64,S,Ghost<Option<(u64,T,u64,S)>>),PrefixError<E>>;

/// Replay each record in the committed interval into a private namespace.
pub(super) fn replay_committed_prefix<T,S,E,R,A,C>(
    first:u64,end:u64,initial:S,read:R,apply:A,is_commit:C,
) -> (out:CommittedPrefix<S,T,E>)
    where R:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>, A:Fn(S,T)->Result<S,E>, C:Fn(&T)->bool,
    requires
        forall|offset:u64| offset<end ==> #[trigger] read.requires((offset,end)),
        forall|offset:u64,record:T,length:u64,sequence:u64| offset<end
            && #[trigger] read.ensures((offset,end),Ok(Some((record,length,sequence)))) ==> length>0,
        forall|record:&T| #[trigger] is_commit.requires((record,)),
        forall|state:S,record:T| #[trigger] apply.requires((state,record)),
    ensures
        out matches Ok((sequence,state,_)) ==> exists|trace:Seq<(u64,u64,S)>|
            #[trigger] prefix_trace(trace,first,initial,end,read,apply) && trace.last()==(end,sequence,state),
        out matches Ok((sequence,state,terminal)) ==> (first<end ==>
            (terminal@ matches Some((at,record,length,predecessor))
                && read.ensures((at,end),Ok(Some((record,length,sequence))))
                && at<end && at as int+length==end && is_commit.ensures((&record,),true)
                && apply.ensures((predecessor,record),Ok(state)))),
{
    let mut offset=first;
    let mut sequence=0u64;
    let mut state=initial;
    let ghost mut terminal=None::<(u64,T,u64,S)>;
    let ghost mut trace=seq![(first,0u64,initial)];
    while offset<end
        invariant
            offset<=end || offset==first,
            trace.len()>0, trace[0]==(first,0,initial), trace.last()==(offset,sequence,state),
            forall|at:u64| at<end ==> #[trigger] read.requires((at,end)),
            forall|at:u64,record:T,length:u64,seq:u64| at<end
                && #[trigger] read.ensures((at,end),Ok(Some((record,length,seq)))) ==> length>0,
            offset==end && first<end ==> (terminal matches Some((at,record,length,_))
                && read.ensures((at,end),Ok(Some((record,length,sequence))))
                && at<end && at as int+length==end && is_commit.ensures((&record,),true)
                && terminal_prefix_application(terminal,state,apply)),
            forall|record:&T| #[trigger] is_commit.requires((record,)),
            forall|s:S,r:T| #[trigger] apply.requires((s,r)),
            forall|i:int| 0<=i<trace.len()-1 ==> {
                let (start,previous,old_state)=#[trigger] trace[i];
                let (next,next_sequence,next_state)=trace[i+1];
                &&& start<next && next<=end
                &&& next_sequence as int==(if previous==u64::MAX {u64::MAX as int} else {previous as int+1})
                &&& exists|record:T,length:u64|
                    #[trigger] read.ensures((start,end),Ok(Some((record,length,next_sequence))))
                    && start as int+length==next && apply.ensures((old_state,record),Ok(next_state))
            },
        decreases end as int-offset,
    {
        let (record,length,observed)=match read(offset,end) {
            Ok(Some(row))=>row,
            Ok(None)=>return Err(PrefixError::Truncated),
            Err(error)=>return Err(PrefixError::Read(error)),
        };
        let next=match step_tail(offset,sequence,length,observed,end) {
            Ok(next)=>next,
            Err(error)=>return Err(PrefixError::Boundary(error)),
        };
        if next==end {
            let committed=is_commit(&record);
            assert(is_commit.ensures((&record,),committed));
            if !committed {
                return Err(PrefixError::Terminal);
            }
        }
        let ghost old_state=state;
        state=match apply(state,record) {
            Ok(state)=>state,
            Err(error)=>return Err(PrefixError::Apply(error)),
        };
        assert(exists|r:T,n:u64|
            #[trigger] read.ensures((offset,end),Ok(Some((r,n,observed))))
            && offset as int+n==next && apply.ensures((old_state,r),Ok(state)));
        proof {
            if next==end {
                terminal=Some((offset,record,length,old_state));
                reveal(terminal_prefix_application);
                assert(terminal_prefix_application(terminal,state,apply));
            }
            trace=trace.push((next,observed,state));
        }
        offset=next;
        sequence=observed;
    }
    if offset!=end {
        return Err(PrefixError::Overrun);
    }
    assert(prefix_trace(trace,first,initial,end,read,apply));
    assert(exists|rows:Seq<(u64,u64,S)>|
        #[trigger] prefix_trace(rows,first,initial,end,read,apply) && rows.last()==(end,sequence,state));
    reveal(terminal_prefix_application);
    Ok((sequence,state,Ghost(terminal)))
}

/// Check that the recovered terminal record matches the footer boundary.
pub(super) fn tail_complete(offset:u64,sequence:u64,end:u64,expected:u64)
    -> (complete:bool)
    ensures complete==(offset==end && sequence==expected),
{
    offset==end && sequence==expected
}

pub(super) enum PayloadError<E> { Snapshot, Io(E) }

/// Authenticate and load a tail record before releasing its exact payload to replay.
pub(super) fn tail_payload<T,S,E,V,R>(
    record:&T,commits:bool,verify:V,load:R,
) -> (out:Result<(S,Option<Vec<u8>>),PayloadError<E>>)
    where V:FnOnce(&T)->Result<S,E>, R:FnOnce(&T)->Result<Option<Vec<u8>>,E>,
    requires verify.requires((record,)), load.requires((record,)),
    ensures match out {
        Ok((receipt,payload))=>verify.ensures((record,),Ok(receipt)) && load.ensures((record,),Ok(payload))
            && (commits ==> match payload { None=>true, Some(bytes)=>bytes.len()==0 }),
        Err(PayloadError::Snapshot)=>commits
            && (exists|receipt:S| #[trigger] verify.ensures((record,),Ok(receipt)))
            && exists|bytes:Vec<u8>| #[trigger] load.ensures((record,),Ok(Some(bytes))) && bytes.len()>0,
        Err(PayloadError::Io(error))=>verify.ensures((record,),Err(error))
            || ((exists|receipt:S| #[trigger] verify.ensures((record,),Ok(receipt))) && load.ensures((record,),Err(error))),
    },
{
    let receipt=match verify(record) {
        Ok(receipt)=>receipt,
        Err(error)=>return Err(PayloadError::Io(error)),
    };
    assert(verify.ensures((record,),Ok(receipt)));
    let payload=match load(record) {
        Ok(payload)=>payload,
        Err(error)=>return Err(PayloadError::Io(error)),
    };
    match &payload {
        Some(bytes) if commits && !bytes.is_empty()=>Err(PayloadError::Snapshot),
        _=>Ok((receipt,payload)),
    }
}

}
