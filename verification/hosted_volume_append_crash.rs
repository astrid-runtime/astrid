//! Byte-retention obligations at in-place append and footer crash cuts.

use crate::hosted_volume_footer::{Boundary, ReplayObservation, CheckpointTailError, MAGIC, WIDTH, admit, finish_checkpoint, load_checkpoint, read_footer_bytes};
use crate::hosted_volume_record::{RECORD_FIXED_BYTES, RECORD_MAGIC, overlay_record};
use crate::positional_read::Media;
use crate::storage_fields;
use vstd::prelude::*;

verus! {

/// A cut before the record barrier may retain any combination of new tail
/// bytes. After that barrier, only the footer area may be torn. A completed
/// footer sync also retains the exact footer and its committed EOF.
pub(crate) enum AppendCut {
    WritingRecord,
    WritingFooter,
    FooterSynced,
}

pub(crate) open spec fn retains_prefix(observed:Seq<u8>,prefix:Seq<u8>) -> bool {
    observed.len()>=prefix.len() && observed.take(prefix.len() as int)==prefix
}

pub(crate) open spec fn retained_at_append_cut(
    cut:AppendCut,previous:Seq<u8>,records:Seq<u8>,footer:Seq<u8>,observed:Seq<u8>,
) -> bool {
    match cut {
        AppendCut::WritingRecord=>retains_prefix(observed,previous),
        AppendCut::WritingFooter=>retains_prefix(observed,records) && observed.len()<=records.len()+WIDTH,
        AppendCut::FooterSynced=>observed==records+footer,
    }
}

/// Derive the old and, once synchronized, new record intervals from the
/// production append image. No constraint on unconfirmed bytes is needed.
pub(crate) proof fn append_cut_preserves_record_bytes(
    cut:AppendCut,before:Seq<u8>,start:int,record:Seq<u8>,footer:Seq<u8>,observed:Seq<u8>,
)
    requires 0<=start<=before.len(), footer.len()==WIDTH,
        retained_at_append_cut(cut,before.take(start),
            overlay_record(before,start,record).take(start+record.len()),footer,observed),
    ensures retains_prefix(observed,before.take(start)),
        !(cut is WritingRecord) ==> storage_fields::at(observed,start,record),
        cut is WritingFooter ==> observed.len()<=start+record.len()+WIDTH,
        cut is FooterSynced ==> observed==before.take(start)+record+footer,
{
    broadcast use vstd::seq::group_seq_lemmas;
    let records=overlay_record(before,start,record).take(start+record.len());
    assert(records =~= before.take(start)+record);
    if !(cut is WritingRecord) {
        if cut is FooterSynced {
            assert(observed==records+footer);
            assert(observed.take(records.len() as int) =~= records);
        }
        assert(retains_prefix(observed,records));
        storage_fields::subfield(observed,0,records,0,start);
        storage_fields::subfield(observed,0,records,start,record.len() as int);
        assert(records.take(start) =~= before.take(start));
        assert(records.subrange(start,records.len() as int) =~= record);
    }
}

/// Records already inside the committed prefix remain identical at every
/// append cut. After the record barrier the new record is also recoverable
/// at its exact address, independently of the footer outcome.
pub(crate) proof fn append_cut_retains_positioned_record(
    cut:AppendCut,previous:Seq<u8>,new_record:Seq<u8>,footer:Seq<u8>,observed:Seq<u8>,
    selected_start:int,selected:Seq<u8>,
)
    requires footer.len()==WIDTH,
        retained_at_append_cut(cut,previous,previous+new_record,footer,observed),
        storage_fields::at(previous,selected_start,selected)
            || (!(cut is WritingRecord) && selected_start==previous.len() && selected==new_record),
    ensures storage_fields::at(observed,selected_start,selected),
{
    broadcast use vstd::seq::group_seq_lemmas;
    let records=previous+new_record;
    let confirmed=if cut is WritingRecord { previous } else { records };
    if cut is FooterSynced {
        assert(observed==records+footer);
        assert(observed.take(records.len() as int) =~= records);
    }
    assert(retains_prefix(observed,confirmed));
    if storage_fields::at(previous,selected_start,selected) {
        if !(cut is WritingRecord) {
            assert(confirmed.take(previous.len() as int) =~= previous);
            storage_fields::subfield(observed,0,confirmed,0,previous.len() as int);
        }
        storage_fields::subfield(observed,0,previous,selected_start,selected.len() as int);
        assert(storage_fields::at(observed,selected_start,selected));
    } else {
        storage_fields::subfield(observed,0,confirmed,selected_start,selected.len() as int);
        assert(confirmed.subrange(selected_start,confirmed.len() as int) =~= selected);
    }
}

/// The EOF footer probe only admits a checkpoint wholly within retained records.
pub(crate) proof fn append_footer_cut_keeps_checkpoint_in_records<R,E,H>(
    before:Seq<u8>,start:int,record:Seq<u8>,footer:Seq<u8>,observed:Seq<u8>,
    record_end:u64,physical_len:u64,first:u64,read_at:R,hash:H,
    eof_read:Result<Option<crate::hosted_volume_footer::Boundary>,E>,
)
    where R:FnOnce(u64)->Result<[u8;WIDTH],E>, H:FnOnce(&[u8;32])->[u8;32],
    requires 0<=start<=before.len(), footer.len()==WIDTH, record_end as int==start+record.len(),
        physical_len==observed.len(), WIDTH<=physical_len,
        retained_at_append_cut(AppendCut::WritingFooter,before.take(start),
            overlay_record(before,start,record).take(record_end as int),footer,observed),
        crate::hosted_volume_footer::read.ensures(((physical_len as int-WIDTH) as u64,physical_len,first,read_at,hash),eof_read),
    ensures eof_read matches Ok(Some(boundary)) ==> boundary.end<=record_end
        && observed.subrange(boundary.checkpoint as int,boundary.end as int)
            ==overlay_record(before,start,record).subrange(boundary.checkpoint as int,boundary.end as int),
{
    let written=overlay_record(before,start,record);
    assert(written.len()>=record_end);
    crate::hosted_volume_footer::retained_footer_keeps_checkpoint_in_records(
        written,observed,record_end,physical_len,first,read_at,hash,eof_read,
    );
}

/// The native footer writer leaves exactly the selected frontier at EOF.
/// The caller supplies the media-retention fact for a successful footer flush.
pub(crate) proof fn flushed_frontier_at_reopen<S,H,N>(
    original: &mut S, boundary: &Boundary, hash: H, no_commit: N, reopened: Seq<u8>,
)
    where S: crate::hosted_volume_footer::Output, H: FnOnce(&[u8;32])->[u8;32],
        N: FnOnce()->S::Error,
    requires
        crate::hosted_volume_footer::write_frontier.ensures((original,boundary,hash,no_commit),Ok(())),
        reopened == final(original).image(),
    ensures
        boundary.checkpoint != 0,
        reopened.take(boundary.end as int) == old(original).image().take(boundary.end as int),
        reopened.len() == boundary.end as int + WIDTH,
        exists|prefix:[u8;32],digest:[u8;32]| #[trigger] hash.ensures((&prefix,),digest)
            && prefix@ == MAGIC@ + boundary.fields()
            && storage_fields::at(reopened,boundary.end as int,prefix@+digest@),
{
    broadcast use vstd::seq::group_seq_lemmas;
    let (prefix,digest) = choose|prefix:[u8;32],digest:[u8;32]| #[trigger] hash.ensures((&prefix,),digest)
        && prefix@ == MAGIC@ + boundary.fields()
        && reopened == old(original).image().take(boundary.end as int)+prefix@+digest@;
    assert(reopened.subrange(boundary.end as int,reopened.len() as int) =~= prefix@+digest@);
}

/// A synchronized footer selects the committed checkpoint from the exact
/// retained EOF. An I/O failure still prevents recovery from that footer.
pub(crate) fn synced_append_footer<M:Media,H>(
    media:&M,physical_len:u64,first:u64,expected:&Boundary,encoded:&[u8;32],digest:&[u8;32],hash:H,
) -> (out:Result<Option<Boundary>,crate::positional_read::Error<M::Error>>)
    where H:FnOnce(&[u8;32])->[u8;32],
    requires physical_len==media.image().len(), expected.end as int+WIDTH==physical_len,
        first<=expected.checkpoint<expected.end,
        encoded@==MAGIC@+expected.fields(),
        storage_fields::at(media.image(),expected.end as int,encoded@+digest@),
        forall|prefix:&[u8;32]| #[trigger] hash.requires((prefix,)),
        hash.ensures((encoded,),*digest),
        forall|other:[u8;32],sum:[u8;32]| #[trigger] hash.ensures((&other,),sum)
            && other@==encoded@ ==> sum@==digest@,
    ensures out matches Ok(found) ==> found matches Some(boundary)
        && boundary.end==expected.end && boundary.checkpoint==expected.checkpoint
        && boundary.sequence==expected.sequence,
{
    crate::hosted_volume_footer::recover_at_eof(physical_len,
        |at:u64,len:u64| -> (result:Result<Option<Boundary>,crate::positional_read::Error<M::Error>>)
            requires at as int+WIDTH==len,len==physical_len,
            ensures result matches Ok(found) ==> found matches Some(boundary)
                && boundary.end==expected.end && boundary.checkpoint==expected.checkpoint
                && boundary.sequence==expected.sequence,
        {
            assert(at==expected.end);
            let bytes=read_footer_bytes(media,at)?;
            assert(bytes@==encoded@+digest@);
            Ok(admit(&bytes,at,first,hash))
        })
}

/// Specialize the synchronized EOF reader to the append cut and exact footer.
pub(crate) fn recover_synced_append<M:Media,H>(
    media:&M,physical_len:u64,before:Ghost<Seq<u8>>,start:u64,record:Ghost<Seq<u8>>,
    first:u64,expected:&Boundary,encoded:&[u8;32],digest:&[u8;32],hash:H,
) -> (out:Result<Option<Boundary>,crate::positional_read::Error<M::Error>>)
    where H:FnOnce(&[u8;32])->[u8;32],
    requires start<=before@.len(), expected.end as int==start as int+record@.len(),
        physical_len==media.image().len(), first<=expected.checkpoint<expected.end,
        encoded@==MAGIC@+expected.fields(),
        retained_at_append_cut(AppendCut::FooterSynced,before@.take(start as int),
            overlay_record(before@,start as int,record@).take(expected.end as int),encoded@+digest@,media.image()),
        forall|prefix:&[u8;32]| #[trigger] hash.requires((prefix,)),
        hash.ensures((encoded,),*digest),
        forall|other:[u8;32],sum:[u8;32]| #[trigger] hash.ensures((&other,),sum)
            && other@==encoded@ ==> sum@==digest@,
    ensures out matches Ok(found) ==> found matches Some(boundary)
        && boundary.end==expected.end && boundary.checkpoint==expected.checkpoint
        && boundary.sequence==expected.sequence && storage_fields::at(media.image(),start as int,record@),
{
    proof {
        append_cut_preserves_record_bytes(AppendCut::FooterSynced,before@,start as int,record@,
            encoded@+digest@,media.image());
        assert(media.image().subrange(expected.end as int,physical_len as int) =~= encoded@+digest@);
    }
    synced_append_footer(media,physical_len,first,expected,encoded,digest,hash)
}

pub(crate) enum SyncedRecoveryError<I,E> {
    Footer(crate::positional_read::Error<I>),
    Checkpoint(E),
    Replay(CheckpointTailError<E>),
}

/// Carry the recovered checkpoint and footer bounds into the production loader
/// and replay dispatcher. The checkpoint decoder supplies the initial state.
pub(crate) fn load_synced_checkpoint<M:Media,H,R,D,T,K,P,N,E>(
    media:&M,physical_len:u64,first:u64,expected:&Boundary,encoded:&[u8;32],digest:&[u8;32],hash:H,
    read:R,decode:D,replay:T,
) -> (out:Result<Option<(u64,N)>,SyncedRecoveryError<M::Error,E>>)
    where H:FnOnce(&[u8;32])->[u8;32], R:FnOnce(u64,u64)->Result<Option<(K,P)>,E>,
        D:FnOnce(u64,K,P)->Result<(u64,u64,N),E>, T:FnOnce(N,u64,u64,u64,u64)->Result<N,E>,
    requires physical_len==media.image().len(), expected.end as int+WIDTH==physical_len,
        first<=expected.checkpoint<expected.end, encoded@==MAGIC@+expected.fields(),
        storage_fields::at(media.image(),expected.end as int,encoded@+digest@),
        forall|prefix:&[u8;32]| #[trigger] hash.requires((prefix,)),
        hash.ensures((encoded,),*digest),
        forall|other:[u8;32],sum:[u8;32]| #[trigger] hash.ensures((&other,),sum)
            && other@==encoded@ ==> sum@==digest@,
        read.requires((expected.checkpoint,expected.end)),
        forall|header:K,payload:P| #[trigger] read.ensures((expected.checkpoint,expected.end),Ok(Some((header,payload))))
            ==> decode.requires((expected.checkpoint,header,payload)),
        forall|header:K,payload:P,length:u64,seq:u64,state:N,next:u64|
            #[trigger] decode.ensures((expected.checkpoint,header,payload),Ok((length,seq,state)))
            && next as int==expected.checkpoint as int+length && next<expected.end
            ==> #[trigger] replay.requires((state,seq,next,expected.end,expected.sequence)),
    ensures out matches Ok(Some((next,state))) ==> exists|header:K,payload:P,length:u64,seq:u64,initial:N|
        #[trigger] read.ensures((expected.checkpoint,expected.end),Ok(Some((header,payload))))
        && #[trigger] decode.ensures((expected.checkpoint,header,payload),Ok((length,seq,initial)))
        && next as int==expected.checkpoint as int+length && next<=expected.end
        && (next==expected.end ==> state==initial && seq==expected.sequence)
        && (next<expected.end ==> replay.ensures((initial,seq,next,expected.end,expected.sequence),Ok(state))),
{
    let boundary=match synced_append_footer(media,physical_len,first,expected,encoded,digest,hash) {
        Ok(Some(boundary))=>boundary,
        Ok(None)=>{ assert(false); return Ok(None); },
        Err(error)=>return Err(SyncedRecoveryError::Footer(error)),
    };
    let (length,sequence,initial)=match load_checkpoint(&boundary,read,decode) {
        Ok(Some(value))=>value,
        Ok(None)=>return Ok(None),
        Err(error)=>return Err(SyncedRecoveryError::Checkpoint(error)),
    };
    match finish_checkpoint(&boundary,length,sequence,initial,replay) {
        Ok(value)=>Ok(Some(value)),
        Err(error)=>Err(SyncedRecoveryError::Replay(error)),
    }
}

/// Carry the admitted footer limit through the native snapshot reader to the
/// exact nonempty payload interval in the same reopened media.
fn read_footer_snapshot_bytes<M,H,E,R,C,P>(
    media:&M,boundary:&Boundary,read:R,is_commit:C,payload:P,
    span:Ghost<spec_fn(H)->crate::hosted_volume_footer::PayloadSpan>,
) -> (out:Result<Option<(H,Vec<u8>)>,E>)
    where M:Media, R:FnOnce(&M,u64,u64)->Result<Option<H>,E>,
        C:FnOnce(&H)->bool, P:FnOnce(&M,&H)->Result<Option<Vec<u8>>,E>,
    requires boundary.end<=media.image().len(),
        read.requires((media,boundary.checkpoint,boundary.end)),
        forall|h:H| #[trigger] read.ensures((media,boundary.checkpoint,boundary.end),Ok(Some(h)))
            ==> is_commit.requires((&h,))
                && boundary.checkpoint<=(span@)(h).offset
                && (span@)(h).offset as int+(span@)(h).length<=boundary.end,
        forall|h:H| #[trigger] is_commit.ensures((&h,),true) ==> payload.requires((media,&h)),
        forall|h:H,bytes:Vec<u8>| #[trigger] payload.ensures((media,&h),Ok(Some(bytes)))
            ==> bytes.len()==(span@)(h).length
                && bytes@==media.image().subrange((span@)(h).offset as int,
                    (span@)(h).offset as int+(span@)(h).length),
    ensures out matches Ok(Some((header,bytes))) ==> {
        let selected=(span@)(header);
        &&& boundary.checkpoint<=selected.offset
        &&& selected.offset as int+selected.length<=boundary.end
        &&& bytes.len()==selected.length && bytes.len()>0
        &&& bytes@==media.image().subrange(selected.offset as int,
            selected.offset as int+selected.length)
    },
{
    crate::hosted_volume_footer::read_commit_snapshot(
        media,boundary.checkpoint,boundary.end,read,is_commit,payload,
    )
}

/// A retry starts at or beyond the acknowledged record. Induct through
/// any number of retries, each of which can stop before its own record sync.
pub(crate) proof fn append_retries_preserve_acknowledged_prefix(
    acknowledged:Seq<u8>,images:Seq<Seq<u8>>,starts:Seq<int>,
)
    requires images.len()>0, starts.len()+1==images.len(),
        retains_prefix(images[0],acknowledged),
        forall|i:int| 0<=i<starts.len() ==> acknowledged.len()<=#[trigger] starts[i]<=images[i].len(),
        forall|i:int| 0<=i<starts.len() ==> #[trigger] retains_prefix(images[i+1],images[i].take(starts[i])),
    ensures retains_prefix(images.last(),acknowledged),
    decreases starts.len(),
{
    broadcast use vstd::seq::group_seq_lemmas;
    if starts.len()>0 {
        let prior=images.drop_last();
        let prior_starts=starts.drop_last();
        assert forall|i:int| 0<=i<prior_starts.len() implies
            acknowledged.len()<=#[trigger] prior_starts[i]<=prior[i].len() by {
            assert(prior_starts[i]==starts[i] && prior[i]==images[i]);
        }
        assert forall|i:int| 0<=i<prior_starts.len() implies
            #[trigger] retains_prefix(prior[i+1],prior[i].take(prior_starts[i])) by {
            assert(prior[i+1]==images[i+1] && prior[i]==images[i] && prior_starts[i]==starts[i]);
        }
        append_retries_preserve_acknowledged_prefix(acknowledged,prior,prior_starts);
        let i=starts.len()-1;
        assert(prior.last()==images[i]);
        let preserved=images[i].take(starts[i]);
        assert(retains_prefix(images[i+1],preserved));
        assert(preserved.take(acknowledged.len() as int) =~= acknowledged);
        assert(images.last().take(acknowledged.len() as int) =~= acknowledged);
    }
}

/// A positioned marker read at the start of a retained fixed record must
/// enter the header path rather than stop at a footer or a short suffix.
pub(crate) fn retained_record_scan_entry(
    marker:[u8;8],physical_end:u64,offset:u64,image:Ghost<Seq<u8>>,
) -> (entry:crate::hosted_volume_footer::ScanEntry)
    requires physical_end==image@.len(),
        offset as int+RECORD_FIXED_BYTES<=physical_end,
        storage_fields::at(image@,offset as int,RECORD_MAGIC@),
        marker@==image@.subrange(offset as int,offset as int+8),
    ensures entry is Record,
{
    assert(marker@==RECORD_MAGIC@);
    assert(RECORD_MAGIC@[3]==b'R');
    assert(MAGIC@[3]==b'F');
    crate::hosted_volume_footer::classify_scan_entry(
        marker,physical_end.saturating_sub(offset),RECORD_FIXED_BYTES as u64,
    )
}

/// An intact marker and a complete decoded span with the next sequence
/// force fallback to the exact next record cursor.
pub(crate) fn retained_record_scan_progress(
    marker:[u8;8],physical_end:u64,offset:u64,image:Ghost<Seq<u8>>,
    previous:u64,observed:u64,length:u64,
) -> (progress:crate::hosted_volume_footer::RecordProgress)
    requires physical_end==image@.len(), RECORD_FIXED_BYTES<=length,
        offset as int+length<=physical_end,
        storage_fields::at(image@,offset as int,RECORD_MAGIC@),
        marker@==image@.subrange(offset as int,offset as int+8),
        observed as int==(if previous==u64::MAX {u64::MAX as int} else {previous as int+1}),
    ensures progress.end as int==offset as int+length, progress.sequence==observed,
{
    let entry=retained_record_scan_entry(marker,physical_end,offset,image);
    assert(entry is Record);
    match crate::hosted_volume_footer::recover_record_progress(previous,observed,offset,length,physical_end) {
        Ok(progress)=>progress,
        Err(_)=>{ proof { assert(false); } unreached() },
    }
}

/// Fixed header bytes retained at the scan cursor carry their own sequence
/// and record length into the checked scan progression.
pub(crate) fn retained_fixed_header_scan_progress(
    marker:[u8;8],fixed:&[u8;75],physical_end:u64,offset:u64,image:Ghost<Seq<u8>>,
    previous:u64,expected:u64,length:u64,name_limit:usize,
) -> (progress:crate::hosted_volume_footer::RecordProgress)
    requires physical_end==image@.len(),
        RECORD_FIXED_BYTES<=length, offset as int+length<=physical_end,
        storage_fields::at(image@,offset as int,RECORD_MAGIC@),
        marker@==image@.subrange(offset as int,offset as int+8),
        fixed@==image@.subrange(offset as int,offset as int+RECORD_FIXED_BYTES),
        crate::hosted_volume_footer::record_word(fixed@,8)==length,
        crate::hosted_volume_footer::record_word(fixed@,16)==expected,
        expected as int==(if previous==u64::MAX {u64::MAX as int} else {previous as int+1}),
        ({
            let name=vstd::bytes::spec_u16_from_le_bytes(fixed@.subrange(25,27));
            let payload=crate::hosted_volume_footer::record_word(fixed@,35);
            0<name<=name_limit && RECORD_FIXED_BYTES+name as int+payload==length
        }),
    ensures progress.end as int==offset as int+length, progress.sequence==expected,
{
    let Some((span,(observed,_,_,_)))=
        crate::hosted_volume_footer::decode_fixed_record(fixed,offset,physical_end,name_limit)
    else { assert(false); unreached() };
    retained_record_scan_progress(marker,physical_end,offset,image,previous,observed,span.total)
}

/// If fallback has reached the new record after its barrier, positioned
/// reads drive the real framing and cursor checks without a usable footer.
pub(crate) fn scan_barriered_record<M:Media>(
    media:&M,physical_end:u64,offset:u64,previous:u64,expected:u64,length:u64,name_limit:usize,
    cut:Ghost<AppendCut>,prefix:Ghost<Seq<u8>>,record:Ghost<Seq<u8>>,footer:Ghost<Seq<u8>>,
) -> (out:Result<crate::hosted_volume_footer::RecordProgress,crate::positional_read::Error<M::Error>>)
    requires physical_end==media.image().len(), offset==prefix@.len(),
        !(cut@ is WritingRecord), footer@.len()==WIDTH, record@.len()==length,
        retained_at_append_cut(cut@,prefix@,prefix@+record@,footer@,media.image()),
        RECORD_FIXED_BYTES<=length, record@.take(8)==RECORD_MAGIC@,
        crate::hosted_volume_footer::record_word(record@.take(75),8)==length,
        crate::hosted_volume_footer::record_word(record@.take(75),16)==expected,
        expected as int==(if previous==u64::MAX {u64::MAX as int} else {previous as int+1}),
        ({
            let name=vstd::bytes::spec_u16_from_le_bytes(record@.subrange(25,27));
            let payload=crate::hosted_volume_footer::record_word(record@.take(75),35);
            0<name<=name_limit && RECORD_FIXED_BYTES+name as int+payload==length
        }),
    ensures out matches Ok(progress) ==> progress.end as int==offset as int+length
        && progress.sequence==expected && storage_fields::at(media.image(),offset as int,record@),
{
    proof {
        append_cut_retains_positioned_record(
            cut@,prefix@,record@,footer@,media.image(),offset as int,record@,
        );
        storage_fields::subfield(media.image(),offset as int,record@,0,75);
        storage_fields::subfield(media.image(),offset as int,record@,0,8);
    }
    let fixed=crate::hosted_volume_footer::read_fixed_record(media,offset)?;
    let mut marker=[0u8;8];
    marker.copy_from_slice(&fixed[..8]);
    proof {
        assert(fixed@ =~= record@.take(75));
        assert(marker@ =~= record@.take(8));
        assert(record@.take(75).subrange(25,27) =~= record@.subrange(25,27));
    }
    Ok(retained_fixed_header_scan_progress(marker,&fixed,physical_end,offset,Ghost(media.image()),
        previous,expected,length,name_limit))
}

/// Replay the earlier committed prefix before examining the new record.
/// Successful replay supplies the actual predecessor namespace and sequence.
pub(crate) enum BarrieredScanError<I,E> {
    Prefix(crate::hosted_volume_footer::PrefixError<E>),
    Read(crate::positional_read::Error<I>),
}
pub(crate) fn replay_before_barriered_record<M:Media,T,S,E,R,A,C>(
    media:&M,physical_end:u64,first:u64,offset:u64,initial:S,
    expected:u64,length:u64,name_limit:usize,read:R,apply:A,is_commit:C,
    cut:Ghost<AppendCut>,prefix:Ghost<Seq<u8>>,record:Ghost<Seq<u8>>,footer:Ghost<Seq<u8>>,
) -> (out:Result<Option<(S,crate::hosted_volume_footer::RecordProgress)>,BarrieredScanError<M::Error,E>>)
    where R:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>,
        A:Fn(S,T)->Result<S,E>, C:Fn(&T)->bool,
    requires physical_end==media.image().len(), offset==prefix@.len(),
        !(cut@ is WritingRecord), footer@.len()==WIDTH, record@.len()==length,
        retained_at_append_cut(cut@,prefix@,prefix@+record@,footer@,media.image()),
        RECORD_FIXED_BYTES<=length, record@.take(8)==RECORD_MAGIC@,
        crate::hosted_volume_footer::record_word(record@.take(75),8)==length,
        crate::hosted_volume_footer::record_word(record@.take(75),16)==expected,
        ({
            let name=vstd::bytes::spec_u16_from_le_bytes(record@.subrange(25,27));
            let payload=crate::hosted_volume_footer::record_word(record@.take(75),35);
            0<name<=name_limit && RECORD_FIXED_BYTES+name as int+payload==length
        }),
        first<=offset,
        forall|at:u64| at<offset ==> #[trigger] read.requires((at,offset)),
        forall|at:u64,row:T,size:u64,seq:u64| at<offset
            && #[trigger] read.ensures((at,offset),Ok(Some((row,size,seq)))) ==> size>0,
        forall|row:&T| #[trigger] is_commit.requires((row,)),
        forall|state:S,row:T| #[trigger] apply.requires((state,row)),
    ensures out matches Ok(Some((state,progress))) ==> progress.end as int==offset as int+length
        && progress.sequence==expected && storage_fields::at(media.image(),offset as int,record@)
        && exists|trace:Seq<(u64,u64,S)>|
            #[trigger] crate::hosted_volume_footer::prefix_trace(trace,first,initial,offset,read,apply)
            && trace.last().0==offset && trace.last().2==state
            && expected as int==(if trace.last().1==u64::MAX {u64::MAX as int} else {trace.last().1 as int+1}),
{
    let (previous,state,_)=match crate::hosted_volume_footer::replay_committed_prefix(
        first,offset,initial,read,apply,is_commit,
    ) {
        Ok(prefix)=>prefix,
        Err(error)=>return Err(BarrieredScanError::Prefix(error)),
    };
    if expected!=previous.saturating_add(1) { return Ok(None); }
    let progress=match scan_barriered_record(media,physical_end,offset,previous,expected,length,
        name_limit,cut,prefix,record,footer) {
        Ok(progress)=>progress,
        Err(error)=>return Err(BarrieredScanError::Read(error)),
    };
    proof {
        let trace=choose|trace:Seq<(u64,u64,S)>|
            #[trigger] crate::hosted_volume_footer::prefix_trace(trace,first,initial,offset,read,apply)
            && trace.last()==(offset,previous,state);
        assert(exists|rows:Seq<(u64,u64,S)>|
            #[trigger] crate::hosted_volume_footer::prefix_trace(rows,first,initial,offset,read,apply)
            && rows.last().0==offset && rows.last().2==state
            && expected as int==(if rows.last().1==u64::MAX {u64::MAX as int} else {rows.last().1 as int+1}));
    }
    Ok(Some((state,progress)))
}

/// The same physical span supplies the checksum bytes and the installed
/// extent. The logical write coordinates remain separate from that span.
pub(crate) fn authenticate_recovered_write<M,H,E,V,F,O>(
    media:&M,payload:crate::hosted_volume_footer::PayloadSpan,buffer:&mut [u8],hash:&mut H,
    old_length:u64,start:u64,verify:V,overflow:O,install:F,
    span:Ghost<crate::hosted_volume_footer::RecordSpan>,fields:Ghost<(u64,u8,u64,[u8;32])>,
    name:Ghost<Seq<u8>>,
) -> (installed:Option<Ghost<ReplayObservation>>)
    where M:Media, H:crate::hosted_volume_footer::PayloadHash,
        V:FnOnce(&H)->Result<(),E>, O:FnOnce()->E, F:FnOnce(u64,u64,u64,u64)->Result<(),E>,
    requires old(buffer).len()>0, payload.offset as int+payload.length<=u64::MAX,
        overflow.requires(()), payload.length>0,
        crate::hosted_volume_footer::RecordSpan::payload.ensures((&span@,),payload),
        fields@.1==crate::hosted_volume_operation::Operation::Write as u8 && start==fields@.2,
        forall|context:&H| crate::hosted_volume_footer::final_hash_prefix(
            media,payload.offset,payload.length,context.added(),old(hash).added())
            ==> #[trigger] verify.requires((context,)),
        forall|end:u64,length:u64| end as int==start as int+payload.length
            && length==if old_length>end {old_length} else {end}
            ==> #[trigger] install.requires((start,end,payload.offset,length)),
    ensures installed matches Some(observation) ==> crate::hosted_volume_footer::final_hash_prefix(
            media,payload.offset,payload.length,final(hash).added(),old(hash).added())
        && verify.ensures((&*final(hash),),Ok(()))
        && observation@==crate::hosted_volume_footer::replay_observation(
            span@,fields@,name@,payload,
            media.image().subrange(payload.offset as int,payload.offset as int+payload.length))
        && final(hash).added()==old(hash).added()+observation@.payload
        && start as int+payload.length<=u64::MAX
        && ({
            let end=(start as int+payload.length) as u64;
            let length=if old_length>end {old_length} else {end};
            install.ensures((start,end,payload.offset,length),Ok(()))
        }),
{
    let Ok(authenticated)=crate::hosted_volume_footer::verify_streamed_payload(media,payload,buffer,hash,verify)
    else { return None; };
    let authenticated=authenticated.span();
    let installation=crate::hosted_volume_region_create::apply_recovered_write(
        old_length,start,authenticated,overflow,install,
    );
    match installation {
        Ok(value)=>{
            assert(value==());
            assert(installation==Ok(()));
            let ghost bytes=media.image().subrange(
                authenticated.offset as int,authenticated.offset as int+authenticated.length,
            );
            Some(Ghost(crate::hosted_volume_footer::replay_observation(
                span@,fields@,name@,authenticated,bytes,
            )))
        },
        Err(_)=>None,
    }
}

/// Compose the native installation wrapper with the checked logical bounds
/// contract of its callback, preserving the physical span and predecessor length.
proof fn native_write_installation_coordinates<E,F,O,W,M>(
    expected:crate::hosted_volume_footer::PayloadSpan,
    authenticated:crate::hosted_volume_footer::AuthenticatedWrite,has_buffered:bool,
    old_length:u64,logical:u64,install:F,overflow:O,write:W,map_error:M,
)
    where F:FnOnce(u64,u64,u64,u64)->Result<(),E>, O:FnOnce()->E,
        W:FnOnce(crate::hosted_volume_footer::PayloadSpan)->Result<(),E>,
        M:FnOnce(crate::hosted_volume_footer::TailWriteSpanError)->E,
    requires crate::hosted_volume_footer::install_authenticated_write.ensures(
            (expected,authenticated,has_buffered,write,map_error),Ok(())),
        forall|span:crate::hosted_volume_footer::PayloadSpan|
            #[trigger] write.ensures((span,),Ok(())) ==>
                crate::hosted_volume_region_create::apply_recovered_write.ensures(
                    (old_length,logical,span,overflow,install),Ok(())),
    ensures expected==authenticated.span_spec() && expected.length>0 && !has_buffered,
        logical as int+expected.length<=u64::MAX,
        ({
            let end=(logical as int+expected.length) as u64;
            let length=if old_length>end {old_length} else {end};
            install.ensures((logical,end,expected.offset,length),Ok(()))
        }),
{
    assert(write.ensures((expected,),Ok(())));
    assert(crate::hosted_volume_region_create::apply_recovered_write.ensures(
        (old_length,logical,expected,overflow,install),Ok(())));
}

/// Relate the authenticated stream used by the installer to the same
/// record observation used for buffered replay.
proof fn streamed_write_installation_observation<M:Media,H,E,V,F>(
    media:&M,observation:ReplayObservation,before:&H,after:&H,
    old_length:u64,verify:V,install:F,
)
    where H:crate::hosted_volume_footer::PayloadHash,
        V:FnOnce(&H)->Result<(),E>, F:FnOnce(u64,u64,u64,u64)->Result<(),E>,
    requires observation.operation==crate::hosted_volume_operation::Operation::Write as u8,
        observation.payload.len()==observation.payload_span.length,
        observation.logical_offset as int+observation.payload_span.length<=u64::MAX,
        crate::hosted_volume_footer::final_hash_prefix(
            media,observation.payload_span.offset,observation.payload_span.length,
            after.added(),before.added()),
        observation.payload_span.offset as int+observation.payload_span.length<=media.image().len(),
        observation.payload==media.image().subrange(observation.payload_span.offset as int,
            observation.payload_span.offset as int+observation.payload_span.length),
        verify.ensures((after,),Ok(())),
        ({
            let end=(observation.logical_offset as int+observation.payload_span.length) as u64;
            let length=if old_length>end {old_length} else {end};
            install.ensures((observation.logical_offset,end,observation.payload_span.offset,length),Ok(()))
        }),
    ensures after.added()==before.added()+observation.payload,
        ({
            let end=(observation.logical_offset as int+observation.payload_span.length) as u64;
            let length=if old_length>end {old_length} else {end};
            verify.ensures((after,),Ok(()))
                && install.ensures((observation.logical_offset,end,observation.payload_span.offset,length),Ok(()))
        }),
{
    if observation.payload_span.length==0 {
        assert(observation.payload =~= Seq::<u8>::empty());
        assert(before.added()+observation.payload =~= before.added());
    }
}

/// Build the observation from decoded header/name witnesses and the
/// bytes added by successful streaming of that header's own payload.
proof fn observe_streamed_write<M:Media,H,E,V>(
    media:&M,offset:u64,end:u64,name_limit:usize,fixed:[u8;75],
    span:crate::hosted_volume_footer::RecordSpan,fields:(u64,u8,u64,[u8;32]),name:Vec<u8>,
    body:crate::hosted_volume_footer::PayloadSpan,before:&H,after:&H,verify:V,
) -> (observation:ReplayObservation)
    where H:crate::hosted_volume_footer::PayloadHash, V:FnOnce(&H)->Result<(),E>,
    requires
        crate::hosted_volume_footer::read_fixed_record.ensures((media,offset),Ok(fixed)),
        crate::hosted_volume_footer::record_span.ensures((&fixed,offset,end,name_limit),Some(span)),
        crate::hosted_volume_footer::record_fields.ensures((&fixed,),fields),
        crate::hosted_volume_footer::read_record_name.ensures((media,&span),Ok(name)),
        crate::hosted_volume_footer::RecordSpan::payload.ensures((&span,),body),
        fields.1==crate::hosted_volume_operation::Operation::Write as u8, body.length>0,
        crate::hosted_volume_footer::final_hash_prefix(media,body.offset,body.length,after.added(),before.added()),
        verify.ensures((after,),Ok(())),
    ensures
        observation.start==offset && observation.length==span.total,
        observation.sequence==fields.0 && observation.operation==fields.1 && observation.logical_offset==fields.2,
        observation.checksum==fields.3@ && observation.name==name@ && observation.payload_span==body,
        observation.payload.len()==body.length && after.added()==before.added()+observation.payload,
{
    let payload=media.image().subrange(body.offset as int,body.offset as int+body.length);
    crate::hosted_volume_footer::replay_observation(span,fields,name@,body,payload)
}

/// Carry the exact backing returned by native tail repair into the
/// record barrier, footer write, and final flush.
fn settle_recovered_footer<S,E,T,F,B,P,C>(
    original:S,physical:u64,selected:u64,truncate:T,flush_tail:F,
    barrier:B,prepare:P,flush_footer:C,
) -> (out:Result<S,E>)
    where T:FnOnce(S,u64)->Result<S,E>, F:FnOnce(&S)->Result<(),E>,
        B:FnOnce(&S)->Result<(),E>, P:FnOnce(&S)->Result<(),E>, C:FnOnce(&S)->Result<(),E>,
    requires physical!=selected ==> truncate.requires((original,selected)),
        forall|shortened:S| truncate.ensures((original,selected),Ok(shortened))
            ==> #[trigger] flush_tail.requires((&shortened,)),
        forall|backing:S| #[trigger] crate::hosted_volume_footer::repair_recovered_tail.ensures(
            (original,physical,selected,false,truncate,flush_tail),Ok(backing))
            ==> barrier.requires((&backing,)),
        forall|backing:S| #[trigger] barrier.ensures((&backing,),Ok(()))
            ==> prepare.requires((&backing,)),
        forall|backing:S| #[trigger] prepare.ensures((&backing,),Ok(()))
            ==> flush_footer.requires((&backing,)),
    ensures match out {
        Ok(backing) => {
            &&& (physical==selected ==> backing==original)
            &&& (physical!=selected ==> truncate.ensures((original,selected),Ok(backing))
                && flush_tail.ensures((&backing,),Ok(())))
            &&& barrier.ensures((&backing,),Ok(()))
            &&& prepare.ensures((&backing,),Ok(()))
            &&& flush_footer.ensures((&backing,),Ok(()))
        },
        Err(error) => crate::hosted_volume_footer::repair_recovered_tail.ensures(
            (original,physical,selected,false,truncate,flush_tail),Err(error))
            || exists|backing:S| #[trigger] crate::hosted_volume_footer::repair_recovered_tail.ensures(
                (original,physical,selected,false,truncate,flush_tail),Ok(backing))
                && (barrier.ensures((&backing,),Err(error))
                    || (barrier.ensures((&backing,),Ok(())) && (
                        prepare.ensures((&backing,),Err(error))
                        || (prepare.ensures((&backing,),Ok(()))
                            && flush_footer.ensures((&backing,),Err(error)))
                    ))),
    },
{
    let backing=crate::hosted_volume_footer::repair_recovered_tail(
        original,physical,selected,false,truncate,flush_tail,
    )?;
    let mut state=crate::hosted_volume_footer::FlushState::Required;
    crate::hosted_volume_footer::confirm_prepared(
        &mut state,&backing,barrier,prepare,flush_footer,
    )?;
    Ok(backing)
}

/// Matching authenticated write intervals and predecessor lengths drive
/// the same logical and physical installation on both recovered views.
pub(crate) proof fn retained_write_installations_agree<E,F,G,O,Q>(
    old_length:u64,start:u64,left:crate::hosted_volume_footer::PayloadSpan,
    right:crate::hosted_volume_footer::PayloadSpan,overflow_left:O,overflow_right:Q,
    install_left:F,install_right:G,
)
    where F:FnOnce(u64,u64,u64,u64)->Result<(),E>, G:FnOnce(u64,u64,u64,u64)->Result<(),E>,
        O:FnOnce()->E, Q:FnOnce()->E,
    requires left.offset==right.offset, left.length==right.length,
        crate::hosted_volume_region_create::apply_recovered_write.ensures(
            (old_length,start,left,overflow_left,install_left),Ok(())),
        crate::hosted_volume_region_create::apply_recovered_write.ensures(
            (old_length,start,right,overflow_right,install_right),Ok(())),
    ensures start as int+left.length<=u64::MAX && ({
        let end=(start as int+left.length) as u64;
        let length=if old_length>end { old_length } else { end };
        install_left.ensures((start,end,left.offset,length),Ok(()))
            && install_right.ensures((start,end,left.offset,length),Ok(()))
    }),
{
    assert(left==right);
}

/// A retained emitted Commit with the canonical key and zero logical
/// offset passes the same boundary admission used by native recovery.
pub(crate) fn admit_retained_commit(
    tag:u8,name:&[u8],logical_offset:u64,
) -> (admitted:bool)
    requires tag==crate::hosted_volume_operation::Operation::Commit as u8,
        name@==crate::hosted_volume_operation::COMMIT_REGION_BYTES@,
        logical_offset==0,
    ensures admitted,
{
    let Some(operation)=crate::hosted_volume_operation::Operation::decode(tag) else {
        assert(false);
        return false;
    };
    assert(operation==crate::hosted_volume_operation::Operation::Commit);
    crate::hosted_volume_operation::is_commit_boundary(operation,name,logical_offset)
}

/// Each trace row records the private namespace and frontier returned by
/// one consecutive load-and-apply step of the native fallback scanner.
#[verifier::rlimit(60)]
pub(crate) proof fn applied_prefix_reaches_terminal_commit<S,H,P,E,L,A>(
    initial:S,first:u64,committed_end:u64,committed_sequence:u64,states:Seq<S>,frontiers:Seq<(u64,u64)>,
    headers:Seq<H>,payloads:Seq<P>,progress:Seq<crate::hosted_volume_footer::RecordProgress>,
    commits:Seq<bool>,load:L,apply:A,
)
    where H:Copy, L:Fn(H)->Result<P,E>, A:Fn(S,H,&P)->Result<S,E>,
    requires progress.len()>0,
        states.len()==progress.len()+1, frontiers.len()==states.len(),
        headers.len()==progress.len(), payloads.len()==progress.len(), commits.len()==progress.len(),
        states[0]==initial, frontiers[0]==(first,0),
        commits.last(), progress.last().end==committed_end, progress.last().sequence==committed_sequence,
        forall|i:int| 0<=i<progress.len() ==> {
            let predecessor=if i==0 { (first,0u64) } else { (progress[i-1].end,progress[i-1].sequence) };
            &&& predecessor.0<(#[trigger] progress[i]).end<=committed_end
            &&& progress[i].sequence as int==(if predecessor.1==u64::MAX {u64::MAX as int} else {predecessor.1 as int+1})
        },
        forall|i:int| 0<=i<progress.len() ==> #[trigger] crate::hosted_volume_footer::apply_scan_record.ensures(
            (states[i],headers[i],&progress[i],frontiers[i],commits[i],load,apply),
            Ok((states[i+1],frontiers[i+1],payloads[i]))),
    ensures frontiers.last()==(committed_end,committed_sequence),
        forall|i:int| 0<=i<progress.len() ==>
            #[trigger] load.ensures((headers[i],),Ok(payloads[i]))
            && apply.ensures((states[i],headers[i],&payloads[i]),Ok(states[i+1])),
{
    assert forall|i:int| 0<=i<progress.len() implies
        #[trigger] load.ensures((headers[i],),Ok(payloads[i]))
        && apply.ensures((states[i],headers[i],&payloads[i]),Ok(states[i+1])) by {
        assert(crate::hosted_volume_footer::apply_scan_record.ensures(
            (states[i],headers[i],&progress[i],frontiers[i],commits[i],load,apply),
            Ok((states[i+1],frontiers[i+1],payloads[i]))));
    }
    let i=progress.len()-1;
    assert(crate::hosted_volume_footer::apply_scan_record.ensures(
        (states[i],headers[i],&progress[i],frontiers[i],commits[i],load,apply),
        Ok((states[i+1],frontiers[i+1],payloads[i]))));
    assert(commits[i]==commits.last());
}

/// Once fallback recovery has applied the acknowledged Commit, any
/// further applied records retain or advance that repair frontier.
pub(crate) proof fn applied_suffix_preserves_commit_frontier(
    acknowledged:u64,frontiers:Seq<(u64,u64)>,progress:Seq<crate::hosted_volume_footer::RecordProgress>,commits:Seq<bool>,
)
    requires frontiers.len()==progress.len()+1, commits.len()==progress.len(),
        acknowledged<=frontiers[0].0,
        forall|i:int| 0<=i<progress.len() ==> frontiers[i].0<=(#[trigger] progress[i]).end,
        forall|i:int| 0<=i<progress.len() ==> #[trigger] crate::hosted_volume_footer::advance_commit_frontier.ensures(
            (frontiers[i],&progress[i],commits[i]),frontiers[i+1]),
    ensures acknowledged<=frontiers.last().0,
    decreases progress.len(),
{
    if progress.len()>0 {
        let last=progress.len()-1;
        let prior=frontiers.drop_last();
        let prefix=progress.drop_last();
        let flags=commits.drop_last();
        assert forall|i:int| 0<=i<prefix.len() implies prior[i].0<=(#[trigger] prefix[i]).end by {
            assert(prior[i]==frontiers[i] && prefix[i]==progress[i]);
        }
        assert forall|i:int| 0<=i<prefix.len() implies
            #[trigger] crate::hosted_volume_footer::advance_commit_frontier.ensures(
                (prior[i],&prefix[i],flags[i]),prior[i+1]) by {
            assert(prior[i]==frontiers[i] && prior[i+1]==frontiers[i+1]);
            assert(prefix[i]==progress[i] && flags[i]==commits[i]);
        }
        applied_suffix_preserves_commit_frontier(acknowledged,prior,prefix,flags);
        assert(prior.last()==frontiers[last]);
        assert(crate::hosted_volume_footer::advance_commit_frontier.ensures(
            (frontiers[last],&progress[last],commits[last]),frontiers[last+1]));
        assert(frontiers.last()==frontiers[last+1]);
    }
}

/// A cold-open repair may shorten at the selected committed boundary and
/// retry footer publication there. On a completed truncate barrier the
/// recovered image is exactly the selected prefix. An interruption before
/// that barrier may preserve extra tail bytes.
pub(crate) enum RepairCut {
    Truncating,
    TruncateSynced,
    WritingFooter,
    FooterSynced,
}

pub(crate) open spec fn retained_at_repair_cut(
    cut:RepairCut,before:Seq<u8>,end:int,footer:Seq<u8>,observed:Seq<u8>,
) -> bool {
    let records=before.take(end);
    match cut {
        RepairCut::Truncating=>retains_prefix(observed,records),
        RepairCut::TruncateSynced=>observed==records,
        RepairCut::WritingFooter=>retains_prefix(observed,records) && observed.len()<=records.len()+WIDTH,
        RepairCut::FooterSynced=>observed==records+footer,
    }
}

/// Compose arbitrary append and repair observations through the same
/// acknowledged record prefix, including repeated loss during repair.
pub(crate) proof fn recovery_retries_preserve_acknowledged_records(
    acknowledged:Seq<u8>,images:Seq<Seq<u8>>,ends:Seq<int>,footers:Seq<Seq<u8>>,
    cuts:Seq<RepairCut>,
)
    requires images.len()>0, ends.len()+1==images.len(),
        footers.len()==ends.len(), cuts.len()==ends.len(),
        retains_prefix(images[0],acknowledged),
        forall|i:int| 0<=i<ends.len() ==> acknowledged.len()<=#[trigger] ends[i]<=images[i].len(),
        forall|i:int| 0<=i<ends.len() ==> (#[trigger] footers[i]).len()==WIDTH,
        forall|i:int| 0<=i<ends.len() ==> #[trigger] retained_at_repair_cut(
            cuts[i],images[i],ends[i],footers[i],images[i+1]),
    ensures retains_prefix(images.last(),acknowledged),
        ends.len()>0 && cuts.last() is TruncateSynced ==> images.last()==images[images.len()-2].take(ends.last()),
        ends.len()>0 && cuts.last() is FooterSynced ==> images.last()==images[images.len()-2].take(ends.last())+footers.last(),
{
    broadcast use vstd::seq::group_seq_lemmas;
    assert forall|i:int| 0<=i<ends.len() implies
        #[trigger] retains_prefix(images[i+1],images[i].take(ends[i])) by {
        let records=images[i].take(ends[i]);
        assert(retained_at_repair_cut(cuts[i],images[i],ends[i],footers[i],images[i+1]));
        match cuts[i] {
            RepairCut::Truncating=>{ assert(retains_prefix(images[i+1],records)); },
            RepairCut::TruncateSynced=>{
                assert(images[i+1]==records);
                assert(records.take(records.len() as int) =~= records);
            },
            RepairCut::WritingFooter=>{ assert(retains_prefix(images[i+1],records)); },
            RepairCut::FooterSynced=>{
                assert(images[i+1]==records+footers[i]);
                assert(images[i+1].take(records.len() as int) =~= records);
            },
        }
    }
    append_retries_preserve_acknowledged_prefix(acknowledged,images,ends);
    if ends.len()>0 {
        let i=ends.len()-1;
        assert(retained_at_repair_cut(cuts[i],images[i],ends[i],footers[i],images[i+1]));
    }
}

}
