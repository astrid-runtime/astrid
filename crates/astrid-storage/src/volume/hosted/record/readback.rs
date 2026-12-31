//! Connect an emitted record to its retained-media recovery observations.

use super::{
    Operation, RECORD_MAGIC, encode_record_fixed_header,
    write::{RecordPrefixWriter, write_buffered_record},
};
use crate::hosted_volume_footer::{
    FlushState, ReplayObservation, apply_commit_payload, confirm_prepared, decode_fixed_record,
    empty_commit_recoveries_agree, prefix_apply, prefix_row, prefix_trace, read_fixed_record,
    read_record_name, read_scan_payload, replay_observation,
};
use crate::positional_read::Media;
use crate::storage_fields;
use vstd::prelude::*;

verus! {

struct RetainedRecord {
    start:u64,
    name:Vec<u8>,
    sequence:u64,
    operation:u8,
    logical_offset:u64,
    payload:Vec<u8>,
    observation:Ghost<ReplayObservation>,
}

/// Read a complete retained record using the production positioned readers.
/// A successful read binds the checksum callback to the emitted bytes.
fn read_retained_record<M:Media,E,V>(
    media:&M,start:u64,end:u64,total:u64,sequence:u64,operation:Operation,
    name:&[u8],name_len:u16,logical:u64,payload:&[u8],payload_len:u64,
    checksum:&[u8;32],name_limit:usize,verify:V,
) -> (out:Option<RetainedRecord>)
    where V:FnOnce(&Vec<u8>)->Result<(),E>,
    requires 0<name_len<=name_limit, name_len==name.len(), payload_len==payload.len(),
        total as int==75+name_len+payload_len, start as int+total==end,
        forall|buf:Vec<u8>| buf.len()==payload.len() ==> #[trigger] verify.requires((&buf,)),
        exists|header:[u8;75]|
            #[trigger] encode_record_fixed_header.ensures((total,sequence,operation,name_len,logical,payload_len,checksum),header)
            && storage_fields::at(media.image(),start as int,header@+name@+payload@),
    ensures out matches Some(recovered) ==> recovered.payload@==payload@
        && recovered.name@==name@ && recovered.start==start && recovered.sequence==sequence
        && recovered.operation==operation as u8 && recovered.logical_offset==logical
        && verify.ensures((&recovered.payload,),Ok(())),
        out matches Some(recovered) ==> recovered.observation@==(ReplayObservation {
            start,length:total,sequence,operation:operation as u8,logical_offset:logical,
            checksum:checksum@,name:name@,
            payload_span:crate::hosted_volume_footer::PayloadSpan {
                offset:(start as int+75+name_len) as u64,length:payload_len,
            },
            payload:payload@,
        }),
{
    let Ok(fixed)=read_fixed_record(media,start) else { return None; };
    proof {
        let header=choose|header:[u8;75]|
            #[trigger] encode_record_fixed_header.ensures((total,sequence,operation,name_len,logical,payload_len,checksum),header)
            && storage_fields::at(media.image(),start as int,header@+name@+payload@);
        let record=header@+name@+payload@;
        storage_fields::subfield(media.image(),start as int,record,0,75);
        storage_fields::subfield(media.image(),start as int,record,75,name.len() as int);
        storage_fields::subfield(media.image(),start as int,record,75+name.len(),payload.len() as int);
        assert(record.subrange(0,75) =~= header@);
        assert(record.subrange(75,75+name.len()) =~= name@);
        assert(record.subrange(75+name.len(),record.len() as int) =~= payload@);
        assert(fixed@==header@);
        assert(fixed@.take(8)==RECORD_MAGIC@);
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    }
    proof {
        vstd::bytes::lemma_auto_spec_u16_to_from_le_bytes();
        assert(vstd::bytes::spec_u16_to_le_bytes(name_len).len()==2);
        assert(vstd::bytes::spec_u64_from_le_bytes(fixed@.subrange(8,16))==total);
        assert(vstd::bytes::spec_u16_from_le_bytes(fixed@.subrange(25,27))==name_len);
        assert(vstd::bytes::spec_u64_from_le_bytes(fixed@.subrange(35,43))==payload_len);
    }
    let Some((span,fields))=decode_fixed_record(&fixed,start,end,name_limit) else {
        assert(false);
        return None;
    };
    assert(span.name_len==name_len && span.payload_len==payload_len);
    assert(span.name_offset as int==start as int+75);
    assert(span.payload_offset as int==start as int+75+name_len);
    assert(span.total==total);
    assert(fields.0==sequence && fields.1==operation as u8 && fields.2==logical && fields.3@==checksum@);
    let Ok(recovered_name)=read_record_name(media,&span) else { return None; };
    assert(recovered_name@==name@);
    let body=span.payload();
    let Ok(Some(recovered))=read_scan_payload(media,body,false,true,verify) else {
        return None;
    };
    if payload.is_empty() {
        assert(recovered@ =~= payload@);
    }
    let ghost observation=replay_observation(span,fields,recovered_name@,body,recovered@);
    Some(RetainedRecord {
        start:span.start,
        name:recovered_name,
        sequence:fields.0,
        operation:fields.1,
        logical_offset:fields.2,
        payload:recovered,
        observation:Ghost(observation),
    })
}

/// Run the production record and footer confirmation before reopening.
/// The platform contract identifies the reopened reader of the confirmed prefix.
fn write_confirm_and_read_record<W:RecordPrefixWriter,M:Media,E,B,P,F,C,V>(
    writer:&mut W,start:u64,end:u64,total:u64,sequence:u64,operation:Operation,
    name:&[u8],name_len:u16,logical:u64,payload:&[u8],payload_len:u64,
    checksum:&[u8;32],name_limit:usize,barrier:B,prepare:P,flush:F,reopen:C,verify:V,
) -> (out:Option<Vec<u8>>)
    where B:FnOnce(&W)->Result<(),E>, P:FnOnce(&W)->Result<(),E>, F:FnOnce(&W)->Result<(),E>,
        C:FnOnce(&W,u64)->Result<M,E>, V:FnOnce(&Vec<u8>)->Result<(),E>,
    requires old(writer).cursor()==start, start<=old(writer).image().len(),
        0<name_len<=name_limit, name_len==name.len(), payload_len==payload.len(),
        total as int==75+name_len+payload_len, start as int+total==end,
        forall|candidate:&W| candidate.cursor()==end && end<=candidate.image().len()
            ==> #[trigger] barrier.requires((candidate,)),
        forall|candidate:&W| #[trigger] barrier.ensures((candidate,),Ok(()))
            ==> prepare.requires((candidate,)),
        forall|candidate:&W| #[trigger] prepare.ensures((candidate,),Ok(()))
            ==> flush.requires((candidate,)),
        forall|candidate:&W| #[trigger] flush.ensures((candidate,),Ok(()))
            ==> reopen.requires((candidate,end)),
        forall|candidate:&W,media:M| #[trigger] reopen.ensures((candidate,end),Ok(media))
            && #[trigger] flush.ensures((candidate,),Ok(()))
            ==> end<=media.image().len() && media.image().take(end as int)==candidate.image().take(end as int),
        forall|buf:Vec<u8>| buf.len()==payload.len() ==> #[trigger] verify.requires((&buf,)),
    ensures out matches Some(recovered) ==> recovered@==payload@ && verify.ensures((&recovered,),Ok(()))
        && final(writer).cursor()==end && flush.ensures((&*final(writer),),Ok(())),
{
    let header=encode_record_fixed_header(total,sequence,operation,name_len,logical,payload_len,checksum);
    let Ok((_,written_end))=write_buffered_record(writer,start,&header,name,name_len,payload,total) else {
        return None;
    };
    assert(written_end==end);
    let mut state=FlushState::Required;
    let Ok(())=confirm_prepared(&mut state,&*writer,barrier,prepare,flush) else { return None; };
    let Ok(media)=reopen(writer,end) else { return None; };
    proof {
        let record=header@+name@+payload@;
        assert(reopen.ensures((&*writer,end),Ok(media)));
        assert(flush.ensures((&*writer,),Ok(())));
        assert(storage_fields::at(writer.image(),start as int,record));
        assert(media.image().subrange(start as int,end as int) =~= writer.image().subrange(start as int,end as int)) by {
            assert forall|i:int| start<=i<end implies media.image()[i]==#[trigger] writer.image()[i] by {
                assert(media.image().take(end as int)[i]==media.image()[i]);
                assert(writer.image().take(end as int)[i]==writer.image()[i]);
            }
        }
        assert(storage_fields::at(media.image(),start as int,record));
        assert(exists|encoded:[u8;75]|
            #[trigger] encode_record_fixed_header.ensures((total,sequence,operation,name_len,logical,payload_len,checksum),encoded)
            && storage_fields::at(media.image(),start as int,encoded@+name@+payload@));
    }
    let Some(record)=read_retained_record(&media,start,end,total,sequence,operation,name,name_len,logical,payload,payload_len,
        checksum,name_limit,verify) else { return None; };
    assert(record.payload@==payload@);
    assert(verify.ensures((&record.payload,),Ok(())));
    Some(record.payload)
}

/// Restore a snapshot only after positioned readback has authenticated the
/// retained Commit. The native application gate sees the recovered record's
/// own payload bytes, physical start and sequence.
fn apply_retained_commit<M:Media,S,E,V,D>(
    current:&mut S,media:&M,start:u64,end:u64,total:u64,sequence:u64,name:&[u8],name_len:u16,
    payload:&[u8],payload_len:u64,checksum:&[u8;32],name_limit:usize,verify:V,decode:D,
) -> (out:Option<(Result<(),E>,Vec<u8>)>)
    where V:FnOnce(&Vec<u8>)->Result<(),E>, D:FnOnce(&[u8],u64,u64)->Result<S,E>,
    requires name@==crate::hosted_volume_operation::COMMIT_REGION_BYTES@,
        0<name_len<=name_limit, name_len==name.len(), payload_len==payload.len(),
        total as int==75+name_len+payload_len, start as int+total==end,
        forall|buf:Vec<u8>| buf.len()==payload.len() ==> #[trigger] verify.requires((&buf,)),
        forall|bytes:&[u8]| bytes@==payload@ && bytes.len()>0
            ==> #[trigger] decode.requires((bytes,start,sequence)),
        exists|header:[u8;75]|
            #[trigger] encode_record_fixed_header.ensures((total,sequence,Operation::Commit,name_len,0u64,payload_len,checksum),header)
            && storage_fields::at(media.image(),start as int,header@+name@+payload@),
    ensures
        out.is_none() ==> *final(current)==*old(current),
        out matches Some((result,recovered)) ==> verify.ensures((&recovered,),Ok(()))
            && recovered@==payload@
            && (payload.len()==0 ==> result==Ok(()) && *final(current)==*old(current))
            && (payload.len()>0 ==> exists|bytes:&[u8]|
                #[trigger] decode.requires((bytes,start,sequence)) && bytes@==recovered@
                && match result {
                    Ok(())=>decode.ensures((bytes,start,sequence),Ok(*final(current))),
                    Err(error)=>*final(current)==*old(current)
                        && decode.ensures((bytes,start,sequence),Err(error)),
                }),
{
    let record=read_retained_record(media,start,end,total,sequence,Operation::Commit,name,name_len,0,payload,payload_len,
        checksum,name_limit,verify)?;
    let Some(operation)=Operation::decode(record.operation) else { assert(false); return None; };
    assert(operation is Commit);
    let admitted=crate::hosted_volume_operation::is_commit_boundary(operation,record.name.as_slice(),record.logical_offset);
    assert(admitted);
    let bytes=record.payload.as_slice();
    let result=apply_commit_payload(current,Some(bytes),record.start,record.sequence,decode);
    proof {
        assert(verify.ensures((&record.payload,),Ok(())));
        if payload.len()>0 {
            assert(decode.requires((bytes,start,sequence)));
            assert(result matches Ok(()) ==> decode.ensures((bytes,start,sequence),Ok(*current)));
            assert(result matches Err(error) ==> *current==*old(current)
                && decode.ensures((bytes,start,sequence),Err(error)));
            assert(exists|selected:&[u8]|
                #[trigger] decode.requires((selected,start,sequence)) && selected@==record.payload@
                && match result {
                    Ok(())=>decode.ensures((selected,start,sequence),Ok(*current)),
                    Err(error)=>*current==*old(current)
                        && decode.ensures((selected,start,sequence),Err(error)),
                });
        }
    }
    Some((result,record.payload))
}

/// Apply a newly barriered Commit under either footer outcome. Derive the
/// readback premise from the cut image and the exact emitted record.
fn apply_barriered_commit<M:Media,S,E,V,D>(
    current:&mut S,media:&M,start:u64,end:u64,total:u64,sequence:u64,name:&[u8],name_len:u16,
    payload:&[u8],payload_len:u64,checksum:&[u8;32],name_limit:usize,verify:V,decode:D,
    cut:Ghost<crate::hosted_volume_append_crash::AppendCut>,previous:Ghost<Seq<u8>>,footer:Ghost<Seq<u8>>,
) -> (out:Option<(Result<(),E>,Vec<u8>)>)
    where V:FnOnce(&Vec<u8>)->Result<(),E>, D:FnOnce(&[u8],u64,u64)->Result<S,E>,
    requires name@==crate::hosted_volume_operation::COMMIT_REGION_BYTES@,
        0<name_len<=name_limit, name_len==name.len(), payload_len==payload.len(),
        total as int==75+name_len+payload_len, start as int+total==end,
        forall|buf:Vec<u8>| buf.len()==payload.len() ==> #[trigger] verify.requires((&buf,)),
        forall|bytes:&[u8]| bytes@==payload@ && bytes.len()>0
            ==> #[trigger] decode.requires((bytes,start,sequence)),
        !(cut@ is WritingRecord), start==previous@.len(), footer@.len()==crate::hosted_volume_footer::WIDTH,
        exists|header:[u8;75]|
            #[trigger] encode_record_fixed_header.ensures((total,sequence,Operation::Commit,name_len,0u64,payload_len,checksum),header)
            && crate::hosted_volume_append_crash::retained_at_append_cut(
                cut@,previous@,previous@+(header@+name@+payload@),footer@,media.image()),
    ensures
        out.is_none() ==> *final(current)==*old(current),
        out matches Some((result,recovered)) ==> verify.ensures((&recovered,),Ok(()))
            && recovered@==payload@
            && (payload.len()==0 ==> result==Ok(()) && *final(current)==*old(current))
            && (payload.len()>0 ==> exists|bytes:&[u8]|
                #[trigger] decode.requires((bytes,start,sequence)) && bytes@==recovered@
                && match result {
                    Ok(())=>decode.ensures((bytes,start,sequence),Ok(*final(current))),
                    Err(error)=>*final(current)==*old(current)
                        && decode.ensures((bytes,start,sequence),Err(error)),
                }),
{
    proof {
        let header=choose|header:[u8;75]|
            #[trigger] encode_record_fixed_header.ensures((total,sequence,Operation::Commit,name_len,0u64,payload_len,checksum),header)
            && crate::hosted_volume_append_crash::retained_at_append_cut(
                cut@,previous@,previous@+(header@+name@+payload@),footer@,media.image());
        let record=header@+name@+payload@;
        crate::hosted_volume_append_crash::append_cut_retains_positioned_record(
            cut@,previous@,record,footer@,media.image(),start as int,record,
        );
        assert(exists|encoded:[u8;75]|
            #[trigger] encode_record_fixed_header.ensures((total,sequence,Operation::Commit,name_len,0u64,payload_len,checksum),encoded)
            && storage_fields::at(media.image(),start as int,encoded@+name@+payload@));
    }
    apply_retained_commit(current,media,start,end,total,sequence,name,name_len,payload,payload_len,
        checksum,name_limit,verify,decode)
}

/// Advance the committed frontier only after the barriered record's
/// authenticated application succeeds at the scanner's checked end.
fn publish_barriered_commit<M:Media,S,E,V,D>(
    current:&mut S,media:&M,start:u64,end:u64,total:u64,sequence:u64,name:&[u8],name_len:u16,
    payload:&[u8],payload_len:u64,checksum:&[u8;32],name_limit:usize,verify:V,decode:D,
    cut:Ghost<crate::hosted_volume_append_crash::AppendCut>,previous:Ghost<Seq<u8>>,footer:Ghost<Seq<u8>>,
    progress:&crate::hosted_volume_footer::RecordProgress,committed:(u64,u64),
) -> (out:Result<Option<((u64,u64),Vec<u8>)>,E>)
    where V:FnOnce(&Vec<u8>)->Result<(),E>, D:FnOnce(&[u8],u64,u64)->Result<S,E>,
    requires name@==crate::hosted_volume_operation::COMMIT_REGION_BYTES@,
        0<name_len<=name_limit, name_len==name.len(), payload_len==payload.len(),
        total as int==75+name_len+payload_len, start as int+total==end,
        progress.end==end, progress.sequence==sequence, committed.0<=start,
        forall|buf:Vec<u8>| buf.len()==payload.len() ==> #[trigger] verify.requires((&buf,)),
        forall|bytes:&[u8]| bytes@==payload@ && bytes.len()>0
            ==> #[trigger] decode.requires((bytes,start,sequence)),
        !(cut@ is WritingRecord), start==previous@.len(), footer@.len()==crate::hosted_volume_footer::WIDTH,
        exists|header:[u8;75]|
            #[trigger] encode_record_fixed_header.ensures((total,sequence,Operation::Commit,name_len,0u64,payload_len,checksum),header)
            && crate::hosted_volume_append_crash::retained_at_append_cut(
                cut@,previous@,previous@+(header@+name@+payload@),footer@,media.image()),
    ensures
        !(out matches Ok(Some(_))) ==> *final(current)==*old(current),
        out matches Ok(Some((frontier,recovered))) ==> frontier==(end,sequence)
            && recovered@==payload@ && verify.ensures((&recovered,),Ok(()))
            && (payload.len()==0 ==> *final(current)==*old(current))
            && (payload.len()>0 ==> exists|bytes:&[u8]|
                #[trigger] decode.ensures((bytes,start,sequence),Ok(*final(current))) && bytes@==recovered@),
{
    let Some((result,recovered))=apply_barriered_commit(current,media,start,end,total,sequence,
        name,name_len,payload,payload_len,checksum,name_limit,verify,decode,cut,previous,footer)
    else { return Ok(None); };
    result?;
    let frontier=crate::hosted_volume_footer::advance_commit_frontier(committed,progress,true);
    Ok(Some((frontier,recovered)))
}

proof fn encoded_commit_scan_fields(
    header:[u8;75],total:u64,sequence:u64,name:&[u8],name_len:u16,payload:&[u8],
    payload_len:u64,checksum:&[u8;32],
)
    requires name_len==name.len(), payload_len==payload.len(),
        encode_record_fixed_header.ensures((total,sequence,Operation::Commit,name_len,0u64,payload_len,checksum),header),
    ensures ({
        let record=header@+name@+payload@;
        &&& record.len()==75+name_len as int+payload_len
        &&& record.take(8)==RECORD_MAGIC@
        &&& crate::hosted_volume_footer::record_word(record.take(75),8)==total
        &&& crate::hosted_volume_footer::record_word(record.take(75),16)==sequence
        &&& vstd::bytes::spec_u16_from_le_bytes(record.subrange(25,27))==name_len
        &&& crate::hosted_volume_footer::record_word(record.take(75),35)==payload_len
    }),
{
    let record=header@+name@+payload@;
    broadcast use vstd::seq::group_seq_lemmas;
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    vstd::bytes::lemma_auto_spec_u16_to_from_le_bytes();
    assert(record.take(75) =~= header@);
    assert(record.take(75).len()==75);
    assert(record.take(8) =~= RECORD_MAGIC@);
    assert(record.subrange(25,27) =~= header@.subrange(25,27));
    assert(vstd::bytes::spec_u16_from_le_bytes(record.subrange(25,27))==name_len);
}

closed spec fn decoded_barriered_namespace<S,E,D>(
    decode:D,offset:u64,sequence:u64,recovered:Seq<u8>,namespace:S,
) -> bool where D:FnOnce(&[u8],u64,u64)->Result<S,E> {
    recovered.len()>0 ==> exists|bytes:&[u8]|
        #[trigger] decode.ensures((bytes,offset,sequence),Ok(namespace)) && bytes@==recovered
}

/// Successful positioned recovery of an empty commit retains the namespace
/// reached at the preceding prefix boundary and publishes the marker end.
closed spec fn recovered_empty_commit<T,S,E,R,A>(
    recovered:(S,(u64,u64),Vec<u8>),first:u64,start:u64,end:u64,initial:S,read:R,apply:A,
) -> bool
    where R:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>,
        A:Fn(S,T)->Result<S,E>,
{
    &&& recovered.1.0==end
    &&& recovered.2.len()==0
    &&& exists|trace:Seq<(u64,u64,S)>|
        #[trigger] prefix_trace(trace,first,initial,start,read,apply)
        && trace.last().0==start && trace.last().2==recovered.0
        && recovered.1.1 as int==(if trace.last().1==u64::MAX {u64::MAX as int} else {trace.last().1 as int+1})
}

/// Compose bounded prefix replay, the positioned scan, authenticated
/// application and frontier publication for one post-barrier Commit.
#[verifier::rlimit(80)]
fn recover_barriered_commit<M:Media,T,S,E,R,A,C,V,D>(
    media:&M,physical_end:u64,first:u64,start:u64,end:u64,total:u64,sequence:u64,
    initial:S,name:&[u8],name_len:u16,payload:&[u8],payload_len:u64,
    checksum:&[u8;32],name_limit:usize,read:R,apply:A,is_commit:C,verify:V,decode:D,
    cut:Ghost<crate::hosted_volume_append_crash::AppendCut>,previous:Ghost<Seq<u8>>,footer:Ghost<Seq<u8>>,
) -> (out:Result<Option<(S,(u64,u64),Vec<u8>)>,crate::hosted_volume_append_crash::BarrieredScanError<M::Error,E>>)
    where R:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>,
        A:Fn(S,T)->Result<S,E>, C:Fn(&T)->bool,
        V:FnOnce(&Vec<u8>)->Result<(),E>, D:FnOnce(&[u8],u64,u64)->Result<S,E>,
    requires physical_end==media.image().len(), first<=start, start==previous@.len(),
        name@==crate::hosted_volume_operation::COMMIT_REGION_BYTES@,
        0<name_len<=name_limit, name_len==name.len(), payload_len==payload.len(),
        total as int==75+name_len+payload_len, start as int+total==end,
        !(cut@ is WritingRecord), footer@.len()==crate::hosted_volume_footer::WIDTH,
        forall|at:u64| at<start ==> #[trigger] read.requires((at,start)),
        forall|at:u64,row:T,size:u64,seq:u64| at<start
            && #[trigger] read.ensures((at,start),Ok(Some((row,size,seq)))) ==> size>0,
        forall|row:&T| #[trigger] is_commit.requires((row,)),
        forall|state:S,row:T| #[trigger] apply.requires((state,row)),
        forall|buf:Vec<u8>| buf.len()==payload.len() ==> #[trigger] verify.requires((&buf,)),
        forall|bytes:&[u8]| bytes@==payload@ && bytes.len()>0
            ==> #[trigger] decode.requires((bytes,start,sequence)),
        exists|header:[u8;75]|
            #[trigger] encode_record_fixed_header.ensures((total,sequence,Operation::Commit,name_len,0u64,payload_len,checksum),header)
            && crate::hosted_volume_append_crash::retained_at_append_cut(
                cut@,previous@,previous@+(header@+name@+payload@),footer@,media.image()),
    ensures
        out matches Ok(Some((_,frontier,_))) ==> frontier==(end,sequence),
        out matches Ok(Some((_,_,recovered))) ==> recovered@==payload@,
        out matches Ok(Some((_,_,recovered))) ==> verify.ensures((&recovered,),Ok(())),
        out matches Ok(Some((state,_,recovered))) ==>
            decoded_barriered_namespace(decode,start,sequence,recovered@,state),
        out matches Ok(Some(recovered)) ==> (payload.len()==0 ==>
            recovered_empty_commit(recovered,first,start,end,initial,read,apply)),

{
    let ghost header=choose|header:[u8;75]|
        #[trigger] encode_record_fixed_header.ensures((total,sequence,Operation::Commit,name_len,0u64,payload_len,checksum),header)
        && crate::hosted_volume_append_crash::retained_at_append_cut(
            cut@,previous@,previous@+(header@+name@+payload@),footer@,media.image());
    let ghost record=header@+name@+payload@;
    proof { encoded_commit_scan_fields(header,total,sequence,name,name_len,payload,payload_len,checksum); }
    let Some((mut state,progress))=crate::hosted_volume_append_crash::replay_before_barriered_record(
        media,physical_end,first,start,initial,sequence,total,name_limit,read,apply,is_commit,
        cut,previous,Ghost(record),footer,
    )? else { return Ok(None); };
    assert(progress.end==end && progress.sequence==sequence);
    let ghost predecessor=state;
    let published=publish_barriered_commit(&mut state,media,start,end,total,sequence,name,name_len,
        payload,payload_len,checksum,name_limit,verify,decode,cut,previous,footer,&progress,(start,0));
    match published {
        Ok(Some((frontier,recovered)))=>{
            assert(frontier==(end,sequence));
            assert(recovered@==payload@ && verify.ensures((&recovered,),Ok(())));
            assert(payload.len()==0 ==> state==predecessor) by {
                assert(published matches Ok(Some(_)));
            }
            proof {
                reveal(decoded_barriered_namespace);
                if payload.len()==0 {
                    assert(state==predecessor);
                    let trace=choose|trace:Seq<(u64,u64,S)>|
                        #[trigger] crate::hosted_volume_footer::prefix_trace(trace,first,initial,start,read,apply)
                        && trace.last().0==start && trace.last().2==predecessor
                        && sequence as int==(if trace.last().1==u64::MAX {u64::MAX as int} else {trace.last().1 as int+1});
                    assert(trace.last().2==state);
                    reveal(recovered_empty_commit);
                    assert(recovered_empty_commit((state,frontier,recovered),first,start,end,initial,read,apply));
                }
                if payload.len()>0 {
                    let selected=choose|bytes:&[u8]|
                        #[trigger] decode.ensures((bytes,start,sequence),Ok(state)) && bytes@==recovered@;
                    assert(selected@==recovered@);
                }
                assert(decoded_barriered_namespace(decode,start,sequence,recovered@,state));
            }
            let result = (state,frontier,recovered);
            assert(result.1 == (end,sequence));
            Ok(Some(result))
        },
        Ok(None)=>Ok(None),
        Err(error)=>Err(crate::hosted_volume_append_crash::BarrieredScanError::Prefix(
            crate::hosted_volume_footer::PrefixError::Apply(error))),
    }
}

/// Compare successful retained outcomes using the prefix witnesses
/// furnished by positioned recovery.
proof fn retained_empty_commits_agree<T,S,E,R,Q,A,B>(
    left:(S,(u64,u64),Vec<u8>),right:(S,(u64,u64),Vec<u8>),first:u64,start:u64,end:u64,
    left_initial:S,right_initial:S,read_left:R,read_right:Q,apply_left:A,apply_right:B,
    related:spec_fn(S,S)->bool,record_matches:spec_fn(T,T)->bool,
)
    where R:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>,
        Q:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>,
        A:Fn(S,T)->Result<S,E>, B:Fn(S,T)->Result<S,E>,
    requires recovered_empty_commit(left,first,start,end,left_initial,read_left,apply_left),
        recovered_empty_commit(right,first,start,end,right_initial,read_right,apply_right),
        related(left_initial,right_initial),
        forall|at:u64,l:(T,u64,u64),r:(T,u64,u64)|
            #[trigger] prefix_row(read_left,at,start,l)
            && #[trigger] prefix_row(read_right,at,start,r) ==> l.1==r.1 && l.2==r.2 && record_matches(l.0,r.0),
        forall|l:S,r:S,left_row:T,right_row:T,after_left:S,after_right:S| related(l,r)
            && record_matches(left_row,right_row)
            && #[trigger] prefix_apply(apply_left,l,left_row,after_left)
            && #[trigger] prefix_apply(apply_right,r,right_row,after_right)
            ==> related(after_left,after_right),
    ensures left.1==right.1, related(left.0,right.0), left.2@==right.2@,
{
    reveal(recovered_empty_commit);
    let left_trace=choose|trace:Seq<(u64,u64,S)>|
        #[trigger] prefix_trace(trace,first,left_initial,start,read_left,apply_left)
        && trace.last().0==start && trace.last().2==left.0
        && left.1.1 as int==(if trace.last().1==u64::MAX {u64::MAX as int} else {trace.last().1 as int+1});
    let right_trace=choose|trace:Seq<(u64,u64,S)>|
        #[trigger] prefix_trace(trace,first,right_initial,start,read_right,apply_right)
        && trace.last().0==start && trace.last().2==right.0
        && right.1.1 as int==(if trace.last().1==u64::MAX {u64::MAX as int} else {trace.last().1 as int+1});
    empty_commit_recoveries_agree(left_trace,right_trace,first,start,end,left_initial,right_initial,
        left.0,right.0,left.1,right.1,read_left,read_right,apply_left,apply_right,related,record_matches);
    assert(left.2@ =~= right.2@);
}

/// A successfully applied retained paged snapshot came from the same
/// authenticated bytes and Commit boundary in both decoder stages.
proof fn retained_paged_commit_uses_validated_catalogue<C,N,E,V,D,T,P>(
    payload:&[u8],offset:u64,sequence:u64,namespace:N,decode:D,validate:T,paged:P,verify:V,
)
    where D:FnOnce(&[u8],u64,u64)->Result<C,E>,
        T:FnOnce(C,u64,u64)->Result<N,E>, P:FnOnce(&[u8],u64,u64)->Result<N,E>,
        V:FnOnce(&Vec<u8>)->Result<(),E>,
    requires forall|bytes:&[u8]|
            #[trigger] paged.ensures((bytes,offset,sequence),Ok(namespace)) ==>
                crate::hosted_paged_catalogue::decode_paged_namespace.ensures(
                    (bytes,offset,sequence,decode,validate),Ok(namespace)),
        exists|recovered:Vec<u8>,bytes:&[u8]|
            #![trigger verify.ensures((&recovered,),Ok(())),paged.ensures((bytes,offset,sequence),Ok(namespace))]
            recovered@==payload@ && bytes@==recovered@
            && verify.ensures((&recovered,),Ok(()))
            && paged.ensures((bytes,offset,sequence),Ok(namespace)),
    ensures exists|recovered:Vec<u8>,bytes:&[u8],catalogue:C|
        #![trigger decode.ensures((bytes,offset,sequence),Ok(catalogue)),verify.ensures((&recovered,),Ok(()))]
        decode.ensures((bytes,offset,sequence),Ok(catalogue))
        && recovered@==payload@ && bytes@==recovered@
        && verify.ensures((&recovered,),Ok(()))
        && validate.ensures((catalogue,offset,sequence),Ok(namespace)),
{
    let (recovered,bytes)=choose|recovered:Vec<u8>,bytes:&[u8]|
        #![trigger verify.ensures((&recovered,),Ok(())),paged.ensures((bytes,offset,sequence),Ok(namespace))]
        recovered@==payload@ && bytes@==recovered@
        && verify.ensures((&recovered,),Ok(()))
        && paged.ensures((bytes,offset,sequence),Ok(namespace));
    assert(crate::hosted_paged_catalogue::decode_paged_namespace.ensures(
        (bytes,offset,sequence,decode,validate),Ok(namespace)));
    let catalogue=choose|catalogue:C|
        #[trigger] decode.ensures((bytes,offset,sequence),Ok(catalogue))
        && validate.ensures((catalogue,offset,sequence),Ok(namespace));
    assert(exists|recovered:Vec<u8>,selected:&[u8],decoded:C|
        #![trigger decode.ensures((selected,offset,sequence),Ok(decoded)),verify.ensures((&recovered,),Ok(()))]
        decode.ensures((selected,offset,sequence),Ok(decoded))
        && recovered@==payload@ && selected@==recovered@
        && verify.ensures((&recovered,),Ok(()))
        && validate.ensures((decoded,offset,sequence),Ok(namespace)));
}

}
