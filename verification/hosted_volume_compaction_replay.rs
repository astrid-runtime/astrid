//! Select the arena and journal installed by one recovered compaction record.

use crate::hosted_volume_append_crash::{AppendCut, append_cut_retains_positioned_record, retained_at_append_cut};
use crate::hosted_volume_footer::{self as footer, PayloadSpan, ScanPayloadError, read_scan_payload};
use crate::hosted_volume_operation::{
    METADATA_TRANSACTION_REGION_BYTES, Operation, is_metadata_transaction_envelope,
};
use crate::hosted_volume_record::{RECORD_FIXED_BYTES, RECORD_MAGIC};
use crate::positional_read::Media;
use crate::{RootState, arena_frame, frame_repair::FrameReader, root_wire};
use crate::hosted_cold_journal::{self as cold, Row, native_checkpoint};
use crate::hosted_cold_snapshot as snapshot;
use crate::hosted_journal_scan::{self, ScanError};
use crate::mount_watermark_codec::decoded_mount_watermark;
use crate::hosted_volume_metadata_mutation::VolumeMetadataMutation;
use crate::hosted_volume_metadata_replay::{self, ReplayError};
use crate::hosted_volume_metadata_wire as wire;
use crate::hosted_volume_region_key::VolumeRegion;
use crate::hosted_volume_region_move as moves;
use std::collections::BTreeMap;
use vstd::prelude::*;
use vstd::std_specs::btree::btree_map_inv;

verus! {

/// The compactor replaces the two active regions first. Its remaining
/// representation and evidence moves may not touch those active names.
pub(crate) open spec fn compaction_moves(
    items:Seq<VolumeMetadataMutation>,staged_arena:Seq<char>,active_arena:Seq<char>,
    staged_journal:Seq<char>,active_journal:Seq<char>,
) -> bool {
    &&& items.len()>=2
    &&& wire::move_view(items[0])==(2u8,staged_arena,active_arena)
    &&& wire::move_view(items[1])==(2u8,staged_journal,active_journal)
    &&& forall|i:int| 2<=i<items.len() ==> {
        let (_,source,destination)=#[trigger] wire::move_view(items[i]);
        &&& source!=active_arena && source!=active_journal
        &&& destination!=active_arena && destination!=active_journal
    }
}

proof fn move_keys<V>(
    items:Seq<VolumeMetadataMutation>,states:Seq<Map<VolumeRegion,V>>,index:int,
)
    -> (keys:(VolumeRegion,VolumeRegion))
    requires moves::metadata_trace(items,states),0<=index<states.len()-1,
    ensures keys.0.name()==items[index].fields_spec().1.name(),
        keys.1.name()==items[index].fields_spec().2.name(),
        states[index].contains_key(keys.0),
        states[index+1]==states[index].remove(keys.0).insert(keys.1,states[index][keys.0]),
{
    assert(moves::metadata_edge(&items[index],states[index],states[index+1]));
    let item=items[index];
    let before=states[index];
    let after=states[index+1];
    assert(moves::metadata_edge(&item,before,after));
    choose|source:VolumeRegion,destination:VolumeRegion|
        source.name()==item.fields_spec().1.name()
        && destination.name()==item.fields_spec().2.name()
        && before.contains_key(source)
        && before.contains_key(destination)==(item.fields_spec().0==2)
        && after==before.remove(source).insert(destination,before[source])
}

proof fn preserve_active<V>(
    items:Seq<VolumeMetadataMutation>,states:Seq<Map<VolumeRegion,V>>,key:VolumeRegion,n:int,
)
    requires
        2<=n<states.len(),states.len()==items.len()+1,moves::metadata_trace(items,states),
        forall|i:int| 2<=i<items.len() ==> {
            let (_,source,destination)=#[trigger] wire::move_view(items[i]);
            source!=key.name() && destination!=key.name()
        },
        states[2].contains_key(key),
    ensures states[n].contains_key(key),states[n][key]==states[2][key],
    decreases n-2,
{
    broadcast use vstd::map::group_map_lemmas;
    if n>2 {
        preserve_active(items,states,key,n-1);
        let selected=move_keys(items,states,n-1);
        let (_,source,destination)=wire::move_view(items[n-1]);
        assert(source!=key.name() && destination!=key.name());
        assert(selected.0!=key && selected.1!=key);
    }
}

proof fn selected_pair<V>(
    items:Seq<VolumeMetadataMutation>,states:Seq<Map<VolumeRegion,V>>,
    staged_arena:Seq<char>,active_arena:Seq<char>,arena:V,
    staged_journal:Seq<char>,active_journal:Seq<char>,journal:V,
)
    requires
        states.len()==items.len()+1,moves::metadata_trace(items,states),
        compaction_moves(items,staged_arena,active_arena,staged_journal,active_journal),
        staged_journal!=staged_arena,staged_journal!=active_arena,
        active_arena!=active_journal,
        forall|key:VolumeRegion| #[trigger] states[0].contains_key(key) ==> {
            &&& key.name()==staged_arena ==> states[0][key]==arena
            &&& key.name()==staged_journal ==> states[0][key]==journal
        },
    ensures exists|a:VolumeRegion,j:VolumeRegion|
        a.name()==active_arena && j.name()==active_journal
        && states.last().contains_key(a) && states.last().contains_key(j)
        && states.last()[a]==arena && states.last()[j]==journal,
{
    broadcast use vstd::map::group_map_lemmas;
    let (from_arena,to_arena)=move_keys(items,states,0);
    let (from_journal,to_journal)=move_keys(items,states,1);
    assert(from_journal!=from_arena && from_journal!=to_arena);
    assert(states[0].contains_key(from_journal) && states[1][from_journal]==states[0][from_journal]);
    assert(to_arena!=from_journal && to_arena!=to_journal);
    assert(states[2][to_arena]==arena && states[2][to_journal]==journal);
    preserve_active(items,states,to_arena,states.len()-1);
    preserve_active(items,states,to_journal,states.len()-1);
    assert(states.last().contains_key(to_arena) && states.last().contains_key(to_journal));
}

/// Run the native metadata decoder and prove that the serving region names
/// select the prepared pair after all of this compaction's moves are replayed.
pub(crate) fn replay_compaction_pair<V>(
    regions:&mut BTreeMap<VolumeRegion,V>,bytes:&[u8],
    Ghost(original):Ghost<Seq<VolumeMetadataMutation>>,Ghost(written):Ghost<Seq<int>>,
    Ghost(staged_arena):Ghost<Seq<char>>,Ghost(active_arena):Ghost<Seq<char>>,Ghost(arena):Ghost<V>,
    Ghost(staged_journal):Ghost<Seq<char>>,Ghost(active_journal):Ghost<Seq<char>>,Ghost(journal):Ghost<V>,
) -> (out:Result<(),ReplayError>)
    requires
        btree_map_inv(old(regions)),
        vstd::laws_cmp::obeys_cmp::<VolumeRegion>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<VolumeRegion>(),
        staged_journal!=staged_arena,staged_journal!=active_arena,active_arena!=active_journal,
        forall|key:VolumeRegion| #[trigger] old(regions)@.contains_key(key) ==> {
            &&& key.name()==staged_arena ==> old(regions)@[key]==arena
            &&& key.name()==staged_journal ==> old(regions)@[key]==journal
        },
        wire::encoding_trace(original,bytes@,written,wire::describe_move),
        written.len()==original.len()+1,original.len()<=u16::MAX,
        compaction_moves(original,staged_arena,active_arena,staged_journal,active_journal),
    ensures
        btree_map_inv(final(regions)),
        out.is_ok() ==> exists|a:VolumeRegion,j:VolumeRegion|
            a.name()==active_arena && j.name()==active_journal
            && final(regions)@.contains_key(a) && final(regions)@.contains_key(j)
            && final(regions)@[a]==arena && final(regions)@[j]==journal,
{
    let ghost before=regions@;
    let out=hosted_volume_metadata_replay::apply_payload(regions,bytes);
    proof {
        if out.is_ok() {
            let (items,ends,states)=choose|items:Vec<VolumeMetadataMutation>,ends:Seq<usize>,states:Seq<Map<VolumeRegion,V>>|
                #[trigger] wire::read_metadata.ensures((bytes,wire::MAX_METADATA_MUTATIONS),Ok(items))
                && #[trigger] wire::move_list(bytes@,items@,ends,&wire::decode_key,wire::construct_move)
                && ends.last()==bytes.len() && bytes.len()>=2
                && items.len()==vstd::bytes::spec_u16_from_le_bytes(bytes@.take(2))
                && #[trigger] moves::batch_trace(items@,states,before,moves::metadata_move_step)
                && states.len()==items.len()+1 && states.last()==regions@
                && moves::metadata_trace(items@,states);
            wire::recovered_metadata_matches_writer(original,bytes@,written,items@,ends);
            let view=|item:VolumeMetadataMutation| wire::move_view(item);
            assert(items@.map_values(view).len()==items.len());
            assert forall|i:int| 0<=i<items.len() implies
                #[trigger] wire::move_view(items@[i])==wire::move_view(original[i]) by {
                assert(items@.map_values(view)[i]==original.map_values(view)[i]);
            }
            assert forall|i:int| 2<=i<items.len() implies {
                let (_,source,destination)=#[trigger] wire::move_view(items@[i]);
                &&& source!=active_arena && source!=active_journal
                &&& destination!=active_arena && destination!=active_journal
            } by {
                let (_,source,destination)=wire::move_view(original[i]);
                assert(source!=active_arena && source!=active_journal
                    && destination!=active_arena && destination!=active_journal);
            }
            assert(compaction_moves(items@,staged_arena,active_arena,staged_journal,active_journal));
            selected_pair(items@,states,staged_arena,active_arena,arena,staged_journal,active_journal,journal);
        }
    }
    out
}

pub(crate) enum CompactionReplayError<I,E> {
    Read(ScanPayloadError<I,E>),
    MissingPayload,
    Replay(ReplayError),
}

/// Feed the exact authenticated retained payload to the native metadata
/// replay. The retained interval is tied to the selected volume and to
/// the bytes certified by the compaction writer.
pub(crate) fn replay_retained_compaction<M:Media,V,E,Verify>(
    media:&M,span:PayloadSpan,verify:Verify,regions:&mut BTreeMap<VolumeRegion,V>,
    Ghost(target):Ghost<(int,Seq<u8>)>,Ghost(payload):Ghost<Seq<u8>>,
    original:Ghost<Seq<VolumeMetadataMutation>>,written:Ghost<Seq<int>>,
    staged_arena:Ghost<Seq<char>>,active_arena:Ghost<Seq<char>>,arena:Ghost<V>,
    staged_journal:Ghost<Seq<char>>,active_journal:Ghost<Seq<char>>,journal:Ghost<V>,
) -> (out:Result<(),CompactionReplayError<M::Error,E>>)
    where Verify:FnOnce(&Vec<u8>)->Result<(),E>,
    requires
        media.target()==target,
        0<span.length<=wire::MAX_METADATA_PAYLOAD_BYTES,
        span.length==payload.len(),
        crate::storage_fields::at(media.image(),span.offset as int,payload),
        forall|buf:Vec<u8>| buf.len()==span.length ==> #[trigger] verify.requires((&buf,)),
        btree_map_inv(old(regions)),
        vstd::laws_cmp::obeys_cmp::<VolumeRegion>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<VolumeRegion>(),
        staged_journal@!=staged_arena@,staged_journal@!=active_arena@,active_arena@!=active_journal@,
        forall|key:VolumeRegion| #[trigger] old(regions)@.contains_key(key) ==> {
            &&& key.name()==staged_arena@ ==> old(regions)@[key]==arena@
            &&& key.name()==staged_journal@ ==> old(regions)@[key]==journal@
        },
        wire::encoding_trace(original@,payload,written@,wire::describe_move),
        written@.len()==original@.len()+1,original@.len()<=u16::MAX,
        compaction_moves(original@,staged_arena@,active_arena@,staged_journal@,active_journal@),
    ensures
        btree_map_inv(final(regions)),
        (out matches Err(CompactionReplayError::Read(_) | CompactionReplayError::MissingPayload))
            ==> final(regions)@==old(regions)@,
        out.is_ok() ==> {
            &&& exists|verified:Vec<u8>| verified@==payload && #[trigger] verify.ensures((&verified,),Ok(()))
            &&& exists|a:VolumeRegion,j:VolumeRegion|
                a.name()==active_arena@ && j.name()==active_journal@
                && final(regions)@.contains_key(a) && final(regions)@.contains_key(j)
                && final(regions)@[a]==arena@ && final(regions)@[j]==journal@
        },
{
    let fits=wire::metadata_payload_fits(span.length);
    let bytes=match read_scan_payload(media,span,false,fits,verify) {
        Ok(Some(bytes))=>bytes,
        Ok(None)=>return Err(CompactionReplayError::MissingPayload),
        Err(error)=>return Err(CompactionReplayError::Read(error)),
    };
    proof {
        assert(bytes@==payload);
        assert(verify.ensures((&bytes,),Ok(())));
    }
    match replay_compaction_pair(
        regions,&bytes,original,written,staged_arena,active_arena,arena,staged_journal,active_journal,journal,
    ) {
        Ok(())=>Ok(()),
        Err(error)=>Err(CompactionReplayError::Replay(error)),
    }
}

pub(crate) enum CompactionHeaderError<I> {
    Read(crate::positional_read::Error<I>),
    InvalidEnvelope,
}

/// Writer-derived record and physical retention premises shared by recovery.
pub(crate) open spec fn retained_compaction_record<M:Media>(
    media:&M,physical_end:u64,offset:u64,expected:u64,name_limit:usize,
    cut:AppendCut,prefix:Seq<u8>,record:Seq<u8>,footer_bytes:Seq<u8>,payload:Seq<u8>,
) -> bool {
    &&& physical_end==media.image().len() && offset==prefix.len()
    &&& !(cut is WritingRecord) && footer_bytes.len()==footer::WIDTH
    &&& retained_at_append_cut(cut,prefix,prefix+record,footer_bytes,media.image())
    &&& RECORD_FIXED_BYTES<=record.len() && record.take(8)==RECORD_MAGIC@
    &&& footer::record_word(record.take(RECORD_FIXED_BYTES as int),8)==record.len()
    &&& footer::record_word(record.take(RECORD_FIXED_BYTES as int),16)==expected
    &&& record[24]==Operation::MetadataTransaction as u8
    &&& footer::record_word(record.take(RECORD_FIXED_BYTES as int),27)==0
    &&& ({
        let name=vstd::bytes::spec_u16_from_le_bytes(record.subrange(25,27));
        &&& name==METADATA_TRANSACTION_REGION_BYTES.len() && name<=name_limit
        &&& crate::storage_fields::at(record,RECORD_FIXED_BYTES as int,METADATA_TRANSACTION_REGION_BYTES@)
        &&& payload.len()==footer::record_word(record.take(RECORD_FIXED_BYTES as int),35)
        &&& RECORD_FIXED_BYTES+name as int+payload.len()==record.len()
        &&& crate::storage_fields::at(record,RECORD_FIXED_BYTES as int+name,payload)
    })
}

/// Derive the payload interval from the retained metadata record at the
/// recovery cursor. The record barrier certifies those exact bytes even
/// if the following footer was interrupted.
pub(crate) fn select_retained_compaction_payload<M:Media>(
    media:&M,physical_end:u64,offset:u64,previous:u64,expected:u64,name_limit:usize,
    Ghost(cut):Ghost<AppendCut>,Ghost(prefix):Ghost<Seq<u8>>,
    Ghost(record):Ghost<Seq<u8>>,Ghost(footer_bytes):Ghost<Seq<u8>>,
    Ghost(payload):Ghost<Seq<u8>>,
) -> (out:Result<PayloadSpan,CompactionHeaderError<M::Error>>)
    requires
        retained_compaction_record(media,physical_end,offset,expected,name_limit,cut,prefix,record,footer_bytes,payload),
        expected as int==(if previous==u64::MAX {u64::MAX as int} else {previous as int+1}),
    ensures out matches Ok(span) ==> {
        &&& span.length==payload.len()
        &&& span.offset as int==offset as int+RECORD_FIXED_BYTES
            +vstd::bytes::spec_u16_from_le_bytes(record.subrange(25,27))
        &&& crate::storage_fields::at(media.image(),span.offset as int,payload)
    },
{
    proof {
        append_cut_retains_positioned_record(
            cut,prefix,record,footer_bytes,media.image(),offset as int,record,
        );
        crate::storage_fields::subfield(media.image(),offset as int,record,0,RECORD_FIXED_BYTES as int);
    }
    let fixed=match footer::read_fixed_record(media,offset) {
        Ok(bytes)=>bytes,
        Err(error)=>return Err(CompactionHeaderError::Read(error)),
    };
    assert(fixed@ =~= record.take(RECORD_FIXED_BYTES as int));
    let Some((span,(sequence,operation,logical_offset,_)))=
        footer::decode_fixed_record(&fixed,offset,physical_end,name_limit)
    else { return Err(CompactionHeaderError::InvalidEnvelope); };
    let name=match footer::read_record_name(media,&span) {
        Ok(bytes)=>bytes,
        Err(error)=>return Err(CompactionHeaderError::Read(error)),
    };
    if sequence!=previous.saturating_add(1)
        || !is_metadata_transaction_envelope(operation,&name,logical_offset) {
        return Err(CompactionHeaderError::InvalidEnvelope);
    }
    proof {
        assert(fixed@.subrange(25,27) =~= record.subrange(25,27));
        crate::storage_fields::subfield(
            media.image(),offset as int,record,RECORD_FIXED_BYTES as int+span.name_len,payload.len() as int,
        );
    }
    assert(name@==METADATA_TRANSACTION_REGION_BYTES@);
    Ok(span.payload())
}

pub(crate) enum SelectedCompactionError<I,E> {
    Prefix(footer::PrefixError<E>),
    SequenceMismatch,
    Header(CompactionHeaderError<I>),
}

/// Replay up to the certified record, then select its payload using the
/// predecessor sequence returned by that same replay.
pub(crate) fn select_compaction_after_prefix<M:Media,T,S,E,R,A,C>(
    media:&M,physical_end:u64,first:u64,offset:u64,expected:u64,name_limit:usize,
    initial:S,read:R,apply:A,is_commit:C,cut:Ghost<AppendCut>,prefix:Ghost<Seq<u8>>,
    record:Ghost<Seq<u8>>,footer_bytes:Ghost<Seq<u8>>,payload:Ghost<Seq<u8>>,
) -> (out:Result<(S,PayloadSpan),SelectedCompactionError<M::Error,E>>)
    where R:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>,
        A:Fn(S,T)->Result<S,E>, C:Fn(&T)->bool,
    requires
        retained_compaction_record(
            media,physical_end,offset,expected,name_limit,cut@,prefix@,record@,footer_bytes@,payload@,
        ),
        first<=offset,
        forall|at:u64| at<offset ==> #[trigger] read.requires((at,offset)),
        forall|at:u64,row:T,length:u64,sequence:u64| at<offset
            && #[trigger] read.ensures((at,offset),Ok(Some((row,length,sequence)))) ==> length>0,
        forall|row:&T| #[trigger] is_commit.requires((row,)),
        forall|state:S,row:T| #[trigger] apply.requires((state,row)),
    ensures out matches Ok((state,span)) ==> {
        &&& span.length==payload@.len()
        &&& span.offset as int==offset as int+RECORD_FIXED_BYTES
            +vstd::bytes::spec_u16_from_le_bytes(record@.subrange(25,27))
        &&& crate::storage_fields::at(media.image(),span.offset as int,payload@)
        &&& exists|trace:Seq<(u64,u64,S)>|
            #[trigger] footer::prefix_trace(trace,first,initial,offset,read,apply)
            && trace.last().0==offset && trace.last().2==state
            && expected as int==(if trace.last().1==u64::MAX {u64::MAX as int} else {trace.last().1 as int+1})
    },
{
    let (previous,state,_)=match footer::replay_committed_prefix(
        first,offset,initial,read,apply,is_commit,
    ) {
        Ok(result)=>result,
        Err(error)=>return Err(SelectedCompactionError::Prefix(error)),
    };
    if expected!=previous.saturating_add(1) {
        return Err(SelectedCompactionError::SequenceMismatch);
    }
    let span=match select_retained_compaction_payload(
        media,physical_end,offset,previous,expected,name_limit,cut,prefix,record,footer_bytes,payload,
    ) {
        Ok(span)=>span,
        Err(error)=>return Err(SelectedCompactionError::Header(error)),
    };
    proof {
        let trace=choose|trace:Seq<(u64,u64,S)>|
            #[trigger] footer::prefix_trace(trace,first,initial,offset,read,apply)
            && trace.last()==(offset,previous,state);
        assert(trace.last().0==offset && trace.last().2==state);
    }
    Ok((state,span))
}

pub(crate) enum StagedCompactionError<I,E> {
    Tail(footer::TailReplayError<E>),
    SequenceMismatch,
    Header(CompactionHeaderError<I>),
}

/// Replay staging records from the last committed namespace up to the
/// compaction cursor and use that resulting state and sequence.
pub(crate) fn select_compaction_after_staging<M:Media,N,E,S>(
    media:&M,physical_end:u64,start:u64,offset:u64,initial:u64,expected:u64,name_limit:usize,
    namespace:N,step:S,cut:Ghost<AppendCut>,prefix:Ghost<Seq<u8>>,
    record:Ghost<Seq<u8>>,footer_bytes:Ghost<Seq<u8>>,payload:Ghost<Seq<u8>>,
) -> (out:Result<(N,PayloadSpan),StagedCompactionError<M::Error,E>>)
    where S:Fn(N,u64,u64,u64)->Result<(u64,u64,bool,N),E>,
    requires
        retained_compaction_record(
            media,physical_end,offset,expected,name_limit,cut@,prefix@,record@,footer_bytes@,payload@,
        ),
        start<=offset,
        forall|state:N,at:u64,seq:u64| start<=at<offset ==> #[trigger] step.requires((state,at,seq,offset)),
    ensures out matches Ok((state,span)) ==> {
        &&& span.length==payload@.len()
        &&& span.offset as int==offset as int+RECORD_FIXED_BYTES
            +vstd::bytes::spec_u16_from_le_bytes(record@.subrange(25,27))
        &&& crate::storage_fields::at(media.image(),span.offset as int,payload@)
        &&& exists|rows:Seq<(u64,u64,bool,N)>|
            #[trigger] footer::replay_trace(rows,start,initial,namespace,offset,step)
            && rows.last().0==offset && rows.last().3==state
            && expected as int==(if rows.last().1==u64::MAX {u64::MAX as int} else {rows.last().1 as int+1})
    },
{
    let (cursor,previous,_,state)=match footer::replay_tail_to(start,initial,offset,namespace,step) {
        Ok(result)=>result,
        Err(error)=>return Err(StagedCompactionError::Tail(error)),
    };
    if expected!=previous.saturating_add(1) {
        return Err(StagedCompactionError::SequenceMismatch);
    }
    let span=match select_retained_compaction_payload(
        media,physical_end,cursor,previous,expected,name_limit,cut,prefix,record,footer_bytes,payload,
    ) {
        Ok(span)=>span,
        Err(error)=>return Err(StagedCompactionError::Header(error)),
    };
    proof {
        let rows=choose|rows:Seq<(u64,u64,bool,N)>|
            #[trigger] footer::replay_trace(rows,start,initial,namespace,offset,step)
            && rows.last().0==cursor && rows.last().1==previous && rows.last().3==state;
        assert(rows.last().0==offset && rows.last().3==state);
    }
    Ok((state,span))
}

pub(crate) enum StagedReplayError<I,E,V> {
    Selection(StagedCompactionError<I,E>),
    Payload(CompactionReplayError<I,V>),
}

/// Apply the selected compaction record to the namespace obtained by
/// replaying the staging tail. Errors release no namespace to startup.
pub(crate) fn replay_compaction_after_staging<M:Media,V,E,F,S,Verify>(
    media:&M,physical_end:u64,start:u64,offset:u64,initial:u64,expected:u64,name_limit:usize,
    namespace:BTreeMap<VolumeRegion,V>,step:S,verify:Verify,
    cut:Ghost<AppendCut>,prefix:Ghost<Seq<u8>>,record:Ghost<Seq<u8>>,footer_bytes:Ghost<Seq<u8>>,
    target:Ghost<(int,Seq<u8>)>,payload:Ghost<Seq<u8>>,
    original:Ghost<Seq<VolumeMetadataMutation>>,written:Ghost<Seq<int>>,
    staged_arena:Ghost<Seq<char>>,active_arena:Ghost<Seq<char>>,arena:Ghost<V>,
    staged_journal:Ghost<Seq<char>>,active_journal:Ghost<Seq<char>>,journal:Ghost<V>,
) -> (out:Result<BTreeMap<VolumeRegion,V>,StagedReplayError<M::Error,E,F>>)
    where S:Fn(BTreeMap<VolumeRegion,V>,u64,u64,u64)->Result<(u64,u64,bool,BTreeMap<VolumeRegion,V>),E>,
        Verify:FnOnce(&Vec<u8>)->Result<(),F>,
    requires
        retained_compaction_record(
            media,physical_end,offset,expected,name_limit,cut@,prefix@,record@,footer_bytes@,payload@,
        ),
        start<=offset,media.target()==target@,
        0<payload@.len()<=wire::MAX_METADATA_PAYLOAD_BYTES,
        forall|state:BTreeMap<VolumeRegion,V>,at:u64,seq:u64| start<=at<offset
            ==> #[trigger] step.requires((state,at,seq,offset)),
        forall|buf:Vec<u8>| buf.len()==payload@.len() ==> #[trigger] verify.requires((&buf,)),
        vstd::laws_cmp::obeys_cmp::<VolumeRegion>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<VolumeRegion>(),
        staged_journal@!=staged_arena@,staged_journal@!=active_arena@,active_arena@!=active_journal@,
        forall|rows:Seq<(u64,u64,bool,BTreeMap<VolumeRegion,V>)>|
            #[trigger] footer::replay_trace(rows,start,initial,namespace,offset,step)
            && rows.last().0==offset ==> {
                let predecessor=rows.last().3;
                &&& btree_map_inv(&predecessor)
                &&& forall|key:VolumeRegion| #[trigger] predecessor@.contains_key(key) ==> {
                    &&& key.name()==staged_arena@ ==> predecessor@[key]==arena@
                    &&& key.name()==staged_journal@ ==> predecessor@[key]==journal@
                }
            },
        wire::encoding_trace(original@,payload@,written@,wire::describe_move),
        written@.len()==original@.len()+1,original@.len()<=u16::MAX,
        compaction_moves(original@,staged_arena@,active_arena@,staged_journal@,active_journal@),
    ensures out matches Ok(recovered) ==> {
        &&& btree_map_inv(&recovered)
        &&& exists|bytes:Vec<u8>| bytes@==payload@ && #[trigger] verify.ensures((&bytes,),Ok(()))
        &&& exists|a:VolumeRegion,j:VolumeRegion|
            a.name()==active_arena@ && j.name()==active_journal@
            && recovered@.contains_key(a) && recovered@.contains_key(j)
            && recovered@[a]==arena@ && recovered@[j]==journal@
    },
{
    let (mut regions,span)=match select_compaction_after_staging(
        media,physical_end,start,offset,initial,expected,name_limit,
        namespace,step,cut,prefix,record,footer_bytes,payload,
    ) {
        Ok(selected)=>selected,
        Err(error)=>return Err(StagedReplayError::Selection(error)),
    };
    proof {
        let rows=choose|rows:Seq<(u64,u64,bool,BTreeMap<VolumeRegion,V>)>|
            #[trigger] footer::replay_trace(rows,start,initial,namespace,offset,step)
            && rows.last().0==offset && rows.last().3==regions
            && expected as int==(if rows.last().1==u64::MAX {u64::MAX as int} else {rows.last().1 as int+1});
        assert(btree_map_inv(&regions));
    }
    match replay_retained_compaction(
        media,span,verify,&mut regions,target,payload,original,written,
        staged_arena,active_arena,arena,staged_journal,active_journal,journal,
    ) {
        Ok(())=>Ok(regions),
        Err(error)=>Err(StagedReplayError::Payload(error)),
    }
}

pub(crate) enum PrefixReplayError<I,E,V> {
    Selection(SelectedCompactionError<I,E>),
    Payload(CompactionReplayError<I,V>),
}

/// Apply the selected compaction record to the namespace obtained by
/// replaying the committed prefix. Errors release no namespace to startup.
#[verifier::rlimit(60)]
pub(crate) fn replay_compaction_after_prefix<M:Media,V,T,E,F,R,A,C,Verify>(
    media:&M,physical_end:u64,first:u64,offset:u64,expected:u64,name_limit:usize,
    initial:BTreeMap<VolumeRegion,V>,read:R,apply:A,is_commit:C,verify:Verify,
    cut:Ghost<AppendCut>,prefix:Ghost<Seq<u8>>,record:Ghost<Seq<u8>>,footer_bytes:Ghost<Seq<u8>>,
    target:Ghost<(int,Seq<u8>)>,payload:Ghost<Seq<u8>>,
    original:Ghost<Seq<VolumeMetadataMutation>>,written:Ghost<Seq<int>>,
    staged_arena:Ghost<Seq<char>>,active_arena:Ghost<Seq<char>>,arena:Ghost<V>,
    staged_journal:Ghost<Seq<char>>,active_journal:Ghost<Seq<char>>,journal:Ghost<V>,
) -> (out:Result<BTreeMap<VolumeRegion,V>,PrefixReplayError<M::Error,E,F>>)
    where R:Fn(u64,u64)->Result<Option<(T,u64,u64)>,E>,
        A:Fn(BTreeMap<VolumeRegion,V>,T)->Result<BTreeMap<VolumeRegion,V>,E>,C:Fn(&T)->bool,
        Verify:FnOnce(&Vec<u8>)->Result<(),F>,
    requires
        retained_compaction_record(
            media,physical_end,offset,expected,name_limit,cut@,prefix@,record@,footer_bytes@,payload@,
        ),
        first<=offset,media.target()==target@,
        0<payload@.len()<=wire::MAX_METADATA_PAYLOAD_BYTES,
        forall|at:u64| at<offset ==> #[trigger] read.requires((at,offset)),
        forall|at:u64,row:T,length:u64,sequence:u64| at<offset
            && #[trigger] read.ensures((at,offset),Ok(Some((row,length,sequence)))) ==> length>0,
        forall|row:&T| #[trigger] is_commit.requires((row,)),
        forall|state:BTreeMap<VolumeRegion,V>,row:T| #[trigger] apply.requires((state,row)),
        forall|buf:Vec<u8>| buf.len()==payload@.len() ==> #[trigger] verify.requires((&buf,)),
        vstd::laws_cmp::obeys_cmp::<VolumeRegion>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<VolumeRegion>(),
        staged_journal@!=staged_arena@,staged_journal@!=active_arena@,active_arena@!=active_journal@,
        forall|rows:Seq<(u64,u64,BTreeMap<VolumeRegion,V>)>|
            #[trigger] footer::prefix_trace(rows,first,initial,offset,read,apply)
            && rows.last().0==offset ==> {
                let predecessor=rows.last().2;
                &&& btree_map_inv(&predecessor)
                &&& forall|key:VolumeRegion| #[trigger] predecessor@.contains_key(key) ==> {
                    &&& key.name()==staged_arena@ ==> predecessor@[key]==arena@
                    &&& key.name()==staged_journal@ ==> predecessor@[key]==journal@
                }
            },
        wire::encoding_trace(original@,payload@,written@,wire::describe_move),
        written@.len()==original@.len()+1,original@.len()<=u16::MAX,
        compaction_moves(original@,staged_arena@,active_arena@,staged_journal@,active_journal@),
    ensures out matches Ok(recovered) ==> {
        &&& btree_map_inv(&recovered)
        &&& exists|bytes:Vec<u8>| bytes@==payload@ && #[trigger] verify.ensures((&bytes,),Ok(()))
        &&& exists|a:VolumeRegion,j:VolumeRegion|
            a.name()==active_arena@ && j.name()==active_journal@
            && recovered@.contains_key(a) && recovered@.contains_key(j)
            && recovered@[a]==arena@ && recovered@[j]==journal@
    },
{
    let (mut regions,span)=match select_compaction_after_prefix(
        media,physical_end,first,offset,expected,name_limit,
        initial,read,apply,is_commit,cut,prefix,record,footer_bytes,payload,
    ) {
        Ok(selected)=>selected,
        Err(error)=>return Err(PrefixReplayError::Selection(error)),
    };
    proof {
        let rows=choose|rows:Seq<(u64,u64,BTreeMap<VolumeRegion,V>)>|
            #[trigger] footer::prefix_trace(rows,first,initial,offset,read,apply)
            && rows.last().0==offset && rows.last().2==regions
            && expected as int==(if rows.last().1==u64::MAX {u64::MAX as int} else {rows.last().1 as int+1});
        assert(btree_map_inv(&regions));
    }
    match replay_retained_compaction(
        media,span,verify,&mut regions,target,payload,original,written,
        staged_arena,active_arena,arena,staged_journal,active_journal,journal,
    ) {
        Ok(())=>Ok(regions),
        Err(error)=>Err(PrefixReplayError::Payload(error)),
    }
}

/// Open the named recovery inputs from the same recovered volume. The
/// adapter supplies each handle's view of the replayed region table.
pub(crate) fn open_recovered_compaction_pair<V,F,E,A,J>(
    volume:&V,open_arena:A,open_journal:J,
    Ghost(regions):Ghost<Map<VolumeRegion,Seq<u8>>>,Ghost(container):Ghost<int>,
    Ghost(arena_bytes):Ghost<Seq<u8>>,Ghost(journal_bytes):Ghost<Seq<u8>>,
    Ghost(target):Ghost<spec_fn(F)->(int,Seq<char>)>,Ghost(image):Ghost<spec_fn(F)->Seq<u8>>,
) -> (out:Result<(F,F),E>)
    where A:FnOnce(&V)->Result<F,E>, J:FnOnce(&V)->Result<F,E>,
    requires
        open_arena.requires((volume,)),open_journal.requires((volume,)),
        exists|a:VolumeRegion,j:VolumeRegion|
            a.name()=="objects.arena"@ && j.name()=="roots.journal"@
            && regions.contains_key(a) && regions.contains_key(j)
            && regions[a]==arena_bytes && regions[j]==journal_bytes,
        forall|file:F| #[trigger] open_arena.ensures((volume,),Ok(file))
            ==> target(file)==(container,"objects.arena"@)
            && (forall|key:VolumeRegion| #[trigger] regions.contains_key(key)
                && key.name()==target(file).1 ==> image(file)==regions[key]),
        forall|file:F| #[trigger] open_journal.ensures((volume,),Ok(file))
            ==> target(file)==(container,"roots.journal"@)
            && (forall|key:VolumeRegion| #[trigger] regions.contains_key(key)
                && key.name()==target(file).1 ==> image(file)==regions[key]),
    ensures out matches Ok((arena,journal)) ==> {
        &&& target(arena)==(container,"objects.arena"@) && image(arena)==arena_bytes
        &&& target(journal)==(container,"roots.journal"@) && image(journal)==journal_bytes
        &&& open_arena.ensures((volume,),Ok(arena))
        &&& open_journal.ensures((volume,),Ok(journal))
    },
{
    let opened=crate::recovery_barrier::open_recovery_regions(volume,open_arena,open_journal);
    proof {
        if let Ok((arena,journal))=&opened {
            let (a,j)=choose|a:VolumeRegion,j:VolumeRegion|
                a.name()=="objects.arena"@ && j.name()=="roots.journal"@
                && regions.contains_key(a) && regions.contains_key(j)
                && regions[a]==arena_bytes && regions[j]==journal_bytes;
            assert(open_arena.ensures((volume,),Ok(*arena)));
            assert(open_journal.ensures((volume,),Ok(*journal)));
            assert(image(*arena)==regions[a] && image(*journal)==regions[j]);
        }
    }
    opened
}

pub(crate) enum ReplacementRecoveryError<O,S> {
    Open(O),
    Scan(S),
}

/// Run snapshot recovery on the journal opened from the recovered
/// volume, then carry the acknowledged logical watermark forward.
pub(crate) fn recover_opened_compaction_watermark<V,R:FrameReader,P:Ord,E,A,J,D,C,H>(
    volume:&V,open_arena:A,open_journal:J,end:u64,limit:u64,
    scheme:root_wire::Scheme,decode:D,recode:C,hash:H,
    regions:Ghost<Map<VolumeRegion,Seq<u8>>>,container:Ghost<int>,
    arena_bytes:Ghost<Seq<u8>>,journal_bytes:Ghost<Seq<u8>>,
    image:Ghost<snapshot::Image<P>>,rows:Ghost<Seq<Row<P>>>,names:Ghost<spec_fn(P)->Seq<u8>>,
    Ghost(prior):Ghost<Map<P,(RootState,u64)>>,Ghost(owner):Ghost<P>,
    Ghost(namespace):Ghost<u64>,Ghost(minimum):Ghost<u64>,Ghost(values):Ghost<Map<RootState,Seq<u8>>>,
) -> (out:Result<BTreeMap<P,(RootState,u64)>,ReplacementRecoveryError<E,ScanError<P,R::Error>>>)
    where A:FnOnce(&V)->Result<R,E>,J:FnOnce(&V)->Result<R,E>,
        D:Fn(&[u8])->Option<P>+Copy,C:Fn(&P)->Vec<u8>+Copy,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
    requires
        open_arena.requires((volume,)),open_journal.requires((volume,)),
        exists|a:VolumeRegion,j:VolumeRegion|
            a.name()=="objects.arena"@ && j.name()=="roots.journal"@
            && regions@.contains_key(a) && regions@.contains_key(j)
            && regions@[a]==arena_bytes@ && regions@[j]==journal_bytes@,
        forall|file:R| #[trigger] open_arena.ensures((volume,),Ok(file))
            ==> file.target().0==container@
            && file.target().1.map_values(|b:u8| b as char)=="objects.arena"@
            && (forall|key:VolumeRegion| #[trigger] regions@.contains_key(key)
                && key.name()=="objects.arena"@ ==> file.image()==regions@[key]),
        forall|file:R| #[trigger] open_journal.ensures((volume,),Ok(file))
            ==> file.target().0==container@ && file.position()==0
            && file.target().1.map_values(|b:u8| b as char)=="roots.journal"@
            && (forall|key:VolumeRegion| #[trigger] regions@.contains_key(key)
                && key.name()=="roots.journal"@ ==> file.image()==regions@[key]),
        end==journal_bytes@.len(),
        cold::certified(Some(image),rows@,journal_bytes@,names@,scheme,limit,hash),
        vstd::laws_cmp::obeys_cmp::<P>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|p:&P| #[trigger] recode.requires((p,)),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((arena_frame::ROOT_MAGIC,n,b)),
        forall|p:P,b:&[u8],v:Option<P>| b@==#[trigger] (names@)(p) && #[trigger] decode.ensures((b,),v)
            ==> v==Some(p),
        snapshot::captures_roots(image@,prior),prior.contains_key(owner),
        values.contains_key(prior[owner].0),
        decoded_mount_watermark(values[prior[owner].0])==Some((namespace,minimum)),
        forall|i:int| 0<=i<rows@.len() && (#[trigger] rows@[i].binding()).0==owner
            && rows@[i].binding().1.is_some()
            ==> hosted_journal_scan::watermark_preserved(
                values,rows@[i].binding().1.unwrap(),rows@[i].binding().2,namespace),
    ensures out matches Ok(table) ==> {
        &&& hosted_journal_scan::recovered(table@,journal_bytes@,end,limit,scheme,decode,recode,hash)
        &&& snapshot::matches_history(image@,rows@,table@)
        &&& table@.contains_key(owner)
        &&& prior[owner].0.generation.value()<=table@[owner].0.generation.value()
        &&& values.contains_key(table@[owner].0)
        &&& exists|next:u64|
            #[trigger] decoded_mount_watermark(values[table@[owner].0])==Some((namespace,next))
            && minimum<=next
    },
{
    let target=Ghost(|file:R| (file.target().0,file.target().1.map_values(|b:u8| b as char)));
    let readback=Ghost(|file:R| file.image());
    let (_arena,mut journal)=match open_recovered_compaction_pair(
        volume,open_arena,open_journal,regions,container,arena_bytes,journal_bytes,target,readback,
    ) {
        Ok(pair)=>pair,
        Err(error)=>return Err(ReplacementRecoveryError::Open(error)),
    };
    assert(open_journal.ensures((volume,),Ok(journal)));
    let table=match native_checkpoint::recover_checkpoint(
        &mut journal,end,limit,scheme,decode,recode,hash,Some(image),rows,names,
    ) {
        Ok(table)=>table,
        Err(error)=>return Err(ReplacementRecoveryError::Scan(error)),
    };
    proof {
        snapshot::watermark_after_snapshot_replacement(
            image@,prior,rows@,table@,owner,namespace,minimum,values,
        );
    }
    Ok(table)
}

}
