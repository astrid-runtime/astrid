//! Conditional installation and independent readback of a durable append projection.
use crate::audit_replay::Projection;
use vstd::prelude::*;

verus! {
/// A storage adapter receives the complete conditional write. Its success bit
/// and any later readback may vary independently under concurrency.
fn replay<'a>(ns: &'a str, key: &'a str, prior: Option<&'a [u8]>, desired: &'a [u8],
    swapped: bool, observed: Option<&'a [u8]>) -> (accepted: bool)
    ensures accepted == (swapped || (observed matches Some(bytes) && bytes@ == desired@)),
{
    let projection = Projection { namespace: ns, key, expected: prior, next: desired };
    let install = |n: &'a str, k: &'a str, e: Option<&'a [u8]>, d: &'a [u8]| -> (value: bool)
        requires n == ns, k == key, e == prior, d == desired,
        ensures value == swapped,
    { swapped };
    let wrote = projection.install(install);
    let read = |n: &'a str, k: &'a str| -> (value: Option<&'a [u8]>)
        requires n == ns, k == key, !swapped,
        ensures value == observed,
    { observed };
    match projection.read_after_conflict(wrote, read) {
        None => true,
        Some(current) => projection.confirms(current),
    }
}
// Connect the production admission gate to the same conditional projection
// used by the writer. A missing or inconsistent intent yields no projection.
fn admitted_replay<'a>(
    row: (u128, u128), recorded: Option<(u128, u128)>,
    ns: &'a str, key: &'a str, prior: Option<&'a [u8]>, desired: &'a [u8],
    swapped: bool, observed: Option<&'a [u8]>,
) -> (accepted: Option<bool>)
    ensures accepted == if recorded == Some(row) {
        Some(swapped || (observed matches Some(bytes) && bytes@ == desired@))
    } else { None },
{
    crate::audit_binding::replay_head(row, recorded,
        |entry: (u128, u128), head: (u128, u128)| -> (same: bool)
            ensures same == (entry == head)
        { entry == head },
        |entry: (u128, u128)| -> (completed: bool)
            requires entry == row
            ensures completed == (swapped || (observed matches Some(bytes) && bytes@ == desired@))
        { replay(ns, key, prior, desired, swapped, observed) },
    )
}

/// A recorded-head mismatch or marker failure cannot start head publication.
fn replay_publication(
    row: (u128, u128), recorded: Option<(u128, u128)>, marked: Result<(), u8>,
) -> (out: Option<Result<u128, u8>>)
    ensures out == if recorded == Some(row) {
        Some(match marked { Ok(()) => Ok(row.0), Err(error) => Err(error) })
    } else { None },
{
    let intent = (row,recorded);
    crate::audit_binding::replay_intent(&intent,
        |selected:&((u128,u128),Option<(u128,u128)>)| -> (out:(u128,u128))
            requires *selected == intent,
            ensures out == selected.0,
        { selected.0 },
        |selected:&((u128,u128),Option<(u128,u128)>)| -> (out:Option<(u128,u128)>)
            requires *selected == intent,
            ensures out == selected.1,
        { selected.1 },
        |entry:(u128,u128),head:(u128,u128)| -> (same:bool)
            ensures same == (entry == head),
        { entry == head },
        |selected:&((u128,u128),Option<(u128,u128)>),entry:(u128,u128)| -> (work:Result<u128,u8>)
            requires *selected == intent, entry == row,
            ensures work == match marked { Ok(()) => Ok(selected.0.0), Err(error) => Err(error) },
        {
            crate::audit_binding::after_write(entry.0,marked,
                |head:u128| -> (next:u128) ensures next == head, { head },
            )
        },
    )
}

/// An admitted row advances metadata only after its head write succeeds.
fn replay_metadata_publication(
    row: (u128, u128), recorded: Option<(u128, u128)>, marked: Result<(), u8>,
    head_written: Result<(), u8>, metadata: u128,
) -> (out: Option<Result<(u128, u128), u8>>)
    ensures out == if recorded == Some(row) {
        Some(match marked {
            Err(error) => Err(error),
            Ok(()) => match head_written { Err(error) => Err(error), Ok(()) => Ok((row.0, metadata)) },
        })
    } else { None },
{
    let head = replay_publication(row, recorded, marked)?;
    Some(match head {
        Err(error) => Err(error),
        Ok(head) => crate::audit_binding::after_write((head, metadata), head_written,
            |pair: (u128, u128)| -> (out: (u128, u128)) ensures out == pair, { pair },
        ),
    })
}

/// Preserve the original intent's segment and global projections. Propagate
/// the first refusal rather than constructing a later publication.
fn replay_global_publication(
    metadata_written: Result<(), u8>, segment_written: Result<(), u8>,
    segment: Option<u128>, global: u128,
) -> (out: Result<(Option<u128>, u128), u8>)
    ensures out == match metadata_written {
        Err(error) => Err(error),
        Ok(()) => match segment_written {
            Err(error) => Err(error),
            Ok(()) => Ok((segment, global)),
        },
    },
{
    let (selected_segment, selected_global) = crate::audit_binding::after_write(
        (segment, global), metadata_written,
        |intent: (Option<u128>, u128)| -> (out: (Option<u128>, u128))
            ensures out == intent, { intent },
    )?;
    crate::audit_binding::after_write((selected_segment, selected_global), segment_written,
        |intent: (Option<u128>, u128)| -> (out: (Option<u128>, u128))
            ensures out == intent, { intent },
    )
}

/// The intent becomes removable only after global and pending-state writes.
fn replay_intent_removal(
    entry: u128, global_written: Result<(), u8>, pending_written: Result<(), u8>,
) -> (out: Result<u128, u8>)
    ensures out == match global_written {
        Err(error) => Err(error),
        Ok(()) => match pending_written { Err(error) => Err(error), Ok(()) => Ok(entry) },
    },
{
    let pending_entry = crate::audit_binding::after_write(entry, global_written,
        |entry: u128| -> (out: u128) ensures out == entry, { entry },
    )?;
    crate::audit_binding::after_write(pending_entry, pending_written,
        |entry: u128| -> (out: u128) ensures out == entry, { entry },
    )
}

/// A missing or undecodable intent cannot start head publication.
fn replay_decoded_intent(
    bytes: Option<Vec<u8>>, recorded: Option<(u128, u128)>, marked: Result<(), u8>,
) -> (out: Result<Option<u128>, u8>)
    ensures out == match bytes {
        None => Ok(None),
        Some(data) if data@.len() == 0 => Err(7u8),
        Some(data) if recorded == Some((data@[0] as u128, data@.len() as u128)) =>
            match marked { Ok(()) => Ok(Some(data@[0] as u128)), Err(error) => Err(error) },
        Some(_) => Ok(None),
    },
{
    let row = crate::audit_binding::decode_intent(bytes,
        |data: &Vec<u8>| -> (out: Result<(u128, u128), u8>)
            ensures out == if data@.len() == 0 { Err(7u8) }
                else { Ok((data@[0] as u128, data@.len() as u128)) },
        { if data.is_empty() { Err(7u8) } else { Ok((data[0] as u128, data.len() as u128)) } },
    )?;
    if let Some(row) = row {
        match replay_publication(row, recorded, marked) {
            Some(result) => Ok(Some(result?)),
            None => Ok(None),
        }
    } else { Ok(None) }
}

/// Compose the production recovery gates from the bytes read to eligibility
/// for intent removal. Every failure prevents the rest of the sequence.
fn replay_finishes_only_after_every_write(
    bytes: Option<Vec<u8>>, recorded: Option<(u128, u128)>,
    marked: Result<(), u8>, head: Result<(), u8>, metadata: Result<(), u8>,
    segment: Result<(), u8>, global: Result<(), u8>, pending: Result<(), u8>,
) -> (out: Result<Option<u128>, u8>)
    ensures out == match bytes {
        None => Ok(None),
        Some(data) if data@.len() == 0 => Err(7u8),
        Some(data) if recorded == Some((data@[0] as u128, data@.len() as u128)) =>
            match marked {
                Err(e) => Err(e),
                Ok(()) => match head {
                    Err(e) => Err(e),
                    Ok(()) => match metadata {
                        Err(e) => Err(e),
                        Ok(()) => match segment {
                            Err(e) => Err(e),
                            Ok(()) => match global {
                                Err(e) => Err(e),
                                Ok(()) => match pending {
                                    Err(e) => Err(e),
                                    Ok(()) => Ok(Some(data@[0] as u128)),
                                },
                            },
                        },
                    },
                },
            },
        Some(_) => Ok(None),
    },
{
    let Some(entry) = replay_decoded_intent(bytes, recorded, marked)? else {
        return Ok(None);
    };
    crate::audit_binding::after_write((), head, |_: ()| -> (unit: ()) ensures unit == (), { () })?;
    replay_global_publication(metadata, segment, None, entry)?;
    Ok(Some(replay_intent_removal(entry, global, pending)?))
}

/// Reads bind the decoder to the requested storage address.
fn replay_observes_requested_intent<'a>(
    namespace: &'a str, key: &'a str, data: Vec<u8>,
) -> (row: Result<Option<usize>, u8>)
    ensures row == Ok(Some(data@.len() as usize)),
{
    let bytes = crate::audit_binding::intent_address(namespace, key,
        |ns: &'a str, at: &'a str| -> (observed: Option<Vec<u8>>)
            requires ns == namespace, at == key,
            ensures observed == Some(data),
        { Some(data) },
    );
    crate::audit_binding::decode_intent(bytes,
        |bytes: &Vec<u8>| -> (out: Result<usize, u8>)
            ensures out == Ok(bytes@.len() as usize),
        { Ok(bytes.len()) },
    )
}

/// A spilled audit intent decodes only the bytes reconstructed for its owning file.
fn decode_spilled_intent<Open,Read,Decode,R,E>(
    wrapper:&crate::ObjectRecord,length:u64,maximum:u32,open:Open,read:Read,decode:Decode,
    wrapper_error:E,descriptor_error:E,contents:Ghost<spec_fn(crate::ObjectId)->Seq<u8>>,
) -> (out:Result<Option<R>,E>)
    where Open:FnOnce(crate::ObjectId)->Result<(crate::ObjectId,u64,bool),E>,
        Read:FnOnce((crate::ObjectId,u64,bool))->Result<Vec<u8>,E>,
        Decode:FnOnce(&Vec<u8>)->Result<R,E>,
    requires forall|file:crate::ObjectId| #[trigger] open.requires((file,)),
        forall|opened:(crate::ObjectId,u64,bool)| #[trigger] read.requires((opened,)),
        forall|opened:(crate::ObjectId,u64,bool),bytes:Vec<u8>|
            #[trigger] read.ensures((opened,),Ok(bytes)) ==> bytes@ == (contents@)(opened.0),
        forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
    ensures out matches Ok(Some(intent)) ==> exists|file:crate::ObjectId,bytes:Vec<u8>|
        crate::spill_record::file_target(wrapper,length,maximum) == Ok(file)
        && open.ensures((file,),Ok((file,length,true)))
        && #[trigger] read.ensures(((file,length,true),),Ok(bytes))
        && bytes@ == (contents@)(file) && decode.ensures((&bytes,),Ok(intent)),
        out != Ok(None),
{
    let admit = |record:&crate::ObjectRecord| -> (result:Result<(crate::ObjectId,u64,bool),E>)
        requires record == wrapper,
        ensures result matches Ok(opened) ==>
            crate::spill_record::file_target(record,length,maximum) == Ok(opened.0)
            && opened == (opened.0,length,true) && open.ensures((opened.0,),Ok(opened)),
    {
        crate::spill_record::open_value_file(record,length,maximum,open,
            |opened:&(crate::ObjectId,u64,bool)| -> (metadata:(crate::ObjectId,u64,bool))
                ensures metadata == *opened,
            { *opened },
            || descriptor_error,|_:crate::spill_record::Error| wrapper_error)
    };
    let bytes = crate::related_selection::read_opened(wrapper,admit,read)?;
    let result = crate::audit_binding::decode_intent(Some(bytes),decode);
    proof {
        if let Ok(Some(intent)) = &result {
            let opened = choose|opened:(crate::ObjectId,u64,bool)|
                #[trigger] admit.ensures((wrapper,),Ok(opened)) && #[trigger] read.ensures((opened,),Ok(bytes));
            assert(read.ensures(((opened.0,length,true),),Ok(bytes)));
            assert(exists|file:crate::ObjectId,raw:Vec<u8>|
                crate::spill_record::file_target(wrapper,length,maximum) == Ok(file)
                && open.ensures((file,),Ok((file,length,true)))
                && #[trigger] read.ensures(((file,length,true),),Ok(raw))
                && raw@ == (contents@)(file) && decode.ensures((&raw,),Ok(*intent)));
        }
    }
    result
}

/// Reconstruct the entire selected spill from a stable source before decode.
fn decode_recursive_spill<B,Decode,R,Error>(
    wrapper:&crate::ObjectRecord,length:u64,maximum:u32,file:crate::ObjectId,node:crate::hosted_chunk_tree_range::ProofRangeNode,
    version:crate::ObjectFormatVersion,limits:(usize,u64,(u32,u32)),read:B,decode:Decode,
    read_error:Error,wrapper_error:Error,descriptor_error:Error,source:Ghost<spec_fn(crate::ObjectId)->crate::ObjectRecord>,
) -> (out:Result<Option<R>,Error>)
    where Error:Copy, B:Fn(Vec<crate::ObjectId>)->Result<Vec<Option<crate::ObjectRecord>>,Error>+Copy,
        Decode:FnOnce(&Vec<u8>)->Result<R,Error>,
    requires length > 0, node.path.base == 0, node.base_offset == 0,
        node.path.length == length, node.shape.logical_bytes == length,
        forall|ids:Vec<crate::ObjectId>| #[trigger] read.requires((ids,)),
        forall|ids:Vec<crate::ObjectId>,rows:Vec<Option<crate::ObjectRecord>>,i:int|
            #[trigger] read.ensures((ids,),Ok(rows)) && 0 <= i < ids.len() && i < rows.len()
            && (#[trigger] rows@[i]).is_some() ==> rows@[i].unwrap().same_contents(&(source@)(ids@[i])),
        forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
    ensures out matches Ok(Some(intent)) ==> crate::spill_record::file_target(wrapper,length,maximum) == Ok(file)
        && exists|bytes:Vec<u8>| #[trigger] decode.ensures((&bytes,),Ok(intent))
            && bytes@.len() == length
            && bytes@ == crate::hosted_chunk_tree_range::sourced_range(
                node.shape.tree_depth as nat,node.path,node.record,(0u64,length),source@),
{
    let contents = Ghost(|_file:crate::ObjectId| crate::hosted_chunk_tree_range::sourced_range(
        node.shape.tree_depth as nat,node.path,node.record,(0u64,length),source@));
    let open = |id:crate::ObjectId| -> (result:Result<(crate::ObjectId,u64,bool),Error>)
        ensures result matches Ok(opened) ==> id == file && opened == (file,length,true),
    {
        if id.same(&file) { Ok((file,length,true)) } else { Err(descriptor_error) }
    };
    let reconstruct = |opened:(crate::ObjectId,u64,bool)| -> (result:Result<Vec<u8>,Error>)
        ensures result matches Ok(bytes) ==> bytes@ == (contents@)(opened.0) && bytes@.len() == length,
    {
        let extent = |descriptor:&(crate::ObjectId,u64,bool)| -> (size:u64)
            ensures size == descriptor.1,
        { descriptor.1 };
        let read_range = |descriptor:(crate::ObjectId,u64,bool),from:u64,size:u64|
            -> (out:Result<(Vec<u8>,()),Error>)
            requires descriptor == opened, from == 0, size == opened.1,
            ensures out matches Ok((bytes,())) ==> bytes@ == (contents@)(descriptor.0) && bytes@.len() == length,
        {
            if size != length { return Err(descriptor_error); }
            let traverse = |initial:Vec<u8>| -> (out:Result<(Vec<u8>,()),Error>)
                requires initial@.len() == 0,
                ensures out matches Ok((bytes,())) ==> bytes@ == (contents@)(opened.0) && bytes@.len() == length,
            {
                let bytes = crate::hosted_chunk_tree_range::append_sourced_range(
                    node,initial,version,limits,(from,size),read,source)
                    .map_err(|_| read_error)?;
                let Ok(expected) = usize::try_from(size) else { return Err(read_error); };
                assert(expected as int == length);
                crate::file_wire::complete_range(expected,bytes.len(),(bytes,()),
                    || -> (error:Error) ensures error == read_error, { read_error })
            };
            let result = crate::file_wire::read_buffer(traverse);
            proof {
                if let Ok((bytes,delta)) = &result {
                    let initial = choose|initial:Vec<u8>| initial@.len() == 0
                        && #[trigger] traverse.ensures((initial,),result);
                    assert(traverse.ensures((initial,),result));
                    assert(*delta == ());
                    assert(bytes@ == (contents@)(opened.0) && bytes@.len() == length);
                }
            }
            result
        };
        let result = crate::file_wire::read_full_bytes(opened,extent,read_range);
        proof {
            if let Ok(bytes) = &result {
                let (size,delta) = choose|size:u64,delta:()| #![trigger
                    extent.ensures((&opened,),size), read_range.ensures((opened,0u64,size),Ok((*bytes,delta)))]
                    extent.ensures((&opened,),size) && read_range.ensures((opened,0u64,size),Ok((*bytes,delta)));
                assert(size == opened.1 && delta == ());
                assert(read_range.ensures((opened,0u64,size),Ok((*bytes,()))));
                assert(bytes@ == (contents@)(opened.0) && bytes@.len() == length);
            }
        }
        result
    };
    let out = decode_spilled_intent(wrapper,length,maximum,open,reconstruct,decode,
        wrapper_error,descriptor_error,contents);
    if let Ok(Some(intent)) = &out {
        proof {
            let (selected,bytes) = choose|selected:crate::ObjectId,bytes:Vec<u8>|
                crate::spill_record::file_target(wrapper,length,maximum) == Ok(selected)
                && open.ensures((selected,),Ok((selected,length,true)))
                && #[trigger] reconstruct.ensures(((selected,length,true),),Ok(bytes))
                && bytes@ == (contents@)(selected) && decode.ensures((&bytes,),Ok(*intent));
            assert(selected == file);
            assert(reconstruct.ensures(((selected,length,true),),Ok(bytes)));
            assert(bytes@.len() == length);
            assert(exists|raw:Vec<u8>| #[trigger] decode.ensures((&raw,),Ok(*intent))
                && raw@.len() == length && raw@ == (contents@)(file));
        }
    }
    out
}

/// Recovery can remove only the address selected for the append intent, and
/// only once pending-state restoration succeeds.
fn replay_removes_intent_at_its_address<'a>(
    namespace: &'a str, key: &'a str, pending: Result<(), u8>,
) -> (out: Result<(&'a str, &'a str), u8>)
    ensures out == match pending { Ok(()) => Ok((namespace, key)), Err(error) => Err(error) },
{
    crate::audit_binding::after_write((namespace, key), pending,
        |at: (&'a str, &'a str)| -> (work: (&'a str, &'a str))
            ensures work == at,
        {
            crate::audit_binding::intent_address(at.0, at.1,
                |ns: &'a str, key: &'a str| -> (observed: (&'a str, &'a str))
                    ensures observed == (ns, key),
                { (ns, key) },
            )
        },
    )
}

fn intent_write_keeps_address_and_encoded_row<'a>(
    namespace: &'a str, key: &'a str, row: u128, encodable: bool,
) -> (out: Result<(&'a str, &'a str, u128), u8>)
    ensures out == if encodable { Ok((namespace, key, row)) } else { Err(7u8) },
{
    crate::audit_binding::write_intent(namespace, key, &row,
        |data: &u128| -> (out: Result<u128, u8>)
            ensures out == if encodable { Ok(*data) } else { Err(7u8) },
        { if encodable { Ok(*data) } else { Err(7u8) } },
        |ns: &'a str, at: &'a str, data: u128| -> (work: (&'a str, &'a str, u128))
            ensures work == (ns, at, data),
        { (ns, at, data) },
    )
}

/// The first append publication receives the written intent or does not start.
fn first_publication_after_intent_write(row: u128, write_error: Option<u8>)
    -> (out: Result<u128, u8>)
    ensures out == match write_error { Some(error) => Err(error), None => Ok(row) },
{
    let written = match write_error { Some(error) => Err(error), None => Ok(row) };
    crate::audit_binding::after_commit(written,
        |intent: u128| -> (out: u128)
            requires intent == row,
            ensures out == row,
        { intent },
    )
}

/// Projection failure stops publication. Only a successful head swap can
/// produce the marker for the original entry key.
fn first_append_marker(projected: Result<u128, u8>, swapped: Result<bool, u8>)
    -> (out: Result<u128, u8>)
    ensures out == match (projected, swapped) {
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(error),
        (Ok(_), Ok(false)) => Err(3u8),
        (Ok(key), Ok(true)) => Ok(key),
    },
{
    let (key, observed) = crate::audit_binding::after_commit(projected,
        |key: u128| -> (out: (u128, Result<bool, u8>))
            ensures out == (key, swapped),
        { (key, swapped) },
    )?;
    crate::audit_binding::after_head_swap(key, observed,
        || -> (error: u8) ensures error == 3u8, { 3u8 },
        |entry: u128| -> (marked: u128) ensures marked == entry, { entry },
    )
}

/// The first append publishes metadata only after the marker completes and
/// removes the intent only after every subsequent write succeeds.
fn finish_first_append(
    entry: u128, marked: Result<(), u8>, metadata: Result<(), u8>,
    segment: Result<(), u8>, global: Result<(), u8>, pending: Result<(), u8>,
) -> (out: Result<u128, u8>)
    ensures out == match (marked, metadata, segment, global, pending) {
        (Err(error), _, _, _, _) => Err(error),
        (Ok(()), Err(error), _, _, _) => Err(error),
        (Ok(()), Ok(()), Err(error), _, _) => Err(error),
        (Ok(()), Ok(()), Ok(()), Err(error), _) => Err(error),
        (Ok(()), Ok(()), Ok(()), Ok(()), Err(error)) => Err(error),
        (Ok(()), Ok(()), Ok(()), Ok(()), Ok(())) => Ok(entry),
    },
{
    let selected = crate::audit_binding::after_write(entry, marked,
        |key: u128| -> (out: u128) ensures out == key, { key },
    )?;
    replay_global_publication(metadata, segment, None, selected)?;
    replay_intent_removal(selected, global, pending)
}

/// Startup reaches the pending-index version read only after replay succeeds.
fn startup_pending_index_after_replay<'a>(
    namespace: &'a str, key: &'a str, replayed: Result<(), u8>,
) -> (out: Result<(&'a str, &'a str), u8>)
    ensures out == match replayed { Ok(()) => Ok((namespace, key)), Err(error) => Err(error) },
{
    crate::audit_binding::after_write((namespace, key), replayed,
        |address: (&'a str, &'a str)| -> (work: (&'a str, &'a str))
            ensures work == address,
        { address },
    )
}

/// Intent creation, replay reads, and removal observe the same hosted address.
fn hosted_append_intent_address(namespace: &str, key: &str)
    -> (address: (&'static str, String))
    ensures address.0@ == "system:control:audit"@,
        address.1@ == namespace@ + seq![':'] + key@,
{
    (crate::audit_binding::AUDIT_SYSTEM_NAMESPACE, crate::audit_binding::system_key(namespace, key))
}

/// The scoped adapter hands the tree the full address, expected value and
/// replacement returned by the audit write preparation.
fn hosted_audit_conditional_write<'a>(
    namespace: &str, key: &str, expected: Option<&'a Vec<u8>>, value: Vec<u8>,
) -> (write: (&'static str, String, Option<&'a Vec<u8>>, Vec<u8>))
    ensures write.0@ == "system:control:audit"@,
        write.1@ == namespace@ + seq![':'] + key@,
        write.2 == expected,
        write.3 == value,
{
    let (encoded, (expected, value)) = crate::audit_binding::system_write(namespace, key, (expected, value));
    (crate::audit_binding::AUDIT_SYSTEM_NAMESPACE, encoded, expected, value)
}

/// Compose the production audit projection, tree address encoder and CAS
/// selector. A successful result carries the original replacement bytes.
fn hosted_audit_tree_replacement(
    namespace: &str, key: &str, expected: Option<Vec<u8>>, value: Vec<u8>,
    observed: Option<Vec<u8>>,
) -> (out: Result<(bool, Vec<crate::kv_replacement::Replacement>, bool), u8>)
    ensures out matches Ok(decision) && crate::kv_replacement::Replacement::decision(
        decision,
        vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
            + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@),
        crate::kv_replacement::bytes(observed), crate::kv_replacement::bytes(expected), value@),
{
    let (scope, encoded, prior, replacement) = hosted_audit_conditional_write(
        namespace, key, expected.as_ref(), value,
    );
    let address = crate::encoding::composite(scope.as_bytes(), encoded.as_str().as_bytes());
    let expected_bytes = match prior { Some(bytes) => Some(bytes.as_slice()), None => None };
    let read = |_: &(), physical: &[u8]| -> (out: Result<Option<Vec<u8>>, u8>)
        requires physical@ == address@,
        ensures out == Ok(observed),
    { Ok(observed) };
    crate::kv_replacement::Replacement::compare_at(
        &(), address.as_slice(), expected_bytes, replacement.as_slice(), read,
    )
}

/// A changed audit CAS acknowledges only publication of the exact replacement.
fn acknowledge_hosted_audit_write(
    namespace: &str, key: &str, expected: Option<Vec<u8>>, value: Vec<u8>,
    observed: Option<Vec<u8>>, committed: Result<bool, u8>,
) -> (out: Result<Option<bool>, u8>)
    ensures out == if crate::kv_replacement::bytes(observed) != crate::kv_replacement::bytes(expected) {
        Ok(Some(false))
    } else if crate::kv_replacement::bytes(observed) == Some(value@) {
        Ok(Some(true))
    } else {
        match committed { Ok(true) => Ok(Some(true)), Ok(false) => Ok(None), Err(error) => Err(error) }
    },
{
    use crate::kv_replacement::{bytes, Replacement};
    let ghost physical = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
        + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
    let ghost original = value@;
    let ghost prior = bytes(observed);
    let (accepted, rows, changed) = hosted_audit_tree_replacement(namespace, key, expected, value, observed)?;
    crate::mutation_ack::finish(accepted, rows, changed,
        |rows: Vec<Replacement>| -> (out: Result<bool, u8>)
            requires rows.len() == 1, rows@[0].fields() == (physical, Some(original),
                Some((match prior { Some(bytes) => Some(bytes.len() as usize), None => None }, false))),
            ensures out == committed,
        { committed },
    )
}

/// A changed write cannot expose success through the acknowledgment gate
/// until the engine receipt names the submitted commit and next generation.
fn acknowledge_audit_root(
    expected: Option<crate::RootState>, commit: crate::ObjectId, root: crate::RootState,
) -> (out: Result<Option<bool>, crate::kv_commit_receipt::Mismatch>)
    ensures (out == Ok(Some(true))) == (root.commit == commit && root.generation.value() as int
        == match expected { Some(prior) => prior.generation.value() as int + 1, None => 0int }),
{
    crate::mutation_ack::finish(true, (expected, commit), true,
        |transaction: (Option<crate::RootState>, crate::ObjectId)| -> (out: Result<bool, crate::kv_commit_receipt::Mismatch>)
            ensures (out == Ok(true)) == (root.commit == transaction.1 && root.generation.value() as int
                == match transaction.0 { Some(prior) => prior.generation.value() as int + 1, None => 0int }),
        {
            crate::kv_commit_receipt::validate(transaction.0, transaction.1, root)?;
            Ok(true)
        },
    )
}

/// Exact-root readback can use only the recovered snapshot for the receipt's
/// commit and generation. The observed value comes from the modeled reader.
fn read_recovered_audit_snapshot(
    namespace: &str, key: &str, previous: Option<crate::RootState>,
    commit: crate::ObjectId, receipt: crate::RootState, recovered: Option<crate::RootState>,
    observed: Option<Vec<u8>>,
) -> (out: Option<Option<Vec<u8>>>)
    ensures out == if receipt.commit == commit && receipt.generation.value() as int == match previous {
        Some(root) => root.generation.value() as int + 1, None => 0int,
    } && recovered == Some(receipt) { Some(observed) } else { None },
{
    let requested = crate::kv_commit_receipt::validate(previous, commit, receipt).ok()?;
    let (scope, encoded) = hosted_append_intent_address(namespace, key);
    let address = crate::encoding::composite(scope.as_bytes(), encoded.as_str().as_bytes());
    assert(address@ == vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
        + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@));
    crate::hot_lookup::at_root(recovered, Some(requested), &address,
        |physical: &Vec<u8>| -> (value: Option<Option<Vec<u8>>>)
            requires physical@ == vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@),
            ensures value == Some(observed),
        { Some(observed) },
    )
}

/// Read the exact key from the published root's recovered overlay. Its value or
/// tombstone takes precedence over the checkpoint result at that address.
fn read_recovered_audit_overlay(
    namespace: &str, key: &str, requested: crate::RootState, recovered: Option<crate::RootState>,
    overlay: &crate::overlay::OverlayMap, checkpoint: Result<Option<Vec<u8>>, u8>,
) -> (out: Option<Result<Option<Vec<u8>>, u8>>)
    ensures ({
        let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
            + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
        if recovered != Some(requested) { out.is_none() }
        else { match overlay.value_at(address) {
            None => out == Some(checkpoint),
            Some(None) => out == Some(Ok(None)),
            Some(Some(stored)) => out matches Some(Ok(Some(value))) && value@ == stored@,
        } }
    }),
{
    let (scope, encoded) = hosted_append_intent_address(namespace, key);
    let address = crate::encoding::composite(scope.as_bytes(), encoded.as_str().as_bytes());
    let ghost physical = address@;
    crate::hot_lookup::at_root(recovered, Some(requested), &address,
        |key: &Vec<u8>| -> (result: Option<Result<Option<Vec<u8>>, u8>>)
            requires key@ == physical,
            ensures match overlay.value_at(physical) {
                None => result == Some(checkpoint),
                Some(None) => result == Some(Ok(None)),
                Some(Some(stored)) => result matches Some(Ok(Some(value))) && value@ == stored@,
            },
        {
            Some(crate::related_selection::read_projected(overlay, key.as_slice(),
                |key: &[u8]| -> (value: Result<Option<Vec<u8>>, u8>)
                    requires key@ == physical,
                    ensures value == checkpoint,
                { checkpoint },
            ))
        },
    )
}

/// Decode the supplied descriptor through the same resolver as native KV.
fn decode_audit_spill<L,C>(
    object: crate::ObjectId, length: u64, plain: crate::ObjectFormatVersion,
    chunked: crate::ObjectFormatVersion, load: L, chunk: C,
) -> (out: Result<Vec<u8>,crate::spill_record::ResolveError<u8>>)
    where L: FnOnce(crate::ObjectId)->Result<crate::ObjectRecord,u8>,
        C: FnOnce(crate::ObjectId,u64,&crate::ObjectRecord)->Result<Vec<u8>,u8>,
    requires forall|id:crate::ObjectId| #[trigger] load.requires((id,)),
        forall|id:crate::ObjectId,n:u64,r:&crate::ObjectRecord| #[trigger] chunk.requires((id,n,r)),
    ensures out matches Ok(bytes) ==> exists|record:crate::ObjectRecord|
        #[trigger] load.ensures((object,),Ok(record)) &&
        if record.contents().1 == chunked.number() {
            chunk.ensures((object,length,&record),Ok(bytes))
        } else {
            crate::spill_record::valid_payload(&record,plain,length) && bytes@ == record.contents().2
        },
{
    crate::spill_record::resolve(
        &crate::checkpoint_value::ValueSlot::Spilled {object,length}, plain, chunked, load, chunk,
    )
}

/// Successful replay returns the final matching write or deletion, including
/// bytes loaded by the exact persisted spill descriptor.
#[verifier::rlimit(25)]
fn replay_audit_delta<L,C>(
    namespace: &str, key: &str, root: crate::RootState, object: crate::ObjectId,
    candidate: Option<Vec<u8>>, initial: crate::overlay::OverlayMap,
    totals: crate::checkpoint_totals::NodeTotals, tree: Option<crate::ObjectId>, checkpoint: Option<Vec<u8>>,
    rows: Vec<crate::delta_mutation::Mutation>, Ghost(last): Ghost<int>,
    plain: crate::ObjectFormatVersion, chunked: crate::ObjectFormatVersion, load: L, chunk: C,
) -> (out: Result<Option<Vec<u8>>, crate::overlay_batch::Failure<u8>>)
    where L: Fn(crate::ObjectId)->Result<crate::ObjectRecord,u8> + Copy,
        C: Fn(crate::ObjectId,u64,&crate::ObjectRecord)->Result<Vec<u8>,u8> + Copy,
    requires initial.ordered_snapshot(),
        forall|id:crate::ObjectId| #[trigger] load.requires((id,)),
        forall|id:crate::ObjectId,n:u64,r:&crate::ObjectRecord| #[trigger] chunk.requires((id,n,r)),
        0 <= last < rows.len(),
        match rows@[last].value {
            None => candidate.is_none(),
            Some(crate::checkpoint_value::ValueSlot::Inline(bytes)) => candidate == Some(bytes),
            Some(crate::checkpoint_value::ValueSlot::Spilled {object,length}) =>
                forall|record:crate::ObjectRecord, bytes:Vec<u8>|
                    #[trigger] load.ensures((object,),Ok(record)) &&
                    #[trigger] chunk.ensures((object,length,&record),Ok(bytes))
                    ==> crate::kv_replacement::bytes(candidate) == Some(bytes@),
        },
        rows@[last].value matches Some(crate::checkpoint_value::ValueSlot::Spilled {object,length}) ==>
            forall|record:crate::ObjectRecord| #[trigger] load.ensures((object,),Ok(record)) &&
                record.contents().1 != chunked.number() && crate::spill_record::valid_payload(&record,plain,length)
                ==> crate::kv_replacement::bytes(candidate) == Some(record.contents().2),
        rows@[last].key@ == vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
            + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@),
        forall|i:int| last < i < rows.len() ==> #[trigger] rows@[i].key@ != rows@[last].key@,
    ensures out matches Ok(value) ==> crate::kv_replacement::bytes(value)
        == crate::kv_replacement::bytes(candidate),
{
    use crate::{checkpoint_value::ValueSlot, overlay_batch as batch, replay_values::Bytes};
    let (scope, encoded) = hosted_append_intent_address(namespace, key);
    let address = crate::encoding::composite(scope.as_bytes(), encoded.as_str().as_bytes());
    let ghost physical = address@;
    let saved_checkpoint = &checkpoint;
    let read = |_: (), _: Option<crate::ObjectId>, _: &Vec<u8>| -> (out: Result<((), Bytes), u8>)
        ensures out matches Ok(((), bytes)) && crate::kv_replacement::bytes(bytes) == crate::kv_replacement::bytes(*saved_checkpoint),
    {
        Ok(((), match saved_checkpoint {
            Some(bytes) => Some(bytes.clone()),
            None => None,
        }))
    };
    let value = |_: (), slot: &ValueSlot| -> (out: Result<((), Vec<u8>), u8>)
        ensures out matches Ok(((), bytes)) ==> match slot {
            ValueSlot::Inline(source) => bytes@ == source@,
            ValueSlot::Spilled { object, length } => exists|record:crate::ObjectRecord|
                #[trigger] load.ensures((*object,),Ok(record)) &&
                if record.contents().1 == chunked.number() {
                    chunk.ensures((*object,*length,&record),Ok(bytes))
                } else { crate::spill_record::valid_payload(&record,plain,*length) && bytes@ == record.contents().2 },
        },
    {
        match slot {
            ValueSlot::Inline(bytes) => Ok(((), bytes.clone())),
            ValueSlot::Spilled {object,length} => match decode_audit_spill(*object,*length,plain,chunked,load,chunk) {
                Ok(bytes) => Ok(((), bytes)),
                Err(crate::spill_record::ResolveError::Source(error)) => Err(error),
                Err(crate::spill_record::ResolveError::Invalid(_)) => Err(1u8),
            },
        }
    };
    let result = initial.recover(((), totals), tree, object, &rows, read, value);
    let ghost saved = result;
    let (_, recovered, _) = result?;
    proof {
        let h = choose|h: Seq<batch::State<()>>| #[trigger] batch::history(((), initial.root, totals),
            tree, object, rows@, read, value, h) && h.len() == rows.len() + 1 && h.last().1 == recovered.root;
        assert(saved is Ok);
        assert(batch::transition(h[last], tree, object, &rows@[last], read, value, Ok(h[last+1])));
        let pair = choose|p: (Bytes, Bytes)| #[trigger] batch::installed(h[last], tree, &rows@[last], read, value, h[last+1], p);
        assert(crate::traversal::lookup_spec(h[last+1].1,physical) == Some(pair.1));
        audit_delta_suffix_keeps_value(((), initial.root, totals),tree,object,rows@,read,value,h,last+1,rows.len() as int,physical);
        assert(recovered.value_at(physical) == Some(pair.1));
        if crate::traversal::lookup_spec(h[last].1,physical).is_none() {
            let (context, bytes) = choose|context: (), bytes: Bytes|
                #[trigger] read.ensures(((), tree, &rows@[last].key), Ok((context, bytes)))
                && crate::replay_values::finish(context, bytes,
                    crate::replay_values::borrowed(&rows@[last].value), value, Ok(((), pair)));
            assert(crate::replay_values::finish((), bytes, crate::replay_values::borrowed(&rows@[last].value), value, Ok(((), pair))));
        } else {
            assert(crate::replay_values::finish((), None, crate::replay_values::borrowed(&rows@[last].value), value, Ok(((), pair))));
        }
        if let Some(ValueSlot::Spilled {object,length}) = rows@[last].value {
            let bytes = pair.1.unwrap();
            let record = choose|record:crate::ObjectRecord| #[trigger] load.ensures((object,),Ok(record)) &&
                if record.contents().1 == chunked.number() { chunk.ensures((object,length,&record),Ok(bytes)) }
                else { crate::spill_record::valid_payload(&record,plain,length) && bytes@ == record.contents().2 };
            assert(crate::kv_replacement::bytes(candidate) == Some(bytes@));
        }
        assert(crate::kv_replacement::bytes(pair.1) == crate::kv_replacement::bytes(candidate));
    }
    match read_recovered_audit_overlay(namespace, key, root, Some(root), &recovered, Ok(None)) {
        Some(Ok(value)) => Ok(return_replayed_audit_value(value)),
        _ => { assert(false); Ok(None) },
    }
}

/// Keep the replay result unchanged when handing it to the audit consumer.
fn return_replayed_audit_value(value: Option<Vec<u8>>) -> (out: Option<Vec<u8>>)
    ensures out == value,
{
    value
}

/// Every later mutation at a different address preserves the earlier value.
proof fn audit_delta_suffix_keeps_value<C,E,L,V>(
    initial: crate::overlay_batch::State<C>, tree: Option<crate::ObjectId>, object: crate::ObjectId,
    rows: Seq<crate::delta_mutation::Mutation>, lookup: L, load: V,
    states: Seq<crate::overlay_batch::State<C>>, start: int, end: int, key: Seq<u8>,
)
    where L: Fn(C,Option<crate::ObjectId>,&Vec<u8>)->Result<(C,crate::replay_values::Bytes),E>,
        V: Fn(C,&crate::checkpoint_value::ValueSlot)->Result<(C,Vec<u8>),E>,
    requires crate::overlay_batch::history(initial,tree,object,rows,lookup,load,states),
        0 <= start <= end < states.len(),
        forall|i:int| start <= i < end ==> #[trigger] rows[i].key@ != key,
    ensures crate::traversal::lookup_spec(states[end].1,key)
        == crate::traversal::lookup_spec(states[start].1,key),
    decreases end - start,
{
    if end > start {
        audit_delta_suffix_keeps_value(initial,tree,object,rows,lookup,load,states,start,end-1,key);
        let row = rows[end-1];
        assert(crate::overlay_batch::transition(states[end-1],tree,object,&row,lookup,load,Ok(states[end])));
        let pair = choose|pair: (crate::replay_values::Bytes,crate::replay_values::Bytes)|
            #[trigger] crate::overlay_batch::installed(states[end-1],tree,&row,lookup,load,states[end],pair);
        assert(crate::traversal::lookup_spec(states[end].1,key) == crate::traversal::lookup_spec(states[end-1].1,key));
    }
}

}

pub(super) mod spill_root {
    use vstd::prelude::*;

    verus! {
    /// Resolve the spill's owning file and load the root from that file's checked content edge.
    pub(crate) fn load_spill_root<L,Profile,P,E>(wrapper:&crate::ObjectRecord,length:u64,maximum:u32,
        version:crate::ObjectFormatVersion,load:L,profile:Profile,reject:E)
        -> (out:Result<(crate::ObjectId,crate::ObjectRecord,crate::ObjectId,crate::ObjectRecord,u64,P),E>)
        where E:Copy, L:Fn(crate::ObjectId)->Result<Option<crate::ObjectRecord>,E>+Copy,
            Profile:FnOnce(u32,u32,u32,u64)->Result<P,E>,
        requires length > 0,
            forall|id:crate::ObjectId| #[trigger] load.requires((id,)),
            forall|a:u32,b:u32,c:u32,d:u64| #[trigger] profile.requires((a,b,c,d)),
        ensures out matches Ok((file,descriptor,root,record,chunks,setting)) ==>
            crate::spill_record::file_target(wrapper,length,maximum) == Ok(file)
            && load.ensures((file,),Ok(Some(descriptor)))
            && crate::file_wire::file_record(descriptor,version)
            && descriptor.contents().3.len() == 1
            && descriptor.contents().3[0].fields() == (crate::file_wire::CONTENT@,root,crate::ReferenceKind::Owns)
            && load.ensures((root,),Ok(Some(record)))
            && chunks > 0
            && exists|h:crate::file_wire::Header| #[trigger] h.wire() == descriptor.contents().2
                && h.logical == length && h.chunks == chunks
                && profile.ensures((h.minimum,h.average,h.maximum,h.seed),Ok(setting)),
    {
        let open = |file:crate::ObjectId,declared:u64|
            -> (result:Result<(crate::ObjectId,crate::ObjectRecord,crate::ObjectId,crate::ObjectRecord,u64,P),E>)
            requires declared == length,
            ensures result matches Ok((opened,descriptor,root,record,chunks,setting)) ==>
                opened == file && load.ensures((file,),Ok(Some(descriptor)))
                && crate::file_wire::file_record(descriptor,version)
                && descriptor.contents().3.len() == 1
                && descriptor.contents().3[0].fields() == (crate::file_wire::CONTENT@,root,crate::ReferenceKind::Owns)
                && load.ensures((root,),Ok(Some(record)))
                && chunks > 0
                && exists|h:crate::file_wire::Header| #[trigger] h.wire() == descriptor.contents().2
                    && h.logical == length && h.chunks == chunks
                    && profile.ensures((h.minimum,h.average,h.maximum,h.seed),Ok(setting)),
        {
            let fetch = |id:crate::ObjectId| -> (out:Result<Option<crate::ObjectRecord>,E>)
                requires load.requires((id,)),
                ensures load.ensures((id,),out),
            { load(id) };
            let descriptor = crate::file_wire::load_member(file,fetch,|_| reject)?;
            let Ok((setting,observed,chunks,Some(root))) = crate::file_wire::parse(&descriptor,version,profile)
                else { return Err(reject); };
            if observed != declared { return Err(reject); }
            let record = crate::file_wire::load_member(root,fetch,|_| reject)?;
            Ok((file,descriptor,root,record,chunks,setting))
        };
        let out = crate::spill_record::with_file(wrapper,length,maximum,open,|_:crate::spill_record::Error| reject);
        if let Ok((file,_,_,_,_,_)) = &out {
            proof {
                let selected = choose|selected:crate::ObjectId|
                    crate::spill_record::file_target(wrapper,length,maximum) == Ok(selected)
                    && #[trigger] open.ensures((selected,length),out);
                assert(selected == *file);
            }
        }
        out
    }

    /// The admitted descriptor and its owning root supply the recursive decoder's node.
    pub(in crate) fn decode_loaded_spill<L,B,Decode,R,E>(
        wrapper:&crate::ObjectRecord,length:u64,maximum:u32,version:crate::ObjectFormatVersion,
        load:L,read:B,decode:Decode,reject:E,
        source:Ghost<spec_fn(crate::ObjectId)->crate::ObjectRecord>,
    ) -> (out:Result<Option<R>,E>)
        where E:Copy, L:Fn(crate::ObjectId)->Result<Option<crate::ObjectRecord>,E>+Copy,
            B:Fn(Vec<crate::ObjectId>)->Result<Vec<Option<crate::ObjectRecord>>,E>+Copy,
            Decode:FnOnce(&Vec<u8>)->Result<R,E>,
        requires length > 0,
            forall|id:crate::ObjectId| #[trigger] load.requires((id,)),
            forall|ids:Vec<crate::ObjectId>| #[trigger] read.requires((ids,)),
            forall|ids:Vec<crate::ObjectId>,rows:Vec<Option<crate::ObjectRecord>>,i:int|
                #[trigger] read.ensures((ids,),Ok(rows)) && 0 <= i < ids.len() && i < rows.len()
                && (#[trigger] rows@[i]).is_some() ==> rows@[i].unwrap().same_contents(&(source@)(ids@[i])),
            forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
        ensures out matches Ok(Some(intent)) ==> exists|file:crate::ObjectId,descriptor:crate::ObjectRecord,
            visit:crate::child_range::Visit,root:crate::ObjectRecord,depth:u32,raw:Vec<u8>|
            #![trigger load.ensures((file,),Ok(Some(descriptor))), decode.ensures((&raw,),Ok(intent)), crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),source@)]
            crate::spill_record::file_target(wrapper,length,maximum) == Ok(file)
            && load.ensures((file,),Ok(Some(descriptor)))
            && (exists|h:crate::file_wire::Header| #[trigger] h.wire() == descriptor.contents().2
                && crate::file_wire::kv_profile_fields(h.minimum,h.average,h.maximum,h.seed)
                && h.logical == length && h.chunks == visit.chunks)
            && descriptor.contents().3.len() == 1
            && descriptor.contents().3[0].fields() == (crate::file_wire::CONTENT@,visit.object,crate::ReferenceKind::Owns)
            && load.ensures((visit.object,),Ok(Some(root)))
            && visit.base == 0 && visit.length == length && visit.chunks > 0
            && visit.chunks <= crate::child_range::tier_capacity(depth as nat)
            && (depth > 0 ==> crate::child_range::tier_capacity((depth-1) as nat) < visit.chunks)
            && raw@.len() == length && decode.ensures((&raw,),Ok(intent))
            && raw@ == crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),source@),
    {
        let profile = |min:u32,avg:u32,max:u32,seed:u64| -> (out:Result<(u32,u32),E>)
            ensures out.is_ok() == crate::file_wire::kv_profile_fields(min,avg,max,seed),
                out matches Ok(bounds) ==> bounds == (min,max),
        {
            if crate::file_wire::is_kv_profile(min,avg,max,seed) { Ok((min,max)) } else { Err(reject) }
        };
        let (file,descriptor,root,record,chunks,bounds) =
            load_spill_root(wrapper,length,maximum,version,load,profile,reject)?;
        let (depth,capacity) = crate::child_range::canonical_tiers(chunks);
        let visit = crate::child_range::Visit {index:0,object:root,length,chunks,base:0};
        let shape = crate::child_range::RangeShape {
            logical_bytes:length,chunk_count:chunks,tree_depth:depth,profile:(),ends_file:true,
        };
        let node = crate::child_range::load_range_root(root,shape,visit,
            |id:crate::ObjectId| -> (loaded:Result<crate::ObjectRecord,E>)
                requires id == root,
                ensures loaded == Ok(record) && load.ensures((id,),Ok(Some(record))),
            { Ok(record) })?;
        let out = super::decode_recursive_spill(
            wrapper,length,maximum,file,node,version,(crate::child_range::FANOUT,capacity,bounds),read,decode,
            reject,reject,reject,source);
        proof {
            if let Ok(Some(intent)) = &out {
                let raw = choose|raw:Vec<u8>| #[trigger] decode.ensures((&raw,),Ok(*intent))
                    && raw@.len() == length
                    && raw@ == crate::hosted_chunk_tree_range::sourced_range(
                        depth as nat,visit,record,(0u64,length),source@);
                assert(load.ensures((file,),Ok(Some(descriptor))));
                assert(load.ensures((visit.object,),Ok(Some(record))));
                assert(visit.chunks <= crate::child_range::tier_capacity(depth as nat)
            && (depth > 0 ==> crate::child_range::tier_capacity((depth-1) as nat) < visit.chunks));
                assert(exists|f:crate::ObjectId,desc:crate::ObjectRecord,
                    v:crate::child_range::Visit,r:crate::ObjectRecord,d:u32,bytes:Vec<u8>|
                    #![trigger load.ensures((f,),Ok(Some(desc))), decode.ensures((&bytes,),Ok(*intent)), crate::hosted_chunk_tree_range::sourced_range(d as nat,v,r,(0u64,length),source@)]
                    crate::spill_record::file_target(wrapper,length,maximum) == Ok(f)
                    && load.ensures((f,),Ok(Some(desc)))
                    && (exists|h:crate::file_wire::Header| #[trigger] h.wire() == desc.contents().2
                        && crate::file_wire::kv_profile_fields(h.minimum,h.average,h.maximum,h.seed)
                        && h.logical == length && h.chunks == v.chunks)
                    && desc.contents().3.len() == 1
                    && desc.contents().3[0].fields() == (crate::file_wire::CONTENT@,v.object,crate::ReferenceKind::Owns)
                    && load.ensures((v.object,),Ok(Some(r)))
                    && v.base == 0 && v.length == length && v.chunks > 0
                    && v.chunks <= crate::child_range::tier_capacity(d as nat)
                    && (d > 0 ==> crate::child_range::tier_capacity((d-1) as nat) < v.chunks)
                    && bytes@.len() == length && decode.ensures((&bytes,),Ok(*intent))
                    && bytes@ == crate::hosted_chunk_tree_range::sourced_range(d as nat,v,r,(0u64,length),source@));
            }
        }
        out
    }

    }
}

pub(crate) mod recovery_row {
    use super::hosted_append_intent_address;
    use vstd::prelude::*;

    verus! {
    /// Decode the exact recovered row chosen by the audit address and overlay.
    fn decode_recovered_audit_row<L,Decode,R>(
        namespace:&str,key:&str,requested:crate::RootState,recovered:Option<crate::RootState>,
        overlay:&crate::overlay::OverlayMap,checkpoint:L,decode:Decode,root_error:u8,
    ) -> (out:Result<Option<R>,u8>)
        where L:FnOnce(&[u8])->Result<Option<Vec<u8>>,u8>, Decode:FnOnce(&Vec<u8>)->Result<R,u8>,
        requires forall|address:&[u8]| #[trigger] checkpoint.requires((address,)),
            forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
        ensures ({
            let physical = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            if recovered != Some(requested) { out == Err(root_error) }
            else {
                match overlay.value_at(physical) {
                    Some(None) => out == Ok(None),
                    Some(Some(stored)) => exists|bytes:Vec<u8>,decoded:Result<R,u8>| bytes@ == stored@
                        && #[trigger] decode.ensures((&bytes,),decoded)
                        && out == match decoded { Ok(row) => Ok(Some(row)), Err(error) => Err(error) },
                    None => exists|address:&[u8],observed:Result<Option<Vec<u8>>,u8>|
                        address@ == physical && #[trigger] checkpoint.ensures((address,),observed)
                        && match observed {
                            Err(error) => out == Err(error),
                            Ok(None) => out == Ok(None),
                            Ok(Some(bytes)) => match out {
                                Ok(Some(row)) => decode.ensures((&bytes,),Ok(row)),
                                Err(error) => decode.ensures((&bytes,),Err(error)),
                                Ok(None) => false,
                            },
                        },
                }
            }
        }),
    {
        let (scope,encoded) = hosted_append_intent_address(namespace,key);
        let address = crate::encoding::composite(scope.as_bytes(),encoded.as_str().as_bytes());
        let ghost physical = address@;
        let read = |key:&Vec<u8>| -> (result:Option<Result<Option<Vec<u8>>,u8>>)
            requires key@ == physical,
            ensures result matches Some(observed) && match overlay.value_at(physical) {
                None => exists|at:&[u8]| at@ == physical && #[trigger] checkpoint.ensures((at,),observed),
                Some(None) => observed == Ok(None),
                Some(Some(value)) => observed matches Ok(Some(bytes)) && bytes@ == value@,
            },
        {
            Some(crate::related_selection::read_projected(overlay,key.as_slice(),checkpoint))
        };
        let opened = crate::hot_lookup::at_root(recovered,Some(requested),&address,read).ok_or(root_error)?;
        proof {
            if overlay.value_at(physical).is_none() {
                let at = choose|at:&[u8]| at@ == physical && #[trigger] checkpoint.ensures((at,),opened);
                assert(checkpoint.ensures((at,),opened));
            }
        }
        crate::audit_binding::decode_intent_read(opened,|error:u8| -> (mapped:u8) ensures mapped == error, { error },decode)
    }

    pub(crate) open spec fn selected_overlay_decode<R,D:FnOnce(&Vec<u8>)->Result<R,u8>>(
        overlay:&crate::overlay::OverlayMap,address:Seq<u8>,decode:D,intent:R,
    ) -> bool {
        match overlay.value_at(address) {
            None => true,
            Some(None) => false,
            Some(Some(stored)) => exists|bytes:Vec<u8>| #[trigger] decode.ensures((&bytes,),Ok(intent))
                && bytes@ == stored@,
        }
    }

    /// Route the recovered audit address through native checkpoint descent and resolve its exact slot.
    pub(crate) fn decode_checkpoint_intent<S,Read,Resolve,Decode,R>(
        namespace:&str,key:&str,requested:crate::RootState,recovered:Option<crate::RootState>,
        overlay:&crate::overlay::OverlayMap,state:S,tree:Option<crate::ObjectId>,load:Read,
        resolve:Resolve,decode:Decode,root_error:u8,lookup_error:u8,
    ) -> (out:Result<Option<R>,u8>)
        where Read:Fn(S,crate::ObjectId)->Result<(S,crate::checkpoint_descent::Loaded),u8>,
            Resolve:FnOnce(&crate::checkpoint_value::ValueSlot)->Result<Vec<u8>,u8>,
            Decode:FnOnce(&Vec<u8>)->Result<R,u8>,
        requires forall|s:S,id:crate::ObjectId| #[trigger] load.requires((s,id)),
            forall|slot:&crate::checkpoint_value::ValueSlot| #[trigger] resolve.requires((slot,)),
            forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
        ensures ({
            let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            &&& (out matches Ok(Some(intent)) ==> (recovered == Some(requested) ==>
                selected_overlay_decode(overlay,address,decode,intent)))
            &&& (recovered != Some(requested) ==> out == Err(root_error))
            &&& (recovered == Some(requested) && overlay.value_at(address) == Some(None) ==> out == Ok(None))
            &&& (recovered == Some(requested) && overlay.value_at(address).is_none() && out is Ok ==> {
                if let Some(root) = tree {
                    match out {
                        Ok(None) => crate::checkpoint_descent::finished(state,root,address,load,Ok(None)),
                        Ok(Some(decoded)) => exists|slot:&crate::checkpoint_value::ValueSlot,bytes:Vec<u8>|
                            crate::checkpoint_descent::finished(state,root,address,load,Ok(Some(*slot)))
                            && #[trigger] resolve.ensures((slot,),Ok(bytes))
                            && decode.ensures((&bytes,),Ok(decoded)),
                        Err(_) => false,
                    }
                } else { out == Ok(None) }
            })
        }),
    {
        let checkpoint = |address:&[u8]| -> (result:Result<Option<Vec<u8>>,u8>)
            ensures result is Ok ==> if let Some(root) = tree {
                match result {
                    Ok(None) => crate::checkpoint_descent::finished(state,root,address@,load,Ok(None)),
                    Ok(Some(bytes)) => exists|slot:&crate::checkpoint_value::ValueSlot|
                        crate::checkpoint_descent::finished(state,root,address@,load,Ok(Some(*slot)))
                        && #[trigger] resolve.ensures((slot,),Ok(bytes)),
                    Err(_) => false,
                }
            } else { result == Ok(None) },
        {
            let lookup = |current:S,requested:Option<crate::ObjectId>,key:&[u8]|
                -> (out:Result<(S,Option<Slot>),u8>)
                ensures out matches Ok((_,slot)) ==> if let Some(root) = requested {
                    crate::checkpoint_descent::finished(current,root,key@,load,Ok(slot))
                } else { slot.is_none() },
            {
                match crate::checkpoint_descent::lookup_with_state(current,requested,key,load) {
                    Ok(found) => Ok(found),
                    Err(_) => Err(lookup_error),
                }
            };
            let resolve_slot = |_:S,slot:&Slot| -> (out:Result<Vec<u8>,u8>)
                ensures resolve.ensures((slot,),out),
            { resolve(slot) };
            let result = crate::related_selection::lookup_and_resolve(state,tree,address,lookup,resolve_slot);
            proof {
                if let Some(root) = tree {
                    if let Ok(Some(bytes)) = &result {
                        let (next,slot) = choose|next:S,slot:&Slot|
                            #[trigger] lookup.ensures((state,tree,address),Ok((next,Some(*slot))))
                            && #[trigger] resolve_slot.ensures((next,slot),Ok(*bytes));
                        assert(crate::checkpoint_descent::finished(state,root,address@,load,Ok(Some(*slot))));
                        assert(resolve.ensures((slot,),Ok(*bytes)));
                    } else if result == Ok(None) {
                        let next = choose|next:S| #[trigger] lookup.ensures((state,tree,address),Ok((next,None)));
                        assert(lookup.ensures((state,tree,address),Ok((next,None))));
                    }
                }
            }
            result
        };
        let out = decode_recovered_audit_row(namespace,key,requested,recovered,overlay,checkpoint,decode,root_error);
        proof {
            let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            if recovered == Some(requested) && overlay.value_at(address).is_none() && out is Ok {
                let (at,observed) = choose|at:&[u8],observed:Result<Option<Vec<u8>>,u8>|
                    at@ == address && #[trigger] checkpoint.ensures((at,),observed)
                    && match observed {
                        Err(error) => out == Err(error),
                        Ok(None) => out == Ok(None),
                        Ok(Some(bytes)) => match out {
                            Ok(Some(row)) => decode.ensures((&bytes,),Ok(row)),
                            Err(error) => decode.ensures((&bytes,),Err(error)),
                            Ok(None) => false,
                        },
                    };
                assert(checkpoint.ensures((at,),observed));
            }
        }
        out
    }

    type Slot = crate::checkpoint_value::ValueSlot;

    spec fn slot_bytes<L,C>(slot:&Slot,bytes:Vec<u8>,plain:crate::ObjectFormatVersion,
        chunked:crate::ObjectFormatVersion,load:L,chunk:C) -> bool
        where L:FnOnce(crate::ObjectId)->Result<crate::ObjectRecord,u8>,
            C:FnOnce(crate::ObjectId,u64,&crate::ObjectRecord)->Result<Vec<u8>,u8>,
    {
        match *slot {
            Slot::Inline(data) => bytes@ == data@,
            Slot::Spilled{object,length} => exists|record:crate::ObjectRecord|
                #[trigger] load.ensures((object,),Ok(record)) &&
                if record.contents().1 == chunked.number() {
                    chunk.ensures((object,length,&record),Ok(bytes))
                } else {
                    crate::spill_record::valid_payload(&record,plain,length) && bytes@ == record.contents().2
                },
        }
    }

    /// Resolve every checkpoint value form with the production KV resolver before intent decoding.
    fn decode_checkpoint_value<S,Read,L,C,Decode,R>(
        namespace:&str,key:&str,requested:crate::RootState,recovered:Option<crate::RootState>,
        overlay:&crate::overlay::OverlayMap,state:S,tree:Option<crate::ObjectId>,load_page:Read,
        plain:crate::ObjectFormatVersion,chunked:crate::ObjectFormatVersion,load:L,chunk:C,
        decode:Decode,root_error:u8,lookup_error:u8,value_error:u8,
    ) -> (out:Result<Option<R>,u8>)
        where Read:Fn(S,crate::ObjectId)->Result<(S,crate::checkpoint_descent::Loaded),u8>,
            L:FnOnce(crate::ObjectId)->Result<crate::ObjectRecord,u8>,
            C:FnOnce(crate::ObjectId,u64,&crate::ObjectRecord)->Result<Vec<u8>,u8>,
            Decode:FnOnce(&Vec<u8>)->Result<R,u8>,
        requires forall|s:S,id:crate::ObjectId| #[trigger] load_page.requires((s,id)),
            forall|id:crate::ObjectId| #[trigger] load.requires((id,)),
            forall|id:crate::ObjectId,n:u64,r:&crate::ObjectRecord| #[trigger] chunk.requires((id,n,r)),
            forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
        ensures ({
            let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            &&& (out matches Ok(Some(intent)) ==> (recovered == Some(requested) ==>
                selected_overlay_decode(overlay,address,decode,intent)))
            &&& (recovered != Some(requested) ==> out == Err(root_error))
            &&& (recovered == Some(requested) && overlay.value_at(address) == Some(None) ==> out == Ok(None))
            &&& (out matches Ok(Some(intent)) ==> (recovered == Some(requested) && overlay.value_at(address).is_none()
                ==> exists|root:crate::ObjectId,slot:&Slot,bytes:Vec<u8>|
                    #![trigger crate::checkpoint_descent::finished(state,root,address,load_page,Ok(Some(*slot))), decode.ensures((&bytes,),Ok(intent))]
                    tree == Some(root)
                    && crate::checkpoint_descent::finished(state,root,address,load_page,Ok(Some(*slot)))
                    && slot_bytes(slot,bytes,plain,chunked,load,chunk)
                    && decode.ensures((&bytes,),Ok(intent))))
        }),
    {
        let resolve = |slot:&Slot| -> (result:Result<Vec<u8>,u8>)
            ensures result matches Ok(bytes) ==> slot_bytes(slot,bytes,plain,chunked,load,chunk),
        {
            match crate::spill_record::resolve(slot,plain,chunked,load,chunk) {
                Ok(value) => Ok(value),
                Err(crate::spill_record::ResolveError::Source(error)) => Err(error),
                Err(crate::spill_record::ResolveError::Invalid(_)) => Err(value_error),
            }
        };
        let out = decode_checkpoint_intent(namespace,key,requested,recovered,overlay,state,tree,
            load_page,resolve,decode,root_error,lookup_error);
        proof {
            let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            if recovered == Some(requested) && overlay.value_at(address).is_none() {
                if let Ok(Some(intent)) = &out {
                    let root = tree.unwrap();
                    let (slot,bytes) = choose|slot:&Slot,bytes:Vec<u8>|
                        crate::checkpoint_descent::finished(state,root,address,load_page,Ok(Some(*slot)))
                        && #[trigger] resolve.ensures((slot,),Ok(bytes))
                        && decode.ensures((&bytes,),Ok(*intent));
                    assert(slot_bytes(slot,bytes,plain,chunked,load,chunk));
                }
            }
        }
        out
    }

    pub(crate) open spec fn chunked_intent_bytes<L>(wrapper:&crate::ObjectRecord,length:u64,maximum:u32,
        bytes:Vec<u8>,load:L,source:spec_fn(crate::ObjectId)->crate::ObjectRecord) -> bool
        where L:Fn(crate::ObjectId)->Result<Option<crate::ObjectRecord>,u8>,
    {
        exists|file:crate::ObjectId,descriptor:crate::ObjectRecord,visit:crate::child_range::Visit,
            root:crate::ObjectRecord,depth:u32|
            #![trigger load.ensures((file,),Ok(Some(descriptor))), crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),source)]
            crate::spill_record::file_target(wrapper,length,maximum) == Ok(file)
            && load.ensures((file,),Ok(Some(descriptor)))
            && descriptor.contents().3.len() == 1
            && descriptor.contents().3[0].fields() == (crate::file_wire::CONTENT@,visit.object,crate::ReferenceKind::Owns)
            && load.ensures((visit.object,),Ok(Some(root)))
            && visit.base == 0 && visit.length == length
            && bytes@ == crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),source)
    }

    /// Reconstruct a chunked value through its checked wrapper and owning file.
    pub(crate) fn reconstruct_chunked_slot<L,B>(
        wrapper:&crate::ObjectRecord,length:u64,maximum:u32,file_version:crate::ObjectFormatVersion,
        load:L,read:B,reject:u8,source:Ghost<spec_fn(crate::ObjectId)->crate::ObjectRecord>,
    ) -> (out:Result<Vec<u8>,u8>)
        where L:Fn(crate::ObjectId)->Result<Option<crate::ObjectRecord>,u8>+Copy,
            B:Fn(Vec<crate::ObjectId>)->Result<Vec<Option<crate::ObjectRecord>>,u8>+Copy,
        requires forall|id:crate::ObjectId| #[trigger] load.requires((id,)),
            forall|ids:Vec<crate::ObjectId>| #[trigger] read.requires((ids,)),
            forall|ids:Vec<crate::ObjectId>,rows:Vec<Option<crate::ObjectRecord>>,i:int|
                #[trigger] read.ensures((ids,),Ok(rows)) && 0 <= i < ids.len() && i < rows.len()
                && (#[trigger] rows@[i]).is_some() ==> rows@[i].unwrap().same_contents(&(source@)(ids@[i])),
        ensures out matches Ok(bytes) ==> chunked_intent_bytes(wrapper,length,maximum,bytes,load,source@),
    {
        if length == 0 { return Err(reject); }
        let retain_bytes = |bytes:&Vec<u8>| -> (out:Result<Vec<u8>,u8>)
            ensures out matches Ok(copy) && copy@ == bytes@,
        { Ok(bytes.clone()) };
        let decoded = super::spill_root::decode_loaded_spill(
            wrapper,length,maximum,file_version,load,read,retain_bytes,reject,source)?;
        let bytes = decoded.ok_or(reject)?;
        proof {
            let (file,descriptor,visit,root,depth,raw) = choose|file:crate::ObjectId,descriptor:crate::ObjectRecord,
                visit:crate::child_range::Visit,root:crate::ObjectRecord,depth:u32,raw:Vec<u8>|
                #![trigger load.ensures((file,),Ok(Some(descriptor))), retain_bytes.ensures((&raw,),Ok(bytes)), crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),source@)]
                crate::spill_record::file_target(wrapper,length,maximum) == Ok(file)
                && load.ensures((file,),Ok(Some(descriptor)))
                && descriptor.contents().3.len() == 1
                && descriptor.contents().3[0].fields() == (crate::file_wire::CONTENT@,visit.object,crate::ReferenceKind::Owns)
                && load.ensures((visit.object,),Ok(Some(root)))
                && visit.base == 0 && visit.length == length
                && retain_bytes.ensures((&raw,),Ok(bytes))
                && raw@ == crate::hosted_chunk_tree_range::sourced_range(depth as nat,visit,root,(0u64,length),source@);
            assert(bytes@ == raw@);
            assert(chunked_intent_bytes(wrapper,length,maximum,bytes,load,source@));
        }
        Ok(bytes)
    }

    pub(crate) open spec fn checkpoint_spill_bytes<L>(
        slot:&Slot,bytes:Vec<u8>,plain:crate::ObjectFormatVersion,chunked:crate::ObjectFormatVersion,
        maximum:u32,load:L,source:spec_fn(crate::ObjectId)->crate::ObjectRecord,
    ) -> bool where L:Fn(crate::ObjectId)->Result<Option<crate::ObjectRecord>,u8> {
        match *slot {
            Slot::Inline(data) => bytes@ == data@,
            Slot::Spilled{object,length} => exists|wrapper:crate::ObjectRecord|
                #[trigger] load.ensures((object,),Ok(Some(wrapper)))
                && if wrapper.contents().1 == chunked.number() {
                    chunked_intent_bytes(&wrapper,length,maximum,bytes,load,source)
                } else {
                    crate::spill_record::valid_payload(&wrapper,plain,length) && bytes@ == wrapper.contents().2
                },
        }
    }

    /// Resolve the selected checkpoint slot all the way to the exact reconstructed decoder input.
    fn decode_checkpoint_with_spill<S,Read,L,B,Decode,R>(
        namespace:&str,key:&str,requested:crate::RootState,recovered:Option<crate::RootState>,
        overlay:&crate::overlay::OverlayMap,state:S,tree:Option<crate::ObjectId>,load_page:Read,
        plain:crate::ObjectFormatVersion,chunked:crate::ObjectFormatVersion,file_version:crate::ObjectFormatVersion,
        maximum:u32,load:L,read:B,decode:Decode,errors:(u8,u8,u8),
        source:Ghost<spec_fn(crate::ObjectId)->crate::ObjectRecord>,
    ) -> (out:Result<Option<R>,u8>)
        where Read:Fn(S,crate::ObjectId)->Result<(S,crate::checkpoint_descent::Loaded),u8>,
            L:Fn(crate::ObjectId)->Result<Option<crate::ObjectRecord>,u8>+Copy,
            B:Fn(Vec<crate::ObjectId>)->Result<Vec<Option<crate::ObjectRecord>>,u8>+Copy,
            Decode:FnOnce(&Vec<u8>)->Result<R,u8>,
        requires forall|s:S,id:crate::ObjectId| #[trigger] load_page.requires((s,id)),
            forall|id:crate::ObjectId| #[trigger] load.requires((id,)),
            forall|ids:Vec<crate::ObjectId>| #[trigger] read.requires((ids,)),
            forall|ids:Vec<crate::ObjectId>,rows:Vec<Option<crate::ObjectRecord>>,i:int|
                #[trigger] read.ensures((ids,),Ok(rows)) && 0 <= i < ids.len() && i < rows.len()
                && (#[trigger] rows@[i]).is_some() ==> rows@[i].unwrap().same_contents(&(source@)(ids@[i])),
            forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
        ensures ({
            let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            &&& (out matches Ok(Some(intent)) ==> (recovered == Some(requested) ==>
                selected_overlay_decode(overlay,address,decode,intent)))
            &&& (out matches Ok(Some(intent)) ==> (recovered == Some(requested) && overlay.value_at(address).is_none()
                ==> exists|root:crate::ObjectId,slot:&Slot,bytes:Vec<u8>|
                    #![trigger crate::checkpoint_descent::finished(state,root,address,load_page,Ok(Some(*slot))), decode.ensures((&bytes,),Ok(intent))]
                    tree == Some(root)
                    && crate::checkpoint_descent::finished(state,root,address,load_page,Ok(Some(*slot)))
                    && decode.ensures((&bytes,),Ok(intent))
                    && checkpoint_spill_bytes(slot,bytes,plain,chunked,maximum,load,source@)
                    ))
        }),
    {
        let load_value = |id:crate::ObjectId| -> (result:Result<crate::ObjectRecord,u8>)
            ensures result matches Ok(record) ==> load.ensures((id,),Ok(Some(record))),
        { load(id)?.ok_or(errors.2) };
        let chunk = |_id:crate::ObjectId,length:u64,wrapper:&crate::ObjectRecord|
            -> (result:Result<Vec<u8>,u8>)
            ensures result matches Ok(bytes) ==> chunked_intent_bytes(wrapper,length,maximum,bytes,load,source@),
        {
            reconstruct_chunked_slot(wrapper,length,maximum,file_version,load,read,errors.2,source)
        };
        let out = decode_checkpoint_value(namespace,key,requested,recovered,overlay,state,tree,load_page,
            plain,chunked,load_value,chunk,decode,errors.0,errors.1,errors.2);
        proof {
            let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            if let Ok(Some(intent)) = &out {
                if recovered == Some(requested) && overlay.value_at(address).is_none() {
                    let (root,slot,bytes) = choose|root:crate::ObjectId,slot:&Slot,bytes:Vec<u8>|
                        #![trigger crate::checkpoint_descent::finished(state,root,address,load_page,Ok(Some(*slot))), decode.ensures((&bytes,),Ok(*intent))]
                        tree == Some(root)
                        && crate::checkpoint_descent::finished(state,root,address,load_page,Ok(Some(*slot)))
                        && slot_bytes(slot,bytes,plain,chunked,load_value,chunk)
                        && decode.ensures((&bytes,),Ok(*intent));
                    if let Slot::Spilled{object,length} = *slot {
                        let record = choose|r:crate::ObjectRecord| #[trigger] load_value.ensures((object,),Ok(r)) &&
                            if r.contents().1 == chunked.number() {
                                chunk.ensures((object,length,&r),Ok(bytes))
                            } else {
                                crate::spill_record::valid_payload(&r,plain,length) && bytes@ == r.contents().2
                            };
                        assert(load.ensures((object,),Ok(Some(record))));
                    }
                }
            }
        }
        out
    }

    pub(crate) open spec fn selected_checkpoint_decode<S,L,Read,D,R>(
        projection:&CapturedProjection,address:Seq<u8>,state:S,load_page:Read,
        versions:(crate::ObjectFormatVersion,crate::ObjectFormatVersion,crate::ObjectFormatVersion),
        maximum:u32,load:L,source:spec_fn(crate::ObjectId)->crate::ObjectRecord,decode:D,intent:R,
    ) -> bool
        where L:Fn(crate::ObjectId)->Result<Option<crate::ObjectRecord>,u8>,
            Read:Fn(S,crate::ObjectId)->Result<(S,crate::checkpoint_descent::Loaded),u8>,
            D:FnOnce(&Vec<u8>)->Result<R,u8>,
    {
        projection.overlay.value_at(address).is_none() ==>
            exists|root:crate::ObjectId,slot:&Slot,bytes:Vec<u8>|
                #![trigger crate::checkpoint_descent::finished(state,root,address,load_page,Ok(Some(*slot))),
                    decode.ensures((&bytes,),Ok(intent))]
                projection.tree == Some(root)
                && crate::checkpoint_descent::finished(state,root,address,load_page,Ok(Some(*slot)))
                && checkpoint_spill_bytes(slot,bytes,versions.0,versions.1,maximum,load,source)
                && decode.ensures((&bytes,),Ok(intent))
    }

    pub(crate) type CapturedProjection = crate::memo_projection::Projection<()>;

    /// Read only the tree and overlay selected by the requesting owner's captured root.
    fn decode_captured_checkpoint<S,Graph,Read,L,B,Decode,R,Project,Empty>(
        namespace:&str,key:&str,owner:&u64,requested:crate::RootState,
        recovered:Option<crate::RootState>,graph:Graph,
        resolve:Project,empty:Empty,
        state:S,load_page:Read,versions:(crate::ObjectFormatVersion,crate::ObjectFormatVersion,crate::ObjectFormatVersion),
        maximum:u32,load:L,read:B,decode:Decode,errors:(u8,u8,u8),
        source:Ghost<spec_fn(crate::ObjectId)->crate::ObjectRecord>,
    ) -> (out:Result<Option<R>,u8>)
        where Graph:FnOnce(&u64,crate::RootState)->Result<(crate::header_graph::Graph,Option<crate::ObjectId>),u8>,
            Project:FnOnce(&u64,crate::ObjectId)->Result<CapturedProjection,u8>, Empty:FnOnce()->CapturedProjection,
            Read:Fn(S,crate::ObjectId)->Result<(S,crate::checkpoint_descent::Loaded),u8>,
            L:Fn(crate::ObjectId)->Result<Option<crate::ObjectRecord>,u8>+Copy,
            B:Fn(Vec<crate::ObjectId>)->Result<Vec<Option<crate::ObjectRecord>>,u8>+Copy,
            Decode:FnOnce(&Vec<u8>)->Result<R,u8>,
        requires graph.requires((owner,requested)), empty.requires(()),
            forall|id:crate::ObjectId| #[trigger] resolve.requires((owner,id)),
            forall|s:S,id:crate::ObjectId| #[trigger] load_page.requires((s,id)),
            forall|id:crate::ObjectId| #[trigger] load.requires((id,)),
            forall|ids:Vec<crate::ObjectId>| #[trigger] read.requires((ids,)),
            forall|ids:Vec<crate::ObjectId>,rows:Vec<Option<crate::ObjectRecord>>,i:int|
                #[trigger] read.ensures((ids,),Ok(rows)) && 0 <= i < ids.len() && i < rows.len()
                && (#[trigger] rows@[i]).is_some() ==> rows@[i].unwrap().same_contents(&(source@)(ids@[i])),
            forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
        ensures ({
            let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
            &&& (recovered != Some(requested) ==> out == Err(errors.0))
            &&& (out matches Ok(Some(intent)) ==> exists|captured:crate::header_graph::Graph,projection:CapturedProjection|
                #[trigger] crate::memo_projection::at_component(owner,requested,graph,empty,resolve,captured,projection)
                && selected_overlay_decode(&projection.overlay,address,decode,intent)
                && selected_checkpoint_decode(&projection,address,state,load_page,versions,maximum,load,source@,decode,intent))
        }),
    {
        let run = |_:&Vec<u8>| -> (result:Option<Result<Option<R>,u8>>)
            ensures result matches Some(Ok(Some(intent))) ==> exists|captured:crate::header_graph::Graph,projection:CapturedProjection|
                #[trigger] crate::memo_projection::at_component(owner,requested,graph,empty,resolve,captured,projection)
                && ({
                    let address = vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                        + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@);
                    &&& selected_overlay_decode(&projection.overlay,address,decode,intent)
                    &&& selected_checkpoint_decode(&projection,address,state,load_page,versions,maximum,load,source@,decode,intent)
                }),
        {
            let projection = match crate::memo_projection::read_root(owner,requested,graph,empty,resolve) {
                Ok((_graph,projection)) => projection,
                Err(error) => return Some(Err(error)),
            };
            Some(decode_checkpoint_with_spill(namespace,key,requested,Some(requested),&projection.overlay,
                state,projection.tree,load_page,versions.0,versions.1,versions.2,maximum,
                load,read,decode,errors,source))
        };
        let (scope,encoded) = hosted_append_intent_address(namespace,key);
        let address = crate::encoding::composite(scope.as_bytes(),encoded.as_str().as_bytes());
        crate::hot_lookup::at_root(recovered,Some(requested),&address,run).ok_or(errors.0)?
    }

    pub(crate) open spec fn audit_graph_selected<GraphRead,Project,Empty>(owner:&u64,requested:crate::RootState,
        graph_read:GraphRead,resolve:Project,empty:Empty,g:crate::header_graph::Graph,projection:CapturedProjection) -> bool
        where GraphRead:Fn(&u64,crate::ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,u8>,
            Project:FnOnce(&u64,crate::ObjectId)->Result<CapturedProjection,u8>, Empty:FnOnce()->CapturedProjection,
    {
        &&& graph_read.ensures((owner,requested.commit),Ok(g.commit))
        &&& graph_read.ensures((owner,g.state_id),Ok(g.state))
        &&& (crate::header_graph::state_edge(*g.commit) matches Some(edge)
            && edge.fields() == (b"state"@,g.state_id,crate::ReferenceKind::Owns))
        &&& ((crate::header_graph::kv_edge(*g.state).is_none() && empty.ensures((),projection))
            || exists|id:crate::ObjectId| #[trigger] resolve.ensures((owner,id),Ok(projection))
                && (crate::header_graph::kv_edge(*g.state) matches Some(edge)
                    && edge.fields() == (b"kv"@,id,crate::ReferenceKind::Owns)))
    }

    /// Recover the KV component through the actual commit and state graph reader.
    pub(crate) fn decode_audit_root_graph<S,GraphRead,Read,L,B,Decode,R,Project,Empty>(
        namespace:&str,key:&str,owner:&u64,requested:crate::RootState,recovered:Option<crate::RootState>,
        graph_version:crate::ObjectFormatVersion,graph_read:GraphRead,resolve:Project,empty:Empty,
        state:S,load_page:Read,versions:(crate::ObjectFormatVersion,crate::ObjectFormatVersion,crate::ObjectFormatVersion),
        maximum:u32,load:L,read:B,decode:Decode,errors:(u8,u8,u8),
        source:Ghost<spec_fn(crate::ObjectId)->crate::ObjectRecord>,
    ) -> (out:Result<Option<R>,u8>)
        where GraphRead:Fn(&u64,crate::ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,u8>,
            Project:FnOnce(&u64,crate::ObjectId)->Result<CapturedProjection,u8>, Empty:FnOnce()->CapturedProjection,
            Read:Fn(S,crate::ObjectId)->Result<(S,crate::checkpoint_descent::Loaded),u8>,
            L:Fn(crate::ObjectId)->Result<Option<crate::ObjectRecord>,u8>+Copy,
            B:Fn(Vec<crate::ObjectId>)->Result<Vec<Option<crate::ObjectRecord>>,u8>+Copy,
            Decode:FnOnce(&Vec<u8>)->Result<R,u8>,
        requires forall|id:crate::ObjectId| #[trigger] graph_read.requires((owner,id)), empty.requires(()),
            forall|id:crate::ObjectId| #[trigger] resolve.requires((owner,id)),
            forall|s:S,id:crate::ObjectId| #[trigger] load_page.requires((s,id)),
            forall|id:crate::ObjectId| #[trigger] load.requires((id,)),
            forall|ids:Vec<crate::ObjectId>| #[trigger] read.requires((ids,)),
            forall|ids:Vec<crate::ObjectId>,rows:Vec<Option<crate::ObjectRecord>>,i:int|
                #[trigger] read.ensures((ids,),Ok(rows)) && 0 <= i < ids.len() && i < rows.len()
                && (#[trigger] rows@[i]).is_some() ==> rows@[i].unwrap().same_contents(&(source@)(ids@[i])),
            forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
        ensures (recovered != Some(requested) ==> out == Err(errors.0)),
            out matches Ok(Some(intent)) ==> exists|g:crate::header_graph::Graph,projection:CapturedProjection|
                #[trigger] audit_graph_selected(owner,requested,graph_read,resolve,empty,g,projection)
                && selected_overlay_decode(&projection.overlay,
                    vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                        + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@),decode,intent)
                && selected_checkpoint_decode(&projection,vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                    + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@),state,load_page,versions,maximum,load,source@,decode,intent),

    {
        let graph = |principal:&u64,root:crate::RootState|
            -> (result:Result<(crate::header_graph::Graph,Option<crate::ObjectId>),u8>)
            requires principal == owner, root == requested,
            ensures result matches Ok((g,head)) ==>
                graph_read.ensures((owner,requested.commit),Ok(g.commit))
                && graph_read.ensures((owner,g.state_id),Ok(g.state))
                && (crate::header_graph::state_edge(*g.commit) matches Some(edge)
                    && edge.fields() == (b"state"@,g.state_id,crate::ReferenceKind::Owns))
                && match head {
                    None => crate::header_graph::kv_edge(*g.state).is_none(),
                    Some(id) => crate::header_graph::kv_edge(*g.state) matches Some(edge)
                        && edge.fields() == (b"kv"@,id,crate::ReferenceKind::Owns),
                },
        {
            match crate::header_graph::read_kv(principal,root,graph_version,graph_read) {
                Ok(value) => Ok(value),
                Err(_) => Err(errors.1),
            }
        };
        let out = decode_captured_checkpoint(namespace,key,owner,requested,recovered,graph,resolve,empty,
            state,load_page,versions,maximum,load,read,decode,errors,source);
        proof {
            if let Ok(Some(intent)) = &out {
                let (g,p) = choose|g:crate::header_graph::Graph,p:CapturedProjection|
                    #[trigger] crate::memo_projection::at_component(owner,requested,graph,empty,resolve,g,p)
                    && selected_overlay_decode(&p.overlay,vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                        + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@),decode,*intent)
                && selected_checkpoint_decode(&p,vstd::utf8::encode_utf8("system:control:audit"@) + seq![0u8]
                    + vstd::utf8::encode_utf8(namespace@ + seq![':'] + key@),state,load_page,versions,maximum,load,source@,decode,*intent);
                if graph.ensures((owner,requested),Ok((g,None))) {
                    assert(empty.ensures((),p));
                } else {
                    let head = choose|head:crate::ObjectId| #[trigger] graph.ensures((owner,requested),Ok((g,Some(head))))
                        && #[trigger] resolve.ensures((owner,head),Ok(p));
                    assert(crate::header_graph::kv_edge(*g.state).unwrap().fields().1 == head);
                }
                assert(audit_graph_selected(owner,requested,graph_read,resolve,empty,g,p));
                assert(exists|captured:crate::header_graph::Graph,projection:CapturedProjection|
                    #[trigger] audit_graph_selected(owner,requested,graph_read,resolve,empty,captured,projection));

            }
        }
        out
    }

    /// Rebuild the audit checkpoint and overlay from the selected owner's delta chain.
    pub(crate) fn replay_audit_projection<'a,S,L,M,I,K,W,A>(owner:&'a u64,head:crate::ObjectId,load:L,measure:M,start:I,
        values:(K,W),translate:A) -> (out:Result<CapturedProjection,u8>)
        where L:Fn(&u64,crate::ObjectId)->Result<crate::delta_chain::Head,u8>,
            M:FnOnce(&u64,Option<crate::ObjectId>)->Result<crate::projection_recovery::Measured<(),()>,u8>,
            I:FnOnce(&'a u64)->S,
            K:Fn(S,Option<crate::ObjectId>,&Vec<u8>)->Result<(S,Option<Vec<u8>>),u8>+Copy,
            W:Fn(S,&Slot)->Result<(S,Vec<u8>),u8>+Copy,
            A:Fn(crate::ObjectId,crate::delta_totals::ApplyError<u8>)->u8,
        requires vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),
            vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|p:&u64,id:crate::ObjectId| #[trigger] load.requires((p,id)),
            forall|tree:Option<crate::ObjectId>| #[trigger] measure.requires((owner,tree)),
            start.requires((owner,)),
            forall|s:S,t:Option<crate::ObjectId>,key:&Vec<u8>| #[trigger] values.0.requires((s,t,key)),
            forall|s:S,v:&Slot| #[trigger] values.1.requires((s,v)),
            forall|id:crate::ObjectId,e:crate::delta_totals::ApplyError<u8>| #[trigger] translate.requires((id,e)),
        ensures out matches Ok(projection) ==>
            crate::projection_recovery::recovered(owner,head,load,measure,(projection,()))
            && crate::projection_recovery::recovered_batches(owner,head,load,measure,start,values.0,values.1,(projection,())),
    {
        match crate::projection_recovery::read(owner,head,load,measure,start,values,translate) {
            Ok((projection,())) => Ok(projection),
            Err(_) => Err(3),
        }
    }

    spec fn audit_projection_replayed<G,D,M>(owner:&u64,root:crate::RootState,graph:G,delta:D,measure:M,
        captured:crate::header_graph::Graph,projection:CapturedProjection) -> bool
        where G:Fn(&u64,crate::ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,u8>,
            D:Fn(&u64,crate::ObjectId)->Result<crate::delta_chain::Head,u8>,
            M:FnOnce(&u64,Option<crate::ObjectId>)->Result<crate::projection_recovery::Measured<(),()>,u8>,
    {
        &&& graph.ensures((owner,root.commit),Ok(captured.commit))
        &&& graph.ensures((owner,captured.state_id),Ok(captured.state))
        &&& match crate::header_graph::kv_edge(*captured.state) {
            Some(edge) => crate::projection_recovery::recovered(owner,edge.fields().1,delta,measure,(projection,())),
            None => projection.overlay.is_empty_snapshot() && projection.tree.is_none(),
        }
    }

    /// Read and admit a projection record without losing the storage witness at retry.
    fn read_replayed_projection_record<S,Probe,Read,F>(
        owner:&u64,id:crate::ObjectId,state:S,probe:Probe,read:Read,version:crate::ObjectFormatVersion,
        check:F,source:Ghost<spec_fn(u64,crate::ObjectId,crate::ObjectRecord)->bool>,
    ) -> (out:Result<crate::delta_chain::Head,u8>)
        where Probe:Fn(S,&u64,crate::ObjectId)->Result<(S,Option<std::sync::Arc<crate::ObjectRecord>>),u8>,
            Read:Fn(S,&u64,crate::ObjectId)->Result<(S,crate::read_admission::Attempt<std::sync::Arc<crate::ObjectRecord>>),u8>,
            F:Fn(&[u8])->Option<u8>+Copy,
        requires forall|s:S| #[trigger] probe.requires((s,owner,id)),
            forall|s:S| #[trigger] read.requires((s,owner,id)),
            forall|key:&[u8]| #[trigger] check.requires((key,)),
            forall|before:S,after:S,r:std::sync::Arc<crate::ObjectRecord>|
                #[trigger] probe.ensures((before,owner,id),Ok((after,Some(r)))) ==> (source@)(*owner,id,*r),
            forall|before:S,after:S,r:std::sync::Arc<crate::ObjectRecord>|
                #[trigger] read.ensures((before,owner,id),Ok((after,crate::read_admission::Attempt::Found(r))))
                    ==> (source@)(*owner,id,*r),
        ensures out matches Ok(head) ==> exists|r:std::sync::Arc<crate::ObjectRecord>|
            #[trigger] crate::projection_record::valid(&*r,version,crate::projection_record::ROOT_LABEL,check,Ok(head))
            && (source@)(*owner,id,*r),
    {
        let fetch = |p:&u64,key:crate::ObjectId| -> (out:Result<std::sync::Arc<crate::ObjectRecord>,u8>)
            requires p == owner, key == id,
            ensures out matches Ok(r) ==> (source@)(*p,key,*r),
        {
            let record = crate::read_admission::read_until_current(p,key,state,probe,read)?.ok_or(3u8)?;
            proof {
                if !(source@)(*owner,id,*record) {
                    assert forall|before:S,after:S|
                        !#[trigger] probe.ensures((before,owner,id),Ok((after,Some(record)))) by {}
                    assert forall|before:S,after:S|
                        !#[trigger] read.ensures((before,owner,id),Ok((after,crate::read_admission::Attempt::Found(record)))) by {}
                    assert(false);
                }
            }
            Ok(record)
        };
        match crate::projection_record::read_at(owner,id,version,crate::projection_record::ROOT_LABEL,fetch,check) {
            Ok(head) => {
                proof {
                    let r = choose|r:std::sync::Arc<crate::ObjectRecord>|
                        #[trigger] fetch.ensures((owner,id),Ok(r)) &&
                        crate::projection_record::valid(&*r,version,crate::projection_record::ROOT_LABEL,check,Ok(head));
                    assert((source@)(*owner,id,*r));
                }
                Ok(head)
            },
            Err(crate::projection_record::LoadError::Source(e)) => Err(e),
            Err(crate::projection_record::LoadError::Record(..)) => Err(3),
        }
    }

    pub(crate) open spec fn selected_component(g:crate::header_graph::Graph) -> Option<crate::ObjectId> {
        match crate::header_graph::kv_edge(*g.state) {
            Some(edge) => Some(edge.fields().1),
            None => None,
        }
    }

    pub(crate) open spec fn admitted_projection_record(owner:&u64,id:crate::ObjectId,
        version:crate::ObjectFormatVersion,check:impl Fn(&[u8])->Option<u8>,head:crate::delta_chain::Head,
        source:spec_fn(u64,crate::ObjectId,crate::ObjectRecord)->bool,
    ) -> bool {
        exists|r:std::sync::Arc<crate::ObjectRecord>|
            #[trigger] crate::projection_record::valid(&*r,version,crate::projection_record::ROOT_LABEL,check,Ok(head))
            && source(*owner,id,*r)
    }

    pub(crate) open spec fn step_head(steps:Seq<crate::delta_chain::Step>,end:Option<crate::ObjectId>,i:int) -> crate::delta_chain::Head {
        let step = steps[i];
        crate::delta_chain::Head::Delta {
            previous: if i+1 < steps.len() {Some(steps[i+1].object)} else {end},
            depth:step.depth,delta_bytes:step.delta_bytes,mutations:step.mutations,totals:step.totals,
        }
    }

    pub(crate) open spec fn admitted_chain<F>(owner:&u64,id:crate::ObjectId,version:crate::ObjectFormatVersion,check:F,
        chain:crate::delta_chain::Chain,end:Option<crate::ObjectId>,projection:CapturedProjection,
        source:spec_fn(u64,crate::ObjectId,crate::ObjectRecord)->bool) -> bool
        where F:Fn(&[u8])->Option<u8>,
    {
        let steps = chain.newest_first@;
        &&& projection.head == Some(id) && projection.tree == chain.tree
        &&& projection.overlay.ordered_snapshot()
        &&& (forall|key:Seq<u8>| #[trigger] projection.overlay.presence(key) ==
            crate::projection_recovery::after_chain(steps,steps.len() as nat,key))
        &&& (if steps.len() == 0 {end == Some(id)} else {steps[0].object == id})
        &&& (forall|i:int| 0 <= i < steps.len() ==> #[trigger] admitted_projection_record(
            owner,steps[i].object,version,check,step_head(steps,end,i),source))
        &&& match end {
            Some(last) => admitted_projection_record(owner,last,version,check,
                crate::delta_chain::Head::Checkpoint {tree:chain.tree,totals:chain.totals},source),
            None => chain.tree.is_none() && crate::delta_chain::zero(chain.totals),
        }
    }

    pub(crate) open spec fn audit_record_chain<G,F>(owner:&u64,root:crate::RootState,graph:G,
        version:crate::ObjectFormatVersion,check:F,captured:crate::header_graph::Graph,projection:CapturedProjection,
        source:spec_fn(u64,crate::ObjectId,crate::ObjectRecord)->bool) -> bool
        where G:Fn(&u64,crate::ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,u8>,
            F:Fn(&[u8])->Option<u8>,
    {
        &&& graph.ensures((owner,root.commit),Ok(captured.commit))
        &&& graph.ensures((owner,captured.state_id),Ok(captured.state))
        &&& source(*owner,root.commit,*captured.commit)
        &&& source(*owner,captured.state_id,*captured.state)
        &&& match crate::header_graph::kv_edge(*captured.state) {
            Some(edge) => exists|c:crate::delta_chain::Chain,end:Option<crate::ObjectId>|
                #[trigger] admitted_chain(owner,edge.fields().1,version,check,c,end,projection,source),
            None => projection.overlay.is_empty_snapshot() && projection.tree.is_none(),
        }
    }

    /// Decode an audit intent using the projection rebuilt from the owning component.
    fn decode_replayed_audit<'a,S,T,Q,G,Probe,Point,F,M,I,K,W,A,Read,L,B,Decode,R>(
        namespace:&str,key:&str,owner:&'a u64,requested:crate::RootState,recovered:Option<crate::RootState>,
        graph_version:crate::ObjectFormatVersion,graph_read:G,point:(Q,Probe,Point),delta_version:crate::ObjectFormatVersion,check:F,measure:M,start:I,values:(K,W),translate:A,
        state:T,load_page:Read,versions:(crate::ObjectFormatVersion,crate::ObjectFormatVersion,crate::ObjectFormatVersion),
        maximum:u32,load:L,read:B,decode:Decode,errors:(u8,u8,u8),
        source:Ghost<spec_fn(crate::ObjectId)->crate::ObjectRecord>,
        storage:Ghost<spec_fn(u64,crate::ObjectId,crate::ObjectRecord)->bool>,
    ) -> (out:Result<Option<R>,u8>)
        where G:Fn(&u64,crate::ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,u8>,
            Q:Copy, Probe:Fn(Q,&u64,crate::ObjectId)->Result<(Q,Option<std::sync::Arc<crate::ObjectRecord>>),u8>+Copy,
            Point:Fn(Q,&u64,crate::ObjectId)->Result<(Q,crate::read_admission::Attempt<std::sync::Arc<crate::ObjectRecord>>),u8>+Copy,
            F:Fn(&[u8])->Option<u8>+Copy,
            M:FnOnce(&u64,Option<crate::ObjectId>)->Result<crate::projection_recovery::Measured<(),()>,u8>,
            I:FnOnce(&'a u64)->S,
            K:Fn(S,Option<crate::ObjectId>,&Vec<u8>)->Result<(S,Option<Vec<u8>>),u8>+Copy,
            W:Fn(S,&Slot)->Result<(S,Vec<u8>),u8>+Copy,
            A:Fn(crate::ObjectId,crate::delta_totals::ApplyError<u8>)->u8,
            Read:Fn(T,crate::ObjectId)->Result<(T,crate::checkpoint_descent::Loaded),u8>,
            L:Fn(crate::ObjectId)->Result<Option<crate::ObjectRecord>,u8>+Copy,
            B:Fn(Vec<crate::ObjectId>)->Result<Vec<Option<crate::ObjectRecord>>,u8>+Copy,
            Decode:FnOnce(&Vec<u8>)->Result<R,u8>,
        requires vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),
            vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
            forall|id:crate::ObjectId| #[trigger] graph_read.requires((owner,id)),
            forall|id:crate::ObjectId,r:std::sync::Arc<crate::ObjectRecord>|
                #[trigger] graph_read.ensures((owner,id),Ok(r)) ==> (storage@)(*owner,id,*r),
            forall|q:Q,p:&u64,id:crate::ObjectId| #[trigger] point.1.requires((q,p,id)),
            forall|q:Q,p:&u64,id:crate::ObjectId| #[trigger] point.2.requires((q,p,id)),
            forall|q:Q,s:Q,p:&u64,id:crate::ObjectId,r:std::sync::Arc<crate::ObjectRecord>|
                #[trigger] point.1.ensures((q,p,id),Ok((s,Some(r)))) ==> (storage@)(*p,id,*r),
            forall|q:Q,s:Q,p:&u64,id:crate::ObjectId,r:std::sync::Arc<crate::ObjectRecord>|
                #[trigger] point.2.ensures((q,p,id),Ok((s,crate::read_admission::Attempt::Found(r))))
                    ==> (storage@)(*p,id,*r),
            forall|key:&[u8]| #[trigger] check.requires((key,)),
            forall|tree:Option<crate::ObjectId>| #[trigger] measure.requires((owner,tree)),
            start.requires((owner,)),
            forall|s:S,t:Option<crate::ObjectId>,key:&Vec<u8>| #[trigger] values.0.requires((s,t,key)),
            forall|s:S,v:&Slot| #[trigger] values.1.requires((s,v)),
            forall|id:crate::ObjectId,e:crate::delta_totals::ApplyError<u8>| #[trigger] translate.requires((id,e)),
            forall|s:T,id:crate::ObjectId| #[trigger] load_page.requires((s,id)),
            forall|id:crate::ObjectId| #[trigger] load.requires((id,)),
            forall|ids:Vec<crate::ObjectId>| #[trigger] read.requires((ids,)),
            forall|ids:Vec<crate::ObjectId>,rows:Vec<Option<crate::ObjectRecord>>,i:int|
                #[trigger] read.ensures((ids,),Ok(rows)) && 0 <= i < ids.len() && i < rows.len()
                && (#[trigger] rows@[i]).is_some() ==> rows@[i].unwrap().same_contents(&(source@)(ids@[i])),
            forall|bytes:Vec<u8>| #[trigger] decode.requires((&bytes,)),
        ensures (recovered != Some(requested) ==> out == Err(errors.0)),
            out matches Ok(Some(_)) ==> exists|g:crate::header_graph::Graph,projection:CapturedProjection|
                #[trigger] audit_record_chain(owner,requested,graph_read,delta_version,check,g,projection,storage@),

    {
        let delta = |p:&u64,id:crate::ObjectId| -> (out:Result<crate::delta_chain::Head,u8>)
            ensures out matches Ok(head) ==> admitted_projection_record(p,id,delta_version,check,head,storage@),
        {
            read_replayed_projection_record(p,id,point.0,point.1,point.2,delta_version,check,storage)
        };
        let resolve = |_p:&u64,id:crate::ObjectId| -> (out:Result<CapturedProjection,u8>)
            ensures out matches Ok(projection) ==>
                crate::projection_recovery::recovered(owner,id,delta,measure,(projection,())),
        { replay_audit_projection(owner,id,delta,measure,start,values,translate) };
        let empty = || -> (out:CapturedProjection)
            ensures out.overlay.is_empty_snapshot(), out.tree.is_none(),
        {
            CapturedProjection { head:None, tree:None, overlay:crate::overlay::OverlayMap::empty(),
                depth:0,delta_bytes:0,totals:crate::checkpoint_totals::NodeTotals {entries:0,logical_bytes:0,quota_bytes:0},
                boundary:None }
        };
        let out = decode_audit_root_graph(namespace,key,owner,requested,recovered,graph_version,graph_read,resolve,
            empty,state,load_page,versions,maximum,load,read,decode,errors,source);
        proof {
            if let Ok(Some(_)) = &out {
                let (g,p) = choose|g:crate::header_graph::Graph,p:CapturedProjection|
                    #[trigger] audit_graph_selected(owner,requested,graph_read,resolve,empty,g,p);
                if empty.ensures((),p) {
                    assert(p.overlay.is_empty_snapshot() && p.tree.is_none());
                }
                assert forall|id:crate::ObjectId| #[trigger] resolve.ensures((owner,id),Ok(p))
                    implies crate::projection_recovery::recovered(owner,id,delta,measure,(p,())) by {}
                assert(audit_projection_replayed(owner,requested,graph_read,delta,measure,g,p));
                let ghost selected = selected_component(g);
                if let Some(id) = selected {
                    assert(crate::projection_recovery::recovered(owner,id,delta,measure,(p,())));
                    reveal(crate::projection_recovery::recovered);
                    let (chain,end,m) = choose|chain:crate::delta_chain::Chain,end:Option<crate::ObjectId>,
                        m:crate::projection_recovery::Measured<(),()>|
                        #[trigger] crate::delta_chain::complete(owner,id,chain,end,delta)
                        && #[trigger] measure.ensures((owner,chain.tree),Ok(m))
                        && p.head == Some(id) && p.tree == chain.tree && p.overlay.ordered_snapshot()
                        && (forall|key:Seq<u8>| #[trigger] p.overlay.presence(key) ==
                            crate::projection_recovery::after_chain(chain.newest_first@,chain.newest_first.len() as nat,key));
                    let steps = chain.newest_first@;
                    if steps.len() != 0 {
                        crate::delta_chain::at(owner,id,steps,end,delta,0);
                    } else {
                        crate::delta_chain::empty_end(owner,id,steps,end,delta);
                    }
                    assert forall|i:int| 0 <= i < steps.len() implies
                        #[trigger] admitted_projection_record(owner,steps[i].object,delta_version,check,
                            step_head(steps,end,i),storage@) by {
                        crate::delta_chain::at(owner,id,steps,end,delta,i);
                    }
                    if let Some(checkpoint) = end {
                        assert(admitted_projection_record(owner,checkpoint,delta_version,check,
                            crate::delta_chain::Head::Checkpoint {tree:chain.tree,totals:chain.totals},storage@));
                    }
                    assert(exists|c:crate::delta_chain::Chain,last:Option<crate::ObjectId>|
                        #[trigger] admitted_chain(owner,id,delta_version,check,c,last,p,storage@)) by {
                        assert(admitted_chain(owner,id,delta_version,check,chain,end,p,storage@));
                    }
                }

                assert(audit_record_chain(owner,requested,graph_read,delta_version,check,g,p,storage@));
                assert(exists|captured:crate::header_graph::Graph,projection:CapturedProjection|
                    #[trigger] audit_record_chain(owner,requested,graph_read,delta_version,check,captured,projection,storage@));
            }
        }
        out
    }

    }
}
