//! Compose the manifest decision and exact dispatch for every identity operation.
use crate::manifest_identity::{IdentityDispatch, IdentityEffect, IdentityOperation};
use vstd::prelude::*;

verus! {

fn selected_identity_effect<G>(
    store: u64, effect: IdentityEffect, guards: G, grants: &[String], denied: u8,
) -> (out: Result<(u64, IdentityEffect, G), u8>)
    ensures out == if exists|i: int| 0 <= i < grants.len()
        && effect.operation_spec().accepts(grants[i]@) {
        Ok((store, effect, guards))
    } else {
        Err(denied)
    },
{
    let request = IdentityDispatch::new(store, effect, guards);
    let operation = request.operation();
    let permission = if operation.permitted_by(grants) { Ok(()) } else { Err(denied) };
    request.after_check(permission,
        |selected: u64, admitted: IdentityEffect, held: G| -> (work: (u64, IdentityEffect, G))
            ensures work == (selected, admitted, held),
        { (selected, admitted, held) })
}

fn denied_link_does_not_dispatch<G>(
    store: u64, platform: String, platform_user: String, user: [u8; 16],
    method: String, guards: G, grants: &[String], denied: u8,
) -> (out: Result<(u64, IdentityEffect, G), u8>)
    requires forall|i: int| 0 <= i < grants.len()
        ==> !IdentityOperation::Link.accepts(grants[i]@),
    ensures out == Err(denied),
{
    selected_identity_effect(store, IdentityEffect::Link {
        platform, platform_user_id: platform_user, user_id: user, method,
    }, guards, grants, denied)
}

fn new_named_user_rows(user: u128, name: u64) -> (out: (u128, (u128, u64)))
    ensures out == (user, (user, name)),
{
    crate::identity_create_commit::named_rows(
        &user, name,
        |id: &u128| -> (row: Result<u128,()>) ensures row == Ok(*id), { Ok(*id) },
        |id: &u128, key: u64| -> (index: Result<(u128, u64),()>)
            ensures index == Ok((*id, key)), { Ok((*id, key)) },
        |row: u128, index: (u128,u64)| -> (batch: Result<(u128,(u128,u64)),()>)
            ensures batch == Ok((row,index)), { Ok((row,index)) },
    ).unwrap()
}

/// When constructing the user row fails, reporting the error requires no index or commit.
fn rejected_named_user_row(user:u128,name:u64,error:u8) -> (out:Result<(),u8>)
    ensures out==Err(error),
{
    crate::identity_create_commit::named_rows(
        &user,name,
        |_:&u128| -> (row:Result<u128,u8>) ensures row==Err(error), {Err(error)},
        |_:&u128,_:u64| -> (index:Result<u64,u8>) requires false, {unreached()},
        |_:u128,_:u64| -> (result:Result<(),u8>) requires false, {unreached()},
    )
}

/// A named user's acknowledgement preserves the batch result, including a rejected write.
fn named_user_acknowledgement(result:Result<bool,u8>,rejected:u8) -> (out:Result<(),u8>)
    ensures out==match result {Ok(true)=>Ok(()),Ok(false)=>Err(rejected),Err(e)=>Err(e)},
{
    crate::identity_create_commit::acknowledge(result,
        || -> (error:u8) ensures error==rejected, {rejected})
}

/// A successful user row with a failed index still cannot submit a batch.
fn rejected_named_index_row(user:u128,name:u64,error:u8) -> (out:Result<(),u8>)
    ensures out==Err(error),
{
    crate::identity_create_commit::named_rows(
        &user,name,
        |id:&u128| -> (row:Result<u128,u8>) ensures row==Ok(*id), {Ok(*id)},
        |_:&u128,_:u64| -> (index:Result<u64,u8>) ensures index==Err(error), {Err(error)},
        |_:u128,_:u64| -> (result:Result<(),u8>) requires false, {unreached()},
    )
}

fn selected_identity_record(expected: u128, decoded: (u128,u64), mismatch: u8)
    -> (out: Result<(u128,u64),u8>)
    ensures out == if decoded.0 == expected { Ok(decoded) } else { Err(mismatch) },
{
    crate::identity_record_binding::bind_row(decoded, &expected, mismatch,
        |row: &(u128,u64)| -> (id: u128) ensures id == row.0, { row.0 },
        |expected: &u128, observed: &u128| -> (same: bool)
            ensures same == (*expected == *observed), { *expected == *observed })
}

fn unlink_at_same_address_selects_same_link(
    link_platform: &str, link_user: &str, unlink_platform: &str, unlink_user: &str,
) -> (same: bool)
    requires
        forall|i: int| 0 <= i < link_platform@.len() ==> link_platform@[i] != '/',
        forall|i: int| 0 <= i < unlink_platform@.len() ==> unlink_platform@[i] != '/',
    ensures same == (link_platform@ == unlink_platform@ && link_user@ == unlink_user@),
{
    use crate::identity_record_binding::{link_key, same_address_identifies_same_link};
    let inserted = link_key(link_platform, link_user);
    let removed = link_key(unlink_platform, unlink_user);
    let same = inserted.as_str() == removed.as_str();
    if same {
        proof {
            same_address_identifies_same_link(
                link_platform@, link_user@, unlink_platform@, unlink_user@,
            );
        }
    }
    same
}

fn reverse_link_matches_queried_user(
    expected_key: u64, row: (u64, [u8; 16], u64), requested_user: [u8; 16], mismatch: u8,
) -> (out: Result<Option<(u64, [u8; 16], u64)>, u8>)
    ensures out == if row.0 != expected_key {
        Err(mismatch)
    } else if row.1@ == requested_user@ {
        Ok(Some(row))
    } else {
        Ok(None)
    },
{
    use crate::identity_record_binding::{bind_row, select_link_for_user};
    let bound = bind_row(row, &expected_key, mismatch,
        |row: &(u64, [u8; 16], u64)| -> (key: u64) ensures key == row.0, { row.0 },
        |expected: &u64, observed: &u64| -> (same: bool)
            ensures same == (*expected == *observed), { *expected == *observed });
    select_link_for_user(bound, requested_user,
        |row: &(u64, [u8; 16], u64)| -> (id: [u8; 16]) ensures id == row.1, { row.1 })
}

fn direct_resolution_selects_linked_user(
    key: u64, link: Option<(u64, [u8; 16])>, mismatch: u8,
) -> (out: Result<Option<[u8; 16]>, u8>)
    ensures out == match link {
        None => Ok(None),
        Some((address, id)) => if address == key { Ok(Some(id)) } else { Err(mismatch) },
    },
{
    use crate::identity_record_binding::{bind_row, resolve_link};
    let bound = match link {
        None => Ok(None),
        Some(row) => {
            let matched = bind_row(row, &key, mismatch,
                |row: &(u64, [u8; 16])| -> (address: u64) ensures address == row.0, { row.0 },
                |expected: &u64, observed: &u64| -> (same: bool)
                    ensures same == (*expected == *observed), { *expected == *observed });
            match matched {
                Err(error) => Err(error),
                Ok(row) => Ok(Some(row)),
            }
        },
    };
    resolve_link(bound,
        |row: &(u64, [u8; 16])| -> (id: [u8; 16]) ensures id == row.1, { row.1 },
        |id: [u8; 16]| -> (target: [u8; 16]) ensures target == id, { id })
}

fn snapshot_link_selects_only_the_matching_decoded_target(
    address: u8, link: &[u8],
) -> (out: Result<u8, u8>)
    ensures out == if link.len() != 2 { Err(1) }
        else if link@[0] != address { Err(2) }
        else { Ok(link@[1]) },
{
    crate::identity_record_binding::decode_link(
        &address, link,
        |value: &[u8]| -> (row: Result<(u8, u8), u8>)
            ensures row == if value.len() == 2 { Ok((value@[0], value@[1])) } else { Err(1) },
        { if value.len() == 2 { Ok((value[0], value[1])) } else { Err(1) } },
        |address: &u8, row: (u8, u8)| -> (bound: Result<(u8, u8), u8>)
            ensures bound == if *address == row.0 { Ok(row) } else { Err(2) },
        { if *address == row.0 { Ok(row) } else { Err(2) } },
        |row: &(u8, u8)| -> (id: u8) ensures id == row.1, { row.1 },
        |id: u8| -> (key: u8) ensures key == id, { id },
    )
}

/// With the decoded address checked, the dependent lookup can only select its target.
fn snapshot_link_key_binds_target(
    expected:&str,value:&[u8],platform:&str,name:&str,user:[u8;16],
) -> (out:Result<[u8;16],u8>)
    ensures out == if expected@ == crate::identity_record_binding::link_address(platform@,name@) {
        Ok(user)
    } else { Err(2u8) },
{
    use crate::identity_record_binding::{bind_link_key,decode_link,link_address,link_key};
    decode_link(
        expected,value,
        |_:&[u8]| -> (out:Result<[u8;16],u8>) ensures out == Ok(user), { Ok(user) },
        |address:&str,row:[u8;16]| -> (out:Result<[u8;16],u8>)
            ensures out == if address@ == link_address(platform@,name@) { Ok(row) } else { Err(2u8) },
        {
            bind_link_key(row,address,2u8,
                |_:&[u8;16]| -> (out:String) ensures out@ == link_address(platform@,name@),
                { link_key(platform,name) })
        },
        |row:&[u8;16]| -> (out:[u8;16]) ensures out == *row, { *row },
        |id:[u8;16]| -> (out:[u8;16]) ensures out == id, { id },
    )
}

/// The key encoder round-trips through the snapshot address check.
fn identity_user_key_roundtrip(id: [u8;16], namespace: &[u8])
    -> (out:Result<[u8;16],crate::identity_snapshot_address::AddressError>)
    ensures out == Ok(id),
{
    use crate::identity_snapshot_address::{encode_user_key, user_id};
    let key = encode_user_key(&id);
    user_id(namespace,namespace,&key)
}

/// The dependent snapshot key spells the user UUID of the checked link.
fn dependent_snapshot_user_key(
    expected:&str,value:&[u8],platform:&str,name:&str,user:[u8;16],
) -> (out:Result<Vec<u8>,u8>)
    ensures out matches Ok(key) ==> expected@ == crate::identity_record_binding::link_address(platform@,name@) &&
        crate::identity_snapshot_address::spells_user_key(user@,key@),
{
    use crate::identity_record_binding::{bind_link_key,link_address,link_key};
    crate::identity_snapshot_address::resolve_user_key(
        expected,value,
        |_:&[u8]| -> (out:Result<[u8;16],u8>) ensures out == Ok(user), { Ok(user) },
        |address:&str,row:[u8;16]| -> (out:Result<[u8;16],u8>)
            ensures out == if address@ == link_address(platform@,name@) { Ok(row) } else { Err(2u8) },
        {
            bind_link_key(row,address,2u8,
                |_:&[u8;16]| -> (out:String) ensures out@ == link_address(platform@,name@),
                { link_key(platform,name) })
        },
        |row:&[u8;16]| -> (out:[u8;16]) ensures out == *row, { *row },
    )
}

/// A successful related reply must have the exact key supplied by the selector.
fn identity_related_reply_key<R>(selected:Option<&[u8]>,observed:&[u8],row:R) -> (out:Result<R,u8>)
    ensures
        selected.is_none() ==> out == Err(1u8),
        selected matches Some(key) && key@ != observed@ ==> out == Err(1u8),
        selected matches Some(key) && key@ == observed@ ==> out == Ok(row),
{
    crate::identity_snapshot_address::require_selected_key(selected,observed,row,1u8)
}

/// A failed or missing native snapshot cannot request a compatibility lookup.
fn identity_reply_only_unsupported_can_fall_back(
    reply:Result<crate::kv_entry::KvRelatedRead,u8>,
) -> (out:Result<crate::identity_snapshot_address::RelatedIdentity<()>,u8>)
    ensures match reply {
        Err(error) => out == Err(error),
        Ok(crate::kv_entry::KvRelatedRead::Unsupported) =>
            out == Ok(crate::identity_snapshot_address::RelatedIdentity::Compatibility),
        Ok(crate::kv_entry::KvRelatedRead::Missing) =>
            out == Ok(crate::identity_snapshot_address::RelatedIdentity::Snapshot(None)),
        Ok(crate::kv_entry::KvRelatedRead::Found(_)) => out == Err(9u8),
    },
{
    crate::identity_snapshot_address::finish_related(
        reply,None,
        || -> (out:u8) ensures out == 9u8, { 9u8 },
        |_:&crate::kv_entry::KvEntry,_:&[u8]| -> (out:Result<(),u8>) ensures out == Ok(()), { Ok(()) },
    )
}

/// The related user must be decoded from the original returned row bytes.
fn identity_related_user_keeps_reply_bytes(
    entry:crate::kv_entry::KvEntry,selected:&[u8],namespace:&[u8],id:[u8;16],
) -> (out:Result<crate::identity_snapshot_address::RelatedIdentity<([u8;16],Vec<u8>)>,u8>)
    ensures out matches Ok(crate::identity_snapshot_address::RelatedIdentity::Snapshot(Some((user,bytes))))
        ==> user == id && bytes@ == entry.value@,
{
    crate::identity_snapshot_address::finish_related_user(
        Ok(crate::kv_entry::KvRelatedRead::Found(entry)),Some(selected),namespace,
        || 1u8,|_| 2u8,
        |value:&Vec<u8>| -> (out:Result<([u8;16],Vec<u8>),u8>)
            ensures out matches Ok((user,bytes)) && user == id && bytes@ == value@,
        {
            let mut bytes = Vec::new();
            assert(bytes@ =~= Seq::<u8>::empty());
            bytes.extend_from_slice(value.as_slice());
            assert(bytes@ =~= value@);
            Ok((id,bytes))
        },
        |_| 3u8,
        |row:&([u8;16],Vec<u8>)| -> (out:[u8;16]) ensures out == row.0, { row.0 },
    )
}

/// Project the user from the admitted record without changing absence or fallback.
fn related_user_projection(
    snapshot:crate::identity_snapshot_address::RelatedIdentity<([u8;16],Option<String>)>,
) -> (out:crate::identity_snapshot_address::RelatedIdentity<[u8;16]>)
    ensures out == match snapshot {
        crate::identity_snapshot_address::RelatedIdentity::Compatibility =>
            crate::identity_snapshot_address::RelatedIdentity::Compatibility,
        crate::identity_snapshot_address::RelatedIdentity::Snapshot(None) =>
            crate::identity_snapshot_address::RelatedIdentity::Snapshot(None),
        crate::identity_snapshot_address::RelatedIdentity::Snapshot(Some(row)) =>
            crate::identity_snapshot_address::RelatedIdentity::Snapshot(Some(row.0)),
    },
{
    snapshot.project(|row:([u8;16],Option<String>)| -> (id:[u8;16]) ensures id == row.0, { row.0 })
}

fn snapshot_capture_uses_the_requested_owner(
    owner: u64, sampled: Result<Option<u64>, u8>,
) -> (out: Result<(u64, Option<(u64, u64)>), u8>)
    ensures out == match sampled {
        Err(error) => Err(error),
        Ok(None) => Ok((owner, None)),
        Ok(Some(root)) => Ok((owner, Some((root, owner)))),
    },
{
    crate::root_capture::read(
        owner,
        |owner: &u64| -> (memo: u64) ensures memo == *owner, { *owner },
        |subject: &u64| -> (observed: Result<Option<u64>, u8>)
            ensures observed == if *subject == owner { sampled } else { Err(255) },
        { if *subject == owner { sampled } else { Err(255) } },
        |owner: u64| -> (header: (u64, Option<(u64, u64)>))
            ensures header == (owner, None), { (owner, None) },
        |owner: u64, root: u64, memo: u64| -> (decoded: Result<(u64, Option<(u64, u64)>), u8>)
            ensures decoded == Ok((owner, Some((root, memo)))), { Ok((owner, Some((root, memo)))) },
    )
}

fn recovered_arena_read_rejects_the_previous_generation(
    file: u64, previous: u64, object: crate::ObjectId, location: crate::ArenaLocation,
) -> (out: Result<Option<u64>, u8>)
    ensures out == Ok(None),
{
    let reader = crate::read_admission::Reader::recovered(file, previous);
    reader.read(previous, object, location, |file: &u64, _, _| Ok(*file))
}

fn recovered_identity_activation_installs_the_exact_state(
    recovered: Result<(u64, u64), u8>,
) -> (out: Result<(u64, u64), u8>)
    ensures out == recovered,
{
    crate::recovery_barrier::install_before_ready(
        recovered,
        |state: (u64, u64)| -> (installed: (u64, u64)) ensures installed == state, { state },
        |_: &(u64, u64)| (),
    )
}

fn recovered_identity_root_uses_the_published_map(
    recovered: Result<&std::collections::BTreeMap<u64, u64>, u8>, owner: u64,
    publication: Result<(), u8>,
) -> (out: Result<Option<u64>, u8>)
    requires recovered matches Ok(map) ==> vstd::std_specs::btree::btree_map_inv(map),
    ensures out == match recovered {
        Err(error) => Err(error),
        Ok(map) => match publication { Ok(()) => Ok(map@.get(owner)), Err(error) => Err(error) },
    },
{
    use std::collections::BTreeMap;
    let acquired = crate::recovery_barrier::publish_recovered(recovered,
        |_: &&BTreeMap<u64, u64>| -> (out: Result<(), u8>) ensures out == publication, { publication });
    assert(acquired == match recovered {
        Err(error) => Err(error),
        Ok(map) => match publication { Ok(()) => Ok(map), Err(error) => Err(error) },
    });
    let sampled = identity_snapshot_samples_only_an_admitted_root(owner, acquired);
    match sampled {
        Ok((_, root)) => Ok(root),
        Err(error) => Err(error),
    }
}

fn identity_snapshot_requires_live_durable_media(
    owner: u64, closed: bool, recovery_requested: bool, poisoned: bool, has_files: bool,
    roots: &std::collections::BTreeMap<u64, u64>,
) -> (out: Result<Option<u64>, u8>)
    requires vstd::std_specs::btree::btree_map_inv(roots),
    ensures out == if closed { Err(1) }
        else if recovery_requested || poisoned { Err(2) }
        else if !has_files { Err(1) }
        else { Ok(roots@.get(owner)) },
{
    use crate::root_transition::{GuardState, guard_state, read_guarded, require_live_media};
    use std::collections::BTreeMap;
    let state = guard_state(closed, recovery_requested, poisoned);
    if matches!(state, GuardState::Closed) { return Err(1); }
    if matches!(state, GuardState::Recover) { return Err(2); }
    if let Err(error) = require_live_media(poisoned, has_files, 2u8, 1u8) {
        return Err(error);
    }
    let acquired = Ok(roots);
    read_guarded(&owner, acquired,
        |map: &BTreeMap<u64, u64>, subject: &u64| -> (root: Option<u64>)
            requires vstd::std_specs::btree::btree_map_inv(map),
            ensures root == map@.get(*subject),
        { crate::root_transition::published(map, subject) })
}

fn identity_snapshot_samples_only_an_admitted_root(
    owner: u64,
    acquired: Result<&std::collections::BTreeMap<u64, u64>, u8>,
) -> (out: Result<(u64, Option<u64>), u8>)
    requires acquired matches Ok(roots) ==> vstd::std_specs::btree::btree_map_inv(roots),
    ensures out == match acquired {
        Err(error) => Err(error),
        Ok(roots) => Ok((owner, roots@.get(owner))),
    },
{
    use std::collections::BTreeMap;
    crate::root_capture::read(
        owner,
        |_| (),
        |owner: &u64| -> (sample: Result<Option<u64>, u8>)
            ensures sample == match acquired {
                Err(error) => Err(error),
                Ok(roots) => Ok(roots@.get(*owner)),
            },
        {
            crate::root_transition::read_guarded(owner, acquired,
                |roots: &BTreeMap<u64, u64>, subject: &u64| -> (root: Option<u64>)
                    requires vstd::std_specs::btree::btree_map_inv(roots),
                    ensures root == roots@.get(*subject),
                { crate::root_transition::published(roots, subject) })
        },
        |owner: u64| -> (header: (u64, Option<u64>)) ensures header == (owner, None), { (owner, None) },
        |owner: u64, root: u64, _: ()| -> (decoded: Result<(u64, Option<u64>), u8>)
            ensures decoded == Ok((owner, Some(root))), { Ok((owner, Some(root))) },
    )
}

type IdentityReadHeader = (u64, Option<(u64, u64)>);
type IdentityReadRow = (IdentityReadHeader, u64);

fn related_identity_read_uses_the_captured_header(
    owner: u64, sampled: Result<Option<u64>, u8>, key: u64,
) -> (out: Result<Option<(u64, ((u64, Option<(u64, u64)>), u64))>, u8>)
    ensures out == match sampled {
        Err(error) => Err(error),
        Ok(None) => Ok(Some((key, ((owner, None), key)))),
        Ok(Some(root)) => Ok(Some((key, ((owner, Some((root, owner))), key)))),
    },
{
    crate::root_capture::with_header(
        owner,
        |subject: u64| -> (captured: Result<IdentityReadHeader, u8>)
            ensures captured == match sampled {
                Err(error) => Err(error),
                Ok(None) => Ok((subject, None)),
                Ok(Some(root)) => Ok((subject, Some((root, subject)))),
            },
        { snapshot_capture_uses_the_requested_owner(subject, sampled) },
        |header: &IdentityReadHeader| -> (answer: Result<Option<(u64, IdentityReadRow)>, u8>)
            ensures answer == Ok(Some((key, (*header, key)))),
        {
            crate::root_capture::with_context(
                header,
                |captured: &IdentityReadHeader| -> (context: u64)
                    ensures context == captured.0,
                { captured.0 },
                |context: u64, captured: &IdentityReadHeader|
                    -> (answer: Result<Option<(u64, IdentityReadRow)>, u8>)
                    ensures answer == Ok(Some((key, ((context, captured.1), key)))),
                {
                    crate::related_selection::read_pair(
                        context, captured, key,
                        |context: u64, header: &IdentityReadHeader, key: u64|
                            -> (loaded: Result<(u64, Option<IdentityReadRow>), u8>)
                            ensures loaded == Ok((context, Some((*header, key)))),
                        { Ok((context, Some((*header, key)))) },
                        |row: IdentityReadRow| -> (selected: Result<u64, u8>)
                            ensures selected == Ok(row.1), { Ok(row.1) },
                        |owner: u64, header: &IdentityReadHeader, key: &u64|
                            -> (value: Result<Option<IdentityReadRow>, u8>)
                            ensures value == Ok(Some(((owner, header.1), *key))),
                        { Ok(Some(((owner, header.1), *key))) },
                    )
                },
            )
        },
    )
}

fn related_identity_read_keeps_the_sampled_root(
    root: &u64, key: u64,
) -> (out: Result<Option<(u64, (u64, u64))>, u8>)
    ensures out.is_ok() ==> out == Ok(Some((key, (*root, key)))),
{
    crate::related_selection::read_pair(
        (), root, key,
        |_: (), root: &u64, key: u64| -> (loaded: Result<((), Option<(u64, u64)>), u8>)
            ensures loaded == Ok(((), Some((*root, key)))), { Ok(((), Some((*root, key)))) },
        |row: (u64, u64)| -> (key: Result<u64, u8>)
            ensures key == Ok(row.1), { Ok(row.1) },
        |_: (), root: &u64, key: &u64| -> (value: Result<Option<(u64, u64)>, u8>)
            ensures value == Ok(Some((*root, *key))), { Ok(Some((*root, *key))) },
    )
}

fn checkpoint_content_release_requires_complete_extent<T>(
    expected: usize, written: usize, result: T,
) -> (out: Result<T, u8>)
    ensures out == if expected == written { Ok(result) } else { Err(1) },
{
    crate::file_wire::complete_range(expected, written, result,
        || -> (error: u8) ensures error == 1, { 1 })
}

fn persisted_wrapper_dispatch_preserves_file_and_length(
    record: &crate::ObjectRecord, length: u64, maximum: u32,
) -> (out: Result<(crate::ObjectId,u64),u8>)
    ensures out == match crate::spill_record::file_target(record,length,maximum) {
        Ok(file) => Ok((file,length)),
        Err(crate::spill_record::Error::Wrapper) => Err(1),
        Err(crate::spill_record::Error::Reference) => Err(2),
    },
{
    use crate::spill_record::{with_file, Error};
    with_file(record,length,maximum,
        |file: crate::ObjectId, declared: u64| -> (out: Result<(crate::ObjectId,u64),u8>)
            ensures out == Ok((file,declared)),
        { Ok((file,declared)) },
        |reason: Error| -> (e:u8)
            ensures e == match reason { Error::Wrapper => 1u8, Error::Reference => 2u8 },
        { match reason { Error::Wrapper => 1, Error::Reference => 2 } },
    )
}

fn chunked_value_opens_the_wrapper_file(
    file: crate::ObjectId, declared: u64, actual: u64, others: crate::ObjectId,
) -> (out: Result<(crate::ObjectId, u64),u8>)
    ensures out == if actual == declared { Ok((file,actual)) } else { Err(1) },
{
    crate::related_selection::open_value(file, declared,
        |requested: crate::ObjectId| -> (out: Result<(crate::ObjectId, u64),u8>)
            ensures out == if requested == file { Ok((file,actual)) } else { Ok((others,actual)) },
        { if requested.same(&file) { Ok((file,actual)) } else { Ok((others,actual)) } },
        |opened: &(crate::ObjectId,u64)| -> (m:(crate::ObjectId,u64,bool))
            ensures m == (opened.0,opened.1,true), { (opened.0,opened.1,true) },
        || -> (e:u8) ensures e == 1, { 1 },
    )
}

fn opened_content_must_match_wrapper_before_it_can_be_read(
    opened: (crate::ObjectId, u64, bool), file: crate::ObjectId, declared: u64,
) -> (out: Option<(crate::ObjectId, u64, bool)>)
    ensures out == if opened.0 == file && opened.1 == declared && opened.2 { Some(opened) } else { None },
{
    crate::related_selection::validate_opened(opened, file, declared,
        |descriptor: &(crate::ObjectId, u64, bool)| -> (metadata: (crate::ObjectId, u64, bool))
            ensures metadata == *descriptor, { *descriptor },
    )
}

fn certified_read_uses_only_the_admitted_descriptor<R>(
    opened:(crate::ObjectId,u64),member:crate::ObjectId,reconstruct:R,
    contents:Ghost<spec_fn(crate::ObjectId)->Seq<u8>>,
) -> (out:Result<Vec<u8>,u8>)
    where R:FnOnce((crate::ObjectId,u64),u64,u64)->Result<Vec<u8>,u8>,
    requires reconstruct.requires((opened,0u64,opened.1)),
        forall|bytes:Vec<u8>| #[trigger] reconstruct.ensures((opened,0u64,opened.1),Ok(bytes))
            ==> bytes@ == (contents@)(opened.0) && bytes.len() == opened.1,
    ensures opened.0 != member ==> out == Err(1),
        out matches Ok(bytes) ==> opened.0 == member
            && reconstruct.ensures((opened,0u64,opened.1),Ok(bytes))
            && bytes@ == (contents@)(member) && bytes.len() == opened.1,
{
    crate::file_wire::read_member(opened,member,
        |descriptor:&(crate::ObjectId,u64)| -> (file:crate::ObjectId)
            ensures file == descriptor.0, { descriptor.0 },
        |admitted:(crate::ObjectId,u64)| -> (out:Result<Vec<u8>,u8>)
            requires admitted == opened,
            ensures reconstruct.ensures((opened,0u64,opened.1),out),
        {
            crate::file_wire::read_full(admitted,
                |descriptor:&(crate::ObjectId,u64)| -> (length:u64)
                    ensures length == descriptor.1, { descriptor.1 },
                reconstruct,
            )
        },
        || -> (error:u8) ensures error == 1, { 1 },
    )
}

fn checkpoint_membership_releases_only_the_opened_descriptor(
    opened: (crate::ObjectId, u64), member: crate::ObjectId,
) -> (out: Option<(crate::ObjectId, u64)>)
    ensures out == if opened.0 == member { Some(opened) } else { None },
{
    crate::file_wire::admit_membership(opened, member,
        |opened: &(crate::ObjectId, u64)| -> (file: crate::ObjectId)
            ensures file == opened.0, { opened.0 })
}

fn snapshot_opened_value_requires_the_spill_record_file(
    file: crate::ObjectId, opened: crate::ObjectId, length: u64,
) -> (out: bool)
    ensures out == (file == opened),
{
    crate::related_selection::opened_value_matches(file, opened, length, length, true)
}

fn foreign_owner_cannot_use_a_matching_checkpoint_certificate(
    observed: u64, owner: u64, tree: crate::ObjectId,
) -> (out: bool)
    ensures out == (observed == owner),
{
    crate::related_selection::admits_certified_slot(observed == owner, Some(tree), Some(tree))
}

fn snapshot_uses_only_a_matching_checkpoint_certificate(
    tree: Option<crate::ObjectId>, boundary: Option<(Option<crate::ObjectId>, u64)>,
) -> (out: Option<(Option<crate::ObjectId>, u64)>)
    ensures out == match boundary {
        Some(certificate) if certificate.0 == tree => Some(certificate),
        _ => None,
    },
{
    crate::related_selection::checkpoint_certificate(tree, boundary,
        |certificate: &(Option<crate::ObjectId>, u64)| -> (root: Option<crate::ObjectId>)
            ensures root == certificate.0, { certificate.0 })
}

fn certificate_use_is_bound_to_owner_root_and_slot(
    slot: &[u8; 2], owner_matches: bool, tree: Option<crate::ObjectId>,
    sealed: Option<crate::ObjectId>,
) -> (out: (bool, [u8; 2]))
    ensures out.0 == (owner_matches && tree.is_some() && tree == sealed), out.1 == *slot,
{
    crate::related_selection::read_slot(slot, (), owner_matches, tree, sealed,
        |selected: &[u8; 2], _: ()| -> (read: (bool, [u8; 2]))
            ensures read == (true, *selected), { (true, *selected) },
        |selected: &[u8; 2]| -> (read: (bool, [u8; 2]))
            ensures read == (false, *selected), { (false, *selected) },
    )
}

fn checkpoint_returns_bytes_from_the_selected_slot(
    lookup: Result<Option<[u8; 2]>, u8>, resolve_succeeds: bool,
) -> (out: Result<Option<[u8; 2]>, u8>)
    ensures out == match lookup {
        Ok(Some(slot)) => if resolve_succeeds { Ok(Some(slot)) } else { Err(1) },
        Ok(None) => Ok(None),
        Err(error) => Err(error),
    },
{
    crate::related_selection::resolve_lookup(lookup,
        |selected: &[u8; 2]| -> (out: Result<[u8; 2], u8>)
            ensures out == if resolve_succeeds { Ok(*selected) } else { Err(1) },
        { if resolve_succeeds { Ok(*selected) } else { Err(1) } },
    )
}

fn checkpoint_reader_preserves_the_key_and_selected_route<'a>(
    tree: Option<crate::ObjectId>, boundary: Option<(Option<crate::ObjectId>, u64)>, key: &'a [u8],
) -> (out: (Option<u64>, &'a [u8]))
    ensures out.1@ == key@,
        out.0 == match boundary { Some(certificate) if certificate.0 == tree => Some(certificate.1), _ => None },
{
    crate::related_selection::read_checkpoint((), tree, boundary, key,
        |certificate: &(Option<crate::ObjectId>, u64)| -> (root: Option<crate::ObjectId>)
            ensures root == certificate.0, { certificate.0 },
        |_: (), _: Option<crate::ObjectId>, selected: &'a [u8], certificate: (Option<crate::ObjectId>, u64)|
            -> (out: (Option<u64>, &'a [u8]))
            ensures out.0 == Some(certificate.1) && out.1@ == selected@, { (Some(certificate.1), selected) },
        |_: (), _: Option<crate::ObjectId>, selected: &'a [u8]| -> (out: (Option<u64>, &'a [u8]))
            ensures out.0.is_none() && out.1@ == selected@, { (None, selected) },
    )
}

fn snapshot_overlay_precedes_the_durable_checkpoint(
    overlay: Option<&Option<u64>>, checkpoint: Result<Option<u64>, u8>,
) -> (out: Result<Option<u64>, u8>)
    ensures out == match overlay { Some(entry) => Ok(*entry), None => checkpoint },
{
    crate::related_selection::projected_value(overlay,
        || -> (stored: Result<Option<u64>, u8>) ensures stored == checkpoint, { checkpoint },
        |value: &u64| -> (copy: u64) ensures copy == *value, { *value })
}

fn projected_snapshot_read_binds_overlay_and_checkpoint_key(
    overlay: &crate::overlay::OverlayMap, key: &[u8], checkpoint_key: &[u8],
) -> (out: Result<Option<Vec<u8>>, u8>)
    ensures match overlay.value_at(key@) {
        None => out == if key@ == checkpoint_key@ { Ok(None) } else { Err(1) },
        Some(None) => out == Ok(None),
        Some(Some(value)) => out matches Ok(Some(bytes)) && bytes@ == value@,
    },
{
    crate::related_selection::read_projected(overlay, key,
        |selected: &[u8]| -> (result: Result<Option<Vec<u8>>, u8>)
            ensures result == if selected@ == checkpoint_key@ { Ok(None) } else { Err(1) },
        {
            match crate::encoding::bytewise_cmp(selected, checkpoint_key) {
                core::cmp::Ordering::Equal => Ok(None),
                _ => Err(1),
            }
        },
    )
}

fn related_snapshot_propagates_the_first_error(
    first: Result<Option<u64>, u8>, target: Result<u64, u8>, second: Result<Option<u64>, u8>,
) -> (out: Result<Option<(u64, u64)>, u8>)
    ensures out == match first {
        Err(error) => Err(error),
        Ok(None) => Ok(None),
        Ok(Some(_)) => match target {
            Err(error) => Err(error),
            Ok(key) => match second {
                Err(error) => Err(error),
                Ok(None) => Ok(None),
                Ok(Some(value)) => Ok(Some((key, value))),
            },
        },
    },
{
    crate::related_selection::read_pair(
        (), &(), (),
        |_: (), _: &(), _: ()| -> (loaded: Result<((), Option<u64>), u8>)
            ensures loaded == match first { Ok(row) => Ok(((), row)), Err(error) => Err(error) },
        { match first { Ok(row) => Ok(((), row)), Err(error) => Err(error) } },
        |_: u64| -> (selected: Result<u64, u8>) ensures selected == target, { target },
        |_: (), _: &(), _: &u64| -> (value: Result<Option<u64>, u8>) ensures value == second,
        { second },
    )
}

fn dependent_snapshot_address_stays_in_the_requested_namespace(
    namespace: &[u8], key: Vec<u8>,
) -> (out: (Vec<u8>, Vec<u8>))
    ensures out.0 == key, out.1@ == namespace@ + seq![0u8] + key@,
{
    crate::related_selection::address_target(namespace, key,
        |namespace: &[u8], key: &Vec<u8>| -> (address: Vec<u8>)
            ensures address@ == namespace@ + seq![0u8] + key@,
        { crate::encoding::composite(namespace, key.as_slice()) })
}

/// Compose both reads and the row publication using the same header.
fn related_entry_keeps_second_read(
    namespace:&str,first:&str,root:&u64,key:String,value:Vec<u8>,
) -> (out:Result<Option<crate::kv_entry::KvEntry>,u8>)
    ensures out matches Ok(Some(row)) ==> row.namespace@ == namespace@ && row.key == key && row.value == value,
{
    let first_address = crate::encoding::composite(namespace.as_bytes(),first.as_bytes());
    let address = crate::encoding::composite(namespace.as_bytes(),key.as_str().as_bytes());
    let other = Vec::<u8>::new();
    let empty_key = String::new();
    crate::related_selection::read_entry(
        (0u8,root,first),namespace,
        |c:u8,_:&u64,physical:Vec<u8>| -> (out:Result<(u8,Option<bool>),u8>)
            ensures out == Ok((c,Some(physical@ == first_address@))),
        {
            let matches = physical.as_slice() == first_address.as_slice();
            if matches { assert(physical@ =~= first_address@); }
            Ok((c,Some(matches)))
        },
        |matches:bool| -> (out:Result<String,u8>)
            ensures out == if matches { Ok(key) } else { Ok(empty_key) },
        { if matches { Ok(key) } else { Ok(empty_key) } },
        |_:u8,h:&u64,physical:&Vec<u8>| -> (out:Result<Option<Vec<u8>>,u8>)
            ensures out == if *h == *root && physical@ == address@ { Ok(Some(value)) }
                else { Ok(Some(other)) },
        {
            if *h == *root && physical.as_slice() == address.as_slice() {
                assert(physical@ =~= address@);
                Ok(Some(value))
            } else { Ok(Some(other)) }
        },
    )
}

/// Both missing rows and errors are final outcomes of the native composition.
fn related_entry_preserves_second_refusal(
    namespace:&str,first:&str,root:&u64,key:String,failure:Option<u8>,
) -> (out:Result<Option<crate::kv_entry::KvEntry>,u8>)
    ensures out == if let Some(error) = failure { Err(error) } else { Ok(None) },
{
    crate::related_selection::read_entry(
        (0u8,root,first),namespace,
        |c:u8,_:&u64,_:Vec<u8>| -> (out:Result<(u8,Option<()>),u8>)
            ensures out == Ok((c,Some(()))), { Ok((c,Some(()))) },
        |_:()| -> (out:Result<String,u8>) ensures out == Ok(key), { Ok(key) },
        |_:u8,_:&u64,_:&Vec<u8>| -> (out:Result<Option<Vec<u8>>,u8>)
            ensures out == if let Some(error) = failure { Err(error) } else { Ok(None) },
        { if let Some(error) = failure { Err(error) } else { Ok(None) } },
    )
}

/// The native adapter exposes the exact row, absence, or failure to identity.
fn native_related_reply_keeps_outcome(entry:Result<Option<crate::kv_entry::KvEntry>,u8>)
    -> (out:Result<crate::kv_entry::KvRelatedRead,u8>)
    ensures match entry {
        Ok(Some(row)) => out == Ok(crate::kv_entry::KvRelatedRead::Found(row)),
        Ok(None) => out == Ok(crate::kv_entry::KvRelatedRead::Missing),
        Err(error) => out == Err(error),
    },
{
    crate::kv_entry::KvRelatedRead::from_native(entry)
}

fn related_snapshot_publishes_the_exact_key_and_value(
    namespace: String, key: String, physical: Vec<u8>, value: Vec<u8>,
) -> (out: Option<crate::kv_entry::KvEntry>)
    ensures out matches Some(row) && row.namespace == namespace && row.key == key && row.value == value,
{
    crate::kv_entry::KvEntry::from_related(namespace, Some(((key, physical), value)))
}

fn resolved_reply_preserves_the_selected_user(
    user: Option<([u8; 16], Option<String>)>, missing: u8,
) -> (out: Result<([u8; 36], Option<String>), u8>)
    ensures match user {
        None => out == Err(missing),
        Some((id, name)) => out matches Ok((text, observed))
            && crate::marker_key::spells(id@, text@) && observed == name,
    },
{
    crate::manifest_identity::resolve_response(
        user, missing,
        |id: [u8; 16]| -> (text: [u8; 36])
            ensures crate::marker_key::spells(id@, text@),
        { crate::marker_key::encode(&id) },
        |text: [u8; 36], name: Option<String>| -> (reply: ([u8; 36], Option<String>))
            ensures reply == (text, name), { (text, name) },
    )
}

fn native_user_row_matches_the_canonical_key(
    id: [u8; 16], key: &[u8], decoded_user: ([u8; 16], Option<String>), mismatch: u8,
) -> (out: Result<([u8; 16], Option<String>), u8>)
    requires crate::marker_key::spells(id@, key@),
    ensures out == if decoded_user.0 == id { Ok(decoded_user) } else { Err(mismatch) },
{
    let Some(expected) = crate::marker_key::decode(key) else { return Err(mismatch); };
    crate::identity_record_binding::bind_row(decoded_user, &expected, mismatch,
        |row: &([u8; 16], Option<String>)| -> (row_id: [u8; 16]) ensures row_id == row.0, { row.0 },
        |expected: &[u8; 16], observed: &[u8; 16]| -> (same: bool)
            ensures same == (*expected == *observed),
        {
            let same = expected.as_slice() == observed.as_slice();
            if same { assert(*expected =~= *observed); }
            same
        },
    )
}

fn decoded_snapshot_user_keeps_the_selected_key_and_value(
    namespace: &[u8], observed: &[u8], key: &[u8], value: &[u8],
) -> (out: Result<([u8; 16], Vec<u8>), u8>)
    ensures out matches Ok((id, payload)) ==> payload@ == value@
        && namespace@ == observed@ && crate::identity_snapshot_address::spells_user_key(id@, key@),
{
    let result = crate::identity_snapshot_address::decode_user(
        namespace, observed, key, value, |_| 1u8,
        |bytes: &[u8]| -> (decoded: Result<Vec<u8>, u8>)
            ensures decoded matches Ok(payload) && payload@ == bytes@,
        {
            let mut payload = Vec::new();
            assert(payload@ =~= Seq::<u8>::empty());
            payload.extend_from_slice(bytes);
            assert(payload@ =~= bytes@);
            Ok(payload)
        },
        |id: [u8; 16], payload: Vec<u8>| -> (bound: Result<([u8; 16], Vec<u8>), u8>)
            ensures bound == Ok((id, payload)),
        { Ok((id, payload)) },
    );
    result
}

/// Model a decoder yielding a user record and require the actual UUID guard before returning it.
fn snapshot_user_uuid_from_selected_row(
    namespace:&[u8], observed:&[u8], key:&[u8], value:&[u8], user:[u8;16],
) -> (out:Result<([u8;16],Vec<u8>),u8>)
    ensures out matches Ok((id,payload)) ==> id == user && payload@ == value@ &&
        namespace@ == observed@ && crate::identity_snapshot_address::spells_user_key(id@,key@),
{
    crate::identity_snapshot_address::decode_bound_user(
        (namespace,observed),key,value, |_| 1u8,
        |bytes:&[u8]| -> (out:Result<([u8;16],Vec<u8>),u8>)
            ensures out matches Ok((id,payload)) && id == user && payload@ == bytes@,
        {
            let mut payload = Vec::new();
            assert(payload@ =~= Seq::<u8>::empty());
            payload.extend_from_slice(bytes);
            assert(payload@ =~= bytes@);
            Ok((user,payload))
        },
        |_| 2u8,
        |row:&([u8;16],Vec<u8>)| -> (out:[u8;16]) ensures out == row.0, { row.0 },
    )
}

/// A valid addressing and decoder failure reports exactly the decoder's error.
fn snapshot_reports_decoder_error(
    namespace:&[u8],key:&[u8],value:&[u8],id:[u8;16],failure:u8,
) -> (out:Result<(),u8>)
    requires crate::identity_snapshot_address::spells_user_key(id@,key@),
    ensures out == Err(failure),
{
    crate::identity_snapshot_address::decode_user(
        namespace,namespace,key,value, |_| 0u8,
        |_:&[u8]| -> (out:Result<(),u8>) ensures out == Err(failure), { Err(failure) },
        |_: [u8;16], _: ()| -> (out:Result<(),u8>) ensures out == Ok(()), { Ok(()) },
    )
}

fn foreign_snapshot_namespace_refuses_the_user_key(
    expected: &[u8], observed: &[u8], key: &[u8],
) -> (out: Result<[u8; 16], crate::identity_snapshot_address::AddressError>)
    requires expected@ != observed@,
    ensures out == Err(crate::identity_snapshot_address::AddressError::Namespace),
{
    crate::identity_snapshot_address::user_id(expected, observed, key)
}

// Model the decoded rows returned by the native projection. The storage
// callback and JSON decoder are separate refinement boundaries.
fn resolved_snapshot_user_is_the_linked_user(
    address: u64, link: Option<(u64, [u8; 16])>,
    user_row: Option<([u8; 16], Option<String>)>, missing: u8, mismatch: u8,
) -> (out: Result<([u8; 36], Option<String>), u8>)
    ensures match (link, user_row) {
        (Some((stored, _)), _) if stored != address => out == Err(mismatch),
        (Some((_, linked)), Some((id, name))) => {
            if linked == id {
                out matches Ok((text, shown))
                    && crate::marker_key::spells(linked@, text@) && shown == name
            } else { out == Err(mismatch) }
        },
        _ => out == Err(missing),
    },
{
    let target = direct_resolution_selects_linked_user(address, link, mismatch)?;
    let Some(target) = target else { return Err(missing); };
    let Some(row) = user_row else { return Err(missing); };
    let key = crate::marker_key::encode(&target);
    let user = native_user_row_matches_the_canonical_key(target, key.as_slice(), row, mismatch)?;
    resolved_reply_preserves_the_selected_user(Some(user), missing)
}

}
