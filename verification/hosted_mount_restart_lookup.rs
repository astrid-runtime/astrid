//! Match the recovered mount watermark to the installed System root.
use vstd::prelude::*;
use std::collections::HashMap;
use vstd::std_specs::hash::hash_map_inv;

verus! {

pub(super) fn cold_lookup_from_projected_row(
    point: Result<(Option<crate::RootState>,Option<Vec<u8>>), String>,
    installed: crate::RootState, wrong_root: String,
    retired: u128, retired_sequence: u64, namespace: u64, recovered: u64,
    admissions: &[(u64, u128, u64, bool)],
    missing_row: String, malformed_row: String, inconsistent_row: String,
    missing: String, revoke_missing: String, stale: String,
) -> (out: Result<(Result<u64, String>, Result<u64, String>), String>)
    requires
        retired_sequence <= recovered,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
        forall|i: int| 0 <= i < admissions.len() ==>
            recovered < admissions@[i].0
            && ((admissions@[i].1 & 0x3fff_ffff_ffff_ffff)
                | (((admissions@[i].1 >> 64) & 3) << 62)) == admissions@[i].0 as u128,
    ensures out == match point {
        Err(error) => Err(error),
        Ok((root, row)) => if root.is_none() && row.is_some() { Err(wrong_root) }
            else {
                match row {
                    Some(bytes) if crate::mount_watermark_codec::decoded_mount_watermark(bytes@).is_none() =>
                        Err(malformed_row),
                    _ => if root != Some(installed) { Err(wrong_root) } else {
                        crate::hosted_mount_id_history::restart_lookup_outcome(
                            crate::hosted_mount_id_history::restart_row_bytes(Ok(row)), namespace, recovered,
                            missing_row, malformed_row, inconsistent_row, missing, revoke_missing)
                    },
                }
            },
    },
{
    let decode = |row: Option<Vec<u8>>| -> (out: Result<Option<(u64,u64)>, String>)
        ensures out == match row {
            None => Ok(None),
            Some(bytes) => match crate::mount_watermark_codec::decoded_mount_watermark(bytes@) {
                Some(value) => Ok(Some(value)),
                None => Err(malformed_row),
            },
        },
    {
        crate::mount_watermark_codec::decode_mount_watermark_observation(Ok(row), malformed_row)
    };
    let (root, value) =
        crate::mount_watermark_codec::decode_rooted_observation(point, wrong_root.clone(), decode)?;
    let (_, value) = crate::mount_watermark_codec::require_recovered_root(
        Some(installed), (root, value), wrong_root,
    )?;
    let (observed_namespace, observed_sequence) = value.ok_or(missing_row)?;
    if observed_namespace != namespace || observed_sequence != recovered {
        return Err(inconsistent_row);
    }
    Ok(crate::hosted_mount_id_history::cold_mount_publications_refuse_retired_management(
        retired, retired_sequence, observed_sequence, admissions, missing, revoke_missing, stale,
    ))
}

/// Carry the recovered floor into each new reservation on the installed table.
pub(super) fn management_after_boot_reservations(
    boot: (u64, u64), retired: u128, retired_sequence: u64,
    requests: &[(&[((u64,u64),bool)],u64,bool)], missing: String, revoke_missing: String, stale: String,
) -> (out: (Result<u64, String>, Result<u64, String>))
    requires retired_sequence <= boot.1,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
    ensures out == (Err(missing), Err(revoke_missing)),
{
    let (mut live, installed) = crate::hosted_mount_id_history::install_cold_mount_table(boot);
    let mut i = 0;
    while i < requests.len()
        invariant i <= requests.len(), hash_map_inv(&live), !live@.contains_key(retired),
            installed == boot, retired_sequence <= boot.1,
            (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
        decreases requests.len() - i,
    {
        let (attempts, allocation, pending) = requests[i];
        let _ = publish_reservation_after_cold_restart(
            &mut live, retired, retired_sequence, installed, attempts, allocation, pending,
        );
        i += 1;
    }
    crate::hosted_mount_id_history::refuse_retired_management(&live,&retired,missing,revoke_missing,stale)
}

/// Publish only an ID returned by the checked retry model at the recovered floor.
fn publish_reservation_after_cold_restart(
    live: &mut HashMap<u128, u64>, retired: u128, retired_sequence: u64,
    boot: (u64, u64), attempts: &[((u64, u64), bool)], allocation: u64, pending: bool,
) -> (out: Option<u128>)
    requires hash_map_inv(old(live)), !old(live)@.contains_key(retired),
        retired_sequence <= boot.1,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)
            == retired_sequence as u128,
    ensures hash_map_inv(final(live)), !final(live)@.contains_key(retired),
        out matches Some(id) ==> id != retired && final(live)@.get(id) == Some(allocation),
        out.is_none() ==> final(live)@ == old(live)@,
{
    let Some((issued, _, next)) = crate::hosted_mount_generation::reserve_mount_above_boot_floor_after_retries(
        boot, attempts,
    ) else {
        return None;
    };
    if crate::hosted_mount_id_history::publish_after_recovering_mount_sequence(
        live, retired, retired_sequence, boot.1, next, issued, allocation, pending,
    ) {
        Some(issued)
    } else {
        None
    }
}

/// Distinguish a retryable CAS miss from an acknowledged ID that could not publish.
enum RestartReservation {
    Retry(u64),
    Unpublished,
    Published(u128),
}

/// Take the exact reserved ID through the live registry's scoped installation gate.
fn install_restart_mount<Insert,Start>(
    reserved: Result<Option<u128>,u8>, request_id: u128, requester: u64,
    candidate: (u128,u64,u64), pending: Option<&mut crate::mount_reservation::Reservation<u64>>,
    same_registry: bool, insert: Insert, start: Start,
) -> (out: Result<(),u8>)
    where Insert: FnOnce(&(u128,u64,u64)), Start: FnOnce((u128,u64,u64)),
    requires insert.requires((&candidate,)),
        insert.ensures((&candidate,),()) ==> start.requires((candidate,)),
    ensures out.is_ok() ==> reserved == Ok(Some(request_id))
            && candidate.0 == request_id && candidate.1 == requester && same_registry
            && (pending matches Some(entry) && *entry == crate::mount_reservation::Reservation::Preparing(requester))
            && insert.ensures((&candidate,),()) && start.ensures((candidate,),()),
        reserved matches Err(error) ==> out == Err(error),
        match pending {
            Some(entry) => *final(entry) == if out.is_ok() { crate::mount_reservation::Reservation::Closed } else { *entry },
            None => true,
        },
{
    let Some(id) = reserved? else { return Err(1); };
    if id != request_id || candidate.1 != requester {
        return Err(2);
    }
    let out = crate::mount_reservation::publish_scoped(
        pending,id == candidate.0,same_registry,candidate,
        |source: &u64| -> (matched: bool) ensures matched == (*source == requester),
        { *source == requester },
        insert,start,
    );
    match out {
        Ok(()) => Ok(()),
        Err(_) => Err(2),
    }
}

/// Validate the held registry writer before handing its reservation to scoped install.
fn install_restart_mount_with_writer<Insert,Start>(
    reserved: Result<Option<u128>,u8>, request_id: u128, requester: u64,
    candidate: (u128,u64,u64), pending: &mut crate::mount_reservation::Reservation<u64>,
    live_registry: u64, guard_registry: u64, request_registry: u64,
    insert: Insert, start: Start,
) -> (out: Result<(),u8>)
    where Insert: FnOnce(&(u128,u64,u64)), Start: FnOnce((u128,u64,u64)),
    requires insert.requires((&candidate,)),
        insert.ensures((&candidate,),()) ==> start.requires((candidate,)),
    ensures live_registry != guard_registry ==> out == Err(3u8),
        out.is_ok() ==> live_registry == guard_registry && guard_registry == request_registry
            && reserved == Ok(Some(request_id))
            && candidate.0 == request_id && candidate.1 == requester
            && *old(pending) == crate::mount_reservation::Reservation::Preparing(requester)
            && insert.ensures((&candidate,),()) && start.ensures((candidate,),()),
        *final(pending) == if out.is_ok() { crate::mount_reservation::Reservation::Closed } else { *old(pending) },
{
    let selected = crate::mount_reservation::bind_registry_writer(
        live_registry,guard_registry,
        |table: &u64, guard: &u64| -> (matches: bool) ensures matches == (*table == *guard),
        { *table == *guard },
        |table: u64, guard: u64| -> (bound: (u64,u64)) ensures bound == (table,guard),
        { (table,guard) },
    );
    let Some((table,_)) = selected else { return Err(3); };
    install_restart_mount(
        reserved,request_id,requester,candidate,Some(pending),table == request_registry,insert,start,
    )
}

/// Select the exact pending reservation from the table held by the owning writer.
fn install_restart_mount_from_pending_map<Insert,Start>(
    reserved: Result<Option<u128>,u8>, request_id: u128, requester: u64,
    candidate: (u128,u64,u64),
    pending: &mut std::collections::BTreeMap<u128,crate::mount_reservation::Reservation<u64>>,
    live_registry: u64, guard_registry: u64, request_registry: u64,
    insert: Insert, start: Start,
) -> (out: Result<(),u8>)
    where Insert: FnOnce(&(u128,u64,u64)), Start: FnOnce((u128,u64,u64)),
    requires vstd::std_specs::btree::btree_map_inv(old(pending)),
        vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
        insert.requires((&candidate,)),
        insert.ensures((&candidate,),()) ==> start.requires((candidate,)),
    ensures vstd::std_specs::btree::btree_map_inv(final(pending)),
        out.is_ok() == (live_registry == guard_registry && guard_registry == request_registry
            && reserved == Ok(Some(request_id)) && candidate.0 == request_id && candidate.1 == requester
            && old(pending)@.get(request_id) == Some(crate::mount_reservation::Reservation::Preparing(requester))),
        out.is_ok() ==> insert.ensures((&candidate,),()) && start.ensures((candidate,),()),
        final(pending)@ == if out.is_ok() {
            old(pending)@.insert(request_id,crate::mount_reservation::Reservation::Closed)
        } else { old(pending)@ },
{
    let Some(reserved_id) = reserved? else { return Err(1); };
    if reserved_id != request_id || candidate.1 != requester {
        return Err(2);
    }
    let selected = crate::mount_reservation::bind_registry_writer(
        live_registry,guard_registry,
        |table: &u64, guard: &u64| -> (same: bool) ensures same == (*table == *guard),
        { *table == *guard },
        |table: u64, guard: u64| -> (bound: (u64,u64)) ensures bound == (table,guard),
        { (table,guard) },
    );
    let Some((table,_)) = selected else { return Err(3); };
    match crate::mount_reservation::publish_from_pending(
        pending,&request_id,(candidate.0 == request_id,table == request_registry),candidate,
        |source: &u64| -> (same: bool) ensures same == (*source == requester),
        { *source == requester },
        insert,start,
    ) {
        Ok(()) => Ok(()),
        Err(_) => Err(2),
    }
}

/// A mismatched listener channel must stop before selecting or closing the pending entry.
fn install_restart_listener_from_pending_map<Insert,Start>(
    reserved: Result<Option<u128>,u8>, request_id: u128, requester: u64,
    candidate: (u128,u64,u64),
    pending: std::collections::BTreeMap<u128,crate::mount_reservation::Reservation<u64>>,
    live_registry: u64, guard_registry: u64, request_registry: u64,
    selected_channels:(u64,u64),offered_channels:(u64,u64),insert:Insert,start:Start,
) -> (out: (std::collections::BTreeMap<u128,crate::mount_reservation::Reservation<u64>>,Result<(),u64>))
    where Insert: FnOnce(&(u128,u64,u64)), Start: FnOnce((u128,u64,u64)),
    requires vstd::std_specs::btree::btree_map_inv(&pending),
        vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
        insert.requires((&candidate,)),
        insert.ensures((&candidate,),()) ==> start.requires((candidate,)),
    ensures vstd::std_specs::btree::btree_map_inv(&out.0),
        out.1.is_ok() == (selected_channels==offered_channels
            && live_registry == guard_registry && guard_registry == request_registry
            && reserved == Ok(Some(request_id)) && candidate.0 == request_id && candidate.1 == requester
            && pending@.get(request_id) == Some(crate::mount_reservation::Reservation::Preparing(requester))),
        out.1.is_ok() ==> insert.ensures((&candidate,),()) && start.ensures((candidate,),()),
        out.1.is_err() ==> out.1 == Err(candidate.2),
        out.0@ == if out.1.is_ok() {
            pending@.insert(request_id,crate::mount_reservation::Reservation::Closed)
        } else { pending@ },
{
    let mut table = pending;
    let (exit_matches,shutdown_matches)=crate::mount_reservation::observe_listener_channels(
        &selected_channels,&offered_channels.0,&offered_channels.1,
        |selected:&(u64,u64),offered:&u64| -> (same:bool) ensures same==(selected.0==*offered)
        { selected.0==*offered },
        |selected:&(u64,u64),offered:&u64| -> (same:bool) ensures same==(selected.1==*offered)
        { selected.1==*offered },
    );
    if !crate::mount_reservation::mount_listener_channels_match(exit_matches,shutdown_matches) {
        return (table,Err(candidate.2));
    }
    let result = install_restart_mount_from_pending_map(
        reserved,request_id,requester,candidate,&mut table,live_registry,guard_registry,request_registry,insert,start,
    );
    match result {
        Ok(()) => (table,Ok(())),
        Err(_) => (table,Err(candidate.2)),
    }
}

/// Carry the reservation result through the same pending-entry and listener
/// gates used by kernel publication after restart.
#[verifier::spinoff_prover]
fn install_restart_listener_after_reservation<Insert,Start>(
    boot:(u64,u64),attempts:&[((u64,u64),bool)],retired:u128,retired_sequence:u64,
    request_id:u128,requester:u64,candidate:(u128,u64,u64),
    pending:std::collections::BTreeMap<u128,crate::mount_reservation::Reservation<u64>>,
    live_registry:u64,guard_registry:u64,request_registry:u64,
    exit_matches:bool,shutdown_matches:bool,insert:Insert,start:Start,
) -> (out:(std::collections::BTreeMap<u128,crate::mount_reservation::Reservation<u64>>,Result<(),u64>))
    where Insert:FnOnce(&(u128,u64,u64)),Start:FnOnce((u128,u64,u64)),
    requires vstd::std_specs::btree::btree_map_inv(&pending),
        vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
        retired_sequence<=boot.1,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62)==retired_sequence as u128,
        insert.requires((&candidate,)),
        insert.ensures((&candidate,),()) ==> start.requires((candidate,)),
    ensures vstd::std_specs::btree::btree_map_inv(&out.0),
        out.1.is_ok() ==> request_id!=retired && candidate.0==request_id && candidate.1==requester
            && exit_matches && shutdown_matches
            && live_registry==guard_registry && guard_registry==request_registry
            && pending@.get(request_id)==Some(crate::mount_reservation::Reservation::Preparing(requester))
            && out.0@==pending@.insert(request_id,crate::mount_reservation::Reservation::Closed)
            && insert.ensures((&candidate,),()) && start.ensures((candidate,),())
            && exists|i:int| 0<=i<attempts.len() && (#[trigger] attempts@[i]).1
                && attempts@[i].0.0==boot.0 && attempts@[i].0.1>=boot.1
                && (request_id & 0x3fff_ffff_ffff_ffff) | (((request_id >> 64) & 3) << 62)
                    == attempts@[i].0.1 as int+1,
        out.1.is_err() ==> out.0@==pending@ && out.1==Err(candidate.2),
{
    let reservation=crate::hosted_mount_generation::reserve_mount_above_boot_floor_after_retries(boot,attempts);
    let reserved=match reservation { Some((id,_,_))=>Some(id),None=>None };
    let out=install_restart_listener_from_pending_map(
        Ok(reserved),request_id,requester,candidate,pending,live_registry,guard_registry,
        request_registry,(1,1),(if exit_matches {1} else {0},if shutdown_matches {1} else {0}),
        insert,start,
    );
    proof {
        if out.1.is_ok() {
            assert(reserved==Some(request_id));
            let (id,i,next)=reservation->Some_0;
            assert(id==request_id);
            assert(next>retired_sequence);
            assert(request_id!=retired);
            assert(exists|j:int| j==i && 0<=j<attempts.len() && (#[trigger] attempts@[j]).1
                && attempts@[j].0.0==boot.0 && attempts@[j].0.1>=boot.1
                && (request_id & 0x3fff_ffff_ffff_ffff) | (((request_id >> 64) & 3) << 62)
                    == attempts@[j].0.1 as int+1);
        }
    }
    out
}

/// Publish a replacement after a modeled CAS miss through the production gates.
#[verifier::spinoff_prover]
fn witness_replacement_listener_after_restart() -> (replacement:u128)
    ensures (replacement & 0x3fff_ffff_ffff_ffff)
            | (((replacement >> 64) & 3) << 62)==43u128,
        (((replacement >> 80) << 10) | ((replacement >> 66) & 0x3ff))==7u128,
{
    use crate::mount_reservation::Reservation;
    use std::collections::BTreeMap;

    let boot=(7u64,41u64);
    let attempts=vec![(boot,false),((7u64,42u64),true)];
    let attempts=attempts.as_slice();
    assert(attempts@ =~= seq![(boot,false),((7u64,42u64),true)]);
    assert(7u64<(1u64<<58)) by (bit_vector);
    let retired=crate::mount_watermark_codec::mount_namespaced_uuid(41,7);
    let reserved=crate::hosted_mount_generation::reserve_mount_above_boot_floor_after_retries(
        boot,attempts,
    );
    assert(reserved.is_some());
    let Some((replacement,1,_))=reserved else { assert(false); return 0 };
    assert(replacement!=retired);
    let mut pending=BTreeMap::new();
    let requester=11u64;
    let live=HashMap::<u128,u64>::new();
    let vacant = |key:&u128| -> (present:bool) ensures !present,
        { live.contains_key(key) };
    let available=crate::mount_reservation::reserve_pending_mount(
        &mut pending,replacement,requester,vacant,
    );
    assert(available) by {
        if !available {
            let key = choose|key:&u128| *key == replacement && #[trigger] vacant.ensures((key,),true);
            assert(vacant.ensures((key,),true));
        }
    }
    let allocation=17u64;
    let candidate=(replacement,requester,allocation);
    let (closed,started)=install_restart_listener_from_pending_map(
        Ok(Some(replacement)),replacement,requester,candidate,pending,3,3,3,(13,19),(13,19),
        |_:&(u128,u64,u64)| {},
        |_:(u128,u64,u64)| {},
    );
    assert(started.is_ok());
    assert(closed@.get(replacement)==Some(Reservation::Closed));
    assert(!closed@.contains_key(retired));
    replacement
}

/// Use the checked native pending insertion after a confirmed recovered-floor
/// advance. A conflicting entry cannot replace either existing preparation.
fn prepare_recovered_mount_issue(
    pending:&mut std::collections::BTreeMap<u128,crate::mount_reservation::Reservation<u64>>,
    observed:(u64,u64),committed:Option<(u64,u64)>,requester:u64,retired:u128,retired_sequence:u64,
    live:&HashMap<u128,u64>,live_registry:u64,guard_registry:u64,
) -> (out:Option<u128>)
    requires vstd::std_specs::btree::btree_map_inv(old(pending)), hash_map_inv(live),
        vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
        observed.0 < (1u64 << 58), retired_sequence <= observed.1,
        !old(pending)@.contains_key(retired),
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
    ensures vstd::std_specs::btree::btree_map_inv(final(pending)),
        !final(pending)@.contains_key(retired),
        final(pending)@ == match out {
            Some(id) => old(pending)@.insert(id,crate::mount_reservation::Reservation::Preparing(requester)),
            None => old(pending)@,
        },
        out matches Some(id) ==> live_registry == guard_registry
            && id != retired && !live@.contains_key(id)
            && !old(pending)@.contains_key(id),
{
    let Some((_,live)) = crate::mount_reservation::bind_registry_writer(
        (live_registry,live),guard_registry,
        |table:&(u64,&HashMap<u128,u64>),guard:&u64| -> (matched:bool)
            ensures matched == (table.0 == *guard),
        { table.0 == *guard },
        |table:(u64,&HashMap<u128,u64>),_:u64| -> (selected:(u64,&HashMap<u128,u64>))
            ensures selected == table,
        { table },
    ) else { return None; };
    let Ok((namespace,sequence)) = crate::mount_watermark_codec::confirm_mount_reservation(observed,committed)
    else { return None; };
    let id = crate::mount_watermark_codec::mount_namespaced_uuid(sequence,namespace);
    assert(id != retired);
    let contains = |key:&u128| -> (present:bool)
        requires *key == id,
        ensures present == live@.contains_key(id),
    { live.contains_key(key) };
    let admitted = crate::mount_reservation::reserve_pending_mount(pending,id,requester,contains);
    if admitted {
        proof {
            let observed = choose|key:&u128| *key == id && #[trigger] contains.ensures((key,),false);
            assert(contains.ensures((observed,),false));
        }
        Some(id)
    } else { None }
}

/// Compose a confirmed durable successor, pending insertion, and listener
/// handoff, then release the issue's pending slot on either outcome.
#[verifier::spinoff_prover]
fn prepare_and_install_restarted_listener<Insert,Start>(
    mut pending:std::collections::BTreeMap<u128,crate::mount_reservation::Reservation<u64>>,
    live:&HashMap<u128,u64>, retired:u128, retired_sequence:u64,
    observed:(u64,u64),committed:Option<(u64,u64)>,
    requester:u64,candidate:(u128,u64,u64),
    registries:(u64,u64,u64),selected_channels:(u64,u64),offered_channels:(u64,u64),
    insert:Insert,start:Start,
) -> (out:(std::collections::BTreeMap<u128,crate::mount_reservation::Reservation<u64>>,Result<u128,u64>))
    where Insert:FnOnce(&(u128,u64,u64)), Start:FnOnce((u128,u64,u64)),
    requires vstd::std_specs::btree::btree_map_inv(&pending),hash_map_inv(live),
        vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
        observed.0 < (1u64 << 58), retired_sequence <= observed.1,
        !pending@.contains_key(retired),
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
        insert.requires((&candidate,)),
        insert.ensures((&candidate,),()) ==> start.requires((candidate,)),
    ensures vstd::std_specs::btree::btree_map_inv(&out.0),!out.0@.contains_key(retired),
        out.0@ == pending@,
        out.1 matches Ok(id) ==> id == candidate.0 && id != retired && !live@.contains_key(id)
            && selected_channels == offered_channels
            && registries.0 == registries.1 && registries.1 == registries.2
            && insert.ensures((&candidate,),()) && start.ensures((candidate,),()),
        out.1.is_err() ==> out.1 == Err(candidate.2),
{
    let Some(id) = prepare_recovered_mount_issue(
        &mut pending,observed,committed,requester,retired,retired_sequence,live,registries.0,registries.1,
    ) else {
        return (pending,Err(candidate.2));
    };
    let (mut closed,installed) = install_restart_listener_from_pending_map(
        Ok(Some(id)),id,requester,candidate,pending,registries.0,registries.1,registries.2,
        selected_channels,offered_channels,insert,start,
    );
    assert(!closed@.contains_key(retired));
    crate::mount_reservation::release_pending_mount(&mut closed,&id);
    if installed.is_ok() { (closed,Ok(id)) } else { (closed,Err(candidate.2)) }
}

/// A prepared replacement that fails the restart publication gates passes
/// its actual listener to close, then releases the exact prepared paths.
#[verifier::spinoff_prover]
fn publish_or_rollback_restarted_listener<Close,Cleanup>(
    pending:std::collections::BTreeMap<u128,crate::mount_reservation::Reservation<u64>>,
    live:&HashMap<u128,u64>, retired:u128, retired_sequence:u64,
    observed:(u64,u64),committed:Option<(u64,u64)>,
    requester:u64,candidate:(u128,u64,u64),
    registries:(u64,u64,u64),selected_channels:(u64,u64),offered_channels:(u64,u64),
    paths:(u64,u64),rejected:u8,close:Close,cleanup:Cleanup,
) -> (out:Result<u128,u8>)
    where Close:FnOnce(u64)->u64, Cleanup:FnOnce((u64,u64),u64),
    requires vstd::std_specs::btree::btree_map_inv(&pending),hash_map_inv(live),
        vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
        observed.0 < (1u64 << 58), retired_sequence <= observed.1,
        !pending@.contains_key(retired),
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
        close.requires((candidate.2,)),
        forall|receipt:u64| #[trigger] close.ensures((candidate.2,),receipt)
            ==> cleanup.requires((paths,receipt)),
    ensures out matches Ok(id) ==> id == candidate.0 && id != retired
            && selected_channels == offered_channels && registries.0 == registries.1
            && registries.1 == registries.2,
        out.is_err() ==> out == Err(rejected) && exists|receipt:u64|
            #[trigger] close.ensures((candidate.2,),receipt) && cleanup.ensures((paths,receipt),()),
{
    let install = |listener:u64| -> (out:Result<(),u64>)
        requires listener == candidate.2,
        ensures out.is_err() ==> out == Err(listener),
            out.is_ok() ==> candidate.0 != retired && selected_channels == offered_channels
                && registries.0 == registries.1 && registries.1 == registries.2,
    {
        let (_,installed) = prepare_and_install_restarted_listener(
            pending,live,retired,retired_sequence,observed,committed,requester,candidate,
            registries,selected_channels,offered_channels,|_| {},|_| {},
        );
        match installed { Ok(_) => Ok(()), Err(_) => Err(listener) }
    };
    let rollback = |listener:u64|
        requires listener == candidate.2,
        ensures exists|receipt:u64| #[trigger] close.ensures((candidate.2,),receipt)
            && cleanup.ensures((paths,receipt),()),
    {
        crate::mount_retirement::close_before_release(listener,paths,close,cleanup);
    };
    crate::mount_reservation::publish_prepared(Ok((candidate.2,candidate.0)),install,rejected,rollback)
}

/// Reapply the production rollback driver to the same paths after an
/// incomplete cleanup. The returned outcomes identify the retry's effects.
#[verifier::spinoff_prover]
fn retry_restarted_listener_cleanup<E,First,Endpoint,Prepare,Manifest,Root>(
    paths:(u64,u64),first:First,endpoint:Endpoint,prepare:Prepare,manifest:Manifest,root:Root,
) -> (out:crate::mount_retirement::MountRollbackOutcomes<E>)
    where First:FnOnce((u64,u64))->crate::mount_retirement::MountRollbackOutcomes<E>,
        Endpoint:FnOnce(u64)->Result<(),E>,Prepare:FnOnce(u64)->bool,
        Manifest:FnOnce(u64)->Result<(),E>,Root:FnOnce(u64)->Result<(),E>,
    requires first.requires((paths,)),
        endpoint.requires((paths.1,)),prepare.requires((paths.0,)),
        prepare.ensures((paths.0,),true) ==> manifest.requires((paths.0,)) && root.requires((paths.0,)),
    ensures endpoint.ensures((paths.1,),out.0),
        prepare.ensures((paths.0,),out.1.is_some()),
        out.1 matches Some((unlinked,removed)) ==>
            manifest.ensures((paths.0,),unlinked) && root.ensures((paths.0,),removed),
{
    let _ = first(paths);
    crate::mount_retirement::rollback_mount_paths(paths.0,paths.1,endpoint,prepare,manifest,root)
}

/// Other preparations cannot replace an outstanding issue. Once the owning
/// issue releases its slot, the unrelated entries are exactly as before.
#[verifier::spinoff_prover]
fn competing_restart_issue_preserves_owner(
    pending:&mut std::collections::BTreeMap<u128,crate::mount_reservation::Reservation<u64>>,
    live:&HashMap<u128,u64>,id:u128,owner:u64,competitor:u64,
) -> (out:(bool,bool))
    requires vstd::std_specs::btree::btree_map_inv(old(pending)), hash_map_inv(live),
        vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
        !old(pending)@.contains_key(id),!live@.contains_key(id),
    ensures vstd::std_specs::btree::btree_map_inv(final(pending)),
        final(pending)@ == old(pending)@, out == (true,false),
{
    let vacant = |key:&u128| -> (present:bool)
        requires *key == id,
        ensures !present,
    { live.contains_key(key) };
    let first = crate::mount_reservation::reserve_pending_mount(pending,id,owner,vacant);
    assert(first) by {
        if !first {
            let key = choose|key:&u128| *key == id && #[trigger] vacant.ensures((key,),true);
            assert(vacant.ensures((key,),true));
        }
    }
    let second = crate::mount_reservation::reserve_pending_mount(
        pending,id,competitor,|_:&u128| false,
    );
    assert(!second);
    assert(pending@.get(id) == Some(crate::mount_reservation::Reservation::Preparing(owner)));
    crate::mount_reservation::release_pending_mount(pending,&id);
    (first,second)
}

/// Feed a rooted advancing CAS into publication using the exact accepted successor.
fn publish_acknowledged_restart_reservation<E: Copy, Publish>(
    live: &mut HashMap<u128, u64>, retired: u128, retired_sequence: u64,
    boot: (u64,u64), current: (u64,u64), root: crate::RootState,
    row: Result<Option<Vec<u8>>,E>, refused: E, exhausted: E, publish: Publish,
    allocation: u64, pending: bool,
) -> (out: Result<RestartReservation,E>)
    where Publish: FnOnce(crate::RootState, Vec<crate::kv_replacement::Replacement>) -> Result<bool,E>,
    requires hash_map_inv(old(live)), !old(live)@.contains_key(retired),
        retired_sequence <= boot.1, current.0 < (1u64 << 58),
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
        forall|rows: Vec<crate::kv_replacement::Replacement>|
            rows.len() == 1 && rows@[0].fields().0 == crate::hosted_mount_generation::mount_watermark_address()
            ==> #[trigger] publish.requires((root,rows)),
    ensures out matches Ok(RestartReservation::Retry(sequence)) ==> current.0 == boot.0 && sequence == current.1 && sequence >= boot.1,
        hash_map_inv(final(live)), !final(live)@.contains_key(retired),
        out matches Ok(RestartReservation::Published(id)) ==> id != retired && final(live)@.get(id) == Some(allocation)
            && current.0 == boot.0 && current.1 >= boot.1 && current.1 < u64::MAX
            && (row matches Ok(Some(bytes))
                && crate::mount_watermark_codec::decoded_mount_watermark(bytes@) == Some(current))
            && exists|rows: Vec<crate::kv_replacement::Replacement>|
                #[trigger] publish.ensures((root,rows),Ok(true))
                && rows.len() == 1 && rows@[0].fields().0 == crate::hosted_mount_generation::mount_watermark_address()
                && (rows@[0].fields().1 matches Some(bytes)
                    && crate::mount_watermark_codec::decoded_mount_watermark(bytes)
                        == Some((current.0,(current.1 + 1) as u64))),
        !(out matches Ok(RestartReservation::Published(_))) ==> final(live)@ == old(live)@,
{
    crate::mount_watermark_codec::advance_mount_floor(boot,current).ok_or(refused)?;
    let (_,next) = crate::hosted_mount_generation::acknowledge_native_watermark_cas(
        root,current.0,current.1,row,exhausted,publish,
    )?;
    let (namespace, next) = match crate::mount_watermark_codec::resolve_mount_reservation(current,next) {
        Ok(reserved) => reserved,
        Err(observed) => return Ok(RestartReservation::Retry(observed.1)),
    };
    let id = crate::mount_watermark_codec::mount_namespaced_uuid(next,namespace);
    if crate::hosted_mount_id_history::publish_after_recovering_mount_sequence(
        live,retired,retired_sequence,boot.1,next,id,allocation,pending,
    ) {
        Ok(RestartReservation::Published(id))
    } else {
        Ok(RestartReservation::Unpublished)
    }
}

/// Use the root and row returned by one captured production-shaped observation.
fn publish_restart_reservation_from_captured_point<E: Copy, Publish>(
    live: &mut HashMap<u128, u64>, retired: u128, retired_sequence: u64,
    boot: (u64,u64), point: Result<(Option<crate::RootState>,Option<Vec<u8>>),E>,
    missing: E, malformed: E, refused: E, exhausted: E, publish: Publish,
    allocation: u64, pending: bool,
) -> (out: Result<RestartReservation,E>)
    where Publish: FnOnce(crate::RootState, Vec<crate::kv_replacement::Replacement>) -> Result<bool,E>,
    requires hash_map_inv(old(live)), !old(live)@.contains_key(retired),
        retired_sequence <= boot.1,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
        forall|root: crate::RootState, rows: Vec<crate::kv_replacement::Replacement>|
            rows.len() == 1 && rows@[0].fields().0 == crate::hosted_mount_generation::mount_watermark_address()
            ==> #[trigger] publish.requires((root,rows)),
    ensures (point is Err) ==> out == Err(point->Err_0),
        out matches Ok(RestartReservation::Retry(floor)) ==>
            (point matches Ok((Some(_),Some(bytes)))
                && (crate::mount_watermark_codec::decoded_mount_watermark(bytes@) matches Some((ns,sequence))
                    && ns == boot.0 && sequence == floor && sequence >= boot.1)),
        hash_map_inv(final(live)), !final(live)@.contains_key(retired),
        out matches Ok(RestartReservation::Published(id)) ==> id != retired && final(live)@.get(id) == Some(allocation)
            && (point matches Ok((Some(root),Some(bytes)))
                && (crate::mount_watermark_codec::decoded_mount_watermark(bytes@) matches Some((namespace,sequence))
                    && namespace == boot.0 && sequence >= boot.1 && sequence < u64::MAX
                    && exists|rows: Vec<crate::kv_replacement::Replacement>|
                        #[trigger] publish.ensures((root,rows),Ok(true))
                        && rows.len() == 1
                        && rows@[0].fields().0 == crate::hosted_mount_generation::mount_watermark_address()
                        && (rows@[0].fields().1 matches Some(next)
                            && crate::mount_watermark_codec::decoded_mount_watermark(next)
                                == Some((namespace,(sequence + 1) as u64))))),
        !(out matches Ok(RestartReservation::Published(_))) ==> final(live)@ == old(live)@,
{
    let (root,row) = point?;
    let root = root.ok_or(missing)?;
    let bytes = row.ok_or(missing)?;
    let current = crate::mount_watermark_codec::decode_mount_watermark_observation(
        Ok(Some(bytes.clone())),malformed,
    )?.ok_or(missing)?;
    if current.0 >= (1u64 << 58) {
        return Err(malformed);
    }
    publish_acknowledged_restart_reservation(
        live,retired,retired_sequence,boot,current,root,Ok(Some(bytes)),refused,exhausted,publish,allocation,pending,
    )
}

struct RestartAttempt {
    point: Result<(Option<crate::RootState>,Option<Vec<u8>>),u8>,
    commit: Result<bool,u8>,
}

/// Publish a replacement only after the exact System delta has a delivered
/// durable acknowledgement, even if its transaction sampled a newer root.
pub(super) fn publish_durably_acknowledged_restart<P,Publication>(
    live: &mut HashMap<u128,u64>, retired: u128, retired_sequence: u64, boot: (u64,u64),
    graph: &crate::hosted_kv_root_publication::Graph<P>, system: &P, previous: crate::RootState,
    current: (u64,u64), observed: Option<Vec<u8>>,
    ack: crate::commit_outcome::Acknowledged<Publication>, publication: Publication, delivered: bool,
    predecessor: &crate::delta_writer::DeltaPredecessor, totals: crate::checkpoint_totals::NodeTotals,
    version: crate::ObjectFormatVersion, Ghost(rows): Ghost<Seq<crate::delta_mutation::Mutation>>,
    allocation: u64, pending: bool,
) -> (out: Result<Option<u128>,u8>)
    requires hash_map_inv(old(live)), !old(live)@.contains_key(retired),
        retired_sequence <= boot.1, current.1 < u64::MAX, current.0 < (1u64 << 58),
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
        graph.records@.contains_key(graph.component),
        graph.links(*system,Some(previous),graph.records@[graph.component],version),
        ack.binding().1 == Some(publication),
        crate::delta_writer::encodes(graph.records@[graph.component],version,
            predecessor.head,predecessor.depth,predecessor.bytes,rows,totals),
        rows.len() == 1 && rows[0].key@ == crate::hosted_mount_generation::mount_watermark_address(),
        rows[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(bytes))
            && crate::mount_watermark_codec::decoded_mount_watermark(bytes@)
                == Some((current.0,(current.1 + 1) as u64)),
    ensures hash_map_inv(final(live)), !final(live)@.contains_key(retired),
        out matches Ok(Some(id)) ==> id != retired && final(live)@.get(id) == Some(allocation)
            && delivered && ack.binding().0.binding().0 == graph.selected.binding().2
            && graph.selected.binding().1 == Some(previous)
            && crate::hosted_mount_generation::contains_native_watermark(observed,current.0,current.1),
        !delivered ==> final(live)@ == old(live)@,
        !(out matches Ok(Some(_))) ==> final(live)@ == old(live)@,
{
    crate::mount_watermark_codec::advance_mount_floor(boot,current).ok_or(3u8)?;
    let reserved = crate::hosted_kv_root_publication::finish_watermark_from_durable_ack(
        graph,system,previous,current.0,current.1,ack,publication,delivered,observed,
        predecessor,totals,version,Ghost(rows),
    )?;
    let Some(next) = reserved else { return Ok(None); };
    let id = crate::mount_watermark_codec::mount_namespaced_uuid(next,current.0);
    if crate::hosted_mount_id_history::publish_after_recovering_mount_sequence(
        live,retired,retired_sequence,boot.1,next,id,allocation,pending,
    ) {
        Ok(Some(id))
    } else {
        Ok(None)
    }
}

/// The journal branch binds the replacement to the descriptor for its actual durable bytes.
pub(super) fn publish_after_journal_watermark_flush<H>(
    live: &mut HashMap<u128,u64>, retired: u128, retired_sequence: u64, boot: (u64,u64),
    graph: &crate::hosted_kv_root_publication::Graph<crate::owner_codec::Owner>, previous: crate::RootState,
    current: (u64,u64), observed: Option<Vec<u8>>,
    ack: crate::commit_outcome::Acknowledged<crate::group_receipt::Publication<crate::ArenaLocation,()>>,
    frame: crate::ArenaLocation, delivered: bool,
    Ghost(durable): Ghost<Seq<u8>>, Ghost(hash): Ghost<H>,
    scheme: crate::root_wire::Scheme, limit: u64,
    predecessor: &crate::delta_writer::DeltaPredecessor, totals: crate::checkpoint_totals::NodeTotals,
    version: crate::ObjectFormatVersion, Ghost(rows): Ghost<Seq<crate::delta_mutation::Mutation>>,
    allocation: u64, pending: bool,
) -> (out: Result<Option<u128>,u8>)
    where H: Fn([u8;8],u64,&[u8]) -> [u8;32],
    requires hash_map_inv(old(live)), !old(live)@.contains_key(retired),
        retired_sequence <= boot.1, current.1 < u64::MAX, current.0 < (1u64 << 58),
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
        graph.records@.contains_key(graph.component),
        graph.links(crate::owner_codec::Owner::System,Some(previous),graph.records@[graph.component],version),
        ack.binding().1 == Some(crate::group_receipt::Publication::Journal(frame)),
        frame.payload_len == crate::journal_transition::wire(
            crate::owner_codec::Owner::System.bytes(),scheme,Some(previous),ack.binding().0.binding().0,
        ).len(),
        frame.offset as int + 52 + frame.payload_len <= durable.len(),
        durable.subrange(frame.offset as int,frame.offset as int + 52 + frame.payload_len)
            == crate::arena_frame::header_bytes(crate::arena_frame::ROOT_MAGIC,crate::arena_frame::FRAME_VERSION,
                frame.payload_len,frame.checksum)
                + crate::journal_transition::wire(
                    crate::owner_codec::Owner::System.bytes(),scheme,Some(previous),ack.binding().0.binding().0),
        crate::frame_scan::authentic(durable,frame.offset,
            crate::journal_transition::wire(
                crate::owner_codec::Owner::System.bytes(),scheme,Some(previous),ack.binding().0.binding().0),
            crate::arena_frame::ROOT_MAGIC,crate::arena_frame::FRAME_VERSION,limit,hash),
        crate::delta_writer::encodes(graph.records@[graph.component],version,
            predecessor.head,predecessor.depth,predecessor.bytes,rows,totals),
        rows.len() == 1 && rows[0].key@ == crate::hosted_mount_generation::mount_watermark_address(),
        rows[0].value matches Some(crate::checkpoint_value::ValueSlot::Inline(bytes))
            && crate::mount_watermark_codec::decoded_mount_watermark(bytes@)
                == Some((current.0,(current.1 + 1) as u64)),
    ensures hash_map_inv(final(live)), !final(live)@.contains_key(retired),
        out matches Ok(Some(id)) ==> id != retired && final(live)@.get(id) == Some(allocation) && delivered
            && crate::frame_scan::authentic(durable,frame.offset,
                crate::journal_transition::wire(
                    crate::owner_codec::Owner::System.bytes(),scheme,Some(previous),graph.selected.binding().2),
                crate::arena_frame::ROOT_MAGIC,crate::arena_frame::FRAME_VERSION,limit,hash)
            && durable.subrange(frame.offset as int + 52,frame.offset as int + 52 + frame.payload_len)
                == crate::journal_transition::wire(
                    crate::owner_codec::Owner::System.bytes(),scheme,Some(previous),graph.selected.binding().2),
        !(out matches Ok(Some(_))) ==> final(live)@ == old(live)@,
{
    let result = publish_durably_acknowledged_restart(
        live,retired,retired_sequence,boot,graph,&crate::owner_codec::Owner::System,previous,current,observed,ack,
        crate::group_receipt::Publication::Journal(frame),delivered,predecessor,totals,version,Ghost(rows),
        allocation,pending,
    );
    proof {
        if result matches Ok(Some(_)) {
            vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
            let start = frame.offset as int;
            let end = start + 52 + frame.payload_len;
            let body = crate::journal_transition::wire(
                crate::owner_codec::Owner::System.bytes(),scheme,Some(previous),graph.selected.binding().2,
            );
            assert(crate::arena_frame::header_bytes(crate::arena_frame::ROOT_MAGIC,
                crate::arena_frame::FRAME_VERSION,frame.payload_len,frame.checksum).len() == 52);
            assert(durable.subrange(start + 52,end) =~= durable.subrange(start,end).skip(52));
            assert(durable.subrange(start + 52,end) =~= body);
        }
    }
    result
}

/// The write transaction may sample a different root while the watermark is unchanged.
fn publish_with_resampled_transaction<E: Copy, Publish>(
    live: &mut HashMap<u128,u64>, retired: u128, retired_sequence: u64,
    boot: (u64,u64), observed: Vec<u8>, transaction_root: crate::RootState,
    transaction_row: Result<Option<Vec<u8>>,E>, malformed: E, refused: E, exhausted: E,
    publish: Publish, allocation: u64, pending: bool,
) -> (out: Result<RestartReservation,E>)
    where Publish: FnOnce(crate::RootState, Vec<crate::kv_replacement::Replacement>) -> Result<bool,E>,
    requires hash_map_inv(old(live)), !old(live)@.contains_key(retired),
        retired_sequence <= boot.1,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
        forall|rows: Vec<crate::kv_replacement::Replacement>|
            rows.len() == 1 && rows@[0].fields().0 == crate::hosted_mount_generation::mount_watermark_address()
            ==> #[trigger] publish.requires((transaction_root,rows)),
    ensures hash_map_inv(final(live)), !final(live)@.contains_key(retired),
        out matches Ok(RestartReservation::Published(id)) ==> id != retired
            && final(live)@.get(id) == Some(allocation)
            && (transaction_row matches Ok(Some(bytes)) && bytes@ == observed@)
            && exists|rows: Vec<crate::kv_replacement::Replacement>|
                #[trigger] publish.ensures((transaction_root,rows),Ok(true))
                && rows.len() == 1 && rows@[0].fields().0 == crate::hosted_mount_generation::mount_watermark_address()
                && (rows@[0].fields().1 matches Some(next)
                    && crate::hosted_mount_generation::watermark_row_advances(observed@,next)),
        !(out matches Ok(RestartReservation::Published(_))) ==> final(live)@ == old(live)@,
{
    let current = crate::mount_watermark_codec::read_mount_watermark_bytes(observed.as_slice())
        .ok_or(malformed)?;
    if current.0 >= (1u64 << 58) {
        return Err(malformed);
    }
    let result = publish_acknowledged_restart_reservation(
        live,retired,retired_sequence,boot,current,transaction_root,transaction_row,
        refused,exhausted,publish,allocation,pending,
    );
    proof {
        if result matches Ok(RestartReservation::Published(_)) {
            let bytes = transaction_row->Ok_0->Some_0;
            crate::mount_watermark_codec::canonical_mount_watermark(
                observed@,bytes@,current.0,current.1,
            );
        }
    }
    result
}

/// Capture the System header and read the canonical watermark address on it.
fn capture_and_publish_restart_reservation<E: Copy,H,Capture,Root,Read,Publish>(
    live: &mut HashMap<u128,u64>, retired: u128, retired_sequence: u64, boot: (u64,u64),
    system: u64, capture: Capture, select_root: Root, read: Read, publish: Publish,
    missing: E, malformed: E, refused: E, exhausted: E, allocation: u64, pending: bool,
) -> (out: Result<RestartReservation,E>)
    where Capture: FnOnce(u64) -> Result<H,E>,
        Root: FnOnce(&H) -> Option<crate::RootState>,
        Read: FnOnce(&H,&[u8]) -> Result<Option<Vec<u8>>,E>,
        Publish: FnOnce(crate::RootState, Vec<crate::kv_replacement::Replacement>) -> Result<bool,E>,
    requires hash_map_inv(old(live)), !old(live)@.contains_key(retired),
        retired_sequence <= boot.1,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
        capture.requires((system,)),
        forall|header: &H| #[trigger] capture.ensures((system,),Ok(*header))
            ==> select_root.requires((header,)),
        forall|header: &H,key: &[u8]| key@ == crate::hosted_mount_generation::mount_watermark_address()
            ==> #[trigger] read.requires((header,key)),
        forall|root: crate::RootState, rows: Vec<crate::kv_replacement::Replacement>|
            rows.len() == 1 && rows@[0].fields().0 == crate::hosted_mount_generation::mount_watermark_address()
            ==> #[trigger] publish.requires((root,rows)),
    ensures hash_map_inv(final(live)), !final(live)@.contains_key(retired),
        !(out matches Ok(RestartReservation::Published(_))) ==> final(live)@ == old(live)@,
        out matches Ok(RestartReservation::Published(id)) ==> final(live)@.get(id) == Some(allocation)
            && exists|header: &H, key: &[u8], selected: crate::RootState, row: Vec<u8>,
                replacement: Vec<crate::kv_replacement::Replacement>|
                #[trigger] capture.ensures((system,),Ok(*header))
                && select_root.ensures((header,),Some(selected))
                && key@ == crate::hosted_mount_generation::mount_watermark_address()
                && #[trigger] read.ensures((header,key),Ok(Some(row)))
                && #[trigger] publish.ensures((selected,replacement),Ok(true))
                && replacement.len() == 1 && replacement@[0].fields().0 == key@
                && (crate::mount_watermark_codec::decoded_mount_watermark(row@) matches Some((ns,seq))
                    && ns == boot.0 && boot.1 <= seq && seq < u64::MAX
                    && (replacement@[0].fields().1 matches Some(bytes)
                        && crate::mount_watermark_codec::decoded_mount_watermark(bytes)
                            == Some((ns,(seq + 1) as u64)))),
{
    let (namespace,key) = crate::mount_watermark_codec::mount_watermark_location();
    let address = crate::encoding::composite(namespace,key);
    let key = address.as_slice();
    assert(key@ == crate::hosted_mount_generation::mount_watermark_address());
    assert forall|header: &H| #[trigger] capture.ensures((system,),Ok(*header))
        implies select_root.requires((header,)) && read.requires((header,key)) by {};
    let point = crate::hot_lookup::read_captured_point(system,key,capture,select_root,read);
    let result = publish_restart_reservation_from_captured_point(
        live,retired,retired_sequence,boot,point,missing,malformed,refused,exhausted,publish,allocation,pending,
    );
    proof {
        if result matches Ok(RestartReservation::Published(_)) {
            let (selected,row) = point->Ok_0;
            let header = choose|header: &H| #[trigger] capture.ensures((system,),Ok(*header))
                && select_root.ensures((header,),selected) && read.ensures((header,key),Ok(row));
            assert(read.ensures((header,key),Ok(Some(row->Some_0))));
        }
    }
    result
}

/// Each conflict requires a fresh point and raises the minimum sequence for the next try.
fn publish_from_restart_retry_history(
    live: &mut HashMap<u128,u64>, retired: u128, retired_sequence: u64, boot: (u64,u64),
    attempts: Vec<RestartAttempt>, allocation: u64, pending: bool,
) -> (out: Result<RestartReservation,u8>)
    requires hash_map_inv(old(live)), !old(live)@.contains_key(retired),
        retired_sequence <= boot.1,
        (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
    ensures hash_map_inv(final(live)), !final(live)@.contains_key(retired),
        out matches Ok(RestartReservation::Published(id)) ==> id != retired && final(live)@.get(id) == Some(allocation),
        !(out matches Ok(RestartReservation::Published(_))) ==> final(live)@ == old(live)@,
{
    let ghost initial = live@;
    let mut floor = boot.1;
    let mut remaining = attempts;
    remaining.reverse();
    while remaining.len() > 0
        invariant live@ == initial, initial == old(live)@, hash_map_inv(live),
            !initial.contains_key(retired), retired_sequence <= boot.1 <= floor,
            (retired & 0x3fff_ffff_ffff_ffff) | (((retired >> 64) & 3) << 62) == retired_sequence as u128,
        decreases remaining.len(),
    {
        let RestartAttempt {point,commit} = remaining.pop().unwrap();
        let result = publish_restart_reservation_from_captured_point(
            live,retired,retired_sequence,(boot.0,floor),point,
            1u8,2u8,3u8,4u8,
            |_: crate::RootState, _: Vec<crate::kv_replacement::Replacement>|
                -> (ack: Result<bool,u8>) ensures ack == commit, { commit },
            allocation,pending,
        );
        match result {
            Ok(RestartReservation::Retry(observed)) => {
                assert(live@ == initial);
                floor = observed;
            },
            terminal => {
                assert(!(terminal matches Ok(RestartReservation::Published(_))) ==> live@ == initial);
                assert(initial == old(live)@);
                return terminal;
            },
        }
    }
    Ok(RestartReservation::Retry(floor))
}
}
