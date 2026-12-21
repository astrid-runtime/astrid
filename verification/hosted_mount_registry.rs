//! Native registry row selection and conditional retirement.
use vstd::prelude::*;

verus! {

/// Model the native conditional removal while the owning writer is borrowed.
fn remove_selected_registry_slot(
    registry:&u64,guard:&u64,id:&u128,selected:&u64,observed:Option<(&u128,u64)>,
) -> (out:bool)
    ensures out == (*registry == *guard && (observed matches Some((key,row)) && *key == *id && row == *selected)),
{
    use crate::mount_reservation::bind_registry_writer;
    use crate::mount_retirement::{matches_registry_removal,remove_from_live_table};
    let Some((table,locked)) = bind_registry_writer(
        registry,guard,
        |table:&&u64,held:&&u64| -> (same:bool) ensures same == (**table == **held),
        {**table == **held},
        |table:&u64,held:&u64| -> (bound:(&u64,&u64)) ensures bound == (table,held),
        {(table,held)},
    ) else {return false;};
    remove_from_live_table(table,locked,id,selected,
        |table:&u64,held:&u64,key:&u128,lease:&u64| -> (row:Option<(u128,u64)>)
            requires (*table,*held) == (*registry,*guard),*key == *id,*lease == *selected,
            ensures row == if observed matches Some((actual,row)) && *actual == *key && row == *lease
                {Some((*key,*lease))} else {None},
        {
            crate::mount_retirement::remove_occupied_registry_entry(
                observed,
                |entry: &(&u128,u64)| -> (matched: bool)
                    ensures matched == (*entry.0 == *key && entry.1 == *lease),
                {
                    matches_registry_removal(key,entry.0,lease,&entry.1,
                        |wanted:&u128,actual:&u128| -> (same:bool) ensures same == (*wanted == *actual),
                        { *wanted == *actual },
                        |wanted:&u64,actual:&u64| -> (same:bool) ensures same == (*wanted == *actual),
                        { *wanted == *actual },
                    )
                },
                |entry: (&u128,u64)| -> (removed: (u128,u64))
                    ensures removed == (*entry.0,entry.1),
                { (*entry.0,entry.1) },
            )
        },
        |wanted:&u128, actual:&u128| -> (same:bool) ensures same == (*wanted == *actual),
        { *wanted == *actual },
        |wanted:&u64, actual:&u64| -> (same:bool) ensures same == (*wanted == *actual),
        { *wanted == *actual },
    )
}

/// A returned row confirms removal only for the requested key and allocation.
fn confirm_removed_registry_row(
    key: u128, lease: u64, returned: Option<(u128,u64)>,
) -> (confirmed: bool)
    ensures confirmed == (returned == Some((key,lease))),
{
    crate::mount_retirement::remove_from_live_table(
        &(), &(), &key, &lease,
        |_: &(), _: &(), _: &u128, _: &u64| -> (row: Option<(u128,u64)>)
            ensures row == returned,
        { returned },
        |expected: &u128, actual: &u128| -> (same: bool) ensures same == (*expected == *actual),
        { *expected == *actual },
        |expected: &u64, actual: &u64| -> (same: bool) ensures same == (*expected == *actual),
        { *expected == *actual },
    )
}

/// Reflect the exact conditional removal into the ordered map model.
fn remove_selected_registry_map(
    entries:&mut std::collections::BTreeMap<u128,u64>,registry:&u64,guard:&u64,
    id:&u128,selected:&u64,
) -> (removed:bool)
    requires vstd::std_specs::btree::btree_map_inv(old(entries)),
        vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(entries)),
        removed == (*registry == *guard && old(entries)@.get(*id) == Some(*selected)),
        final(entries)@ == if removed {old(entries)@.remove(*id)} else {old(entries)@},
        forall|key:u128| key != *id ==> #[trigger] final(entries)@.get(key) == old(entries)@.get(key),
{
    let row = match entries.get(id) {Some(row) => Some(*row),None => None};
    assert(row == old(entries)@.get(*id));
    let remove = remove_selected_registry_slot(registry,guard,id,selected,
        if let Some(row) = row {Some((id,row))} else {None});
    if remove {
        let _removed = entries.remove(id);
    }
    proof {
        assert forall|key:u128| key != *id implies
            #[trigger] final(entries)@.get(key) == old(entries)@.get(key) by {}
    }
    remove
}

/// Confirm absence by looking up the same key in the returned map state.
pub(super) fn remove_and_confirm_registry_map(
    entries:std::collections::BTreeMap<u128,u64>,registry:&u64,guard:&u64,
    id:&u128,selected:&u64,
) -> (out:(std::collections::BTreeMap<u128,u64>,bool))
    requires vstd::std_specs::btree::btree_map_inv(&entries),
        vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
    ensures vstd::std_specs::btree::btree_map_inv(&out.0),
        out.1 == (*registry == *guard && entries@.get(*id) == Some(*selected)),
        out.0@ == if out.1 {entries@.remove(*id)} else {entries@},
        out.1 ==> !out.0@.contains_key(*id),
{
    use std::collections::BTreeMap;
    use vstd::std_specs::btree::btree_map_inv;
    let (table, confirmation) = crate::mount_retirement::confirm_registry_transition(
        entries, guard, id, selected,
        |mut current: BTreeMap<u128,u64>, held: &u64, key: &u128, lease: &u64|
            -> (step: (BTreeMap<u128,u64>,bool))
            requires current == entries, held == guard, key == id, lease == selected,
            ensures btree_map_inv(&step.0),
                step.1 == (*registry == *held && current@.get(*key) == Some(*lease)),
                step.0@ == if step.1 {current@.remove(*key)} else {current@},
        {
            let removed = remove_selected_registry_map(&mut current, registry, held, key, lease);
            (current, removed)
        },
        |next: &BTreeMap<u128,u64>, held: &u64, key: &u128| -> (absent: bool)
            requires btree_map_inv(next),
            ensures absent == !next@.contains_key(*key),
        { !next.contains_key(key) },
        || -> (error: ()) ensures error == () { () },
        || -> (error: ()) ensures error == () { () },
    );
    (table, confirmation.is_ok())
}

/// Use the confirmed retired key for the first lookup after a successful boot.
fn first_lookup_after_confirmed_retirement(
    entries:std::collections::BTreeMap<u128,u64>,registry:&u64,guard:&u64,
    retired:&u128,selected:&u64,recovered:Result<u64,u8>,inspected:Result<(),u8>,
) -> (out:Result<Option<u64>,u8>)
    requires vstd::std_specs::btree::btree_map_inv(&entries),
        vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
        *registry == *guard, entries@.get(*retired) == Some(*selected),
    ensures out == match recovered {
        Err(error) => Err(error),
        Ok(_) => match inspected {Err(error) => Err(error),Ok(()) => Ok(None)},
    },
{
    let (_retired_table,confirmed) = remove_and_confirm_registry_map(entries,registry,guard,retired,selected);
    assert(confirmed);
    let recovery = crate::native_recovered_store::require_inspection_after_recovery(
        recovered,(),&(),
        |_:&(),_:&()| -> (out:Result<(),u8>) ensures out == inspected, {inspected},
    )?;
    let live = std::collections::BTreeMap::<u128,u64>::new();
    assert(vstd::std_specs::btree::btree_map_inv(&live) && live@ == Map::empty());
    let resolved = crate::lease_model::fresh_boot_mount_lookup(
        (),live,retired,
        |_:&()| -> (out:bool) ensures out, {true},
        |table:&std::collections::BTreeMap<u128,u64>| -> (out:bool)
            requires vstd::std_specs::btree::btree_map_inv(table),
            ensures out == table@.is_empty(), {table.is_empty()},
        |table:&std::collections::BTreeMap<u128,u64>,key:&u128| -> (out:Option<u64>)
            requires vstd::std_specs::btree::btree_map_inv(table),
            ensures out == table@.get(*key),
        {match table.get(key) {Some(row) => Some(*row), None => None}},
        |row:u64| -> (out:Result<u64,u8>) ensures out == Ok(row), {Ok(row)},
    );
    assert(resolved == Some(Ok(None)));
    let _ = recovery;
    resolved.unwrap()
}

/// Use the native management selectors without allowing an absent lease to enter work.
pub(super) fn refuse_absent_boot_management(lookup:Result<Option<u64>,u8>,missing:u8)
    -> (out:(Result<u64,u8>,Result<(u64,()),u8>,Result<crate::mount_retirement::SealedLease<u64>,u8>))
    requires lookup.is_err() || lookup == Ok(None),
    ensures out == match lookup {
        Err(error) => (Err(error),Err(error),Err(error)),
        Ok(_) => (Err(missing),Err(missing),Err(missing)),
    },
{
    let status = crate::storage_lease_requester::require_live_entry(
        lookup,|| -> (out:u8) ensures out == missing, {missing},missing,
        |_:&u64| -> (out:bool) requires false, {false},
    );
    let sync = crate::storage_lease_requester::begin_sync(
        lookup,|| -> (out:u8) ensures out == missing, {missing},missing,
        |_:&u64| -> (out:bool) requires false, {false},
        |_:&u64| -> (out:Option<()>) requires false, {None},
        || -> (out:u8) requires false, {missing},
    );
    let revoke = crate::mount_retirement::seal_retirement_target(
        lookup,|| -> (out:u8) ensures out == missing, {missing},
        |_:&u64| requires false, {},
    );
    (status,sync,revoke)
}

/// Send the first lookup of the retired mount through native status, sync, and revoke admission.
fn refused_management_after_retirement_and_boot(
    entries:std::collections::BTreeMap<u128,u64>,registry:&u64,guard:&u64,
    retired:&u128,selected:&u64,recovered:Result<u64,u8>,inspected:Result<(),u8>,
    missing:u8,
) -> (out:(Result<u64,u8>,Result<(u64,()),u8>,Result<crate::mount_retirement::SealedLease<u64>,u8>))
    requires vstd::std_specs::btree::btree_map_inv(&entries),
        vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
        *registry == *guard, entries@.get(*retired) == Some(*selected),
    ensures out == match recovered {
        Err(error) => (Err(error),Err(error),Err(error)),
        Ok(_) => match inspected {
            Err(error) => (Err(error),Err(error),Err(error)),
            Ok(()) => (Err(missing),Err(missing),Err(missing)),
        },
    },
{
    let lookup = first_lookup_after_confirmed_retirement(
        entries,registry,guard,retired,selected,recovered,inspected,
    );
    refuse_absent_boot_management(lookup,missing)
}

/// The persisted point read must belong to the inspected store's System root.
spec fn decoded_startup_mount_sample(
    store:u64,point:Result<(Option<u64>,Option<Vec<u8>>),u8>,
) -> Result<Option<(u64,(u64,u64))>,u8> {
    match point {
        Err(error) => Err(error),
        Ok((root,row)) => if root.is_none() && row.is_some() {Err(254)} else {
            match row {
                None => Ok(None),
                Some(bytes) => match crate::mount_watermark_codec::decoded_mount_watermark(bytes@) {
                    None => Err(253),
                    Some(watermark) => if root == Some(store) {Ok(Some((store,watermark)))} else {Err(254)},
                },
            }
        },
    }
}

fn read_startup_mount_sample(
    store:u64,point:Result<(Option<u64>,Option<Vec<u8>>),u8>,
) -> (out:Result<Option<(u64,(u64,u64))>,u8>)
    ensures out == decoded_startup_mount_sample(store,point),
{
    let (root,watermark) = crate::mount_watermark_codec::decode_rooted_observation(
        point,254u8,
        |row:Option<Vec<u8>>| -> (out:Result<Option<(u64,u64)>,u8>)
            ensures out == match row {
                None => Ok(None),
                Some(bytes) => match crate::mount_watermark_codec::decoded_mount_watermark(bytes@) {
                    Some(watermark) => Ok(Some(watermark)),
                    None => Err(253),
                },
            },
        {crate::mount_watermark_codec::decode_mount_watermark_observation(Ok(row),253u8)},
    )?;
    match watermark {
        None => Ok(None),
        Some(watermark) if root == Some(store) => Ok(Some((store,watermark))),
        Some(_) => Err(254),
    }
}

/// Bind a startup observation of the inspected store before installing fresh authority.
fn recovered_mount_authority_keeps_the_inspected_store(
    recovered:Result<u64,u8>,custody:u64,home:u64,inspection:Result<(),u8>,
    point:Result<(Option<u64>,Option<Vec<u8>>),u8>,listener:Result<u64,u8>,first_key:&u128,
) -> (out:Result<(u64,u64,u64,Option<(u64,(u64,u64))>,Option<u64>),u8>)
    requires vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
    ensures out == match recovered {
        Err(error) => Err(error),
        Ok(store) => match inspection {
            Err(error) => Err(error),
            Ok(()) => match decoded_startup_mount_sample(store,point) {
                Err(error) => Err(error),
                Ok(watermark) => match listener {
                    Err(error) => Err(error),
                    Ok(endpoint) => Ok((store,custody,endpoint,watermark,None)),
                },
            },
        },
    },
{
    let inspected = crate::native_recovered_store::recover_for_listener(
        recovered,custody,home,
        |held:&u64,run:&u64| -> (out:Result<(),u8>)
            requires *held == custody,*run == home, ensures out == inspection, {inspection},
    )?;
    let sample = read_startup_mount_sample(*inspected.store(),point);
    let (store,held,endpoint,watermark) = inspected.with_observation(sample)?.bind(
        |run:&u64| -> (out:Result<u64,u8>)
            requires *run == home, ensures out == listener, {listener},
    )?;
    let (published,first) = first_lookup_on_fresh_authority(watermark,first_key)?;
    Ok((store,held,endpoint,published,first))
}

pub(super) fn first_lookup_on_fresh_authority<W>(
    watermark: W, first_key: &u128,
) -> (out: Result<(W,Option<u64>),u8>)
    requires vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
    ensures out == Ok((watermark,None)),
{
    let empty_live = std::collections::BTreeMap::<u128,u64>::new();
    let pending_empty = |_:&()| -> (out:bool) ensures out, {true};
    let live_empty = |table:&std::collections::BTreeMap<u128,u64>| -> (out:bool)
        requires vstd::std_specs::btree::btree_map_inv(table), ensures out == table@.is_empty(),
    {table.is_empty()};
    let ghost initial_live = empty_live;
    let tables = crate::storage_lease_requester::confirm_fresh_tables(
        (),empty_live,pending_empty,live_empty,
    );
    assert(tables == Some(((),initial_live)));
    let (_,live,published) = crate::storage_lease_requester::bind_fresh_mount_authority(
        tables.ok_or(255u8),watermark,
    )?;
    assert(vstd::std_specs::btree::btree_map_inv(&live) && live@ == Map::empty());
    let first = crate::storage_lease_requester::resolve_from_live_table(
        &live,first_key,
        |table:&std::collections::BTreeMap<u128,u64>,key:&u128| -> (out:Option<u64>)
            requires vstd::std_specs::btree::btree_map_inv(table),
            ensures out == table@.get(*key),
        {match table.get(key) {Some(row) => Some(*row),None => None}},
        |_:u64| -> (out:Result<u64,u8>) requires false, {Err(255u8)},
    )?;
    Ok((published,first))
}

/// Admit no management effect from the first lookup on the installed boot registry.
fn installed_boot_registry_refuses_old_mount_management(
    recovered:Result<u64,u8>,custody:u64,home:u64,inspection:Result<(),u8>,
    point:Result<(Option<u64>,Option<Vec<u8>>),u8>,listener:Result<u64,u8>,old_id:&u128,missing:u8,
) -> (out:(Result<u64,u8>,Result<(u64,()),u8>,Result<crate::mount_retirement::SealedLease<u64>,u8>))
    requires vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
    ensures out == match recovered {
        Err(error) => (Err(error),Err(error),Err(error)),
        Ok(store) => match inspection {
            Err(error) => (Err(error),Err(error),Err(error)),
            Ok(()) => match decoded_startup_mount_sample(store,point) {
                Err(error) => (Err(error),Err(error),Err(error)),
                Ok(_) => match listener {
                    Err(error) => (Err(error),Err(error),Err(error)),
                    Ok(_) => (Err(missing),Err(missing),Err(missing)),
                },
            },
        },
    },
{
    let boot = recovered_mount_authority_keeps_the_inspected_store(
        recovered,custody,home,inspection,point,listener,old_id,
    );
    let lookup = match boot {
        Ok((_,_,_,_,lookup)) => Ok(lookup),
        Err(error) => Err(error),
    };
    refuse_absent_boot_management(lookup,missing)
}

/// Decode the startup watermark from the same System header that supplied the row.
fn boot_watermark_from_captured_owner_point<H,Capture,Root,Read>(
    system:u64,recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    capture:Capture,root:Root,read:Read,
) -> (out:Result<Option<(crate::RootState,(u64,u64))>,u8>)
    where Capture:FnOnce(u64)->Result<H,u8>,Root:FnOnce(&H)->Option<crate::RootState>,
        Read:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,u8>,
    requires vstd::std_specs::btree::btree_map_inv(&recovered.roots),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        forall|owner:u64| #[trigger] recovered.roots@.contains_key(owner) ==>
            recovered.history@.contains_key(owner)
            && recovered.roots@[owner] == recovered.history@[owner].0,
        capture.requires((system,)),
        forall|h:&H| #[trigger] capture.ensures((system,),Ok(*h)) ==> root.requires((h,)),
        forall|h:&H,k:&[u8]| k@ == crate::hosted_mount_generation::mount_watermark_address()
            ==> #[trigger] read.requires((h,k)),
    ensures !recovered.roots@.contains_key(system) ==> out == Err(252u8),
        out matches Ok(Some((selected,floor))) ==> recovered.history@.contains_key(system)
        && selected == recovered.history@[system].0
        && exists|h:&H,k:&[u8],bytes:Vec<u8>|
            #[trigger] capture.ensures((system,),Ok(*h))
            && root.ensures((h,),Some(selected))
            && k@ == crate::hosted_mount_generation::mount_watermark_address()
            && #[trigger] read.ensures((h,k),Ok(Some(bytes)))
            && crate::mount_watermark_codec::decoded_mount_watermark(bytes@) == Some(floor),
{
    let installed = *recovered.roots.get(&system).ok_or(252u8)?;
    assert(recovered.history@.contains_key(system) && installed == recovered.history@[system].0);
    let (namespace,key) = crate::mount_watermark_codec::mount_watermark_location();
    let address = crate::encoding::composite(namespace,key);
    let key = address.as_slice();
    assert(key@ == crate::hosted_mount_generation::mount_watermark_address());
    assert forall|h:&H| #[trigger] capture.ensures((system,),Ok(*h))
        implies root.requires((h,)) && read.requires((h,key)) by {};
    let point = crate::hot_lookup::read_captured_point(system,key,capture,root,read);
    let ghost observed = point;
    let (selected,floor) = crate::mount_watermark_codec::decode_rooted_observation(
        point,254u8,
        |row:Option<Vec<u8>>| -> (out:Result<Option<(u64,u64)>,u8>)
            ensures out == match row {
                None => Ok(None),
                Some(bytes) => match crate::mount_watermark_codec::decoded_mount_watermark(bytes@) {
                    Some(value) => Ok(Some(value)),
                    None => Err(253),
                },
            },
        {crate::mount_watermark_codec::decode_mount_watermark_observation(Ok(row),253u8)},
    )?;
    let Some(floor) = floor else {return Ok(None);};
    if !crate::hot_lookup::same_root(selected,Some(installed)) {return Err(254);}
    proof {
        assert(observed is Ok);
        let (r,row) = observed->Ok_0;
        assert(r == Some(installed));
        let bytes = row->Some_0;
        let h = choose|h:&H| #[trigger] capture.ensures((system,),Ok(*h))
            && root.ensures((h,),r) && read.ensures((h,key),Ok(row));
        assert(read.ensures((h,key),Ok(Some(bytes))));
        assert(crate::mount_watermark_codec::decoded_mount_watermark(bytes@) == Some(floor));
        assert(exists|h:&H,k:&[u8],bytes:Vec<u8>|
            #[trigger] capture.ensures((system,),Ok(*h))
            && root.ensures((h,),Some(installed))
            && k@ == crate::hosted_mount_generation::mount_watermark_address()
            && #[trigger] read.ensures((h,k),Ok(Some(bytes)))
            && crate::mount_watermark_codec::decoded_mount_watermark(bytes@) == Some(floor));
    }
    Ok(Some((installed,floor)))
}

/// Read the watermark under inspected custody and pass it to the installed authority.
pub(super) fn first_lookup_after_captured_restart<H,Capture,Root,Read>(
    system: u64,
    recovery: Result<&crate::hosted_recovered_roots::Loaded<u64>,u8>,
    custody: u64, home: u64, inspection: Result<(),u8>, listener: Result<u64,u8>,
    claimed: bool, configured: Result<(),u8>, no_listener: u8,
    capture: Capture, root: Root, read: Read, old_id: &u128,
) -> (out: Result<(Option<(crate::RootState,(u64,u64))>,Option<u64>),u8>)
    where Capture: FnOnce(u64) -> Result<H,u8>,
        Root: FnOnce(&H) -> Option<crate::RootState>,
        Read: FnOnce(&H,&[u8]) -> Result<Option<Vec<u8>>,u8>,
    requires vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
        recovery matches Ok(store) ==> vstd::std_specs::btree::btree_map_inv(&store.roots),
        recovery matches Ok(store) ==> (forall|owner:u64| #[trigger] store.roots@.contains_key(owner)
            ==> store.history@.contains_key(owner) && store.roots@[owner] == store.history@[owner].0),
        capture.requires((system,)),
        forall|h:&H| #[trigger] capture.ensures((system,),Ok(*h)) ==> root.requires((h,)),
        forall|h:&H,k:&[u8]| k@ == crate::hosted_mount_generation::mount_watermark_address()
            ==> #[trigger] read.requires((h,k)),
    ensures recovery matches Err(error) ==> out == Err(error),
        recovery.is_ok() && (inspection is Err) ==> out == Err(inspection->Err_0),
        recovery matches Ok(store) && inspection.is_ok() && !store.roots@.contains_key(system)
            ==> out == Err(252u8),
        out matches Ok((watermark,row)) ==> row.is_none() && inspection.is_ok() && listener.is_ok()
            && claimed && configured.is_ok()
            && (recovery matches Ok(store) && store.roots@.contains_key(system)
            && (watermark matches Some((selected,floor)) ==> store.history@.contains_key(system)
            && selected == store.history@[system].0
            && exists|h:&H,k:&[u8],bytes:Vec<u8>|
                #[trigger] capture.ensures((system,),Ok(*h))
                && root.ensures((h,),Some(selected))
                && k@ == crate::hosted_mount_generation::mount_watermark_address()
                && #[trigger] read.ensures((h,k),Ok(Some(bytes)))
                && crate::mount_watermark_codec::decoded_mount_watermark(bytes@) == Some(floor))),
{
    let inspected = crate::native_recovered_store::recover_for_listener(
        recovery, custody, home,
        |_: &u64, _: &u64| -> (out: Result<(),u8>) ensures out == inspection, {inspection},
    )?;
    let store = *inspected.store();
    assert(recovery == Ok(store));
    assert forall|owner:u64| #[trigger] store.roots@.contains_key(owner)
        implies store.history@.contains_key(owner) && store.roots@[owner] == store.history@[owner].0 by {};
    let sample = boot_watermark_from_captured_owner_point(system,store,capture,root,read);
    let (_,_,endpoint,watermark) = inspected.with_observation(sample)?.bind(
        |_: &u64| -> (out: Result<u64,u8>) ensures out == listener, {listener},
    )?;
    let boot = crate::hosted_mount_boot_recovery::claim_listener_after_mount_boot(
        Ok(watermark),claimed,Some(endpoint),no_listener,
    )?;
    let ingress = boot.configure(
        |_: &Option<(crate::RootState,(u64,u64))>| -> (out: Result<(),u8>)
            ensures out == configured, { configured },
    )?;
    let (lookup,_) = ingress.start_on_bus(
        |_: &Option<(crate::RootState,(u64,u64))>| -> (bus: ()) ensures bus == (), {()},
        |selected: Option<(crate::RootState,(u64,u64))>, _: u64, _: (), _: ()|
            -> (out: Result<(Option<(crate::RootState,(u64,u64))>,Option<u64>),u8>)
            ensures out == Ok((selected,None)),
        {
            first_lookup_on_fresh_authority(selected,old_id)
        },
    );
    lookup
}

}
