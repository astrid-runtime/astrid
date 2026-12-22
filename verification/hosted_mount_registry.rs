//! Native registry row selection and conditional retirement.
use vstd::prelude::*;
use vstd::string::StringSliceAdditionalSpecFns;
use crate::hosted_mount_restart_policy::{RestartGroupView,RestartMountPolicy};

#[path = "../crates/astrid-capsule/src/profile_cache/policy_snapshot.rs"]
mod profile_policy_snapshot;
#[path = "hosted_mount_profile_invalidation.rs"]
pub(crate) mod hosted_mount_profile_invalidation;

verus! {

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

/// Carry the table and the returned row through the same checked entry consumption.
fn remove_selected_registry_map(
    entries: std::collections::BTreeMap<u128,u64>, registry: &u64, guard: &u64,
    id: &u128, selected: &u64,
) -> (out: (std::collections::BTreeMap<u128,u64>,bool))
    requires vstd::std_specs::btree::btree_map_inv(&entries),
        vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
    ensures vstd::std_specs::btree::btree_map_inv(&out.0),
        out.1 == (*registry == *guard && entries@.get(*id) == Some(*selected)),
        out.0@ == if out.1 {entries@.remove(*id)} else {entries@},
        forall|key:u128| key != *id ==> #[trigger] out.0@.get(key) == entries@.get(key),
{
    use std::collections::BTreeMap;
    use crate::mount_retirement::{matches_registry_removal,remove_occupied_registry_entry};
    use vstd::std_specs::btree::btree_map_inv;
    let owns = crate::mount_reservation::owns_registry_guard(
        registry, guard,
        |table: &u64, held: &u64| -> (same: bool) ensures same == (*table == *held),
        { *table == *held },
    );
    if !owns { return (entries,false); }
    let Some(row) = entries.get(id).copied() else {
        return (entries,false);
    };
    let ghost before = entries@;
    assert(before.get(*id) == Some(row));
    let occupied = (entries,*id,row);
    let removal = remove_occupied_registry_entry(
        occupied,
        |entry: &(BTreeMap<u128,u64>,u128,u64)| -> (matched: bool)
            ensures matched == (entry.1 == *id && entry.2 == *selected),
        {
            matches_registry_removal(id,&entry.1,selected,&entry.2,
                |wanted:&u128,actual:&u128| -> (same:bool) ensures same == (*wanted == *actual),
                { *wanted == *actual },
                |wanted:&u64,actual:&u64| -> (same:bool) ensures same == (*wanted == *actual),
                { *wanted == *actual },
            )
        },
        |entry: (BTreeMap<u128,u64>,u128,u64)|
            -> (removed: (BTreeMap<u128,u64>,(u128,u64)))
            requires btree_map_inv(&entry.0), entry.0@ == before, before.get(entry.1) == Some(entry.2),
            ensures btree_map_inv(&removed.0), removed.0@ == before.remove(entry.1),
                removed.1 == (entry.1,entry.2),
        {
            let (mut table,key,_) = entry;
            let row = table.remove(&key).unwrap();
            (table,(key,row))
        },
    );
    let (table, returned) = match removal {
        Ok((table,row)) => (table,Some(row)),
        Err((table,_,_)) => (table,None),
    };
    let confirmed = confirm_removed_registry_row(*id,*selected,returned);
    proof {
        assert forall|key:u128| key != *id implies
            #[trigger] table@.get(key) == before.get(key) by {}
    }
    (table,confirmed)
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
        |current: BTreeMap<u128,u64>, held: &u64, key: &u128, lease: &u64|
            -> (step: (BTreeMap<u128,u64>,bool))
            requires current == entries, held == guard, key == id, lease == selected,
            ensures btree_map_inv(&step.0),
                step.1 == (*registry == *held && current@.get(*key) == Some(*lease)),
                step.0@ == if step.1 {current@.remove(*key)} else {current@},
        {
            remove_selected_registry_map(current, registry, held, key, lease)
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
    let (published,first) = first_lookup_on_fresh_authority(install_fresh_mount_authority(held,watermark)?,first_key)?;
    Ok((store,held,endpoint,published,first))
}

type BootMountTable = std::collections::BTreeMap<u128,u64>;
type BootMountAuthority<W> = (u64, BootMountTable, W);
type RecoveredWatermark = Option<(crate::RootState,(u64,u64))>;
type RecoveredAuthority = BootMountAuthority<RecoveredWatermark>;

fn install_fresh_mount_authority<W>(source: u64, watermark: W)
    -> (out: Result<BootMountAuthority<W>,u8>)
    requires vstd::laws_cmp::obeys_cmp::<u128>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
    ensures out matches Ok((held,live,published)) && held == source && published == watermark
        && vstd::std_specs::btree::btree_map_inv(&live) && live@ == Map::empty(),
{
    use std::collections::BTreeMap;
    use vstd::std_specs::btree::btree_map_inv;
    let tables = crate::storage_lease_requester::initialize_mount_tables_from_source(
        &source,
        |held: &u64| -> (pending: (u64, ()))
            ensures pending == (*held, ()),
        { (*held, ()) },
        |held: &u64| -> (live: (u64, BTreeMap<u128,u64>))
            ensures live.0 == *held, btree_map_inv(&live.1), live.1@ == Map::empty(),
        { (*held, BTreeMap::new()) },
        |_: &(u64, ())| -> (empty: bool) ensures empty, { true },
        |live: &(u64,BTreeMap<u128,u64>)| -> (empty: bool)
            requires btree_map_inv(&live.1),
            ensures empty == live.1@.is_empty(),
        { live.1.is_empty() },
    );
    let ((pending_source,_),(live_source,live),published) =
        crate::storage_lease_requester::bind_fresh_mount_authority(
            tables.ok_or(255u8),watermark,
        )?;
    assert(pending_source == live_source && live_source == source);
    assert(btree_map_inv(&live) && live@ == Map::empty());
    Ok((live_source,live,published))
}

fn first_lookup_on_fresh_authority<W>(
    authority: BootMountAuthority<W>, first_key: &u128,
) -> (out: Result<(W,Option<u64>),u8>)
    requires vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
        vstd::std_specs::btree::btree_map_inv(&authority.1), !authority.1@.contains_key(*first_key),
    ensures out == Ok((authority.2,None)),
{
    use std::collections::BTreeMap;
    use vstd::std_specs::btree::btree_map_inv;
    let (_,live,published) = authority;
    let first = crate::storage_lease_requester::resolve_from_live_table(
        &live,first_key,
        |table:&BTreeMap<u128,u64>,key:&u128| -> (out:Option<u64>)
            requires btree_map_inv(table),
            ensures out == table@.get(*key),
        {
            crate::hosted_mount_admission::hosted_mount_registry_history::observe_mount_shard(
                table,key,
                |live: &BTreeMap<u128,u64>, id: &u128| -> (guard: Option<u64>)
                    requires btree_map_inv(live), live == table, id == key,
                    ensures guard == live@.get(*id),
                { match live.get(id) { Some(row) => Some(*row), None => None } },
                |guard: &u64| -> (row: u64) ensures row == *guard, { *guard },
                Ghost(table@), Ghost(|row: u64| row),
            )
        },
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
        out == Ok(None) ==> recovered.history@.contains_key(system)
        && exists|h:&H,k:&[u8]|
            #[trigger] capture.ensures((system,),Ok(*h))
            && root.ensures((h,),Some(recovered.history@[system].0))
            && k@ == crate::hosted_mount_generation::mount_watermark_address()
            && #[trigger] read.ensures((h,k),Ok(None)),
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
    let (_,floor) = crate::mount_watermark_codec::require_recovered_root(Some(installed),(selected,floor),254u8)?;
    let Some(floor) = floor else {
        proof {
            assert(observed == Ok((Some(installed),None)));
            let h = choose|h:&H| #[trigger] capture.ensures((system,),Ok(*h))
                && root.ensures((h,),Some(installed)) && read.ensures((h,key),Ok(None));
            assert(exists|header:&H,k:&[u8]|
                #[trigger] capture.ensures((system,),Ok(*header))
                && root.ensures((header,),Some(installed))
                && k@ == crate::hosted_mount_generation::mount_watermark_address()
                && #[trigger] read.ensures((header,k),Ok(None))) by {
                assert(capture.ensures((system,),Ok(*h)));
                assert(read.ensures((h,key),Ok(None)));
            }
        }
        return Ok(None);
    };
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

type RestartDirectory = std::collections::HashMap<u64,[u8;32]>;

/// The origin metadata carried with the native management request.
pub(super) type RestartSession<'a> = (u64,Option<[u8;32]>,Option<&'a str>,Option<u128>,&'a str,Option<u128>);

pub(super) struct RestartDevice<'a> {
    pub(super) fingerprint: &'a str,
    pub(super) generation: Option<u128>,
    pub(super) scoped: bool,
    pub(super) allow: &'a [&'a [u8]],
    pub(super) deny: &'a [&'a [u8]],
}

/// Resolved profile and group grants with registered device views.
pub(super) struct RestartProfile<'a> {
    pub(super) enabled: bool,
    pub(super) keypair: bool,
    pub(super) principal: RestartMountPolicy<'a>,
    pub(super) groups: RestartGroupView<'a>,
    pub(super) devices: &'a [RestartDevice<'a>],
}

impl RestartProfile<'_> {
    pub(super) open spec fn device_at(&self,key: &str,generation: Option<u128>,i:int) -> bool {
        &&& 0 <= i < self.devices.len()
        &&& self.devices@[i].generation == generation
        &&& forall|j:int| 0 <= j < self.devices.len() ==>
            ((#[trigger] self.devices@[j]).fingerprint@ == key@) == (j == i)
    }

    pub(super) open spec fn device_permits(&self,device: &RestartDevice<'_>,cap: Seq<u8>) -> bool {
        use crate::hosted_mount_restart_policy::matches_recovered_list;
        !matches_recovered_list(self.principal.revoked,cap)
            && (matches_recovered_list(self.principal.direct,cap) || self.groups.permits(cap))
            && (!device.scoped || (matches_recovered_list(device.allow,cap) && !matches_recovered_list(device.deny,cap)))
    }

    pub(super) open spec fn principal_permits(&self,cap: Seq<u8>) -> bool {
        use crate::hosted_mount_restart_policy::matches_recovered_list;
        !matches_recovered_list(self.principal.revoked,cap)
            && (matches_recovered_list(self.principal.direct,cap) || self.groups.permits(cap))
            && (!self.principal.scoped || (matches_recovered_list(self.principal.allow,cap)
                && !matches_recovered_list(self.principal.deny,cap)))
    }

    pub(super) open spec fn permits(&self,device: Option<&str>,generation: Option<u128>) -> bool {
        self.enabled && match device {
            None => generation.is_none() && self.principal_permits("self:storage:mount".spec_bytes()),
            Some(key) => self.keypair && exists|i:int|
                self.device_at(key,generation,i)
                && self.device_permits(&(#[trigger] self.devices@[i]),"self:storage:mount".spec_bytes()),
        }
    }
}

fn restart_device_fingerprint<'a,'b>(row: &'b RestartDevice<'a>) -> (out: &'b str)
    ensures out@ == row.fingerprint@,
{ row.fingerprint }

fn restart_device_generation(row: &RestartDevice<'_>) -> (out: Option<u128>)
    ensures out == row.generation,
{ row.generation }

/// Consult the capability view attached to the exact admitted device record.
fn restart_profile_allows(
    profile: &RestartProfile<'_>, groups: RestartGroupView<'_>, device: Option<&str>, generation: Option<u128>,
) -> (allowed: bool)
    requires groups == profile.groups, groups.ready(), vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
    ensures allowed == profile.permits(device,generation),
{
    use crate::device_registration::{active,observed,unique_at};
    let Some(key) = device else {
        return profile.enabled && generation.is_none() && profile.principal.allows_with_inherited(
            "self:storage:mount".as_bytes(),
            |name: &[u8]| -> (allowed: bool) ensures allowed == groups.permits(name@),
            { groups.allows(name) },
            Ghost(groups.permits("self:storage:mount".spec_bytes())),
        );
    };
    let rows = profile.devices;
    let selected = active(profile.enabled,profile.keypair,rows,key,generation,
        restart_device_fingerprint,restart_device_generation);
    assert forall|j:int,b:bool| 0 <= j < rows.len()
        && #[trigger] observed(restart_device_fingerprint,rows@[j],key,b)
        implies (rows@[j].fingerprint@ == key@) == b by {};
    if let Some(record) = selected {
        let ghost i = choose|i:int| unique_at(rows@,key,restart_device_fingerprint,i)
            && *record == rows@[i];
        assert(profile.device_at(key,generation,i));
        let policy = RestartMountPolicy::with_device_scope(
            profile.principal,record.scoped,record.allow,record.deny,
        );
        let allowed = policy.allows_with_inherited(
            "self:storage:mount".as_bytes(),
            |name: &[u8]| -> (allowed: bool) ensures allowed == groups.permits(name@),
            { groups.allows(name) },
            Ghost(groups.permits("self:storage:mount".spec_bytes())),
        );
        assert(allowed == profile.device_permits(record,"self:storage:mount".spec_bytes()));
        if !allowed {
            assert forall|j:int| 0 <= j < rows.len() && #[trigger] profile.device_at(key,generation,j)
                implies !profile.device_permits(&rows@[j],"self:storage:mount".spec_bytes()) by {
                assert(i == j);
            };
        }
        allowed
    } else {
        if profile.enabled && profile.keypair {
            assert forall|i:int| 0 <= i < rows.len()
                implies !#[trigger] profile.device_at(key,generation,i) by {
                if profile.device_at(key,generation,i) {
                    assert(observed(restart_device_fingerprint,rows@[i],key,true));
                    assert(!observed(restart_device_fingerprint,rows@[i],key,false));
                    assert forall|j:int| !observed(restart_device_fingerprint,#[trigger] rows@[j],key,true)
                        || j == i || j < 0 || j >= rows.len() by {};
                    assert forall|j:int,g:Option<u128>| unique_at(rows@,key,restart_device_fingerprint,j)
                        && restart_device_generation.ensures((&rows@[j],),g) implies g == generation by {
                        assert(observed(restart_device_fingerprint,rows@[j],key,true));
                        assert(j == i);
                    };
                }
            };
        }
        false
    }
}

/// The observations for one cold-cache attempt, after taking the write guard.
pub(super) struct RestartProfileLoad<'a> {
    pub(super) profiles: std::collections::BTreeMap<u64,&'a RestartProfile<'a>>,
    pub(super) loads: std::collections::BTreeMap<u64,u64>,
    pub(super) live_at_begin: std::collections::BTreeMap<u64,u64>,
    pub(super) allocated: u64,
    pub(super) loaded: &'a RestartProfile<'a>,
    pub(super) persisted: hosted_mount_profile_invalidation::RestartProfileEntry<'a,&'a RestartProfile<'a>>,
}

impl RestartProfileLoad<'_> {
    pub(super) open spec fn ticket(&self, caller: u64) -> u64 {
        self.live_at_begin@.get(caller).unwrap_or(self.allocated)
    }
}

/// Separate directory views for capture and the checks around policy.
pub(super) struct RestartMountAdmission<'a> {
    pub(super) capture: RestartDirectory,
    pub(super) before_policy: RestartDirectory,
    pub(super) profiles: std::collections::BTreeMap<u64,&'a RestartProfile<'a>>,
    pub(super) stale_load: Option<RestartProfileLoad<'a>>,
    pub(super) cache_miss: Option<RestartProfileLoad<'a>>,
    pub(super) default_caller: u64,
    pub(super) device_session: Option<(&'a str,&'a str,Option<u128>)>,
    pub(super) device_live_at_commit: bool,
    pub(super) publication: hosted_mount_profile_invalidation::RestartPublication,
    pub(super) decoded_mount: Result<(hosted_mount_profile_invalidation::RestartMountOperation,u128,Option<&'a str>),u8>,
    pub(super) profile_directory: u64,
    pub(super) profile_aliases: std::collections::BTreeMap<u64,&'a str>,
    pub(super) retiring: bool,
    pub(super) after_policy: RestartDirectory,
    pub(super) denied: u8,
}

impl RestartMountAdmission<'_> {
    pub(super) open spec fn directory_views_valid(&self) -> bool {
        vstd::std_specs::hash::hash_map_inv(&self.capture)
            && vstd::std_specs::hash::hash_map_inv(&self.before_policy)
            && vstd::std_specs::hash::hash_map_inv(&self.after_policy)
            && vstd::std_specs::btree::btree_map_inv(&self.profiles)
            && vstd::std_specs::btree::btree_map_inv(&self.profile_aliases)
            && (forall|caller:u64| #[trigger] self.profiles@.contains_key(caller)
                ==> self.profiles@[caller].groups.ready())
            && (self.stale_load matches Some(stale) ==>
                vstd::std_specs::btree::btree_map_inv(&stale.profiles)
                && vstd::std_specs::btree::btree_map_inv(&stale.loads)
                && vstd::std_specs::btree::btree_map_inv(&stale.live_at_begin)
                && (forall|caller:u64| #[trigger] stale.loads@.get(caller) != Some(stale.ticket(caller))))
            && (self.cache_miss matches Some(miss) ==>
                vstd::std_specs::btree::btree_map_inv(&miss.profiles)
                && vstd::std_specs::btree::btree_map_inv(&miss.loads)
                && vstd::std_specs::btree::btree_map_inv(&miss.live_at_begin)
                && miss.loaded.groups.ready()
                && (miss.persisted.document matches Ok(Some((_,Ok(profile)))) ==> profile.groups.ready())
                && (forall|caller:u64| #[trigger] miss.profiles@.contains_key(caller)
                    ==> miss.profiles@[caller].groups.ready()))
    }

    pub(super) open spec fn selected_profile(&self, caller: u64) -> Option<&RestartProfile<'_>> {
        if self.profiles@.contains_key(caller) {
            self.profiles@.get(caller)
        } else {
            match self.cache_miss {
                Some(miss) if miss.loads@.get(caller) == Some(miss.ticket(caller)) => {
                    let loaded = match self.profile_aliases@.get(caller) {
                        Some(owner) if miss.persisted.at(self.profile_directory,owner) =>
                            hosted_mount_profile_invalidation::document_result(miss.persisted.document,
                                if caller == self.default_caller { Ok(miss.loaded) } else { Err(self.denied) }).ok(),
                        _ => None,
                    };
                    match loaded {
                        Some(profile) => Some(miss.profiles@.get(caller).unwrap_or(profile)),
                        None => None,
                    }
                },
                _ => None,
            }
        }
    }

    pub(super) open spec fn permits(&self, session: RestartSession<'_>) -> bool {
        let (caller,transport_uid,device,generation,signed_alias,_) = session;
        let uid = if transport_uid.is_some() { transport_uid } else { self.capture@.get(caller) };
        self.profile_aliases@.get(caller) matches Some(alias) && alias@ == signed_alias@
            && (self.selected_profile(caller) matches Some(profile)
            && profile.permits(device,generation))
            && !self.retiring && match uid {
            None => true,
            Some(expected) => restart_binding_matches(expected,self.before_policy@.get(caller))
                && restart_binding_matches(expected,self.after_policy@.get(caller)),
        }
    }
}

pub(super) open spec fn restart_binding_matches(expected: [u8;32], observed: Option<[u8;32]>) -> bool {
    observed matches Some(uid) && uid@ == expected@
}

fn observe_restart_directory<'a>(directory: &'a RestartDirectory, caller: &u64)
    -> (out: Option<[u8;32]>)
    requires vstd::std_specs::hash::hash_map_inv(directory),
        vstd::std_specs::hash::obeys_key_model::<u64>(), vstd::laws_eq::obeys_concrete_eq::<u64>(),
    ensures out == directory@.get(*caller),
{
    crate::principal_binding::observe_alias_uid(directory,caller,
        |view: &'a RestartDirectory| -> (aliases: &'a RestartDirectory)
            requires view == directory,
            ensures aliases == view,
        { view },
        Ghost(|view: RestartDirectory| view@),
    )
}

/// Model bound_uid from a directory view using the production read and comparison.
fn restart_uid_is_bound(
    directory: &RestartDirectory, caller: &u64, expected: [u8;32],
) -> (bound: bool)
    requires vstd::std_specs::hash::hash_map_inv(directory),
        vstd::std_specs::hash::obeys_key_model::<u64>(), vstd::laws_eq::obeys_concrete_eq::<u64>(),
    ensures bound == restart_binding_matches(expected,directory@.get(*caller)),
{
    let Some(current) = observe_restart_directory(directory,caller)
        else { return false; };
    crate::principal_binding::select(Some(expected),current).is_some()
}

/// The native allocation adapter supplies a fresh identity on a miss.
/// A held live allocation is reused when the same caller begins another load.
fn restart_begin_profile_load(
    live: &std::collections::BTreeMap<u64,u64>, caller: u64, allocated: u64,
) -> (token:u64)
    requires vstd::std_specs::btree::btree_map_inv(live),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
    ensures token == live@.get(caller).unwrap_or(allocated),
{
    profile_policy_snapshot::begin_profile_load(
        live,&caller,
        |held: &&std::collections::BTreeMap<u64,u64>, alias: &u64| -> (out:Option<u64>)
            requires *held == live, *alias == caller,
            ensures out == live@.get(*alias),
        {
            match held.get(alias) {
                Some(token) => Some(*token),
                None => None,
            }
        },
        |_: &std::collections::BTreeMap<u64,u64>, _: &u64| -> (out:u64)
            ensures out == allocated,
        { allocated },
        Ghost(live@.get(caller)),
        Ghost(|out:u64| out == allocated),
    )
}

/// A fresh load keeps the first profile published for this caller. A retired
/// load cannot contribute a profile even if the same caller has a new ticket.
fn restart_publish_loaded_profile<P: Copy>(
    profiles: &std::collections::BTreeMap<u64,P>,
    loads: &std::collections::BTreeMap<u64,u64>,
    caller: u64, ticket: u64, loaded: P,
) -> (out: Option<P>)
    requires
        vstd::std_specs::btree::btree_map_inv(profiles),
        vstd::std_specs::btree::btree_map_inv(loads),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
    ensures out == if loads@.get(caller) == Some(ticket) {
        Some(profiles@.get(caller).unwrap_or(loaded))
    } else { None },
{
    profile_policy_snapshot::publish_current_profile(
        (profiles,loads),(caller,ticket),loaded,
        |held: &(&std::collections::BTreeMap<u64,P>,&std::collections::BTreeMap<u64,u64>),
            load: &(u64,u64)| -> (current: bool)
            requires *held == (profiles,loads), *load == (caller,ticket),
            ensures current == (held.1@.get(load.0) == Some(load.1)),
        {
            profile_policy_snapshot::current_load_token(
                &load.0,Some(&load.1),
                |alias: &u64| -> (entry: Option<&u64>)
                    requires *alias == load.0,
                    ensures held.1@.get(*alias) == match entry { Some(row) => Some(*row), None => None },
                { held.1.get(alias) },
                |entry: &u64,retained: &u64| -> (matches_token: bool)
                    ensures matches_token == (*entry == *retained),
                { *entry == *retained },
                Ghost(held.1@.get(load.0) == Some(load.1)),
            )
        },
        |held: (&std::collections::BTreeMap<u64,P>,&std::collections::BTreeMap<u64,u64>),
            load: (u64,u64), candidate: P| -> (selected: P)
            requires held == (profiles,loads), load == (caller,ticket),
            ensures selected == held.0@.get(load.0).unwrap_or(candidate),
        {
            match held.0.get(&load.0) {
                Some(resident) => *resident,
                None => candidate,
            }
        },
        Ghost(loads@.get(caller) == Some(ticket)),
        Ghost(|selected: P| selected == profiles@.get(caller).unwrap_or(loaded)),
    )
}

fn admit_restart_mount(
    session: RestartSession<'_>, admission: &RestartMountAdmission<'_>,
) -> (out: Result<Option<[u8;32]>,u8>)
    requires admission.directory_views_valid(),
        vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        vstd::std_specs::hash::obeys_key_model::<u64>(), vstd::laws_eq::obeys_concrete_eq::<u64>(),
    ensures out.is_ok() == admission.permits(session),
        out matches Ok(uid) ==> uid == if session.1.is_some() {
            session.1
        } else { admission.capture@.get(session.0) },
{
    let (caller,transport_uid,device,generation,signed_alias,_) = session;
    use crate::management_caller_uid::{capture_mount,check,finish_management,mount_admission_uid};
    hosted_mount_profile_invalidation::resolve_routed_profile_alias(admission,caller,signed_alias)?;
    let captured = capture_mount(true,&caller,transport_uid,
        |alias: &u64| -> (out: Option<[u8;32]>)
            requires *alias == caller,
            ensures out == admission.capture@.get(*alias),
        { observe_restart_directory(&admission.capture,alias) },
    );
    let uid = mount_admission_uid(captured,transport_uid);
    if !check(&caller,uid,
        |alias: &u64, expected: [u8;32]| -> (valid: bool)
            ensures valid == restart_binding_matches(expected,admission.before_policy@.get(*alias)),
        { restart_uid_is_bound(&admission.before_policy,alias,expected) },
    ) { return Err(admission.denied); }
    let profile = profile_policy_snapshot::resolve_current_profile(
        &caller,false,
        |alias: &u64,retried: bool| -> (out: Result<(bool,Option<&RestartProfile<'_>>),u8>)
            requires *alias == caller,
                admission.stale_load matches Some(stale) ==> stale.loads@.get(*alias) != Some(stale.ticket(*alias)),
            ensures match out {
                Ok((next,None)) => !retried && next,
                Ok((_,Some(profile))) => admission.selected_profile(*alias) == Some(profile),
                Err(error) => error == admission.denied && admission.selected_profile(*alias).is_none(),
            },
        {
            if !retried {
                if let Some(stale) = &admission.stale_load {
                    let ticket = restart_begin_profile_load(&stale.live_at_begin,*alias,stale.allocated);
                    let rejected = restart_publish_loaded_profile(
                        &stale.profiles,&stale.loads,*alias,ticket,stale.loaded,
                    );
                    assert(rejected.is_none());
                    return Ok((true,rejected));
                }
            }
            let hit = profile_policy_snapshot::snapshot_cached_profile(
                &admission.profiles,alias,
                |held: &std::collections::BTreeMap<u64,&RestartProfile<'_>>, routed: &u64|
                    -> (out: Option<&&RestartProfile<'_>>)
                    requires held == &admission.profiles, *routed == *alias,
                    ensures held@.get(*routed) == match out { Some(value) => Some(*value), None => None },
                { held.get(routed) },
                |found: &&RestartProfile<'_>| -> (retained: &RestartProfile<'_>)
                    ensures retained == *found,
                { *found },
                Ghost(admission.profiles@.get(*alias)),
                Ghost(|selected: &RestartProfile<'_>,retained: &RestartProfile<'_>| selected == retained),
            );
            let selected = match hit {
                Some(profile) => Some(profile),
                None => match &admission.cache_miss {
                    Some(miss) => {
                        let ticket = restart_begin_profile_load(&miss.live_at_begin,*alias,miss.allocated);
                        hosted_mount_profile_invalidation::read_and_publish_restart_entry(
                            miss,*alias,admission.default_caller,admission.profile_directory,
                            admission.profile_aliases.get(alias).copied(),ticket,admission.denied,
                        )
                    },
                    None => None,
                },
            };
            match selected {
                Some(profile) => Ok((retried,Some(profile))),
                None => Err(admission.denied),
            }
        },
        Ghost(|_: bool| true),
        Ghost(|out: Result<&RestartProfile<'_>,u8>| out == match admission.selected_profile(caller) {
            Some(profile) => Ok(profile),
            None => Err(admission.denied),
        }),
    )?;
    let (profile,groups) = profile_policy_snapshot::bind_profile_groups(
        &profile,
        |resolved: &&RestartProfile<'_>| -> (retained: &RestartProfile<'_>)
            ensures retained == *resolved,
        { *resolved },
        || -> (groups: RestartGroupView<'_>) ensures groups == profile.groups,
        { profile.groups },
    );
    if !restart_profile_allows(profile,groups,device,generation) { return Err(admission.denied); }
    let live = finish_management(&caller,uid,admission.retiring,
        |alias: &u64, expected: [u8;32]| -> (valid: bool)
            ensures valid == restart_binding_matches(expected,admission.after_policy@.get(*alias)),
        { restart_uid_is_bound(&admission.after_policy,alias,expected) },
    );
    if live.is_err() { return Err(admission.denied); }
    Ok(uid)
}

pub(super) type RestartReplyRecipient = (Option<u128>,Option<[u8;32]>);
pub(super) type RestartTerminalReply = (String,(Option<String>,Result<u64,u8>,Option<()>),RestartReplyRecipient);

pub(super) open spec fn reply_id_matches(request_id: Option<&str>, correlation: &Option<String>) -> bool {
    match request_id {
        Some(id) => *correlation matches Some(owned) && owned@ == id@,
        None => correlation.is_none(),
    }
}

/// Read the watermark under inspected custody and pass it to the installed authority.
pub(super) fn first_lookup_after_captured_restart<H,Capture,Root,Read>(
    system: u64,
    recovery: Result<&crate::hosted_recovered_roots::Loaded<u64>,u8>,
    custody: u64, home: u64, inspection: Result<(),u8>, listener: Result<u64,u8>,
    claimed: bool, configured: Result<(),u8>, no_listener: u8,
    capture: Capture, root: Root, read: Read, old_id: &u128,
    actual_topic: &str, expected_topic: &str, requested: u128, wrong_route: u8,
    session: RestartSession<'_>, sequence: u64, subscribed: bool,
    admission: &RestartMountAdmission<'_>,
) -> (out: Result<(Option<(crate::RootState,(u64,u64))>,Option<u64>,RestartTerminalReply),u8>)
    where Capture: FnOnce(u64) -> Result<H,u8>,
        Root: FnOnce(&H) -> Option<crate::RootState>,
        Read: FnOnce(&H,&[u8]) -> Result<Option<Vec<u8>>,u8>,
    requires admission.directory_views_valid(),
        vstd::std_specs::hash::obeys_key_model::<u64>(), vstd::laws_eq::obeys_concrete_eq::<u64>(),
        vstd::laws_cmp::obeys_cmp::<u64>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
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
        out matches Ok((watermark,row,handler)) ==> row.is_none() && handler.1.1 == Err(admission.denied) && handler.1.2.is_none() && handler.2 == (session.5,session.1) && inspection.is_ok() && listener.is_ok()
            && claimed && configured.is_ok()
            && subscribed && !crate::admin_request_route::response_topic(vstd::utf8::encode_utf8(actual_topic@)) && actual_topic@ == expected_topic@ && (admission.decoded_mount matches Ok((op,id,request_id)) && id == *old_id && expected_topic@ == "astrid.v1.admin."@ + op.suffix()
                && handler.0@ == "astrid.v1.admin.response."@ + op.suffix() && reply_id_matches(request_id, &handler.1.0))
            && admission.permits(session) && admission.publication.ready() && (admission.device_session.is_none() || admission.device_live_at_commit)
            && hosted_mount_profile_invalidation::restart_device_matches(session,admission.device_session)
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
    let authority = install_fresh_mount_authority(custody,watermark)?;
    let ghost installed = authority;
    let boot = crate::hosted_mount_boot_recovery::claim_listener_after_mount_boot(
        Ok(authority),claimed,Some(endpoint),no_listener,
    )?;
    let ingress = boot.configure(
        |_: &RecoveredAuthority| -> (out: Result<(),u8>)
            ensures out == configured, { configured },
    )?;
    let (lookup,_) = ingress.start_on_bus(
        |_: &RecoveredAuthority| -> (bus: ()) ensures bus == (), {()},
        |selected: RecoveredAuthority, _: u64, _: (), _: ()|
            -> (out: Result<(RecoveredWatermark,Option<u64>,RestartTerminalReply),u8>)
            requires selected == installed,
            ensures out.is_ok() == (subscribed && !crate::admin_request_route::response_topic(vstd::utf8::encode_utf8(actual_topic@)) && actual_topic@ == expected_topic@
                && (admission.decoded_mount matches Ok((op,id,_)) && id == *old_id && expected_topic@ == "astrid.v1.admin."@ + op.suffix()) && admission.permits(session)
                && admission.publication.ready() && (admission.device_session.is_none() || admission.device_live_at_commit)
                && hosted_mount_profile_invalidation::restart_device_matches(session,admission.device_session)),
                out matches Ok((mark,entry,reply)) ==> mark == selected.2 && entry.is_none() && reply.1.1 == Err(admission.denied) && reply.1.2.is_none() && reply.2 == (session.5,session.1)
                    && (admission.decoded_mount matches Ok((op,_,request_id)) && reply.0@ == "astrid.v1.admin.response."@ + op.suffix() && reply_id_matches(request_id, &reply.1.0)),
        {
            let Ok(((operation,mount_id,request_id),stamp,delivered)) = hosted_mount_profile_invalidation::route_retired_mount_event(
                actual_topic,expected_topic,requested,&session,admission.device_session,sequence,subscribed,admission.device_live_at_commit,&admission.publication,admission.decoded_mount,wrong_route,
            ) else { return Err(wrong_route); };
            assert(stamp == session && delivered == sequence);
            if mount_id != *old_id { return Err(wrong_route); }
            admit_restart_mount(stamp,admission)?;
            let (watermark,entry) = first_lookup_on_fresh_authority(selected,&mount_id)?;
            let handler_result = hosted_mount_profile_invalidation::refuse_decoded_mount(operation,Ok(entry),admission.denied);
            let reply = hosted_mount_profile_invalidation::render_restart_refusal(handler_result,admission.denied);
            let correlation = crate::admin_request_route::capture_request_id(request_id);
            let reply_topic = crate::admin_request_route::reply_topic(operation.topic_suffix());
            let envelope = hosted_mount_profile_invalidation::wrap_restart_refusal(correlation,reply);
            let recipient = crate::hosted_broker_reply::reply_recipient::capture_reply_recipient(stamp.5,stamp.1);
            Ok((watermark,entry,(reply_topic,envelope,recipient)))
        },
    );
    lookup
}

}
