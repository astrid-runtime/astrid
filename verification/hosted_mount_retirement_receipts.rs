//! Bind mount resource cleanup and registry removal to retirement receipts.
use vstd::prelude::*;

verus! {

// The actual endpoint failure must reach the receipt boundary without registry removal.
fn failed_endpoint_cannot_acknowledge_mount_retirement<Prepare, Manifest, Root, Remove>(
    id: u64, root: u64, endpoint: u64, error: String, prepare: Prepare, manifest: Manifest,
    directory: Root, remove: Remove,
) -> (receipt: Result<u64, String>)
    where Prepare: FnOnce(&u64) -> Result<(), String>, Manifest: FnOnce(&u64) -> Result<(), String>,
        Root: FnOnce(&u64) -> Result<(), String>, Remove: FnOnce(&u64, &u64) -> Result<(), String>,
    ensures receipt == Err(error),
{
    crate::mount_retirement::cleanup_and_acknowledge(
        id, &root, crate::mount_retirement::RegistryObservation::Selected, String::new(),
        |selected: &u64| -> (outcome: Result<(), String>)
            requires *selected == root,
            ensures outcome == Err(error),
        {
            crate::mount_retirement::cleanup_mount_resources(
                selected, &endpoint,
                |actual: &u64| -> (res: Result<(), String>)
                    requires *actual == endpoint, ensures res == Err(error),
                { Err(error) },
                prepare, manifest, directory,
            )
        },
        remove,
    )
}

// Once the endpoint is absent, failure to prepare the resource directory
// still stops retirement. Windows uses this stage to retire the private lock.
fn failed_transaction_lock_retirement_withholds_receipt<Manifest, Root, Remove>(
    id: u64, root: u64, failure: String, manifest: Manifest, directory: Root, remove: Remove,
) -> (receipt: Result<u64, String>)
    where Manifest: FnOnce(&u64) -> Result<(), String>, Root: FnOnce(&u64) -> Result<(), String>,
        Remove: FnOnce(&u64, &u64) -> Result<(), String>,
    ensures receipt == Err(failure),
{
    use crate::mount_retirement::{RegistryObservation, cleanup_and_acknowledge, cleanup_mount_resources};
    cleanup_and_acknowledge(id, &root, RegistryObservation::Selected, String::new(),
        |selected: &u64| -> (outcome: Result<(), String>)
            requires *selected == root
            ensures outcome == Err(failure)
        {
            cleanup_mount_resources(selected, &root,
                |_: &u64| -> (out: Result<(), String>) ensures out == Ok(()) { Ok(()) },
                |path: &u64| -> (prepared: Result<(), String>)
                    requires *path == root
                    ensures prepared == Err(failure)
                { Err(failure) },
                manifest, directory,
            )
        },
        remove,
    )
}

// An absent endpoint on retry permits cleanup of the same root and acknowledgement
// only after removal of the selected registry allocation has been confirmed.
fn retry_acknowledges_only_the_selected_mount(
    id: u64, lease: u64, removed: bool,
) -> (receipt: Result<u64, String>)
    ensures receipt.is_ok() == removed,
        receipt matches Ok(confirmed) ==> confirmed == id,
{
    use crate::mount_retirement::{
        RegistryObservation, absent_is_removed, cleanup_and_acknowledge,
        confirm_registry_removal, cleanup_mount_resources,
    };
    cleanup_and_acknowledge(
        id, &lease, RegistryObservation::Selected, String::new(),
        |selected: &u64| -> (result: Result<(), String>)
            requires *selected == lease,
            ensures result == Ok(()),
        {
            cleanup_mount_resources(
                selected, &lease,
                |endpoint: &u64| -> (result: Result<(), String>)
                    requires *endpoint == lease, ensures result == Ok(()),
                {
                    absent_is_removed(Err(String::new()), |_: &String| -> (out: bool) ensures out, { true })
                },
                |root: &u64| -> (result: Result<(), String>)
                    requires *root == lease, ensures result == Ok(()) { Ok(()) },
                |root: &u64| -> (result: Result<(), String>)
                    requires *root == lease, ensures result == Ok(()) { Ok(()) },
                |root: &u64| -> (result: Result<(), String>)
                    requires *root == lease, ensures result == Ok(()) { Ok(()) },
            )
        },
        |key: &u64, selected: &u64| -> (result: Result<(), String>)
            requires *key == id, *selected == lease,
            ensures result.is_ok() == removed,
        {
            let result = confirm_registry_removal(
                key, selected,
                |actual: &u64, allocation: &u64| -> (done: bool)
                    requires *actual == id, *allocation == lease,
                    ensures done == removed { removed },
                || String::new(),
            );
            assert(result.is_ok() == removed);
            result
        },
    )
}

// The Windows retry must pass the fresh observation before taking the
// already-absent endpoint path and removing the original registry allocation.
fn windows_endpoint_retry_acknowledges_only_the_selected_mount(
    endpoint: Result<(), String>, id: u64, lease: u64, removed: bool,
) -> (receipt: Result<u64, String>)
    ensures match endpoint {
        Err(error) => receipt == Err(error),
        Ok(()) => receipt.is_ok() == removed,
    },
    receipt matches Ok(confirmed) ==> confirmed == id,
{
    let (id, lease) = crate::mount_retirement::endpoint_observed(endpoint, (id, lease))?;
    retry_acknowledges_only_the_selected_mount(id, lease, removed)
}

// A stale retry cannot touch either allocation once its registry slot was replaced.
fn replaced_slot_refuses_mount_retry_before_resource_cleanup<Cleanup, Remove>(
    id: u64, original: u64, replacement: u64, replaced: String,
    cleanup: Cleanup, remove: Remove,
) -> (receipt: Result<u64, String>)
    where Cleanup: FnOnce(&u64) -> Result<(), String>,
        Remove: FnOnce(&u64, &u64) -> Result<(), String>,
    requires original != replacement,
    ensures receipt == Err(replaced),
{
    use crate::mount_retirement::{RegistryObservation, cleanup_and_acknowledge};
    let observed = RegistryObservation::observe(
        Some(replacement),
        &original,
        |current: &u64, selected: &u64| -> (matches: bool)
            ensures matches == (*current == *selected) { *current == *selected },
    );
    cleanup_and_acknowledge(id, &original, observed, replaced, cleanup, remove)
}

// Exercise the production observation helper with the current allocation
// from the exact registry key while the pending-issues lock is held.
fn observed_native_replacement_refuses_retirement<Lookup, Cleanup, Remove>(
    id: u128, original: u64, replacement: u64, replaced: String,
    lookup: Lookup, cleanup: Cleanup, remove: Remove,
) -> (receipt: Result<u128, String>)
    where Lookup: FnOnce(&u128) -> Option<u64>,
        Cleanup: FnOnce(&u64) -> Result<(), String>,
        Remove: FnOnce(&u128, &u64) -> Result<(), String>,
    requires
        original != replacement,
        lookup.requires((&id,)),
        forall|observed: Option<u64>| #[trigger] lookup.ensures((&id,), observed)
            ==> observed == Some(replacement),
        cleanup.requires((&original,)),
        cleanup.ensures((&original,), Ok(())) ==> remove.requires((&id, &original)),
    ensures receipt == Err(replaced), lookup.ensures((&id,), Some(replacement)),
{
    use crate::mount_retirement::{RegistryObservation, observe_cleanup_and_acknowledge};
    observe_cleanup_and_acknowledge(
        id, &original,
        |actual: &u128, selected: &u64| -> (observation: RegistryObservation)
            requires *actual == id, *selected == original,
            ensures observation is Replacement, lookup.ensures((actual,), Some(replacement)),
        {
            let current = lookup(actual);
            assert(lookup.ensures((actual,), current));
            RegistryObservation::observe(
                current, selected,
                |stored: &u64, retiring: &u64| -> (same: bool)
                    ensures same == (*stored == *retiring)
                { *stored == *retiring },
            )
        },
        replaced, cleanup, remove,
    )
}

// A successful receipt for an observed live allocation requires
// cleaning that allocation and confirming removal of the same key.
fn retire_observed_native_mount<Table, Guard, Lookup, Cleanup, Remove>(
    table: &Table, guard: &Guard, id: u128, allocation: u64, replaced: String,
    lookup: Lookup, cleanup: Cleanup, remove: Remove,
) -> (receipt: Result<u128, String>)
    where Lookup: FnOnce(&Table, &Guard, &u128) -> Option<u64>,
        Cleanup: FnOnce(&Table, &Guard, &u64) -> Result<(), String>,
        Remove: FnOnce(&Table, &Guard, &u128, &u64) -> Result<(), String>,
    requires
        lookup.requires((table, guard, &id,)),
        forall|observed: Option<u64>| #[trigger] lookup.ensures((table, guard, &id,), observed)
            ==> observed == Some(allocation),
        cleanup.requires((table, guard, &allocation,)),
        cleanup.ensures((table, guard, &allocation,), Ok(())) ==> remove.requires((table, guard, &id, &allocation)),
    ensures
        lookup.ensures((table, guard, &id,), Some(allocation)),
        receipt matches Ok(retired) ==> retired == id
            && cleanup.ensures((table, guard, &allocation,), Ok(()))
            && remove.ensures((table, guard, &id, &allocation), Ok(())),
{
    use crate::mount_retirement::{RegistryObservation, observe_locked_cleanup_and_acknowledge};
    observe_locked_cleanup_and_acknowledge(
        table, guard, id, &allocation,
        |live: &Table, held: &Guard, actual: &u128, selected: &u64| -> (observation: RegistryObservation)
            requires *live == *table, *held == *guard, *actual == id, *selected == allocation,
            ensures observation is Selected, lookup.ensures((live, held, actual,), Some(allocation)),
        {
            let current = lookup(live, held, actual);
            assert(lookup.ensures((live, held, actual,), current));
            RegistryObservation::observe(
                current, selected,
                |stored: &u64, retiring: &u64| -> (same: bool)
                    ensures same == (*stored == *retiring)
                { *stored == *retiring },
            )
        },
        replaced, cleanup, remove,
    )
}

// Connect the successful receipt to an exact lookup after removal.
// Removal and readback complete under the same guard before receipt issuance.
pub(crate) fn observed_native_retirement_leaves_key_absent<Table, Guard, Lookup, Cleanup, Remove, Missing, ReadAfter>(
    table: &Table, guard: &Guard, id: u128, allocation: u64, replaced: String,
    Ghost(before): Ghost<Map<u128, u64>>, Ghost(after): Ghost<Map<u128, u64>>,
    lookup: Lookup, cleanup: Cleanup, remove: Remove, missing: Missing, read_after: ReadAfter,
) -> (result: Result<(u128, Option<u64>), String>)
    where Lookup: FnOnce(&Table, &Guard, &u128) -> Option<u64>,
        Cleanup: FnOnce(&Table, &Guard, &u64) -> Result<(), String>,
        Remove: FnOnce(&Table, &Guard, &u128, &u64) -> bool, Missing: FnOnce() -> String,
        ReadAfter: FnOnce(&Table, &Guard, &u128) -> Option<u64>,
    requires
        lookup.requires((table, guard, &id,)),
        forall|observed: Option<u64>| #[trigger] lookup.ensures((table, guard, &id,), observed)
            ==> observed == Some(allocation),
        cleanup.requires((table, guard, &allocation,)),
        cleanup.ensures((table, guard, &allocation,), Ok(())) ==> remove.requires((table, guard, &id, &allocation)),
        remove.ensures((table, guard, &id, &allocation), false) ==> missing.requires(()),
        forall|removed: bool| #[trigger] remove.ensures((table, guard, &id, &allocation), removed)
            ==> removed == (before.get(id) == Some(allocation))
                && after == (if removed { before.remove(id) } else { before }),
        after.get(id).is_none() ==> read_after.requires((table, guard, &id)),
        forall|observed: Option<u64>| #[trigger] read_after.ensures((table, guard, &id), observed)
            ==> observed == after.get(id),
    ensures
        result.is_ok() ==> result == Ok((id, None))
            && cleanup.ensures((table, guard, &allocation,), Ok(()))
            && after == before.remove(id)
            && after.get(id).is_none()
            && read_after.ensures((table, guard, &id), None),
{
    let remove_exact = |registry: &Table, held: &Guard, key: &u128, selected: &u64| -> (removed: Result<(), String>)
        requires *registry == *table, *held == *guard, *key == id, *selected == allocation,
            remove.requires((registry, held, key, selected)),
        ensures removed.is_ok() ==> after == before.remove(id) && after.get(id).is_none()
            && read_after.ensures((registry, held, key), None),
    {
        crate::mount_retirement::confirm_locked_registry_retirement(
            registry, held, key, selected, remove,
            |live: &Table, locked: &Guard, actual: &u128| -> (absent: bool)
                requires *live == *table, *locked == *guard, *actual == id,
                    remove.ensures((live, locked, actual, selected), true),
                ensures absent, read_after.ensures((live, locked, actual), None),
            {
                assert(after == before.remove(id));
                let observed = read_after(live, locked, actual);
                assert(observed.is_none());
                observed.is_none()
            },
            missing,
            || -> (error: String) requires false { String::new() },
        )
    };
    let retired = retire_observed_native_mount(
        table, guard, id, allocation, replaced, lookup, cleanup, remove_exact,
    )?;
    Ok((retired, None))
}

// A foreign reservation guard cannot observe or clean the selected paths.
fn retire_only_under_the_registry_guard<Table, Guard, Observe, Cleanup, Remove>(
    table: &Table, guard: &Guard, registry: u64, locked_registry: u64,
    id: u128, lease: &u64, observe: Observe, cleanup: Cleanup, remove: Remove,
    foreign: String, replaced: String,
) -> (out: Result<u128, String>)
    where Observe: FnOnce(&Table, &Guard, &u128, &u64) -> crate::mount_retirement::RegistryObservation,
        Cleanup: FnOnce(&Table, &Guard, &u64) -> Result<(), String>,
        Remove: FnOnce(&Table, &Guard, &u128, &u64) -> Result<(), String>,
    requires
        registry == locked_registry ==> observe.requires((table, guard, &id, lease)),
        registry == locked_registry ==> cleanup.requires((table, guard, lease)),
        registry == locked_registry && cleanup.ensures((table, guard, lease), Ok(()))
            ==> remove.requires((table, guard, &id, lease)),
        forall|observation: crate::mount_retirement::RegistryObservation|
            #[trigger] observe.ensures((table, guard, &id, lease), observation)
                ==> observation is Selected,
    ensures registry != locked_registry ==> out == Err(foreign),
        out.is_ok() ==> registry == locked_registry && out == Ok(id)
            && cleanup.ensures((table, guard, lease), Ok(()))
            && remove.ensures((table, guard, &id, lease), Ok(())),
{
    let matches = crate::mount_reservation::admits_registry_guard(registry == locked_registry);
    crate::mount_retirement::cleanup_under_owning_registry_guard(
        matches, table, guard, id, lease, observe, replaced, cleanup, remove,
        |_: &u128| -> (error: String) ensures error == foreign { foreign },
    )
}

// Model DashMap's conditional removal while its shard is held.
// The write-side predicate selects an allocation, not just a key.
proof fn conditional_mount_removal_preserves_unselected_entries<L>(
    before: Map<u128, L>, after: Map<u128, L>, id: u128, allocation: L, removed: bool,
)
    requires
        removed == (before.get(id) == Some(allocation)),
        after == if removed { before.remove(id) } else { before },
    ensures
        removed ==> after.get(id).is_none(),
        !removed ==> after == before,
        forall|key: u128| key != id ==> #[trigger] after.get(key) == before.get(key),
{
    assert forall|key: u128| key != id implies #[trigger] after.get(key) == before.get(key) by {
        if removed {
            assert(after.contains_key(key) == before.contains_key(key));
        }
    };
}

// The native removal callback reports the transition while holding
// the write guard for the selected key.
fn confirm_native_mount_registry_delta<L, E, Remove, Missing>(
    id: u128, lease: &L, Ghost(before): Ghost<Map<u128, L>>, Ghost(after): Ghost<Map<u128, L>>,
    remove: Remove, missing: Missing,
) -> (result: Result<(), E>)
    where Remove: FnOnce(&u128, &L) -> bool, Missing: FnOnce() -> E,
    requires
        remove.requires((&id, lease)),
        remove.ensures((&id, lease), false) ==> missing.requires(()),
        forall|removed: bool| #[trigger] remove.ensures((&id, lease), removed)
            ==> removed == (before.get(id) == Some(*lease))
                && after == (if removed { before.remove(id) } else { before }),
    ensures
        result.is_ok() ==> after.get(id).is_none(),
        result.is_err() ==> after == before,
        forall|key: u128| key != id ==> #[trigger] after.get(key) == before.get(key),
{
    let result = crate::mount_retirement::confirm_registry_removal(&id, lease, remove, missing);
    proof {
        conditional_mount_removal_preserves_unselected_entries(
            before, after, id, *lease, result.is_ok(),
        );
    }
    result
}

// A successful wait for the original pipe to disappear cannot authorize
// removal when the registry now contains a different allocation.
fn windows_endpoint_retry_refuses_replacement<Cleanup, Remove>(
    endpoint: Result<(), String>, id: u64, original: u64, replacement: u64,
    replaced: String, cleanup: Cleanup, remove: Remove,
) -> (receipt: Result<u64, String>)
    where Cleanup: FnOnce(&u64) -> Result<(), String>,
        Remove: FnOnce(&u64, &u64) -> Result<(), String>,
    requires original != replacement,
    ensures receipt == match endpoint {
        Err(error) => Err(error), Ok(()) => Err(replaced),
    },
{
    let (id, original) = crate::mount_retirement::endpoint_observed(endpoint, (id, original))?;
    replaced_slot_refuses_mount_retry_before_resource_cleanup(
        id, original, replacement, replaced, cleanup, remove,
    )
}

fn unconfirmed_native_removal_refuses_mount_receipt(
    id: u64, lease: u64, missing: String,
) -> (receipt: Result<u64, String>)
    ensures receipt == Err(missing),
{
    use crate::mount_retirement::{RegistryObservation, cleanup_and_acknowledge, confirm_registry_removal};
    cleanup_and_acknowledge(id, &lease, RegistryObservation::Selected, String::new(),
        |_: &u64| -> (out: Result<(), String>) ensures out.is_ok() { Ok(()) },
        |key: &u64, selected: &u64| -> (out: Result<(), String>)
            requires *key == id, *selected == lease
            ensures out == Err(missing)
        {
            confirm_registry_removal(key, selected,
                |actual: &u64, allocation: &u64| -> (removed: bool)
                    requires *actual == id, *allocation == lease
                    ensures !removed
                { false },
                || -> (error: String) ensures error == missing { missing })
        })
}

fn finish_selected_mount_receipt<I, L, Cleanup, Remove>(id: I, lease: &L,
    cleanup: Cleanup, remove: Remove) -> (receipt: Result<I, String>)
    where Cleanup: FnOnce(&L) -> Result<(), String>, Remove: FnOnce(&I, &L) -> Result<(), String>,
    requires cleanup.requires((lease,)),
        cleanup.ensures((lease,), Ok(())) ==> remove.requires((&id, lease)),
    ensures match receipt {
        Ok(confirmed) => confirmed == id && cleanup.ensures((lease,), Ok(()))
            && remove.ensures((&id, lease), Ok(())),
        Err(error) => cleanup.ensures((lease,), Err(error))
            || cleanup.ensures((lease,), Ok(())) && remove.ensures((&id, lease), Err(error)),
    },
{
    crate::mount_retirement::cleanup_and_acknowledge(id, lease,
        crate::mount_retirement::RegistryObservation::Selected, String::new(), cleanup, remove)
}

// A retirement already acknowledged by another worker is idempotent, while
// a subsequent explicit request must go through a fresh registry lookup.
fn absent_retry_preserves_internal_receipt_but_refuses_explicit_request<L, Cleanup, Remove>(
    id: u64, lease: &L, missing: String, cleanup: Cleanup, remove: Remove,
) -> (result: (Result<u64, String>, Result<L, String>))
    where Cleanup: FnOnce(&L) -> Result<(), String>,
        Remove: FnOnce(&u64, &L) -> Result<(), String>,
    ensures result == (Ok(id), Err(missing)),
{
    use crate::mount_retirement::{RegistryObservation, cleanup_and_acknowledge, retirement_target};
    let receipt = cleanup_and_acknowledge(
        id, lease, RegistryObservation::Absent, String::new(), cleanup, remove,
    );
    let request = retirement_target(
        Ok(None::<L>), || -> (error: String) ensures error == missing { missing },
    );
    (receipt, request)
}

// A failed Windows wait prevents the in-flight retry from acknowledging
// even an absent slot. A fresh request still uses its own absent lookup.
fn windows_absent_slot_retry_keeps_explicit_lookup_separate<L, Cleanup, Remove>(
    endpoint: Result<(), String>, id: u64, lease: &L, missing: String,
    cleanup: Cleanup, remove: Remove,
) -> (result: (Result<u64, String>, Result<L, String>))
    where Cleanup: FnOnce(&L) -> Result<(), String>,
        Remove: FnOnce(&u64, &L) -> Result<(), String>,
    ensures result.0 == match endpoint { Err(error) => Err(error), Ok(()) => Ok(id) },
        result.1 == Err(missing),
{
    use crate::mount_retirement::{endpoint_observed, retirement_target};
    match endpoint_observed(endpoint, (id, lease)) {
        Ok((selected, allocation)) => absent_retry_preserves_internal_receipt_but_refuses_explicit_request(
            selected, allocation, missing, cleanup, remove,
        ),
        Err(error) => {
            let request = retirement_target(
                Ok(None::<L>), || -> (error: String) ensures error == missing { missing },
            );
            (Err(error), request)
        },
    }
}

// Only the exact registry allocation bound to the caller may become an
// explicit retirement target. An authorized cross-owner request still needs a row.
pub(super) fn resolve_explicit_revocation_target<L, E>(
    id: u64, current: Option<L>, issued: Option<[u8; 32]>, caller: Option<[u8; 32]>,
    cross_owner: bool, missing: E, denied: E,
) -> (target: Result<L, E>)
    ensures target == match current {
        None => Err(missing),
        Some(lease) => if cross_owner
            || (issued matches Some(owner) && caller matches Some(uid) && uid@ == owner@)
        { Ok(lease) } else { Err(denied) },
    },
{
    use crate::storage_lease_requester::{authorize_management_lease, resolve_live_entry};
    let selected = resolve_live_entry(
        &id,
        |requested: &u64| -> (row: Option<L>) requires *requested == id
            ensures row == current { current },
        |observed: L| -> (out: Result<L, E>)
            ensures out == if cross_owner
                || (issued matches Some(owner) && caller matches Some(uid) && uid@ == owner@)
            { Ok(observed) } else { Err(denied) },
        {
            authorize_management_lease(
                observed, issued, cross_owner,
                || -> (resolved: Option<[u8; 32]>) ensures resolved == caller { caller },
                || -> (error: E) ensures error == denied { denied },
            )
        },
    );
    crate::mount_retirement::retirement_target(
        selected, || -> (error: E) ensures error == missing { missing },
    )
}

/// A registered requester needs the exact two-way binding before either
/// ordinary or cross-owner authority can select a retirement allocation.
fn resolve_bound_revocation_target<L,E>(
    alias:&[u8], pinned:&[u8;32], forward:Option<&[u8;32]>, reverse:Option<&[u8]>,
    id:u64, current:Option<L>, issued:Option<[u8;32]>, cross_owner:bool,
    changed:E, missing:E, denied:E,
) -> (target:Result<L,E>)
    ensures target == if (forward matches Some(uid) && uid@==pinned@)
        && (reverse matches Some(name) && name@==alias@) {
        match current {
            None=>Err(missing),
            Some(lease)=>if cross_owner || (issued matches Some(owner) && owner@==pinned@) {
                Ok(lease)
            } else { Err(denied) },
        }
    } else { Err(changed) },
{
    if !crate::principal_binding::matches_pair(alias,pinned,forward,reverse) {
        return Err(changed);
    }
    resolve_explicit_revocation_target(id,current,issued,Some(*pinned),cross_owner,missing,denied)
}

// Compose the captured requester binding, registry key check and production
// sealing gate before any explicit-revoke drain is constructed.
fn seal_bound_explicit_retirement<'lease, Table, RowGuard, Get, CopyRow, Seal, Alias: Eq + std::hash::Hash>(
    aliases: &std::collections::HashMap<Alias, [u8; 32]>,
    principals: &std::collections::HashMap<[u8; 32], Alias>,
    alias: &Alias, pinned: &[u8; 32],
    table: &Table, id: u128, get: Get, copy_row: CopyRow, current: Option<&'lease (u64, u64, u64)>, issued: Option<[u8; 32]>, cross_owner: bool,
    changed: String, missing: String, denied: String, wrong_row: String, seal: Seal,
) -> (out: Result<crate::mount_retirement::SealedLease<&'lease (u64, u64, u64)>, String>)
    where Get: FnOnce(&Table, &u128) -> Option<RowGuard>,
        CopyRow: FnOnce(&RowGuard) -> &'lease (u64, u64, u64),
        Seal: FnOnce(&&'lease (u64, u64, u64)),
    requires
        vstd::std_specs::hash::hash_map_inv(aliases),
        vstd::std_specs::hash::hash_map_inv(principals),
        vstd::std_specs::hash::obeys_key_model::<Alias>(),
        vstd::laws_eq::obeys_concrete_eq::<Alias>(),
        vstd::std_specs::hash::obeys_key_model::<[u8; 32]>(),
        vstd::laws_eq::obeys_concrete_eq::<[u8; 32]>(),
        get.requires((table, &id)),
        get.ensures((table, &id), None) ==> current.is_none(),
        forall|guard: &RowGuard| #[trigger] get.ensures((table, &id), Some(*guard))
            ==> copy_row.requires((guard,)),
        forall|guard: &RowGuard, row: &'lease (u64, u64, u64)|
            #[trigger] get.ensures((table, &id), Some(*guard))
            && #[trigger] copy_row.ensures((guard,), row) ==> current == Some(row),
        current matches Some(lease) ==> seal.requires((&lease,)),
    ensures
        aliases@.get(*alias) == Some(*pinned)
            && principals@.get(*pinned) == Some(*alias)
            && (current matches Some(selected) && selected.0 as u128 == id)
            && (cross_owner || (issued matches Some(owner) && owner@ == pinned@))
            ==> out.is_ok(),
        match out {
        Ok(sealed) => current == Some(sealed.selected()) && sealed.selected().0 as u128 == id
            && (exists|guard: RowGuard| #[trigger] get.ensures((table, &id), Some(guard))
                && #[trigger] copy_row.ensures((&guard,), sealed.selected()))
            && aliases@.get(*alias) == Some(*pinned)
            && principals@.get(*pinned) == Some(*alias)
            && (cross_owner || (issued matches Some(owner) && owner@ == pinned@))
            && seal.ensures((&sealed.selected(),), ()),
        Err(error) => error == if aliases@.get(*alias) != Some(*pinned)
            || principals@.get(*pinned) != Some(*alias) { changed } else {
                match current {
                    None => missing,
                    Some(row) if row.0 as u128 != id => wrong_row,
                    Some(_) => denied,
                }
            },
    },
{
    let authorized = crate::principal_binding::with_captured_alias(
        aliases, principals, alias, Some(*pinned),
        |requester: Option<[u8; 32]>| -> (selected: Result<Option<&'lease (u64, u64, u64)>, String>)
            requires requester == Some(*pinned),
            ensures
                selected == match current {
                    None => Ok(None),
                    Some(row) if row.0 as u128 != id => Err(wrong_row),
                    Some(row) => if cross_owner || (issued matches Some(owner) && owner@ == pinned@) {
                        Ok(Some(row))
                    } else { Err(denied) },
                },
                selected matches Ok(Some(lease)) ==> exists|guard: RowGuard|
                    #[trigger] get.ensures((table, &id), Some(guard))
                    && #[trigger] copy_row.ensures((&guard,), lease),
        {
            crate::storage_lease_requester::resolve_from_live_table(
                table, &id,
                |live: &Table, key: &u128| -> (row: Option<&'lease (u64, u64, u64)>)
                    requires live == table, *key == id,
                    ensures row == current, row.is_none() ==> get.ensures((live, key), None),
                        row matches Some(observed) ==> exists|guard: RowGuard|
                            #[trigger] get.ensures((live, key), Some(guard)) && #[trigger] copy_row.ensures((&guard,), observed),
                {
                    crate::storage_lease_requester::observe_row(live, key, get, copy_row, Ghost(current))
                },
                |row: &'lease (u64, u64, u64)| -> (out: Result<&'lease (u64, u64, u64), String>)
                    ensures out == if row.0 as u128 != id { Err(wrong_row) }
                        else if cross_owner || (issued matches Some(owner) && owner@ == pinned@) {
                            Ok(row)
                        } else { Err(denied) },
                {
                    crate::mount_shutdown::authorize_registry_row(
                        &id, row,
                        |selected: &&(u64, u64, u64)| -> (key: u128) ensures key == selected.0 as u128 { selected.0 as u128 },
                        || -> (error: String) ensures error == wrong_row { wrong_row },
                        |selected: &'lease (u64, u64, u64)| -> (out: Result<&'lease (u64, u64, u64), String>)
                            ensures out == if cross_owner || (issued matches Some(owner) && owner@ == pinned@) {
                                Ok(selected)
                            } else { Err(denied) },
                        {
                            crate::storage_lease_requester::authorize_management_lease(
                                selected, issued, cross_owner,
                                || -> (resolved: Option<[u8; 32]>) ensures resolved == requester { requester },
                                || -> (error: String) ensures error == denied { denied },
                            )
                        },
                    )
                },
            )
        },
    );
    let Some(admitted) = authorized else { return Err(changed); };
    crate::mount_retirement::seal_retirement_target(
        admitted, || -> (error: String) ensures error == missing { missing }, seal,
    )
}

fn cleanup_paths_belong_to_the_retired_lease(lease: &(u64, u64, u64)) -> (paths: (u64, u64))
    ensures paths == (lease.1, lease.2),
{
    crate::mount_retirement::remove_selected_paths(
        lease,
        |lease: &(u64, u64, u64)| -> (out: (u64, u64))
            ensures out == (lease.1, lease.2), { (lease.1, lease.2) },
        |root: u64, endpoint: u64| -> (out: (u64, u64))
            ensures out == (root, endpoint), { (root, endpoint) },
    )
}

// Compose lease-owned path selection with the filesystem sequence used by
// guarded native retirement. The adapters report effects on these inputs.
fn cleanup_runs_on_the_retired_lease_paths<'a, Unlink, Prepare, Manifest, Directory>(
    lease: &'a (u64, u64, u64), unlink: Unlink, prepare: Prepare, manifest: Manifest, directory: Directory,
) -> (result: Result<(), String>)
    where Unlink: FnOnce(&u64) -> Result<(), String>, Prepare: FnOnce(&u64) -> Result<(), String>,
        Manifest: FnOnce(&u64) -> Result<(), String>, Directory: FnOnce(&u64) -> Result<(), String>,
    requires
        unlink.requires((&lease.2,)),
        unlink.ensures((&lease.2,), Ok(())) ==> prepare.requires((&lease.1,)),
        unlink.ensures((&lease.2,), Ok(())) && prepare.ensures((&lease.1,), Ok(()))
            ==> manifest.requires((&lease.1,)),
        unlink.ensures((&lease.2,), Ok(())) && prepare.ensures((&lease.1,), Ok(()))
            && manifest.ensures((&lease.1,), Ok(())) ==> directory.requires((&lease.1,)),
    ensures result.is_ok() ==> unlink.ensures((&lease.2,), Ok(()))
        && prepare.ensures((&lease.1,), Ok(()))
        && manifest.ensures((&lease.1,), Ok(()))
        && directory.ensures((&lease.1,), result),
        result matches Err(error) ==> unlink.ensures((&lease.2,), Err(error))
            || (unlink.ensures((&lease.2,), Ok(())) && (
                prepare.ensures((&lease.1,), Err(error))
                || (prepare.ensures((&lease.1,), Ok(())) && (
                    manifest.ensures((&lease.1,), Err(error))
                    || (manifest.ensures((&lease.1,), Ok(())) && directory.ensures((&lease.1,), Err(error)))
                ))
            )),
{
    let remove = |root: &u64, endpoint: &u64| -> (removed: Result<(), String>)
        requires root == &lease.1, endpoint == &lease.2,
        ensures removed.is_ok() ==> unlink.ensures((endpoint,), Ok(()))
            && prepare.ensures((root,), Ok(()))
            && manifest.ensures((root,), Ok(()))
            && directory.ensures((root,), removed),
            removed matches Err(error) ==> unlink.ensures((endpoint,), Err(error))
                || (unlink.ensures((endpoint,), Ok(())) && (
                    prepare.ensures((root,), Err(error))
                    || (prepare.ensures((root,), Ok(())) && (
                        manifest.ensures((root,), Err(error))
                        || (manifest.ensures((root,), Ok(())) && directory.ensures((root,), Err(error)))
                    ))
                )),
        {
        crate::mount_retirement::cleanup_mount_resources(
            root, endpoint, unlink, prepare, manifest, directory,
        )
    };
    let select = |selected: &'a (u64, u64, u64)| -> (paths: (&'a u64, &'a u64))
        ensures paths == (&selected.1, &selected.2),
    { (&selected.1, &selected.2) };
    let result = crate::mount_retirement::remove_selected_paths(lease, select, remove);
    proof {
        let (root, endpoint) = choose|root: &u64, endpoint: &u64|
            #[trigger] select.ensures((lease,), (root, endpoint))
            && #[trigger] remove.ensures((root, endpoint), result);
        assert(root == &lease.1 && endpoint == &lease.2);
    }
    result
}

// A success for a selected row requires filesystem completion for that row
// before the guarded registry removal can issue the receipt. A supplied
// endpoint result is the Windows observation. Unix has no pipe wait.
fn selected_retirement_receipt_carries_filesystem_effects<'lease, 'work, Table, Guard, Lookup, Unlink, Prepare, Manifest, Directory, Remove, IsAbsent, Exit, Probe, Elapsed, SelectExit, ReadCallbacks, ReadConnections, RowGuard, Get, CopyRow, Seal, Alias: Eq + std::hash::Hash>(
    table: &Table, guard: &Guard, id: u128, lease: &'lease (u64, u64, u64),
    aliases: &std::collections::HashMap<Alias, [u8; 32]>,
    principals: &std::collections::HashMap<[u8; 32], Alias>,
    alias: &Alias, pinned: &[u8; 32],
    get: Get, copy_row: CopyRow, current: Option<&'lease (u64, u64, u64)>, issued: Option<[u8; 32]>, cross_owner: bool,
    changed: String, missing_target: String, denied: String, wrong_row: String, seal: Seal,
    callbacks: &'work crate::runtime_work_state::State, connections: &'work crate::runtime_work_state::State,
    read_callbacks: ReadCallbacks, read_connections: ReadConnections,
    callback_gate: u64, connection_gate: u64,
    callback_observed_gate: u64, connection_observed_gate: u64,
    endpoint: Option<&(u64, u64, u64)>, probe: Probe,
    Ghost(wait_result): Ghost<Result<Result<(), String>, Elapsed>>, timeout_error: String,
    listener: &(u64, u64, u64), exit: &Result<Exit, ()>, select_exit: SelectExit,
    drain_error: String, guard_matches: bool, replaced: String, foreign: String,
    lookup: Lookup, unlink: Unlink, prepare: Prepare, manifest: Manifest, directory: Directory, remove: Remove, is_absent: IsAbsent,
    missing: String, present: String,
) -> (receipt: Result<u128, String>)
    where Get: FnOnce(&Table, &u128) -> Option<RowGuard>,
        CopyRow: FnOnce(&RowGuard) -> &'lease (u64, u64, u64),
        Seal: FnOnce(&&'lease (u64, u64, u64)),
        ReadCallbacks: FnOnce(u64) -> &'work crate::runtime_work_state::State,
        ReadConnections: FnOnce(u64) -> &'work crate::runtime_work_state::State,
        SelectExit: FnOnce(&(u64, u64, u64)) -> Result<Exit, ()>,
        Probe: FnOnce(u64) -> Result<Result<(), String>, Elapsed>,
        Lookup: FnOnce(&Table, &Guard, &u128) -> Option<(u64, u64, u64)>,
        Unlink: FnOnce(&u64) -> Result<(), String>, Prepare: FnOnce(&u64) -> Result<(), String>,
        Manifest: FnOnce(&u64) -> Result<(), String>, Directory: FnOnce(&u64) -> Result<(), String>,
        Remove: FnOnce(&Table, &Guard, &u128, &(u64, u64, u64)) -> bool,
        IsAbsent: FnOnce(&Table, &Guard, &u128) -> bool,
    requires
        vstd::std_specs::hash::hash_map_inv(aliases),
        vstd::std_specs::hash::hash_map_inv(principals),
        vstd::std_specs::hash::obeys_key_model::<Alias>(),
        vstd::laws_eq::obeys_concrete_eq::<Alias>(),
        vstd::std_specs::hash::obeys_key_model::<[u8; 32]>(),
        vstd::laws_eq::obeys_concrete_eq::<[u8; 32]>(),
        get.requires((table, &id)),
        get.ensures((table, &id), None) ==> current.is_none(),
        forall|row_guard: &RowGuard| #[trigger] get.ensures((table, &id), Some(*row_guard))
            ==> copy_row.requires((row_guard,)),
        forall|row_guard: &RowGuard, row: &'lease (u64, u64, u64)|
            #[trigger] get.ensures((table, &id), Some(*row_guard))
            && #[trigger] copy_row.ensures((row_guard,), row) ==> current == Some(row),
        current matches Some(selected) ==> selected == lease && seal.requires((&selected,)),
        read_callbacks.requires((callback_observed_gate,)),
        read_connections.requires((connection_observed_gate,)),
        forall|state: &'work crate::runtime_work_state::State|
            #[trigger] read_callbacks.ensures((callback_observed_gate,), state) ==> state == callbacks,
        forall|state: &'work crate::runtime_work_state::State|
            #[trigger] read_connections.ensures((connection_observed_gate,), state) ==> state == connections,
        select_exit.requires((listener,)),
        forall|observed: Result<Exit, ()>| #[trigger] select_exit.ensures((listener,), observed) ==> observed == *exit,
        endpoint matches Some(probed) ==> probe.requires((probed.2,))
            && forall|outcome: Result<Result<(), String>, Elapsed>| #[trigger] probe.ensures((probed.2,), outcome)
                ==> outcome == wait_result,
        guard_matches ==> lookup.requires((table, guard, &id)),
        guard_matches ==> unlink.requires((&lease.2,)),
        guard_matches && unlink.ensures((&lease.2,), Ok(())) ==> prepare.requires((&lease.1,)),
        guard_matches && unlink.ensures((&lease.2,), Ok(())) && prepare.ensures((&lease.1,), Ok(()))
            ==> manifest.requires((&lease.1,)),
        guard_matches && unlink.ensures((&lease.2,), Ok(())) && prepare.ensures((&lease.1,), Ok(()))
            && manifest.ensures((&lease.1,), Ok(())) ==> directory.requires((&lease.1,)),
        guard_matches && directory.ensures((&lease.1,), Ok(()))
            ==> remove.requires((table, guard, &id, lease)),
        guard_matches && remove.ensures((table, guard, &id, lease), true)
            ==> is_absent.requires((table, guard, &id)),
    ensures
        aliases@.get(*alias) != Some(*pinned) || principals@.get(*pinned) != Some(*alias)
            ==> receipt == Err(changed),
        aliases@.get(*alias) == Some(*pinned) && principals@.get(*pinned) == Some(*alias)
            ==> (match current {
                None => receipt == Err(missing_target),
                Some(row) if row.0 as u128 != id => receipt == Err(wrong_row),
                Some(_) => (!cross_owner && !(issued matches Some(owner) && owner@ == pinned@))
                    ==> receipt == Err(denied),
            }),
        receipt.is_ok() ==> current == Some(lease) && lease.0 as u128 == id
            && (exists|row_guard: RowGuard| #[trigger] get.ensures((table, &id), Some(row_guard))
                && #[trigger] copy_row.ensures((&row_guard,), lease))
            && aliases@.get(*alias) == Some(*pinned)
            && principals@.get(*pinned) == Some(*alias)
            && (cross_owner || (issued matches Some(owner) && owner@ == pinned@))
            && seal.ensures((&lease,), ()),
        current == Some(lease) && lease.0 as u128 == id
            && aliases@.get(*alias) == Some(*pinned)
            && principals@.get(*pinned) == Some(*alias)
            && (cross_owner || (issued matches Some(owner) && owner@ == pinned@)) ==> {
            &&& seal.ensures((&lease,), ())
            &&& (endpoint matches Some(probed) ==> probe.ensures((probed.2,), wait_result))
            &&& (endpoint.is_some() && wait_result.is_err() ==> receipt == Err(timeout_error))
            &&& (wait_result matches Ok(Err(error)) ==> (endpoint.is_some() ==> receipt == Err(error)))
            &&& ((endpoint.is_none() || wait_result == Ok(Ok(()))) ==> {
                &&& select_exit.ensures((listener,), *exit)
                &&& read_callbacks.ensures((callback_observed_gate,), callbacks)
                &&& read_connections.ensures((connection_observed_gate,), connections)
                &&& {
                    let endpoint_matches = match endpoint { None => true, Some(probed) => probed == lease };
                let drained = callbacks.parts() == (true, 0usize) && connections.parts() == (true, 0usize)
                    && callback_observed_gate == callback_gate && connection_observed_gate == connection_gate && endpoint_matches && exit.is_err() && listener == lease;
                (!drained ==> receipt == Err(drain_error))
                && (drained && !guard_matches ==> receipt == Err(foreign))
                && (drained && guard_matches ==> exists|row: Option<(u64, u64, u64)>|
                    #[trigger] lookup.ensures((table, guard, &id), row)
                    && match row {
                        None => receipt == Ok(id),
                        Some(stored) => if stored != *lease { receipt == Err(replaced) } else {
                            match receipt {
                                Ok(confirmed) => confirmed == id
                                    && unlink.ensures((&lease.2,), Ok(())) && prepare.ensures((&lease.1,), Ok(()))
                                    && manifest.ensures((&lease.1,), Ok(())) && directory.ensures((&lease.1,), Ok(()))
                                    && remove.ensures((table, guard, &id, lease), true)
                                    && is_absent.ensures((table, guard, &id), true),
                                Err(error) => (unlink.ensures((&lease.2,), Err(error))
                                    || (unlink.ensures((&lease.2,), Ok(())) && (
                                        prepare.ensures((&lease.1,), Err(error))
                                        || (prepare.ensures((&lease.1,), Ok(())) && (
                                            manifest.ensures((&lease.1,), Err(error))
                                            || (manifest.ensures((&lease.1,), Ok(())) && directory.ensures((&lease.1,), Err(error)))
                                        ))
                                    )))
                                    || (directory.ensures((&lease.1,), Ok(())) && (
                                        remove.ensures((table, guard, &id, lease), false) && error == missing
                                        || remove.ensures((table, guard, &id, lease), true)
                                            && is_absent.ensures((table, guard, &id), false) && error == present
                                    )),
                            }
                        },
                    })
                }
            })
        },
{
    use crate::mount_retirement::{
        EndpointAbsent, ListenerExited, RegistryObservation, acknowledge_observed_listener, retire_after_drain,
        endpoint_wait_result, select_endpoint_probe, select_listener_exit,
    };
    let sealed = seal_bound_explicit_retirement(
        aliases, principals, alias, pinned, table, id, get, copy_row, current, issued, cross_owner,
        changed, missing_target, denied, wrong_row, seal,
    )?;
    let selected_lease = sealed.into_lease();
    assert(selected_lease == lease);
    let endpoint_matches = match endpoint {
        None => true,
        Some(probed) => {
            let accessor = |actual: &(u64, u64, u64)| -> (path: u64)
                ensures path == actual.2,
            { actual.2 };
            let (selected, outcome) = select_endpoint_probe(probed, accessor, probe);
            proof {
                let (path, observed) = choose|path: u64, observed: Result<Result<(), String>, Elapsed>|
                    #[trigger] accessor.ensures((probed,), path) && #[trigger] probe.ensures((path,), observed)
                        && (selected, outcome) == (probed, observed);
                assert(path == probed.2 && observed == outcome);
                assert(outcome == wait_result);
            }
            let outcome = endpoint_wait_result(
                outcome,
                |_: Elapsed| -> (error: String) ensures error == timeout_error { timeout_error },
            );
            EndpointAbsent::observe(selected, outcome)?.into_lease() == lease
        },
    };
    let (observed_listener, observed_exit) = select_listener_exit(listener, select_exit);
    assert(select_exit.ensures((listener,), observed_exit));
    let listener_exit = ListenerExited::observe(observed_listener, &observed_exit);
    let observed_callbacks = read_callbacks(callback_observed_gate);
    let observed_connections = read_connections(connection_observed_gate);
    assert(read_callbacks.ensures((callback_observed_gate,), observed_callbacks));
    assert(read_connections.ensures((connection_observed_gate,), observed_connections));
    let callback_matches = callback_observed_gate == callback_gate;
    let connection_matches = connection_observed_gate == connection_gate;
    let drained = acknowledge_observed_listener(
        listener_exit, &lease,
        |observed: &(u64, u64, u64), expected: &&(u64, u64, u64)| -> (matched: bool)
            ensures matched == (observed == *expected),
        { observed == *expected },
        endpoint_matches, (id, selected_lease),
        |subject: (u128, &(u64, u64, u64))| -> (out: Option<(u128, &(u64, u64, u64))>)
            ensures out == if callbacks.parts() == (true, 0usize) && connections.parts() == (true, 0usize)
                && callback_matches && connection_matches { Some(subject) } else { None },
        {
            crate::hosted_runtime_work::refuse_mismatched_mount_drain(
                observed_callbacks, observed_connections, callback_matches, connection_matches, subject,
            )
        },
    );
    let confirmed = retire_after_drain(
        drained,
        || -> (error: String) ensures error == drain_error { drain_error },
        |subject: (u128, &(u64, u64, u64))| -> (out: Result<(u128, &(u64, u64, u64)), String>)
            ensures out == Ok(subject),
        { Ok(subject) },
    )?;
    let (confirmed_id, confirmed_lease) = confirmed;
    assert(confirmed == (id, lease));
    let observe = |live: &Table, held: &Guard, key: &u128, selected: &(u64, u64, u64)|
        -> (observation: RegistryObservation)
        requires live == table, held == guard, *key == id, selected == lease,
            lookup.requires((live, held, key)),
        ensures exists|row: Option<(u64, u64, u64)>| #[trigger] lookup.ensures((live, held, key), row)
            && match row {
                None => observation is Absent,
                Some(stored) => if stored == *selected { observation is Selected } else { observation is Replacement },
            },
    {
        let row = lookup(live, held, key);
        let observation = RegistryObservation::observe(
            row, selected,
            |stored: &(u64, u64, u64), retiring: &(u64, u64, u64)| -> (same: bool)
                ensures same == (*stored == *retiring),
            { stored == retiring },
        );
        proof {
            assert(exists|observed: Option<(u64, u64, u64)>| #[trigger] lookup.ensures((live, held, key), observed)
                && match observed {
                    None => observation is Absent,
                    Some(stored) => if stored == *selected { observation is Selected } else { observation is Replacement },
                }) by {
                assert(lookup.ensures((live, held, key), row));
            }
        }
        observation
    };
    let clean = |live: &Table, held: &Guard, selected: &(u64, u64, u64)| -> (out: Result<(), String>)
        requires live == table, held == guard, guard_matches, selected == lease,
        ensures out.is_ok() ==> unlink.ensures((&selected.2,), Ok(()))
            && prepare.ensures((&selected.1,), Ok(())) && manifest.ensures((&selected.1,), Ok(()))
            && directory.ensures((&selected.1,), out),
            out matches Err(error) ==> unlink.ensures((&selected.2,), Err(error))
                || (unlink.ensures((&selected.2,), Ok(())) && (
                    prepare.ensures((&selected.1,), Err(error))
                    || (prepare.ensures((&selected.1,), Ok(())) && (
                        manifest.ensures((&selected.1,), Err(error))
                        || (manifest.ensures((&selected.1,), Ok(())) && directory.ensures((&selected.1,), Err(error)))
                    ))
                )),
    {
        cleanup_runs_on_the_retired_lease_paths(selected, unlink, prepare, manifest, directory)
    };
    let confirm = |live: &Table, held: &Guard, key: &u128, selected: &(u64, u64, u64)| -> (out: Result<(), String>)
        requires live == table, held == guard, guard_matches, *key == id, selected == lease,
            directory.ensures((&selected.1,), Ok(())),
        ensures out.is_ok() ==> remove.ensures((live, held, key, selected), true)
            && is_absent.ensures((live, held, key), true),
            out matches Err(error) ==> (
                remove.ensures((live, held, key, selected), false) && error == missing
                || remove.ensures((live, held, key, selected), true)
                    && is_absent.ensures((live, held, key), false) && error == present
            ),
    {
        crate::mount_retirement::confirm_locked_registry_retirement(
            live, held, key, selected, remove, is_absent,
            || -> (error: String) ensures error == missing { missing },
            || -> (error: String) ensures error == present { present },
        )
    };
    let retired = crate::mount_retirement::cleanup_under_owning_registry_guard(
        guard_matches, table, guard, confirmed_id, confirmed_lease, observe, replaced, clean, confirm,
        |_: &u128| -> (error: String) ensures error == foreign { foreign },
    );
    crate::mount_shutdown::check_retirement(
        &id, retired,
        |receipt: &u128| -> (subject: u128) ensures subject == *receipt { *receipt },
        String::new,
    )
}

// A delivery path can render success only for the requested mount ID.
// An error from retirement is carried through the receipt identity check.
fn verify_explicit_mount_reply_receipt<Reply, Render, Refuse>(
    requested: u128, retired: Result<u128, String>, wrong_receipt: String,
    render: Render, refuse: Refuse,
) -> (reply: Reply)
    where Render: FnOnce(u128) -> Reply, Refuse: FnOnce(String) -> Reply,
    requires
        retired == Ok(requested) ==> render.requires((requested,)),
        retired matches Ok(id) && id != requested ==> refuse.requires((wrong_receipt,)),
        retired matches Err(error) ==> refuse.requires((error,)),
    ensures match retired {
        Ok(id) if id == requested => render.ensures((requested,), reply),
        Ok(_) => refuse.ensures((wrong_receipt,), reply),
        Err(error) => refuse.ensures((error,), reply),
    },
{
    let checked = crate::mount_shutdown::check_retirement(
        &requested, retired,
        |receipt: &u128| -> (subject: u128) ensures subject == *receipt { *receipt },
        || -> (error: String) ensures error == wrong_receipt { wrong_receipt },
    );
    crate::mount_retirement::render_management_result(checked, render, refuse)
}

// Carry the checked management result into the same request-correlated
// envelope that production sends to the serializer.
fn correlate_explicit_mount_retirement_reply<Body, Envelope, Render, Refuse, Wrap>(
    requested: u128, retired: Result<u128, String>, wrong_receipt: String,
    request_id: Option<u64>, render: Render, refuse: Refuse, wrap: Wrap,
) -> (envelope: Envelope)
    where Render: FnOnce(u128) -> Body, Refuse: FnOnce(String) -> Body,
        Wrap: FnOnce(Option<u64>, Body) -> Envelope,
    requires
        retired == Ok(requested) ==> render.requires((requested,)),
        retired matches Ok(id) && id != requested ==> refuse.requires((wrong_receipt,)),
        retired matches Err(error) ==> refuse.requires((error,)),
        forall|body: Body| wrap.requires((request_id, body)),
    ensures exists|body: Body| #[trigger] wrap.ensures((request_id, body), envelope)
        && match retired {
            Ok(id) if id == requested => render.ensures((requested,), body),
            Ok(_) => refuse.ensures((wrong_receipt,), body),
            Err(error) => refuse.ensures((error,), body),
        },
{
    let body = verify_explicit_mount_reply_receipt(requested, retired, wrong_receipt, render, refuse);
    let envelope = wrap(request_id, body);
    proof {
        assert(exists|rendered: Body| #[trigger] wrap.ensures((request_id, rendered), envelope)
            && match retired {
                Ok(id) if id == requested => render.ensures((requested,), rendered),
                Ok(_) => refuse.ensures((wrong_receipt,), rendered),
                Err(error) => refuse.ensures((error,), rendered),
            }) by {
            assert(wrap.ensures((request_id, body), envelope));
        }
    }
    envelope
}

// A publish attempt uses the exact serialized envelope for this revoke.
fn publish_explicit_mount_retirement_reply<Body, Envelope, Payload, Error, Render, Refuse, Wrap, Encode, Publish>(
    requested: u128, retired: Result<u128, String>, wrong_receipt: String,
    request_id: Option<u64>, render: Render, refuse: Refuse, wrap: Wrap,
    encode: Encode, publish: Publish,
) -> (sent: bool)
    where Render: FnOnce(u128) -> Body, Refuse: FnOnce(String) -> Body,
        Wrap: FnOnce(Option<u64>, Body) -> Envelope,
        Encode: FnOnce(Envelope) -> Result<Payload, Error>, Publish: FnOnce(Payload),
    requires
        retired == Ok(requested) ==> render.requires((requested,)),
        retired matches Ok(id) && id != requested ==> refuse.requires((wrong_receipt,)),
        retired matches Err(error) ==> refuse.requires((error,)),
        forall|body: Body| wrap.requires((request_id, body)),
        forall|value: Envelope| encode.requires((value,)),
        forall|payload: Payload| publish.requires((payload,)),
    ensures
        sent ==> exists|body: Body, envelope: Envelope, payload: Payload|
            #[trigger] wrap.ensures((request_id, body), envelope)
            && #[trigger] encode.ensures((envelope,), Ok(payload))
            && #[trigger] publish.ensures((payload,), ())
            && match retired {
                Ok(id) if id == requested => render.ensures((requested,), body),
                Ok(_) => refuse.ensures((wrong_receipt,), body),
                Err(error) => refuse.ensures((error,), body),
            },
        !sent ==> exists|body: Body, envelope: Envelope, error: Error|
            #[trigger] wrap.ensures((request_id, body), envelope)
            && #[trigger] encode.ensures((envelope,), Err(error)),
{
    let envelope = correlate_explicit_mount_retirement_reply(
        requested, retired, wrong_receipt, request_id, render, refuse, wrap,
    );
    let sent = crate::kernel_reply_serialization::publish_serialized_reply(envelope, encode, publish);
    proof {
        let body = choose|body: Body| #[trigger] wrap.ensures((request_id, body), envelope)
            && match retired {
                Ok(id) if id == requested => render.ensures((requested,), body),
                Ok(_) => refuse.ensures((wrong_receipt,), body),
                Err(error) => refuse.ensures((error,), body),
            };
        if sent {
            let payload = choose|payload: Payload| #[trigger] encode.ensures((envelope,), Ok(payload))
                && #[trigger] publish.ensures((payload,), ());
            assert(exists|rendered: Body, framed: Envelope, value: Payload|
                #[trigger] wrap.ensures((request_id, rendered), framed)
                && #[trigger] encode.ensures((framed,), Ok(value))
                && #[trigger] publish.ensures((value,), ())
                && match retired {
                    Ok(id) if id == requested => render.ensures((requested,), rendered),
                    Ok(_) => refuse.ensures((wrong_receipt,), rendered),
                    Err(error) => refuse.ensures((error,), rendered),
                }) by {
                assert(wrap.ensures((request_id, body), envelope));
                assert(encode.ensures((envelope,), Ok(payload)) && publish.ensures((payload,), ()));
            }
        } else {
            let error = choose|error: Error| #[trigger] encode.ensures((envelope,), Err(error));
            assert(exists|rendered: Body, framed: Envelope, failure: Error|
                #[trigger] wrap.ensures((request_id, rendered), framed)
                && #[trigger] encode.ensures((framed,), Err(failure))) by {
                assert(wrap.ensures((request_id, body), envelope));
                assert(encode.ensures((envelope,), Err(error)));
            }
        }
    }
    sent
}

// Compose the prefix classification and the production retirement gate.
// This observes a supplied trace rather than modelling Tokio scheduling.
fn windows_probe_history_gates_selected_retirement<'a, Retire>(
    samples: &[Result<Result<bool, u8>, u8>], lease: &'a (u64, u64),
    join_error: u8, timeout_error: u8, retire: Retire,
) -> (receipt: Result<u64, u8>)
    where Retire: FnOnce(&'a (u64, u64)) -> Result<u64, u8>,
    requires retire.requires((lease,)),
    ensures
        receipt.is_ok() ==> retire.ensures((lease,), receipt) && exists|i: int|
            0 <= i < samples.len() && #[trigger] samples@[i] == Ok(Ok(false))
            && (forall|prior: int| 0 <= prior < i ==> #[trigger] samples@[prior] == Ok(Ok(true))),
        (forall|i: int| 0 <= i < samples.len() ==> #[trigger] samples@[i] == Ok(Ok(true)))
            ==> receipt == Err(timeout_error),
{
    let witness = crate::hosted_mount_admission::windows_endpoint_witness_from_prefix(
        samples, lease, join_error, timeout_error,
    )?;
    crate::mount_retirement::retire_after_drain(Some(witness), || timeout_error, retire)
}

}
