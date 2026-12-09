//! Bind mount resource cleanup and registry removal to retirement receipts.
use vstd::prelude::*;

verus! {

// The actual endpoint failure must reach the receipt boundary without registry removal.
fn failed_endpoint_cannot_acknowledge_mount_retirement<Prepare, Manifest, Root, Remove>(
    id: u64, root: u64, error: String, prepare: Prepare, manifest: Manifest,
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
            crate::mount_retirement::finish_resource_cleanup(
                Err(error), selected, prepare, manifest, directory,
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
        confirm_registry_removal, finish_resource_cleanup,
    };
    cleanup_and_acknowledge(
        id, &lease, RegistryObservation::Selected, String::new(),
        |selected: &u64| -> (result: Result<(), String>)
            requires *selected == lease,
            ensures result == Ok(()),
        {
            let endpoint = absent_is_removed(Err(String::new()), true);
            finish_resource_cleanup(
                endpoint, selected,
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

}
