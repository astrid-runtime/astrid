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

}
