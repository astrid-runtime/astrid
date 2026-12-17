//! Administrative flush with the admitted lease and blocking worker in custody.

use std::sync::{Arc, atomic::Ordering};

use astrid_core::storage_filesystem::StorageFilesystemTargetV1;
use astrid_core::storage_provider::StorageMountId;
use astrid_core::{PrincipalId, PrincipalUid};
use astrid_storage::{AstridFilesystem, WorkspaceBranchStore};

use super::filesystem::{CallbackFilesystem, PrefixedFilesystem};
#[cfg(test)]
use super::pause_mutation_for_test;
use super::{AcceptedCallback, select_admitted_lease};
use crate::Kernel;

/// Flush one lease from the current test requester.
#[cfg(test)]
pub(super) async fn sync_lease(
    kernel: &Kernel,
    caller: &PrincipalId,
    allow_cross_owner: bool,
    mount_id: StorageMountId,
) -> Result<(), String> {
    let requester = kernel.principal_directory.uid_for(caller).ok();
    sync_admitted_lease(kernel, caller, requester, allow_cross_owner, mount_id).await
}

/// Flush one lease selected while the captured requester binding is current.
pub(crate) async fn sync_admitted_lease(
    kernel: &Kernel,
    caller: &PrincipalId,
    requester: Option<PrincipalUid>,
    allow_cross_owner: bool,
    mount_id: StorageMountId,
) -> Result<(), String> {
    let state = select_admitted_lease(kernel, caller, requester, allow_cross_owner, mount_id)?;
    let Some(accepted) = AcceptedCallback::try_begin(&state) else {
        return Err("storage mount lease is expired or revoked".to_owned());
    };
    let guard = Arc::clone(&kernel.storage_mount_mutations)
        .lock_owned()
        .await;
    if !state.is_live() {
        return Err("storage mount lease is expired or revoked".to_owned());
    }
    let store = kernel
        .principal_store
        .clone()
        .ok_or_else(|| "native principal store is unavailable".to_owned())?;
    let owner = state.owner;
    let target = state.target.clone();
    tokio::task::spawn_blocking(move || {
        let _guard = guard;
        let _accepted = accepted;
        #[cfg(test)]
        tokio::runtime::Handle::current().block_on(pause_mutation_for_test(&state));
        if !state.is_live() {
            return Err("storage mount lease is expired or revoked".to_owned());
        }
        match target {
            StorageFilesystemTargetV1::OwnerRoot => AstridFilesystem::new(store.content(), owner)
                .sync()
                .map_err(|error| error.to_string()),
            StorageFilesystemTargetV1::WorkspaceBranch { workspace } => {
                WorkspaceBranchStore::new(store.content())
                    .filesystem(owner, workspace)
                    .sync()
                    .map_err(|error| error.to_string())
            },
            StorageFilesystemTargetV1::OwnerSubtree { prefix } => {
                if prefix == "shared" {
                    AstridFilesystem::new_fleet_shared(store.content(), owner)
                        .sync()
                        .map_err(|error| error.to_string())
                } else {
                    let filesystem = PrefixedFilesystem {
                        inner: AstridFilesystem::new(store.content(), owner),
                        prefix,
                    };
                    filesystem.sync().map_err(|error| error.to_string())
                }
            },
        }?;
        if !state.is_live() {
            return Err("storage mount lease is expired or revoked".to_owned());
        }
        state.dirty.store(false, Ordering::Release);
        state.renew();
        Ok(())
    })
    .await
    .map_err(|error| format!("mount sync worker failed: {error}"))?
}
