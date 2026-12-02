//! Native projection-name report reads bound to an explicit owner.
use std::sync::Arc;

use astrid_core::identity::PrincipalUid;
use astrid_core::kernel_api::{ProjectionNameDiagnostic, ProjectionNamePolicyPreset};
use astrid_core::principal::PrincipalId;

use super::{NativePrincipalContentStore, RuntimePrincipalStore, StateOwner};
use crate::content::{ContentName, ProjectionNamePolicy, plan_projection_names};
use crate::error::{StorageError, StorageResult};

impl RuntimePrincipalStore {
    /// Inspect the exact catalog of a supplied durable owner.
    ///
    /// # Errors
    /// Returns a storage or projection policy error if the report cannot be built.
    pub async fn projection_name_diagnostic(
        &self,
        owner: StateOwner,
        preset: ProjectionNamePolicyPreset,
    ) -> StorageResult<ProjectionNameDiagnostic> {
        let content = Arc::clone(&self.content);
        tokio::task::spawn_blocking(move || {
            plan_diagnostic(&catalog_names(&content, owner)?, preset)
        })
        .await
        .map_err(|error| worker_error(&error))?
    }

    /// Inspect the captured principal's catalog while its alias and UID still match.
    ///
    /// # Errors
    /// Returns an error if either binding changed or the report cannot be built.
    pub async fn projection_name_diagnostic_for_alias(
        &self,
        alias: PrincipalId,
        uid: PrincipalUid,
        preset: ProjectionNamePolicyPreset,
    ) -> StorageResult<ProjectionNameDiagnostic> {
        let content = Arc::clone(&self.content);
        let directory = self.principal_directory();
        tokio::task::spawn_blocking(move || {
            let (names, policy) = directory
                .with_bound_input(&alias, uid, (uid, preset), |(owner, policy)| {
                    catalog_names(&content, StateOwner::Principal(owner))
                        .map(|names| (names, policy))
                })
                .map_err(|_| {
                    StorageError::InvalidKey(format!("principal {alias} changed owners"))
                })??;
            plan_diagnostic(&names, policy)
        })
        .await
        .map_err(|error| worker_error(&error))?
    }
}

fn worker_error(error: &tokio::task::JoinError) -> StorageError {
    StorageError::Internal(format!("projection-name diagnostic worker failed: {error}"))
}

fn catalog_names(
    content: &NativePrincipalContentStore,
    owner: StateOwner,
) -> StorageResult<Vec<ContentName>> {
    let entries = content.list(&owner).map_err(|error| {
        StorageError::Internal(format!(
            "read principal content names for projection diagnosis: {error}"
        ))
    })?;
    Ok(entries
        .into_iter()
        .map(|entry| entry.name().clone())
        .collect())
}

fn plan_diagnostic(
    names: &[ContentName],
    preset: ProjectionNamePolicyPreset,
) -> StorageResult<ProjectionNameDiagnostic> {
    plan_projection_names(ProjectionNamePolicy::from(preset), names)
        .map(ProjectionNameDiagnostic::from)
        .map_err(|error| {
            StorageError::Internal(format!("plan target-volume projection names: {error}"))
        })
}
