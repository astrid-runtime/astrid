//! Native projection-name report reads bound to an explicit owner.
use std::marker::PhantomData;
use std::sync::Arc;

use astrid_core::identity::PrincipalUid;
use astrid_core::kernel_api::{ProjectionNameDiagnostic, ProjectionNamePolicyPreset};
use astrid_core::principal::PrincipalId;

use super::{NativePrincipalContentStore, RuntimePrincipalStore, StateOwner, projection_work};
use crate::PrincipalDirectory;
use crate::content::{ContentName, ProjectionNamePolicy, plan_projection_names};
use crate::error::{StorageError, StorageResult};

/// A single catalog read for the alias and immutable owner captured by the worker.
///
/// The host adapter can hold its policy guards while consuming this value.
/// Planning runs after the adapter returns and releases those guards.
pub struct ProjectionCatalogRead<'a> {
    content: &'a NativePrincipalContentStore,
    directory: &'a PrincipalDirectory,
    alias: &'a PrincipalId,
    uid: PrincipalUid,
    preset: ProjectionNamePolicyPreset,
}

/// Names returned by the bound catalog read, with its original projection policy.
pub struct ProjectionCatalogNames<'read> {
    names: Vec<ContentName>,
    preset: ProjectionNamePolicyPreset,
    // The adapter can return only a result from its own read scope.
    scope: PhantomData<fn(&'read ()) -> &'read ()>,
}

impl<'read> ProjectionCatalogRead<'read> {
    /// Read names only from the captured owner's catalog.
    ///
    /// # Errors
    /// Returns an error if the binding is unavailable or the catalog cannot be read.
    pub fn read(self) -> StorageResult<ProjectionCatalogNames<'read>> {
        self.directory
            .try_with_bound_input(
                self.alias,
                self.uid,
                (self.uid, self.preset),
                |(owner, preset)| {
                    catalog_names(self.content, StateOwner::Principal(owner)).map(|names| {
                        ProjectionCatalogNames {
                            names,
                            preset,
                            scope: PhantomData,
                        }
                    })
                },
            )
            .map_err(|_| {
                StorageError::InvalidKey(format!("principal {} binding unavailable", self.alias))
            })?
    }
}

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
        self.projection_name_diagnostic_for_alias_with(alias, uid, preset, read_catalog)
            .await
    }

    /// Run the supplied policy adapter on the blocking worker around the read.
    ///
    /// The adapter must decide admission and retain its guards through the read,
    /// so cancelling the async waiter cannot release them while the read runs.
    ///
    /// # Errors
    /// Returns a refusal, catalog error or projection planning error.
    pub async fn projection_name_diagnostic_for_alias_with(
        &self,
        alias: PrincipalId,
        uid: PrincipalUid,
        preset: ProjectionNamePolicyPreset,
        with_authority: impl for<'read> FnOnce(
            ProjectionCatalogRead<'read>,
        ) -> StorageResult<ProjectionCatalogNames<'read>>
        + Send
        + 'static,
    ) -> StorageResult<ProjectionNameDiagnostic> {
        self.projection_name_diagnostic_for_alias_retaining(
            alias,
            uid,
            preset,
            projection_work::WithoutAdmission,
            with_authority,
        )
        .await
    }

    /// Inspect the captured catalog and retain work admission on the blocking worker.
    ///
    /// The worker retains admission through the policy adapter, disk read and
    /// projection plan, even if the async waiter drops its future.
    ///
    /// # Errors
    /// Returns a policy, catalog read or projection planning error.
    pub async fn projection_name_diagnostic_for_alias_retaining(
        &self,
        alias: PrincipalId,
        uid: PrincipalUid,
        preset: ProjectionNamePolicyPreset,
        work: impl projection_work::AdmissionKeepAlive,
        with_authority: impl for<'read> FnOnce(
            ProjectionCatalogRead<'read>,
        ) -> StorageResult<ProjectionCatalogNames<'read>>
        + Send
        + 'static,
    ) -> StorageResult<ProjectionNameDiagnostic> {
        let content = Arc::clone(&self.content);
        let directory = self.principal_directory();
        projection_work::run(
            work,
            #[cfg(feature = "test-support")]
            self.take_projection_gate(),
            move || {
                let read = ProjectionCatalogRead {
                    content: &content,
                    directory: &directory,
                    alias: &alias,
                    uid,
                    preset,
                };
                let result = with_authority(read)?;
                plan_diagnostic(&result.names, result.preset)
            },
        )
        .await
    }
}

// A free function supplies the higher-ranked lifetime required by the adapter.
fn read_catalog(read: ProjectionCatalogRead<'_>) -> StorageResult<ProjectionCatalogNames<'_>> {
    read.read()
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
