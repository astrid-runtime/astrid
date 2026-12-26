//! Astrid Storage — unified persistence layer.
//!
//! Provides raw key-value storage for the Astrid runtime.
//!
//! # Raw Key-Value ([`KvStore`])
//!
//! Direct byte-level `get`/`set`/`delete` over an injected backend. Native
//! Astrid uses the durable principal store; `SurrealKV` remains available only
//! as a legacy migration reader and differential-test oracle.
//!
//! Primary use case: WASM guest storage with scoped namespaces per plugin.
//!
//! # Scaling
//!
//! | Deployment | KV backend |
//! |------------|------------|
//! | Dev / single-agent | Durable principal store |
//! | Production / multi-node | Durable principal store plus future placement execution |
//!
//! Distributed placement for the principal store remains separate
//! implementation work rather than a backend setting.
//!
//! # Feature Flags
//!
//! - **`legacy-surrealkv`** — legacy `SurrealKV` reader and migrator
//! - **`full`** — legacy compatibility features

#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::all)]
#![deny(unreachable_pub)]
#![deny(clippy::unwrap_used)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

extern crate alloc;

#[cfg(all(test, not(target_family = "wasm")))]
mod test_directory;

mod byte_order;
/// Durable owner-scoped installed capsule package registry.
pub mod capsule_registry;
pub mod content;
/// Canonical content-defined chunk DAG implementation.
pub mod content_dag;
/// Principal-store execution engine.
pub mod engine;
/// Typed capsule environment state over the authoritative KV projection.
pub mod env;
pub mod error;
/// Filesystem namespace semantics over authoritative Astrid content.
pub mod filesystem;
/// Shared compatibility fence encoding and publication.
pub mod gateway_fences;
pub mod identity;
pub mod kv;
pub mod ownership;
mod principal_directory;
mod principal_graph;
#[cfg(not(target_family = "wasm"))]
pub mod principal_state;
#[cfg(not(target_family = "wasm"))]
mod resident_cache;
#[cfg(not(target_family = "wasm"))]
/// Kernel-owned resident-memory authorities used by native storage.
pub mod resources;
pub mod secret;
mod storage_fields;
/// Portable executable model for principal state.
pub mod storage_model;
mod storage_utf8;
mod storage_words;
pub mod volume;

#[cfg(not(target_family = "wasm"))]
pub use capsule_registry::PackageLaunchAuthority;
pub use capsule_registry::{
    CAPSULES_PREFIX, CapsuleInstallExpectation, CapsulePackage, CapsulePackageGeneration,
    CapsulePackageSnapshot, CapsulePackageSummary, CapsulePublicationIdentity, CapsuleRegistry,
    CapsuleRegistryError,
};
#[cfg(not(target_family = "wasm"))]
pub use content::{
    AtomicProjectionNameReservation, ProjectedContentPath, ProjectedNameSegment,
    ProjectionCollisionGroup, ProjectionCollisionKind, ProjectionEscapeReason,
    ProjectionEscapedName, ProjectionNameComparison, ProjectionNameError, ProjectionNameMapping,
    ProjectionNamePlan, ProjectionNamePolicy, ProjectionNameSyntax, ProjectionReservationOutcome,
    plan_projection_names,
};
pub use content::{
    BulkIngestDiagnostics, BulkIngestPolicy, ChunkingProfile, ContentBatchEntry,
    ContentBatchExpectation, ContentBatchWriteOutcome, ContentChangeCache, ContentDescriptor,
    ContentEntry, ContentIngest, ContentName, ContentNameError, ContentObservation,
    ContentReadBatchEntry, ContentWriteOutcome, PrincipalContentError, PrincipalContentReadHandle,
    PrincipalContentStore, PrincipalUid, SourceEpoch, SourceFingerprint, SourceObservation,
    SourceScopeId, SourceTrust, StableSourceId, WorkspaceBindingLifecycle, WorkspaceBranchBinding,
    WorkspaceBranchDescriptor, WorkspaceBranchError, WorkspaceBranchStore, WorkspaceFilesystem,
    WorkspaceUid,
};
pub use error::{StorageError, StorageResult};
pub use filesystem::{
    AstridFilesystem, FilesystemEntry, FilesystemEntryKind, FilesystemError, FilesystemPath,
    OwnerSubtreeFilesystem,
};
pub use identity::{IdentityError, IdentityStore, KvIdentityStore};
pub use kv::{
    KvBatchCondition, KvBatchMutation, KvBatchOutcome, KvConditionResult, KvEntry, KvEntryKey,
    KvMutationBatch, KvPrincipalResolver, KvQuotaResolver, KvReadCacheBudget, KvReadCacheCapacity,
    KvReadCacheConfig, KvStore, MAX_KV_BATCH_OPERATIONS, MAX_KV_BATCH_PAYLOAD_BYTES, MemoryKvStore,
    PrincipalKvStore, ScopedKvStore, TreeKvStore,
};
pub use ownership::{
    FleetRecord, OwnershipError, OwnershipSnapshot, OwnershipStore, PrincipalDeletionGuard,
    RetirementSink, UnownedPrincipalDeferral, UnownedPrincipalReconciliation,
};
pub use principal_directory::PrincipalDirectory;
#[cfg(feature = "keychain")]
pub use secret::build_keychain_secret_store;
pub use secret::{
    DenySecretStore, FileSecretStore, KvSecretStore, ReadThroughSecretStore, SecretStore,
    SecretStoreError, build_secret_store,
};

#[cfg(feature = "keychain")]
pub use secret::{FallbackSecretStore, KeychainSecretStore};

#[cfg(not(target_family = "wasm"))]
pub use engine::{
    DurableEnginePolicy, GroupCommitPolicy, ObjectCacheCapacity, ObjectCacheConfig,
    ObjectCacheController, ObjectCacheMemoryBudget, ObjectCacheStats, PrincipalObjectCacheBudget,
    RecoveryRetryPolicy, TransactionWalPolicy,
};
#[cfg(feature = "legacy-surrealkv")]
pub use kv::SurrealKvStore;
#[cfg(not(target_family = "wasm"))]
pub use principal_state::{
    Blake3ObjectIdentityV1, Blake3PhysicalIdentityV1, ContiguousFileIngest,
    NativeContentStagingArea, NativePrincipalContentStore, RUNTIME_STORE_FORMAT_ID,
    ReadyStagedContent, RuntimePrincipalStore, RuntimeProjectionEdit, RuntimeProjectionRecovery,
    RuntimeTreeAdmission, RuntimeTreeEntry, StagedContentId, StagedContentWriter, StateOwner,
    StateOwnerCodecV1, StateOwnerCodecV2, StateOwnerResolver, StateOwnerV1,
    SystemProjectionMutation, open_runtime_kv, open_runtime_kv_with_directory,
    open_runtime_principal_store, open_runtime_principal_store_recovering_projection,
    open_runtime_principal_store_with_directory, open_runtime_principal_store_with_object_cache,
    open_runtime_principal_store_with_policy, system_projection_path_allowed,
};
#[cfg(not(target_family = "wasm"))]
pub use resident_cache::GovernedObjectCache;

#[cfg(all(feature = "legacy-surrealkv", not(target_family = "wasm")))]
pub use principal_state::{
    LegacyRetirementIntent, LegacyRetirementStage, LegacySource, LegacySourceKind,
    capture_authorized_legacy_retirement_stage, resume_legacy_retirement,
    resume_staged_legacy_retirement, with_legacy_kv_snapshot,
};
