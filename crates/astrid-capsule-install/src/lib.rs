//! Capsule install machinery shared between the CLI and the kernel.
//!
//! The CLI's `astrid capsule install` flow and the kernel's
//! `KernelRequest::InstallCapsule` admin handler both land here once
//! they've resolved a source down to "a directory on disk that
//! contains a Capsule.toml" or "a .capsule archive on disk".
//!
//! What this crate owns:
//!
//! * File layout — copying the capsule tree into its target dir under
//!   `~/.astrid/<principal>/capsules/<id>/`, with rollback on failure.
//! * Content-addressing — storage-backed `wasm` binaries go to the system
//!   `bin/<hash>.wasm` catalog, while workspace-only compatibility installs
//!   retain their native cache; WIT content remains keyed by BLAKE3.
//! * Contracts retention/skew — seeding the daemon canonical
//!   `astrid-contracts.wit` and comparing capsule pins against it
//!   (warn-only; see [`contracts`]).
//! * Topic baking — JSON Schema / WIT-record schemas inlined into
//!   `meta.json` at install time.
//! * Lifecycle hooks — running the capsule's WASM `install` / `upgrade`
//!   export in a one-shot wasmtime instance.
//! * Archive unpacking — `.capsule` tar.gz with traversal/symlink
//!   defense.
//!
//! What this crate does **not** do:
//!
//! * Interactive env prompts. The library never reads stdin or writes
//!   to stderr; it returns an [`InstallOutput`] flag saying "this
//!   capsule has unset `[env]` fields, here's the env file path". The
//!   CLI prompts on that signal; the kernel-side handler ignores it
//!   (the dashboard collects env via a separate gateway route).
//! * Source resolution. `gh:`, `github:`, build-from-
//!   source, .capsule download — all of that lives in the CLI. By the
//!   time we get called the source is a path on disk.
//! * Import-conflict reporting. Both [`validate_imports`] and
//!   [`check_export_conflicts`] return diagnostic structs the caller
//!   can render. The library does not print.
//! * Distro lock regeneration. That's a CLI concern post-install.
//!
//! The split exists so the kernel can install capsules without
//! linking the CLI binary into the daemon, while keeping a single
//! implementation of "what an install actually does" — important
//! because most of the security posture (path-traversal defense in
//! archive unpack, atomic meta writes, lifecycle rollback) lives in
//! the file/copy/lifecycle layer.

#![deny(unsafe_code)]
#![deny(clippy::all)]
#![deny(unreachable_pub)]
// The install machinery is anyhow-based: every `Result<_, anyhow::Error>`
// already carries a precise root cause. A separate `# Errors` doc
// listing would just paraphrase what `with_context(...)` already
// records. Match the posture astrid-gateway uses for the same reason.
#![allow(clippy::missing_errors_doc)]
// Same logic for `# Panics` — install-path expects carry their
// rationale inline.
#![allow(clippy::missing_panics_doc)]
// `must_use_candidate` on pure-data accessors is noise here; the
// caller of `validate_imports` / `check_export_conflicts` always
// consumes the returned Vec.
#![allow(clippy::must_use_candidate)]

pub mod archive;
pub mod authority;
mod authority_store;
pub mod contracts;
pub mod copy;
pub mod github_source;
mod install_admission;
pub mod lifecycle;
pub use install_admission::{InstallAdmission, InstallPermit};
pub mod local;
pub mod manifest_check;
pub mod meta;
pub mod paths;
pub mod principal_introspection;
pub mod source_digest;
pub mod storage;
pub mod wasm;
pub mod wit;

pub use archive::{
    unpack_and_install, unpack_and_install_authorized_bytes_for_principal_in_workspace,
    unpack_and_install_authorized_for_principal_in_workspace,
    unpack_and_install_authorized_for_principal_with_layout,
    unpack_and_install_checked_authorized_for_principal_in_workspace,
    unpack_and_install_checked_authorized_for_principal_with_layout,
    unpack_and_install_checked_for_principal, unpack_and_install_checked_for_principal_with_layout,
    unpack_and_install_for_principal, unpack_and_install_for_principal_in_workspace,
    unpack_and_install_for_principal_with_layout, unpack_and_install_with_layout,
};
pub use authority::{
    ArtifactProvenance, AuthorityDecision, AuthoritySource, InstallInspection, InstalledAuthority,
    LegacyAuthorityReceiptStatus, authorize_install,
    inspect_archive_bytes_for_principal_in_workspace, inspect_archive_for_principal_in_workspace,
    inspect_archive_for_principal_with_layout, inspect_directory_for_principal_in_workspace,
    inspect_directory_for_principal_with_layout, read_archive_manifest,
    read_archive_manifest_bytes, read_installed_authority, remove_installed_authority,
    verify_installed_authority,
};
pub use authority_store::verify_installed_authority_with_store;
#[cfg(test)]
pub use contracts::refresh_canonical_contracts;
pub use contracts::{
    CONTRACTS_WIT_BASENAME, ContractsSkew, canonical_contracts_b3, canonical_contracts_path,
    contracts_pin, contracts_skew, durable_contracts_pin, mismatching_contracts,
    refresh_canonical_contracts_from_registry, seed_canonical_contracts_if_absent, short_hash,
};
pub use copy::copy_capsule_dir;
pub use local::{
    InstallOptions, InstallOutput, InstallPhase, install_from_local_path,
    install_from_local_path_authorized_for_principal_in_workspace,
    install_from_local_path_authorized_for_principal_with_layout,
    install_from_local_path_checked_authorized_for_principal_in_workspace,
    install_from_local_path_checked_authorized_for_principal_with_layout,
    install_from_local_path_checked_for_principal,
    install_from_local_path_checked_for_principal_with_layout,
    install_from_local_path_for_principal, install_from_local_path_for_principal_in_workspace,
    install_from_local_path_for_principal_with_layout, install_from_local_path_with_layout,
};
pub use manifest_check::{
    ExportConflict, MissingImport, check_export_conflicts, check_export_conflicts_in_storage,
    check_export_conflicts_in_workspace, check_export_conflicts_with_layout, validate_imports,
    validate_imports_in_storage, validate_imports_in_workspace, validate_imports_with_layout,
};
pub use meta::{
    CapsuleLocation, CapsuleMeta, InstalledCapsule, read_meta, scan_durable_capsules,
    scan_installed_capsules, scan_installed_capsules_in_home_for,
    scan_installed_capsules_in_home_for_in_workspace,
    scan_installed_capsules_in_home_for_with_layout, scan_installed_capsules_in_home_with_layout,
    scan_installed_capsules_with_layout, write_meta,
};
pub use paths::{
    clear_capsule_materialization_cache, resolve_cache_target_dir, resolve_target_dir,
    resolve_target_dir_for, resolve_target_dir_for_in_workspace,
    resolve_target_dir_for_with_layout, resolve_target_dir_with_layout,
};
pub use principal_introspection::{
    DurableCapsuleIntrospection, list_durable_capsule_packages, read_durable_capsule_package,
};
pub use source_digest::{archive_digest_for_source, source_digest_for_archive};
pub use storage::{
    LegacyCapsuleAuthorityReceipt, LegacyCapsuleMigrationReport, LegacyEnvSecretImportStatus,
    VerifiedDurableCapsulePackage, canonical_capsule_archive, legacy_capsule_authority_status,
    legacy_env_secret_import_status, materialize_capsule_package, migrate_all_native_capsules,
    migrate_all_native_capsules_with_report, migrate_native_capsules,
    migrate_native_capsules_with_report, publish_directory_package, publish_package,
    read_durable_meta, read_verified_durable_package, read_verified_durable_package_for_owner,
    retire_unmatched_legacy_authority_receipts,
};
pub use wit::content_address_wit;

#[cfg(test)]
mod authority_tests;
#[cfg(test)]
mod checked_tests;
