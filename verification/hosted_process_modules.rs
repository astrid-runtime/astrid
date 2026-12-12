// Production process lifecycle modules used by the hosted proofs.

#[path = "../crates/astrid-kernel/src/storage_mount/process_broker/projection_release.rs"]
mod process_projection_release;

#[path = "../crates/astrid-kernel/src/storage_mount/process_broker/cleanup_progress.rs"]
mod process_cleanup_progress;

#[path = "../crates/astrid-kernel/src/storage_mount/process_broker/stop_confirmation.rs"]
mod process_stop_confirmation;

#[path = "../crates/astrid-core/src/storage_filesystem/parent_lifetime.rs"]
mod provider_parent_lifetime;

#[path = "../crates/astrid-kernel/src/storage_mount/process_broker/ready_identity.rs"]
mod process_ready_identity;

#[path = "../crates/astrid-kernel/src/storage_mount/process_broker/restart_identity.rs"]
mod process_restart_identity;
