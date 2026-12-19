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
#[path = "../crates/astrid-kernel/src/storage_mount/process_broker/restart_snapshot.rs"]
mod restart_snapshot;
#[path = "../crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_path.rs"]
mod restart_mount_path;
#[path = "../crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_number.rs"]
mod restart_mount_number;
#[path = "../crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_optional.rs"]
mod restart_mount_optional;
#[path = "../crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_row.rs"]
mod restart_mount_row;
#[path = "../crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_lookup.rs"]
mod restart_mount_lookup;
#[path = "../crates/astrid-kernel/src/storage_mount/process_broker/restart_mount_framing.rs"]
mod restart_mount_framing;
#[path = "hosted_restart_snapshot.rs"]
mod hosted_restart_snapshot;

// Persistent and ephemeral capsule process admission, publication and retirement.
#[path = "../crates/astrid-capsule/src/engine/wasm/host/process/spawn_admission.rs"]
mod spawn_admission;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/process/process_batch.rs"]
mod process_batch;
#[path = "../crates/astrid-capsule/src/engine/wasm/one_shot_process.rs"]
mod one_shot_process;
mod hosted_ephemeral_process;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/process/tracker_registry.rs"]
mod tracker_registry;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/process/command.rs"]
mod process_command;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/process/persistent/selection.rs"]
mod process_selection;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/process/persistent/cleanup.rs"]
mod process_cleanup;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/process/persistent/retirement.rs"]
mod process_retirement;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/process/persistent/exit_confirmation.rs"]
mod process_exit_confirmation;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/process/persistent/publication.rs"]
mod process_publication;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/process/persistent/reap.rs"]
mod process_reap;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/process/persistent/signal_target.rs"]
mod signal_target;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/process/persistent/stdin_custody.rs"]
mod process_stdin_custody;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/process/persistent/snapshot.rs"]
mod persistent_process_snapshot;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/process/persistent/quota.rs"]
mod persistent_process_quota;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/process/persistent/log_window.rs"]
mod process_log_window;
mod hosted_process_selection;
mod hosted_process_custody;

#[path = "../crates/astrid-kernel/src/kernel_router/response/serialization.rs"]
mod kernel_reply_serialization;
mod hosted_mount_revoke_reply;
