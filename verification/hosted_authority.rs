// Verus entry point for transitions used by hosted Astrid.

extern crate self as astrid_core;
extern crate self as astrid_storage;
#[path = "../crates/astrid-audit/src/storage/replay.rs"]
mod audit_replay;
mod hosted_audit_replay;
#[path = "../crates/astrid-audit/src/storage/binding.rs"]
mod audit_binding;
mod hosted_audit_index;
#[path = "../crates/astrid-gateway/src/auth/frame_poll.rs"]
mod frame_poll;
#[path = "../crates/astrid-gateway/src/auth/lifetime.rs"]
mod bearer_lifetime;
#[path = "../crates/astrid-kernel/src/native_device_fences/address.rs"]
mod native_device_fence_address;
#[path = "../crates/astrid-kernel/src/kernel_router/admin/pair_device_handlers/device_fence/retirement.rs"]
mod device_retirement_sequence;
#[path = "../crates/astrid-storage/src/gateway_fences/device_address.rs"]
mod gateway_device_address;
#[path = "../crates/astrid-storage/src/gateway_fences/epoch.rs"]
mod revocation_epoch;
use revocation_epoch as epoch;
#[path = "../crates/astrid-storage/src/gateway_fences/record.rs"]
mod gateway_record;
#[path = "../crates/astrid-storage/src/gateway_fences/principal_key.rs"]
mod gateway_principal_key;
#[path = "../crates/astrid-storage/src/gateway_fences/fences.rs"]
pub mod gateway_fence_map;
mod gateway_fences {
    pub use crate::gateway_device_address::{device_rejected, rejects_device_bearer};
    pub use crate::gateway_fence_map as fences;
    pub use crate::gateway_fence_map::*;
}
#[path = "../crates/astrid-gateway/src/startup.rs"]
mod gateway_startup;
#[path = "../crates/astrid-gateway/src/revocations/observer_policy.rs"]
mod gateway_revocation_observers;
#[path = "../crates/astrid-kernel/src/kernel_router/caller_uid.rs"]
mod management_caller_uid;
#[path = "../crates/astrid-gateway/src/auth/revocation_ack/selection.rs"]
mod gateway_revocation_ack;
mod hosted_self_retirement;
#[path = "../crates/astrid-gateway/src/kernel_reply.rs"]
mod gateway_admin_reply;
#[path = "../crates/astrid-events/src/bus/kernel_reply/selection.rs"]
mod kernel_reply_stamp;
#[path = "../crates/astrid-events/src/bus/audit_publisher/policy.rs"]
mod audit_publisher_policy;
#[path = "../crates/astrid-kernel/src/kernel_router/admin/request_route.rs"]
mod admin_request_route;
mod hosted_admin_request_route;
mod hosted_gateway_admin_reply;
mod hosted_event_frame;
#[path = "../crates/astrid-kernel/src/kernel_router/admin/self_device_revocation.rs"]
mod self_device_revocation;
#[path = "../crates/astrid-gateway/src/routes/events/disclosure.rs"]
mod audit_disclosure;
#[path = "../crates/astrid-gateway/src/routes/audit/position.rs"]
mod audit_position;
mod hosted_audit_cursor;
#[path = "../crates/astrid-kernel/src/kernel_router/admin/audit_handlers/export_window.rs"]
mod native_audit_export_window;
#[path = "../crates/astrid-gateway/src/routes/audit/page.rs"]
mod audit_page;
use audit_page as page;
use audit_position as position;
#[path = "../crates/astrid-gateway/src/routes/audit/buffer.rs"]
mod audit_buffer;
#[path = "../crates/astrid-gateway/src/routes/audit/owner.rs"]
mod historical_audit_owner;
#[path = "../crates/astrid-gateway/src/routes/audit/visit.rs"]
mod audit_visit;
mod hosted_audit_buffer;
mod hosted_audit_page;
mod hosted_audit_disclosure;
#[path = "../crates/astrid-storage/src/content_dag/file_wire.rs"]
mod file_wire;
#[path = "../crates/astrid-storage/src/content_dag/chunk_range.rs"]
mod chunk_range;
#[path = "../crates/astrid-storage/src/content_dag/neighbor_lookup.rs"]
mod neighbor_lookup;
mod hosted_neighbor_lookup;
#[path = "../crates/astrid-storage/src/content_dag/boundary.rs"]
mod chunk_boundary;
#[path = "../crates/astrid-storage/src/content_dag/child_range.rs"]
mod child_range;
#[path = "../crates/astrid-storage/src/engine/durable/batch_slots.rs"]
mod batch_slots;
#[path = "../crates/astrid-storage/src/engine/durable/read_admission.rs"]
mod read_admission;
#[path = "../crates/astrid-storage/src/engine/durable_cache/resident.rs"]
mod resident;
#[path = "../crates/astrid-storage/src/engine/kv/ready_root.rs"]
mod ready_root;
#[path = "../crates/astrid-storage/src/kv/tree/hot_snapshot.rs"]
mod hot_snapshot;
#[path = "../crates/astrid-storage/src/kv/tree/hot_lookup.rs"]
mod hot_lookup;
#[path = "../crates/astrid-storage/src/kv/tree/write_admission.rs"]
mod write_admission;
#[path = "../crates/astrid-storage/src/kv/tree/memo_admission.rs"]
mod memo_admission;
#[path = "../crates/astrid-storage/src/kv/tree/memo_projection.rs"]
mod memo_projection;
#[path = "../crates/astrid-capsule/src/engine/wasm/native_logs/admission.rs"]
mod native_log_admission;
#[path = "../crates/astrid-capsule/src/engine/wasm/native_logs/dispatch.rs"]
mod native_log_dispatch;
#[path = "../crates/astrid-core/src/platform_fs/private_projection/unix/append/selection.rs"]
mod private_append_leaf;
#[path = "../crates/astrid-core/src/platform_fs/windows/projection_session/append/confirmation.rs"]
mod windows_append_confirmation;
mod hosted_native_log;
mod hosted_batch_slots;
mod hosted_chunk_tree_range;
#[path = "../crates/astrid-storage/src/byte_order.rs"]
mod byte_order;
#[path = "../crates/astrid-storage/src/storage_words.rs"]
mod storage_words;
#[path = "../crates/astrid-storage/src/storage_fields.rs"]
mod storage_fields;
mod hosted_file_descriptor;
#[path = "../crates/astrid-storage/src/content/catalog/summary.rs"]
mod catalog_summary;
mod hosted_catalog_charge;
#[path = "../crates/astrid-storage/src/content/store/quota_transition.rs"]
mod quota_transition;
#[path = "../crates/astrid-storage/src/content/store/workspace/reference_transition.rs"]
mod workspace_references;
#[path = "../crates/astrid-storage/src/content/store/workspace/retry.rs"]
mod workspace_retry;
#[path = "../crates/astrid-storage/src/content/store/commit_candidate.rs"]
mod commit_candidate;
#[path = "../crates/astrid-storage/src/content/store/header_cache.rs"]
mod header_cache;
#[path = "../crates/astrid-storage/src/storage_model/header_graph.rs"]
mod header_graph;
#[path = "../crates/astrid-storage/src/storage_model/header_writer.rs"]
mod header_writer;
#[path = "../crates/astrid-storage/src/storage_model/staged_closure.rs"]
mod staged_closure;
#[path = "../crates/astrid-storage/src/content/store/components.rs"]
mod header_components;
#[path = "../crates/astrid-storage/src/content/component_labels.rs"]
mod component_labels;
mod hosted_header_components;
mod hosted_kv_root_publication;
mod hosted_workspace_references;
#[path = "../crates/astrid-capsule/src/context/process_storage_mount/cleanup_guard.rs"]
mod process_storage_cleanup_guard;
#[path = "../crates/astrid-capsule/src/context/workspace_commit.rs"]
mod workspace_commit;
mod hosted_workspace_commit;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/process/spawn_admission.rs"]
mod spawn_admission;
#[path = "../crates/astrid-capsule/src/registry_keys.rs"]
mod registry_keys;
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
#[path = "../crates/astrid-capsule/src/engine/wasm/host/sys/entropy_admission.rs"]
mod entropy_admission;
mod hosted_entropy_admission;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/sys/clock.rs"]
mod guest_clock;
mod hosted_clock;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/sys/caller.rs"]
mod guest_caller;
mod hosted_caller;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/sys/config.rs"]
mod guest_config;
mod hosted_config;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/sys/capability_lookup.rs"]
mod guest_capability_lookup;
mod hosted_capability_lookup;
#[path = "../crates/astrid-capsule-types/src/manifest/capability_value.rs"]
mod capability_value;
#[path = "../crates/astrid-capsule/src/engine/wasm/caller_slot.rs"]
mod caller_slot;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/sys/sleep_admission.rs"]
mod sleep_admission;
mod hosted_sleep_admission;
#[path = "../crates/astrid-capsule/src/engine/wasm/ready_signal.rs"]
mod ready_signal;
#[path = "../crates/astrid-capsule/src/engine/wasm/worker_join.rs"]
mod worker_join;

#[path = "../crates/astrid-capsule/src/profile_cache/command.rs"]
mod profile_command;
mod hosted_process_command;
#[path = "../crates/astrid-capsule/src/engine/wasm/guest_kv.rs"]
mod guest_kv_dispatch;
#[path = "../crates/astrid-capsule/src/engine/wasm/guest_uplink.rs"]
mod guest_uplink;
#[path = "../crates/astrid-capsule/src/engine/wasm/guest_effect_admission.rs"]
mod guest_effect_admission;
mod hosted_uplink_model;
mod hosted_wal_model;

#[path = "hosted_kv_model.rs"]
mod guest_kv_model;
#[path = "../crates/astrid-capsule/src/security/identity.rs"]
mod manifest_identity;
mod hosted_identity_dispatch;
#[path = "../crates/astrid-storage/src/kv/tree/related_selection.rs"]
mod related_selection;
#[path = "../crates/astrid-storage/src/kv/entry.rs"]
mod kv_entry;
#[path = "../crates/astrid-storage/src/kv/tree/root_capture.rs"]
mod root_capture;
#[path = "../crates/astrid-storage/src/identity/create_commit.rs"]
mod identity_create_commit;
#[path = "../crates/astrid-storage/src/identity/record_binding.rs"]
mod identity_record_binding;
#[path = "../crates/astrid-storage/src/identity/snapshot_address.rs"]
mod identity_snapshot_address;
#[path = "../crates/astrid-storage/src/principal_state/runtime_tree/file_edit/decision.rs"]
mod mount_file_recovery;
#[path = "../crates/astrid-storage/src/principal_state/runtime_tree/edit_receipt.rs"]
mod mount_edit_receipt;
#[path = "../crates/astrid-storage/src/principal_state/runtime_tree/file_edit/path_policy.rs"]
mod mount_projection_path_policy;
#[path = "../crates/astrid-storage/src/principal_state/runtime_tree/file_edit/rename_decision.rs"]
mod mount_rename_recovery;
#[path = "../crates/astrid-kernel/src/storage_mount/admin_projection/commit.rs"]
mod mount_projection_commit;
#[path = "../crates/astrid-kernel/src/storage_mount/lease_authority/worker.rs"]
mod worker;
#[path = "../crates/astrid-kernel/src/storage_mount/lease_authority/reservation.rs"]
mod mount_reservation;
#[path = "../crates/astrid-kernel/src/storage_mount/lease_authority/retirement.rs"]
mod mount_retirement;
#[path = "../crates/astrid-kernel/src/storage_mount/lease_authority/shutdown.rs"]
mod mount_shutdown;
#[path = "../crates/astrid-storage/src/principal_state/lifecycle/outcome.rs"]
mod retained_shutdown_outcome;

#[path = "../crates/astrid-kernel/src/storage_mount/lease_authority/subtree.rs"]
mod storage_subtree;

#[path = "../crates/astrid-core/src/storage_filesystem/operation.rs"]
pub mod storage_filesystem;
#[path = "../crates/astrid-core/src/storage_filesystem/reply.rs"]
mod mount_wire_reply;


#[path = "../crates/astrid-kernel/src/storage_mount/lease_authority/callback.rs"]
mod storage_callback;
use storage_callback as callback;
use storage_subtree as subtree;
#[path = "../crates/astrid-kernel/src/storage_mount/lease_authority/destination.rs"]
mod mount_destination;

#[path = "../crates/astrid-kernel/src/storage_mount/lease_authority/requester.rs"]
mod storage_lease_requester;
#[path = "../crates/astrid-kernel/src/kernel_router/admin/storage_mount_handlers/authority.rs"]
mod mount_management_authority;
use storage_lease_requester as requester;

#[path = "../crates/astrid-capsule/src/engine/wasm/invocation_owner/admission.rs"]
mod invocation_owner_admission;
#[path = "../crates/astrid-capsule/src/engine/wasm/recv_authority.rs"]
mod guest_recv_authority;

#[path = "../crates/astrid-kernel/src/kernel_router/admin/pair_issue_result.rs"]
mod pair_issue_result;
#[path = "../crates/astrid-kernel/src/pair_token/reservation_plan.rs"]
mod pair_reservation_plan;
#[path = "../crates/astrid-kernel/src/kernel_router/admin/pair_profile_effect.rs"]
mod pair_profile_effect;
#[path = "../crates/astrid-kernel/src/kernel_router/admin/handlers/env_handlers/refresh_ticket.rs"]
mod env_refresh_ticket;
#[path = "../crates/astrid-capsule/src/engine/env_owner.rs"]
mod activation_env_owner;
#[path = "../crates/astrid-kernel/src/capsule_restart/cleanup_outcome.rs"]
mod restart_cleanup_outcome;

#[path = "../crates/astrid-kernel/src/capsule_restart/drained_generation.rs"]
mod drained_generation;
#[path = "../crates/astrid-kernel/src/capsule_restart/route_handoff.rs"]
mod route_handoff;

#[path = "../crates/astrid-capsule/src/engine/wasm/storage_file.rs"]
mod storage_file;

#[path = "../crates/astrid-capsule/src/engine/wasm/storage_handles.rs"]
mod storage_handles;

#[path = "../crates/astrid-storage/src/filesystem/replacement.rs"]
mod replacement;
#[path = "../crates/astrid-storage/src/content/name.rs"]
mod content_name;
pub use content_name::ContentName;
#[path = "../crates/astrid-storage/src/filesystem/path_validation.rs"]
mod path_validation;

#[path = "../crates/astrid-core/src/identity/principal/text.rs"]
mod principal_uid_text;

#[path = "../crates/astrid-capsule/src/engine/wasm/mount_selection.rs"]
mod mount_selection;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/fs/physical.rs"]
mod physical;
mod hosted_physical_path;
#[path = "../crates/astrid-vfs/src/host_address.rs"]
mod host_address;
mod hosted_vfs_address;
#[path = "../crates/astrid-vfs/src/open_options.rs"]
mod open_options;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/fs/access.rs"]
mod file_access;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/fs/refusal.rs"]
mod guest_file_refusal;
mod hosted_file_open;

#[path = "../crates/astrid-kernel/src/kernel_router/resume_receipt/validation.rs"]
mod receipt_validation;

#[path = "../crates/astrid-kernel/src/kernel_router/admin/pair_device_handlers/deny_patterns.rs"]
mod pair_deny_patterns;

#[path = "../crates/astrid-capsule/src/elicitation/responder.rs"]
mod private_responder;

#[path = "../crates/astrid-capsule-types/src/fuel_ledger/arithmetic.rs"]
mod arithmetic;

#[path = "../crates/astrid-capsule/src/engine/wasm/principal_tracker/state.rs"]
mod principal_invocation_state;

#[path = "../crates/astrid-core/src/capability_grammar/matcher.rs"]
mod matcher;

#[path = "../crates/astrid-core/src/uuid_text.rs"]
mod marker_key;
use marker_key as uuid_text;

#[path = "../crates/astrid-capabilities/src/store/authority.rs"]
mod token_authority;
use token_authority as authority;
#[path = "../crates/astrid-capabilities/src/store/marker_batch.rs"]
mod marker_batch;
#[path = "../crates/astrid-capabilities/src/store/marker_recovery.rs"]
mod marker_recovery;
mod hosted_marker_publication;
mod hosted_token_recovery;

#[path = "hosted_authority_model.rs"]
mod model;

#[path = "hosted_lease_model.rs"]
mod lease_model;
mod hosted_mount_listener;
mod hosted_mount_reply;

#[path = "../crates/astrid-storage/src/principal_state/guest_authority.rs"]
mod guest_authority;

#[path = "../crates/astrid-storage/src/principal_state/owner_codec.rs"]
mod owner_codec;

#[path = "../crates/astrid-storage/src/engine/durable/journal_history.rs"]
mod journal_history;
#[path = "../crates/astrid-storage/src/engine/durable/journal_preload.rs"]
mod journal_preload;
#[path = "../crates/astrid-storage/src/engine/durable/journal_closure.rs"]
mod journal_closure;
#[path = "../crates/astrid-storage/src/engine/durable/journal_transition.rs"]
mod journal_transition;
#[path = "../crates/astrid-storage/src/engine/durable/journal_visitor.rs"]
mod journal_visitor;
#[path = "../crates/astrid-storage/src/engine/durable/journal_apply.rs"]
mod journal_apply;
#[path = "../crates/astrid-storage/src/engine/durable/journal_payload.rs"]
mod journal_payload;
#[path = "../crates/astrid-storage/src/engine/durable/journal_snapshot.rs"]
mod journal_snapshot;
mod hosted_journal_history;
mod hosted_recovered_header;
mod hosted_acknowledged_root;
mod hosted_cold_journal;
mod hosted_cold_snapshot;
mod hosted_journal_scan;
mod hosted_recovered_roots;
mod hosted_arena_scan;
#[path = "../crates/astrid-storage/src/engine/durable/root_transition.rs"]
mod root_transition;
#[path = "../crates/astrid-storage/src/engine/commit_outcome.rs"]
mod commit_outcome;
mod engine { pub(super) use crate::commit_outcome::CommitOutcome; }
#[path = "../crates/astrid-storage/src/engine/durable/wal/root_history.rs"]
mod wal_root_history;
use wal_root_history as root_history;
#[path = "../crates/astrid-storage/src/engine/durable/wal/decoded_root.rs"]
mod decoded_root;
mod hosted_decoded_wal_root;
#[path = "../crates/astrid-storage/src/engine/durable/closure_load.rs"]
mod closure_load;
#[path = "../crates/astrid-storage/src/engine/durable/wal/group_publication.rs"]
mod group_publication;
#[path = "../crates/astrid-storage/src/engine/durable/wal/merge_rows.rs"]
mod merge_rows;
#[path = "../crates/astrid-storage/src/engine/durable/wal/overlay_object.rs"]
mod overlay_object;
use overlay_object::ReadSnapshot;
#[path = "../crates/astrid-storage/src/engine/transaction_records.rs"]
mod transaction_records;
#[path = "../crates/astrid-storage/src/engine/root_declaration.rs"]
mod root_declaration;
#[path = "../crates/astrid-storage/src/engine/durable/closure_walk.rs"]
mod closure_walk;
#[path = "../crates/astrid-storage/src/storage_model/object_codes.rs"]
mod object_codes;
use object_codes::{ObjectClass, ObjectKind};
#[path = "../crates/astrid-storage/src/storage_model/reference_kind.rs"]
mod reference_kind;
use reference_kind::ReferenceKind;
#[path = "../crates/astrid-storage/src/storage_model/object_reference.rs"]
mod object_reference;
#[path = "../crates/astrid-storage/src/storage_model/reference_lookup.rs"]
mod reference_lookup;
#[path = "../crates/astrid-storage/src/storage_model/root_state.rs"]
mod root_state;
#[path = "../crates/astrid-storage/src/capsule_registry/identity.rs"]
mod package_publication_identity;
use root_state::{RootGeneration, RootState};
#[path = "../crates/astrid-storage/src/storage_model/object_record.rs"]
mod object_record;
use object_record::{ObjectRecord,ObjectFormatVersion};
use object_reference::{ObjectId, ObjectReference, ReferenceLabel};
#[path = "../crates/astrid-storage/src/engine/durable/format/arena_span.rs"]
mod arena_span;
#[path = "../crates/astrid-storage/src/engine/durable/format/indexed_frame.rs"]
mod indexed_frame;
#[path = "../crates/astrid-storage/src/engine/durable/arena_index.rs"]
mod arena_index;
#[path = "../crates/astrid-storage/src/engine/durable/index/key.rs"]
mod checkpoint_key;
use checkpoint_admission::IndexState;
#[path = "../crates/astrid-storage/src/engine/durable/index/wire.rs"]
mod checkpoint_wire;
#[path = "../crates/astrid-storage/src/engine/durable/index/history.rs"]
mod checkpoint_history;
#[path = "../crates/astrid-storage/src/engine/durable/format/checkpoint_reader.rs"]
mod checkpoint_reader;
#[path = "../crates/astrid-storage/src/engine/durable/format/duplicates.rs"]
mod duplicates;
#[path = "../crates/astrid-storage/src/engine/durable/index/rebuild.rs"]
mod checkpoint_rebuild;
#[path = "../crates/astrid-storage/src/engine/durable/index/admission.rs"]
mod checkpoint_admission;
#[path = "../crates/astrid-storage/src/engine/durable/arena_frame.rs"]
mod arena_frame;
#[path = "../crates/astrid-storage/src/engine/durable/frame_repair.rs"]
mod frame_repair;
#[path = "../crates/astrid-storage/src/engine/durable/frame_probe.rs"]
mod frame_probe;
#[path = "../crates/astrid-storage/src/engine/durable/frame_scan.rs"]
mod frame_scan;
#[path = "../crates/astrid-storage/src/engine/durable/recovery_barrier.rs"]
mod recovery_barrier;
#[path = "../crates/astrid-storage/src/engine/durable/recovered_closure.rs"]
mod recovered_closure;
use arena_frame::ArenaLocation;
#[path = "../crates/astrid-storage/src/engine/durable/arena_vectors.rs"]
mod arena_vectors;
#[path = "../crates/astrid-storage/src/engine/durable/direct_placement.rs"]
mod direct_placement;
#[path = "../crates/astrid-storage/src/engine/durable/wal/folded_scan.rs"]
mod folded_scan;
#[path = "../crates/astrid-storage/src/engine/durable/format/positional_read.rs"]
mod positional_read;
#[path = "../crates/astrid-storage/src/engine/durable/format/verified_record.rs"]
mod verified_record;
#[path = "../crates/astrid-storage/src/engine/durable/format/arena_history.rs"]
mod arena_history;
#[path = "../crates/astrid-storage/src/engine/durable/format/recovered_record.rs"]
mod recovered_record;
mod hosted_record_model;
mod hosted_arena_placement;
mod hosted_arena_append;
mod hosted_indexed_collection;
mod hosted_arena_vectors;
mod hosted_recovery_barrier;
mod hosted_live_checkpoint;
mod hosted_checkpoint_recovery;
mod hosted_duplicate_recovery;
mod hosted_checkpoint_scan;
mod hosted_record_roundtrip;
mod hosted_closure_model;
#[path = "../crates/astrid-storage/src/engine/durable/group/receipt.rs"]
mod group_receipt;
#[path = "../crates/astrid-storage/src/engine/durable/frontier.rs"]
mod group_frontier;
use group_frontier::Published;
use group_frontier as frontier;
#[path = "../crates/astrid-storage/src/engine/durable/wal/commit_wire.rs"]
mod commit_wire;
#[path = "../crates/astrid-storage/src/engine/durable/wal/transaction.rs"]
mod wal_transaction;
#[path = "../crates/astrid-storage/src/engine/durable/wal/record_wire.rs"]
mod wal_record_wire;
#[path = "../crates/astrid-storage/src/engine/durable/wal/read_buffer.rs"]
mod wal_read_buffer;
use wal_record_wire as record_wire;
#[path = "../crates/astrid-storage/src/engine/durable/wal/measurement.rs"]
mod wal_measurement;
use wal_measurement as measurement;
use wal_physical_wire as physical_wire;
#[path = "../crates/astrid-storage/src/engine/durable/wal/measured_record.rs"]
mod wal_measured_record;
use wal_measured_record as measured_record;
use wal_transaction as transaction;
#[path = "../crates/astrid-storage/src/engine/durable/wal/scan_progress.rs"]
mod wal_scan_progress;
use wal_scan_progress as scan_progress;
#[path = "../crates/astrid-storage/src/engine/durable/wal/root_descriptor.rs"]
mod wal_root_descriptor;
mod hosted_wal_root_descriptor;
#[path = "../crates/astrid-storage/src/engine/durable/wal/object_storage.rs"]
mod wal_object_storage;
#[path = "../crates/astrid-storage/src/engine/durable/wal/physical_wire.rs"]
mod wal_physical_wire;
#[path = "../crates/astrid-storage/src/engine/durable/wal/interior.rs"]
mod wal_interior;
mod hosted_wal_physical_model;
mod hosted_wal_binding;
mod hosted_wal_stream;
#[path = "../crates/astrid-storage/src/engine/durable/root_wire.rs"]
mod root_wire;
#[path = "../crates/astrid-storage/src/kv/encoding.rs"]
mod encoding;
#[path = "../crates/astrid-storage/src/kv/page.rs"]
mod kv_page;
#[path = "../crates/astrid-storage/src/kv/tree/context/replacement.rs"]
mod kv_replacement;
#[path = "../crates/astrid-storage/src/kv/tree/key_projection.rs"]
mod key_projection;
mod hosted_key_projection;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_range.rs"]
mod checkpoint_range;
mod hosted_checkpoint_range;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_leaf.rs"]
mod checkpoint_leaf;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_page.rs"]
mod checkpoint_page;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_point.rs"]
mod checkpoint_point;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_descent.rs"]
mod checkpoint_descent;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_cache.rs"]
mod checkpoint_cache;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_record.rs"]
mod checkpoint_record;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_reference.rs"]
mod checkpoint_reference;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_totals.rs"]
mod checkpoint_totals;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_key_field.rs"]
mod checkpoint_key_field;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_child.rs"]
mod checkpoint_child;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_branch.rs"]
mod checkpoint_branch;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_summary.rs"]
mod checkpoint_summary;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_header.rs"]
mod checkpoint_header;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_value.rs"]
mod checkpoint_value;
#[path = "../crates/astrid-storage/src/kv/tree/delta_mutation.rs"]
mod delta_mutation;
#[path = "../crates/astrid-storage/src/kv/tree/delta_recovery.rs"]
mod delta_recovery;
#[path = "../crates/astrid-storage/src/kv/tree/delta_replay.rs"]
mod delta_replay;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_replay.rs"]
mod checkpoint_replay;
#[path = "../crates/astrid-storage/src/kv/tree/projection_recovery.rs"]
mod projection_recovery;
#[path = "../crates/astrid-storage/src/kv/tree/delta_totals.rs"]
mod delta_totals;
#[path = "../crates/astrid-storage/src/kv/tree/spill_record.rs"]
mod spill_record;
#[path = "../crates/astrid-storage/src/kv/tree/projection_record.rs"]
mod projection_record;
#[path = "../crates/astrid-storage/src/kv/tree/delta_writer.rs"]
mod delta_writer;
#[path = "../crates/astrid-storage/src/kv/tree/mutation_replay.rs"]
mod mutation_replay;
#[path = "../crates/astrid-storage/src/kv/tree/replay_values.rs"]
mod replay_values;
#[path = "../crates/astrid-storage/src/kv/tree/record_source.rs"]
mod record_source;
mod hosted_projection_record;
mod hosted_checkpoint_point;
mod hosted_checkpoint_descent;
mod hosted_spill_record;
#[path = "../crates/astrid-storage/src/kv/tree/delta_batch.rs"]
mod delta_batch;
#[path = "../crates/astrid-storage/src/kv/tree/delta_chain.rs"]
mod delta_chain;
mod hosted_delta_chain;
mod hosted_delta_replay;
mod hosted_cold_projection;
#[path = "../crates/astrid-storage/src/kv/tree/delta_header.rs"]
mod delta_header;
mod hosted_delta_mutation;
mod hosted_replay_values;
mod hosted_record_source;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_entries.rs"]
mod checkpoint_entries;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_leaf_summary.rs"]
mod checkpoint_leaf_summary;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_leaf_record.rs"]
mod checkpoint_leaf_record;
mod hosted_checkpoint_leaf_record;
mod hosted_checkpoint_record;
mod hosted_checkpoint_entries;
mod hosted_checkpoint_value;
mod hosted_checkpoint_header;
mod hosted_checkpoint_summary;
mod hosted_checkpoint_branch;
mod hosted_checkpoint_child;
mod hosted_checkpoint_key_field;
mod hosted_checkpoint_totals;
mod hosted_checkpoint_reference;
mod hosted_checkpoint_page;
mod hosted_checkpoint_leaf;
mod storage_model { pub(crate) use crate::{ObjectId, RootState}; }
#[path = "../crates/astrid-storage/src/kv/tree/commit_receipt.rs"]
mod kv_commit_receipt;
#[path = "../crates/astrid-storage/src/kv/tree/mutation_ack.rs"]
mod mutation_ack;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_progress.rs"]
mod checkpoint_progress;
#[path = "../crates/astrid-storage/src/kv/tree/checkpoint_walk.rs"]
mod checkpoint_walk;
mod hosted_checkpoint_walk;
mod hosted_checkpoint_membership;
#[path = "../crates/astrid-storage/src/kv/tree/overlay/traversal.rs"]
mod traversal;
#[path = "../crates/astrid-storage/src/kv/tree/overlay/snapshot.rs"]
mod overlay;
#[path = "../crates/astrid-storage/src/kv/tree/overlay/range.rs"]
mod overlay_range;
mod hosted_overlay_range;
#[path = "../crates/astrid-storage/src/kv/tree/overlay/update.rs"]
mod overlay_update;
use overlay_update as update;
#[path = "../crates/astrid-storage/src/kv/tree/overlay/batch.rs"]
mod overlay_batch;
use overlay_batch as batch;
mod hosted_overlay_batch;
#[path = "../crates/astrid-kernel/src/kernel_router/principal_scope.rs"]
mod principal_scope;
#[path = "../crates/astrid-storage/src/principal_directory/binding.rs"]
mod principal_binding;
#[path = "../crates/astrid-capsule/src/grant_owner.rs"]
mod grant_owner;
mod hosted_grant_on_use;
#[path = "../crates/astrid-events/src/event/grant_reply_once.rs"]
mod grant_reply_once;
#[path = "../crates/astrid-kernel/src/grant_profile_write.rs"]
mod grant_profile_write;
#[path = "../crates/astrid-events/src/grant_response_authority.rs"]
mod grant_response_authority;
#[path = "../crates/astrid-events/src/grant_result/selection.rs"]
mod grant_result_selection;
mod hosted_projection_diagnostic;
#[path = "../crates/astrid-events/src/bus/native_prompt/topic.rs"]
mod native_prompt_topic;
#[path = "../crates/astrid-events/src/bus/publication.rs"]
mod bus_publication;
#[path = "../crates/astrid-kernel/src/capsule_materialization/cache_address.rs"]
mod cache_address;

// The scope operation only moves and compares the admitted opaque UID.
type PrincipalUid = u64;
#[path = "../crates/astrid-capsule/src/registry/runtime_scope.rs"]
mod runtime_scope;
use runtime_scope::RuntimeScope;
#[path = "../crates/astrid-capsule/src/registry/generation.rs"]
mod runtime_generation;
use runtime_generation as generation;
#[path = "../crates/astrid-capsule/src/registry/generation_replacement.rs"]
mod generation_replacement;
#[path = "../crates/astrid-capsule/src/registry/instance_swap.rs"]
mod instance_swap;
#[path = "../crates/astrid-capsule/src/registry/source_lookup.rs"]
mod source_lookup;
mod hosted_source_lookup;
#[path = "../crates/astrid-capsule/src/registry/view_lookup.rs"]
mod view_lookup;
#[path = "../crates/astrid-capsule/src/registry/registration.rs"]
mod registration;
mod hosted_registry_lookup;
#[path = "../crates/astrid-capsule/src/registry/uplink_index.rs"]
mod uplink_index;
#[path = "../crates/astrid-capsule/src/registry/viewers.rs"]
mod viewers;
#[path = "../crates/astrid-capsule/src/registry/dependent_views.rs"]
mod dependent_views;
#[path = "../crates/astrid-capsule/src/registry/view_owner.rs"]
mod view_owner;
#[path = "../crates/astrid-events/src/route/gate/state.rs"]
mod route_gate;
#[path = "../crates/astrid-events/src/ipc_ticket.rs"]
mod ipc_ticket;
mod hosted_route_retirement;
#[path = "../crates/astrid-events/src/route/scope.rs"]
mod route_scope;
mod hosted_guest_audit;
#[path = "../crates/astrid-kernel/src/kernel_router/admin/audit_release/decision.rs"]
mod native_audit_release;
#[path = "../crates/astrid-core/src/kernel_api/audit_reply_capability.rs"]
mod native_audit_reply_capability;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/ipc/audit_release/decision.rs"]
mod guest_audit_release;
#[path = "../crates/astrid-core/src/principal/syntax.rs"]
mod principal_syntax;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/net/ingress_frame.rs"]
mod ingress_frame;
#[path = "../crates/astrid-core/src/profile/device_registration.rs"]
mod device_registration;
#[path = "../crates/astrid-core/src/profile/device_sessions/phase.rs"]
mod device_session_phase;
#[path = "../crates/astrid-core/src/profile/device_challenge.rs"]
mod device_challenge;
#[path = "../crates/astrid-core/src/profile/device_admission.rs"]
mod device_admission;
#[path = "../crates/astrid-uplink/src/native/transport_identity.rs"]
mod native_transport_identity;
#[path = "../crates/astrid-capsule/src/engine/wasm/request_identity.rs"]
mod request_identity;
mod hosted_request_identity;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/consent_identity.rs"]
mod consent_identity;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/consent_reply.rs"]
mod consent_reply;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/egress_reply.rs"]
mod egress_reply;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/http/hop.rs"]
mod http_hop;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/http/body.rs"]
mod http_body;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/http/slots.rs"]
mod http_slots;
mod hosted_http_slots;
mod hosted_http_hop;
mod hosted_egress_reply;
mod hosted_consent_reply;
mod hosted_device_profile;
mod hosted_profile_replace;
#[path = "../crates/astrid-capsule/src/profile_cache/published_removal.rs"]
mod published_removal;
#[path = "../crates/astrid-core/src/profile/replacement_barrier.rs"]
mod profile_replacement_barrier;
#[path = "../crates/astrid-core/src/profile/staged_replace.rs"]
mod staged_replace;
#[path = "../crates/astrid-core/src/profile/document_io.rs"]
mod document_io;
#[path = "../crates/astrid-core/src/dirs/profile_name.rs"]
mod profile_name;
#[path = "../crates/astrid-uplink/src/native/recipient.rs"]
mod native_recipient;
mod hosted_broker_reply;
#[path = "../crates/astrid-uplink/src/native/topic_policy.rs"]
mod native_topic_policy;
#[path = "../crates/astrid-uplink/src/frame_segments.rs"]
mod native_frame_segments;
#[path = "../crates/astrid-uplink/src/native/delivery_queue.rs"]
mod native_delivery_queue;
#[path = "../crates/astrid-uplink/src/native/reply_claim.rs"]
mod native_reply_claim;
#[path = "../crates/astrid-events/src/admission/commit.rs"]
mod delivery_commit;
#[path = "../crates/astrid-events/src/ordered_dispatch.rs"]
mod ordered_dispatch;
#[path = "../crates/astrid-core/src/session_token/registered_bearer.rs"]
mod registered_bearer;
#[path = "../crates/astrid-capsule/src/engine/wasm/pool/return_policy.rs"]
mod pool_return;
mod hosted_pool_return;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/io/splice.rs"]
mod io_splice;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/io/dispatch.rs"]
mod io_dispatch;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/io/disposal.rs"]
mod io_disposal;
mod hosted_io_disposal;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/net/destinations.rs"]
mod tcp_destinations;
#[path = "../crates/astrid-core/src/net/ipv4_policy.rs"]
mod ipv4_policy;
#[path = "../crates/astrid-core/src/net/ipv6_policy.rs"]
mod ipv6_policy;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/net/bind_target.rs"]
mod tcp_bind_target;
#[path = "../crates/astrid-capsule/src/engine/wasm/host/net/reservation.rs"]
mod net_reservation;
mod hosted_tcp_destinations;
mod hosted_io_splice;
#[path = "../crates/astrid-kernel/src/runtime_residency.rs"]
mod runtime_residency;
mod hosted_runtime_residency;
#[path = "../crates/astrid-core/src/principal/retirement.rs"]
mod principal_fences;
#[path = "../crates/astrid-storage/src/ownership/pending.rs"]
mod pending_deletions;
use pending_deletions as pending;
#[path = "../crates/astrid-storage/src/ownership/graph_read.rs"]
mod graph_read;
#[path = "../crates/astrid-storage/src/ownership/reservation_validation.rs"]
mod reservation_validation;
use principal_binding::recovery_aliases;
#[path = "../crates/astrid-storage/src/ownership/recovery.rs"]
mod recovery;
mod hosted_retirement_recovery;
#[path = "../crates/astrid-kernel/src/authority_recovery/publication.rs"]
mod retirement_publication;
#[path = "../crates/astrid-mcp/src/server/supervision_policy.rs"]
mod mcp_supervision_policy;
#[path = "../crates/astrid-storage/src/principal_state/lifecycle/native_containment/policy.rs"]
mod native_containment_policy;
#[path = "../crates/astrid-mcp/src/process_transport/linux_scope_policy.rs"]
mod linux_scope_policy;
#[path = "../crates/astrid-mcp/src/process_transport/linux_scope_wire.rs"]
mod linux_scope_wire;
#[path = "../crates/astrid-mcp/src/process_transport/launch_release_policy.rs"]
mod launch_release_policy;
#[path = "../crates/astrid-daemon/src/native_launch_gate/policy.rs"]
mod native_launch_gate_policy;
#[path = "../crates/astrid-core/src/native_executable/package/binding.rs"]
mod native_package_binding;
#[path = "../crates/astrid-core/src/native_executable/package/content_policy.rs"]
mod native_package_content_policy;
#[path = "../crates/astrid-core/src/native_executable/identity.rs"]
mod native_executable_identity;
#[path = "../crates/astrid-core/src/env_policy/native_payload.rs"]
mod native_launch_environment_key;
#[path = "../crates/astrid-mcp/src/process_transport/registration_receipt.rs"]
mod mcp_registration_receipt;
#[path = "../crates/astrid-mcp/src/process_transport/pipe_policy.rs"]
mod mcp_pipe_policy;
#[path = "../crates/astrid-mcp/src/server/receipt_slot.rs"]
mod mcp_receipt_slot;
#[path = "../crates/astrid-mcp/src/process_transport/cleanup_handoff.rs"]
mod mcp_cleanup_handoff;
#[path = "../crates/astrid-mcp/src/server/catalog_update.rs"]
mod mcp_catalog_update;
#[path = "../crates/astrid-mcp/src/capabilities/client/refresh_policy.rs"]
mod mcp_refresh_policy;
#[path = "../crates/astrid-mcp/src/catalog_budget.rs"]
mod mcp_catalog_budget;
#[path = "../crates/astrid-mcp/src/server/peer_selection.rs"]
mod peer_selection;
#[path = "../crates/astrid-mcp/src/server/tool_call.rs"]
mod tool_call;
#[path = "../crates/astrid-capsule/src/engine/mcp/command_path/selection.rs"]
mod mcp_command_path;
#[path = "../crates/astrid-capsule/src/engine/mcp/command_grant.rs"]
mod mcp_command_grant;
#[path = "../crates/astrid-capsule/src/engine/mcp/launch_scope.rs"]
mod mcp_launch_scope;
#[path = "../crates/astrid-capsule/src/engine/mcp_registration.rs"]
mod mcp_registration;
use runtime_generation::RuntimeId as RegistryId;
#[path = "../crates/astrid-capsule/src/engine/mcp_cleanup.rs"]
mod mcp_cleanup;
#[path = "../crates/astrid-capsule/src/engine/mcp/network.rs"]
mod capsule_stdio_network;
#[path = "../crates/astrid-mcp/src/server/command/payload_policy.rs"]
mod mcp_payload_policy;
#[path = "../crates/astrid-mcp/src/server/stdio_policy.rs"]
mod stdio_policy;
#[path = "../crates/astrid-workspace/src/sandbox/prefix_policy.rs"]
mod prefix_policy;
#[path = "../crates/astrid-workspace/src/sandbox/path_literal.rs"]
mod path_literal;
#[path = "../crates/astrid-workspace/src/sandbox/seatbelt_profile.rs"]
mod seatbelt_profile;
#[path = "../crates/astrid-workspace/src/sandbox/bwrap_flags.rs"]
mod bwrap_flags;
mod hosted_mcp_peer;
#[path = "../crates/astrid-cli/src/commands/mcp/mrtr_context.rs"]
mod mrtr_context;
#[path = "../crates/astrid-cli/src/commands/mcp/mrtr_redemption.rs"]
mod mrtr_redemption;
mod hosted_mrtr_context;
#[path = "../crates/astrid-cli/src/commands/mcp/server/invocation.rs"]
mod invocation;
#[path = "../crates/astrid-kernel/src/runtime_work/state.rs"]
mod runtime_work_state;
mod hosted_mount_retirement_receipts;
mod hosted_runtime_work;
mod hosted_mount_reply_progress;
mod hosted_mount_admission;
mod hosted_shutdown_outcomes;
mod hosted_shutdown_collection;
#[path = "../crates/astrid-kernel/src/kernel_router/install/env_edit.rs"]
mod install_env_edit;
#[path = "../crates/astrid-storage/src/capsule_registry/install_attempt/decision.rs"]
mod install_attempt_decision;
mod hosted_install_env;
#[path = "../crates/astrid-kernel/src/kernel_router/install_batch/owners/identity.rs"]
mod install_batch_identity;
mod hosted_install_batch_identity;

#[path = "../crates/astrid-capsule-install/src/install_admission/decision.rs"]
mod install_admission_decision;
mod hosted_install_admission;

#[path = "../crates/astrid-capsule/src/engine/wasm/private_reply/frame.rs"]
mod private_reply_frame;

#[path = "../crates/astrid-capsule/src/engine/wasm/host/elicit/reply_address.rs"]
mod elicit_reply_address;

#[path = "../crates/astrid-events/src/bus/hosted_elicit/address.rs"]
mod hosted_elicit_handoff;

#[path = "../crates/astrid-kernel/src/capsule_candidate/ownership.rs"]
mod capsule_candidate_ownership;

#[path = "../crates/astrid-kernel/src/capsule_retirement/custody.rs"]
mod capsule_retirement_custody;

#[path = "../crates/astrid-kernel/src/capsule_retirement/scope.rs"]
mod capsule_retirement_scope;

#[path = "../crates/astrid-events/src/event/install_envelope.rs"]
mod install_envelope;

#[path = "../crates/astrid-gateway/src/routes/capsules/github_archive/decision.rs"]
mod github_install_source_decision;
mod hosted_gateway_install_source;

#[path = "../crates/astrid-kernel/src/kernel_router/install_batch_archive/snapshot_decision.rs"]
mod install_source_snapshot;

#[path = "../crates/astrid-kernel/src/kernel_router/install/directory_source/budget.rs"]
mod install_directory_source_budget;

#[path = "../crates/astrid-kernel/src/kernel_router/install/directory_source/snapshot.rs"]
mod install_directory_source_snapshot;

#[path = "../crates/astrid-kernel/src/kernel_router/install/transaction_owner.rs"]
mod install_transaction_owner;

#[path = "../crates/astrid-kernel/src/kernel_router/admin/profile_state/profile_binding.rs"]
mod profile_state_binding;
mod hosted_profile_state_binding;

#[path = "../crates/astrid-kernel/src/kernel_router/admin/handlers/inheritance_journal/decision.rs"]
mod profile_inheritance_recovery;
mod hosted_profile_inheritance_recovery;

#[path = "../crates/astrid-capsule/src/engine/wasm/host/ipc_transport_uid.rs"]
mod ipc_transport_uid;
mod hosted_ipc_transport_uid;

#[path = "../crates/astrid-audit/src/log/principal_uid.rs"]
mod audit_principal_uid;


include!("hosted_process_modules.rs");

#[path = "../crates/astrid-kernel/src/audit_sink/admission_state.rs"]
mod audit_admission_state;

#[path = "../crates/astrid-audit/src/log/batch_commit.rs"]
mod audit_batch_commit;

#[path = "../crates/astrid-audit/src/entry/http_binding.rs"]
mod http_recovery_binding;
