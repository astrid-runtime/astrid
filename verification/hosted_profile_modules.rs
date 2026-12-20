// Module declarations for hosted profile, IPC identity, and audit proofs.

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

#[path = "../crates/astrid-capabilities/src/policy/attenuation.rs"]
mod management_attenuation;

#[path = "../crates/astrid-kernel/src/runtime_policy/profile_handoff.rs"]
mod native_profile_handoff;

#[path = "../crates/astrid-capsule/src/profile_cache/snapshot_guard.rs"]
mod cached_snapshot_guard;

use cached_snapshot_guard::SnapshotGuardError;
