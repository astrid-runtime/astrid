//! Live device registration for a TCP listener effect.
//!
//! `TcpListenerBinding::refusal` stays the principal and generation compare.
//! Beside it, a caller that presents a device must still hold the registration
//! captured on the message. The returned session is held across accept so
//! device retirement cannot finish during the effect. The listener is not
//! pinned to the registration captured at bind: another live device of the
//! same principal is admitted when its own registration is current.

use astrid_core::profile::device_sessions::DeviceSession;

use super::{HostState, TcpListenerBinding, record_net_denied};
use crate::audit_sink::HostAuditEvent;
use crate::engine::wasm::bindings::astrid::net::host::ErrorCode;

const STALE_DEVICE_REGISTRATION: &str = "listener caller device registration is not active";

/// Admit one listener effect, or audit a single denial.
///
/// `Ok(None)` is a caller with no device. `Ok(Some)` must be held until the
/// effect returns. The check does not compare the live registration with one
/// captured at bind.
pub(super) fn admit_listener_device(
    state: &HostState,
    binding: &TcpListenerBinding,
    local_addr: &str,
    peer_addr: &str,
) -> Result<Option<DeviceSession>, ErrorCode> {
    if let Some(reason) = binding.refusal(&state.effective_principal(), state.runtime_generation) {
        deny(state, local_addr, peer_addr, reason);
        return Err(ErrorCode::CapabilityDenied);
    }
    match state.begin_device_operation() {
        Ok(session) => Ok(session),
        Err(()) => {
            deny(state, local_addr, peer_addr, STALE_DEVICE_REGISTRATION);
            Err(ErrorCode::CapabilityDenied)
        },
    }
}

fn deny(state: &HostState, local_addr: &str, peer_addr: &str, reason: &str) {
    record_net_denied(
        state,
        HostAuditEvent::NetAccept {
            local_addr,
            peer_addr,
        },
        reason,
    );
}
