use super::ErrorCode;
use crate::engine::wasm::host_state::HostState;

impl HostState {
    /// Keep the caller's principal live through the native effect.
    pub(super) fn begin_process_operation(
        &self,
    ) -> Result<Option<crate::engine::wasm::PrincipalInvocationGuard>, ErrorCode> {
        self.begin_host_operation()
            .map_err(|()| ErrorCode::CapabilityDenied)
    }

    pub(super) fn ensure_process_launch_authority(&self) -> Result<(), ErrorCode> {
        self.invocation_authority_active()
            .then_some(())
            .ok_or(ErrorCode::Cancelled)
    }
}
