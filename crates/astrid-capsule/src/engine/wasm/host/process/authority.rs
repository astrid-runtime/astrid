use super::ErrorCode;
use crate::engine::wasm::host_state::HostState;

impl HostState {
    /// Keep the caller's principal live through the native effect.
    pub(super) fn begin_process_operation(
        &self,
    ) -> Result<Option<crate::engine::wasm::PrincipalInvocationGuard>, ErrorCode> {
        self.begin_host_operation().map_err(|()| {
            if self.effective_cancel_token().is_cancelled() {
                ErrorCode::Cancelled
            } else {
                ErrorCode::CapabilityDenied
            }
        })
    }

    pub(super) fn ensure_process_launch_authority(&self) -> Result<(), ErrorCode> {
        self.invocation_authority_active()
            .then_some(())
            .ok_or(ErrorCode::Cancelled)
    }

    pub(super) fn process_host_refusal(&self, capsule: &str, command: &str) -> Option<String> {
        super::spawn_admission::host_refusal(
            self.security.as_deref(),
            capsule,
            command,
            |gate, capsule, command| {
                crate::engine::wasm::host::util::bounded_block_on(
                    &self.runtime_handle,
                    &self.blocking_semaphore,
                    gate.check_host_process(capsule, command),
                )
                .err()
            },
        )
    }

    pub(super) fn begin_audited_process_launch(
        &self,
        op: &'static str,
        command: &str,
    ) -> Result<Option<crate::engine::wasm::PrincipalInvocationGuard>, ErrorCode> {
        self.begin_process_operation().inspect_err(|error| {
            self.audit_launch_refusal(op, command, error);
        })
    }

    pub(super) fn ensure_audited_process_launch(
        &self,
        op: &'static str,
        command: &str,
    ) -> Result<(), ErrorCode> {
        self.ensure_process_launch_authority().inspect_err(|error| {
            self.audit_launch_refusal(op, command, error);
        })
    }

    fn audit_launch_refusal(&self, op: &'static str, command: &str, error: &ErrorCode) {
        if matches!(error, ErrorCode::CapabilityDenied) {
            let reason = if self.invocation_profile_authorized {
                "principal authority retired"
            } else {
                "invocation profile denied"
            };
            super::record_process_denied(self, op, command, reason);
        } else {
            super::audit_process(self, op, command, &Err::<(), _>(error));
        }
    }
}
