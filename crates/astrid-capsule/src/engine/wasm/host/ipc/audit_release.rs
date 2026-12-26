//! Bind a hosted audit handoff to the subscriber's live authority.

use astrid_core::{PrincipalId, PrincipalUid};
use astrid_events::{AstridEvent, IpcMessage, ipc::Topic};

use super::HostState;

#[path = "audit_release/decision.rs"]
mod decision;

#[derive(Clone)]
pub(super) struct Reader {
    principal: PrincipalId,
    uid: Option<PrincipalUid>,
    invocation: bool,
    firehose: bool,
}

impl Reader {
    pub(super) fn capture(state: &HostState, firehose: bool) -> Self {
        let (principal, uid) = if state.interceptor_active {
            (state.effective_principal(), state.invocation_storage_uid)
        } else if state.system_runtime {
            (state.principal.clone(), None)
        } else {
            (state.principal.clone(), state.runtime_owner_uid)
        };
        Self {
            principal,
            uid,
            invocation: state.interceptor_active,
            firehose,
        }
    }

    pub(super) fn enqueue_scope(&self, state: &HostState) -> astrid_events::GuestAuditScope {
        let scope = astrid_events::GuestAuditScope::own(self.uid);
        let (Some(uid), Some(groups), Some(cache)) = (
            self.uid,
            state.audit_groups.as_ref(),
            state.profile_cache.as_ref(),
        ) else {
            return scope;
        };
        if !decision::may_prepare_firehose(self.firehose, self.invocation) {
            return scope;
        }
        // Warm a cold profile here, before the route can receive events.
        let _ = cache.resolve(&self.principal);
        let principal = self.principal.clone();
        let directory = state.principal_directory.clone();
        let groups = groups.clone();
        let cache = cache.clone();
        scope.with_firehose_probe(move |commit| {
            let Ok(_groups) = groups.writer.try_lock() else {
                return;
            };
            let Some(_binding) = directory.try_guard_binding(&principal, uid) else {
                return;
            };
            let _ = cache.try_with_current_profile(&principal, |profile| {
                let snapshot = groups.groups.load_full();
                let allowed = profile.enabled
                    && crate::engine::wasm::resolve_audit_firehose(
                        Some(profile),
                        Some(&snapshot),
                        &principal,
                    )
                    && std::sync::Arc::ptr_eq(&snapshot, &groups.groups.load_full());
                if allowed {
                    commit();
                }
            });
        })
    }

    fn still_owns_subscription(&self, state: &HostState) -> bool {
        let active = Self::capture(state, false);
        self.invocation == active.invocation
            && self.principal == active.principal
            && self.uid == active.uid
    }

    fn release(
        &self,
        state: &HostState,
        event: &AstridEvent,
        message: &IpcMessage,
    ) -> Option<IpcMessage> {
        let uid = self.uid?;
        if !self.still_owns_subscription(state) || !state.event_bus.is_kernel_reply(event) {
            return None;
        }
        let own = message.principal.as_deref() == Some(self.principal.as_str())
            && event.metadata().audit_principal_uid() == Some(uid);

        if own {
            let _binding = state
                .principal_directory
                .try_guard_binding(&self.principal, uid)?;
            return live_handoff(state, message);
        }
        if !decision::may_prepare_firehose(self.firehose, self.invocation) {
            return None;
        }

        let groups = state.audit_groups.as_ref()?;
        let cache = state.profile_cache.as_ref()?;
        // Resolve before acquiring authority guards because cache misses may
        // need I/O. Re-pin that exact profile after acquiring the UID view.
        let profile = cache.resolve(&self.principal).ok()?;
        let _groups = groups.writer.try_lock().ok()?;
        let _binding = state
            .principal_directory
            .try_guard_binding(&self.principal, uid)?;
        let _profile = cache.try_hold_snapshot(&self.principal, &profile)?;
        let admitted_groups = groups.groups.load_full();
        let allowed = profile.enabled
            && crate::engine::wasm::resolve_audit_firehose(
                Some(&profile),
                Some(&admitted_groups),
                &self.principal,
            );
        if !allowed {
            return None;
        }
        let pending = live_handoff(state, message)?;
        let groups_still_current =
            std::sync::Arc::ptr_eq(&admitted_groups, &groups.groups.load_full());
        decision::release_firehose(
            pending,
            groups_still_current,
            state.route_admission_gate.is_published()
                && !state.effective_cancel_token().is_cancelled(),
        )
    }
}

fn live_handoff(state: &HostState, message: &IpcMessage) -> Option<IpcMessage> {
    let pending = message.clone();
    (state.route_admission_gate.is_published() && !state.effective_cancel_token().is_cancelled())
        .then_some(pending)
}

pub(super) fn select_message(
    state: &HostState,
    event: &AstridEvent,
    reader: Option<&Reader>,
) -> Option<IpcMessage> {
    let AstridEvent::Ipc { message, .. } = event else {
        return None;
    };
    if !astrid_events::ipc::delivery_failure::visible_to(message, state.capsule_uuid) {
        return None;
    }
    if message.topic.as_str() == Topic::AUDIT_ENTRY && state.event_bus.has_hosted_elicitation() {
        return reader?.release(state, event, message);
    }
    Some(message.clone())
}
