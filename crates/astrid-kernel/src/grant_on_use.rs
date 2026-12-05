//! Grant-on-first-use consent handler (issue #998).
//!
//! Per-principal capsule access (#992/#993) gates the user-invocable tool
//! surface at dispatch. An ungranted call used to be silently dropped; with
//! #998 the dispatcher instead publishes an [`IpcPayload::GrantRequired`] on
//! `astrid.v1.approval`. This module is the kernel's half of the consent loop:
//! it observes those signals, lets an external broker/shim elicit consent, and
//! — on an APPROVE response delivered on the per-request response topic — grants
//! the capsule to the *correlated* principal, reusing the #993 grant machinery.
//!
//! # Security model
//!
//! - **The grant target is never response-supplied.** `(principal, capsule_id)`
//!   comes only from the kernel-observed `GrantRequired` (which the dispatcher
//!   built from the kernel-stamped authenticated caller). It is captured by
//!   value into the per-request awaiter; the response message conveys only a
//!   `decision` for an already-fixed `request_id → target` correlation. The
//!   response payload's fields are never read for the target.
//! - **Authenticity rides on the publish-ACL.** Only the uplink and broker may
//!   publish `astrid.v1.approval.response.*`; a tool capsule cannot forge an
//!   approve. The handler consumes the response without a separate provenance
//!   check, exactly as `host/approval.rs` does — it reacts only to a correctly
//!   topic'd [`IpcPayload::ApprovalResponse`].
//! - **The target is a durable identity, not a name.** The kernel-stamped
//!   `GrantRequired` carries the caller's principal UID beside the alias. The
//!   grant write requires that UID to still be bound to the prompted alias
//!   under the directory lock, so a rename and reuse of the name between the
//!   prompt and the approval cannot grant the replacement. The decision and
//!   the result are attributed to whichever alias the UID is bound to when
//!   the response is handled; an unbound UID has no chain to record on.
//! - **Fail-closed everywhere.** Every error path on the grant (invalid
//!   principal, missing or drifted UID binding, missing or disabled profile,
//!   load/validate/save error, timeout, deny, unknown decision) is a
//!   `warn!(security_event = true)` no-op — never a panic, unwrap, or
//!   default-allow.
//! - **Bounded resource use.** One permanent ordered observer records requests
//!   in a shared correlation table and consumes their responses from the same
//!   event stream, preventing a fast response from racing waiter registration.
//!   Each entry expires at [`GRANT_RESPONSE_TIMEOUT`]. Concurrent in-flight
//!   requests and their durable-completion work share a
//!   [`tokio::sync::Semaphore`] ([`MAX_INFLIGHT_GRANTS`]); new requests are
//!   dropped fail-closed at capacity.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use astrid_capsule::{
    HostApprovalDecision, HostApprovalScope, HostAuditEvent, HostAuditOutcome, HostAuditSink,
};
use astrid_core::principal::PrincipalId;
use astrid_core::profile::PrincipalProfile;
use astrid_events::ipc::{IpcMessage, IpcPayload, Topic};
use astrid_events::{AstridEvent, EventMetadata};
use tracing::{info, warn};

use crate::Kernel;

/// Maximum time the per-request awaiter waits for a consent response before it
/// drops fail-closed, in milliseconds. Mirrors `host/approval.rs`'s
/// `MAX_APPROVAL_TIMEOUT_MS` (60s) so grant-on-use and plain approval share one
/// human-facing budget.
const GRANT_RESPONSE_TIMEOUT_MS: u64 = 60_000;

/// [`GRANT_RESPONSE_TIMEOUT_MS`] as a [`Duration`].
const GRANT_RESPONSE_TIMEOUT: Duration = Duration::from_millis(GRANT_RESPONSE_TIMEOUT_MS);

/// Hard cap on concurrent in-flight grant-on-use requests. A flood of
/// gate-misses cannot spawn unbounded awaiter tasks: at cap, a new
/// `GrantRequired` is dropped fail-closed.
const MAX_INFLIGHT_GRANTS: usize = 1024;

/// Stable lag label for the permanent ordered approval observer.
const OBSERVER_SUBSCRIBER: &str = "grant_on_use_observer";

/// Approval action name recorded for a grant-on-use decision; the dispatcher
/// records the prompt under the same name.
const GRANT_ACTION: &str = astrid_capsule::access::GRANT_APPROVAL_ACTION;

/// The approve set, replicated from `host/approval.rs::decision_from_str`.
/// Anything else — explicit deny, unknown string, or empty — is NOT an approve.
fn is_approved(decision: &str) -> bool {
    matches!(decision, "approve" | "approve_session" | "approve_always")
}

/// Spawn the permanent grant-on-first-use consent handler.
///
/// Subscribes once to the ordered event stream (counting toward
/// `INTERNAL_SUBSCRIBER_COUNT`) and keeps a bounded correlation map. Recording
/// both requests and responses from one receiver is important: a fast native
/// responder can never publish before a per-request waiter exists, because the
/// request event is necessarily consumed first from the same ordered stream.
pub(crate) fn spawn_grant_on_use_handler(kernel: Arc<Kernel>) -> astrid_runtime::JoinHandle<()> {
    // Subscribe synchronously before returning so no request published after
    // kernel construction can precede observer registration. EventReceiver's
    // topic filters still consume the same broadcast stream, so a single
    // unfiltered receiver is both cheaper and strictly ordered across the
    // request and per-request response topics we correlate here.
    let mut observer = kernel.event_bus.subscribe_as(OBSERVER_SUBSCRIBER);
    let inflight = Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_GRANTS));

    astrid_runtime::spawn(async move {
        let mut pending = HashMap::<String, PendingGrant>::new();
        let mut shutdown = kernel.shutdown_tx.subscribe();
        loop {
            let until_expiry = pending
                .values()
                .map(|entry| {
                    entry
                        .deadline
                        .saturating_duration_since(astrid_runtime::time::Instant::now())
                })
                .min()
                .unwrap_or(GRANT_RESPONSE_TIMEOUT);

            tokio::select! {
                _ = shutdown.wait_for(|closing| *closing) => break,
                event = observer.recv() => {
                    let Some(event) = event else {
                        break;
                    };
                    process_event(&kernel, &inflight, &mut pending, &event);
                }
                () = astrid_runtime::time::sleep(until_expiry), if !pending.is_empty() => {
                    expire_pending(&kernel, &mut pending);
                }
            }
        }
    })
}

struct PendingGrant {
    principal: String,
    principal_uid: astrid_core::PrincipalUid,
    request_owner: astrid_events::ipc::RequestOwnerId,
    capsule_id: String,
    deadline: astrid_runtime::time::Instant,
    /// Keeps the flood-control slot through durable grant completion.
    _permit: tokio::sync::OwnedSemaphorePermit,
}

fn process_event(
    kernel: &Arc<Kernel>,
    inflight: &Arc<tokio::sync::Semaphore>,
    pending: &mut HashMap<String, PendingGrant>,
    event: &AstridEvent,
) {
    let Some(_work) = kernel.runtime_work.admit() else {
        return;
    };
    let AstridEvent::Ipc { message, metadata } = event else {
        return;
    };

    match &message.payload {
        IpcPayload::GrantRequired {
            request_id,
            request_owner,
            principal,
            capsule_id,
        } if message.topic == Topic::approval_request() => record_grant_request(
            inflight,
            pending,
            message,
            request_id,
            request_owner,
            (principal, metadata.grant_principal_uid()),
            capsule_id,
        ),
        IpcPayload::ApprovalResponse {
            request_id,
            decision,
            ..
        } if message.topic == Topic::approval_response(request_id) => {
            handle_grant_response(kernel, pending, message, request_id, decision);
        },
        _ => {},
    }
}

/// Record a grant-on-use decision on the audit log. The dispatcher committed
/// the prompt under the same `request_id` before publishing it.
fn audit_grant(
    kernel: &Kernel,
    principal: &str,
    event: HostAuditEvent<'_>,
    outcome: HostAuditOutcome<'_>,
) {
    if let Ok(principal) = PrincipalId::new(principal) {
        kernel.audit_sink.record(&principal, event, outcome);
    }
}

/// The alias a decision for `uid` is recorded under: the one the durable
/// identity is bound to now, or `None` when it is unbound.
fn live_principal(kernel: &Kernel, uid: astrid_core::PrincipalUid) -> Option<PrincipalId> {
    kernel.principal_directory.alias_for(uid).ok()
}

fn audit_grant_decision(
    kernel: &Kernel,
    entry: &PendingGrant,
    request_id: &str,
    scope: Option<HostApprovalScope>,
    via: &str,
    outcome: HostAuditOutcome<'_>,
) {
    let Some(principal) = live_principal(kernel, entry.principal_uid) else {
        warn!(
            security_event = true,
            principal = %entry.principal,
            capsule = %entry.capsule_id,
            %request_id,
            "grant-on-use: durable principal is unbound; decision not recorded"
        );
        return;
    };
    let decision = HostAuditEvent::ApprovalDecided(HostApprovalDecision {
        request_id: Some(request_id),
        request: None,
        action: GRANT_ACTION,
        resource: &entry.capsule_id,
        scope,
        via,
    });
    audit_grant(kernel, principal.as_str(), decision, outcome);
}

fn record_grant_request(
    inflight: &Arc<tokio::sync::Semaphore>,
    pending: &mut HashMap<String, PendingGrant>,
    message: &IpcMessage,
    request_id: &str,
    request_owner: &str,
    subject: (&str, Option<astrid_core::PrincipalUid>),
    capsule_id: &str,
) {
    let (principal, principal_uid) = subject;
    let Some(principal_uid) = principal_uid else {
        warn!(
            security_event = true,
            principal,
            capsule = %capsule_id,
            %request_id,
            "grant-on-use: GrantRequired without a durable principal uid; ignoring (fail-closed)"
        );
        return;
    };
    if message.principal.as_deref() != Some(principal) {
        warn!(
            security_event = true,
            principal,
            stamped_principal = message.principal.as_deref().unwrap_or("<none>"),
            capsule = %capsule_id,
            %request_id,
            "grant-on-use: GrantRequired principal stamp differs from the metadata principal; ignoring (fail-closed)"
        );
        return;
    }
    if message.source_id != uuid::Uuid::nil() {
        warn!(
            security_event = true,
            source = %message.source_id,
            %request_id,
            %principal,
            capsule = %capsule_id,
            "grant-on-use: GrantRequired from non-kernel source; ignoring (fail-closed)"
        );
        return;
    }
    let Some(stamped_owner) = message.request_owner else {
        warn!(
            security_event = true,
            %request_id,
            %principal,
            capsule = %capsule_id,
            "grant-on-use: unattributed request; ignoring (fail-closed)"
        );
        return;
    };
    if request_owner != stamped_owner.to_string() {
        warn!(
            security_event = true,
            %request_id,
            %principal,
            capsule = %capsule_id,
            "grant-on-use: payload owner differs from host metadata; ignoring"
        );
        return;
    }
    if pending.contains_key(request_id) {
        warn!(
            security_event = true,
            %request_id,
            %principal,
            capsule = %capsule_id,
            "grant-on-use duplicate request id; dropping"
        );
        return;
    }
    let Ok(permit) = Arc::clone(inflight).try_acquire_owned() else {
        warn!(
            security_event = true,
            %request_id,
            %principal,
            capsule = %capsule_id,
            "grant-on-use inflight cap reached; dropping"
        );
        return;
    };
    let deadline = astrid_runtime::time::Instant::now()
        .checked_add(GRANT_RESPONSE_TIMEOUT)
        .unwrap_or_else(astrid_runtime::time::Instant::now);
    pending.insert(
        request_id.to_owned(),
        PendingGrant {
            principal: principal.to_owned(),
            principal_uid,
            request_owner: stamped_owner,
            capsule_id: capsule_id.to_owned(),
            deadline,
            _permit: permit,
        },
    );
}

fn handle_grant_response(
    kernel: &Arc<Kernel>,
    pending: &mut HashMap<String, PendingGrant>,
    message: &IpcMessage,
    request_id: &str,
    decision: &str,
) {
    let Some(entry) = pending.get(request_id) else {
        return;
    };
    if entry.deadline <= astrid_runtime::time::Instant::now() {
        let expired = pending
            .remove(request_id)
            .expect("expired pending grant disappeared after immutable lookup");
        warn!(
            security_event = true,
            principal = %expired.principal,
            capsule = %expired.capsule_id,
            "grant-on-use: late consent response rejected after timeout"
        );
        audit_grant_decision(
            kernel,
            &expired,
            request_id,
            None,
            "timeout",
            HostAuditOutcome::Denied("response arrived after the timeout"),
        );
        return;
    }
    if message.principal.as_deref() != Some(entry.principal.as_str()) {
        warn!(
            security_event = true,
            expected_principal = %entry.principal,
            got_principal = message.principal.as_deref().unwrap_or("<none>"),
            capsule = %entry.capsule_id,
            "grant-on-use: rejected cross-principal approval response"
        );
        return;
    }
    if message.request_owner != Some(entry.request_owner) {
        let got_request_owner = message.request_owner.map(|owner| owner.to_string());
        warn!(
            security_event = true,
            principal = %entry.principal,
            expected_request_owner = %entry.request_owner,
            got_request_owner = got_request_owner.as_deref().unwrap_or("<none>"),
            capsule = %entry.capsule_id,
            "grant-on-use: rejected response from the wrong authenticated request owner"
        );
        return;
    }

    let entry = pending
        .remove(request_id)
        .expect("pending grant disappeared after immutable lookup");
    if !is_approved(decision) {
        warn!(
            security_event = true,
            principal = %entry.principal,
            capsule = %entry.capsule_id,
            %decision,
            "grant-on-use: consent not approved; no grant (fail-closed)"
        );
        audit_grant_decision(
            kernel,
            &entry,
            request_id,
            None,
            "user",
            HostAuditOutcome::Denied("denied by user"),
        );
        return;
    }

    let kernel = Arc::clone(kernel);
    let request_id = request_id.to_owned();
    astrid_runtime::spawn(async move {
        complete_grant(&kernel, &request_id, entry).await;
    });
}

fn expire_pending(kernel: &Kernel, pending: &mut HashMap<String, PendingGrant>) {
    let Some(_work) = kernel.runtime_work.admit() else {
        pending.clear();
        return;
    };
    let now = astrid_runtime::time::Instant::now();
    pending.retain(|request_id, entry| {
        let keep = entry.deadline > now;
        if !keep {
            warn!(
                security_event = true,
                principal = %entry.principal,
                capsule = %entry.capsule_id,
                "grant-on-use: no consent response before timeout; no grant (fail-closed)"
            );
            audit_grant_decision(
                kernel,
                entry,
                request_id,
                None,
                "timeout",
                HostAuditOutcome::Denied("no response before the timeout"),
            );
        }
        keep
    });
}

async fn complete_grant(kernel: &Arc<Kernel>, request_id: &str, entry: PendingGrant) {
    let Some(_work) = kernel.runtime_work.admit() else {
        return;
    };
    // The decision belongs to the durable identity the prompt named, under
    // whichever alias it is bound to now. `grant_capsule` reads that alias in
    // the locked section that performs the write, so an applied grant always
    // reaches its decision and result. An unbound identity has no chain to
    // record on and gets no result.
    let (principal, applied) = match grant_capsule(
        kernel,
        &entry.principal,
        entry.principal_uid,
        &entry.capsule_id,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(refusal) => {
            warn!(
                security_event = true,
                principal = %entry.principal,
                capsule = %entry.capsule_id,
                %request_id,
                reason = refusal.as_str(),
                "grant-on-use: durable principal has no live binding; decision not recorded and no result published"
            );
            return;
        },
    };
    let granted = applied.is_ok();
    // The decision is durable before the result is published, as for other
    // answered prompts: a shutdown right after the result cannot lose it, and
    // the chain shows the approval before the grant it caused. A user who
    // approved but whose grant was refused gets a denial that names the
    // refusal, never a granted scope with a failed outcome.
    let decision = HostAuditEvent::ApprovalDecided(HostApprovalDecision {
        request_id: Some(request_id),
        request: None,
        action: GRANT_ACTION,
        resource: &entry.capsule_id,
        scope: granted.then_some(HostApprovalScope::Always),
        via: match &applied {
            Ok(_) => "user",
            Err(refusal) => refusal.as_str(),
        },
    });
    let outcome = match &applied {
        Ok(_) => HostAuditOutcome::Allowed,
        Err(refusal) => HostAuditOutcome::Denied(refusal.as_str()),
    };
    kernel
        .audit_sink
        .commit(&principal, decision, outcome)
        .await;
    let audit_capsule = entry.capsule_id.clone();
    let payload = IpcPayload::GrantResult {
        request_id: request_id.to_owned(),
        request_owner: entry.request_owner.to_string(),
        principal: principal.to_string(),
        capsule_id: entry.capsule_id,
        granted,
    };
    let message = IpcMessage::new(Topic::grant_result(request_id), payload, uuid::Uuid::nil())
        .with_principal(principal.to_string())
        .with_request_owner(entry.request_owner);
    let _ = kernel.event_bus.publish(AstridEvent::Ipc {
        message,
        metadata: EventMetadata::new("grant-on-use"),
    });
    // The applied grant is appended after the result is published, keeping
    // that durable append off the caller's path.
    if applied == Ok(true) {
        crate::grant_audit::record_grant_change(
            kernel,
            &principal,
            "capsule",
            (vec![audit_capsule], Vec::new()),
            "grant_on_use",
            "grant-on-use approval",
        )
        .await;
    }
}

/// Why an approved grant-on-use request did not grant. Each refusal is
/// logged as a security event where it is detected and named in the audit
/// decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GrantRefusal {
    NameInvalid,
    BindingChanged,
    BindingUnchecked,
    ProfileDisabled,
    ProfileUnwritable,
}

impl GrantRefusal {
    fn as_str(self) -> &'static str {
        match self {
            Self::NameInvalid => "principal name is invalid",
            Self::BindingChanged => "principal binding changed since the prompt",
            Self::BindingUnchecked => "principal binding could not be checked",
            Self::ProfileDisabled => "principal profile is disabled",
            Self::ProfileUnwritable => "profile could not be updated",
        }
    }
}

/// Grant `capsule_id` to `principal`, reusing the #993 admin grant machinery
/// (load → set-delta → validate → save → cache-invalidate) under the kernel's
/// `admin_write_lock` so a concurrent `agent modify` cannot race the
/// load-modify-save on the same profile. Fail-closed on every error.
///
/// `Ok((alias, Ok(changed)))` when the capsule is granted, with `changed`
/// false if it already was. `Ok((alias, Err(refusal)))` when the durable
/// principal is still bound to `alias` but nothing was granted, so the
/// refusal is recorded on that alias's chain. `Err(refusal)` when the
/// principal has no live alias to record on. Every refusal is also logged as
/// a security event at the site that detected it.
async fn grant_capsule(
    kernel: &Arc<Kernel>,
    principal: &str,
    uid: astrid_core::PrincipalUid,
    capsule_id: &str,
) -> Result<(PrincipalId, Result<bool, GrantRefusal>), GrantRefusal> {
    /// What the directory lock allowed: a profile write, or a refusal
    /// because the UID no longer resolves to the prompted alias.
    enum Attempt {
        Applied(PrincipalId, Result<bool, GrantRefusal>),
        Drifted(PrincipalId),
    }

    let Ok(pid) = PrincipalId::new(principal) else {
        warn!(
            security_event = true,
            principal = %principal,
            capsule = %capsule_id,
            "grant-on-use: invalid principal string; no grant (fail-closed)"
        );
        return Err(GrantRefusal::NameInvalid);
    };

    // Serialize with `agent modify` (#993) so the load-modify-save is atomic.
    // The binding check and the profile write run under the directory read
    // lock, so a rename that takes the write lock cannot slip between them.
    // The alias the write used is the alias the decision is recorded on.
    let _guard = kernel.admin_write_lock.lock().await;
    let attempt = kernel
        .principal_directory
        .with_live_uid_binding(uid, |current| {
            Ok(if current == &pid {
                Attempt::Applied(
                    current.clone(),
                    apply_capsule_grant(kernel, current, capsule_id),
                )
            } else {
                Attempt::Drifted(current.clone())
            })
        });
    match attempt {
        Ok(Some(Attempt::Applied(alias, applied))) => Ok((alias, applied)),
        Ok(Some(Attempt::Drifted(alias))) => {
            warn!(
                security_event = true,
                principal = %pid,
                live_principal = %alias,
                capsule = %capsule_id,
                "grant-on-use: principal is no longer bound to the prompted durable identity; no grant (fail-closed)"
            );
            Ok((alias, Err(GrantRefusal::BindingChanged)))
        },
        Ok(None) => {
            warn!(
                security_event = true,
                principal = %pid,
                capsule = %capsule_id,
                "grant-on-use: durable principal has no live binding; no grant (fail-closed)"
            );
            Err(GrantRefusal::BindingChanged)
        },
        Err(error) => {
            warn!(
                security_event = true,
                principal = %pid,
                capsule = %capsule_id,
                error = %error,
                "grant-on-use: durable binding lookup failed; no grant (fail-closed)"
            );
            Err(GrantRefusal::BindingUnchecked)
        },
    }
}

fn apply_capsule_grant(
    kernel: &Arc<Kernel>,
    pid: &PrincipalId,
    capsule_id: &str,
) -> Result<bool, GrantRefusal> {
    use crate::kernel_router::admin::handlers::{apply_set_delta, principal_profile_path};

    let path = principal_profile_path(kernel, pid);
    // A grant for a principal with no profile on disk is a fail-closed no-op,
    // NOT a create: `load_required` reports a missing profile as an error, so
    // a phantom principal is never materialized with a grant.
    let mut profile = match PrincipalProfile::load_required(&kernel.astrid_home, pid) {
        Ok(profile) if profile.enabled => profile,
        Ok(_) => {
            warn!(
                security_event = true,
                principal = %pid,
                capsule = %capsule_id,
                "grant-on-use: principal profile is disabled; no grant (fail-closed)"
            );
            return Err(GrantRefusal::ProfileDisabled);
        },
        Err(e) => {
            warn!(
                security_event = true,
                principal = %pid,
                capsule = %capsule_id,
                error = %e,
                "grant-on-use: profile load failed; no grant and no profile created (fail-closed)"
            );
            return Err(GrantRefusal::ProfileUnwritable);
        },
    };

    let changed = match apply_set_delta::<astrid_core::CapsuleGrant>(
        &mut profile.capsules,
        &[capsule_id.to_string()],
        &[],
    ) {
        Ok(changed) => changed,
        Err(e) => {
            warn!(
                security_event = true,
                principal = %pid,
                capsule = %capsule_id,
                error = %e,
                "grant-on-use: capsule grant rejected; no grant (fail-closed)"
            );
            return Err(GrantRefusal::ProfileUnwritable);
        },
    };
    if !changed {
        // Already granted — idempotent. Invalidate to be safe; no save needed.
        kernel.profile_cache.invalidate(pid);
        return Ok(false);
    }

    // Validate before saving: re-run the profile invariants (#993). On reject,
    // do NOT save — a malformed grant must never reach disk.
    if let Err(e) = profile.validate() {
        warn!(
            security_event = true,
            principal = %pid,
            capsule = %capsule_id,
            error = %e,
            "grant-on-use: profile rejected by validation; no grant (fail-closed)"
        );
        return Err(GrantRefusal::ProfileUnwritable);
    }
    if let Err(e) = profile.save_to_path(&path) {
        warn!(
            security_event = true,
            principal = %pid,
            capsule = %capsule_id,
            error = %e,
            "grant-on-use: profile save failed; no grant (fail-closed)"
        );
        return Err(GrantRefusal::ProfileUnwritable);
    }
    kernel.profile_cache.invalidate(pid);

    info!(
        security_event = true,
        principal = %pid,
        capsule = %capsule_id,
        "grant-on-first-use: capsule granted via elicited consent"
    );
    Ok(true)
}

#[cfg(test)]
#[path = "grant_on_use_tests.rs"]
mod tests;
