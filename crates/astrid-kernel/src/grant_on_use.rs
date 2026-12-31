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
//! - **External replies carry the original transport authority.** The handler
//!   checks the stamped subject, owner and registration against the offer and
//!   requires a host-only receipt for the exact approval envelope. The writer
//!   retains the receipt's live scope through the synchronous profile write.
//! - **Fail-closed everywhere.** Every error path on the grant (invalid
//!   principal, missing profile, load/validate/save error, timeout, deny,
//!   unknown decision) is a `warn!(security_event = true)` no-op — never a
//!   panic, unwrap, or default-allow.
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

use astrid_capsule::{HostApprovalDecision, HostApprovalScope, HostAuditEvent, HostAuditOutcome};
use astrid_core::principal::PrincipalId;
use astrid_core::profile::PrincipalProfile;
use astrid_events::ipc::{
    DeviceStamp, IpcMessage, IpcPayload, MessageOrigin, OwnedDeviceStamp, Topic,
};
use astrid_events::{AstridEvent, EventMetadata, GrantReplyAuthority, grant_response_authority};
use tracing::{info, warn};

use crate::Kernel;

#[path = "grant_profile_write.rs"]
mod grant_profile_write;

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
    origin: MessageOrigin,
    device: OwnedDeviceStamp,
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
            handle_grant_response(kernel, pending, message, metadata, request_id, decision);
        },
        _ => {},
    }
}

/// Record a grant-on-use decision on the audit log. The dispatcher committed
/// the prompt under the same `request_id` before publishing it.
fn audit_grant_decision(
    kernel: &Kernel,
    entry: &PendingGrant,
    request_id: &str,
    scope: Option<HostApprovalScope>,
    via: &str,
    outcome: HostAuditOutcome<'_>,
) {
    let decision = HostApprovalDecision {
        request_id: Some(request_id),
        request: None,
        action: GRANT_ACTION,
        resource: &entry.capsule_id,
        scope,
        via,
    };
    if let Ok(principal) = PrincipalId::new(&entry.principal) {
        kernel.audit_sink.record_captured_approval(
            &principal,
            entry.principal_uid,
            decision,
            outcome,
        );
    }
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
    let (principal, Some(principal_uid)) = subject else {
        return;
    };
    if message.principal.as_deref() != Some(principal) {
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
            origin: message.origin,
            device: message.device_stamp().into(),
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
    metadata: &EventMetadata,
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

    if !reply_matches_offer(entry, message) {
        warn!(
            security_event = true,
            %request_id,
            principal = %entry.principal,
            "grant-on-use: response transport authority differs from the original offer"
        );
        return;
    }

    let responder = if entry.origin == MessageOrigin::System {
        None
    } else {
        let Some(authority) = metadata.grant_reply_authority(message) else {
            return;
        };
        Some(authority)
    };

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
        complete_grant(&kernel, &request_id, entry, responder.as_ref()).await;
    });
}

fn reply_matches_offer(entry: &PendingGrant, message: &IpcMessage) -> bool {
    let offered = entry.device.as_stamp();
    let response = message.device_stamp();
    grant_response_authority::matches(
        entry.origin == message.origin,
        entry.origin != MessageOrigin::System,
        entry.principal_uid.as_bytes(),
        message.transport_principal_uid.as_ref(),
        (
            offered.fingerprint,
            offered.registration.map(|id| id.as_u128()),
        ),
        (
            response.fingerprint,
            response.registration.map(|id| id.as_u128()),
        ),
    )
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

async fn complete_grant(
    kernel: &Arc<Kernel>,
    request_id: &str,
    entry: PendingGrant,
    responder: Option<&GrantReplyAuthority>,
) {
    let Some(_work) = kernel.runtime_work.admit() else {
        return;
    };
    let applied = grant_capsule(
        kernel,
        &entry.principal,
        entry.principal_uid,
        &entry.capsule_id,
        entry.device.as_stamp(),
        responder,
    )
    .await;
    let granted = applied.is_some();
    // Await the decision append before publishing the result. The audit sink
    // reports append failures separately from the outcome of the profile write.
    let principal = if granted {
        PrincipalId::new(&entry.principal).ok()
    } else {
        kernel
            .principal_directory
            .alias_for(entry.principal_uid)
            .ok()
    };
    if !granted && principal.is_none() {
        return;
    }
    if let Some(principal) = &principal {
        const GRANT_REFUSED: &str = "grant could not be applied to the original principal";
        let decision = HostAuditEvent::ApprovalDecided(HostApprovalDecision {
            request_id: Some(request_id),
            request: None,
            action: GRANT_ACTION,
            resource: &entry.capsule_id,
            scope: granted.then_some(HostApprovalScope::Always),
            via: if granted { "user" } else { GRANT_REFUSED },
        });
        let outcome = if granted {
            HostAuditOutcome::Allowed
        } else {
            HostAuditOutcome::Denied(GRANT_REFUSED)
        };
        kernel
            .audit_sink
            .commit_direct(principal, Some(entry.principal_uid), decision, outcome)
            .await;
    }
    let audit_capsule = entry.capsule_id.clone();
    let payload = IpcPayload::GrantResult {
        request_id: request_id.to_owned(),
        request_owner: entry.request_owner.to_string(),
        principal: entry.principal.clone(),
        capsule_id: entry.capsule_id,
        granted,
    };
    let mut message = IpcMessage::new(Topic::grant_result(request_id), payload, uuid::Uuid::nil())
        .with_principal(entry.principal)
        .with_request_owner(entry.request_owner)
        .with_origin(entry.origin);
    let device = entry.device.as_stamp();
    message.device_key_id = device.fingerprint.map(str::to_owned);
    message.device_registration_id = device.registration;
    if entry.origin != MessageOrigin::System {
        message.transport_principal_uid = Some(*entry.principal_uid.as_bytes());
    }
    let _ = kernel
        .event_bus
        .publish_native_grant_result(&AstridEvent::Ipc {
            message,
            metadata: EventMetadata::new("grant-on-use"),
        });
    // The applied grant is appended after the result is published, keeping
    // that durable append off the caller's path.
    if applied == Some(true)
        && let Some(principal) = principal
    {
        crate::grant_audit::record_grant_change(
            kernel,
            &principal,
            "capsule",
            (vec![audit_capsule], Vec::new()),
            "grant_on_use",
            "grant-on-use approval",
            Some(entry.principal_uid),
        )
        .await;
    }
}

/// Grant `capsule_id` to `principal`, reusing the #993 admin grant machinery
/// (load → set-delta → validate → save → cache-invalidate) under the kernel's
/// `admin_write_lock` so a concurrent `agent modify` cannot race the
/// load-modify-save on the same profile. Fail-closed on every error.
///
/// `None` when no grant was made; `Some(changed)` when the capsule is granted,
/// with `changed` false if it already was.
async fn grant_capsule(
    kernel: &Arc<Kernel>,
    principal: &str,
    uid: astrid_core::PrincipalUid,
    capsule_id: &str,
    device: DeviceStamp<'_>,
    responder: Option<&GrantReplyAuthority>,
) -> Option<bool> {
    let Ok(pid) = PrincipalId::new(principal) else {
        warn!(
            security_event = true,
            principal = %principal,
            capsule = %capsule_id,
            "grant-on-use: invalid principal string; no grant (fail-closed)"
        );
        return None;
    };

    // Serialize with `agent modify` (#993) so the load-modify-save is atomic.
    let _guard = kernel.admin_write_lock.lock().await;
    let _retirement = kernel.capabilities.try_hold_unfenced_principal(&pid)?;
    kernel
        .principal_directory
        .with_live_uid_binding(uid, |current| {
            if current != &pid {
                return Ok(None);
            }
            let apply = || apply_capsule_grant(kernel, current, capsule_id, device);
            let authorized_apply = || match responder {
                Some(authority) => authority.with_live(apply).flatten(),
                None => apply(),
            };
            let applied = if device.fingerprint.is_some() {
                let mut applied = None;
                kernel
                    .native_device_fences
                    .with_unfenced(uid, device, &mut || {
                        applied = authorized_apply();
                    });
                applied
            } else if device.registration.is_none() {
                authorized_apply()
            } else {
                None
            };
            // Invalidate after releasing the transport and device guards.
            if let Some(changed) = applied {
                kernel.profile_cache.invalidate(current);
                if changed {
                    info!(
                        security_event = true,
                        principal = %current,
                        capsule = %capsule_id,
                        "grant-on-first-use: capsule granted via elicited consent"
                    );
                }
            }
            Ok(applied)
        })
        .ok()
        .flatten()
        .flatten()
}

fn apply_capsule_grant(
    kernel: &Arc<Kernel>,
    pid: &PrincipalId,
    capsule_id: &str,
    device: DeviceStamp<'_>,
) -> Option<bool> {
    use crate::kernel_router::admin::handlers::{apply_set_delta, principal_profile_path};

    let path = principal_profile_path(kernel, pid);
    grant_profile_write::apply(
        &path,
        capsule_id,
        |path| match PrincipalProfile::load_required_from_path(path) {
            Ok(profile) if profile.enabled => {
                if let Some(fingerprint) = device.fingerprint {
                    let key = astrid_core::profile::DeviceKeyId::new(fingerprint).ok()?;
                    profile.active_registration(&key, device.registration)?;
                }
                Some(profile)
            },
            Ok(_) => None,
            Err(e) => {
                warn!(
                    security_event = true,
                    principal = %pid,
                    capsule = %capsule_id,
                    error = %e,
                    "grant-on-use: profile load failed; no grant (fail-closed)"
                );
                None
            },
        },
        |mut profile, capsule| {
            let changed = match apply_set_delta::<astrid_core::CapsuleGrant>(
                &mut profile.capsules,
                &[capsule.to_string()],
                &[],
            ) {
                Ok(changed) => changed,
                Err(e) => {
                    warn!(
                        security_event = true,
                        principal = %pid,
                        capsule,
                        error = %e,
                        "grant-on-use: capsule grant rejected; no grant (fail-closed)"
                    );
                    return None;
                },
            };
            if changed && let Err(e) = profile.validate() {
                warn!(
                    security_event = true,
                    principal = %pid,
                    capsule,
                    error = %e,
                    "grant-on-use: profile rejected by validation; no grant (fail-closed)"
                );
                return None;
            }
            Some((profile, changed))
        },
        |path, profile| match profile.save_to_path(path) {
            Ok(()) => Some(()),
            Err(e) => {
                warn!(
                    security_event = true,
                    principal = %pid,
                    capsule = %capsule_id,
                    error = %e,
                    "grant-on-use: profile save failed; no grant (fail-closed)"
                );
                None
            },
        },
    )
}

#[cfg(test)]
#[path = "grant_on_use_tests.rs"]
mod tests;
