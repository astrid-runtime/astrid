//! Host function implementation for plugin-level approval requests.
//!
//! Called by WASM guests via the `request_approval` trait method when a plugin
//! needs human consent for a sensitive action. Checks persisted always-grants,
//! then the shared [`AllowanceStore`] (instant path), then publishes an
//! [`ApprovalRequired`] IPC event and blocks until the frontend responds.

use crate::audit_sink::HostApprovalScope;
use crate::engine::wasm::bindings::astrid::approval::host::{
    self as approval, ApprovalDecision, ApprovalRequest, ApprovalResponse, ErrorCode,
};
use crate::engine::wasm::host::util;
use crate::engine::wasm::host_state::HostState;
use astrid_approval::action::SensitiveAction;
use astrid_approval::{Allowance, AllowanceId, AllowancePattern, AllowanceStore, ApprovalResult};
use astrid_core::principal::PrincipalId;
use astrid_core::profile::CommandApprovalLocation;
use astrid_core::types::Timestamp;
use astrid_crypto::KeyPair;
use astrid_events::AstridEvent;
use astrid_events::ipc::{IpcMessage, IpcPayload, Topic};
use uuid::Uuid;

/// Maximum timeout for approval requests (60 seconds).
const MAX_APPROVAL_TIMEOUT_MS: u64 = 60_000;

/// Maximum length for action strings from WASM guests.
///
/// Actions longer than this are rejected at the entry point and truncated
/// in the sanitization layer. Prevents DoS via oversized glob pattern
/// compilation.
const MAX_ACTION_LEN: usize = 256;

/// Maximum length for resource strings from WASM guests.
///
/// Resources contain full command strings with arguments, so the limit is
/// higher than [`MAX_ACTION_LEN`]. Strings exceeding this are truncated
/// (not rejected) since resource is a display/audit field that does not
/// drive glob pattern compilation.
const MAX_RESOURCE_LEN: usize = 1024;

/// Check the allowance store for a matching pattern, consuming limited-use
/// allowances.
///
/// Builds a `SensitiveAction::ExecuteCommand` from the full resource string
/// so that `CommandPattern` glob matching works against the complete command.
/// Uses `find_matching_and_consume` to correctly decrement `uses_remaining`
/// on limited-use allowances. Scoped to the invoking `principal` — Agent A's
/// approval never matches Agent B's action (Layer 4, issue #668).
fn check_allowance(
    store: &AllowanceStore,
    principal: &PrincipalId,
    resource: &str,
    workspace_root: Option<&std::path::Path>,
) -> bool {
    let action = SensitiveAction::ExecuteCommand {
        command: resource.to_owned(),
        args: vec![],
    };
    store
        .find_matching_and_consume(principal, &action, workspace_root)
        .is_some()
}

/// Reuse the saved command family with the same principal/workspace matching
/// contract as an in-memory allowance. Do not import it into the session store:
/// the profile cache remains the single source for durable approvals.
fn check_persisted_allowance(
    state: &HostState,
    principal: &PrincipalId,
    resource: &str,
) -> Result<bool, ErrorCode> {
    let Some(cache) = &state.profile_cache else {
        return Ok(false);
    };
    let profile = cache.resolve(principal).map_err(|error| {
        tracing::warn!(%error, "Cannot load durable action approvals");
        ErrorCode::StoreUnavailable
    })?;
    if !profile.enabled {
        return Ok(false);
    }
    let action = SensitiveAction::ExecuteCommand {
        command: resource.to_owned(),
        args: vec![],
    };
    let location = approval_location(state);
    let hosted_identity = state.hosted_workspace_root.as_path();
    if location == CommandApprovalLocation::Hosted
        && (hosted_identity.as_os_str().is_empty() || hosted_identity.to_str().is_none())
    {
        return Ok(false);
    }
    Ok(profile.approvals.command_always.iter().any(|grant| {
        if grant.location != location {
            return false;
        }
        let workspace_ok = match (&grant.workspace_root, location) {
            (Some(workspace), CommandApprovalLocation::Hosted) => {
                std::path::Path::new(workspace) == hosted_identity
            },
            (None, CommandApprovalLocation::AstridWorkspace) => true,
            _ => false,
        };
        if !workspace_ok {
            return false;
        }
        let pattern = AllowancePattern::CommandPattern {
            command: format!("{} *", escape_glob_metacharacters(&grant.command)),
        };
        pattern.matches(&action, Some(hosted_identity))
    }))
}

/// Hosted durable grants bind the pristine portal path, never the `CoW` merged
/// path used for FS confinement. Empty or non-UTF-8 identity cannot persist.
fn hosted_workspace_identity(state: &HostState) -> Result<&str, ErrorCode> {
    let path = state.hosted_workspace_root.as_path();
    if path.as_os_str().is_empty() {
        return Err(ErrorCode::InvalidInput);
    }
    path.to_str().ok_or(ErrorCode::InvalidInput)
}

fn approval_location(state: &HostState) -> CommandApprovalLocation {
    use crate::engine::wasm::host_state::PrincipalMountLocation;
    if state
        .effective_workspace()
        .is_some_and(|mount| matches!(mount.location, PrincipalMountLocation::AstridFilesystem))
    {
        CommandApprovalLocation::AstridWorkspace
    } else {
        CommandApprovalLocation::Hosted
    }
}

/// An Always response is truthful only after its profile write succeeds.
/// Failed persistence is an error, not a silently downgraded approval.
fn persist_always(
    state: &HostState,
    principal: &PrincipalId,
    action: &str,
) -> Result<(), ErrorCode> {
    let cache = state
        .profile_cache
        .as_ref()
        .ok_or(ErrorCode::StoreUnavailable)?;
    let persisted = match approval_location(state) {
        CommandApprovalLocation::AstridWorkspace => {
            cache.persist_astrid_command_always(principal, action)
        },
        CommandApprovalLocation::Hosted => {
            let workspace = hosted_workspace_identity(state)?;
            cache.persist_command_always(principal, action, Some(workspace))
        },
    };
    persisted.map_err(|error| {
        tracing::warn!(%error, "Cannot persist Always approval");
        ErrorCode::StoreUnavailable
    })
}

/// Sanitize a guest-supplied display field in place.
///
/// Trims whitespace, strips control characters, and enforces a character-count
/// length cap. Logs a warning (with plugin ID and field name) when control
/// characters were stripped or the string was truncated. Returns whether the
/// display text still equals the complete guest-supplied value.
fn sanitize_guest_field(
    s: &mut String,
    max_len: usize,
    field_name: &str,
    capsule_id: &str,
) -> bool {
    let trimmed = s.trim();
    let sanitized: String = trimmed
        .chars()
        .filter(|c| !c.is_control())
        .take(max_len)
        .collect();

    // Only warn for control-char stripping or truncation, not whitespace trim.
    if sanitized.len() != trimmed.len() {
        let original_chars = trimmed.chars().count();
        let sanitized_chars = sanitized.chars().count();
        tracing::warn!(
            plugin = %capsule_id,
            field = field_name,
            original_chars,
            sanitized_chars,
            "{field_name} sanitized: control characters stripped or length truncated"
        );
    }

    let unchanged = *s == sanitized;
    *s = sanitized;
    unchanged
}

/// Characters that do not contribute a command family.
///
/// This is Unicode 17.0.0 `Default_Ignorable_Code_Point`, plus U+FFF9..=U+FFFB.
/// Those annotation characters are not default-ignorable, but a family made
/// only of them was already rejected. Whitespace is handled by the caller:
/// padding between these characters is not a family either. A visible
/// character, including a literal `*`, is.
fn is_nonrendering_family_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFB}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

/// Sanitize a guest-supplied action string for safe use in glob patterns.
///
/// Defense layer 1: strips control characters, trims whitespace that filter
/// exposes, and enforces a length cap. A family with no visible residue is
/// empty, so it cannot be shown, audited, or remembered. Residue ignores
/// whitespace in any position and characters from
/// [`is_nonrendering_family_char`], not only a short format list at the ends.
/// Visible characters, including a literal `*`, stay for
/// [`escape_glob_metacharacters`]. Runs BEFORE that escape (layer 2). Together
/// they guarantee that no guest input can produce a dangerous or oversized
/// glob pattern.
fn sanitize_action_for_pattern(action: &str, capsule_id: &str) -> String {
    let trimmed = action.trim();
    let mut sanitized: String = trimmed
        .chars()
        .filter(|c| !c.is_control())
        .skip_while(|c| c.is_whitespace())
        .take(MAX_ACTION_LEN)
        .collect();

    // Filtering or truncation can expose whitespace at the boundary.
    sanitized.truncate(sanitized.trim_end().len());
    // Default-ignorable characters are not controls or whitespace. They are
    // not a family by themselves, including when whitespace sits between them.
    // A literal `*` is visible residue and stays.
    if sanitized
        .chars()
        .all(|c| c.is_whitespace() || is_nonrendering_family_char(c))
    {
        sanitized.clear();
    }
    let trimmed_chars = trimmed.chars().count();
    let sanitized_chars = sanitized.chars().count();
    if sanitized_chars != trimmed_chars {
        tracing::warn!(
            plugin = %capsule_id,
            original_chars = trimmed_chars,
            sanitized_chars = sanitized_chars,
            "Action string sanitized: control characters stripped or length truncated"
        );
    }

    sanitized
}

/// Escape glob metacharacters in a guest-supplied action string.
///
/// Defense layer 2: escapes glob wildcards so they are matched literally.
fn escape_glob_metacharacters(action: &str) -> String {
    let mut escaped = String::with_capacity(action.len() * 2);
    for c in action.chars() {
        if matches!(c, '*' | '?' | '[' | ']' | '{' | '}' | '\\') {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped
}

/// Return whether the decision produced an installed allowance.
fn create_allowance_from_decision(
    store: &AllowanceStore,
    principal: &PrincipalId,
    action: &str,
    decision: &str,
    workspace_root: Option<std::path::PathBuf>,
    capsule_id: &str,
) -> ApprovalResult<bool> {
    let session_only = match decision {
        "approve_session" => true,
        "approve_always" => false,
        _ => return Ok(false),
    };

    // Layer 1: strip control characters, enforce length cap.
    let sanitized_action = sanitize_action_for_pattern(action, capsule_id);
    if sanitized_action.is_empty() {
        return Ok(false);
    }
    // Layer 2: escape glob metacharacters so wildcards match literally.
    let escaped_action = escape_glob_metacharacters(&sanitized_action);
    let pattern = AllowancePattern::CommandPattern {
        command: format!("{escaped_action} *"),
    };

    let keypair = KeyPair::generate();
    let allowance = Allowance {
        id: AllowanceId::new(),
        principal: principal.clone(),
        action_pattern: pattern,
        created_at: Timestamp::now(),
        expires_at: None,
        max_uses: None,
        uses_remaining: None,
        session_only,
        workspace_root,
        signature: keypair.sign(b"plugin-approval"),
    };

    store.add_allowance(allowance)?;
    Ok(true)
}

/// Map the JSON-string decision in `IpcPayload::ApprovalResponse` to the
/// typed [`ApprovalDecision`] returned to the WASM guest.
fn decision_from_str(decision: &str) -> ApprovalDecision {
    match decision {
        "approve" => ApprovalDecision::Approved,
        "approve_session" => ApprovalDecision::ApprovedSession,
        "approve_always" => ApprovalDecision::ApprovedAlways,
        // Anything else — including explicit denies, unknown strings, or
        // empty — is treated as a deny.
        _ => ApprovalDecision::Denied,
    }
}

fn event_principal(event: &AstridEvent) -> Option<&str> {
    match event {
        AstridEvent::Ipc { message, .. } => message.principal.as_deref(),
        _ => None,
    }
}

fn event_request_owner(event: &AstridEvent) -> Option<astrid_events::ipc::RequestOwnerId> {
    match event {
        AstridEvent::Ipc { message, .. } => message.request_owner,
        _ => None,
    }
}

fn response_identity_matches(
    expected_principal: &str,
    expected_owner: astrid_events::ipc::RequestOwnerId,
    event: &AstridEvent,
) -> bool {
    event_principal(event) == Some(expected_principal)
        && event_request_owner(event) == Some(expected_owner)
}

async fn await_matching_approval_response(
    receiver: &mut astrid_events::EventReceiver,
    expected_principal: &str,
    expected_owner: astrid_events::ipc::RequestOwnerId,
    capsule_id: &str,
    request_id: &str,
    timeout: std::time::Duration,
) -> Option<std::sync::Arc<AstridEvent>> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let Ok(Some(event)) = tokio::time::timeout(remaining, receiver.recv()).await else {
            return None;
        };
        if response_identity_matches(expected_principal, expected_owner, &event) {
            return Some(event);
        }
        let got = event_principal(&event);
        let got_owner = event_request_owner(&event).map(|owner| owner.to_string());
        tracing::warn!(
            target: "astrid.audit.approval",
            security_event = true,
            capsule_id = %capsule_id,
            request_id = %request_id,
            expected_principal = %expected_principal,
            got_principal = got.unwrap_or("<none>"),
            expected_request_owner = %expected_owner,
            got_request_owner = got_owner.as_deref().unwrap_or("<none>"),
            "approval: rejected response from the wrong principal or authenticated request owner",
        );
    }
}

impl approval::Host for HostState {
    /// Host function: `request_approval(request) -> ApprovalResponse`
    ///
    /// Blocks the WASM thread until the frontend user approves or denies, or
    /// the request times out. If an allowance already exists, returns immediately
    /// with `ApprovalDecision::Allowance` so the capsule UI can communicate
    /// WHY consent was granted.
    fn request_approval(
        &mut self,
        mut request: ApprovalRequest,
    ) -> Result<ApprovalResponse, ErrorCode> {
        let request_principal = self
            .begin_host_operation()
            .map_err(|()| ErrorCode::StoreUnavailable)?;
        let allowance_store = self.allowance_store.clone();
        let event_bus = self.event_bus.clone();
        let runtime_handle = self.runtime_handle.clone();
        let capsule_id = self.capsule_id.to_string();
        let cancel_token = self.effective_cancel_token();
        let blocking_semaphore = self.blocking_semaphore.clone();
        let workspace_root = self.workspace_root.clone();
        // Layer 4 (#668): the invoking principal scopes allowance lookups.
        // Falls back to the capsule owner for load-time / tests / daemons.
        let principal = self.effective_principal();

        // Validate and sanitize all guest-supplied strings at the entry point.
        let action_char_count = request.action.chars().count();
        if action_char_count > MAX_ACTION_LEN {
            return Err(ErrorCode::InvalidInput);
        }
        request.action = sanitize_action_for_pattern(&request.action, &capsule_id);
        if request.action.is_empty() {
            return Err(ErrorCode::InvalidInput);
        }
        let exact_resource = sanitize_guest_field(
            &mut request.target_resource,
            MAX_RESOURCE_LEN,
            "resource",
            &capsule_id,
        );

        let ws_path = Some(workspace_root.as_path());
        let mut audit = super::approval_audit::ApprovalAudit::new(
            self,
            &principal,
            &request.action,
            &request.target_resource,
        );

        if exact_resource && check_persisted_allowance(self, &principal, &request.target_resource)?
        {
            audit.granted(HostApprovalScope::Always, "remembered_consent");
            return Ok(ApprovalResponse {
                decision: ApprovalDecision::Allowance,
            });
        }

        // Fast path: check existing allowances.
        if exact_resource
            && let Some(ref store) = allowance_store
            && check_allowance(store, &principal, &request.target_resource, ws_path)
        {
            tracing::debug!(
                plugin = %capsule_id,
                action = %request.action,
                resource = %request.target_resource,
                "Approval auto-granted via existing allowance"
            );
            audit.granted(HostApprovalScope::Session, "session_allowance");

            return Ok(ApprovalResponse {
                decision: ApprovalDecision::Allowance,
            });
        }

        // Slow path: publish ApprovalRequired and wait for response.
        let Some(request_owner) = self
            .caller_context
            .as_ref()
            .and_then(|message| message.request_owner)
        else {
            tracing::warn!(
                target: "astrid.audit.approval",
                security_event = true,
                capsule_id = %capsule_id,
                principal = %principal,
                "approval request has no authenticated owner; denying"
            );
            audit.denied("no_request_owner", "no authenticated request owner");
            return Ok(ApprovalResponse {
                decision: ApprovalDecision::Denied,
            });
        };
        let request_id = Uuid::new_v4().to_string();
        let response_topic = Topic::approval_response(&request_id);
        // Durable before the prompt is published.
        audit.requested(&request_id);

        // Subscribe BEFORE publishing to prevent a race.
        let mut receiver = event_bus.subscribe_topic(response_topic.as_str());

        let request_payload = IpcPayload::ApprovalRequired {
            request_id: request_id.clone(),
            request_owner: request_owner.to_string(),
            action: request.action.clone(),
            resource: request.target_resource.clone(),
            reason: format!("Capsule '{capsule_id}' requests approval"),
        };
        let message = IpcMessage::new(
            Topic::approval_request(),
            request_payload,
            Uuid::nil(), // Kernel-originated
        )
        .with_principal(principal.to_string())
        .with_request_owner(request_owner);
        event_bus.publish(AstridEvent::Ipc {
            message,
            metadata: astrid_events::EventMetadata::default(),
        });

        tracing::info!(
            plugin = %capsule_id,
            %request_id,
            "Approval request pending"
        );
        tracing::debug!(
            action = %request.action,
            resource = %request.target_resource,
            "Approval request details"
        );

        // The prompt can outlive its originating principal.
        drop(request_principal);
        // Block until response, timeout, or cancellation.
        let event = util::bounded_block_on_cancellable(
            &runtime_handle,
            &blocking_semaphore,
            &cancel_token,
            async {
                await_matching_approval_response(
                    &mut receiver,
                    principal.as_str(),
                    request_owner,
                    &capsule_id,
                    &request_id,
                    std::time::Duration::from_millis(MAX_APPROVAL_TIMEOUT_MS),
                )
                .await
            },
        )
        .flatten();

        match event {
            Some(event) => {
                if let AstridEvent::Ipc { message, .. } = &*event {
                    match &message.payload {
                        IpcPayload::ApprovalResponse {
                            decision, reason, ..
                        } => {
                            let _principal = self.begin_host_operation().map_err(|()| {
                                audit.denied(
                                    "authority_unavailable",
                                    "could not re-admit the approval reply",
                                );
                                ErrorCode::StoreUnavailable
                            })?;
                            if decision == "approve_always"
                                && let Err(error) =
                                    persist_always(self, &principal, &request.action)
                            {
                                audit.denied("user", "approve_always could not be persisted");
                                return Err(error);
                            }
                            let typed = decision_from_str(decision);
                            match typed {
                                ApprovalDecision::Approved => {
                                    audit.granted(HostApprovalScope::Once, "user");
                                },
                                ApprovalDecision::ApprovedSession => {
                                    let stored = allowance_store.as_ref().ok_or(ErrorCode::StoreUnavailable)
                                        .and_then(|store| {
                                            create_allowance_from_decision(
                                                store, &principal, &request.action, decision,
                                                Some(workspace_root.clone()), &capsule_id,
                                            )
                                            .map_err(|error| {
                                                tracing::warn!(%error, "Failed to add approval allowance");
                                                ErrorCode::StoreUnavailable
                                            })
                                        });
                                    match stored {
                                        Ok(true) => {},
                                        Ok(false) => {
                                            audit.denied(
                                                "invalid_input",
                                                "could not construct session approval",
                                            );
                                            return Err(ErrorCode::InvalidInput);
                                        },
                                        Err(error) => {
                                            audit.denied(
                                                "allowance",
                                                "could not store session approval",
                                            );
                                            return Err(error);
                                        },
                                    }
                                    audit.granted(HostApprovalScope::Session, "user");
                                },
                                ApprovalDecision::ApprovedAlways => {
                                    audit.granted(HostApprovalScope::Always, "user");
                                },
                                _ => audit.denied("user", "denied by user"),
                            }
                            tracing::info!(
                                plugin = %capsule_id,
                                action = %request.action,
                                %decision,
                                reason = reason.as_deref().unwrap_or("none"),
                                "Approval response received"
                            );

                            Ok(ApprovalResponse { decision: typed })
                        },
                        _ => Err(ErrorCode::Unknown(
                            "unexpected IPC payload type in approval response".to_string(),
                        )),
                    }
                } else {
                    Err(ErrorCode::Unknown(
                        "unexpected event type in approval response".to_string(),
                    ))
                }
            },
            None => {
                tracing::warn!(
                    plugin = %capsule_id,
                    action = %request.action,
                    "Approval request timed out or was cancelled"
                );
                if cancel_token.is_cancelled() {
                    audit.denied("cancelled", "invocation cancelled");
                } else {
                    audit.denied("timeout", "no response before the timeout");
                }
                // Per WIT: timeout returns the typed `timeout` ErrorCode arm.
                Err(ErrorCode::Timeout)
            },
        }
    }
}

#[cfg(test)]
#[path = "approval_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "approval_hosted_identity_tests.rs"]
mod hosted_identity_tests;

#[cfg(test)]
#[path = "approval_audit_tests.rs"]
mod audit_tests;
