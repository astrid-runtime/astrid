//! `GET /api/sys/audit` — historical-query endpoint over the
//! persistent audit log.
//!
//! Companion to `GET /api/events` (live SSE feed): the SSE stream
//! delivers events from the moment the connection opens, so a
//! dashboard that wants to render "the last 24 h of admin activity"
//! has no way to backfill from SSE alone. This route exposes the
//! persistent log instead.
//!
//! Same trust shape as the SSE handler:
//!
//! * Caller with `audit:read_all` → firehose (every entry in the
//!   session).
//! * Anyone else → only entries whose `principal` matches the
//!   caller's own principal.

mod buffer;
pub(super) mod owner;
mod page;
mod position;
mod visit;

use std::sync::Arc;

use astrid_audit::{AuditAction, AuditEntry, AuditEntryFormat, AuditOutcome};
use astrid_core::{PrincipalId, PrincipalUid};
use axum::Json;
use axum::extract::{Query, State};
use axum::http::Request;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::error::{ErrorBody, GatewayError, GatewayResult};
use crate::routes::events::AUDIT_FIREHOSE_CAP;
use crate::routes::principals::caller_from;
use crate::state::GatewayState;

#[cfg(test)]
use page::DEFAULT_LIMIT;
use page::MAX_LIMIT;

const CURSOR_SCOPE_ALL: &str = "all";
const CURSOR_SCOPE_PRINCIPAL_PREFIX: char = 'p';
const CURSOR_SCOPE_SELF_PREFIX: char = 's';
const CURSOR_SCOPE_CHANGED: &str = "audit visibility widened or changed principal during pagination; restart pagination without a cursor";
const CURSOR_ANCHOR_MISSING: &str =
    "audit cursor anchor is no longer available; restart pagination without a cursor";

/// Query parameters for `GET /api/sys/audit`. All optional —
/// the default behaviour is "the last [`page::DEFAULT_LIMIT`] entries
/// scoped to whatever the caller is allowed to see".
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct AuditQuery {
    /// Lower bound on `ts_epoch`, inclusive.
    #[serde(default)]
    pub since: Option<u64>,
    /// Upper bound on `ts_epoch`, inclusive.
    #[serde(default)]
    pub until: Option<u64>,
    /// Filter to one admin method (e.g. `"AgentDelete"`,
    /// `"InviteIssue"`). Matched verbatim against the audit
    /// envelope's `method` field.
    #[serde(default)]
    pub method: Option<String>,
    /// Filter to one principal. Admin-only — non-admin callers see
    /// only their own principal regardless of this field.
    #[serde(default)]
    pub principal: Option<String>,
    /// Page size, default [`page::DEFAULT_LIMIT`], capped at [`MAX_LIMIT`].
    #[serde(default)]
    pub limit: Option<usize>,
    /// Opaque cursor returned by a previous page. The cursor binds its
    /// boundary to the effective visibility and any signed caller UID.
    #[serde(default)]
    pub cursor: Option<String>,
}

/// One audit entry as rendered for the JSON wire. Mirrors the flat
/// shape the live SSE feed publishes on `astrid.v1.audit.entry` so a
/// dashboard can treat backfill + live the same way.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AuditEntryView {
    /// Wall-clock epoch (seconds) when the entry was recorded.
    pub ts_epoch: u64,
    /// Admin method name (e.g. `"AgentDelete"`, `"InviteIssue"`).
    /// `null` for non-`AdminRequest` entries the kernel records
    /// elsewhere — most queries will only see `AdminRequest` rows.
    pub method: Option<String>,
    /// Capability the kernel evaluated for this request.
    pub required_capability: Option<String>,
    /// Principal that acted (the caller).
    pub principal: Option<String>,
    /// The authenticating device `key_id` when the request was device-scoped.
    /// `None` for a full-authority request. Non-secret (derived from the
    /// device's public key); lets an auditor see which paired device acted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_key_id: Option<String>,
    /// Principal the action was scoped to, when distinct from the
    /// caller. `None` for self-targeted ops.
    pub target_principal: Option<String>,
    /// Request params for forensic replay.
    pub params: Option<serde_json::Value>,
    /// `"success"` or `"failure"`.
    pub outcome: &'static str,
}

/// Response shape for `GET /api/sys/audit`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AuditQueryResponse {
    /// Page of entries, newest first.
    pub entries: Vec<AuditEntryView>,
    /// Opaque cursor for the next page, or `null` when the result
    /// is the last page.
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CursorScope {
    All,
    Principal(PrincipalId),
    SelfOnly(PrincipalId),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct AuditCursor {
    timestamp: Option<u64>,
    same_second_offset: usize,
    scope: Option<CursorScope>,
    anchor_entry_id: Option<uuid::Uuid>,
    caller_uid: Option<PrincipalUid>,
}

impl CursorScope {
    fn encode(&self) -> String {
        match self {
            Self::All => CURSOR_SCOPE_ALL.into(),
            Self::Principal(principal) => {
                format!(
                    "{CURSOR_SCOPE_PRINCIPAL_PREFIX}{}",
                    hex::encode(principal.as_str())
                )
            },
            Self::SelfOnly(principal) => {
                format!(
                    "{CURSOR_SCOPE_SELF_PREFIX}{}",
                    hex::encode(principal.as_str())
                )
            },
        }
    }

    fn decode(raw: &str) -> GatewayResult<Self> {
        if raw == CURSOR_SCOPE_ALL {
            return Ok(Self::All);
        }
        let (encoded, self_only) = if let Some(alias) = raw.strip_prefix(CURSOR_SCOPE_SELF_PREFIX) {
            (alias, true)
        } else if let Some(alias) = raw.strip_prefix(CURSOR_SCOPE_PRINCIPAL_PREFIX) {
            (alias, false)
        } else {
            return Err(GatewayError::BadRequest(
                "invalid audit cursor scope".into(),
            ));
        };
        let principal = String::from_utf8(hex::decode(encoded).map_err(|_| {
            GatewayError::BadRequest("cursor scope principal must be valid hex".into())
        })?)
        .map_err(|_| GatewayError::BadRequest("cursor scope principal must be UTF-8".into()))?;
        let principal = PrincipalId::new(&principal)
            .map_err(|e| GatewayError::BadRequest(format!("invalid cursor principal: {e}")))?;
        Ok(if self_only {
            Self::SelfOnly(principal)
        } else {
            Self::Principal(principal)
        })
    }

    fn principal_filter(&self) -> Option<&PrincipalId> {
        match self {
            Self::All => None,
            Self::Principal(principal) | Self::SelfOnly(principal) => Some(principal),
        }
    }

    // A raw-offset cursor may safely continue only when the next page
    // sees the same principal scope or a narrower one. If visibility
    // widens (for example self-only → firehose or principal A →
    // principal B), records skipped above the raw boundary could
    // become newly visible and would otherwise be lost silently.
    fn accepts_continuation_from(&self, previous: &Self) -> bool {
        if !owner::continues_firehose(
            !matches!(previous, Self::SelfOnly(_)),
            !matches!(self, Self::SelfOnly(_)),
        ) {
            return false;
        }
        buffer::continues(
            previous.principal_filter().map(PrincipalId::as_str),
            self.principal_filter().map(PrincipalId::as_str),
        )
    }
}

/// `GET /api/sys/audit` handler.
#[utoipa::path(
    get,
    path = "/api/sys/audit",
    tag = "audit",
    params(
        ("since" = Option<u64>, Query, description = "Lower bound on ts_epoch, inclusive."),
        ("until" = Option<u64>, Query, description = "Upper bound on ts_epoch, inclusive."),
        ("method" = Option<String>, Query, description = "Filter to one admin method."),
        ("principal" = Option<String>, Query, description = "Filter to one principal. Admin-only — non-admin callers see only their own principal regardless."),
        ("limit" = Option<usize>, Query, description = "Page size; default 100, max 1000."),
        ("cursor" = Option<String>, Query, description = "Opaque cursor from a previous page."),
    ),
    responses(
        (status = 200, body = AuditQueryResponse, description = "Page of audit entries newest-first; non-admin callers see only their own principal."),
        (status = 400, body = ErrorBody, description = "Bad query params (e.g. limit > 1000)."),
        (status = 401, body = ErrorBody, description = "Missing / invalid bearer."),
        (status = 502, body = ErrorBody, description = "Gateway not wired to a live audit log."),
    )
)]
pub async fn get_audit(
    State(state): State<Arc<GatewayState>>,
    Query(query): Query<AuditQuery>,
    req: Request<axum::body::Body>,
) -> GatewayResult<Response> {
    let caller = caller_from(&req)?;
    let capability_probe = req
        .extensions()
        .get::<super::events::CapabilityProbe>()
        .cloned()
        .unwrap_or_else(super::events::CapabilityProbe::deny_all);
    let caller_principal = caller.principal.clone();

    let (audit_log, session_id) = match (state.audit_log.as_ref(), state.session_id.as_ref()) {
        (Some(log), Some(sid)) => (log.clone(), sid.clone()),
        _ => {
            return Err(GatewayError::Internal(anyhow::anyhow!(
                "gateway is not wired to a live audit log; historical-query unavailable"
            )));
        },
    };

    let limit = page::limit(query.limit).map_err(|value| {
        GatewayError::BadRequest(format!("limit {value} exceeds the cap of {MAX_LIMIT}"))
    })?;

    // Pull the full session slice from the audit log. The audit log
    // doesn't expose an "after cursor" query primitive today, so we
    // fetch + filter + paginate in-process. The persistent log on
    // disk is bounded by the operator's rotation policy; for a
    // routine workload (thousands of entries per day, not millions)
    // this is fine. Tracked as a perf follow-up if/when it bites.
    let entries = audit_log
        .get_session_entries(&session_id)
        .await
        .map_err(|e| GatewayError::Internal(anyhow::anyhow!("audit read failed: {e}")))?;

    // Keep the initial self-only scope for this response. An existing
    // firehose query can still narrow as pagination observes live policy.
    let initial_firehose = super::events::caller_holds(
        &capability_probe,
        &caller_principal,
        caller.device_stamp(),
        AUDIT_FIREHOSE_CAP,
    );
    let requested_principal =
        page::bind_requested(caller_principal.clone(), initial_firehose, || {
            query.principal.as_deref().map(PrincipalId::new).transpose()
        })
        .map_err(|e| GatewayError::BadRequest(format!("invalid `principal` query value: {e}")))?;
    let access = AuditAccess {
        capability_probe: &capability_probe,
        caller_principal: &caller_principal,
        caller_uid: caller.principal_uid,
        allow_firehose: initial_firehose,
        device: caller.device_stamp(),
        requested_principal: requested_principal.as_ref(),
    };

    // New cursors bind the last visible entry's immutable ID and effective
    // principal scope. The ID remains stable when another same-second entry is
    // appended between page requests, while the scope forces a restart when
    // visibility widens or changes principal. Legacy timestamp-only and raw
    // same-second offset cursors remain accepted only for the unambiguous
    // default self view.
    let cursor = bind_cursor(
        parse_cursor(query.cursor.as_deref())?,
        &query,
        &access,
        audit_log.entry_format(),
    )?;
    let (page, next_cursor, requires_firehose) =
        paginate_page(entries, &query, &access, cursor, limit)?;

    let mut response = Json(AuditQueryResponse {
        entries: page,
        next_cursor,
    })
    .into_response();
    if requires_firehose {
        response
            .extensions_mut()
            .insert(crate::auth::OutputCapability::new(
                AUDIT_FIREHOSE_CAP,
                move |caller| {
                    super::events::caller_holds(
                        &capability_probe,
                        &caller.principal,
                        caller.device_stamp(),
                        AUDIT_FIREHOSE_CAP,
                    )
                },
            ));
    }
    Ok(response)
}

struct AuditAccess<'a> {
    capability_probe: &'a super::events::CapabilityProbe,
    caller_principal: &'a PrincipalId,
    caller_uid: Option<PrincipalUid>,
    allow_firehose: bool,
    device: astrid_events::ipc::DeviceStamp<'a>,
    requested_principal: Option<&'a PrincipalId>,
}

impl AuditAccess<'_> {
    fn current_firehose(&self) -> bool {
        self.allow_firehose
            && super::events::caller_holds(
                self.capability_probe,
                self.caller_principal,
                self.device,
                AUDIT_FIREHOSE_CAP,
            )
    }

    fn principal_filter(&self, firehose: bool) -> Option<&PrincipalId> {
        page::filter(self.caller_principal, self.requested_principal, firehose)
    }

    fn cursor_scope(&self, firehose: bool) -> CursorScope {
        if !firehose {
            return CursorScope::SelfOnly(self.caller_principal.clone());
        }
        match self.principal_filter(firehose) {
            Some(principal) => CursorScope::Principal(principal.clone()),
            None => CursorScope::All,
        }
    }

    fn is_foreign(&self, entry: &AuditEntry) -> bool {
        owner::requires_firehose(
            self.caller_principal.as_str(),
            self.caller_uid.as_ref().map(PrincipalUid::as_bytes),
            entry.principal.as_ref().map(PrincipalId::as_str),
            entry.v2.is_some(),
            entry
                .v2
                .as_ref()
                .and_then(|seal| seal.principal_uid.as_ref())
                .map(PrincipalUid::as_bytes),
        )
    }
}

fn bind_cursor(
    mut cursor: AuditCursor,
    query: &AuditQuery,
    access: &AuditAccess<'_>,
    entry_format: AuditEntryFormat,
) -> GatewayResult<AuditCursor> {
    if cursor.timestamp.is_some()
        && !owner::cursor_matches(
            cursor.caller_uid.as_ref().map(PrincipalUid::as_bytes),
            access.caller_uid.as_ref().map(PrincipalUid::as_bytes),
        )
    {
        return Err(GatewayError::BadRequest(CURSOR_SCOPE_CHANGED.into()));
    }
    // Raw offsets were defined over the legacy alias view. The selected
    // format controls this compatibility rule, independent of hidden rows.
    if cursor.timestamp.is_some()
        && cursor.anchor_entry_id.is_none()
        && entry_format == AuditEntryFormat::V2
    {
        return Err(GatewayError::BadRequest(CURSOR_SCOPE_CHANGED.into()));
    }
    cursor.scope = validate_cursor_scope(cursor.timestamp, cursor.scope.as_ref(), query, access)?;
    Ok(cursor)
}

fn validate_cursor_scope(
    cursor_ts: Option<u64>,
    cursor_scope: Option<&CursorScope>,
    query: &AuditQuery,
    access: &AuditAccess<'_>,
) -> GatewayResult<Option<CursorScope>> {
    let current_scope = access.cursor_scope(access.current_firehose());
    match cursor_scope {
        Some(previous_scope) => {
            validate_scope_continuation(previous_scope, &current_scope)?;
            Ok(Some(previous_scope.clone()))
        },
        None if cursor_ts.is_some() => {
            validate_legacy_cursor_scope(query, access, &current_scope)?;
            Ok(Some(current_scope))
        },
        None => Ok(None),
    }
}

fn validate_legacy_cursor_scope(
    query: &AuditQuery,
    access: &AuditAccess<'_>,
    current_scope: &CursorScope,
) -> GatewayResult<()> {
    match current_scope {
        CursorScope::SelfOnly(principal)
            if query.principal.is_none() && principal == access.caller_principal =>
        {
            Ok(())
        },
        _ => Err(GatewayError::BadRequest(CURSOR_SCOPE_CHANGED.into())),
    }
}

fn validate_scope_continuation(
    previous_scope: &CursorScope,
    current_scope: &CursorScope,
) -> GatewayResult<()> {
    if current_scope.accepts_continuation_from(previous_scope) {
        Ok(())
    } else {
        Err(GatewayError::BadRequest(CURSOR_SCOPE_CHANGED.into()))
    }
}

/// Walk the session snapshot in reverse storage order and assemble one page worth of
/// rendered views, honouring every stable filter plus the live
/// principal restriction. Returns the page plus the next-page cursor
/// (or `None` if the result is the last page), and rejects a live
/// scope widening that would invalidate the raw cursor boundary. Pulled out of
/// [`get_audit`] so the handler stays inside the function-length
/// budget and the cursor arithmetic lives in one place.
fn paginate_page(
    entries: Vec<AuditEntry>,
    query: &AuditQuery,
    access: &AuditAccess<'_>,
    cursor: AuditCursor,
    limit: usize,
) -> GatewayResult<(Vec<AuditEntryView>, Option<String>, bool)> {
    let AuditCursor {
        timestamp: cursor_ts,
        same_second_offset: cursor_offset,
        scope: cursor_scope,
        anchor_entry_id,
        ..
    } = cursor;
    let firehose = access.current_firehose();
    let initial_scope = access.principal_filter(firehose).map(PrincipalId::as_str);
    let boundary = position::Boundary::new(
        anchor_entry_id.map(|id| id.as_u128()),
        cursor_ts,
        cursor_offset,
    );
    let page = buffer::Buffer::new(limit, initial_scope, boundary);
    if let Some(previous) = cursor_scope.as_ref() {
        validate_scope_continuation(previous, &access.cursor_scope(firehose))?;
    }
    let (page, firehose) =
        visit::newest_first(entries, (page, firehose), |(mut page, firehose), entry| {
            let Some(view) = page::matching(
                render_entry(&entry),
                query.since,
                query.until,
                query.method.as_deref(),
                |row| (row.ts_epoch, row.method.as_deref()),
            ) else {
                return visit::Step::Next((page, firehose));
            };

            let current_firehose = access.current_firehose();
            if !owner::continues_firehose(firehose, current_firehose) {
                return visit::Step::Refused;
            }
            let filter = access
                .principal_filter(current_firehose)
                .map(PrincipalId::as_str);
            let foreign = access.is_foreign(&entry);
            // A hidden v2 row must not advance a cursor, even for a legacy
            // bearer. Preserve raw positioning only for alias-only v1 rows.
            if (access.caller_uid.is_some() || entry.v2.is_some())
                && ((foreign && !current_firehose)
                    || filter.is_some_and(|alias| view.principal.as_deref() != Some(alias)))
            {
                return match page.restrict_scope(filter) {
                    Ok(()) => visit::Step::Next((page, current_firehose)),
                    Err(()) => visit::Step::Refused,
                };
            }
            let row = (view, foreign);
            match page.consider(
                entry.id.0.as_u128(),
                row.0.ts_epoch,
                row,
                filter,
                |(record, foreign)| {
                    if !current_firehose && *foreign {
                        None
                    } else {
                        record.principal.as_deref()
                    }
                },
            ) {
                Ok(false) => visit::Step::Next((page, current_firehose)),
                Ok(true) => visit::Step::Stop((page, current_firehose)),
                Err(()) => visit::Step::Refused,
            }
        })
        .ok_or_else(|| GatewayError::BadRequest(CURSOR_SCOPE_CHANGED.into()))?;

    let (page, cursor) = page
        .finish()
        .ok_or_else(|| GatewayError::BadRequest(CURSOR_ANCHOR_MISSING.into()))?;
    let scoped = page.iter().any(|(_, foreign)| *foreign) || (cursor.is_some() && firehose);
    let next_cursor = cursor.map(|(at, _)| {
        let mut encoded = format!(
            "{}_{}_{}_{}",
            at.timestamp,
            at.offset,
            access.cursor_scope(firehose).encode(),
            uuid::Uuid::from_u128(at.id)
        );
        if let Some(uid) = access.caller_uid {
            encoded.push('_');
            encoded.push_str(&uid.to_string());
        }
        encoded
    });
    Ok((
        page.into_iter().map(|(view, _)| view).collect(),
        next_cursor,
        scoped,
    ))
}

/// Parse an opaque cursor. New cursors carry a visibility scope and immutable
/// audit-entry anchor. Legacy timestamp/offset cursors remain accepted only for
/// the caller's effective self scope because they cannot safely resume a
/// broader scope.
fn parse_cursor(cursor: Option<&str>) -> GatewayResult<AuditCursor> {
    let Some(raw) = cursor else {
        return Ok(AuditCursor::default());
    };
    let mut parts = raw.split('_');
    let ts_str = parts.next().unwrap_or_default();
    let Some(off_str) = parts.next() else {
        let ts = raw.parse::<u64>().map_err(|_| {
            GatewayError::BadRequest("cursor must be \"<ts>\" or \"<ts>_<offset>\"".into())
        })?;
        return Ok(AuditCursor {
            timestamp: Some(ts),
            ..AuditCursor::default()
        });
    };
    let ts = ts_str
        .parse::<u64>()
        .map_err(|_| GatewayError::BadRequest("cursor timestamp must be an integer".into()))?;
    let off = off_str.parse::<usize>().map_err(|_| {
        GatewayError::BadRequest("cursor offset must be a non-negative integer".into())
    })?;
    let Some(scope_str) = parts.next() else {
        return Ok(AuditCursor {
            timestamp: Some(ts),
            same_second_offset: off,
            ..AuditCursor::default()
        });
    };
    let entry_id_str = parts.next().ok_or_else(|| {
        GatewayError::BadRequest("scoped audit cursor must include an entry ID".into())
    })?;
    let caller_uid = parts
        .next()
        .map(str::parse::<PrincipalUid>)
        .transpose()
        .map_err(|_| GatewayError::BadRequest("audit cursor principal UID is invalid".into()))?;
    if parts.next().is_some() {
        return Err(GatewayError::BadRequest(
            "audit cursor contains too many fields".into(),
        ));
    }
    let scope = CursorScope::decode(scope_str)?;
    let anchor_entry_id = uuid::Uuid::parse_str(entry_id_str)
        .map_err(|_| GatewayError::BadRequest("audit cursor entry ID must be a UUID".into()))?;
    Ok(AuditCursor {
        timestamp: Some(ts),
        same_second_offset: off,
        scope: Some(scope),
        anchor_entry_id: Some(anchor_entry_id),
        caller_uid,
    })
}

/// Map an `AuditEntry` into the flat JSON shape we ship over the
/// wire. Today only `AuditAction::AdminRequest` rounds-trip into
/// `AuditEntryView`; other actions (MCP tool calls, capsule events)
/// return `None` and are dropped from the response so the
/// historical surface mirrors what the SSE feed delivers.
fn render_entry(entry: &AuditEntry) -> Option<AuditEntryView> {
    let AuditAction::AdminRequest {
        method,
        required_capability,
        target_principal,
        params,
        device_key_id,
    } = &entry.action
    else {
        return None;
    };
    let outcome = match entry.outcome {
        AuditOutcome::Success { .. } => "success",
        AuditOutcome::Failure { .. } => "failure",
    };
    Some(AuditEntryView {
        ts_epoch: u64::try_from(entry.timestamp.0.timestamp()).unwrap_or(0),
        method: Some(method.clone()),
        required_capability: Some(required_capability.clone()),
        principal: entry.principal.as_ref().map(ToString::to_string),
        device_key_id: device_key_id.clone(),
        target_principal: target_principal.as_ref().map(ToString::to_string),
        params: params.clone(),
        outcome,
    })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod owner_tests;
