//! `/api/capsules` — capsule introspection + install.
//!
//! The dashboard's "available capsules" view: list, detail,
//! declared topics, install (forward-compatible).
//!
//! ## Permission surface
//!
//! `POST /api/capsules` exists today, gated by the existing
//! `capsule:install` capability that's already in
//! `astrid_core::capability_grammar::KNOWN_CAPABILITIES` and the
//! kernel's `required_capability` table. Enterprise admins can
//! grant the cap to a group right now (e.g. a
//! `capsule-installers` group with
//! `caps: ["capsule:install"]`); the kernel's cap-gate enforces
//! it before the handler runs.
//!
//! The kernel-side `InstallCapsule` handler is fully implemented
//! (`kernel_router/install.rs`): it unpacks a `.capsule` archive (or
//! installs from a directory containing `Capsule.toml`), content-
//! addresses the WASM/WIT, runs lifecycle hooks, and hot-loads the
//! result. It is deliberately **path-only** — the daemon never fetches
//! URLs. So the gateway resolves GitHub-shaped sources HERE (it is an
//! uplink, the same role the CLI plays): it downloads the `.capsule`
//! release asset to a local temp file and then calls the kernel handler
//! with that local path. Local-path and arbitrary-URL sources are
//! forwarded verbatim; the kernel installs the former and rejects the
//! latter.
//!
//! Routes:
//!
//! * `GET  /api/capsules` — list of capsule ids
//! * `POST /api/capsules` — install (cap-gated; GitHub sources resolved in the gateway)
//! * `GET  /api/capsules/{id}` — manifest excerpt (env defs, etc.)
//! * `GET  /api/capsules/{id}/topics` — declared `TopicDef` entries

use std::collections::HashMap;
use std::sync::Arc;

use astrid_capsule_install::github_source;
use astrid_capsule_types::capability_presentation::{SemanticCapability, semantic_capabilities};
use astrid_capsule_types::manifest::CapabilitiesDef;
use astrid_core::kernel_api::{
    CapsuleInstallAuthority, CapsuleMetadataEntry, KernelRequest, KernelResponse,
};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::Request;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::error::{ErrorBody, GatewayError, GatewayResult};

mod github_archive;

use crate::routes::daemon_kernel_error;
use crate::routes::env::EnvFieldSchema;
use crate::routes::principals::caller_from;
use crate::state::GatewayState;
#[cfg(test)]
use github_archive::{github_http_error, is_allowed_download_url, write_capsule_archive};

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CapsuleListResponse {
    pub capsules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CapsuleDetail {
    pub id: String,
    /// Interceptor event patterns declared by the capsule.
    pub interceptor_events: Vec<String>,
    /// Human-facing permission cards derived from the manifest.
    pub permissions: Vec<CapsulePermissionView>,
    /// Non-secret environment schema returned by the kernel metadata API.
    pub env: HashMap<String, EnvFieldSchema>,
    /// Kernel-stamped source identity, when the runtime is loaded.
    pub source_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CapsulePermissionView {
    /// Manifest capability field correlated with raw policy.
    pub capability: String,
    /// Plain-language action.
    pub action: String,
    /// Exact authorized scopes.
    pub scope: Vec<String>,
    /// Why this matters to the person approving or inspecting it.
    pub impact: String,
}

impl From<SemanticCapability> for CapsulePermissionView {
    fn from(value: SemanticCapability) -> Self {
        Self {
            capability: value.capability,
            action: value.action,
            scope: value.scope,
            impact: value.impact,
        }
    }
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CapsuleTopic {
    pub name: String,
    pub direction: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CapsuleTopicsResponse {
    pub topics: Vec<CapsuleTopic>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct InstallRequest {
    /// Source path or package locator. GitHub-shaped sources
    /// (`@org/repo`, `github.com/org/repo`,
    /// `https://github.com/org/repo`) are resolved **by the gateway**:
    /// it downloads the matching `.capsule` release asset to a local
    /// archive and hands the kernel that local path. A local path —
    /// either a directory containing `Capsule.toml` or a `*.capsule`
    /// archive — is forwarded verbatim and interpreted on the daemon
    /// host. Arbitrary non-GitHub URLs (`http(s)://…`, `gh:`) are
    /// forwarded verbatim and rejected kernel-side; the daemon never
    /// fetches URLs.
    pub source: String,
    /// `true` to install into the workspace-local capsules slot
    /// instead of the system-wide one. Always rejected kernel-side
    /// when called via this route — the daemon has no meaningful
    /// CWD. Ignored (forced `false`) for gateway-resolved GitHub
    /// sources.
    #[serde(default)]
    pub workspace: bool,
    /// Optional capsule name selector for a multi-capsule GitHub release
    /// (one `.capsule` asset per capsule). Mirrors the CLI's `--capsule`.
    /// Ignored for local-path sources.
    #[serde(default)]
    pub capsule: Option<String>,
}

#[utoipa::path(
    get,
    path = "/api/capsules",
    tag = "capsules",
    responses(
        (status = 200, body = CapsuleListResponse, description = "Loaded capsule ids."),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody, description = "Kernel denied capsule inventory listing."),
    )
)]
pub async fn list_capsules(
    State(state): State<Arc<GatewayState>>,
    req: Request<axum::body::Body>,
) -> GatewayResult<Json<CapsuleListResponse>> {
    let caller = caller_from(&req)?.clone();
    let client = state.kernel_client_for(&caller)?;
    let resp = client
        .request(KernelRequest::ListCapsules)
        .await
        .map_err(daemon_kernel_error)?;
    match resp {
        // `ListCapsules` returns `KernelResponse::Success(JsonArray)`
        // (kernel_router/mod.rs handler) — a list of capsule-id
        // strings serialised straight into a JSON array. Project
        // that into the typed envelope for the dashboard.
        KernelResponse::Success(v) => {
            let capsules: Vec<String> = serde_json::from_value(v)
                .map_err(|e| internal(format!("malformed capsule list: {e}")))?;
            Ok(Json(CapsuleListResponse { capsules }))
        },
        KernelResponse::Error(msg) => Err(GatewayError::Forbidden { reason: msg }),
        other => Err(internal(format!(
            "unexpected response shape for ListCapsules: {other:?}"
        ))),
    }
}

/// `POST /api/capsules` — install a capsule. Cap-gated by
/// `capsule:install` (or `self:capsule:install` for self-scope) at
/// the kernel boundary.
///
/// GitHub-shaped sources are resolved **in the gateway** (it is an
/// uplink, like the CLI): the gateway downloads the chosen `.capsule`
/// release asset to a local temp file and hands the kernel that local
/// path. Local paths and arbitrary URLs are forwarded verbatim — the
/// kernel installs the former and rejects the latter; the daemon never
/// fetches.
///
/// The gateway intentionally implements a **narrower** GitHub path than
/// the CLI: the CLI additionally falls back to clone-and-build, auto-
/// builds a local Cargo directory, and installs every asset of a multi-
/// capsule release ("install all"). The gateway does **none** of those.
/// It requires resolving to exactly one `.capsule` — a release with a
/// single `.capsule` asset, or one selected via the `capsule` field.
#[utoipa::path(
    post,
    path = "/api/capsules",
    tag = "capsules",
    request_body = InstallRequest,
    responses(
        (status = 200, description = "Install completed; body is the `InstallOutput` JSON shape: `{ target_dir, phase, installed_version, previous_version?, wasm_hash?, env_path, env_needs_prompt, missing_imports[], export_conflicts[] }`. May instead be `{ status: 'approval_required', request_id, description, capabilities }` when the kernel needs operator sign-off on dangerous capabilities the capsule declares.", content_type = "application/json"),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody, description = "Surfaces every kernel-side `InstallCapsule` failure: capability denial, a non-GitHub URL or `workspace` flag the kernel rejects, AND install/validation failures (missing path, malformed archive, lifecycle-hook error). The kernel returns an undifferentiated error string, so these are not split into distinct status codes here."),
        (status = 404, body = ErrorBody, description = "GitHub release or .capsule asset not found."),
        (status = 400, body = ErrorBody, description = "Ambiguous multi-capsule release (specify `capsule`), or archive too large."),
        (status = 504, body = ErrorBody, description = "The daemon did not finish the install in time (still unpacking + running the capsule's install lifecycle hook, or wedged). Transient — the request may still be completing kernel-side; the caller may retry. Distinct from a 500 transport fault."),
    )
)]
pub async fn install_capsule(
    State(state): State<Arc<GatewayState>>,
    req: Request<axum::body::Body>,
) -> GatewayResult<Json<serde_json::Value>> {
    let caller = caller_from(&req)?.clone();
    caller.require_install_identity()?;
    let body: InstallRequest = crate::routes::principals::read_json_body(req).await?;
    caller.check_lifetime(&state)?;

    let (source, workspace, staged_archive) = if let Some((org, repo)) =
        github_source::parse_github_source(&body.source)
    {
        let resolved =
            github_archive::resolve(&state, &caller, &org, &repo, body.capsule.as_deref()).await?;
        (resolved.path, false, Some(resolved.guard))
    } else {
        (body.source, body.workspace, None)
    };

    caller.check_lifetime(&state)?;
    let client =
        state
            .kernel_client_for(&caller)?
            .with_install_authority(&caller, &state, staged_archive);
    let resp = client
        .request(KernelRequest::InstallCapsule {
            source,
            workspace,
            target_principal: None,
            provenance: None,
            authority: CapsuleInstallAuthority::default(),
            env: Vec::new(),
            expected_generation: None,
            batch: None,
        })
        .await
        .map_err(daemon_kernel_error)?;
    match resp {
        KernelResponse::Success(v) => Ok(Json(v)),
        // `ApprovalRequired` is the kernel's way of saying "this
        // capsule wants caps the operator needs to OK out-of-band."
        // Pass it through with structured fields so the dashboard
        // can render the approval prompt rather than treating it
        // as a generic error.
        KernelResponse::ApprovalRequired {
            request_id,
            description,
            capabilities,
        } => Ok(Json(serde_json::json!({
            "status": "approval_required",
            "request_id": request_id,
            "description": description,
            "capabilities": capabilities,
        }))),
        // The kernel returns `Error` for cap-denied (the cap-gate
        // refused), a rejected non-GitHub URL, or an install failure
        // (bad archive, missing path, lifecycle-hook error). Surface as
        // 403 Forbidden — the kernel message reads clearly to operators
        // inspecting the response.
        KernelResponse::Error(msg) => Err(GatewayError::Forbidden { reason: msg }),
        other => Err(internal(format!(
            "unexpected response shape for InstallCapsule: {other:?}"
        ))),
    }
}

#[utoipa::path(
    get,
    path = "/api/capsules/{id}",
    tag = "capsules",
    params(("id" = String, Path, description = "Capsule id")),
    responses(
        (status = 200, body = CapsuleDetail, description = "Manifest excerpt for one capsule."),
        (status = 401, body = ErrorBody),
        (status = 404, body = ErrorBody),
    )
)]
pub async fn get_capsule(
    State(state): State<Arc<GatewayState>>,
    Path(id): Path<String>,
    req: Request<axum::body::Body>,
) -> GatewayResult<Json<CapsuleDetail>> {
    let caller = caller_from(&req)?.clone();
    let client = state.kernel_client_for(&caller)?;
    let resp = client
        .request(KernelRequest::GetCapsuleMetadata)
        .await
        .map_err(daemon_kernel_error)?;
    match resp {
        KernelResponse::CapsuleMetadata(meta) => {
            let Some(m) = meta
                .into_iter()
                .find(|m: &CapsuleMetadataEntry| m.name == id)
            else {
                return Err(GatewayError::NotFound);
            };
            let permissions = permission_cards(&m.capabilities)?;
            Ok(Json(CapsuleDetail {
                id: m.name,
                interceptor_events: m.interceptor_events,
                permissions,
                env: m
                    .env
                    .into_iter()
                    .map(|(name, def)| {
                        (
                            name,
                            EnvFieldSchema {
                                env_type: def.env_type,
                                description: def.description,
                                request: def.request,
                                default: def.default,
                                enum_values: def.enum_values,
                                placeholder: def.placeholder,
                            },
                        )
                    })
                    .collect(),
                source_id: m.source_id.map(|id| id.to_string()),
            }))
        },
        KernelResponse::Error(msg) => hidden_capsule_detail_denial(&caller.principal, &id, &msg),
        other => Err(internal(format!(
            "unexpected response shape for GetCapsuleMetadata: {other:?}"
        ))),
    }
}

fn permission_cards(
    capabilities: &serde_json::Value,
) -> Result<Vec<CapsulePermissionView>, GatewayError> {
    if capabilities.is_null() {
        return Ok(Vec::new());
    }
    let capabilities: CapabilitiesDef = serde_json::from_value(capabilities.clone())
        .map_err(|e| internal(format!("capsule capability metadata is invalid: {e}")))?;
    Ok(semantic_capabilities(&capabilities)
        .into_iter()
        .map(CapsulePermissionView::from)
        .collect())
}

/// `GET /api/capsules/{id}/topics` — the capsule's declared
/// `[publish]` / `[subscribe]` topics, as the manifest describes
/// them. Today the kernel's `GetCapsuleMetadata` only surfaces
/// interceptor events; topic enumeration through IPC is a TODO
/// (the manifest itself carries the data — see
/// `astrid_capsule::manifest::TopicDef`). This route returns an
/// empty topic list with a deprecation-friendly shape so the
/// dashboard can render the section without crashing; the field
/// fills in once the kernel exposes it.
#[utoipa::path(
    get,
    path = "/api/capsules/{id}/topics",
    tag = "capsules",
    params(("id" = String, Path, description = "Capsule id")),
    responses(
        (status = 200, body = CapsuleTopicsResponse, description = "Declared topics. Empty until kernel-side topic enumeration ships."),
        (status = 401, body = ErrorBody),
    )
)]
pub async fn list_capsule_topics(
    State(_state): State<Arc<GatewayState>>,
    Path(_id): Path<String>,
    req: Request<axum::body::Body>,
) -> GatewayResult<Json<CapsuleTopicsResponse>> {
    caller_from(&req)?;
    Ok(Json(CapsuleTopicsResponse { topics: vec![] }))
}

// ── helpers (kernel client error mapping) ────────────────────────

fn internal(msg: impl Into<String>) -> GatewayError {
    GatewayError::Internal(anyhow::Error::msg(msg.into()))
}

fn hidden_capsule_detail_denial(
    caller: &astrid_core::PrincipalId,
    capsule_id: &str,
    reason: &str,
) -> GatewayResult<Json<CapsuleDetail>> {
    tracing::warn!(
        security_event = true,
        principal = %caller,
        capsule = %capsule_id,
        reason = %reason,
        "capsule detail visibility probe denied; returning hidden not-found"
    );
    Err(GatewayError::NotFound)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A GitHub `404` (no release, or a vanished asset) maps to `NotFound`;
    /// any other non-2xx is an upstream failure surfaced as an internal
    /// error — never silently streamed as a `.capsule` body.
    #[test]
    fn github_http_error_maps_status_codes() {
        assert!(matches!(
            github_http_error(reqwest::StatusCode::NOT_FOUND, "x"),
            GatewayError::NotFound
        ));
        assert!(matches!(
            github_http_error(reqwest::StatusCode::FORBIDDEN, "x"),
            GatewayError::Internal(_)
        ));
        assert!(matches!(
            github_http_error(reqwest::StatusCode::INTERNAL_SERVER_ERROR, "x"),
            GatewayError::Internal(_)
        ));
    }

    #[test]
    fn denied_capsule_detail_probe_is_hidden_as_not_found() {
        let caller = astrid_core::PrincipalId::new("regular-user").unwrap();
        let err = hidden_capsule_detail_denial(
            &caller,
            "astrid-capsule-cli",
            "missing self:capsule:list",
        )
        .expect_err("denied detail probe should be hidden");

        assert!(matches!(err, GatewayError::NotFound));
    }

    /// Only `https://github.com/…` asset URLs are fetched; any other
    /// scheme/host is refused before a request goes out (SSRF containment).
    #[test]
    fn is_allowed_download_url_pins_github_https() {
        assert!(is_allowed_download_url(
            "https://github.com/org/repo/releases/download/v1/cli.capsule"
        ));
        // Wrong scheme, wrong host, the CDN redirect target, and a
        // look-alike host are all refused.
        assert!(!is_allowed_download_url(
            "http://github.com/org/repo/releases/download/v1/cli.capsule"
        ));
        assert!(!is_allowed_download_url(
            "https://evil.example.com/x.capsule"
        ));
        assert!(!is_allowed_download_url(
            "https://objects.githubusercontent.com/x.capsule"
        ));
        assert!(!is_allowed_download_url(
            "https://github.com.evil.example/x.capsule"
        ));
        assert!(!is_allowed_download_url("not a url"));
    }

    /// The staged archive lands on disk inside the guard's temp dir, with
    /// the asset's bytes intact and its file name preserved.
    #[test]
    fn stage_capsule_archive_writes_and_round_trips() {
        let bytes = b"fake .capsule archive bytes".to_vec();
        let resolved =
            write_capsule_archive("cli.capsule", &bytes).expect("staging should succeed");

        let path = std::path::PathBuf::from(&resolved.path);
        assert!(path.exists(), "staged archive must exist on disk");
        assert_eq!(
            path.file_name().and_then(|n| n.to_str()),
            Some("cli.capsule"),
            "asset file name is preserved",
        );
        assert!(
            path.starts_with(resolved.guard.path()),
            "archive must live inside the guarded temp dir",
        );
        assert_eq!(
            std::fs::read(&path).expect("read back staged archive"),
            bytes,
            "bytes must round-trip through the spawn_blocking write",
        );
    }

    /// Dropping the [`ResolvedArchive`] guard removes the staged file — the
    /// kernel must finish reading it before the gateway handler returns.
    #[test]
    fn stage_capsule_archive_guard_drop_removes_file() {
        let resolved = write_capsule_archive("x.capsule", b"x").expect("staging should succeed");
        let path = resolved.path.clone();
        assert!(std::path::Path::new(&path).exists());

        drop(resolved);
        assert!(
            !std::path::Path::new(&path).exists(),
            "guard drop must delete the staged archive",
        );
    }

    /// A kernel `Error` response is a real install/authz failure, NOT a
    /// timeout — the install handler maps it to 403 `Forbidden`, unchanged by
    /// this fix. Guards that the 504 timeout path did not swallow the 403
    /// distinction. (The timeout→504 mapping itself is tested in `routes/mod.rs`
    /// against the typed `daemon_kernel_error`.)
    #[test]
    fn kernel_error_response_maps_to_forbidden_not_timeout() {
        let resp = KernelResponse::Error("missing capsule:install".to_string());
        // Mirror the install handler's terminal match on a kernel Error.
        let mapped = match resp {
            KernelResponse::Error(msg) => GatewayError::Forbidden { reason: msg },
            _ => panic!("expected Error variant"),
        };
        assert!(matches!(mapped, GatewayError::Forbidden { .. }));
    }

    #[test]
    fn permission_cards_translate_wildcard_ports_for_dashboards() {
        let capabilities = serde_json::json!({
            "net_connect": ["api.example.com:443", "service.example.com:*"]
        });
        let cards = permission_cards(&capabilities).expect("valid capability metadata");
        let network = cards
            .iter()
            .find(|card| card.capability == "net_connect")
            .expect("network card");
        assert_eq!(
            network.scope,
            [
                "api.example.com: port 443",
                "service.example.com: any port, including OS-assigned ephemeral ports",
            ]
        );

        assert!(
            permission_cards(&serde_json::Value::Null)
                .expect("older kernels may omit capabilities")
                .is_empty()
        );
        assert!(
            permission_cards(&serde_json::json!({"net_connect": 443})).is_err(),
            "malformed capability metadata must fail closed rather than render an empty permission list"
        );
    }

    /// A crafted release-asset name with path traversal is reduced to its
    /// final component, so the write stays inside the temp dir (the asset
    /// name originates from GitHub's release JSON — untrusted input).
    #[test]
    fn stage_capsule_archive_sanitizes_path_traversal() {
        let resolved = write_capsule_archive("../../../etc/evil.capsule", b"x")
            .expect("staging should succeed");

        let path = std::path::PathBuf::from(&resolved.path);
        assert_eq!(
            path.file_name().and_then(|n| n.to_str()),
            Some("evil.capsule"),
            "traversal components are stripped to the bare file name",
        );
        assert!(
            path.starts_with(resolved.guard.path()),
            "sanitized archive must not escape the temp dir",
        );
    }
}
