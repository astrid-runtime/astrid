//! The gateway's public GitHub release download and temporary archive handoff.

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use astrid_capsule_install::github_source;
use reqwest::StatusCode;

use crate::auth::{CallerContext, OutputCapability};
use crate::error::{GatewayError, GatewayResult};
use crate::state::GatewayState;

use super::internal;

mod decision;
mod destination;
use destination::Target;

pub(super) struct ResolvedArchive {
    pub(super) path: String,
    pub(super) guard: Arc<tempfile::TempDir>,
}

/// Hard cap on a downloaded capsule archive (mirrors the CLI).
const MAX_CAPSULE_BYTES: usize = 50 * 1024 * 1024;

struct SourceAuthority<'a> {
    state: &'a GatewayState,
    caller: &'a CallerContext,
    install: OutputCapability,
}

impl<'a> SourceAuthority<'a> {
    fn new(state: &'a GatewayState, caller: &'a CallerContext) -> Self {
        Self {
            state,
            caller,
            // Standalone states have no kernel policy to hold for this effect.
            install: OutputCapability::new("self:capsule:install", |_| false),
        }
    }

    fn admit<T>(&self, effect: impl FnOnce() -> T) -> GatewayResult<T> {
        self.caller
            .release_response(self.state, Some(&self.install), effect)
    }

    /// No policy guard crosses suspension. The HTTP client and its reactor
    /// own the continuation of a transport action already handed off.
    async fn poll<T>(&self, future: impl Future<Output = T>) -> GatewayResult<T> {
        let mut future = pin!(future);
        poll_fn(|cx| match self.admit(|| future.as_mut().poll(cx)) {
            Ok(next) => next.map(Ok),
            Err(denied) => Poll::Ready(Err(denied)),
        })
        .await
    }
}

pub(super) async fn resolve(
    state: &Arc<GatewayState>,
    caller: &CallerContext,
    org: &str,
    repo: &str,
    capsule: Option<&str>,
) -> GatewayResult<ResolvedArchive> {
    let authority = SourceAuthority::new(state, caller);
    let client = reqwest::Client::builder()
        .user_agent("astrid-gateway")
        .timeout(Duration::from_secs(30))
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_proxy()
        .build()
        .map_err(|e| internal(format!("build http client: {e}")))?;

    let latest = Target::latest(org, repo)?;
    let response = fetch(&authority, &client, latest, "release lookup").await?;
    let release = authority
        .poll(response.bytes())
        .await?
        .map_err(|e| internal(format!("read GitHub release JSON: {}", e.without_url())))?;
    let json: serde_json::Value = serde_json::from_slice(&release)
        .map_err(|e| internal(format!("decode GitHub release JSON: {e}")))?;

    let assets = json
        .get("assets")
        .and_then(serde_json::Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let candidates = github_source::capsule_assets(assets);
    let names: Vec<&str> = candidates.iter().map(|(name, _)| name.as_str()).collect();
    let idx = github_source::pick_capsule(&names, capsule)
        .map_err(|e| GatewayError::BadRequest(e.to_string()))?
        .ok_or(GatewayError::NotFound)?;
    let (name, download_url) = &candidates[idx];
    let asset = Target::asset(download_url)?;
    let mut response = fetch(&authority, &client, asset, "asset download").await?;
    let mut bytes = Vec::new();
    while let Some(chunk) = authority
        .poll(response.chunk())
        .await?
        .map_err(|e| internal(format!("stream capsule asset {name}: {}", e.without_url())))?
    {
        if chunk.len() > MAX_CAPSULE_BYTES.saturating_sub(bytes.len()) {
            return Err(GatewayError::BadRequest(
                "capsule archive exceeds 50 MB limit".to_string(),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    stage(state.clone(), caller.clone(), name.clone(), bytes).await
}

async fn fetch(
    authority: &SourceAuthority<'_>,
    client: &reqwest::Client,
    mut target: Target,
    context: &str,
) -> GatewayResult<reqwest::Response> {
    loop {
        let response = authority
            .poll(async { client.get(target.url().clone()).send().await })
            .await?
            .map_err(|e| internal(format!("{context}: {}", e.without_url())))?;
        match response.status() {
            StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT => {
                let location = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .ok_or_else(|| internal("GitHub response has no valid redirect location"))?;
                target = target.redirect(location)?;
            },
            status if status.is_success() => return Ok(response),
            status => return Err(github_http_error(status, context)),
        }
    }
}

async fn stage(
    state: Arc<GatewayState>,
    caller: CallerContext,
    name: String,
    bytes: Vec<u8>,
) -> GatewayResult<ResolvedArchive> {
    let (sender, staged) = tokio::sync::oneshot::channel();
    tokio::task::spawn_blocking(move || {
        let result = SourceAuthority::new(&state, &caller)
            .admit(|| decision::stage_waiting(!sender.is_closed(), (name, bytes)))
            .and_then(|archive| archive.ok_or(GatewayError::Unauthorized))
            .and_then(|(name, bytes)| write_capsule_archive(&name, &bytes));
        // After admission the native worker owns the temp dir through the
        // write. Cancellation drops the result with its guard if unclaimed.
        let _ = sender.send(result);
    });
    staged
        .await
        .map_err(|e| internal(format!("capsule-write task stopped: {e}")))?
}

pub(super) fn write_capsule_archive(
    asset_name: &str,
    bytes: &[u8],
) -> GatewayResult<ResolvedArchive> {
    let name = std::path::Path::new(asset_name)
        .file_name()
        .ok_or_else(|| internal("capsule release asset does not have a file name"))?;
    let tmp = tempfile::TempDir::new()
        .map_err(|e| internal(format!("create temp dir for capsule download: {e}")))?;
    let path = tmp.path().join(name);
    std::fs::write(&path, bytes)
        .map_err(|e| internal(format!("write capsule archive to disk: {e}")))?;
    Ok(ResolvedArchive {
        path: path
            .into_os_string()
            .into_string()
            .map_err(|_| internal("staged capsule path is not UTF-8"))?,
        guard: Arc::new(tmp),
    })
}

pub(super) fn github_http_error(status: StatusCode, context: &str) -> GatewayError {
    if status == StatusCode::NOT_FOUND {
        GatewayError::NotFound
    } else {
        internal(format!("{context}: GitHub returned {status}"))
    }
}

#[cfg(test)]
pub(super) fn is_allowed_download_url(url: &str) -> bool {
    Target::asset(url).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{mint_principal_bearer, test_state, verify_bearer};
    use astrid_core::PrincipalId;
    use astrid_core::identity::PrincipalUid;

    #[tokio::test]
    async fn gateway_source_rechecks_authority_before_polling_after_revocation() {
        let mut state = test_state();
        let principal = PrincipalId::new("alice").unwrap();
        let uid = PrincipalUid::from_bytes([19; 32]);
        let directory = astrid_storage::PrincipalDirectory::default();
        directory.register(principal.clone(), uid).unwrap();
        Arc::get_mut(&mut state).unwrap().principal_directory = Some(directory);
        let raw = mint_principal_bearer(&state.signing.signer, &principal, Some(uid), 60);
        let caller = verify_bearer(&state, &raw).unwrap();

        let polled = std::cell::Cell::new(0_usize);
        let standalone = SourceAuthority::new(&state, &caller);
        assert!(
            standalone
                .poll(async { polled.set(polled.get().saturating_add(1)) })
                .await
                .is_err()
        );
        assert_eq!(polled.get(), 0);

        Arc::get_mut(&mut state).unwrap().response_authority =
            Some(Arc::new(move |authenticated, required, operation| {
                assert_eq!(authenticated.principal_uid, Some(uid));
                assert_eq!(required, Some("self:capsule:install"));
                operation();
                crate::state::ResponseAuthorization::Complete
            }));
        let authority = SourceAuthority::new(&state, &caller);
        let mut future = pin!(authority.poll(poll_fn(|_| {
            polled.set(polled.get().saturating_add(1));
            Poll::<()>::Pending
        })));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(future.as_mut().poll(&mut cx).is_pending());
        state
            .revoked_at
            .write()
            .unwrap()
            .insert(principal, caller.issued_at_epoch);
        assert!(matches!(
            future.as_mut().poll(&mut cx),
            Poll::Ready(Err(GatewayError::Unauthorized))
        ));
        assert_eq!(polled.get(), 1);
    }
}
