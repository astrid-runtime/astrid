//! Shared HTTP backend behind both `astrid:http@1.0.0` and `@1.1.0`. BOTH the
//! buffered and streaming paths follow redirects manually through one driver
//! (`follow_redirects` over `send_one_hop`), so every hop — initial or redirect
//! target — re-runs the full airlock: scheme check, the async `check_http_request`
//! gate, and the egress airlock, plus cross-origin credential stripping. reqwest
//! never follows redirects on either path. The only divergence is the terminal
//! action: buffer the body (buffered) or hand the unread response to a stream
//! resource (streaming). Stream-resource method bodies are shared here too,
//! keyed by the resource table `rep` so both versions' marker types index one
//! `ActiveHttpStream`.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use wasmtime::component::Resource;

use crate::engine::wasm::host::util;
use crate::engine::wasm::host_state::HostState;

use super::audit::{HttpExchange, error_text};
use super::credentials::strip_injected;
use super::options::{
    ResolvedOptions, check_scheme, same_origin, strip_credentials, verify_integrity,
};
use super::ssrf::{SafeDnsResolver, airlock_or, redirect_target_blocked};
use super::{
    ErrorCode, HttpMethod, HttpRequestData, HttpResponseData, HttpStream, KeyValuePair,
    RedirectPolicy, ResponseMeta,
};
use crate::audit_sink::HostAuditOutcome;

/// Map an [`HttpMethod`] WIT variant to a `reqwest::Method`.
pub(super) fn map_method(m: &HttpMethod) -> Result<reqwest::Method, ErrorCode> {
    Ok(match m {
        HttpMethod::Get => reqwest::Method::GET,
        HttpMethod::Head => reqwest::Method::HEAD,
        HttpMethod::Post => reqwest::Method::POST,
        HttpMethod::Put => reqwest::Method::PUT,
        HttpMethod::Delete => reqwest::Method::DELETE,
        HttpMethod::Connect => reqwest::Method::CONNECT,
        HttpMethod::Options => reqwest::Method::OPTIONS,
        HttpMethod::Trace => reqwest::Method::TRACE,
        HttpMethod::Patch => reqwest::Method::PATCH,
        HttpMethod::Other(s) => {
            reqwest::Method::from_bytes(s.as_bytes()).map_err(|_| ErrorCode::InvalidRequest)?
        },
    })
}

pub(super) fn build_headers(raw: &[KeyValuePair]) -> Result<HeaderMap, ErrorCode> {
    let mut headers = HeaderMap::new();
    for kv in raw {
        let h_name =
            HeaderName::from_bytes(kv.key.as_bytes()).map_err(|_| ErrorCode::InvalidRequest)?;
        // The WIT contract explicitly allows duplicate request headers (e.g.
        // multiple `Cookie` lines), so `append` — not `insert` (last-write-
        // wins) — is required. `from_bytes` (not `from_str`) accepts header
        // values carrying UTF-8 / obs-text while still rejecting control chars.
        let h_value =
            HeaderValue::from_bytes(kv.value.as_bytes()).map_err(|_| ErrorCode::InvalidRequest)?;
        headers.append(h_name, h_value);
    }
    Ok(headers)
}

pub(super) fn parse_request_url(input: &str) -> Result<reqwest::Url, ErrorCode> {
    reqwest::Url::parse(input).map_err(|_| ErrorCode::InvalidRequest)
}

async fn check_http_security(
    security: Option<&dyn crate::security::CapsuleSecurityGate>,
    capsule_id: &str,
    url: &reqwest::Url,
    method: &reqwest::Method,
    io_semaphore: &tokio::sync::Semaphore,
) -> Result<(), ErrorCode> {
    if let Some(gate) = security {
        util::bounded_await(
            io_semaphore,
            gate.check_http_request(capsule_id, method.as_str(), url.as_str()),
        )
        .await
        .map_err(|_| ErrorCode::CapabilityDenied)?;
    }
    Ok(())
}

/// A live HTTP streaming response pinned to the principal that opened it.
#[derive(Debug, Clone)]
pub struct ActiveHttpStream {
    lifetime: super::stream_lifetime::StreamLifetime,
    pub creator: astrid_core::principal::PrincipalId,
    /// Per-chunk read timeout. Caller-overridable via
    /// `timeout-config.between-bytes-ms`; defaults to the host
    /// [`HttpLimits::stream_read_timeout`](crate::engine::wasm::limits::HttpLimits::stream_read_timeout).
    pub read_timeout: Duration,
    /// Audit exchange of the request that opened this stream. The response
    /// hash is extended as chunks are delivered and the completion is
    /// recorded at end of body, on a read error, or when the stream is closed.
    pub(crate) audit: Arc<std::sync::Mutex<HttpExchange>>,
}

impl ActiveHttpStream {
    /// Closed placeholder for tests that fill the per-capsule stream quota.
    #[cfg(test)]
    pub(crate) fn dummy_for_test(creator: &astrid_core::principal::PrincipalId) -> Self {
        Self {
            lifetime: super::stream_lifetime::StreamLifetime::closed(),
            creator: creator.clone(),
            read_timeout: Duration::from_secs(120),
            audit: Arc::default(),
        }
    }
}

/// The deadline for `send()` to produce response HEADERS. An explicit caller
/// `first-byte-ms` wins; else the (buffered) total deadline; else the host
/// `header_deadline_floor` — so the streaming path (total cleared, no
/// first-byte) is still bounded and a hung pre-header server can't block the
/// executor forever, while a legitimately slow-TTFT LLM stream is not cut. The
/// floor comes from the resolved [`HttpLimits`](crate::engine::wasm::limits::HttpLimits)
/// (operator-configurable; default 120s).
pub(super) fn header_deadline(opts: &ResolvedOptions, floor: Duration) -> Duration {
    opts.first_byte_timeout
        .or(opts.total_timeout)
        .unwrap_or(floor)
}

/// Outcome of one wire request: the response, the wire-byte count
/// (content-length when present; otherwise filled in after buffering), and
/// whether this hop's endpoint was operator-exempt (pre-blessed / consent-
/// granted local egress). The exempt flag drives the exempt-no-follow rule:
/// an exempt endpoint must not follow redirects, because the resolver
/// exemption is host-only and a `30x` to a different port/host would escape
/// the port-scoped allowlist.
struct WireResponse {
    authority: super::super::consent_egress::EgressAuthority,
    response: reqwest::Response,
    /// Best-effort bytes-on-wire before decompression (content-length header).
    content_length: Option<u64>,
    /// True if the request endpoint matched the operator local-egress
    /// allowlist (or a runtime consent grant) — i.e. `egress_decision_*`
    /// returned an exempt host.
    exempt: bool,
    /// Audit exchange opened by this hop's pre-commit; the consumer of the
    /// response records its completion.
    exchange: HttpExchange,
}

impl HostState {
    /// Build a reqwest client for ONE hop. The caller always passes
    /// `Policy::none()` (both the buffered and streaming paths follow manually),
    /// so reqwest never follows a redirect on its own and every hop re-enters
    /// `send_one_hop` for a full airlock re-check. `redirect_policy` is a
    /// parameter only to keep the client builder generic.
    pub(super) fn build_http_client(
        &self,
        opts: &ResolvedOptions,
        exempt_host: Option<Arc<str>>,
        tripped: Arc<AtomicBool>,
        dns_failed: Arc<AtomicBool>,
        redirect_policy: reqwest::redirect::Policy,
    ) -> Result<reqwest::Client, ErrorCode> {
        let mut builder = reqwest::Client::builder()
            .redirect(redirect_policy)
            // Every hop is admitted for the URL that this resolver and dial
            // observe. A system proxy would move the actual socket and DNS
            // resolution outside that admission.
            .no_proxy()
            // A protocol-level replay is a second effect. It must return to
            // send_one_hop for a fresh admission instead of retrying here.
            .retry(reqwest::retry::never())
            .dns_resolver(Arc::new(SafeDnsResolver {
                tripped,
                dns_failed,
                exempt_host,
            }));

        if let Some(t) = opts.connect_timeout {
            builder = builder.connect_timeout(t);
        }
        if let Some(t) = opts.total_timeout {
            builder = builder.timeout(t);
        }
        // Best-effort read-timeout: prefer the explicit between-bytes gap; fall
        // back to first-byte. reqwest's `read_timeout` is an idle-gap timeout,
        // the closest single knob for both.
        if let Some(t) = opts.between_bytes_timeout.or(opts.first_byte_timeout) {
            builder = builder.read_timeout(t);
        }

        // reqwest decompression is client-level and only active when the
        // corresponding feature is compiled in. Toggle gzip/brotli/deflate/zstd
        // as a group per `auto-decompress`. When off, the raw wire bytes are
        // delivered (the host does not set Accept-Encoding either, matching the
        // "raw download" contract).
        if opts.auto_decompress {
            builder = builder.gzip(true).brotli(true).deflate(true).zstd(true);
        } else {
            builder = builder.no_gzip().no_brotli().no_deflate().no_zstd();
        }

        builder
            .build()
            .map_err(|e| ErrorCode::Unknown(format!("client: {e}")))
    }

    /// Send ONE request hop: enforce scheme, run the async security gate,
    /// pre-flight egress, build a per-hop client, and send (no body read).
    /// Shared by the unified manual-redirect loop on BOTH the buffered and
    /// streaming paths. The egress decision is re-evaluated per hop, so a
    /// redirect to a different host re-runs the full airlock.
    ///
    /// A hop refused by the scheme check or the egress or security gate is
    /// recorded as a denied HTTP request. A hop that passes is pre-committed to the audit log —
    /// the host waits for the durable append — before it is sent; the
    /// returned [`WireResponse`] carries the open exchange.
    async fn send_one_hop(
        &mut self,
        parsed: &reqwest::Url,
        method: &reqwest::Method,
        headers: &HeaderMap,
        body: Option<&[u8]>,
        opts: &ResolvedOptions,
        redirect_hop: u32,
    ) -> Result<WireResponse, ErrorCode> {
        if let Err(error) = check_scheme(parsed, opts.https_only) {
            // A refused scheme is a refused request: record it like the other
            // refusals whenever the URL parses at all.
            if let Some(precommit) =
                self.http_precommit(parsed, method, headers, body, redirect_hop, &[])
            {
                precommit.deny("scheme denied");
            }
            return Err(error);
        }

        let host = parsed.host_str().ok_or(ErrorCode::InvalidRequest)?;
        let port = parsed
            .port_or_known_default()
            .ok_or(ErrorCode::InvalidRequest)?;
        let deny = |state: &Self, reason: &str| {
            if let Some(precommit) =
                state.http_precommit(parsed, method, headers, body, redirect_hop, &[])
            {
                precommit.deny(reason);
            }
        };
        if !self.principal_egress_allows(host, Some(port)) {
            deny(self, "principal egress denied");
            return Err(ErrorCode::CapabilityDenied);
        }

        let io_semaphore = self.io_semaphore.clone();
        if let Err(error) = check_http_security(
            self.security.as_deref(),
            self.capsule_id.as_str(),
            parsed,
            method,
            &io_semaphore,
        )
        .await
        {
            deny(self, "security gate denied");
            return Err(error);
        }

        let (hop, (exempt_host, authority)) =
            match super::hop::admit(method, parsed, |_, target| {
                self.egress_decision_with_consent(target)
            }) {
                Ok(admission) => admission,
                Err(error) => {
                    deny(self, &error_text(&error));
                    return Err(error);
                },
            };
        let exempt = exempt_host.is_some();

        // Host-side credential injection: `{{secret:NAME}}` placeholders in
        // header values become the secret on the wire only. The audit
        // commitment below is computed over the placeholder form.
        let injected = match self.inject_credentials(headers) {
            Ok(injected) => injected,
            Err(error) => {
                deny(self, &format!("credential injection refused: {error:?}"));
                return Err(error.code());
            },
        };

        let tripped = Arc::new(AtomicBool::new(false));
        // Out-of-band DNS-miss flag: reqwest collapses a `dns_resolver` failure
        // into an opaque connect error, so the resolver flags a genuine
        // NXDOMAIN/no-address miss here for `airlock_or` to map to `dns-error`.
        let dns_failed = Arc::new(AtomicBool::new(false));
        // Manual redirect following on BOTH the buffered and streaming paths:
        // reqwest must NEVER follow on its own, so every hop re-enters this fn
        // and re-runs the full airlock (scheme + async gate + egress).
        let client = self.build_http_client(
            opts,
            exempt_host,
            tripped.clone(),
            dns_failed.clone(),
            reqwest::redirect::Policy::none(),
        )?;

        // Commit before handing the admitted hop to the request builder.
        let precommit =
            self.http_precommit(parsed, method, headers, body, redirect_hop, &injected.names);
        let audit = match precommit {
            Some(precommit) => precommit.commit().await,
            None => Ok(HttpExchange::default()),
        };
        let (request_builder, mut exchange) = hop.request(audit, |method, target, exchange| {
            let mut request = client
                .request(method.clone(), target.clone())
                .headers(injected.headers);
            if let Some(body) = body {
                request = request.body(body.to_vec());
            }
            (request, exchange)
        })?;

        // Header (time-to-first-byte) deadline — see [`header_deadline`].
        // `send().await` resolves once the response HEADERS arrive; the body is
        // streamed afterwards. On the streaming path `total_timeout` is cleared,
        // so without this bound a server that accepts the TCP connection then
        // hangs before sending headers would block this future forever
        // (executor starvation).
        let header_deadline = header_deadline(opts, self.http_limits.header_deadline_floor);
        let cancel = self.effective_cancel_token();
        let send = util::bounded_await_cancellable(&io_semaphore, &cancel, async move {
            match tokio::time::timeout(header_deadline, request_builder.send()).await {
                Ok(result) => result.map_err(|e| airlock_or(&tripped, &dns_failed, &e)),
                Err(_elapsed) => Err(ErrorCode::Timeout),
            }
        });
        let sent = super::hop::send_outcome(authority.while_live(send).await, ErrorCode::Closed);
        let response = match sent {
            Ok(response) => response,
            Err(error) => {
                exchange
                    .finish(false, HostAuditOutcome::Failed(&error_text(&error)))
                    .await;
                return Err(error);
            },
        };
        exchange.observe_response(&response);

        let content_length = response.content_length();
        Ok(WireResponse {
            authority,
            response,
            content_length,
            exempt,
            exchange,
        })
    }

    /// Shared manual redirect-follow driver for BOTH the buffered and streaming
    /// backends. Sends the first hop, then follows redirects per `opts`,
    /// re-running the full airlock on every hop via [`send_one_hop`] (scheme +
    /// async `check_http_request` gate + egress airlock). reqwest never follows
    /// on either path.
    ///
    /// Returns the UNREAD terminal [`WireResponse`] plus the redirect-hop count
    /// and the final URL. The caller decides the terminal action: buffer the
    /// body (buffered) or hand the live response to a stream resource
    /// (streaming).
    ///
    /// Redirect semantics:
    /// - `Manual` → return the first 3xx as the terminal response.
    /// - `Error` → a 3xx-with-Location is `RedirectBlocked`.
    /// - `Follow` → bounded by `max_redirects` (`TooManyRedirects` on exceed);
    ///   each `Location` is resolved relative→absolute, IP-literal targets are
    ///   airlock-blocked (`RedirectBlocked`), `Authorization`/`Cookie` are
    ///   stripped cross-origin, and the method is downgraded per RFC 7231 on
    ///   301/302/303.
    /// - EXEMPT-NO-FOLLOW (both paths): if the hop that produced the 3xx was
    ///   operator-exempt, the response is returned as terminal without
    ///   following — the port-scoped allowlist must not widen via a redirect.
    ///
    /// The audit exchange of every followed or failed hop is completed here;
    /// the terminal hop's exchange travels with the returned response.
    async fn follow_redirects(
        &mut self,
        request: &HttpRequestData,
        opts: &ResolvedOptions,
    ) -> Result<(WireResponse, u32, reqwest::Url), ErrorCode> {
        let mut method = map_method(&request.method)?;
        let mut headers = build_headers(&request.headers)?;
        let mut current_url = parse_request_url(&request.url)?;
        // The body is forwarded across redirect hops that preserve the method
        // (307/308). On 301/302/303 the method is downgraded to GET and the
        // body dropped — the RFC 7231 behaviour reqwest's default policy
        // implemented, preserved here in the manual loop.
        let mut body = request.body.clone();
        let mut redirect_count: u32 = 0;

        loop {
            let mut wire = self
                .send_one_hop(
                    &current_url,
                    &method,
                    &headers,
                    body.as_deref(),
                    opts,
                    redirect_count,
                )
                .await?;
            let status = wire.response.status();

            // A 3xx WITH a Location is a redirect; anything else (or a 3xx with
            // no Location) is the terminal response.
            let Some(location) = status
                .is_redirection()
                .then(|| wire.response.headers().get(reqwest::header::LOCATION))
                .flatten()
                .cloned()
            else {
                return Ok((wire, redirect_count, current_url));
            };
            let next_url =
                match redirect_step(opts, wire.exempt, redirect_count, &current_url, &location) {
                    Ok(Some(next_url)) => next_url,
                    // Terminal 3xx (manual policy or exempt-no-follow).
                    Ok(None) => return Ok((wire, redirect_count, current_url)),
                    Err(error) => {
                        wire.exchange
                            .finish(false, HostAuditOutcome::Failed(&error_text(&error)))
                            .await;
                        return Err(error);
                    },
                };
            // The redirect body is discarded unread; this hop is complete.
            wire.exchange.finish(false, HostAuditOutcome::Allowed).await;
            // Strip credentials on a cross-origin hop, including every header
            // that would carry a host-injected secret.
            if !same_origin(&current_url, &next_url) {
                strip_credentials(&mut headers);
                strip_injected(&mut headers);
            }
            // RFC 7231 method downgrade: 303 always → GET; 301/302
            // → GET except for GET/HEAD (de-facto browser behaviour
            // reqwest's default policy implements). 307/308 preserve
            // method + body. On a downgrade, drop the request body
            // and its content headers.
            let downgrade = status == reqwest::StatusCode::SEE_OTHER
                || ((status == reqwest::StatusCode::MOVED_PERMANENTLY
                    || status == reqwest::StatusCode::FOUND)
                    && method != reqwest::Method::GET
                    && method != reqwest::Method::HEAD);
            if downgrade {
                method = reqwest::Method::GET;
                body = None;
                headers.remove(reqwest::header::CONTENT_TYPE);
                headers.remove(reqwest::header::CONTENT_LENGTH);
                headers.remove(reqwest::header::TRANSFER_ENCODING);
            }
            current_url = next_url;
            redirect_count += 1;
        }
    }

    /// The shared buffered backend behind `@1.0.0 http_request` and
    /// `@1.1.0 http_request_opts`. Follows redirects MANUALLY via
    /// [`follow_redirects`](Self::follow_redirects) (re-validating each hop
    /// through the full airlock), buffers the terminal body under the response
    /// cap, verifies integrity, and returns the `@1.1.0` response with metadata.
    pub(super) async fn http_request_backend(
        &mut self,
        request: HttpRequestData,
        opts: ResolvedOptions,
    ) -> Result<HttpResponseData, ErrorCode> {
        let started = Instant::now();
        let (wire, redirect_count, final_url) = self.follow_redirects(&request, &opts).await?;
        self.finalize_buffered(wire, &opts, started, &final_url, redirect_count)
            .await
    }

    /// Buffer the body of a terminal response under the caps, verify integrity,
    /// and assemble the `@1.1.0` `HttpResponseData` (with `meta`).
    async fn finalize_buffered(
        &mut self,
        wire: WireResponse,
        opts: &ResolvedOptions,
        started: Instant,
        final_url: &reqwest::Url,
        redirect_count: u32,
    ) -> Result<HttpResponseData, ErrorCode> {
        let WireResponse {
            authority,
            response,
            content_length,
            exempt: _,
            mut exchange,
        } = wire;
        let status = response.status().as_u16();

        let mut resp_headers = Vec::new();
        for (k, v) in response.headers() {
            if let Ok(v_str) = v.to_str() {
                resp_headers.push(KeyValuePair {
                    key: k.as_str().to_string(),
                    value: v_str.to_string(),
                });
            }
        }

        let io_semaphore = self.io_semaphore.clone();
        let max_response = opts.max_response_bytes;
        // The decompressed cap is a decompression-BOMB defence, so it only
        // applies when the host is actually decompressing. With
        // `auto_decompress == false`, `chunk()` yields the raw (possibly
        // compressed) wire bytes — enforcing the decompressed cap on those would
        // false-positive `DecompressionBomb` on a large compressed download.
        let max_decompressed = if opts.auto_decompress {
            opts.max_decompressed_bytes
        } else {
            None
        };
        // Keep the accepted prefix outside the cancellable future so a failed
        // completion can still commit to the bytes already appended.
        let cancel = self.effective_cancel_token();
        let mut body = Vec::new();
        let read = util::bounded_await_cancellable(&io_semaphore, &cancel, async {
            let mut response = response;
            loop {
                let chunk = match response.chunk().await {
                    Ok(Some(chunk)) => chunk,
                    Ok(None) => return Ok(()),
                    Err(e) => return Err(map_reqwest_err(&e)),
                };
                // `chunk()` yields decoded bytes when auto-decompress is on.
                // Enforce the decompressed ceiling first (bomb defence), then
                // the response cap. Both are hard limits.
                if let Some(cap) = max_decompressed
                    && body.len() as u64 + chunk.len() as u64 > cap
                {
                    return Err(ErrorCode::DecompressionBomb);
                }
                if body.len() as u64 + chunk.len() as u64 > max_response {
                    return Err(ErrorCode::BodyTooLarge);
                }
                body.extend_from_slice(&chunk);
            }
        });
        let read_result = authority.while_live(read).await;
        exchange.begin_body();
        exchange.digest(&body);
        let body = match super::body::finish(body, read_result, ErrorCode::Closed) {
            Ok(body) => body,
            Err(error) => {
                exchange
                    .finish(false, HostAuditOutcome::Failed(&error_text(&error)))
                    .await;
                return Err(error);
            },
        };

        if let Some(integrity) = &opts.integrity
            && let Err(error) = verify_integrity(integrity, &body)
        {
            exchange
                .finish(true, HostAuditOutcome::Failed(&error_text(&error)))
                .await;
            return Err(error);
        }
        exchange.finish(true, HostAuditOutcome::Allowed).await;

        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        // wire-bytes is best-effort: content-length when the server sent it,
        // else the buffered length (an undercount only when decompression
        // shrank a chunked response — acceptable for a "best-effort" field).
        let wire_bytes = content_length.unwrap_or(body.len() as u64);

        Ok(HttpResponseData {
            status,
            headers: resp_headers,
            body,
            meta: ResponseMeta {
                final_url: final_url.to_string(),
                redirect_count,
                elapsed_ms,
                wire_bytes,
            },
        })
    }

    /// Shared streaming backend behind `@1.0.0 http_stream_start` and
    /// `@1.1.0 http_stream_start_opts`. Redirects are followed MANUALLY via the
    /// same [`follow_redirects`](Self::follow_redirects) driver as the buffered
    /// path, so EVERY streaming redirect hop re-runs the full airlock (scheme +
    /// async `check_http_request` gate + egress). The only divergence is the
    /// terminal action: the unread response is handed to a stream resource
    /// instead of being buffered.
    pub(super) async fn http_stream_backend(
        &mut self,
        request: HttpRequestData,
        opts: ResolvedOptions,
    ) -> Result<Resource<HttpStream>, ErrorCode> {
        let principal = self.effective_principal();
        let max_streams = self.http_limits.max_concurrent_streams;
        // Per-capsule concurrency cap (matches the `max_concurrent_streams` field
        // doc). `active_http_streams` holds this capsule's live streams, so its
        // length is the per-capsule count. A separate, SMALLER per-principal
        // limit would be needed for true per-principal isolation (one principal
        // not starving others within the capsule) — out of scope here.
        if !super::slots::room(&self.active_http_streams, max_streams) {
            return Err(ErrorCode::Quota);
        }

        // Streaming timeout shape: a per-chunk read loop, not a whole-request
        // deadline. Apply the streaming connect default when the caller set
        // none, and clear the DEFAULT total so a long-lived stream isn't cut at
        // 30s (an explicit caller `total-ms` is honoured). The per-chunk read
        // timeout comes from `between-bytes-ms`, else the streaming default.
        let mut stream_opts = opts.clone();
        if stream_opts.connect_timeout.is_none() {
            stream_opts.connect_timeout = Some(self.http_limits.stream_connect_timeout);
        }
        // Clear the total ONLY when it is the host default (the caller did NOT
        // explicitly set `total-ms`). An explicit caller total is honoured even
        // if it happens to equal the configured host default — keyed on
        // explicitness, not value, so a configured default can't silently clear
        // a caller's matching deadline.
        if !opts.total_explicit {
            stream_opts.total_timeout = None;
        }
        let owner_uid = self
            .principal_directory
            .bound_uid(
                &principal,
                self.invocation_storage_uid.or(self.runtime_owner_uid),
            )
            .map_err(|_| ErrorCode::CapabilityDenied)?;
        let owner_cancel = self.principal_cancel_token_for(&principal);
        let read_timeout = opts
            .between_bytes_timeout
            .unwrap_or(self.http_limits.stream_read_timeout);

        // Manual follow with `stream_opts` so connect/total timeouts apply to
        // every hop. The terminal response is returned UNREAD.
        let (wire, _redirect_count, _final_url) =
            self.follow_redirects(&request, &stream_opts).await?;

        let response = wire.response;
        let mut exchange = wire.exchange;
        exchange.begin_body();
        let audit = Arc::new(std::sync::Mutex::new(exchange));
        let active = ActiveHttpStream {
            lifetime: super::stream_lifetime::StreamLifetime::start(
                self,
                owner_uid,
                owner_cancel,
                response,
                wire.authority,
                audit.clone(),
            ),
            creator: principal.clone(),
            read_timeout,
            audit,
        };
        let directory = self.principal_directory.clone();
        directory
            .with_bound_input(&principal, owner_uid, active, |active| {
                if !active.lifetime.live_now() || !self.invocation_authority_active() {
                    return Err(ErrorCode::Closed);
                }
                register_stream(self, active)
            })
            .map_err(|_| ErrorCode::Closed)?
    }
}

/// Decide what to do with a 3xx that carries a `Location`: `Ok(Some(url))`
/// to follow it, `Ok(None)` to return it as the terminal response, or an
/// error that ends the request.
///
/// - `Manual` → terminal.
/// - `Error` → `RedirectBlocked`.
/// - `Follow` → terminal when the hop was operator-exempt (an exempt endpoint
///   must not redirect past its port-scoped allowlist — the resolver
///   exemption is host-only, so a 30x to a different port/host would widen
///   it); else bounded by `max_redirects` (`TooManyRedirects`), the
///   `Location` resolved relative→absolute, and an IP-literal target blocked
///   (`RedirectBlocked`; hostnames are airlocked at resolution by the next
///   hop's `send_one_hop`).
fn redirect_step(
    opts: &ResolvedOptions,
    exempt: bool,
    redirect_count: u32,
    current_url: &reqwest::Url,
    location: &HeaderValue,
) -> Result<Option<reqwest::Url>, ErrorCode> {
    match opts.redirect {
        RedirectPolicy::Manual => Ok(None),
        RedirectPolicy::Error => Err(ErrorCode::RedirectBlocked),
        RedirectPolicy::Follow => {
            if exempt {
                return Ok(None);
            }
            if redirect_count as usize >= opts.max_redirects {
                return Err(ErrorCode::TooManyRedirects);
            }
            let loc_str = location
                .to_str()
                .map_err(|_| ErrorCode::Protocol("invalid Location header".into()))?;
            let next_url = current_url
                .join(loc_str)
                .map_err(|_| ErrorCode::Protocol("invalid redirect target".into()))?;
            if redirect_target_blocked(next_url.host_str()) {
                return Err(ErrorCode::RedirectBlocked);
            }
            Ok(Some(next_url))
        },
    }
}

// ── Stream-method bodies (shared by both versions, keyed by resource rep) ──

/// The WIT method borrows its resource. Keep the slot reserved after close
/// until the owned handle is dropped. Only live response bodies count for quota.
struct HttpStreamSlot;

pub(super) fn register_stream(
    state: &mut HostState,
    active: ActiveHttpStream,
) -> Result<Resource<HttpStream>, ErrorCode> {
    let slot = state
        .resource_table
        .push(HttpStreamSlot)
        .map_err(|e| ErrorCode::Unknown(format!("resource table: {e}")))?;
    match super::slots::publish(
        &mut state.active_http_streams,
        state.http_limits.max_concurrent_streams,
        slot.rep(),
        active,
    ) {
        Ok(rep) => Ok(Resource::new_own(rep)),
        Err(refusal) => {
            // The just-allocated marker has no children and has not escaped.
            state
                .resource_table
                .delete(slot)
                .map_err(|e| ErrorCode::Unknown(format!("resource table: {e}")))?;
            Err(match refusal {
                super::slots::Refusal::Full => ErrorCode::Quota,
                super::slots::Refusal::Occupied => ErrorCode::Closed,
            })
        },
    }
}

fn live_stream(state: &HostState, rep: u32) -> Option<&ActiveHttpStream> {
    state
        .resource_table
        .get::<HttpStreamSlot>(&Resource::new_borrow(rep))
        .ok()?;
    state.active_http_streams.get(&u64::from(rep))
}

pub(super) fn stream_status(state: &mut HostState, rep: u32) -> u16 {
    let Some(reader) = state.admit_egress_caller() else {
        return 0;
    };
    live_stream(state, rep)
        .and_then(|s| {
            s.lifetime
                .access(state, &s.creator, &reader, |open| open.status)
        })
        .unwrap_or(0)
}

pub(super) fn stream_headers(state: &mut HostState, rep: u32) -> Vec<KeyValuePair> {
    let Some(reader) = state.admit_egress_caller() else {
        return Vec::new();
    };
    live_stream(state, rep)
        .and_then(|s| {
            s.lifetime
                .access(state, &s.creator, &reader, |open| open.headers.clone())
        })
        .unwrap_or_default()
}

pub(super) async fn stream_read_chunk(
    state: &mut HostState,
    rep: u32,
) -> Result<Vec<u8>, ErrorCode> {
    let stream = live_stream(state, rep).ok_or(ErrorCode::Closed)?;
    let reader = state.admit_egress_caller().ok_or(ErrorCode::Closed)?;
    let open = stream
        .lifetime
        .access(state, &stream.creator, &reader, |open| open)
        .ok_or(ErrorCode::Closed)?;
    let audit = Arc::clone(&stream.audit);
    let read_timeout = stream.read_timeout;
    let cancel = state.effective_cancel_token();
    let sem = state.io_semaphore.clone();
    let started = Instant::now();
    let read = util::bounded_await_cancellable(&sem, &cancel, open.read(read_timeout));
    let result = reader
        .while_live(open.while_live(Box::pin(read)))
        .await
        .ok_or(ErrorCode::Closed)?;
    // The audit exchange hashes each delivered chunk and is completed at end
    // of body or on a read error. A per-chunk timeout leaves it open: the
    // guest may read again.
    let bytes_result = match super::body::pending_read(result) {
        super::body::PendingRead::OpeningRetired => {
            complete_stream(&audit, false, HostAuditOutcome::Failed("authority retired")).await;
            return Err(ErrorCode::Closed);
        },
        super::body::PendingRead::Cancelled => {
            complete_stream(&audit, false, HostAuditOutcome::Failed("cancelled")).await;
            Ok(Vec::new())
        },
        super::body::PendingRead::Observed(observation) => {
            let publication = stream
                .lifetime
                .access_with(
                    state,
                    &stream.creator,
                    &reader,
                    observation,
                    |(selected, observation)| {
                        selected
                            .outcome_of(observation)
                            .map(|outcome| prepare_read(&audit, outcome))
                    },
                )
                .flatten();
            match publication {
                Some((result, record)) => {
                    if let Some(record) = record {
                        record.commit().await;
                    }
                    result
                },
                None => {
                    complete_stream(&audit, false, HostAuditOutcome::Failed("authority retired"))
                        .await;
                    Err(ErrorCode::Closed)
                },
            }
        },
    };
    let bytes = bytes_result.as_ref().map(|v| v.len() as u64).unwrap_or(0);
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let capsule_id = state.capsule_id.as_str();
    let principal = state.effective_principal();
    match &bytes_result {
        Ok(_) => tracing::debug!(
            target: "astrid.audit.http",
            %capsule_id,
            %principal,
            fn = "astrid:http/host.http-stream.read-chunk",
            bytes,
            elapsed_ms,
            "audit",
        ),
        Err(e) => tracing::debug!(
            target: "astrid.audit.http",
            %capsule_id,
            %principal,
            fn = "astrid:http/host.http-stream.read-chunk",
            error = ?e,
            elapsed_ms,
            "audit",
        ),
    }
    bytes_result
}

fn prepare_read(
    audit: &std::sync::Mutex<HttpExchange>,
    outcome: super::stream_lifetime::WireRead,
) -> (Result<Vec<u8>, ErrorCode>, Option<super::audit::Completion>) {
    super::body::read_outcome(
        outcome.ok(),
        ErrorCode::Timeout,
        |received| {
            super::body::stream_result(
                received,
                |bytes| {
                    with_exchange(audit, |exchange| exchange.digest(&bytes));
                    bytes.to_vec()
                },
                || take_stream_completion(audit, true, HostAuditOutcome::Allowed),
            )
        },
        |error| {
            let error = map_reqwest_err(&error);
            let record =
                take_stream_completion(audit, false, HostAuditOutcome::Failed(&error_text(&error)));
            (error, record)
        },
    )
}

/// Run `f` on a stream's audit exchange (skipped if the lock is poisoned).
fn with_exchange(audit: &std::sync::Mutex<HttpExchange>, f: impl FnOnce(&mut HttpExchange)) {
    if let Ok(mut exchange) = audit.lock() {
        f(&mut exchange);
    }
}

/// Complete the audit exchange of a stream the guest closed or dropped. Not
/// reading to the end is the guest's choice (for example after an SSE
/// terminator), so the completion is successful but marked incomplete.
fn close_stream_exchange(stream: &ActiveHttpStream) {
    with_exchange(&stream.audit, |exchange| {
        let (complete, failure) =
            super::body::early_close(stream.lifetime.live_now(), "authority retired");
        let outcome = failure.map_or(HostAuditOutcome::Allowed, HostAuditOutcome::Failed);
        exchange.finish_detached(complete, outcome);
    });
}

fn take_stream_completion(
    audit: &std::sync::Mutex<HttpExchange>,
    complete: bool,
    outcome: HostAuditOutcome<'_>,
) -> Option<super::audit::Completion> {
    audit.lock().ok()?.take_completion(complete, outcome)
}

/// Complete a stream's audit exchange and wait until the record is durable.
/// The lock is held only to take the record.
async fn complete_stream(
    audit: &std::sync::Mutex<HttpExchange>,
    complete: bool,
    outcome: HostAuditOutcome<'_>,
) {
    if let Some(completion) = take_stream_completion(audit, complete, outcome) {
        completion.commit().await;
    }
}

pub(super) fn stream_close(state: &mut HostState, rep: u32) -> Result<(), ErrorCode> {
    if let Some(stream) = super::slots::release(&mut state.active_http_streams, rep) {
        close_stream_exchange(&stream);
    }
    Ok(())
}

pub(super) fn stream_drop(state: &mut HostState, rep: u32) {
    let table = &mut state.resource_table;
    let stream = super::slots::drop_owned(&mut state.active_http_streams, rep, |slot| {
        // Wasmtime deletes the underlying entry before downcasting its value.
        table
            .get::<HttpStreamSlot>(&Resource::new_borrow(slot))
            .is_ok()
            && table
                .delete::<HttpStreamSlot>(Resource::new_own(slot))
                .is_ok()
    });
    if let Some(stream) = stream {
        close_stream_exchange(&stream);
    }
}

/// Classify a reqwest error into the typed `http::ErrorCode`.
///
/// `dns-error` is NOT recovered here — reqwest collapses a `dns_resolver`
/// failure into an opaque `is_connect()` error, so a genuine resolution miss is
/// distinguished out-of-band via the resolver's `dns_failed` flag in
/// [`airlock_or`](super::ssrf::airlock_or), which runs before this on the send
/// path.
///
// TODO(http): map TLS handshake / certificate failures to the contract's
// `tls-error` arm. reqwest collapses them into `is_connect()` (→
// `ConnectionError`). The TLS backend is `rustls`, a *transitive* dependency
// (via hyper-rustls), so there is no stable typed error to `downcast` to
// without adding rustls as a direct dependency and version-coupling to it;
// walking `source()` and matching rustls' `Display` strings / type names is
// brittle (not a stable API across rustls versions). Deferred rather than
// shipping a fragile string matcher — the reliable `dns-error` half ships now.
pub(super) fn map_reqwest_err(e: &reqwest::Error) -> ErrorCode {
    if e.is_timeout() {
        ErrorCode::Timeout
    } else if e.is_connect() {
        ErrorCode::ConnectionError
    } else if e.is_request() {
        ErrorCode::InvalidRequest
    } else if e.is_body() || e.is_decode() {
        ErrorCode::Protocol(e.to_string())
    } else {
        ErrorCode::Unknown(e.to_string())
    }
}
