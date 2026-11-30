//! The Prometheus recorder is process-wide, so this scrape contains every
//! route the binary has already observed. Sibling inventory walks are not
//! on main. Drive the published operations here, or an isolated run stays
//! a few kilobytes and never exercises the reader that failed in CI.

use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::Value;
use tower::ServiceExt;

/// Reader ceiling for this test. `/metrics` itself has no body cap; the
/// same 1 `MiB` bound already covers `GET /api/openapi.json`. This test's
/// own route walk rendered 98,153 bytes. A one-thread walk of the larger
/// router suite rendered 232,969 bytes, so 1 `MiB` is about four times that
/// suite and still rejects a runaway scrape.
pub(super) const METRICS_SCRAPE_CEILING: usize = 1024 * 1024;

/// Previous `to_bytes` limit in this test. It is not a product bound.
pub(super) const FORMER_METRICS_SCRAPE_LIMIT: usize = 64 * 1024;

/// The published table currently has 56 operations. This floor only
/// rejects a walk that was skipped or collapsed.
pub(super) const MIN_PUBLISHED_OPERATIONS: usize = 30;

const HTTP_VERBS: [&str; 8] = [
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE",
];

/// One request per published operation. Authenticated handlers reject a
/// missing bearer before they touch the kernel. `/healthz` is skipped
/// because it resolves the operator's Astrid home.
pub(super) async fn drive_published_routes(router: &axum::Router) -> usize {
    let spec = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/openapi.json")
                .body(Body::empty())
                .expect("openapi request"),
        )
        .await
        .expect("openapi response");
    assert_eq!(spec.status(), StatusCode::OK);
    let bytes = to_bytes(spec.into_body(), METRICS_SCRAPE_CEILING)
        .await
        .expect("openapi document must fit the 1 MiB test reader");
    let spec: Value = serde_json::from_slice(&bytes).expect("openapi must be JSON");
    let paths = spec
        .get("paths")
        .and_then(Value::as_object)
        .expect("openapi must declare paths");

    let mut driven = 0usize;
    for (template, item) in paths {
        if template == "/healthz" {
            continue;
        }
        let Some(operations) = item.as_object() else {
            continue;
        };
        let uri = concrete_uri(template);
        for verb in HTTP_VERBS {
            if !operations.contains_key(verb.to_ascii_lowercase().as_str()) {
                continue;
            }
            let response = tokio::time::timeout(
                Duration::from_secs(5),
                router.clone().oneshot(
                    Request::builder()
                        .method(verb)
                        .uri(&uri)
                        .body(Body::empty())
                        .expect("published route request"),
                ),
            )
            .await
            .unwrap_or_else(|_| panic!("route {verb} {uri} must answer without a daemon"))
            .unwrap_or_else(|error| panic!("route {verb} {uri} failed: {error}"));
            to_bytes(response.into_body(), METRICS_SCRAPE_CEILING)
                .await
                .unwrap_or_else(|error| panic!("route {verb} {uri} body: {error}"));
            driven = driven.saturating_add(1);
        }
    }
    driven
}

fn concrete_uri(template: &str) -> String {
    let mut uri = String::with_capacity(template.len());
    let mut chars = template.chars();
    while let Some(ch) = chars.next() {
        if ch == '{' {
            for next in chars.by_ref() {
                if next == '}' {
                    break;
                }
            }
            uri.push('x');
        } else {
            uri.push(ch);
        }
    }
    uri
}
