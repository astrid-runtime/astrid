use std::future::poll_fn;

use astrid_core::PrincipalId;
use astrid_events::ipc::{IpcMessage, IpcPayload, Topic};
use axum::Router;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::routing::get;
use tower::ServiceExt;

use super::*;
use crate::auth::{mint_bearer, require_session, tests::test_state};

fn fenced(state: &GatewayState) {
    state
        .revoked_at
        .write()
        .unwrap()
        .insert(PrincipalId::new("alice").unwrap(), u64::MAX);
}

async fn response<T: 'static>(
    state: Arc<GatewayState>,
    handler: impl axum::handler::Handler<T, ()>,
) -> axum::response::Response {
    let caller = PrincipalId::new("alice").unwrap();
    let token = mint_bearer(&state.signing.signer, &caller, 600);
    Router::new()
        .route("/", get(handler))
        .route_layer(axum::middleware::from_fn_with_state(state, require_session))
        .oneshot(
            Request::get("/")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn rejects_headers_if_the_handler_outlives_authority() {
    let state = test_state();
    let reply = response(Arc::clone(&state), move || async move {
        fenced(&state);
        ([(header::ETAG, "\"private\"")], "private")
    })
    .await;
    assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
    assert!(!reply.headers().contains_key(header::ETAG));
}

#[tokio::test]
async fn contended_response_headers_recheck_authority_without_repeating_handler() {
    use crate::state::ResponseAuthorization;
    use std::sync::atomic::{AtomicUsize, Ordering};

    for (revoked, contention_persists) in [(false, false), (true, false), (false, true)] {
        let mut state = test_state();
        let attempts = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&attempts);
        let revocations = Arc::clone(&state.revoked_at);
        Arc::get_mut(&mut state).unwrap().response_authority =
            Some(Arc::new(move |_, _, release| {
                let attempt = observed.fetch_add(1, Ordering::Relaxed);
                if attempt == 0 && revoked {
                    revocations
                        .write()
                        .unwrap()
                        .insert(PrincipalId::new("alice").unwrap(), u64::MAX);
                }
                if attempt == 0 || contention_persists {
                    return ResponseAuthorization::ProfileContended;
                }
                release();
                ResponseAuthorization::Complete
            }));

        let invoked = Arc::clone(&calls);
        let reply = response(state, move || async move {
            invoked.fetch_add(1, Ordering::Relaxed);
            ([(header::ETAG, "\"private\"")], "private")
        })
        .await;

        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            if revoked { 1 } else { 2 }
        );
        if revoked || contention_persists {
            assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
            assert!(!reply.headers().contains_key(header::ETAG));
        } else {
            assert_eq!(reply.status(), StatusCode::OK);
            assert_eq!(reply.headers()[header::ETAG], "\"private\"");
            let body = axum::body::to_bytes(reply.into_body(), 1024).await.unwrap();
            assert_eq!(body, "private");
        }
    }
}

#[tokio::test]
async fn revocation_between_headers_and_data_fails_a_fixed_length_body() {
    let state = test_state();
    let mut reply = response(Arc::clone(&state), || async { "private" }).await;
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(reply.body().size_hint().exact(), Some(7));

    fenced(&state);
    let body = reply.body_mut();
    let error = poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx))
        .await
        .expect("body failure")
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "HTTP response caller is no longer authorized"
    );
    assert!(
        poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx))
            .await
            .is_none()
    );
}

#[tokio::test]
async fn contended_response_frame_is_rechecked_once_before_release() {
    use crate::state::ResponseAuthorization;
    use std::sync::atomic::{AtomicUsize, Ordering};

    for (revoke_before_retry, continued_contention) in
        [(false, false), (true, false), (false, true)]
    {
        let mut state = test_state();
        let attempts = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&attempts);
        Arc::get_mut(&mut state).unwrap().response_authority =
            Some(Arc::new(move |_, _, release| {
                let attempt = observed.fetch_add(1, Ordering::Relaxed);
                if attempt == 1 || (attempt == 2 && continued_contention) {
                    return ResponseAuthorization::ProfileContended;
                }
                release();
                ResponseAuthorization::Complete
            }));
        let mut reply = response(Arc::clone(&state), || async { "private" }).await;
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
        let body = reply.body_mut();
        // The first body poll encounters contention. Revoke before the
        // delayed retry is allowed to sample authority again.
        poll_fn(|cx| {
            assert!(Pin::new(&mut *body).poll_frame(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(!body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(7));
        if revoke_before_retry {
            fenced(&state);
        }
        let frame = poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx))
            .await
            .expect("delivered frame or refusal");
        if revoke_before_retry {
            assert!(frame.is_err());
            assert_eq!(attempts.load(Ordering::Relaxed), 2);
        } else if continued_contention {
            assert!(frame.is_err());
            assert_eq!(attempts.load(Ordering::Relaxed), 3);
        } else {
            assert_eq!(frame.unwrap().into_data().unwrap(), "private");
            assert_eq!(attempts.load(Ordering::Relaxed), 3);
        }
        assert!(
            poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx))
                .await
                .is_none()
        );
    }
}

struct TrailerSource {
    fence: Option<Arc<GatewayState>>,
}

impl HttpBody for TrailerSource {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if let Some(state) = self.get_mut().fence.take() {
            fenced(&state);
        }
        let mut trailers = HeaderMap::new();
        trailers.insert("digest", "example".parse().unwrap());
        Poll::Ready(Some(Ok(Frame::trailers(trailers))))
    }
}

#[tokio::test]
async fn trailers_keep_their_frame_kind_and_are_rechecked_after_polling() {
    for revoke_during_poll in [false, true] {
        let state = test_state();
        let mut reply = response(Arc::clone(&state), move || async move {
            Body::new(TrailerSource {
                fence: revoke_during_poll.then_some(state),
            })
        })
        .await;
        let frame = poll_fn(|cx| Pin::new(reply.body_mut()).poll_frame(cx))
            .await
            .unwrap();
        if revoke_during_poll {
            assert!(frame.is_err());
        } else {
            assert_eq!(frame.unwrap().into_trailers().unwrap()["digest"], "example");
        }
    }
}

#[test]
fn releasing_a_frame_holds_the_bound_uid_and_both_fence_views() {
    let directory = astrid_storage::PrincipalDirectory::default();
    let alias = PrincipalId::new("alice").unwrap();
    let uid = astrid_core::PrincipalUid::from_bytes([7; 32]);
    directory.register(alias.clone(), uid).unwrap();
    let mut state = test_state();
    Arc::get_mut(&mut state).unwrap().principal_directory = Some(directory.clone());
    let token = crate::auth::mint_principal_bearer(&state.signing.signer, &alias, Some(uid), 600);
    let caller = crate::auth::verify_bearer(&state, &token).unwrap();

    let output = caller
        .release_response(&state, None, || {
            assert!(state.revoked_at.try_write().is_err());
            assert!(state.revoked_key_ids.try_write().is_err());
            "authorized item"
        })
        .unwrap();
    assert_eq!(output, "authorized item");
    assert!(state.revoked_at.try_write().is_ok());
    assert!(state.revoked_key_ids.try_write().is_ok());

    let fence_writer = state.revoked_at.write().unwrap();
    assert!(
        caller
            .release_response(&state, None, || panic!("busy fence must refuse release"))
            .is_err()
    );
    drop(fence_writer);
    directory
        .rename(uid, &alias, PrincipalId::new("new-alias").unwrap())
        .unwrap();
    directory
        .register(alias, astrid_core::PrincipalUid::from_bytes([8; 32]))
        .unwrap();
    assert!(
        caller
            .release_response(&state, None, || panic!("reused alias must refuse release"))
            .is_err()
    );
}

#[test]
fn hosted_release_requires_its_scope_and_consumes_only_one_callback() {
    let alias = PrincipalId::new("alice").unwrap();
    let mut state = test_state();
    let token = mint_bearer(&state.signing.signer, &alias, 600);
    let caller = crate::auth::verify_bearer(&state, &token).unwrap();
    Arc::get_mut(&mut state).unwrap().response_authority = Some(Arc::new(|_, _, _| {
        crate::state::ResponseAuthorization::Complete
    }));
    assert!(
        caller
            .release_response(&state, None, || panic!("scope denied"))
            .is_err()
    );
    Arc::get_mut(&mut state).unwrap().response_authority =
        Some(Arc::new(move |caller, _, release| {
            assert_eq!(caller.principal, alias);
            release();
            release();
            crate::state::ResponseAuthorization::Complete
        }));
    let mut calls = 0;
    assert_eq!(
        caller
            .release_response(&state, None, || {
                calls += 1;
                "frame"
            })
            .unwrap(),
        "frame"
    );
    assert_eq!(calls, 1);
}

#[tokio::test]
async fn issued_credential_body_is_withheld_after_owner_replacement() {
    let directory = astrid_storage::PrincipalDirectory::default();
    let alias = PrincipalId::new("alice").unwrap();
    let uid = astrid_core::PrincipalUid::from_bytes([7; 32]);
    directory.register(alias.clone(), uid).unwrap();
    let mut state = test_state();
    Arc::get_mut(&mut state).unwrap().principal_directory = Some(directory.clone());
    let token = crate::auth::mint_principal_bearer(&state.signing.signer, &alias, Some(uid), 600);
    let response = axum::response::Response::new(Body::from(token.clone()));
    let response = crate::auth::protect_issued_bearer(&state, &token, response)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    directory
        .rename(uid, &alias, PrincipalId::new("former-owner").unwrap())
        .unwrap();
    directory
        .register(alias, astrid_core::PrincipalUid::from_bytes([8; 32]))
        .unwrap();
    assert!(
        axum::body::to_bytes(response.into_body(), 4096)
            .await
            .is_err()
    );
}

#[test]
fn labeled_frames_are_consumed_only_by_the_original_request() {
    let mut first = axum::http::Request::new(Body::empty());
    let mut other = axum::http::Request::new(Body::empty());
    let first_admission = super::Admission::attach(&mut first);
    let other_admission = super::Admission::attach(&mut other);
    let frames = super::ScopedFrames::new(&first, Box::pin(futures::stream::empty())).unwrap();
    assert!(frames.take(None).is_none());
    assert!(frames.take(Some(&other_admission)).is_none());
    assert!(frames.take(Some(&first_admission)).is_some());
    assert!(frames.take(Some(&first_admission)).is_none());
}

#[test]
fn deferred_grant_holds_the_bearer_fences_and_rejects_expiry_or_revocation() {
    let state = test_state();
    let principal = PrincipalId::new("alice").unwrap();
    let bearer = mint_bearer(&state.signing.signer, &principal, 600);
    let caller = crate::auth::verify_bearer(&state, &bearer).unwrap();
    let reply = |caller: &CallerContext| {
        let message = IpcMessage::new(
            Topic::approval_response("request"),
            IpcPayload::ApprovalResponse {
                request_id: "request".into(),
                decision: "approve".into(),
                reason: None,
            },
            uuid::Uuid::nil(),
        );
        let (_, authority) = caller.stamp_grant_reply(&state, message);
        astrid_events::GrantReplyAuthority::Gateway(authority)
    };
    let live_reply = reply(&caller);
    assert_eq!(
        live_reply.with_live(|| {
            assert!(state.revoked_at.try_write().is_err());
            assert!(state.revoked_key_ids.try_write().is_err());
            7
        }),
        Some(7)
    );
    let publishing = state.revoked_at.write().unwrap();
    assert_eq!(live_reply.with_live(|| 8), None);
    drop(publishing);
    let expired = CallerContext {
        expires_at_epoch: 0,
        ..caller
    };
    assert_eq!(reply(&expired).with_live(|| 8), None);

    fenced(&state);
    assert_eq!(live_reply.with_live(|| 9), None);
}
