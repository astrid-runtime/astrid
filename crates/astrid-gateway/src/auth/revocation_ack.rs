//! Return only the empty acknowledgement for this request's committed self-revocation.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};

#[derive(Clone)]
pub(super) struct Admission(Arc<()>);

#[derive(Clone)]
struct Completed(Arc<()>);

impl Admission {
    pub(super) fn attach(request: &mut Request<Body>) -> Self {
        let admission = Self(Arc::new(()));
        request.extensions_mut().insert(admission.clone());
        admission
    }

    pub(super) fn take_acknowledgement(&self, response: &mut Response) -> Option<Response> {
        let completed = response.extensions_mut().remove::<Completed>()?;
        Arc::ptr_eq(&self.0, &completed.0).then(|| StatusCode::NO_CONTENT.into_response())
    }
}

/// Call only after the correlated kernel reply confirms retirement of the
/// caller's registration and the gateway fence has been published.
pub(crate) fn acknowledge(request: &Request<Body>) -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Some(admission) = request.extensions().get::<Admission>() {
        response
            .extensions_mut()
            .insert(Completed(Arc::clone(&admission.0)));
    }
    response
}
