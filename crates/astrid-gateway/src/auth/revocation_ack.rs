//! Return only the empty acknowledgement for this request's committed self-revocation.

mod selection;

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

    pub(super) fn same_request(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub(super) fn take_acknowledgement(&self, response: &mut Response) -> Option<Response> {
        let completed = response
            .extensions_mut()
            .remove::<Completed>()
            .map(|ticket| ticket.0);
        selection::select(&self.0, completed, Arc::ptr_eq, || {
            StatusCode::NO_CONTENT.into_response()
        })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_matching_request_can_release_the_empty_acknowledgement() {
        let mut first = Request::new(Body::empty());
        let mut second = Request::new(Body::empty());
        let a = Admission::attach(&mut first);
        let b = Admission::attach(&mut second);

        let mut other_response = acknowledge(&second);
        assert!(a.take_acknowledgement(&mut other_response).is_none());
        assert!(b.take_acknowledgement(&mut other_response).is_none());

        let mut response = acknowledge(&first);
        *response.status_mut() = StatusCode::OK;
        *response.body_mut() = Body::from("discard these bytes");
        let empty = a.take_acknowledgement(&mut response).unwrap();
        assert_eq!(empty.status(), StatusCode::NO_CONTENT);
        assert!(http_body::Body::is_end_stream(empty.body()));
        assert!(a.take_acknowledgement(&mut response).is_none());
    }
}
