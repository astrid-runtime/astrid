//! Check the same authenticated caller at the protected response body boundary.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::{Body, Bytes};
use http_body::{Body as HttpBody, Frame, SizeHint};

use super::frame_poll::{self, BodyStep};
use super::{CallerContext, OutputCapability};
use crate::state::GatewayState;

pub(super) fn bind(
    source: Body,
    state: Arc<GatewayState>,
    caller: CallerContext,
    capability: Option<OutputCapability>,
    is_event_stream: bool,
) -> Body {
    Body::new(AuthorizedBody {
        source,
        state,
        caller,
        capability,
        close_on_denial: is_event_stream,
        finished: false,
    })
}

struct AuthorizedBody {
    source: Body,
    state: Arc<GatewayState>,
    caller: CallerContext,
    capability: Option<OutputCapability>,
    close_on_denial: bool,
    finished: bool,
}

impl HttpBody for AuthorizedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let body = self.get_mut();
        if body.finished {
            return Poll::Ready(None);
        }
        let live = |caller: &CallerContext| caller.check_lifetime(&body.state).is_ok();
        match frame_poll::drive(
            &body.caller,
            live,
            || match Pin::new(&mut body.source).poll_frame(cx) {
                Poll::Pending => BodyStep::Pending,
                Poll::Ready(None) => BodyStep::Closed,
                Poll::Ready(Some(frame)) => BodyStep::Frame(frame),
            },
            live,
        ) {
            BodyStep::Pending => Poll::Pending,
            BodyStep::Frame(frame) => body
                .caller
                .release_response(&body.state, body.capability.as_ref(), || {
                    Poll::Ready(Some(frame))
                })
                .unwrap_or_else(|_| body.deny()),
            BodyStep::Closed => {
                body.finished = true;
                Poll::Ready(None)
            },
            BodyStep::Denied => body.deny(),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.finished || self.source.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        if self.finished {
            SizeHint::with_exact(0)
        } else {
            self.source.size_hint()
        }
    }
}

impl AuthorizedBody {
    fn deny(&mut self) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        self.finished = true;
        if self.close_on_denial {
            return Poll::Ready(None);
        }
        // A fixed-length response cut short by revocation must fail
        // instead of presenting a clean EOF to the HTTP transport.
        Poll::Ready(Some(Err(axum::Error::new(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "HTTP response caller is no longer authorized",
        )))))
    }
}

#[cfg(test)]
#[path = "response_body_tests.rs"]
mod tests;
