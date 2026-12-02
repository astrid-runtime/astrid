//! Check the same authenticated caller at the protected response body boundary.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::Request;
use futures::stream::BoxStream;
use http_body::{Body as HttpBody, Frame, SizeHint};

use super::frame_poll::{self, BodyStep};
use super::revocation_ack::Admission;
use super::{CallerContext, OutputCapability};
use crate::state::GatewayState;

/// Internal response extension that transfers a single labeled stream to
/// the authentication middleware. Its placeholder HTTP body is empty.
#[derive(Clone)]
pub(crate) struct ScopedFrames {
    admission: Admission,
    stream: Arc<Mutex<Option<BoxStream<'static, ScopedFrame>>>>,
}

impl ScopedFrames {
    pub(crate) fn new(
        request: &Request<Body>,
        stream: BoxStream<'static, ScopedFrame>,
    ) -> Option<Self> {
        Some(Self {
            admission: request.extensions().get::<Admission>()?.clone(),
            stream: Arc::new(Mutex::new(Some(stream))),
        })
    }

    pub(super) fn take(
        &self,
        expected: Option<&Admission>,
    ) -> Option<BoxStream<'static, ScopedFrame>> {
        if !expected?.same_request(&self.admission) {
            return None;
        }
        self.stream.try_lock().ok()?.take()
    }
}

pub(crate) struct ScopedFrame {
    pub(crate) bytes: Bytes,
    pub(crate) capability: Option<OutputCapability>,
}

enum Source {
    Uniform(Body),
    Scoped(BoxStream<'static, ScopedFrame>),
}

pub(super) fn bind(
    source: Body,
    state: Arc<GatewayState>,
    caller: CallerContext,
    capability: Option<OutputCapability>,
    scoped: Option<BoxStream<'static, ScopedFrame>>,
    is_event_stream: bool,
) -> Body {
    Body::new(AuthorizedBody {
        source: scoped.map_or(Source::Uniform(source), Source::Scoped),
        state,
        caller,
        capability,
        close_on_denial: is_event_stream,
        finished: false,
        heartbeat: None,
    })
}

struct AuthorizedBody {
    source: Source,
    state: Arc<GatewayState>,
    caller: CallerContext,
    capability: Option<OutputCapability>,
    close_on_denial: bool,
    finished: bool,
    heartbeat: Option<Pin<Box<tokio::time::Sleep>>>,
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
            || match &mut body.source {
                Source::Uniform(source) => match Pin::new(source).poll_frame(cx) {
                    Poll::Pending => BodyStep::Pending,
                    Poll::Ready(None) => BodyStep::Closed,
                    Poll::Ready(Some(frame)) => BodyStep::Frame((frame, None)),
                },
                Source::Scoped(source) => {
                    if body
                        .heartbeat
                        .as_mut()
                        .is_some_and(|timer| timer.as_mut().poll(cx).is_ready())
                    {
                        BodyStep::Frame((
                            Ok(Frame::data(Bytes::from_static(b": keep-alive\n\n"))),
                            None,
                        ))
                    } else {
                        match source.as_mut().poll_next(cx) {
                            Poll::Pending => BodyStep::Pending,
                            Poll::Ready(None) => BodyStep::Closed,
                            Poll::Ready(Some(item)) => {
                                BodyStep::Frame((Ok(Frame::data(item.bytes)), item.capability))
                            },
                        }
                    }
                },
            },
            live,
        ) {
            BodyStep::Pending => Poll::Pending,
            BodyStep::Frame((frame, capability)) => {
                let requirement = capability.as_ref().or(body.capability.as_ref());
                match body
                    .caller
                    .release_response(&body.state, requirement, || Poll::Ready(Some(frame)))
                {
                    Ok(released) => {
                        body.reset_heartbeat();
                        released
                    },
                    Err(_) if capability.is_some() => {
                        // Only discard this event. Re-poll so an intervening
                        // identity revocation closes the feed and an own
                        // event can still be selected after a grant narrows.
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    },
                    Err(_) => body.deny(),
                }
            },
            BodyStep::Closed => {
                body.finished = true;
                Poll::Ready(None)
            },
            BodyStep::Denied => body.deny(),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.finished || matches!(&self.source, Source::Uniform(body) if body.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        if self.finished {
            SizeHint::with_exact(0)
        } else {
            match &self.source {
                Source::Uniform(body) => body.size_hint(),
                Source::Scoped(_) => SizeHint::default(),
            }
        }
    }
}

impl AuthorizedBody {
    // Only a delivered frame resets the SSE idle timer.
    fn reset_heartbeat(&mut self) {
        if !matches!(self.source, Source::Scoped(_)) {
            return;
        }
        let interval = Duration::from_secs(15);
        let Some(deadline) = tokio::time::Instant::now().checked_add(interval) else {
            self.heartbeat = None;
            return;
        };
        if let Some(timer) = &mut self.heartbeat {
            timer.as_mut().reset(deadline);
        } else {
            self.heartbeat = Some(Box::pin(tokio::time::sleep_until(deadline)));
        }
    }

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
