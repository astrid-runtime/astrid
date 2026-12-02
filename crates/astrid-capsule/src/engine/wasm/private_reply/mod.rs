//! Retain an admitted private reply through the owning Wasmtime import.

mod frame;

use std::{future::Future, sync::Arc};

use astrid_core::profile::device_sessions::DeviceSession;
use tokio_util::sync::CancellationToken;
use wasmtime::CallHook;

use super::PrincipalInvocationGuard;

pub(super) struct Permit {
    caller: Option<DeviceSession>,
    responder: DeviceSession,
    cancellation: CancellationToken,
    _principal: Option<PrincipalInvocationGuard>,
}

impl Permit {
    pub(super) fn new(
        caller: Option<DeviceSession>,
        responder: DeviceSession,
        cancellation: CancellationToken,
        principal: Option<PrincipalInvocationGuard>,
    ) -> Self {
        Self {
            caller,
            responder,
            cancellation,
            _principal: principal,
        }
    }

    pub(super) fn retired(&self) -> bool {
        self.cancellation.is_cancelled()
            || self.responder.is_retired()
            || self.caller.as_ref().is_some_and(DeviceSession::is_retired)
    }

    pub(super) async fn wait(&self, work: impl Future<Output = ()>) -> bool {
        let cancellable = async {
            tokio::select! {
                biased;
                () = self.cancellation.cancelled() => false,
                () = work => true,
            }
        };
        let responder_live = self.responder.while_live(cancellable);
        match &self.caller {
            Some(caller) => caller.while_live(responder_live).await.flatten(),
            None => responder_live.await,
        }
        .unwrap_or(false)
    }
}

/// One instance owns the frame stack and its pending result. Canonical realloc
/// and its libcalls can nest host transitions while the result is being lowered.
#[derive(Default)]
pub(super) struct ReplyFrame(frame::Frame<Arc<Permit>>);

impl ReplyFrame {
    pub(super) fn hold(&mut self, permit: Permit) -> Result<(), ()> {
        self.0.bind(Arc::new(permit)).then_some(()).ok_or(())
    }

    pub(super) fn permit(&self) -> Option<Arc<Permit>> {
        self.0.permit().cloned()
    }

    pub(super) fn at_root(&self) -> bool {
        self.0.at_root()
    }

    pub(super) fn is_retired(&self) -> bool {
        self.0.permit().is_some_and(|permit| permit.retired())
    }

    pub(super) fn transition(&mut self, hook: CallHook) -> wasmtime::Result<()> {
        match hook {
            CallHook::CallingHost => return self.0.enter().then_some(()).ok_or_else(invalid_frame),
            CallHook::ReturningFromHost => {
                let finished = self.0.leave().map_err(|()| invalid_frame())?;
                if self.is_retired() || finished.as_ref().is_some_and(|permit| permit.retired()) {
                    return Err(retired());
                }
            },
            CallHook::CallingWasm | CallHook::ReturningFromWasm if self.is_retired() => {
                return Err(retired());
            },
            _ => {},
        }
        Ok(())
    }
}

fn invalid_frame() -> wasmtime::Error {
    wasmtime::Error::msg("unbalanced Wasmtime host frame")
}

pub(super) fn retired() -> wasmtime::Error {
    wasmtime::Error::msg("private reply authority retired")
}
