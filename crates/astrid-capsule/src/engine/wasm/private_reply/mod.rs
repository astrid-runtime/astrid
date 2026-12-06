//! Retain an admitted private reply through the owning Wasmtime import.

mod frame;

use std::{future::Future, sync::Arc};

use astrid_core::{PrincipalId, PrincipalUid, profile::device_sessions::DeviceSession};
use astrid_events::HostedElicitAuthority;
use astrid_storage::PrincipalDirectory;
use tokio_util::sync::CancellationToken;
use wasmtime::CallHook;

use super::PrincipalInvocationGuard;

pub(super) struct ReplyOwner {
    pub(super) directory: PrincipalDirectory,
    pub(super) principal: PrincipalId,
    pub(super) uid: PrincipalUid,
}

pub(super) struct Permit {
    caller: Option<DeviceSession>,
    responder: Option<DeviceSession>,
    authority: Option<HostedElicitAuthority>,
    owner: Option<ReplyOwner>,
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
            responder: Some(responder),
            authority: None,
            owner: None,
            cancellation,
            _principal: principal,
        }
    }

    pub(super) fn hosted(
        caller: Option<DeviceSession>,
        responder: Option<DeviceSession>,
        authority: HostedElicitAuthority,
        owner: ReplyOwner,
        cancellation: CancellationToken,
        principal: Option<PrincipalInvocationGuard>,
    ) -> Self {
        Self {
            caller,
            responder,
            authority: Some(authority),
            owner: Some(owner),
            cancellation,
            _principal: principal,
        }
    }

    pub(super) fn with_live<T>(&self, operation: impl FnOnce() -> T) -> Option<T> {
        // The gateway scope takes the same directory lock itself. Check our
        // captured owner independently before that scope to avoid re-entry.
        if let Some(owner) = &self.owner {
            owner
                .directory
                .try_guard_binding(&owner.principal, owner.uid)?;
        }
        let effect = || {
            if self.cancellation.is_cancelled() {
                return None;
            }
            let selected = || poll_session(self.responder.as_ref(), operation);
            poll_session(self.caller.as_ref(), selected).flatten()
        };
        match &self.authority {
            Some(authority) => authority.with_live(effect).flatten(),
            None => effect(),
        }
    }

    pub(super) fn retired(&self) -> bool {
        self.with_live(|| ()).is_none()
    }

    pub(super) async fn wait(&self, work: impl Future<Output = ()>) -> bool {
        let cancellable = async {
            tokio::select! {
                biased;
                () = self.cancellation.cancelled() => false,
                () = work => true,
            }
        };
        let both = wait_session(
            self.caller.as_ref(),
            wait_session(self.responder.as_ref(), cancellable),
        );
        match &self.authority {
            Some(authority) => authority.while_live(both).await.flatten(),
            None => both.await,
        }
        .flatten()
        .unwrap_or(false)
    }
}

fn poll_session<T>(session: Option<&DeviceSession>, work: impl FnOnce() -> T) -> Option<T> {
    match session {
        Some(session) => session.with_live_poll(work),
        None => Some(work()),
    }
}

async fn wait_session<T>(
    session: Option<&DeviceSession>,
    work: impl Future<Output = T>,
) -> Option<T> {
    match session {
        Some(session) => session.while_live(work).await,
        None => Some(work.await),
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
