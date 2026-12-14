//! Lifetime of a signed local stream and the frames authenticated by it.

use std::sync::{Arc, Weak};

use super::{ConnectionIdentity, HostState};
use crate::engine::wasm::host::net::client_lifecycle::SignedLifecycle;
use astrid_core::local_transport::LocalStream;
use astrid_core::profile::device_sessions::DeviceSession;
use astrid_storage::PrincipalDirectory;
use tokio::sync::{Mutex, oneshot};

#[path = "signed_socket_io.rs"]
mod io;
use io::SignedSocketIo;

#[derive(Debug)]
struct LiveSocket {
    // Close the OS handle before releasing this operation's retirement receiver.
    stream: Mutex<LocalStream>,
    directory: PrincipalDirectory,
    lifecycle: std::sync::OnceLock<SignedLifecycle>,
    identity: Arc<ConnectionIdentity>,
    session: Arc<DeviceSession>,
}

impl LiveSocket {
    fn with_authority<T>(
        &self,
        uid: astrid_core::PrincipalUid,
        effect: impl FnOnce() -> T,
    ) -> Option<T> {
        let _binding = self
            .directory
            .try_guard_binding(&self.identity.principal, uid)?;
        self.session.with_live_poll(effect)
    }
}

/// A received frame can outlive its transport without keeping the socket open.
#[derive(Clone, Debug)]
pub(crate) struct SocketAuthority {
    session: Weak<DeviceSession>,
    pub(crate) registration: Option<uuid::Uuid>,
    pub(crate) principal_uid: astrid_core::PrincipalUid,
    pub(crate) identity: Arc<ConnectionIdentity>,
    _owner: Arc<oneshot::Sender<()>>,
}

impl SocketAuthority {
    pub(crate) fn session(&self) -> Option<Arc<DeviceSession>> {
        self.session.upgrade()
    }
}

/// Guest handles refer weakly to the transport so an idle guest cannot
/// prevent the kernel from acknowledging device retirement.
#[derive(Clone, Debug)]
pub struct SignedSocket {
    socket: Weak<LiveSocket>,
    authority: SocketAuthority,
    _owner: Arc<oneshot::Sender<()>>,
}

impl SignedSocket {
    pub(crate) fn new(
        stream: LocalStream,
        session: DeviceSession,
        identity: ConnectionIdentity,
        principal_uid: astrid_core::PrincipalUid,
        directory: PrincipalDirectory,
        runtime: &tokio::runtime::Handle,
    ) -> Self {
        let session = Arc::new(session);
        let identity = Arc::new(identity);
        let live = Arc::new(LiveSocket {
            stream: Mutex::new(stream),
            directory,
            lifecycle: std::sync::OnceLock::new(),
            identity: Arc::clone(&identity),
            session: Arc::clone(&session),
        });
        let (socket_owner, socket_released) = oneshot::channel();
        let (frame_owner, frames_released) = oneshot::channel();
        let handle = Self {
            socket: Arc::downgrade(&live),
            authority: SocketAuthority {
                session: Arc::downgrade(&session),
                registration: session.registration().map(Into::into),
                identity,
                principal_uid,
                _owner: Arc::new(frame_owner),
            },
            _owner: Arc::new(socket_owner),
        };
        runtime.spawn(async move {
            let _ = session
                .while_live(async move {
                    let _ = socket_released.await;
                    drop(live);
                    let _ = frames_released.await;
                })
                .await;
        });
        handle
    }

    pub(crate) fn register_connection(&self, state: &HostState) -> bool {
        let Some(live) = self.socket.upgrade() else {
            return false;
        };
        if live.session.is_retired() || state.client_lifecycle.is_none() {
            return false;
        }
        // Holding `live` across publication and installation orders the
        // matching disconnect before device retirement can acknowledge.
        // `OnceLock::get_or_try_init` is still unstable (`once_cell_try`), so
        // a refusal returns before `set` and leaves the slot empty. A later
        // attempt can still install. `Drop` of an uninstalled owner would
        // emit a disconnect for a connect the bus never accepted.
        if live.lifecycle.get().is_some() {
            return true;
        }
        let Some(lifecycle) =
            SignedLifecycle::connect(state, self.authority.identity.principal.clone())
        else {
            tracing::warn!(
                principal = %self.authority.identity.principal,
                "signed client lifecycle connect was not published"
            );
            return false;
        };
        if let Err(rejected) = live.lifecycle.set(lifecycle) {
            // A concurrent register won the slot after publishing its own
            // connect. Drop the loser so that extra connect is balanced.
            drop(rejected);
        }
        true
    }

    pub(crate) fn read_identity<T>(
        &self,
        project: impl FnOnce(&ConnectionIdentity) -> T,
    ) -> Option<T> {
        super::super::request_identity::observe(self.socket.upgrade(), |socket| {
            super::super::request_identity::project_live(
                socket.identity.as_ref(),
                self.authority.principal_uid,
                |identity, uid| socket.directory.try_guard_binding(&identity.principal, uid),
                || socket.session.hold_live(),
                |identity, _binding, _live| project(identity),
            )
        })
    }

    pub(crate) fn authority(&self) -> &SocketAuthority {
        &self.authority
    }

    pub(crate) async fn io<R>(
        &self,
        effect: impl AsyncFnOnce(&mut SignedSocketIo<'_>) -> R,
    ) -> Option<R> {
        let live = self.socket.upgrade()?;
        live.session
            .while_live(async {
                let mut stream = live.stream.lock().await;
                effect(&mut SignedSocketIo {
                    stream: &mut stream,
                    socket: &live,
                    authority: &self.authority,
                })
                .await
            })
            .await
    }
}

#[cfg(all(test, unix))]
#[path = "signed_socket_tests.rs"]
mod tests;
