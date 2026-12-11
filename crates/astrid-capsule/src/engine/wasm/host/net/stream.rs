//! Shared stream helpers — byte-stream framing for the length-prefixed
//! `read` / `write` path and raw byte-stream helpers for the std-style
//! `read-bytes` / `write-bytes` path. Updated for the resource-table
//! storage model in `mod.rs`.

use crate::engine::wasm::bindings::astrid::net::host::NetReadStatus;

/// Bounded timeout on a `connect-tcp` outbound handshake.
pub(super) const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

use super::reservation::{self, RegisterError, StreamCharge};
use super::{ErrorCode, HostState, Resource, TcpStream};

impl HostState {
    pub(super) fn register_tcp_stream(
        &mut self,
        stream: tokio::net::TcpStream,
        charge: StreamCharge,
    ) -> Result<Resource<TcpStream>, ErrorCode> {
        reservation::register(self, stream, charge).map_err(|error| match error {
            RegisterError::Quota => ErrorCode::Quota,
            RegisterError::Table(error) => ErrorCode::Unknown(format!("resource table: {error}")),
        })
    }
}

/// The peer was observed in the admitted dial list. Only this module can
/// construct the value that the outbound host call can publish.
pub(super) struct ConfirmedTcpStream(tokio::net::TcpStream);

pub(super) fn finish_outbound(
    host: &mut HostState,
    observed: Option<Result<ConfirmedTcpStream, ErrorCode>>,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<Resource<TcpStream>, ErrorCode> {
    let socket = super::destinations::complete(observed, cancel.is_cancelled(), ErrorCode::Closed)?;
    host.register_tcp_stream(socket.0, StreamCharge::Fresh)
}

/// Bound DNS, dialing and peer confirmation by one monotonic deadline.
pub(super) async fn before_connect_deadline<T>(
    deadline: tokio::time::Instant,
    work: impl Future<Output = Result<T, ErrorCode>>,
) -> Result<T, ErrorCode> {
    if tokio::time::Instant::now() >= deadline {
        return Err(ErrorCode::Timeout);
    }
    let observed = tokio::time::timeout_at(deadline, work)
        .await
        .map_err(|_| ErrorCode::Timeout)?;
    // A ready future can complete on the same poll as Tokio's delay.
    super::destinations::timed_completion(observed, tokio::time::Instant::now() >= deadline)
        .ok_or(ErrorCode::Timeout)?
}

/// Hand Tokio only the address slice accepted for this destination port.
pub(super) async fn connect_resolved(
    answers: &[std::net::SocketAddr],
    port: u16,
    allowed_ip: impl Fn(std::net::IpAddr) -> bool,
) -> Result<ConfirmedTcpStream, ErrorCode> {
    let socket = super::destinations::connect(
        answers,
        port,
        |address, allowed_port| address.port() == allowed_port && allowed_ip(address.ip()),
        tokio::net::TcpStream::connect,
    )
    .map_err(|error| match error {
        super::destinations::Refusal::Empty => super::ErrorCode::NameUnresolvable,
        super::destinations::Refusal::Denied => super::ErrorCode::AirlockRejected,
    })?
    .await
    .map_err(super::map_io_err)?;
    confirm_connected_peer(answers, socket)
}

pub(super) fn confirm_connected_peer(
    answers: &[std::net::SocketAddr],
    socket: tokio::net::TcpStream,
) -> Result<ConfirmedTcpStream, ErrorCode> {
    let peer = socket.peer_addr().map_err(super::map_io_err)?;
    super::destinations::confirm_peer(
        answers,
        &peer,
        socket,
        PartialEq::eq,
        vstd::prelude::Ghost::assume_new(),
    )
    .map(ConfirmedTcpStream)
    .ok_or(ErrorCode::AirlockRejected)
}

/// The observer and native worker share one admission until both have exited.
struct DnsAdmission {
    principal: Option<crate::engine::wasm::PrincipalInvocationGuard>,
    device: Option<astrid_core::profile::device_sessions::DeviceSession>,
}

pub(super) struct DnsWork {
    _permit: tokio::sync::OwnedSemaphorePermit,
    admission: std::sync::Arc<DnsAdmission>,
    caller: astrid_core::PrincipalId,
    owner: astrid_core::PrincipalUid,
    directory: astrid_storage::PrincipalDirectory,
    cancel: tokio_util::sync::CancellationToken,
}

/// Resolve and disclose addresses under the captured caller's authority.
pub(super) fn lookup_dns<Resolve>(
    host: &HostState,
    cancel: &tokio_util::sync::CancellationToken,
    principal_guard: Option<crate::engine::wasm::PrincipalInvocationGuard>,
    resolve: impl FnOnce(DnsWork) -> Resolve,
) -> Result<Vec<String>, ErrorCode>
where
    Resolve: Future<Output = Result<Vec<std::net::SocketAddr>, ErrorCode>>,
{
    use std::task::Poll;

    let principal = host.effective_principal();
    let directory = &host.principal_directory;
    let owner = directory
        .bound_uid(
            &principal,
            host.invocation_storage_uid.or(host.runtime_owner_uid),
        )
        .map_err(|_| ErrorCode::Closed)?;
    let admission = std::sync::Arc::new(DnsAdmission {
        principal: principal_guard,
        device: host
            .begin_device_operation()
            .map_err(|()| ErrorCode::Closed)?,
    });
    let device = &admission.device;
    let result = super::util::bounded_block_on_cancellable_owned(
        &host.runtime_handle,
        &host.blocking_semaphore,
        cancel,
        |permit| async {
            let mut resolve = std::pin::pin!(async {
                resolve(DnsWork {
                    _permit: permit,
                    admission: std::sync::Arc::clone(&admission),
                    caller: principal.clone(),
                    owner,
                    directory: directory.clone(),
                    cancel: cancel.clone(),
                })
                .await
            });
            let work = std::future::poll_fn(|cx| {
                super::destinations::poll_bound_dns(cx, |cx| {
                    let poll = || {
                        directory
                            .with_bound_input(&principal, owner, cx, |cx| {
                                super::destinations::dns_bound_effect(
                                    !cancel.is_cancelled(),
                                    cx,
                                    |cx| resolve.as_mut().poll(cx),
                                )
                            })
                            .ok()
                            .flatten()
                    };
                    match device {
                        Some(device) => device.with_live_poll(poll).flatten(),
                        None => poll(),
                    }
                })
                .unwrap_or(Poll::Ready(Err(ErrorCode::Closed)))
            });
            let addresses = match device {
                Some(device) => device.while_live(work).await.ok_or(ErrorCode::Closed)?,
                None => work.await,
            };
            super::destinations::format_dns_observation(
                addresses,
                cancel.is_cancelled(),
                ErrorCode::Closed,
                |addresses| disclose_dns_answers(&addresses),
            )
        },
    );
    super::destinations::complete_bound_lookup(result, ErrorCode::Closed, |result| {
        let disclose = || {
            directory
                .with_bound_input(&principal, owner, result, |result| {
                    super::destinations::complete(result, cancel.is_cancelled(), ErrorCode::Closed)
                })
                .ok()
        };
        match device {
            Some(device) => device.with_live_poll(disclose).flatten(),
            None => disclose(),
        }
    })
}

impl DnsWork {
    /// Sample all start conditions before entering the OS resolver. The
    /// operation and device guards remain owned until that resolver returns.
    fn may_start(&self) -> bool {
        let bound =
            || {
                self.directory
                    .with_bound_input(&self.caller, self.owner, (), |()| {
                        !self.cancel.is_cancelled()
                            && self.admission.principal.as_ref().is_none_or(
                                crate::engine::wasm::PrincipalInvocationGuard::may_start,
                            )
                    })
                    .ok()
            };
        let observed = match &self.admission.device {
            Some(device) => device.with_live_poll(bound),
            None => Some(bound()),
        };
        super::destinations::dns_worker_may_start(observed)
    }
}

/// Capacity and authority stay with the blocking worker until it exits.
pub(super) async fn run_dns_worker<Input: Send + 'static, T: Send + 'static>(
    work: DnsWork,
    input: Input,
    resolve: impl FnOnce(Input) -> Result<T, ErrorCode> + Send + 'static,
) -> Result<T, ErrorCode> {
    let task = tokio::task::spawn_blocking(move || {
        // OS resolution can block. Keep the owned authority, but release
        // the synchronous start checks before entering the resolver.
        let (_work, result) =
            super::destinations::run_admitted_dns_work(work, input, DnsWork::may_start, resolve);
        result.unwrap_or(Err(ErrorCode::Closed))
    });
    tokio_util::task::AbortOnDropHandle::new(task)
        .await
        .map_err(|_| ErrorCode::Closed)?
}

pub(super) fn disclose_dns_answers(answers: &[std::net::SocketAddr]) -> Vec<String> {
    super::destinations::disclose(
        answers,
        |address| {
            super::destinations::disclose_answer(
                address,
                |address| super::is_safe_ip(address.ip()),
                |address| address.ip().to_string(),
            )
        },
        vstd::prelude::Ghost::assume_new(),
    )
}

/// Host-side cap on a single byte-stream read/peek buffer.
pub(super) const MAX_BYTES_PER_CALL: usize = 10 * 1024 * 1024;

/// Returns true for IO errors that represent a normal peer disconnect.
pub(super) fn is_peer_disconnect(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::UnexpectedEof
    )
}

/// Read one length-prefixed frame from `stream`.
pub(super) async fn read_frame<S>(stream: &mut S) -> Result<NetReadStatus, String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;

    let mut len_buf = [0u8; 4];
    match tokio::time::timeout(
        std::time::Duration::from_millis(50),
        stream.read_exact(&mut len_buf),
    )
    .await
    {
        Err(_) => return Ok(NetReadStatus::Pending),
        Ok(Err(e)) if is_peer_disconnect(&e) => return Ok(NetReadStatus::Closed),
        Ok(Err(e)) => return Err(format!("socket read error: {e}")),
        Ok(Ok(_)) => {},
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_BYTES_PER_CALL {
        return Err("Payload too large (max 10MB)".to_string());
    }

    let mut payload = vec![0u8; len];
    let timeout_ms = 5000 + (len as u64 / 1024);
    match tokio::time::timeout(
        std::time::Duration::from_millis(timeout_ms),
        stream.read_exact(&mut payload),
    )
    .await
    {
        Err(_) => return Err("Payload read timed out".to_string()),
        Ok(Err(e)) if is_peer_disconnect(&e) => return Ok(NetReadStatus::Closed),
        Ok(Err(e)) => return Err(format!("socket payload read error: {e}")),
        Ok(Ok(_)) => {},
    }

    Ok(NetReadStatus::Data(payload))
}

/// Write one length-prefixed frame to `stream`.
pub(super) async fn write_frame<S>(stream: &mut S, data: &[u8]) -> std::io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let len = u32::try_from(data.len())
        .map_err(|_| std::io::Error::other("write payload too large for length prefix"))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(data).await?;
    stream.flush().await?;
    Ok(())
}

/// Read up to `max_bytes` from `stream` without length-prefix framing.
pub(super) async fn read_bytes_inner<S>(
    stream: &mut S,
    max_bytes: usize,
    timeout: Option<std::time::Duration>,
) -> Result<Vec<u8>, String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let max_bytes = max_bytes.min(MAX_BYTES_PER_CALL);
    let mut buf = vec![0u8; max_bytes];
    let result = match timeout {
        Some(d) => tokio::time::timeout(d, stream.read(&mut buf)).await,
        None => Ok(stream.read(&mut buf).await),
    };
    match result {
        Ok(Ok(0)) => Ok(Vec::new()),
        Ok(Ok(n)) => {
            buf.truncate(n);
            Ok(buf)
        },
        Ok(Err(e)) if is_peer_disconnect(&e) => Ok(Vec::new()),
        Ok(Err(e)) => Err(format!("read error: {e}")),
        Err(_) => Err("read would block".to_string()),
    }
}

/// Write `data` to `stream` without framing. Returns bytes-written.
pub(super) async fn write_bytes_inner<S>(
    stream: &mut S,
    data: &[u8],
    timeout: Option<std::time::Duration>,
) -> Result<u32, String>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let fut = stream.write(data);
    let n = match timeout {
        Some(d) => match tokio::time::timeout(d, fut).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) if is_peer_disconnect(&e) => return Err(format!("write disconnect: {e}")),
            Ok(Err(e)) => return Err(format!("write error: {e}")),
            Err(_) => return Err("write would block".to_string()),
        },
        None => fut.await.map_err(|e| format!("write error: {e}"))?,
    };
    Ok(u32::try_from(n).unwrap_or(u32::MAX))
}

/// Wait for the manifest decision while the caller retains its operation guard.
pub(super) fn authorize_outbound_tcp(
    state: &super::HostState,
    host: &str,
    port: u16,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<(), super::ErrorCode> {
    use super::{ErrorCode, HostAuditEvent, record_net_denied, util};

    let Some(gate) = state.security.as_ref() else {
        return Ok(());
    };
    let check = util::bounded_block_on_cancellable(
        &state.runtime_handle,
        &state.blocking_semaphore,
        cancel,
        gate.check_net_connect(state.capsule_id.as_str(), host, port),
    );
    let (reason, error) = match check {
        Some(Ok(())) => return Ok(()),
        Some(Err(reason)) => (std::borrow::Cow::Owned(reason), ErrorCode::CapabilityDenied),
        None => (
            std::borrow::Cow::Borrowed("cancelled while waiting for manifest authorization"),
            ErrorCode::Closed,
        ),
    };
    record_net_denied(state, HostAuditEvent::NetConnect { host, port }, &reason);
    Err(error)
}

#[cfg(test)]
mod tests {
    //! Regression tests for the PR #752 net-stream fixes:
    //!
    //! - `is_peer_disconnect` must cover every error kind the kernel
    //!   treats as a graceful close, otherwise `write` surfaces
    //!   `Unknown(...)` to the guest instead of `ConnectionReset`.
    //! - `write_frame` propagates `BrokenPipe` (the fix replaces a
    //!   silent `Ok(())` swallow in `tcp_stream::write`).
    //! - `read_frame` returns `Closed` on a half-closed peer.
    use super::*;
    use std::io;

    #[test]
    fn peer_disconnect_recognises_all_close_kinds() {
        for kind in [
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::UnexpectedEof,
        ] {
            let e = io::Error::new(kind, "test");
            assert!(is_peer_disconnect(&e), "{kind:?} should be peer-disconnect");
        }
    }

    #[test]
    fn peer_disconnect_rejects_unrelated_kinds() {
        for kind in [
            io::ErrorKind::TimedOut,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::InvalidInput,
            io::ErrorKind::Other,
        ] {
            let e = io::Error::new(kind, "test");
            assert!(
                !is_peer_disconnect(&e),
                "{kind:?} must NOT be classified as peer-disconnect"
            );
        }
    }

    #[tokio::test]
    async fn write_frame_returns_brokenpipe_when_peer_closes() {
        // tokio::io::duplex pair: closing the read half causes the
        // write half's next write to fail with BrokenPipe. This is
        // the exact failure mode `tcp_stream::write` now surfaces as
        // `ConnectionReset` instead of silently swallowing.
        let (mut tx, rx) = tokio::io::duplex(64);
        drop(rx);
        let err = write_frame(&mut tx, &[1u8; 16])
            .await
            .expect_err("write to closed peer must error");
        assert!(
            is_peer_disconnect(&err),
            "expected peer-disconnect kind, got {:?}",
            err.kind()
        );
    }

    #[tokio::test]
    async fn read_frame_returns_closed_on_half_close() {
        // Peer drops without sending — read_exact gets UnexpectedEof
        // and `read_frame` converts it to `NetReadStatus::Closed`.
        let (tx, mut rx) = tokio::io::duplex(64);
        drop(tx);
        let status = read_frame(&mut rx).await.expect("classified, not error");
        assert!(matches!(status, NetReadStatus::Closed));
    }
}
