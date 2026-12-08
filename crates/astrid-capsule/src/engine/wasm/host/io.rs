//! `astrid:io@1.0.0` — Astrid-owned readiness multiplexing.
//!
//! Astrid wraps wasmtime-wasi-io's asynchronous pollable future with the
//! calling invocation's cancellation token and audit record. The resource
//! remains a [`wasmtime_wasi::p2::DynPollable`], but a pending wait must end
//! when its invocation is retired.
//!
//! Forward-compatibility: when Astrid ships as a hermit-rs unikernel,
//! the wasmtime-wasi-io future type is replaced with a hermit-native
//! wait primitive. The WIT contract stays the same; capsules never see
//! the underlying mechanism.

use std::time::Instant;

use wasmtime::Result as WResult;
use wasmtime::component::Resource;
use wasmtime_wasi::p2::bindings::io::poll as wasi_async_poll;
use wasmtime_wasi::p2::bindings::sync::io::poll as wasi_poll;

use crate::engine::wasm::bindings::astrid::io::poll::{self as astrid_poll, ErrorCode, Pollable};
use crate::engine::wasm::host::util;
use crate::engine::wasm::host_state::HostState;

/// Hard cap on the number of pollables in a single `poll` call.
///
/// Matches the WIT contract (`astrid:io/poll@1.0.0`). The cap is sized
/// so a capsule at its full IPC subscription quota (128) plus its TCP /
/// UDP / HTTP / process stream pollables can wait on them all in one
/// call. Defense-in-depth on top of the per-principal profile quota —
/// the profile dial may lower the effective cap for less-trusted
/// capsules but never raise it above this hard ceiling.
const MAX_POLL_LIST: usize = 256;

/// Guest error when the published device session is retired during a wait.
const CALLER_DEVICE_NOT_CURRENT: &str = "caller device is not current";

fn publish_poll_caller(state: &HostState) -> PollDeviceHold {
    // The caller already holds its blocking permit. Take the session only
    // after that queue, and before the pollable future runs. `Pollable::ready`
    // cannot see `HostState`. A listener drops the session when retirement
    // wins, or before a cancel park. Any other poll drops it the same way,
    // and again when this call returns. `Ok(None)` stays admitted.
    let device = state.begin_device_operation();
    let stamp = std::sync::Arc::clone(&state.poll_caller);
    crate::engine::wasm::host_state::PollCallerStamp::publish(
        &stamp,
        state.effective_principal(),
        state.runtime_generation,
        device,
    );
    PollDeviceHold { stamp }
}

/// Releases the device session when the poll call that published it returns.
#[must_use = "dropping the hold releases the device session before the pollable runs"]
struct PollDeviceHold {
    stamp: std::sync::Arc<std::sync::Mutex<crate::engine::wasm::host_state::PollCallerStamp>>,
}

impl Drop for PollDeviceHold {
    fn drop(&mut self) {
        crate::engine::wasm::host_state::PollCallerStamp::release_device(&self.stamp);
    }
}

/// Map a wasmtime error from the underlying wasmtime-wasi-io machinery
/// into our typed `astrid:io/poll` error.
fn map_inner_err(err: wasmtime::Error) -> ErrorCode {
    ErrorCode::Unknown(err.to_string())
}

impl astrid_poll::Host for HostState {
    fn poll(&mut self, pollables: Vec<Resource<Pollable>>) -> Result<Vec<u32>, ErrorCode> {
        if pollables.is_empty() {
            return Err(ErrorCode::InvalidInput);
        }
        if pollables.len() > MAX_POLL_LIST {
            return Err(ErrorCode::TooLarge);
        }

        let capsule_id = self.capsule_id.as_str().to_owned();
        let principal = self.effective_principal();
        let count = pollables.len();
        let started = Instant::now();

        // Resume on a run-loop store deletes the tombstone without passing
        // through `ipc::recv`; rearm before this check so the next poll is
        // not stuck on the cancelled clone.
        self.rearm_resumed_invocation_token();
        // The guest fiber resumes on a Tokio worker that has already
        // entered the runtime. `wasmtime_wasi::runtime::in_tokio` calls
        // `Handle::enter` and `Handle::block_on` there and panics. Drive
        // the async poll on the host bridge instead: it leaves the runtime
        // with `block_in_place`. `None` means cancellation won, including
        // when readiness is observed in the same wake.
        //
        // Take the permit before publishing the device session. A worker
        // queued for the semaphore must not be the session `retire` waits
        // on. Already cancelled returns without a session.
        let runtime_handle = self.runtime_handle.clone();
        let blocking_semaphore = std::sync::Arc::clone(&self.blocking_semaphore);
        let cancel = self.effective_cancel_token();
        crate::engine::wasm::host_state::PollCallerStamp::note_permit_wait(&self.poll_caller);
        let Some(permit) =
            util::blocking_permit_cancellable(&runtime_handle, &blocking_semaphore, &cancel)
        else {
            return Err(ErrorCode::Cancelled);
        };
        let _hold = publish_poll_caller(self);
        let stamp = std::sync::Arc::clone(&self.poll_caller);
        let table = &mut self.resource_table;
        let result = match util::block_on_cancellable_with_permit(
            &runtime_handle,
            &permit,
            &cancel,
            wait_until_ready_or_retired(stamp, wasi_async_poll::Host::poll(table, pollables)),
        ) {
            None => Err(ErrorCode::Cancelled),
            Some(inner) => inner,
        };

        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        match &result {
            Ok(ready) => tracing::debug!(
                target: "astrid.audit.io",
                %capsule_id,
                %principal,
                fn = "astrid:io/poll.poll",
                pollable_count = count,
                ready_count = ready.len(),
                elapsed_ms,
                "audit",
            ),
            Err(e) => tracing::debug!(
                target: "astrid.audit.io",
                %capsule_id,
                %principal,
                fn = "astrid:io/poll.poll",
                pollable_count = count,
                error = ?e,
                elapsed_ms,
                "audit",
            ),
        }

        device_retirement_denial(self, result)
    }
}

/// End a parked poll when the published device retires.
///
/// Retirement is biased over readiness. A caller with no device watches a
/// future that never fires, so this does not change that wait. The session
/// itself stays in the stamp until [`PollCallerStamp::retire_live`] or the
/// call's [`PollDeviceHold`] drops it.
async fn wait_until_ready_or_retired<T>(
    stamp: std::sync::Arc<std::sync::Mutex<crate::engine::wasm::host_state::PollCallerStamp>>,
    wait: impl std::future::Future<Output = Result<T, wasmtime::Error>>,
) -> Result<T, ErrorCode> {
    let retirement = crate::engine::wasm::host_state::PollCallerStamp::watch_retirement(&stamp);
    tokio::select! {
        biased;
        () = retirement => {
            crate::engine::wasm::host_state::PollCallerStamp::retire_live(&stamp);
            Err(ErrorCode::Unknown(CALLER_DEVICE_NOT_CURRENT.to_string()))
        }
        result = wait => result.map_err(map_inner_err),
    }
}

/// Record one listener denial per readiness this poll entered, when retirement ended it.
///
/// Returns whether the published session was dropped because retirement won.
/// A poll that never noted a listener records nothing. Each note is emitted
/// once, and the endpoint stays with the peer that listener discarded.
fn ended_listener_retirement(state: &HostState) -> bool {
    let ended =
        crate::engine::wasm::host_state::PollCallerStamp::ended_by_retirement(&state.poll_caller);
    let notes =
        crate::engine::wasm::host_state::PollCallerStamp::take_listener_notes(&state.poll_caller);
    if ended {
        for (endpoint, discarded) in notes {
            super::net::record_listener_readiness_denial(state, &endpoint, discarded.as_deref());
        }
    }
    ended
}

/// A listener readiness that retirement completed is not a ready index.
///
/// The outer select can return the retirement error before the listener
/// future records anything, and the listener future can complete `Ok` after
/// it has already dropped the session. Either result records one denial per
/// listener this poll entered, and only when it entered one.
fn device_retirement_denial<T>(
    state: &HostState,
    result: Result<T, ErrorCode>,
) -> Result<T, ErrorCode> {
    if ended_listener_retirement(state) && result.is_ok() {
        return Err(ErrorCode::Unknown(CALLER_DEVICE_NOT_CURRENT.to_string()));
    }
    result
}

impl astrid_poll::HostPollable for HostState {
    fn ready(&mut self, self_: Resource<Pollable>) -> bool {
        // The sync shim calls `in_tokio`, which panics on this entered
        // worker. The future is `poll_immediate`, so production does not
        // wait on I/O. The permit is taken before the session is published.
        // A listener readiness that this poll already saw retirement stop is
        // not ready, and it records one denial. The test pause sits between
        // that publish and the poll; production leaves it disarmed.
        let runtime_handle = self.runtime_handle.clone();
        let blocking_semaphore = std::sync::Arc::clone(&self.blocking_semaphore);
        crate::engine::wasm::host_state::PollCallerStamp::note_permit_wait(&self.poll_caller);
        let permit = util::blocking_permit(&runtime_handle, &blocking_semaphore);
        // The readiness future reads this stamp, so publish before it runs.
        let _hold = publish_poll_caller(self);
        let stamp = std::sync::Arc::clone(&self.poll_caller);
        let ready = util::block_on_with_permit(&runtime_handle, &permit, async {
            crate::engine::wasm::host_state::PollCallerStamp::pause_ready_gate(&stamp).await;
            wasi_async_poll::HostPollable::ready(&mut self.resource_table, self_).await
        })
        .unwrap_or(false);
        if ended_listener_retirement(self) {
            return false;
        }
        ready
    }

    fn block(&mut self, self_: Resource<Pollable>) -> Result<(), ErrorCode> {
        let capsule_id = self.capsule_id.as_str().to_owned();
        let principal = self.effective_principal();
        let started = Instant::now();

        // Same rearm as `poll`: a resumed run-loop principal must be able to
        // block again without a fresh `ipc::recv`.
        self.rearm_resumed_invocation_token();
        // Same entered-runtime constraint as `poll`: retirement has to
        // win while this worker is inside the runtime, which `in_tokio`
        // cannot do. The permit is taken first, as in `poll`, so the queue
        // does not hold a device session. Already cancelled returns without one.
        let runtime_handle = self.runtime_handle.clone();
        let blocking_semaphore = std::sync::Arc::clone(&self.blocking_semaphore);
        let cancel = self.effective_cancel_token();
        crate::engine::wasm::host_state::PollCallerStamp::note_permit_wait(&self.poll_caller);
        let Some(permit) =
            util::blocking_permit_cancellable(&runtime_handle, &blocking_semaphore, &cancel)
        else {
            return Err(ErrorCode::Cancelled);
        };
        let _hold = publish_poll_caller(self);
        let stamp = std::sync::Arc::clone(&self.poll_caller);
        let table = &mut self.resource_table;
        let result = match util::block_on_cancellable_with_permit(
            &runtime_handle,
            &permit,
            &cancel,
            wait_until_ready_or_retired(stamp, wasi_async_poll::HostPollable::block(table, self_)),
        ) {
            None => Err(ErrorCode::Cancelled),
            Some(inner) => inner,
        };

        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        match &result {
            Ok(()) => tracing::debug!(
                target: "astrid.audit.io",
                %capsule_id,
                %principal,
                fn = "astrid:io/poll/pollable.block",
                elapsed_ms,
                "audit",
            ),
            Err(e) => tracing::debug!(
                target: "astrid.audit.io",
                %capsule_id,
                %principal,
                fn = "astrid:io/poll/pollable.block",
                error = ?e,
                elapsed_ms,
                "audit",
            ),
        }

        device_retirement_denial(self, result)
    }

    fn drop(&mut self, rep: Resource<Pollable>) -> WResult<()> {
        wasi_poll::HostPollable::drop(&mut self.resource_table, rep)
    }
}

// ────────────────────────────────────────────────────────────────────────
// astrid:io/error — downcastable error resource
// ────────────────────────────────────────────────────────────────────────

mod astrid_error_impl {
    use super::*;
    use crate::engine::wasm::bindings::astrid::io::error::{self as astrid_error, Error};
    use wasmtime_wasi::p2::IoError;

    impl astrid_error::Host for HostState {}

    impl astrid_error::HostError for HostState {
        fn to_debug_string(&mut self, self_: Resource<Error>) -> String {
            // Re-tag the resource handle so wasi-io's `to-debug-string`
            // impl on `IoError` operates on the same underlying error.
            let rep = self_.rep();
            self.resource_table
                .get::<IoError>(&Resource::new_borrow(rep))
                .map(|e| format!("{e:?}"))
                .unwrap_or_else(|_| "error resource not found".to_string())
        }

        fn drop(&mut self, rep: Resource<Error>) -> WResult<()> {
            let _ = self
                .resource_table
                .delete::<IoError>(Resource::new_own(rep.rep()));
            Ok(())
        }
    }
}

// ────────────────────────────────────────────────────────────────────────
// astrid:io/streams — input-stream / output-stream
//
// Delegates the underlying byte movement to wasmtime-wasi-sync (whose
// stream impls operate on the same DynInputStream / DynOutputStream
// types we store via the bindgen `with:` map). What this layer adds is
// the Astrid envelope:
//
//   - cancel-token check on the blocking-* paths so capsule unload
//     wins over a stuck read/write,
//   - per-call audit emission under target = "astrid.audit.io" with
//     capsule + principal + bytes + elapsed,
//   - structural conversion from wasi's StreamError variant to our
//     own (both carry `Resource<wasmtime_wasi::p2::IoError>` in the
//     `last-operation-failed` arm — same underlying storage type via
//     the bindgen `with:` substitution).
//
// On the hermit-rs unikernel target, the inner wasi-sync calls swap
// for native unikernel I/O; the audit/cancel/conversion envelope is
// unchanged.
// ────────────────────────────────────────────────────────────────────────

mod astrid_streams_impl {
    use super::*;
    use crate::engine::wasm::bindings::astrid::io::poll::Pollable;
    use crate::engine::wasm::bindings::astrid::io::streams::{
        self as astrid_streams, HostInputStream, HostOutputStream, InputStream, OutputStream,
    };
    use wasmtime::component::Resource;
    use wasmtime_wasi::p2::StreamError as RtStreamError;
    use wasmtime_wasi::p2::bindings::sync::io::streams as wasi_streams;

    /// `trappable_error_type` in `bindings.rs` rewrites every fallible
    /// stream method's return type to `Result<T, RtStreamError>` (the
    /// wasmtime-wasi-io runtime enum: Closed / LastOperationFailed /
    /// Trap). The bindgen-generated `convert_stream_error` lowers that
    /// back to the on-wire `astrid:io/streams.stream-error` variant for
    /// the guest.
    type StreamResult<T> = Result<T, RtStreamError>;

    /// Reject the call up front if the capsule is unloading.
    ///
    /// Both blocking and non-blocking stream methods run through this
    /// guard, even though `read` / `write` / `check-write` / `flush`
    /// / `skip` / `write-zeroes` are documented as non-blocking in
    /// the WIT. The deviation is deliberate: a cancelled capsule
    /// should observe its streams as closed (one consistent failure
    /// mode), not continue to read/write for one more poll before
    /// noticing on the next call. Capsules already handle `closed`
    /// as the canonical end-of-stream signal, so unloading surfaces
    /// through the same code path.
    ///
    /// Streams don't have a typed `cancelled` variant on the wire —
    /// `Closed` carries the "no more bytes will be produced /
    /// accepted" semantic that matches.
    fn cancel_guard(state: &HostState) -> Result<(), RtStreamError> {
        if state.effective_cancel_token().is_cancelled() {
            Err(RtStreamError::Closed)
        } else {
            Ok(())
        }
    }

    fn audit_io<T, E: std::fmt::Debug>(
        state: &HostState,
        op: &'static str,
        bytes: u64,
        elapsed_ms: u64,
        result: &Result<T, E>,
    ) {
        let capsule_id = state.capsule_id.as_str();
        let principal = state.effective_principal();
        match result {
            Ok(_) => tracing::debug!(
                target: "astrid.audit.io",
                %capsule_id,
                %principal,
                fn = op,
                bytes,
                elapsed_ms,
                "audit",
            ),
            Err(e) => tracing::debug!(
                target: "astrid.audit.io",
                %capsule_id,
                %principal,
                fn = op,
                bytes,
                elapsed_ms,
                error = ?e,
                "audit",
            ),
        }
    }

    impl astrid_streams::Host for HostState {
        fn convert_stream_error(
            &mut self,
            err: RtStreamError,
        ) -> WResult<astrid_streams::StreamError> {
            // Delegate to wasi-sync's conversion — the bindgen-generated
            // wire variant for astrid:io/streams is structurally
            // identical to wasi:io/streams (Closed /
            // LastOperationFailed(Resource<Error>)) and the Error
            // resource is the same underlying type via the `with:` map,
            // so we re-tag the resource handle by rep.
            use wasmtime_wasi::p2::bindings::sync::io::streams::Host as WasiHost;
            let wasi_variant = WasiHost::convert_stream_error(&mut self.resource_table, err)?;
            Ok(match wasi_variant {
                wasi_streams::StreamError::Closed => astrid_streams::StreamError::Closed,
                wasi_streams::StreamError::LastOperationFailed(e) => {
                    astrid_streams::StreamError::LastOperationFailed(Resource::new_own(e.rep()))
                },
            })
        }
    }

    impl HostInputStream for HostState {
        fn read(&mut self, self_: Resource<InputStream>, len: u64) -> StreamResult<Vec<u8>> {
            cancel_guard(self)?;
            let started = Instant::now();
            let stream = Resource::new_borrow(self_.rep());
            let result = wasi_streams::HostInputStream::read(&mut self.resource_table, stream, len);
            let bytes = result.as_ref().map(|v| v.len() as u64).unwrap_or(0);
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            audit_io(
                self,
                "astrid:io/streams/input-stream.read",
                bytes,
                elapsed_ms,
                &result,
            );
            result
        }

        fn blocking_read(
            &mut self,
            self_: Resource<InputStream>,
            len: u64,
        ) -> StreamResult<Vec<u8>> {
            cancel_guard(self)?;
            let started = Instant::now();
            let stream = Resource::new_borrow(self_.rep());
            let result =
                wasi_streams::HostInputStream::blocking_read(&mut self.resource_table, stream, len);
            let bytes = result.as_ref().map(|v| v.len() as u64).unwrap_or(0);
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            audit_io(
                self,
                "astrid:io/streams/input-stream.blocking-read",
                bytes,
                elapsed_ms,
                &result,
            );
            result
        }

        fn skip(&mut self, self_: Resource<InputStream>, len: u64) -> StreamResult<u64> {
            cancel_guard(self)?;
            let stream = Resource::new_borrow(self_.rep());
            wasi_streams::HostInputStream::skip(&mut self.resource_table, stream, len)
        }

        fn blocking_skip(&mut self, self_: Resource<InputStream>, len: u64) -> StreamResult<u64> {
            cancel_guard(self)?;
            let stream = Resource::new_borrow(self_.rep());
            wasi_streams::HostInputStream::blocking_skip(&mut self.resource_table, stream, len)
        }

        fn subscribe(&mut self, self_: Resource<InputStream>) -> WResult<Resource<Pollable>> {
            let stream = Resource::new_borrow(self_.rep());
            let p = wasi_streams::HostInputStream::subscribe(&mut self.resource_table, stream)?;
            Ok(Resource::new_own(p.rep()))
        }

        fn drop(&mut self, rep: Resource<InputStream>) -> WResult<()> {
            wasi_streams::HostInputStream::drop(
                &mut self.resource_table,
                Resource::new_own(rep.rep()),
            )
        }
    }

    /// Copy one chunk from `src` to `dst`.
    ///
    /// Cancellation is observed while no bytes have left the source: waiting
    /// for an I/O permit, for the destination permit, or for the source read.
    /// The read arm is polled first, so a read that completes in the same poll
    /// as cancellation is kept.
    ///
    /// That destination permit authorizes one synchronous `write`
    /// of at most that many bytes. The write runs before the next await. The
    /// engine retires a call by dropping this future, and an await between the
    /// read and the write would discard the chunk. `flush` does not block.
    /// `Closed` from flush, or from the flush-completion wait, is success, as
    /// in Wasmtime's `blocking_write_and_flush`. Cancellation during that wait
    /// returns the transferred count instead of parking on backpressure.
    async fn blocking_splice_preserving_input(
        state: &mut HostState,
        dst_rep: u32,
        src_rep: u32,
        len: u64,
    ) -> StreamResult<u64> {
        use wasmtime_wasi::p2::{DynInputStream, DynOutputStream};

        let transferred = |copied: usize| {
            u64::try_from(copied)
                .map_err(|_| RtStreamError::trap("transferred byte count does not fit in u64"))
        };
        let cancel = state.effective_cancel_token();
        if cancel.is_cancelled() {
            return Err(RtStreamError::Closed);
        }
        let semaphore = std::sync::Arc::clone(&state.io_semaphore);
        let _permit = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(RtStreamError::Closed),
            permit = semaphore.acquire() => {
                permit.expect("host semaphore closed: capsule HostState was dropped")
            }
        };

        let requested = usize::try_from(len).unwrap_or(usize::MAX);
        let writable = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(RtStreamError::Closed),
            ready = async {
                let output = state
                    .resource_table
                    .get_mut::<DynOutputStream>(&Resource::new_borrow(dst_rep))
                    .map_err(RtStreamError::from)?;
                output.write_ready().await
            } => ready?,
        };
        let requested = requested.min(writable);
        if requested == 0 {
            return Ok(0);
        }

        let contents = tokio::select! {
            biased;
            read = async {
                let input = state
                    .resource_table
                    .get_mut::<DynInputStream>(&Resource::new_borrow(src_rep))
                    .map_err(RtStreamError::from)?;
                input.blocking_read(requested).await
            } => read?,
            () = cancel.cancelled() => return Err(RtStreamError::Closed),
        };
        let copied = contents.len();
        if copied == 0 {
            return Ok(0);
        }

        // No await in this block. `writable` is the permit `write_ready`
        // already returned, and `copied` is at most that permit.
        {
            let output = state
                .resource_table
                .get_mut::<DynOutputStream>(&Resource::new_borrow(dst_rep))
                .map_err(RtStreamError::from)?;
            output.write(contents)?;
            match output.flush() {
                Ok(()) => {},
                Err(RtStreamError::Closed) => return transferred(copied),
                Err(error) => return Err(error),
            }
        }

        tokio::select! {
            biased;
            () = cancel.cancelled() => return transferred(copied),
            ready = async {
                let output = state
                    .resource_table
                    .get_mut::<DynOutputStream>(&Resource::new_borrow(dst_rep))
                    .map_err(RtStreamError::from)?;
                output.write_ready().await
            } => match ready {
                Ok(_) | Err(RtStreamError::Closed) => {}
                Err(error) => return Err(error),
            },
        }
        transferred(copied)
    }

    impl HostOutputStream for HostState {
        fn check_write(&mut self, self_: Resource<OutputStream>) -> StreamResult<u64> {
            cancel_guard(self)?;
            let stream = Resource::new_borrow(self_.rep());
            wasi_streams::HostOutputStream::check_write(&mut self.resource_table, stream)
        }

        fn write(&mut self, self_: Resource<OutputStream>, contents: Vec<u8>) -> StreamResult<()> {
            cancel_guard(self)?;
            let started = Instant::now();
            let bytes = contents.len() as u64;
            let stream = Resource::new_borrow(self_.rep());
            let result =
                wasi_streams::HostOutputStream::write(&mut self.resource_table, stream, contents);
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            audit_io(
                self,
                "astrid:io/streams/output-stream.write",
                bytes,
                elapsed_ms,
                &result,
            );
            result
        }

        fn blocking_write_and_flush(
            &mut self,
            self_: Resource<OutputStream>,
            contents: Vec<u8>,
        ) -> StreamResult<()> {
            cancel_guard(self)?;
            let started = Instant::now();
            let bytes = contents.len() as u64;
            let stream = Resource::new_borrow(self_.rep());
            let result = wasi_streams::HostOutputStream::blocking_write_and_flush(
                &mut self.resource_table,
                stream,
                contents,
            );
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            audit_io(
                self,
                "astrid:io/streams/output-stream.blocking-write-and-flush",
                bytes,
                elapsed_ms,
                &result,
            );
            result
        }

        fn flush(&mut self, self_: Resource<OutputStream>) -> StreamResult<()> {
            cancel_guard(self)?;
            let stream = Resource::new_borrow(self_.rep());
            wasi_streams::HostOutputStream::flush(&mut self.resource_table, stream)
        }

        fn blocking_flush(&mut self, self_: Resource<OutputStream>) -> StreamResult<()> {
            cancel_guard(self)?;
            let stream = Resource::new_borrow(self_.rep());
            wasi_streams::HostOutputStream::blocking_flush(&mut self.resource_table, stream)
        }

        fn subscribe(&mut self, self_: Resource<OutputStream>) -> WResult<Resource<Pollable>> {
            let stream = Resource::new_borrow(self_.rep());
            let p = wasi_streams::HostOutputStream::subscribe(&mut self.resource_table, stream)?;
            Ok(Resource::new_own(p.rep()))
        }

        fn write_zeroes(&mut self, self_: Resource<OutputStream>, len: u64) -> StreamResult<()> {
            cancel_guard(self)?;
            let stream = Resource::new_borrow(self_.rep());
            wasi_streams::HostOutputStream::write_zeroes(&mut self.resource_table, stream, len)
        }

        fn blocking_write_zeroes_and_flush(
            &mut self,
            self_: Resource<OutputStream>,
            len: u64,
        ) -> StreamResult<()> {
            cancel_guard(self)?;
            let stream = Resource::new_borrow(self_.rep());
            wasi_streams::HostOutputStream::blocking_write_zeroes_and_flush(
                &mut self.resource_table,
                stream,
                len,
            )
        }

        fn splice(
            &mut self,
            self_: Resource<OutputStream>,
            src: Resource<InputStream>,
            len: u64,
        ) -> StreamResult<u64> {
            cancel_guard(self)?;
            let started = Instant::now();
            let dst = Resource::new_borrow(self_.rep());
            let src_borrow = Resource::new_borrow(src.rep());
            let result = wasi_streams::HostOutputStream::splice(
                &mut self.resource_table,
                dst,
                src_borrow,
                len,
            );
            let bytes = result.as_ref().copied().unwrap_or(0);
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            audit_io(
                self,
                "astrid:io/streams/output-stream.splice",
                bytes,
                elapsed_ms,
                &result,
            );
            result
        }

        async fn blocking_splice(
            &mut self,
            self_: Resource<OutputStream>,
            src: Resource<InputStream>,
            len: u64,
        ) -> StreamResult<u64> {
            cancel_guard(self)?;
            let started = Instant::now();
            let result = blocking_splice_preserving_input(self, self_.rep(), src.rep(), len).await;
            let bytes = result.as_ref().copied().unwrap_or(0);
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            audit_io(
                self,
                "astrid:io/streams/output-stream.blocking-splice",
                bytes,
                elapsed_ms,
                &result,
            );
            result
        }

        fn drop(&mut self, rep: Resource<OutputStream>) -> WResult<()> {
            wasi_streams::HostOutputStream::drop(
                &mut self.resource_table,
                Resource::new_own(rep.rep()),
            )
        }
    }
}

#[cfg(test)]
mod blocking_splice_tests;
#[cfg(test)]
mod poll_retirement_tests;
