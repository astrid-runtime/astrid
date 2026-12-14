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

mod authority;
pub(in crate::engine::wasm) mod dispatch;
mod disposal;
pub(super) mod release;
mod splice;
mod transfer;

use std::time::Instant;

use wasmtime::Result as WResult;
use wasmtime::component::Resource;
use wasmtime_wasi::p2::bindings::io::poll as wasi_async_poll;
use wasmtime_wasi::p2::bindings::sync::io::poll as wasi_poll;

use crate::engine::wasm::bindings::astrid::io::poll::{self as astrid_poll, ErrorCode, Pollable};
use crate::engine::wasm::host::util;
use crate::engine::wasm::host_state::{HostState, PollCallerStamp};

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
///
/// Not the listener audit sentence, which is "listener caller device is not
/// current". The guest poll error and that audit reason differ on purpose.
const CALLER_DEVICE_NOT_CURRENT: &str = "caller device is not current";

fn publish_poll_caller(state: &HostState) -> PollDeviceHold {
    // The caller already holds its blocking permit. Take the session only
    // after that queue, and before the pollable future runs. `Pollable::ready`
    // cannot see `HostState`. Retirement drops a listener's session when it
    // wins. A refused park keeps that session until this call returns, and
    // every other poll drops it then too. `Ok(None)` stays admitted.
    let device = state.begin_device_operation();
    let stamp = std::sync::Arc::clone(&state.poll_caller);
    PollCallerStamp::publish(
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
    stamp: std::sync::Arc<std::sync::Mutex<PollCallerStamp>>,
}

impl Drop for PollDeviceHold {
    fn drop(&mut self) {
        PollCallerStamp::release_device(&self.stamp);
    }
}

/// Map a wasmtime error from the underlying wasmtime-wasi-io machinery
/// into our typed `astrid:io/poll` error.
fn map_inner_err(err: wasmtime::Error) -> ErrorCode {
    ErrorCode::Unknown(err.to_string())
}

fn resolve_pollables(
    table: &wasmtime::component::ResourceTable,
    requested: &[Resource<Pollable>],
) -> WResult<()> {
    dispatch::resolve_all(table, requested, |table, handle| {
        table.get(handle).map(|_| ())
    })
    .map_err(Into::into)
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
        PollCallerStamp::note_permit_wait(&self.poll_caller);
        let Some(permit) =
            util::blocking_permit_cancellable(&runtime_handle, &blocking_semaphore, &cancel)
        else {
            return Err(ErrorCode::Cancelled);
        };
        let _hold = publish_poll_caller(self);
        let stamp = std::sync::Arc::clone(&self.poll_caller);
        let table = &mut self.resource_table;
        let observed = util::block_on_cancellable_with_permit(
            &runtime_handle,
            &permit,
            &cancel,
            wait_until_ready_or_retired(stamp, async {
                resolve_pollables(table, &pollables)?;
                wasi_async_poll::Host::poll(table, pollables).await
            }),
        );
        let result = dispatch::poll_result(
            observed,
            false,
            || ErrorCode::Cancelled,
            || ErrorCode::Unknown(CALLER_DEVICE_NOT_CURRENT.to_string()),
        );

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

        device_retirement_denial(self, result).and_then(|ready| {
            dispatch::ready_indices(ready, count).ok_or_else(|| {
                ErrorCode::Unknown("invalid native poll readiness indices".to_owned())
            })
        })
    }
}

/// End a parked poll when the published device retires.
///
/// Retirement is biased over readiness. A caller with no device watches a
/// future that never fires, so this does not change that wait. The session
/// itself stays in the stamp until [`PollCallerStamp::retire_live`] or the
/// call's [`PollDeviceHold`] drops it.
async fn wait_until_ready_or_retired<T>(
    stamp: std::sync::Arc<std::sync::Mutex<PollCallerStamp>>,
    wait: impl std::future::Future<Output = Result<T, wasmtime::Error>>,
) -> Result<T, ErrorCode> {
    let retirement = PollCallerStamp::watch_retirement(&stamp);
    tokio::select! {
        biased;
        () = retirement => {
            PollCallerStamp::retire_live(&stamp);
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
    let ended = PollCallerStamp::ended_by_retirement(&state.poll_caller);
    let notes = PollCallerStamp::take_listener_notes(&state.poll_caller);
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
    dispatch::poll_result(
        Some(result),
        ended_listener_retirement(state),
        || ErrorCode::Cancelled,
        || ErrorCode::Unknown(CALLER_DEVICE_NOT_CURRENT.to_string()),
    )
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
        PollCallerStamp::note_permit_wait(&self.poll_caller);
        let permit = util::blocking_permit(&runtime_handle, &blocking_semaphore);
        // The readiness future reads this stamp, so publish before it runs.
        let _hold = publish_poll_caller(self);
        let stamp = std::sync::Arc::clone(&self.poll_caller);
        let observed = util::block_on_with_permit(&runtime_handle, &permit, async {
            PollCallerStamp::pause_ready_gate(&stamp).await;
            resolve_pollables(&self.resource_table, std::slice::from_ref(&self_))?;
            wasi_async_poll::HostPollable::ready(&mut self.resource_table, self_).await
        });
        dispatch::poll_ready(observed, ended_listener_retirement(self))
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
        PollCallerStamp::note_permit_wait(&self.poll_caller);
        let Some(permit) =
            util::blocking_permit_cancellable(&runtime_handle, &blocking_semaphore, &cancel)
        else {
            return Err(ErrorCode::Cancelled);
        };
        let _hold = publish_poll_caller(self);
        let stamp = std::sync::Arc::clone(&self.poll_caller);
        let table = &mut self.resource_table;
        let observed = util::block_on_cancellable_with_permit(
            &runtime_handle,
            &permit,
            &cancel,
            wait_until_ready_or_retired(stamp, async {
                resolve_pollables(table, std::slice::from_ref(&self_))?;
                wasi_async_poll::HostPollable::block(table, self_).await
            }),
        );
        let result = dispatch::poll_result(
            observed,
            false,
            || ErrorCode::Cancelled,
            || ErrorCode::Unknown(CALLER_DEVICE_NOT_CURRENT.to_string()),
        );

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
        release::from_table(&mut self.resource_table, rep, wasi_poll::HostPollable::drop)?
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
            super::release::from_table(&mut self.resource_table, rep, |table, error| {
                table.delete(error).map(drop)
            })??;
            Ok(())
        }
    }
}

// ────────────────────────────────────────────────────────────────────────
// astrid:io/streams — input-stream / output-stream
//
// The table stores WASI dynamic stream types. Immediate operations use the
// synchronous trait. Blocking operations await the asynchronous trait under
// caller admission and bounded I/O capacity. Both paths pass the selected
// handle and arguments through the directory binding before dispatch.
//
// The WIT error translation preserves the shared IoError resource type.

mod astrid_streams_impl {
    use super::*;
    use crate::engine::wasm::bindings::astrid::io::poll::Pollable;
    use crate::engine::wasm::bindings::astrid::io::streams::{
        self as astrid_streams, HostInputStream, HostOutputStream, InputStream, OutputStream,
    };
    use wasmtime::component::Resource;
    use wasmtime_wasi::p2::StreamError as RtStreamError;
    use wasmtime_wasi::p2::bindings::io::streams as async_streams;
    use wasmtime_wasi::p2::bindings::sync::io::streams as wasi_streams;

    /// `trappable_error_type` in `bindings.rs` rewrites every fallible
    /// stream method's return type to `Result<T, RtStreamError>` (the
    /// wasmtime-wasi-io runtime enum: Closed / LastOperationFailed /
    /// Trap). The bindgen-generated `convert_stream_error` lowers that
    /// back to the on-wire `astrid:io/streams.stream-error` variant for
    /// the guest.
    type StreamResult<T> = Result<T, RtStreamError>;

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
            let started = Instant::now();
            let result =
                super::authority::access(self, self_, len, wasi_streams::HostInputStream::read);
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

        async fn blocking_read(
            &mut self,
            self_: Resource<InputStream>,
            len: u64,
        ) -> StreamResult<Vec<u8>> {
            let started = Instant::now();
            let result = super::authority::blocking_access(
                self,
                self_,
                len,
                async_streams::HostInputStream::blocking_read,
            )
            .await;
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
            super::authority::access(self, self_, len, wasi_streams::HostInputStream::skip)
        }

        async fn blocking_skip(
            &mut self,
            self_: Resource<InputStream>,
            len: u64,
        ) -> StreamResult<u64> {
            super::authority::blocking_access(
                self,
                self_,
                len,
                async_streams::HostInputStream::blocking_skip,
            )
            .await
        }

        fn subscribe(&mut self, self_: Resource<InputStream>) -> WResult<Resource<Pollable>> {
            super::authority::subscribe(self, self_)
        }

        async fn drop(&mut self, rep: Resource<InputStream>) -> WResult<()> {
            super::release::from_table(
                &mut self.resource_table,
                rep,
                async_streams::HostInputStream::drop,
            )?
            .await
        }
    }

    impl HostOutputStream for HostState {
        fn check_write(&mut self, self_: Resource<OutputStream>) -> StreamResult<u64> {
            super::authority::access(self, self_, (), |table, stream, ()| {
                wasi_streams::HostOutputStream::check_write(table, stream)
            })
        }

        fn write(&mut self, self_: Resource<OutputStream>, contents: Vec<u8>) -> StreamResult<()> {
            let started = Instant::now();
            let bytes = contents.len() as u64;
            let result = super::authority::access(
                self,
                self_,
                contents,
                wasi_streams::HostOutputStream::write,
            );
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

        async fn blocking_write_and_flush(
            &mut self,
            self_: Resource<OutputStream>,
            contents: Vec<u8>,
        ) -> StreamResult<()> {
            let started = Instant::now();
            let bytes = contents.len() as u64;
            let result = super::authority::blocking_access(
                self,
                self_,
                contents,
                async_streams::HostOutputStream::blocking_write_and_flush,
            )
            .await;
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
            super::authority::access(self, self_, (), |table, stream, ()| {
                wasi_streams::HostOutputStream::flush(table, stream)
            })
        }

        async fn blocking_flush(&mut self, self_: Resource<OutputStream>) -> StreamResult<()> {
            super::authority::blocking_access(self, self_, (), |table, stream, ()| {
                async_streams::HostOutputStream::blocking_flush(table, stream)
            })
            .await
        }

        fn subscribe(&mut self, self_: Resource<OutputStream>) -> WResult<Resource<Pollable>> {
            super::authority::subscribe(self, self_)
        }

        fn write_zeroes(&mut self, self_: Resource<OutputStream>, len: u64) -> StreamResult<()> {
            super::authority::access(
                self,
                self_,
                len,
                wasi_streams::HostOutputStream::write_zeroes,
            )
        }

        async fn blocking_write_zeroes_and_flush(
            &mut self,
            self_: Resource<OutputStream>,
            len: u64,
        ) -> StreamResult<()> {
            super::authority::blocking_access(
                self,
                self_,
                len,
                async_streams::HostOutputStream::blocking_write_zeroes_and_flush,
            )
            .await
        }

        fn splice(
            &mut self,
            self_: Resource<OutputStream>,
            src: Resource<InputStream>,
            len: u64,
        ) -> StreamResult<u64> {
            let started = Instant::now();
            let result = super::transfer::immediate(self, self_, src, len);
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
            let started = Instant::now();
            let result = super::transfer::blocking(self, self_, src, len).await;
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

        async fn drop(&mut self, rep: Resource<OutputStream>) -> WResult<()> {
            super::release::from_table(
                &mut self.resource_table,
                rep,
                async_streams::HostOutputStream::drop,
            )?
            .await
        }
    }
}

#[cfg(test)]
mod blocking_splice_tests;

#[cfg(test)]
mod splice_tests;

#[cfg(test)]
mod access_tests;

#[cfg(test)]
mod disposal_tests;

#[cfg(test)]
mod poll_retirement_tests;
