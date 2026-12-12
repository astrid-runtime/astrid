//! Sentinel `Pollable` / `InputStream` / `OutputStream` impls used as
//! placeholders by the resource methods whose full implementation is
//! still pending (the stream-half adapter + per-resource pollable
//! wiring planned in dedicated follow-up commits).
//!
//! These are not panics: the host pushes a real but inert resource
//! into the wasmtime table and returns the corresponding handle to
//! the guest. Calls behave predictably:
//!
//! - `AlwaysReadyPollable.ready()` resolves immediately. A guest's
//!   `poll`/`block` returns at once; the guest is expected to then
//!   call the underlying resource's `read` / `recv` / etc., which is
//!   either real (preferred) or a clean typed error.
//! - `ClosedInputStream.read()` returns `StreamError::Closed`. The
//!   guest sees EOF / closed-stream behaviour as if the source was
//!   already exhausted.
//! - `ClosedOutputStream.{check_write, write, ...}` return
//!   `StreamError::Closed`. The guest cannot write through these
//!   stub halves until the real adapter lands.
//!
//! Pairing always-ready pollables with closed-on-access streams is
//! the standard wasi pattern for "the source is finished" — capsules
//! that handle EOF cleanly behave correctly without any special
//! code path for our stub state.

use super::net::{closed_stream, publish_inert_stream};
use async_trait::async_trait;
use wasmtime::component::Resource;
use wasmtime_wasi::p2::{
    DynInputStream, DynOutputStream, DynPollable, InputStream, OutputStream, Pollable, StreamError,
};

/// Local alias for `wasmtime-wasi-io`'s `StreamResult` so this file
/// doesn't pull a direct dependency on the lower-level crate.
type StreamResult<T> = std::result::Result<T, StreamError>;

use bytes::Bytes;

/// A pollable that resolves immediately. Used by `subscribe-*` methods
/// whose dedicated pollable adapter has not landed yet.
struct AlwaysReadyPollable;

#[async_trait]
impl Pollable for AlwaysReadyPollable {
    async fn ready(&mut self) {
        // Resolves immediately.
    }
}

/// Allocate an always-ready pollable in `table` and return the
/// resource handle the guest sees.
pub(super) fn always_ready_pollable(
    table: &mut wasmtime::component::ResourceTable,
) -> wasmtime::Result<Resource<DynPollable>> {
    super::net::register_pollable(table, AlwaysReadyPollable)
}

/// An input-stream sentinel that reports EOF on every read.
struct ClosedInputStream;

#[async_trait]
impl Pollable for ClosedInputStream {
    async fn ready(&mut self) {
        // Always ready: read will return Closed promptly.
    }
}

impl InputStream for ClosedInputStream {
    fn read(&mut self, _size: usize) -> StreamResult<Bytes> {
        closed_stream(StreamError::Closed)
    }
}

/// Allocate a closed-on-read input-stream sentinel and return the
/// resource handle the guest sees.
pub(super) fn closed_input_stream(
    table: &mut wasmtime::component::ResourceTable,
) -> wasmtime::Result<Resource<wasmtime_wasi::p2::bindings::sync::io::streams::InputStream>> {
    let boxed: DynInputStream = Box::new(ClosedInputStream);
    publish_inert_stream(boxed, |stream| table.push(stream)).map_err(Into::into)
}

/// An output-stream sentinel that reports Closed on every operation.
struct ClosedOutputStream;

#[async_trait]
impl Pollable for ClosedOutputStream {
    async fn ready(&mut self) {
        // Always ready: write will return Closed promptly.
    }
}

#[async_trait]
impl OutputStream for ClosedOutputStream {
    fn write(&mut self, _bytes: Bytes) -> StreamResult<()> {
        closed_stream(StreamError::Closed)
    }

    fn flush(&mut self) -> StreamResult<()> {
        closed_stream(StreamError::Closed)
    }

    fn check_write(&mut self) -> StreamResult<usize> {
        closed_stream(StreamError::Closed)
    }
}

/// Allocate a closed-on-write output-stream sentinel.
pub(super) fn closed_output_stream(
    table: &mut wasmtime::component::ResourceTable,
) -> wasmtime::Result<Resource<wasmtime_wasi::p2::bindings::sync::io::streams::OutputStream>> {
    let boxed: DynOutputStream = Box::new(ClosedOutputStream);
    publish_inert_stream(boxed, |stream| table.push(stream)).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::{always_ready_pollable, closed_input_stream, closed_output_stream};
    use wasmtime::component::ResourceTable;

    fn assert_table_full(error: &wasmtime::Error) {
        assert!(
            matches!(
                error.downcast_ref::<wasmtime::component::ResourceTableError>(),
                Some(wasmtime::component::ResourceTableError::Full)
            ),
            "expected resource-table capacity error, got {error}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn placeholder_readiness_releases_its_parent_without_using_the_source() {
        use crate::engine::wasm::bindings::astrid::io::poll::HostPollable;
        use crate::engine::wasm::bindings::astrid::ipc::host::{HostSubscription, Subscription};
        use crate::engine::wasm::bindings::astrid::net::host::{
            HostTcpStream, HostUnixListener, TcpStream, UnixListener,
        };
        use crate::engine::wasm::bindings::astrid::process1_1_0::host::{
            HostProcessHandle, ProcessHandle,
        };
        use crate::engine::wasm::test_fixtures::minimal_host_state;
        use wasmtime::component::Resource;

        let mut state = minimal_host_state(tokio::runtime::Handle::current());
        let unrelated = state.resource_table.push("keep").unwrap();
        let stream = Resource::<TcpStream>::new_borrow(u32::MAX);
        let listener = Resource::<UnixListener>::new_borrow(u32::MAX);
        let subscription = Resource::<Subscription>::new_borrow(u32::MAX);
        let process = || Resource::<ProcessHandle>::new_borrow(u32::MAX);
        let pollables = [
            HostTcpStream::subscribe_readable(&mut state, stream).unwrap(),
            HostUnixListener::subscribe_readiness(&mut state, listener).unwrap(),
            HostSubscription::subscribe_readiness(&mut state, subscription).unwrap(),
            HostProcessHandle::subscribe_exit(&mut state, process()).unwrap(),
            HostProcessHandle::subscribe_logs(&mut state, process()).unwrap(),
        ];

        for pollable in pollables {
            let borrowed = Resource::new_borrow(pollable.rep());
            assert!(HostPollable::ready(&mut state, borrowed));
            HostPollable::drop(&mut state, pollable).unwrap();
        }
        assert_eq!(state.resource_table.delete(unrelated).unwrap(), "keep");
        assert!(state.resource_table.is_empty());
    }

    #[test]
    fn unavailable_capacity_returns_an_allocation_error() {
        let mut table = ResourceTable::new();
        table.set_max_capacity(0);

        assert_table_full(&closed_input_stream(&mut table).unwrap_err());
        assert_table_full(&closed_output_stream(&mut table).unwrap_err());
        assert_table_full(&always_ready_pollable(&mut table).unwrap_err());
    }

    #[test]
    fn failed_subscription_releases_its_parent_slot() {
        let mut table = ResourceTable::new();
        table.set_max_capacity(1);

        assert_table_full(&always_ready_pollable(&mut table).unwrap_err());
        let stream = closed_input_stream(&mut table).unwrap();
        assert!(table.get(&stream).is_ok());
    }
}
