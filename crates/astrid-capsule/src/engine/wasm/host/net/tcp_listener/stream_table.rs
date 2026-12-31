//! Publish an admitted TCP stream in the host resource table.

use std::sync::Arc;

use wasmtime::component::{Resource, ResourceTableError};

use super::super::reservation::StreamTable;
use super::{HostState, TcpStream};
use crate::engine::wasm::host_state::{NetStream, TcpStreamSlot};

impl StreamTable<tokio::net::TcpStream, Resource<TcpStream>, ResourceTableError> for HostState {
    fn claim(&mut self) {
        self.claim_reserved_net_stream();
    }

    fn reserve(&mut self) -> bool {
        self.reserve_net_stream()
    }

    fn publish(
        &mut self,
        stream: tokio::net::TcpStream,
    ) -> Result<Resource<TcpStream>, ResourceTableError> {
        let slot = TcpStreamSlot {
            stream: Arc::new(tokio::sync::Mutex::new(stream)),
            read_timeout: None,
            write_timeout: None,
        };
        let resource = self.resource_table.push(NetStream::Tcp(slot))?;
        Ok(Resource::new_own(resource.rep()))
    }

    fn release(&mut self) {
        self.release_net_stream();
    }
}
