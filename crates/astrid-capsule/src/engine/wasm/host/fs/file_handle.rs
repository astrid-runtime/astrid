//! `HostFileHandle` impl — file-handle resource methods (pread/pwrite,
//! fsync, set-len, stat).
//!
//! STUB SHELL — every method returns `Unknown("port pending")`.
//! Implementation depends on the FileHandle resource lifecycle work
//! (open-mode + per-call positional I/O over the VFS), which is the
//! single biggest fs port-back. Tracked as a dedicated follow-up
//! commit.

use wasmtime::component::Resource;

use crate::engine::wasm::bindings::astrid::fs::host::{
    ErrorCode, FileHandle, FileStat, HostFileHandle,
};
use crate::engine::wasm::host_state::HostState;

impl HostFileHandle for HostState {
    fn read_at(
        &mut self,
        _self_: Resource<FileHandle>,
        _offset: u64,
        _max_bytes: u32,
    ) -> Result<Vec<u8>, ErrorCode> {
        super::unsupported(super::refusal::Unsupported::HandleReadAt)
    }

    fn write_at(
        &mut self,
        _self_: Resource<FileHandle>,
        _offset: u64,
        _data: Vec<u8>,
    ) -> Result<u32, ErrorCode> {
        super::unsupported(super::refusal::Unsupported::HandleWriteAt)
    }

    fn sync_data(&mut self, _self_: Resource<FileHandle>) -> Result<(), ErrorCode> {
        super::unsupported(super::refusal::Unsupported::HandleSyncData)
    }

    fn sync_all(&mut self, _self_: Resource<FileHandle>) -> Result<(), ErrorCode> {
        super::unsupported(super::refusal::Unsupported::HandleSyncAll)
    }

    fn stat(&mut self, _self_: Resource<FileHandle>) -> Result<FileStat, ErrorCode> {
        super::unsupported(super::refusal::Unsupported::HandleStat)
    }

    fn set_len(&mut self, _self_: Resource<FileHandle>, _size: u64) -> Result<(), ErrorCode> {
        super::unsupported(super::refusal::Unsupported::HandleSetLen)
    }

    fn drop(&mut self, rep: Resource<FileHandle>) -> wasmtime::Result<()> {
        super::refusal::dispose_stub(rep);
        Ok(())
    }
}
