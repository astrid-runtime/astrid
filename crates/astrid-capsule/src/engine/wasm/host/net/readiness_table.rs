//! Publish a pollable child of exactly the inserted resource.

use wasmtime::component::{Resource, ResourceTable};
use wasmtime_wasi::p2::{DynPollable, Pollable};

use super::super::io::dispatch;
use super::reservation::{ReadinessTable, register_readiness};

impl<W: Pollable> ReadinessTable<W, u32, Resource<DynPollable>, wasmtime::Error> for ResourceTable {
    fn insert_watcher(&mut self, watcher: W) -> wasmtime::Result<u32> {
        Ok(self.push(watcher)?.rep())
    }

    fn subscribe_watcher(&mut self, parent: u32) -> wasmtime::Result<Resource<DynPollable>> {
        dispatch::subscribe_owned(self, parent, |table, rep, owned| {
            let parent = if owned {
                Resource::<W>::new_own(rep)
            } else {
                Resource::new_borrow(rep)
            };
            wasmtime_wasi::p2::subscribe(table, parent)
        })
    }

    fn discard_watcher(&mut self, parent: u32) {
        let _ = self.delete(Resource::<W>::new_own(parent));
    }
}

pub(in crate::engine::wasm::host) fn register_pollable<W: Pollable>(
    table: &mut ResourceTable,
    watcher: W,
) -> wasmtime::Result<Resource<DynPollable>> {
    register_readiness(table, watcher)
}
