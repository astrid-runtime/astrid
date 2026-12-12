//! Retain the exact detached runtime until its exclusive unload finishes.

use std::{future::Future, sync::Arc, time::Duration};

use astrid_capsule::{capsule::Capsule, error::CapsuleResult};

use crate::runtime_work::{OwnedWorkPermit, RuntimeWork};

mod custody;
mod scope;
pub(super) use scope::{RetirementTarget, fence};

pub(super) struct RetirementAdmission<D> {
    work: OwnedWorkPermit,
    device: D,
}

impl<D: Send + 'static> RetirementAdmission<D> {
    pub(super) fn reserve(work: &Arc<RuntimeWork>, device: D) -> anyhow::Result<Self> {
        let work = work
            .admit_owned()
            .ok_or_else(|| anyhow::anyhow!("runtime is shutting down"))?;
        Ok(Self { work, device })
    }

    /// Start exclusive unload while moving both admissions into the same task.
    pub(super) fn spawn_unload(
        self,
        retired: Arc<dyn Capsule>,
        on_exclusive: impl FnOnce() + Send + 'static,
    ) -> astrid_runtime::JoinHandle<CapsuleResult<()>> {
        let Self { work, device } = self;
        custody::submit(
            retired,
            work,
            device,
            on_exclusive,
            |retired, work, device, on_exclusive| {
                Self { work, device }.spawn(unload_exclusive(retired, on_exclusive))
            },
        )
    }

    pub(super) fn spawn<T: Send + 'static>(
        self,
        cleanup: impl Future<Output = T> + Send + 'static,
    ) -> astrid_runtime::JoinHandle<T> {
        let Self { work, device } = self;
        astrid_runtime::spawn(async move {
            let _work = work;
            let _device = device;
            cleanup.await
        })
    }
}

pub(super) async fn unload_exclusive(
    mut retired: Arc<dyn Capsule>,
    on_exclusive: impl FnOnce(),
) -> CapsuleResult<()> {
    loop {
        if let Some(runtime) = Arc::get_mut(&mut retired) {
            on_exclusive();
            let result = runtime.unload().await;
            drop(retired);
            return result;
        }
        // Retiring the route stops new lookups of this generation. Existing
        // invocations and dispatcher consumers still own their references.
        astrid_runtime::time::sleep(Duration::from_millis(50)).await;
    }
}
