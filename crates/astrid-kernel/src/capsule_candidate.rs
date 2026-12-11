//! Keep an unpublished runtime and its drain permits owned during cancellation.

use astrid_capsule::{
    capsule::{Capsule, ReadyStatus},
    error::CapsuleResult,
};

use crate::runtime_work::OwnedWorkPermit;
use ownership::Readiness;

pub(crate) mod ownership;

type Runtime = Box<dyn Capsule>;

struct Admission {
    _work: OwnedWorkPermit,
    _device: Option<astrid_capsule_install::InstallPermit>,
}

pub(super) struct CapsuleCandidate {
    executor: tokio::runtime::Handle,
    pending: Option<(Runtime, Admission)>,
    readiness: Readiness,
}

impl CapsuleCandidate {
    pub(super) fn new(
        executor: tokio::runtime::Handle,
        work: OwnedWorkPermit,
        runtime: Runtime,
        device: Option<astrid_capsule_install::InstallPermit>,
    ) -> Self {
        Self {
            executor,
            readiness: Readiness::Pending,
            pending: Some((
                runtime,
                Admission {
                    _work: work,
                    _device: device,
                },
            )),
        }
    }

    #[cfg(test)]
    pub(super) fn for_test(kernel: &crate::Kernel, runtime: Runtime) -> Self {
        let mut candidate = Self::new(
            tokio::runtime::Handle::current(),
            kernel.runtime_work.admit_owned().unwrap(),
            runtime,
            None,
        );
        candidate.readiness = Readiness::Ready;
        candidate
    }

    pub(super) fn runtime(&self) -> &dyn Capsule {
        self.pending
            .as_ref()
            .expect("candidate is unpublished")
            .0
            .as_ref()
    }

    fn runtime_mut(&mut self) -> &mut dyn Capsule {
        self.pending
            .as_mut()
            .expect("candidate is unpublished")
            .0
            .as_mut()
    }

    pub(super) async fn load(
        mut self,
        context: &astrid_capsule::context::CapsuleContext,
    ) -> anyhow::Result<Self> {
        if let Err(error) = self.runtime_mut().load(context).await {
            self.cleanup_rejected().await;
            return Err(error.into());
        }
        #[cfg(test)]
        crate::ingress_readiness::tests::pause_after_load(self.runtime().id().as_str()).await;
        Ok(self)
    }

    pub(super) async fn admit_readiness(
        &mut self,
        id: &astrid_capsule_types::CapsuleId,
        activation: Option<&crate::capsule_restart::InstallRoute<'_>>,
    ) -> anyhow::Result<()> {
        self.readiness = Readiness::Pending;
        let _permit = activation
            .map(crate::capsule_restart::InstallRoute::permit)
            .transpose()?;
        let activation_timeout = std::time::Duration::from_secs(30);
        let readiness_timeout = std::time::Duration::from_millis(500);
        match astrid_runtime::time::timeout(activation_timeout, self.runtime_mut().activate()).await
        {
            Ok(result) => result?,
            Err(_) => anyhow::bail!(
                "candidate generation for '{id}' did not activate within {}ms",
                activation_timeout.as_millis()
            ),
        }
        self.readiness = Readiness::Activated;
        let status = self.runtime().wait_ready(readiness_timeout).await;
        if self.readiness.observe(status.is_ready()) {
            return Ok(());
        }
        match status {
            ReadyStatus::Timeout => anyhow::bail!(
                "candidate generation for '{id}' did not signal ready within {}ms",
                readiness_timeout.as_millis()
            ),
            ReadyStatus::Crashed => {
                anyhow::bail!("candidate generation for '{id}' exited before signaling ready")
            },
            ReadyStatus::Ready => anyhow::bail!("candidate generation for '{id}' is not activated"),
        }
    }

    /// Transfer a ready candidate synchronously to the registry. On refusal
    /// the registry returns it, leaving cleanup with the same owner.
    pub(super) fn transfer<T>(
        &mut self,
        register: impl FnOnce(Runtime) -> Result<T, (Runtime, anyhow::Error)>,
    ) -> anyhow::Result<T> {
        ownership::transfer(&mut self.pending, &self.readiness, register)?.ok_or_else(|| {
            anyhow::anyhow!("candidate activation and readiness are required before publication")
        })
    }

    /// Await cleanup when possible. Cancellation of this wait leaves the
    /// cleanup task and its two drain permits owned by the kernel.
    pub(super) async fn cleanup(mut self) -> anyhow::Result<()> {
        if let Some(cleanup) = self.start_cleanup() {
            cleanup.await??;
        }
        Ok(())
    }

    pub(super) async fn cleanup_rejected(self) {
        let id = self
            .pending
            .as_ref()
            .map(|(capsule, _)| capsule.id().clone());
        if let Err(error) = self.cleanup().await {
            tracing::warn!(capsule_id = ?id, %error, "Failed to unload rejected runtime candidate");
        }
    }

    fn start_cleanup(&mut self) -> Option<tokio::task::JoinHandle<CapsuleResult<()>>> {
        let (mut runtime, admission) = ownership::take(&mut self.pending)?;
        runtime.retire();
        runtime.request_cancel();
        Some(self.executor.spawn(async move {
            let _admission = admission;
            #[cfg(test)]
            let id = runtime.id().clone();
            let result = runtime.unload().await;
            drop(runtime);
            #[cfg(test)]
            if result.is_ok() {
                crate::ingress_readiness::tests::record_cleanup(id.as_str());
            }
            result
        }))
    }
}

impl Drop for CapsuleCandidate {
    fn drop(&mut self) {
        // Dropping the join handle detaches only the waiter. The shutdown
        // fence still counts this task until the actual unload returns.
        drop(self.start_cleanup());
    }
}

#[cfg(test)]
mod tests;
