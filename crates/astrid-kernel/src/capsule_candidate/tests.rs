use super::*;
use crate::runtime_work::RuntimeWork;
use astrid_capsule::{
    capsule::{CapsuleId, CapsuleState},
    context::CapsuleContext,
    manifest::CapsuleManifest,
};
use astrid_core::{DeviceKeyId, PrincipalId, profile::device_sessions::DeviceSessions};
use std::{
    future::{Future, pending},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Waker},
};
use tokio::sync::{Notify, Semaphore};

struct Gates {
    activating: Notify,
    unloading: Notify,
    release: Semaphore,
    retired: AtomicBool,
    cancelled: AtomicBool,
    destroyed: AtomicBool,
}

struct PendingCapsule {
    id: CapsuleId,
    manifest: CapsuleManifest,
    gates: Arc<Gates>,
}

impl Drop for PendingCapsule {
    fn drop(&mut self) {
        self.gates.destroyed.store(true, Ordering::Release);
    }
}

#[async_trait::async_trait]
impl Capsule for PendingCapsule {
    fn id(&self) -> &CapsuleId {
        &self.id
    }

    fn manifest(&self) -> &CapsuleManifest {
        &self.manifest
    }

    fn state(&self) -> CapsuleState {
        CapsuleState::Loading
    }

    async fn load(&mut self, _: &CapsuleContext) -> CapsuleResult<()> {
        Ok(())
    }

    async fn activate(&mut self) -> CapsuleResult<()> {
        self.gates.activating.notify_one();
        pending().await
    }

    fn retire(&self) {
        self.gates.retired.store(true, Ordering::Release);
    }

    fn request_cancel(&self) {
        self.gates.cancelled.store(true, Ordering::Release);
    }

    async fn unload(&mut self) -> CapsuleResult<()> {
        assert!(self.gates.retired.load(Ordering::Acquire));
        assert!(self.gates.cancelled.load(Ordering::Acquire));
        self.gates.unloading.notify_one();
        self.gates.release.acquire().await.unwrap().forget();
        Ok(())
    }
}

#[tokio::test]
async fn candidate_cleanup_keeps_shutdown_and_device_revocation_waiting_after_cancellation() {
    enum Cancellation {
        Activation,
        CleanupWait,
        DropOutsideExecutor,
    }
    for cancellation in [
        Cancellation::Activation,
        Cancellation::CleanupWait,
        Cancellation::DropOutsideExecutor,
    ] {
        let work = Arc::new(RuntimeWork::default());
        let sessions = DeviceSessions::default();
        let principal = PrincipalId::new("candidate-owner").unwrap();
        let key = DeviceKeyId::new("abcdef0123456789".to_owned()).unwrap();
        let session = sessions
            .challenge(principal.clone())
            .unwrap()
            .bind(key.clone(), None)
            .unwrap();
        let gates = Arc::new(Gates {
            activating: Notify::new(),
            unloading: Notify::new(),
            release: Semaphore::new(0),
            retired: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
            destroyed: AtomicBool::new(false),
        });
        let mut candidate = CapsuleCandidate::new(
            tokio::runtime::Handle::current(),
            work.admit_owned().unwrap(),
            Box::new(PendingCapsule {
                id: CapsuleId::new("pending-candidate").unwrap(),
                manifest: CapsuleManifest::default(),
                gates: Arc::clone(&gates),
            }),
            Some(astrid_capsule_install::InstallPermit::Registered(session)),
        );
        let publication =
            candidate.transfer::<()>(|_| panic!("unready candidate reached registry"));
        assert!(publication.is_err());
        let timeout = std::time::Duration::from_secs(3);
        if let Cancellation::DropOutsideExecutor = cancellation {
            std::thread::spawn(move || drop(candidate)).join().unwrap();
            tokio::time::timeout(timeout, gates.unloading.notified())
                .await
                .unwrap();
        } else {
            let cancel_activation = matches!(cancellation, Cancellation::Activation);
            let waiter = if cancel_activation {
                tokio::spawn(async move {
                    let id = candidate.runtime().id().clone();
                    candidate.admit_readiness(&id, None).await.unwrap();
                })
            } else {
                tokio::spawn(async move { candidate.cleanup().await.unwrap() })
            };
            let started = if cancel_activation {
                &gates.activating
            } else {
                &gates.unloading
            };
            tokio::time::timeout(timeout, started.notified())
                .await
                .unwrap();
            waiter.abort();
            assert!(waiter.await.unwrap_err().is_cancelled());
            if cancel_activation {
                tokio::time::timeout(timeout, gates.unloading.notified())
                    .await
                    .unwrap();
            }
        }
        let mut closing = std::pin::pin!(work.close());
        let mut revoking = std::pin::pin!(sessions.retire(&principal, &key));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(closing.as_mut().poll(&mut cx).is_pending());
        assert!(revoking.as_mut().poll(&mut cx).is_pending());
        gates.release.add_permits(1);
        tokio::time::timeout(timeout, closing).await.unwrap();
        assert!(gates.destroyed.load(Ordering::Acquire));
        tokio::time::timeout(timeout, revoking)
            .await
            .unwrap()
            .unwrap();
    }
}
