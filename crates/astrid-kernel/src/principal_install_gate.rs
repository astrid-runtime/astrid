//! Serialize hosted installs with provisioning and retirement for one principal alias.

use std::sync::Arc;

use astrid_core::principal::PrincipalId;
use dashmap::DashSet;

#[derive(Default)]
pub(crate) struct PrincipalInstallGate {
    active: Arc<DashSet<PrincipalId>>,
}

impl PrincipalInstallGate {
    pub(crate) fn try_enter(&self, principal: &PrincipalId) -> Option<Arc<PrincipalInstallGuard>> {
        self.active.insert(principal.clone()).then(|| {
            Arc::new(PrincipalInstallGuard {
                active: Arc::clone(&self.active),
                principal: principal.clone(),
            })
        })
    }
}

/// A blocking install owns a share of this guard even if its waiter is dropped.
pub(crate) struct PrincipalInstallGuard {
    active: Arc<DashSet<PrincipalId>>,
    principal: PrincipalId,
}

impl PrincipalInstallGuard {
    pub(crate) const fn principal(&self) -> &PrincipalId {
        &self.principal
    }
}

impl Drop for PrincipalInstallGuard {
    fn drop(&mut self) {
        self.active.remove(&self.principal);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_retains_exclusion_after_waiter_drops() {
        let gate = PrincipalInstallGate::default();
        let principal = PrincipalId::new("first").unwrap();
        let other = PrincipalId::new("second").unwrap();

        let waiter = gate.try_enter(&principal).unwrap();
        let worker = Arc::clone(&waiter);
        drop(waiter);

        assert!(gate.try_enter(&principal).is_none());
        let _other = gate.try_enter(&other).unwrap();

        drop(worker);
        assert!(gate.try_enter(&principal).is_some());
    }
}
