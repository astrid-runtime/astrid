//! Coalesce full capsule reloads and remove failed registry entries first.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tracing::debug;

pub(super) fn schedule_reload_capsules(kernel: Arc<crate::Kernel>) -> bool {
    if !try_start_full_reload(&kernel.full_reload_in_flight) {
        debug!("ReloadCapsules request coalesced; full reload already in flight");
        return false;
    }
    astrid_runtime::spawn(async move {
        let _guard = FullReloadGuard(&kernel.full_reload_in_flight);
        unregister_failed_capsules(&kernel).await;
        kernel.load_all_capsules().await;
    });
    true
}

pub(super) fn try_start_full_reload(in_flight: &AtomicBool) -> bool {
    !in_flight.swap(true, Ordering::AcqRel)
}

pub(super) struct FullReloadGuard<'a>(&'a AtomicBool);

impl Drop for FullReloadGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

async fn unregister_failed_capsules(kernel: &crate::Kernel) {
    let failed: Vec<_> = {
        let reg = kernel.capsules.read().await;
        reg.cloned_values_with_principal()
            .into_iter()
            .filter_map(|(principal, capsule)| {
                matches!(
                    capsule.state(),
                    astrid_capsule::capsule::CapsuleState::Failed(_)
                )
                .then(|| (principal, capsule.id().clone()))
            })
            .collect()
    };

    let mut reg = kernel.capsules.write().await;
    for (principal, id) in failed {
        let _ = reg.unregister_for(&principal, &id);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::{FullReloadGuard, try_start_full_reload};

    #[test]
    fn full_reload_guard_coalesces_until_finished() {
        let in_flight = AtomicBool::new(false);

        assert!(try_start_full_reload(&in_flight));
        assert!(
            !try_start_full_reload(&in_flight),
            "second full reload should be coalesced while first is in flight"
        );

        drop(FullReloadGuard(&in_flight));
        assert!(
            try_start_full_reload(&in_flight),
            "new full reload may start after the previous reload finishes"
        );
    }
}
