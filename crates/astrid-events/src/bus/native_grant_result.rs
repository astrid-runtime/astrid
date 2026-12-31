//! Native-only handoff for capsule grant completion.

use std::sync::Arc;

use parking_lot::RwLock;

use crate::AstridEvent;
use crate::grant_result::{self, ResultOrigin};
use crate::ipc::MessageOrigin;

use super::EventBus;

type Observer = Arc<dyn Fn(&AstridEvent) + Send + Sync>;

#[derive(Default)]
pub(super) struct NativeGrantResultObservers(RwLock<Arc<Vec<Observer>>>);

impl std::fmt::Debug for NativeGrantResultObservers {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeGrantResultObservers")
            .finish_non_exhaustive()
    }
}

impl EventBus {
    /// Observe terminal grant results on behalf of the native transport.
    /// The callback must return quickly and must not own the event bus.
    pub fn observe_native_grant_results<F>(&self, callback: F)
    where
        F: Fn(&AstridEvent) + Send + Sync + 'static,
    {
        Arc::make_mut(&mut self.native_grant_results.0.write()).push(Arc::new(callback));
    }

    /// Offer a grant result to native transport observers without broadcasting it.
    /// Returns false if the result envelope or its originating transport is refused.
    #[must_use]
    pub fn publish_native_grant_result(&self, event: &AstridEvent) -> bool {
        let AstridEvent::Ipc { message, .. } = event else {
            return false;
        };
        let origin = match message.origin {
            MessageOrigin::LocalSocket => ResultOrigin::LocalSocket,
            MessageOrigin::System => ResultOrigin::System,
            MessageOrigin::RemoteGateway => ResultOrigin::RemoteGateway,
        };
        let native = grant_result::accepts_native(
            origin,
            message.transport_principal_uid.is_some(),
            message.device_key_id.is_some(),
            message.device_registration_id.is_some(),
        );
        let exact = message
            .request_owner
            .is_some_and(|owner| grant_result::matches_recipient(message, owner));
        grant_result::deliver_native(native, exact, || {
            let _guard = self.publish_order.lock();
            let observers = Arc::clone(&self.native_grant_results.0.read());
            for observer in observers.iter() {
                observer(event);
            }
        })
        .is_some()
    }
}

#[cfg(test)]
#[path = "native_grant_result_tests.rs"]
mod tests;
