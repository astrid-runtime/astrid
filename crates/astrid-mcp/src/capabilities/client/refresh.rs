//! Own the coalesced refresh across asynchronous catalog requests.

use std::sync::Mutex;

use super::refresh_policy::RefreshState;

pub(super) struct RefreshSlot(Mutex<RefreshState>);

impl Default for RefreshSlot {
    fn default() -> Self {
        Self(Mutex::new(RefreshState::Idle))
    }
}

impl RefreshSlot {
    pub(super) fn offer(&self) -> Option<ToolRefresh<'_>> {
        self.0
            .lock()
            .ok()?
            .offer()
            .then(|| ToolRefresh { slot: Some(self) })
    }
}

/// The sole refresh owner for one exact peer connection.
pub(crate) struct ToolRefresh<'a> {
    slot: Option<&'a RefreshSlot>,
}

impl ToolRefresh<'_> {
    pub(crate) fn continue_if_dirty(&mut self) -> bool {
        let again = self
            .slot
            .and_then(|slot| slot.0.lock().ok())
            .is_some_and(|mut state| state.consume_pending());
        if !again {
            self.slot = None;
        }
        again
    }
}

impl Drop for ToolRefresh<'_> {
    fn drop(&mut self) {
        if let Some(mut state) = self.slot.and_then(|slot| slot.0.lock().ok()) {
            state.release();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_offers_coalesce_and_released_owner_cannot_clear_the_next() {
        let slot = RefreshSlot::default();
        let mut first = slot.offer().unwrap();
        for _ in 0..100 {
            assert!(slot.offer().is_none());
        }
        assert!(first.continue_if_dirty());
        assert!(!first.continue_if_dirty());
        let second = slot.offer().unwrap();
        drop(first);
        assert!(slot.offer().is_none());
        drop(second);
        assert!(slot.offer().is_some());
    }
}
