//! Read-only evidence for the cross-crate native mount restart fixture.
use super::RuntimePrincipalStore;
use crate::{engine::DurableError, principal_state::StateOwner, storage_model::RootState};

impl RuntimePrincipalStore {
    /// Return the current root journal extent without advancing its cursor.
    ///
    /// # Errors
    /// Returns an error if the engine or journal metadata is unavailable.
    #[doc(hidden)]
    pub fn root_journal_end_for_test(&self) -> Result<u64, DurableError> {
        self.engine.root_journal_end_for_test()
    }

    /// Check an authenticated journal frame against the expected owner transition.
    ///
    /// # Errors
    /// Returns an error if the journal frame cannot be read or authenticated.
    #[doc(hidden)]
    pub fn check_root_journal_transition_for_test(
        &self,
        offset: u64,
        owner: &StateOwner,
        before: RootState,
        after: RootState,
    ) -> Result<bool, DurableError> {
        self.engine
            .check_root_journal_transition_for_test(offset, owner, before, after)
    }
}
