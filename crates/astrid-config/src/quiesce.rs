//! Seconds form of the shared restart-quiescence default.

/// Whole seconds of [`astrid_core::DEFAULT_RESTART_QUIESCE_TIMEOUT`].
///
/// [`crate::types::TimeoutsSection`] stores seconds. The runtime limit stores
/// that same duration. This is the only conversion from the shared default.
#[must_use]
pub(crate) fn default_restart_quiesce_secs() -> u64 {
    astrid_core::DEFAULT_RESTART_QUIESCE_TIMEOUT.as_secs()
}

#[cfg(test)]
mod tests {
    #[test]
    fn config_default_is_the_shared_restart_budget() {
        assert_eq!(
            crate::types::TimeoutsSection::default().restart_quiesce_secs,
            super::default_restart_quiesce_secs()
        );
        assert_eq!(
            super::default_restart_quiesce_secs(),
            astrid_core::DEFAULT_RESTART_QUIESCE_TIMEOUT.as_secs()
        );
    }
}
