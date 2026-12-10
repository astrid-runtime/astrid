//! Audit replay head admission.
use super::{AuditEntryId, AuditError, replay_head};

#[test]
fn replay_retains_the_entry_if_the_recorded_head_matches() {
    let entry = AuditEntryId::new();
    let recorded = entry.clone();
    let retained = replay_head(&entry, Some(&recorded)).unwrap();
    assert!(std::ptr::eq(retained, &raw const entry));
}

#[test]
fn replay_refuses_a_missing_or_different_recorded_head() {
    let entry = AuditEntryId(uuid::Uuid::from_u128(1));
    let other = AuditEntryId(uuid::Uuid::from_u128(2));

    for recorded in [None, Some(&other)] {
        assert!(matches!(
            replay_head(&entry, recorded),
            Err(AuditError::StorageError(message))
                if message == "audit append intent head does not match its entry"
        ));
    }
}
