//! Audit replay head admission.
use super::{AuditEntryId, AuditError, ContentHash, replay_head};

#[test]
fn replay_retains_the_entry_if_the_recorded_head_matches() {
    let entry = AuditEntryId::new();
    let recorded = entry.clone();
    let hash = ContentHash::hash(b"fixture entry");
    let retained = replay_head(&entry, hash, Some(&recorded), hash).unwrap();
    assert!(std::ptr::eq(retained, &raw const entry));
}

#[test]
fn replay_refuses_inconsistent_recorded_head_metadata() {
    let entry = AuditEntryId(uuid::Uuid::from_u128(1));
    let other = AuditEntryId(uuid::Uuid::from_u128(2));

    let hash = ContentHash::hash(b"fixture entry");
    let other_hash = ContentHash::hash(b"different fixture");
    for (recorded, recorded_hash) in [
        (None, hash),
        (Some(&other), hash),
        (Some(&entry), other_hash),
    ] {
        assert!(matches!(
            replay_head(&entry, hash, recorded, recorded_hash),
            Err(AuditError::StorageError(message))
                if message == "audit append intent head does not match its entry"
        ));
    }
}
