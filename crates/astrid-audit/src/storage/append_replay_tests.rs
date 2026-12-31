//! Audit replay head admission.
use super::AuditEntryId;
use crate::storage::binding::replay_head;
use astrid_crypto::ContentHash;

#[test]
fn replay_retains_the_entry_if_the_recorded_head_matches() {
    let entry = AuditEntryId::new();
    let recorded = entry.clone();
    let hash = ContentHash::hash(b"fixture entry");
    let retained = replay_head(
        (entry.0, hash),
        Some((recorded.0, hash)),
        |row, head| row == head,
        |(id, _)| id,
    );
    assert_eq!(retained, Some(entry.0));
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
        assert_eq!(
            replay_head(
                (entry.0, hash),
                recorded.map(|id| (id.0, recorded_hash)),
                |row, head| row == head,
                |_| unreachable!("inconsistent head cannot start publication"),
            ),
            None::<uuid::Uuid>
        );
    }
}
