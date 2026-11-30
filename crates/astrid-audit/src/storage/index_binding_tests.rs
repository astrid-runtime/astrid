use super::*;

#[tokio::test]
async fn indexed_reads_require_matching_record_identity_and_session() {
    let storage = KvAuditStorage::in_memory();
    let session = SessionId::new();
    let entry = AuditEntry::create(
        session.clone(),
        AuditAction::ConfigReloaded,
        AuthorizationProof::System {
            reason: "index binding".into(),
        },
        AuditOutcome::success(),
        ContentHash::zero(),
        &test_keypair(),
    );
    storage.store(&entry).await.unwrap();
    assert_eq!(
        storage.get_session_entries(&session).await.unwrap()[0].id,
        entry.id
    );

    let other_id = AuditEntryId::new();
    storage
        .store
        .set(
            NS_ENTRIES,
            &other_id.0.to_string(),
            serde_json::to_vec(&entry).unwrap(),
        )
        .await
        .unwrap();
    assert!(matches!(
        storage.get(&other_id).await,
        Err(AuditError::StorageError(_))
    ));

    let other_session = SessionId::new();
    storage
        .store
        .set(
            NS_SESSION_INDEX,
            &other_session.0.to_string(),
            serde_json::to_vec(&[&entry.id]).unwrap(),
        )
        .await
        .unwrap();
    assert!(matches!(
        storage.get_session_entries(&other_session).await,
        Err(AuditError::StorageError(_))
    ));
    assert!(matches!(
        storage
            .get_session_entries_page(&other_session, None, 1)
            .await,
        Err(AuditError::StorageError(_))
    ));

    storage
        .store
        .delete(NS_SESSION_INDEX, &other_session.0.to_string())
        .await
        .unwrap();
    let index_key = format!("{}:{:020}:{}", other_session.0, 0, entry.id.0);
    storage
        .store
        .set(NS_SESSION_ENTRIES, &index_key, Vec::new())
        .await
        .unwrap();
    assert!(matches!(
        storage.get_session_entries(&other_session).await,
        Err(AuditError::StorageError(_))
    ));
    assert!(matches!(
        storage
            .get_session_entries_page(&other_session, None, 1)
            .await,
        Err(AuditError::StorageError(_))
    ));
    assert!(matches!(
        storage
            .principal_entries_page(&other_session, entry.principal.as_ref(), None, 1)
            .await,
        Err(AuditError::StorageError(_))
    ));
    assert!(matches!(
        storage.indexed_entry(&index_key).await,
        Err(AuditError::StorageError(_))
    ));
}
