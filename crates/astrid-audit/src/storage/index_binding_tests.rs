use super::*;

fn test_entry(session: &SessionId) -> AuditEntry {
    AuditEntry::create(
        session.clone(),
        AuditAction::ConfigReloaded,
        AuthorizationProof::System {
            reason: "index binding".into(),
        },
        AuditOutcome::success(),
        ContentHash::zero(),
        &test_keypair(),
    )
}

#[tokio::test]
async fn direct_and_paged_reads_bind_the_entry_id() {
    let storage = KvAuditStorage::in_memory();
    let session = SessionId::new();
    let entry = test_entry(&session);
    storage.store(&entry).await.unwrap();
    assert_eq!(
        storage.get_session_entries(&session).await.unwrap()[0].id,
        entry.id
    );

    let page = storage
        .get_session_entries_page(&session, None, 1)
        .await
        .unwrap();
    let (cursor, row) = &page[0];
    assert_eq!(row.id, entry.id);
    assert_eq!(
        storage.indexed_entry(cursor).await.unwrap().unwrap().id,
        entry.id
    );
    assert_eq!(
        storage
            .principal_entries_page(&session, entry.principal.as_ref(), None, 1)
            .await
            .unwrap()[0]
            .1
            .id,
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
}

#[tokio::test]
async fn legacy_page_resumes_at_the_next_matching_record() {
    let storage = KvAuditStorage::in_memory();
    let session = SessionId::new();
    let entries = [
        test_entry(&session),
        test_entry(&session),
        test_entry(&session),
    ];
    for entry in &entries {
        storage
            .store
            .set(
                NS_ENTRIES,
                &entry.id.0.to_string(),
                serde_json::to_vec(entry).unwrap(),
            )
            .await
            .unwrap();
    }
    let missing = AuditEntryId::new();
    let ids = [&entries[0].id, &missing, &entries[1].id, &entries[2].id];
    storage
        .store
        .set(
            NS_SESSION_INDEX,
            &session.0.to_string(),
            serde_json::to_vec(&ids).unwrap(),
        )
        .await
        .unwrap();

    assert!(
        storage
            .get_session_entries_page(&session, None, 0)
            .await
            .unwrap()
            .is_empty()
    );
    let mut after = None;
    for entry in &entries {
        let mut page = storage
            .get_session_entries_page(&session, after.as_deref(), 1)
            .await
            .unwrap();
        assert_eq!(page.len(), 1);
        let (cursor, row) = page.pop().unwrap();
        assert_eq!(row.id, entry.id);
        after = Some(cursor);
    }
    assert!(
        storage
            .get_session_entries_page(&session, after.as_deref(), 1)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn per_sequence_cursor_ends_before_the_legacy_index() {
    let storage = KvAuditStorage::in_memory();
    let session = SessionId::new();
    let legacy = test_entry(&session);
    let committed = test_entry(&session);
    for entry in [&legacy, &committed] {
        storage
            .store
            .set(
                NS_ENTRIES,
                &entry.id.0.to_string(),
                serde_json::to_vec(entry).unwrap(),
            )
            .await
            .unwrap();
    }
    storage
        .store
        .set(
            NS_SESSION_INDEX,
            &session.0.to_string(),
            serde_json::to_vec(&[&legacy.id]).unwrap(),
        )
        .await
        .unwrap();
    let index_key = format!("{}:{:020}:{}", session.0, 0, committed.id.0);
    storage
        .store
        .set(NS_SESSION_ENTRIES, &index_key, vec![1])
        .await
        .unwrap();

    let page = storage
        .get_session_entries_page(&session, None, 256)
        .await
        .unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].1.id, committed.id);
    assert!(
        storage
            .get_session_entries_page(&session, Some(page[0].0.as_str()), 256)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn chain_heads_require_matching_session_and_principal() {
    let storage = KvAuditStorage::in_memory();
    let session = SessionId::new();
    let entry = test_entry(&session);
    storage.store(&entry).await.unwrap();
    let other_session = SessionId::new();
    let foreign_principal = astrid_core::PrincipalId::new("other").unwrap();
    for (index_session, index_principal) in
        [(&other_session, None), (&session, Some(&foreign_principal))]
    {
        storage
            .store
            .set(
                NS_CHAIN_HEADS,
                &chain_head_key(index_session, index_principal),
                entry.id.0.to_string().into_bytes(),
            )
            .await
            .unwrap();
        assert!(matches!(
            storage.get_chain_head(index_session, index_principal).await,
            Err(AuditError::StorageError(_))
        ));
    }
}

#[tokio::test]
async fn indexed_reads_reject_a_foreign_session() {
    let storage = KvAuditStorage::in_memory();
    let entry = test_entry(&SessionId::new());
    storage.store(&entry).await.unwrap();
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
