use super::*;

// Reopening for a conditional append must recover the pending intent before
// declining an append that expects an empty chain.
pub(super) async fn recover_with_stale_append(
    storage: &KvAuditStorage,
    session: &SessionId,
    keypair: &KeyPair,
) {
    let probe = AuditEntry::create(
        session.clone(),
        AuditAction::ConfigReloaded,
        AuthorizationProof::System {
            reason: "observe recovered head".into(),
        },
        AuditOutcome::success(),
        ContentHash::zero(),
        keypair,
    );
    assert!(!storage.append_if_head(&probe, None).await.unwrap());
    assert!(
        storage
            .store
            .get(NS_APPEND_INTENTS, "current")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn direct_store_after_reopen_finishes_pending_append_before_reserving() {
    let backing = Arc::new(MemoryKvStore::new());
    let session = SessionId::new();
    let keypair = KeyPair::generate();
    let entry = |reason: &str, previous| {
        AuditEntry::create_with_principal(
            session.clone(),
            astrid_core::PrincipalId::new("writer").unwrap(),
            AuditAction::ConfigReloaded,
            AuthorizationProof::System {
                reason: reason.to_owned(),
            },
            AuditOutcome::success(),
            previous,
            &keypair,
        )
    };
    let first = entry("intent", ContentHash::zero());
    let second = entry("direct", first.content_hash());
    let faulted = KvAuditStorage {
        store: Arc::new(FailAfterAppendStageStore {
            inner: Arc::clone(&backing) as Arc<dyn KvStore>,
            stage: AppendFailureStage::Sequence,
            fired: AtomicBool::new(false),
        }),
    };
    assert!(faulted.append_if_head(&first, None).await.is_err());
    assert!(
        backing
            .get(NS_APPEND_INTENTS, "current")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        backing
            .get(NS_SESSION_SEQUENCE, &session.0.to_string())
            .await
            .unwrap()
            .is_none()
    );
    drop(faulted);

    let reopened = KvAuditStorage {
        store: backing.clone(),
    };
    reopened.store(&second).await.unwrap();
    reopened.store(&second).await.unwrap();
    let stale = entry("stale", first.content_hash());
    assert!(reopened.store(&stale).await.is_err());
    assert!(reopened.get(&stale.id).await.unwrap().is_none());
    let mut conflicting = second.clone();
    conflicting.previous_hash = ContentHash::zero();
    assert!(reopened.store(&conflicting).await.is_err());
    assert_eq!(
        reopened
            .get(&second.id)
            .await
            .unwrap()
            .unwrap()
            .content_hash(),
        second.content_hash()
    );
    assert!(
        backing
            .get(NS_APPEND_INTENTS, "current")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        reopened
            .get_chain_head(&session, second.principal.as_ref())
            .await
            .unwrap(),
        Some(second.id.clone())
    );
    assert_existing_entry_preserved(&reopened, &first, entry("later", second.content_hash())).await;
    let (_, metadata) = reopened
        .load_chain_metadata(&session, second.principal.as_ref())
        .await
        .unwrap();
    assert_eq!(metadata.unwrap().head, Some(second.id.clone()));
    let page = reopened
        .get_session_entries_page(&session, None, 3)
        .await
        .unwrap();
    assert_eq!(
        page.iter().map(|(key, _)| key.as_str()).collect::<Vec<_>>(),
        [
            format!("{}:{:020}:{}", session.0, 1, first.id.0),
            format!("{}:{:020}:{}", session.0, 2, second.id.0),
        ]
    );
    let rows = reopened.get_session_entries(&session).await.unwrap();
    assert_eq!(
        rows.into_iter().map(|row| row.id).collect::<Vec<_>>(),
        [first.id, second.id]
    );
}

async fn assert_existing_entry_preserved(
    reopened: &KvAuditStorage,
    first: &AuditEntry,
    mut replacement: AuditEntry,
) {
    replacement.id = first.id.clone();
    assert!(reopened.store(&replacement).await.is_err());
    assert_eq!(
        reopened
            .get(&first.id)
            .await
            .unwrap()
            .unwrap()
            .content_hash(),
        first.content_hash()
    );
}
