use super::{
    AuditAction, AuditEntry, AuditOutcome, AuditStorage, AuthorizationProof, ContentHash, KeyPair,
    KvAuditStorage, PrincipalId, SessionId, sample_entry,
};

use super::super::{
    DEFAULT_SEGMENT_MAX_ENTRIES, MAX_KV_BATCH_OPERATIONS, MAX_MULTI_SESSION_ATOMIC_BATCH_ENTRIES,
    MAX_SINGLE_SESSION_ATOMIC_BATCH_ENTRIES, NS_CHAIN_METADATA, chain_head_key,
};

#[tokio::test]
async fn single_session_http_batch_fits_when_every_entry_seals_a_chain() {
    assert_sealing_http_batch_fits(MAX_SINGLE_SESSION_ATOMIC_BATCH_ENTRIES, false, 9, 4).await;
}

#[tokio::test]
async fn mixed_session_http_batch_fits_when_every_entry_seals_a_chain() {
    assert_sealing_http_batch_fits(MAX_MULTI_SESSION_ATOMIC_BATCH_ENTRIES, true, 11, 2).await;
}

async fn assert_sealing_http_batch_fits(
    capacity: usize,
    distinct_sessions: bool,
    operations_per_entry: usize,
    shared_operations: usize,
) {
    let storage = KvAuditStorage::in_memory();
    let keypair = KeyPair::generate();
    let shared_session = SessionId::new();
    let mut next = Vec::new();
    for index in 0..capacity {
        let session = if distinct_sessions {
            SessionId::new()
        } else {
            shared_session.clone()
        };
        let principal = PrincipalId::new(format!("batch-{index}")).unwrap();
        let prior = sample_entry(&session, &principal, "/a", ContentHash::zero(), &keypair);
        assert_eq!(
            storage
                .append_batch_if_heads(&[(&prior, None)])
                .await
                .unwrap(),
            [true]
        );
        let (_, metadata) = storage
            .load_chain_metadata(&session, Some(&principal))
            .await
            .unwrap();
        let mut metadata = metadata.unwrap();
        metadata.segment_count = DEFAULT_SEGMENT_MAX_ENTRIES - 1;
        storage
            .store
            .set(
                NS_CHAIN_METADATA,
                &chain_head_key(&session, Some(&principal)),
                serde_json::to_vec(&metadata).unwrap(),
            )
            .await
            .unwrap();
        let entry = AuditEntry::create_with_principal(
            session.clone(),
            principal,
            AuditAction::HttpRequest {
                sequence: 1,
                run_id: "budget".into(),
                method: "GET".into(),
                host: "example.com".into(),
                port: 443,
                path_hash: ContentHash::zero(),
                headers_hash: ContentHash::zero(),
                body_hash: ContentHash::zero(),
                body_len: 0,
                redirect_hop: 0,
                injected_secrets: Vec::new(),
                actor: None,
            },
            AuthorizationProof::System {
                reason: "test".into(),
            },
            AuditOutcome::success(),
            prior.content_hash(),
            &keypair,
        );
        next.push((entry, prior.id));
    }
    let requests: Vec<_> = next
        .iter()
        .map(|(entry, prior)| (entry, Some(prior)))
        .collect();
    let prepared = storage.prepare_batch(&requests).await.unwrap().unwrap();
    let batch = prepared.into_mutation_batch().unwrap();
    let operations = batch.conditions().len().strict_add(batch.mutations().len());
    assert_eq!(
        operations,
        operations_per_entry
            .strict_mul(requests.len())
            .strict_add(shared_operations)
    );
    assert!(operations <= MAX_KV_BATCH_OPERATIONS);
    assert!(operations.strict_add(operations_per_entry) > MAX_KV_BATCH_OPERATIONS);
    assert_eq!(
        storage.append_batch_if_heads(&requests).await.unwrap(),
        vec![true; requests.len()]
    );
}
