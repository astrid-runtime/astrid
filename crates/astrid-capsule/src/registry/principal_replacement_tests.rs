use super::*;

#[test]
fn rejected_principal_publication_returns_candidate_for_cleanup() {
    let mut registry = CapsuleRegistry::new();
    let principal = pid("operator");
    let id = CapsuleId::from_static("replaceable");
    let old = registry
        .register_principal_runtime(
            Box::new(MockCapsule::new("replaceable")),
            test_hash("old"),
            &principal,
            uid(1),
        )
        .unwrap();
    let held_old = registry.get_for(&principal, &id).unwrap();
    let invalid = registry
        .reserve_runtime_id(
            id.clone(),
            test_hash("new"),
            RuntimeScope::Principal(uid(2)),
        )
        .unwrap();
    let rejected = registry
        .try_replace_principal_runtime_reserved(
            &old,
            Box::new(MockCapsule::new("replaceable")),
            invalid,
            &principal,
            uid(1),
        )
        .err()
        .expect("mismatched UID reservation must be rejected");
    assert!(matches!(rejected.error, CapsuleError::ExecutionFailed(_)));
    assert_eq!(rejected.capsule.id(), &id);
    assert_eq!(registry.runtime_id_for(&principal, &id), Some(old));
    assert!(Arc::ptr_eq(
        &held_old,
        &registry.get_for(&principal, &id).unwrap()
    ));
}
