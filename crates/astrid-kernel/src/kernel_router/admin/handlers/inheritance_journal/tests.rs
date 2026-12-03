use super::*;
use astrid_core::{PrincipalId, profile::ProfileReplacement};
use astrid_storage::{CapsuleInstallExpectation, CapsulePackage};

const CAPSULE: &str = "restart-inheritance";

#[tokio::test]
async fn inherited_effects_follow_the_persisted_profile_after_reopen() {
    for (package_staged, published) in [(false, false), (true, false), (true, true)] {
        let temporary = tempfile::tempdir().unwrap();
        let home = AstridHome::from_path(temporary.path());
        home.ensure().unwrap();
        let principal = PrincipalId::new("inheritance-owner").unwrap();
        let before = PrincipalProfile::default();
        let mut after = before.clone();
        after.capsules.push(CAPSULE.to_owned());

        let owner = {
            let (kv, directory, store) = crate::open_test_runtime_kv(&home).await;
            before.save(&home, &principal).unwrap();
            let (identity, _) = crate::open_test_identity_stores(&kv, directory.clone());
            identity
                .create_principal(principal.clone(), [9; 32])
                .await
                .unwrap();
            let owner = directory.uid_for(&principal).unwrap();
            let journal = InheritanceJournal::begin(
                kv.as_ref(),
                owner,
                vec![CAPSULE.to_owned()],
                before.clone(),
                after.clone(),
            )
            .await
            .unwrap();
            stage_fields(kv.as_ref(), &journal, owner).await;
            if package_staged {
                store
                    .capsules()
                    .install_publication_for_attempt(
                        &StateOwner::Principal(owner),
                        CAPSULE,
                        &CapsulePackage::new(vec![1], vec![2], vec![3]),
                        CapsuleInstallExpectation::Absent,
                        journal.attempt(),
                    )
                    .unwrap();
            }
            if published {
                let target =
                    ProfileReplacement::open(PrincipalProfile::path_for(&home, &principal))
                        .unwrap();
                target.save(&after).unwrap();
                target.confirm().unwrap();
            }
            owner
        };

        let (kv, directory, store) = crate::open_test_runtime_kv(&home).await;
        let (identity, _) = crate::open_test_identity_stores(&kv, directory.clone());
        identity.load_principal_directory().await.unwrap();
        assert_eq!(directory.uid_for(&principal).unwrap(), owner);
        recover(kv.as_ref(), Some(&store), &directory, &home)
            .await
            .unwrap();
        recover(kv.as_ref(), Some(&store), &directory, &home)
            .await
            .unwrap();

        let namespace = principal_capsule_namespace(owner, CAPSULE);
        assert_eq!(kv.get(INDEX, ACTIVE).await.unwrap(), None);
        assert_eq!(
            kv.get(&namespace, &env_key("prior")).await.unwrap(),
            Some(b"keep".to_vec())
        );
        assert_eq!(
            kv.get(&namespace, &env_key("edited")).await.unwrap(),
            Some(b"later".to_vec())
        );
        assert_eq!(
            kv.get(&namespace, &env_key("inherited")).await.unwrap(),
            published.then(|| b"copied".to_vec()),
        );
        assert_eq!(
            store
                .capsules()
                .get_snapshot(&StateOwner::Principal(owner), CAPSULE)
                .unwrap()
                .is_some(),
            published,
        );
        assert_eq!(
            PrincipalProfile::load_required(&home, &principal).unwrap(),
            if published { after } else { before },
        );
    }
}

async fn stage_fields(kv: &dyn KvStore, journal: &InheritanceJournal, owner: PrincipalUid) {
    let namespace = principal_capsule_namespace(owner, CAPSULE);
    kv.set(&namespace, &env_key("prior"), b"keep".to_vec())
        .await
        .unwrap();
    for field in ["inherited", "edited"] {
        let bytes = b"copied";
        let field_key = KvEntryKey::new(&namespace, env_key(field)).unwrap();
        let (condition, row) = journal.record_field(CAPSULE, field, bytes).unwrap();
        let batch = KvMutationBatch::new(
            [
                condition,
                KvBatchCondition::ValueEquals {
                    key: field_key.clone(),
                    expected: None,
                },
            ],
            [
                row,
                KvBatchMutation::Set {
                    key: field_key,
                    value: bytes.to_vec(),
                },
            ],
        )
        .unwrap();
        assert!(kv.apply_batch(&batch).await.unwrap().applied);
    }
    kv.set(&namespace, &env_key("edited"), b"later".to_vec())
        .await
        .unwrap();
}
