use std::sync::Arc;

use astrid_core::dirs::AstridHome;
use astrid_core::kernel_api::ProjectionNamePolicyPreset;
use astrid_core::principal::PrincipalId;

use super::{RuntimePrincipalStore, StateOwner, open_runtime_principal_store};
use crate::content::ContentName;
use crate::identity::{IdentityStore, KvIdentityStore};
use crate::kv::{KvQuotaResolver, ScopedKvStore};

fn unlimited_quota() -> Arc<dyn KvQuotaResolver<StateOwner>> {
    Arc::new(|owner: &StateOwner| {
        Ok(match owner {
            StateOwner::System => None,
            StateOwner::Principal(_) | StateOwner::Fleet(_) => Some(u64::MAX),
        })
    })
}

async fn create_principal(store: &RuntimePrincipalStore, alias: &str) -> StateOwner {
    let identities = KvIdentityStore::with_principal_directory(
        ScopedKvStore::new(store.kv(), "system:identity").unwrap(),
        store.principal_directory(),
    );
    let principal = PrincipalId::new(alias).unwrap();
    let created = identities
        .create_principal(
            principal.clone(),
            *blake3::hash(alias.as_bytes()).as_bytes(),
        )
        .await
        .unwrap();
    let uid = identities
        .get_principal_identity(created.id)
        .await
        .unwrap()
        .unwrap()
        .uid;
    assert_eq!(
        store.principal_directory().uid_for(&principal).unwrap(),
        uid
    );
    StateOwner::Principal(uid)
}

#[tokio::test]
async fn projection_diagnostic_reads_only_the_selected_owner_catalog() {
    let directory = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(directory.path());
    let store = open_runtime_principal_store(&home, unlimited_quota())
        .await
        .unwrap();
    let alice = create_principal(&store, "alice").await;
    let bob = create_principal(&store, "bob").await;

    for source in ["Readme", "README"] {
        store
            .content()
            .put(
                &alice,
                &ContentName::new(source).unwrap(),
                source.as_bytes(),
            )
            .unwrap();
    }
    store
        .content()
        .put(
            &bob,
            &ContentName::new("private-to-bob").unwrap(),
            b"secret",
        )
        .unwrap();

    let report = store
        .projection_name_diagnostic(
            alice,
            ProjectionNamePolicyPreset::UnicodeCanonicalCaselessV1,
        )
        .await
        .unwrap();
    assert_eq!(report.catalog_entries, 2);
    assert_eq!(report.collisions.len(), 1);
    assert_eq!(
        report
            .collisions
            .iter()
            .flat_map(|collision| collision.sources.iter().map(String::as_str))
            .collect::<Vec<_>>(),
        ["README", "Readme"]
    );
    assert!(
        report
            .collisions
            .iter()
            .flat_map(|collision| &collision.sources)
            .all(|source| source != "private-to-bob")
    );

    let (StateOwner::Principal(alice_uid), StateOwner::Principal(bob_uid)) = (alice, bob) else {
        panic!("test owners must be principals");
    };
    let alice_alias = PrincipalId::new("alice").unwrap();
    let preset = ProjectionNamePolicyPreset::UnicodeCanonicalCaselessV1;
    let guarded = store
        .projection_name_diagnostic_for_alias(alice_alias.clone(), alice_uid, preset)
        .await
        .unwrap();
    assert_eq!(guarded, report);

    let directory = store.principal_directory();
    directory.unregister(&alice_alias, alice_uid);
    directory.unregister(&PrincipalId::new("bob").unwrap(), bob_uid);
    directory.register(alice_alias.clone(), bob_uid).unwrap();
    assert!(
        store
            .projection_name_diagnostic_for_alias(alice_alias, alice_uid, preset)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn projection_diagnostic_worker_retains_authority_after_waiter_cancels() {
    use std::sync::{Mutex, TryLockError, mpsc};
    use std::time::Duration;
    use tokio::sync::oneshot;

    let directory = tempfile::tempdir().expect("tempdir");
    let home = AstridHome::from_path(directory.path());
    let store = open_runtime_principal_store(&home, unlimited_quota())
        .await
        .expect("open store");
    let StateOwner::Principal(uid) = create_principal(&store, "alice").await else {
        panic!("expected principal owner");
    };
    let alias = PrincipalId::new("alice").expect("valid alias");
    let authority = Arc::new(Mutex::new(()));
    let worker_authority = Arc::clone(&authority);
    let (started, entered) = oneshot::channel();
    let (release, released) = mpsc::channel();
    let (finished, exited) = oneshot::channel();
    let deadline = Duration::from_secs(5);
    let waiter = tokio::spawn(async move {
        store
            .projection_name_diagnostic_for_alias_with(
                alias,
                uid,
                ProjectionNamePolicyPreset::UnicodeCanonicalCaselessV1,
                move |read| {
                    let guard = worker_authority.lock().expect("enter worker authority");
                    started.send(()).expect("notify worker admission");
                    released.recv_timeout(deadline).expect("release worker");
                    let names = read.read();
                    drop(guard);
                    finished.send(names.is_ok()).expect("notify worker exit");
                    names
                },
            )
            .await
    });

    tokio::time::timeout(deadline, entered)
        .await
        .expect("worker starts")
        .expect("worker acknowledged authority");
    waiter.abort();
    assert!(waiter.await.expect_err("cancelled waiter").is_cancelled());
    assert!(matches!(
        authority.try_lock(),
        Err(TryLockError::WouldBlock)
    ));
    release.send(()).expect("release worker");
    assert!(
        tokio::time::timeout(deadline, exited)
            .await
            .expect("worker finishes")
            .expect("receive worker read result")
    );
    assert!(authority.try_lock().is_ok());
}

#[tokio::test]
async fn admitted_secret_reopens_at_the_pinned_owner_and_key() {
    let directory = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(directory.path());
    let capsule = "credentials";
    let handle = tokio::runtime::Handle::current();

    let store = open_runtime_principal_store(&home, unlimited_quota())
        .await
        .unwrap();
    let StateOwner::Principal(alice_uid) = create_principal(&store, "alice").await else {
        panic!("test identity must have a durable principal UID");
    };
    let StateOwner::Principal(bob_uid) = create_principal(&store, "bob").await else {
        panic!("test identity must have a durable principal UID");
    };
    let scope = crate::env::principal_secret_store(store.kv(), alice_uid, capsule).unwrap();
    let secret = crate::secret::build_secret_store(capsule, scope, handle);
    assert!(
        secret
            .set_with_admission("provider", "accepted", Box::new(|| Some(Box::new(()))))
            .unwrap()
    );
    assert!(
        !secret
            .set_with_admission("provider", "denied", Box::new(|| None))
            .unwrap()
    );
    drop(secret);
    drop(store);

    let reopened = open_runtime_principal_store(&home, unlimited_quota())
        .await
        .unwrap();
    let alice_scope =
        crate::env::principal_secret_store(reopened.kv(), alice_uid, capsule).unwrap();
    let bob_scope = crate::env::principal_secret_store(reopened.kv(), bob_uid, capsule).unwrap();
    assert_eq!(
        alice_scope.get("__secret:provider").await.unwrap(),
        Some(b"accepted".to_vec())
    );
    assert_eq!(bob_scope.get("__secret:provider").await.unwrap(), None);
    assert_eq!(alice_scope.get("provider").await.unwrap(), None);
}
