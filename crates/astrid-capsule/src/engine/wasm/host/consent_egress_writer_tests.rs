use super::*;

#[test]
fn reply_refuses_a_session_grant_when_the_store_rejects_it() {
    use crate::profile_cache::PrincipalProfileCache;
    use astrid_core::{PrincipalProfile, dirs::AstridHome};

    let dir = tempfile::tempdir().unwrap();
    let home = AstridHome::from_path(dir.path());
    let principal = PrincipalId::new("alice").unwrap();
    PrincipalProfile::default().save(&home, &principal).unwrap();
    let cache = PrincipalProfileCache::with_home(home);
    let store = AllowanceStore::new();
    store.begin_principal_retirement(&principal).unwrap();
    let authority = super::super::consent_reply::admit(Ok(()), || Ok(()), || Ok(())).unwrap();
    let target = LocalTarget {
        principal: &principal,
        capsule: "chat",
        host: "127.0.0.1",
        port: 1234,
    };

    for (decision, profile) in [
        (b"approve_session".as_slice(), None),
        (b"approve_always".as_slice(), None),
        (
            b"approve_session".as_slice(),
            Some((&cache, cache.resolve(&principal).unwrap())),
        ),
    ] {
        let mut writer = GrantWriter {
            devices: [Default::default(); 2],
            store: &store,
            profile,
        };
        let result = super::super::egress_reply::apply(
            &authority,
            decision,
            writer.profile.is_some(),
            target,
            &mut writer,
        );
        assert!(matches!(
            result,
            Err(GrantWriteError::Allowance(ApprovalError::Storage(_)))
        ));
        assert_eq!(store.count_for(&principal), 0);
    }
}
