use super::*;
use crate::kernel_router::admin;
use astrid_core::dirs::AstridHome;
use astrid_core::kernel_api::AdminRequestKind;

fn env_scope(
    kernel: &Arc<Kernel>,
    principal: &PrincipalId,
    capsule: &str,
    kind: EnvValueKind,
    scope: EnvStorageScope,
) -> Result<astrid_storage::ScopedKvStore, String> {
    super::env_scope(
        kernel,
        target_owner(kernel, None, principal)?,
        capsule,
        kind,
        scope,
    )
}

async fn env_set(kernel: &Arc<Kernel>, request: EnvSetRequest) -> AdminResponseBody {
    super::env_set(kernel, None, request).await
}

async fn env_list(
    kernel: &Arc<Kernel>,
    principal: PrincipalId,
    filter: Option<String>,
) -> AdminResponseBody {
    super::env_list(kernel, None, principal, filter).await
}

#[tokio::test]
async fn env_list_retains_legacy_default_keys_without_a_default_capsule() {
    let (_dir, kernel) = fixture().await;
    let scope = env_scope(
        &kernel,
        &PrincipalId::default(),
        "default",
        EnvValueKind::Text,
        EnvStorageScope::Agent,
    )
    .expect("default scope");
    astrid_storage::env::set_env(&scope, "LEGACY_KEY", "private-value")
        .await
        .expect("legacy value");
    let AdminResponseBody::EnvList(entries) = env_list(&kernel, PrincipalId::default(), None).await
    else {
        panic!("expected key listing")
    };
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.capsule == "default"
                && entry.key == "LEGACY_KEY"
                && entry.scope == EnvStorageScope::Agent)
            .count(),
        1
    );
    let serialized = serde_json::to_string(&entries).expect("serialize keys");
    assert!(!serialized.contains("private-value"));
    let AdminResponseBody::EnvList(filtered) =
        env_list(&kernel, PrincipalId::default(), Some("provider".to_owned())).await
    else {
        panic!("expected filtered listing")
    };
    assert!(!filtered.iter().any(|entry| entry.key == "LEGACY_KEY"));
}

#[tokio::test]
async fn failed_refresh_retries_without_overwriting_the_committed_default() {
    let (_dir, kernel) = fixture().await;
    let first = env_set_with_refresh(
        &kernel,
        None,
        request(
            "retry",
            "original",
            EnvValueKind::Text,
            EnvStorageScope::Agent,
            true,
        ),
        async |kernel, _, _, _| {
            assert!(kernel.admin_write_lock.try_lock().is_ok());
            assert!(kernel.env_install_fence.try_read().is_ok());
            Err("injected activation failure".into())
        },
    )
    .await;
    assert!(
        matches!(first, AdminResponseBody::Error(error) if error == "injected activation failure")
    );
    assert_eq!(kernel.env_refresh_pending.len(), 1);
    let called = std::sync::atomic::AtomicBool::new(false);
    let retry = env_set_with_refresh(
        &kernel,
        None,
        request(
            "retry",
            "replacement",
            EnvValueKind::Text,
            EnvStorageScope::Agent,
            true,
        ),
        async |kernel, principal, capsule, _| {
            assert!(kernel.admin_write_lock.try_lock().is_ok());
            assert!(kernel.env_install_fence.try_read().is_ok());
            let store = env_scope(
                kernel,
                principal,
                capsule,
                EnvValueKind::Text,
                EnvStorageScope::Agent,
            )
            .unwrap();
            assert_eq!(
                astrid_storage::env::get_env(&store, "retry")
                    .await
                    .unwrap()
                    .as_deref(),
                Some("original")
            );
            called.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        },
    )
    .await;
    default_success(retry);
    assert!(called.load(std::sync::atomic::Ordering::SeqCst));
    assert!(kernel.env_refresh_pending.is_empty());
}

#[tokio::test]
async fn older_refresh_cannot_clear_a_newer_failed_write() {
    let (_dir, kernel) = fixture().await;
    let first = env_set_with_refresh(
        &kernel,
        None,
        request(
            "generation",
            "default",
            EnvValueKind::Text,
            EnvStorageScope::Agent,
            true,
        ),
        async |kernel, _, _, _| {
            let later = env_set_with_refresh(
                kernel,
                None,
                request(
                    "generation",
                    "operator",
                    EnvValueKind::Text,
                    EnvStorageScope::Agent,
                    false,
                ),
                async |_, _, _, _| Err("newer refresh failed".into()),
            )
            .await;
            assert!(matches!(later, AdminResponseBody::Error(_)));
            Ok(())
        },
    )
    .await;
    default_success(first);
    assert_eq!(kernel.env_refresh_pending.len(), 1);
    let retry = env_set_with_refresh(
        &kernel,
        None,
        request(
            "generation",
            "unused",
            EnvValueKind::Text,
            EnvStorageScope::Agent,
            true,
        ),
        async |kernel, principal, capsule, _| {
            let store = env_scope(
                kernel,
                principal,
                capsule,
                EnvValueKind::Text,
                EnvStorageScope::Agent,
            )
            .unwrap();
            assert_eq!(
                astrid_storage::env::get_env(&store, "generation")
                    .await
                    .unwrap()
                    .as_deref(),
                Some("operator")
            );
            Ok(())
        },
    )
    .await;
    default_success(retry);
    assert!(kernel.env_refresh_pending.is_empty());
}

#[tokio::test]
async fn concurrent_defaults_queue_instead_of_reporting_an_install() {
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    let (_dir, kernel) = fixture().await;
    let guard = kernel.admin_write_lock.lock().await;
    let mut first = std::pin::pin!(env_set(
        &kernel,
        request(
            "model",
            "first",
            EnvValueKind::Text,
            EnvStorageScope::Agent,
            true
        )
    ));
    let mut second = std::pin::pin!(env_set(
        &kernel,
        request(
            "model",
            "second",
            EnvValueKind::Text,
            EnvStorageScope::Agent,
            true
        )
    ));
    assert!(poll_fn(|cx| Poll::Ready(first.as_mut().poll(cx).is_pending())).await);
    assert!(poll_fn(|cx| Poll::Ready(second.as_mut().poll(cx).is_pending())).await);
    drop(guard);
    let (first, second) = tokio::join!(first, second);
    default_success(first);
    default_success(second);
    let store = env_scope(
        &kernel,
        &PrincipalId::default(),
        "provider",
        EnvValueKind::Text,
        EnvStorageScope::Agent,
    )
    .unwrap();
    assert_eq!(
        astrid_storage::env::get_env(&store, "model")
            .await
            .unwrap()
            .as_deref(),
        Some("first")
    );
}

#[tokio::test]
async fn empty_secrets_are_rejected_by_both_write_modes() {
    let (_dir, kernel) = fixture().await;
    for conditional in [false, true] {
        let response = env_set(
            &kernel,
            request(
                "token",
                "",
                EnvValueKind::Secret,
                EnvStorageScope::Agent,
                conditional,
            ),
        )
        .await;
        assert!(
            matches!(response, AdminResponseBody::Error(error) if error.contains("must not be empty"))
        );
        assert!(
            !has_effective_value(
                &kernel,
                target_owner(&kernel, None, &PrincipalId::default()).unwrap(),
                "provider",
                "token",
                EnvValueKind::Secret
            )
            .await
            .unwrap()
        );
    }
}

async fn fixture() -> (tempfile::TempDir, Arc<Kernel>) {
    let dir = tempfile::tempdir().unwrap();
    let kernel = crate::test_kernel_with_home(AstridHome::from_path(dir.path())).await;
    admin::test_support::seed_operator(&kernel).await;
    (dir, kernel)
}

fn request(
    key: &str,
    value: &str,
    kind: EnvValueKind,
    scope: EnvStorageScope,
    conditional: bool,
) -> EnvSetRequest {
    EnvSetRequest {
        principal: PrincipalId::default(),
        capsule: "provider".into(),
        key: key.into(),
        value: value.into(),
        kind,
        scope,
        append: false,
        only_if_absent: conditional,
    }
}

fn stored(response: AdminResponseBody) -> bool {
    match response {
        AdminResponseBody::Success(value) => value["stored"].as_bool().unwrap(),
        other => panic!("unexpected response: {other:?}"),
    }
}

fn default_success(response: AdminResponseBody) {
    match response {
        AdminResponseBody::Success(value) => assert_eq!(value, serde_json::json!({})),
        other => panic!("unexpected response: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn defaults_preserve_same_kind_in_both_scopes_but_ignore_wrong_kind() {
    let (_dir, kernel) = fixture().await;
    for scope in [EnvStorageScope::Agent, EnvStorageScope::Shared] {
        for existing_kind in [EnvValueKind::Text, EnvValueKind::Secret] {
            for requested_kind in [EnvValueKind::Text, EnvValueKind::Secret] {
                let key = format!("key-{scope:?}-{existing_kind:?}-{requested_kind:?}");
                assert!(stored(
                    env_set(
                        &kernel,
                        request(&key, "operator", existing_kind, scope, false)
                    )
                    .await
                ));
                default_success(
                    env_set(
                        &kernel,
                        request(
                            &key,
                            "default",
                            requested_kind,
                            EnvStorageScope::Agent,
                            true,
                        ),
                    )
                    .await,
                );
                let overlay = env_scope(
                    &kernel,
                    &PrincipalId::default(),
                    "provider",
                    requested_kind,
                    EnvStorageScope::Agent,
                )
                .unwrap();
                let actual = match requested_kind {
                    EnvValueKind::Text => {
                        astrid_storage::env::get_env(&overlay, &key).await.unwrap()
                    },
                    EnvValueKind::Secret => astrid_storage::env::get_secret(&overlay, &key)
                        .await
                        .unwrap(),
                };
                let expected = if existing_kind != requested_kind {
                    Some("default")
                } else if scope == EnvStorageScope::Agent {
                    Some("operator")
                } else {
                    None
                };
                assert_eq!(actual.as_deref(), expected);
                let original = env_scope(
                    &kernel,
                    &PrincipalId::default(),
                    "provider",
                    existing_kind,
                    scope,
                )
                .unwrap();
                let value = match existing_kind {
                    EnvValueKind::Text => {
                        astrid_storage::env::get_env(&original, &key).await.unwrap()
                    },
                    EnvValueKind::Secret => astrid_storage::env::get_secret(&original, &key)
                        .await
                        .unwrap(),
                };
                assert_eq!(value.as_deref(), Some("operator"));
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_default_and_explicit_write_always_preserve_operator_value() {
    let (_dir, kernel) = fixture().await;
    for index in 0..16 {
        let key = format!("concurrent-{index}");
        let (default, explicit) = tokio::join!(
            env_set(
                &kernel,
                request(
                    &key,
                    "default",
                    EnvValueKind::Text,
                    EnvStorageScope::Agent,
                    true
                )
            ),
            env_set(
                &kernel,
                request(
                    &key,
                    "operator",
                    EnvValueKind::Text,
                    EnvStorageScope::Agent,
                    false
                )
            ),
        );
        default_success(default);
        assert!(stored(explicit));
        let store = env_scope(
            &kernel,
            &PrincipalId::default(),
            "provider",
            EnvValueKind::Text,
            EnvStorageScope::Agent,
        )
        .unwrap();
        assert_eq!(
            astrid_storage::env::get_env(&store, &key)
                .await
                .unwrap()
                .as_deref(),
            Some("operator")
        );
    }
}

#[test]
fn default_write_uses_write_authority_and_redacts_audit_value() {
    let principal = PrincipalId::default();
    let request = AdminRequestKind::EnvSetIfAbsent {
        principal: principal.clone(),
        capsule: "provider".into(),
        key: "token".into(),
        value: "sensitive-test-value".into(),
        kind: EnvValueKind::Secret,
    };
    let scope = admin::resolve_admin_scope(&request, &principal);
    assert_eq!(
        admin::required_capability_for_admin_request(&request, scope),
        "self:env:write"
    );
    let other = PrincipalId::new("other").unwrap();
    let scope = admin::resolve_admin_scope(&request, &other);
    assert_eq!(
        admin::required_capability_for_admin_request(&request, scope),
        "env:write"
    );
    let audit = admin::sanitize_admin_audit_params(&request)
        .unwrap()
        .to_string();
    assert!(!audit.contains("sensitive-test-value"));
    assert!(audit.contains("redacted"));
}

#[tokio::test]
async fn parked_environment_write_keeps_the_admitted_target_owner() {
    let (_dir, kernel) = fixture().await;
    let principal = PrincipalId::new("env-owner").unwrap();
    let first = PrincipalUid::from_bytes([31; 32]);
    let next = PrincipalUid::from_bytes([32; 32]);
    kernel
        .principal_directory
        .register(principal.clone(), first)
        .unwrap();
    let mut authority = crate::kernel_router::authorize_request(
        &kernel,
        &PrincipalId::default(),
        None,
        "env:write",
    )
    .unwrap();
    authority.effect_target = Some((principal.clone(), first));
    let mut change = request(
        "OWNED_KEY",
        "private",
        EnvValueKind::Text,
        EnvStorageScope::Agent,
        false,
    );
    change.principal = principal.clone();
    let lock = kernel.admin_write_lock.lock().await;
    let mut write = std::pin::pin!(super::env_set(&kernel, Some(&authority), change));
    tokio::select! {
        biased;
        _ = &mut write => panic!("environment write completed before getting the lock"),
        () = std::future::ready(()) => {}
    }
    kernel
        .principal_directory
        .rename(
            first,
            &principal,
            PrincipalId::new("previous-owner").unwrap(),
        )
        .unwrap();
    kernel
        .principal_directory
        .register(principal.clone(), next)
        .unwrap();
    drop(lock);
    assert!(
        matches!(write.await, AdminResponseBody::Error(error) if error.contains("changed owners"))
    );
    assert!(matches!(
        super::env_list(
            &kernel,
            Some(&authority),
            principal,
            Some("provider".into())
        )
        .await,
        AdminResponseBody::Error(_)
    ));
    for uid in [first, next] {
        let scope = super::env_scope(
            &kernel,
            uid,
            "provider",
            EnvValueKind::Text,
            EnvStorageScope::Agent,
        )
        .unwrap();
        assert!(
            astrid_storage::env::get_env(&scope, "OWNED_KEY")
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn runtime_published_during_refresh_keeps_ticket_when_reload_fails() {
    use astrid_capsule::capsule::{Capsule, CapsuleState};
    use astrid_capsule::context::CapsuleContext;
    use astrid_capsule::error::CapsuleResult;
    use astrid_capsule::manifest::CapsuleManifest;
    use astrid_capsule::registry::WasmHash;

    struct CapsuleWithoutSource {
        id: CapsuleId,
        manifest: CapsuleManifest,
    }

    #[async_trait::async_trait]
    impl Capsule for CapsuleWithoutSource {
        fn id(&self) -> &CapsuleId {
            &self.id
        }
        fn manifest(&self) -> &CapsuleManifest {
            &self.manifest
        }
        fn state(&self) -> CapsuleState {
            CapsuleState::Ready
        }
        async fn load(&mut self, _: &CapsuleContext) -> CapsuleResult<()> {
            Ok(())
        }
        async fn unload(&mut self) -> CapsuleResult<()> {
            Ok(())
        }
    }

    let (_dir, kernel) = fixture().await;
    let principal = PrincipalId::default();
    let id = CapsuleId::new("provider").unwrap();
    let view = kernel.lock_capsule_view(&principal, &id).await;
    let mut write = std::pin::pin!(env_set(
        &kernel,
        request(
            "VALUE",
            "new",
            EnvValueKind::Text,
            EnvStorageScope::Agent,
            false
        ),
    ));
    let wait_for_ticket = async {
        while kernel.env_refresh_pending.is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    };
    tokio::select! {
        biased;
        _ = &mut write => panic!("refresh completed while the capsule view was locked"),
        observed = tokio::time::timeout(std::time::Duration::from_secs(5), wait_for_ticket) => {
            observed.expect("environment write must publish a refresh ticket");
        }
    }
    assert_eq!(kernel.env_refresh_pending.len(), 1);
    kernel
        .capsules
        .write()
        .await
        .register_principal_runtime(
            Box::new(CapsuleWithoutSource {
                id: id.clone(),
                manifest: CapsuleManifest::default(),
            }),
            WasmHash::from_raw("env-refresh-test"),
            &principal,
            kernel.principal_directory.uid_for(&principal).unwrap(),
        )
        .unwrap();
    drop(view);

    let result = write.await;
    assert!(
        matches!(result, AdminResponseBody::Error(error) if error.contains("has no source directory"))
    );
    assert_eq!(kernel.env_refresh_pending.len(), 1);
}

#[tokio::test]
async fn absent_capsule_settles_refresh_but_explicit_reload_reports_missing() {
    let (_dir, kernel) = fixture().await;
    let principal = PrincipalId::default();
    let id = CapsuleId::new("provider").unwrap();
    let result = env_set(
        &kernel,
        request(
            "VALUE",
            "new",
            EnvValueKind::Text,
            EnvStorageScope::Agent,
            false,
        ),
    )
    .await;
    assert!(matches!(result, AdminResponseBody::Success(_)));
    assert!(kernel.env_refresh_pending.is_empty());
    let error = kernel
        .reload_one_capsule(&id, &principal)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("was not found"), "{error}");
}
