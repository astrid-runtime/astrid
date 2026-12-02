//! Acceptance tests for per-device capability scope on pairing.
//!
//! These drive the kernel/handler path end-to-end with a real `Kernel`,
//! disk-backed profiles, and the same authorization snapshot as the IPC router.
//! They prove the no-escalation guarantees the feature exists to provide:
//!
//! * a `use-only` device cannot mint pair-tokens (cap-gate denial), but the
//!   same principal can from a full device;
//! * an over-broad requested scope is rejected at issue time (subset check);
//! * a scoped issuer is denied minting a `Full` token (full-mint gate) and the
//!   stored child scope inherits the issuer's denies (monotonic narrowing);
//! * list/revoke round-trip, and a revoked device fails closed at the gate;
//! * audit params carry the scope / `key_id` but never a raw key or token.
//!
//! The HTTP-bearer half of the cross-transport guarantees lives in the gateway
//! crate's `tests/router.rs`; the socket/kernel half is here plus the existing
//! `enforcement_tests` device-scope cases.

use std::fs;
use std::sync::Arc;

use astrid_core::dirs::AstridHome;
use astrid_core::identity::PrincipalUid;
use astrid_core::principal::PrincipalId;
use astrid_core::profile::{
    AuthMethod, DeviceKey, DeviceScope, PrincipalProfile, device_key_id_fingerprint,
};
use astrid_events::kernel_api::{AdminRequestKind, AdminResponseBody, DeviceKeyInfo, PairScopeArg};
use tempfile::TempDir;

use super::handlers;
use crate::Kernel;
use crate::pair_token::DurablePairTokenStore;

mod profile_binding;

async fn fixture() -> (TempDir, Arc<Kernel>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = AstridHome::from_path(dir.path());
    let kernel = crate::test_kernel_with_home(home).await;
    (dir, kernel)
}

fn pid(name: &str) -> PrincipalId {
    PrincipalId::new(name).unwrap()
}

/// Seed `principal` holding `grants`, enabled, with the supplied device keys.
fn seed(kernel: &Arc<Kernel>, principal: &PrincipalId, grants: &[&str], devices: Vec<DeviceKey>) {
    seed_policy(kernel, principal, grants, &[], devices);
}

fn seed_policy(
    kernel: &Arc<Kernel>,
    principal: &PrincipalId,
    grants: &[&str],
    revokes: &[&str],
    devices: Vec<DeviceKey>,
) {
    let mut profile = PrincipalProfile {
        grants: grants.iter().map(|g| (*g).to_string()).collect(),
        revokes: revokes.iter().map(|r| (*r).to_string()).collect(),
        enabled: true,
        ..Default::default()
    };
    if !devices.is_empty() {
        profile.auth.methods.push(AuthMethod::Keypair);
        profile.auth.public_keys = devices;
    }
    let path = PrincipalProfile::path_for(&kernel.astrid_home, principal);
    profile.save_to_path(&path).expect("seed profile");
    kernel.profile_cache.invalidate(principal);
    let uid = PrincipalUid::from_bytes(*blake3::hash(principal.as_str().as_bytes()).as_bytes());
    kernel
        .principal_directory
        .register(principal.clone(), uid)
        .expect("register seeded principal identity");
}

/// Read a principal's profile back from disk (post-mutation assertions).
fn load(kernel: &Arc<Kernel>, principal: &PrincipalId) -> PrincipalProfile {
    let path = PrincipalProfile::path_for(&kernel.astrid_home, principal);
    PrincipalProfile::load_from_path(&path).expect("load profile")
}

fn full_device(seed_byte: char) -> DeviceKey {
    DeviceKey::new(seed_byte.to_string().repeat(64), DeviceScope::Full, None, 0)
}

fn scoped_device(seed_byte: char, allow: &[&str], deny: &[&str]) -> DeviceKey {
    DeviceKey::new(
        seed_byte.to_string().repeat(64),
        DeviceScope::Scoped {
            allow: allow.iter().map(|s| (*s).to_string()).collect(),
            deny: deny.iter().map(|s| (*s).to_string()).collect(),
        },
        None,
        0,
    )
}

fn issue(scope: PairScopeArg) -> AdminRequestKind {
    AdminRequestKind::PairDeviceIssue {
        expires_secs: Some(300),
        label: Some("dev".into()),
        scope,
    }
}

async fn assert_missing_device_rejects_broad_mints(
    kernel: &Arc<Kernel>,
    caller: &PrincipalId,
    device_key_id: &str,
) {
    for scope in [
        PairScopeArg::Full,
        PairScopeArg::Explicit {
            allow: vec!["*".into()],
            deny: vec![],
        },
    ] {
        let response =
            handlers::dispatch_with_device(kernel, caller, Some(device_key_id), issue(scope)).await;
        assert!(
            matches!(response, AdminResponseBody::Error(_)),
            "a missing issuer device must not mint broad authority: {response:?}"
        );
    }
}

// ── Criterion 2: a full device (full-principal) can re-issue ──────────

#[tokio::test(flavor = "multi_thread")]
async fn full_device_can_issue_full_token() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("full_issuer");
    // `self:*` subsumes both the issue cap and the full-mint admin cap.
    seed(&kernel, &caller, &["self:*"], vec![]);

    let resp =
        handlers::dispatch_with_device(&kernel, &caller, None, issue(PairScopeArg::Full)).await;
    assert!(
        matches!(resp, AdminResponseBody::PairToken(_)),
        "a full-authority principal must be able to mint a Full token: {resp:?}"
    );
}

// ── Criterion 7: full-mint gate — a Scoped-only issuer is denied Full ─

#[tokio::test(flavor = "multi_thread")]
async fn scoped_device_cannot_mint_full_even_when_admin_cap_admitted() {
    // No-escalation: a device authenticating under its OWN scope cannot mint a
    // Full (unattenuated) child — even a degenerate `allow self:*, deny []`
    // scope that admits every cap. A Full child applies NO attenuation, so it
    // would escape the issuer's denies (deny-inheritance only narrows scoped
    // children). Minting "no restrictions" requires the issuer to itself be
    // unattenuated; a scoped device must mint a scoped child instead.
    let (_dir, kernel) = fixture().await;
    let caller = pid("scoped_issuer");
    let dev = scoped_device('a', &["self:*"], &[]); // effectively allow-all
    let dev_id = dev.key_id.clone();
    seed(&kernel, &caller, &["self:*"], vec![dev]);

    let resp =
        handlers::dispatch_with_device(&kernel, &caller, Some(&dev_id), issue(PairScopeArg::Full))
            .await;
    match resp {
        AdminResponseBody::Error(msg) => assert!(
            msg.contains("scoped device cannot mint a full-scope"),
            "a scoped device must be denied a Full mint on scoped-ness grounds: {msg}"
        ),
        other => panic!("scoped issuer must be denied a Full mint, got: {other:?}"),
    }

    // It CAN, however, mint a scoped child (the deny-inheritance path).
    let ok = issue(PairScopeArg::Explicit {
        allow: vec!["self:*".into()],
        deny: vec![],
    });
    let resp = handlers::dispatch_with_device(&kernel, &caller, Some(&dev_id), ok).await;
    assert!(
        matches!(resp, AdminResponseBody::PairToken(_)),
        "a scoped device must still be able to mint a scoped child: {resp:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn non_admin_principal_denied_full_mint() {
    // The admin-cap gate, reachable only for an UNATTENUATED issuer (no device
    // scope / Full device): a principal that holds the issue cap `self:auth:pair`
    // but NOT `self:auth:pair:admin` cannot mint a Full token — it may only mint
    // scoped ones.
    let (_dir, kernel) = fixture().await;
    let caller = pid("issue_only");
    seed(&kernel, &caller, &["self:auth:pair"], vec![]);

    let resp =
        handlers::dispatch_with_device(&kernel, &caller, None, issue(PairScopeArg::Full)).await;
    match resp {
        AdminResponseBody::Error(msg) => assert!(
            msg.contains("self:auth:pair:admin"),
            "full-mint denial must name the admin cap: {msg}"
        ),
        other => panic!("a non-admin principal must be denied a Full mint, got: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_cap_without_base_pair_capability_cannot_issue_full_token() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("pair_admin_without_base");
    seed(&kernel, &caller, &["self:auth:pair:admin"], vec![]);

    let resp =
        handlers::dispatch_with_device(&kernel, &caller, None, issue(PairScopeArg::Full)).await;
    match resp {
        AdminResponseBody::Error(msg) => assert!(
            msg.contains("requires self:auth:pair,"),
            "pair-admin without the base pair capability must fail the base gate: {msg}"
        ),
        other => {
            panic!(
                "pair-admin without the base pair cap must be denied a Full mint, got: {other:?}"
            )
        },
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn full_scope_device_can_mint_full() {
    // The common case is unchanged: a `full`-preset device (DeviceScope::Full,
    // NOT Scoped) whose principal holds the admin cap mints Full fine.
    let (_dir, kernel) = fixture().await;
    let caller = pid("full_device_issuer");
    let dev = full_device('a');
    let dev_id = dev.key_id.clone();
    seed(&kernel, &caller, &["self:*"], vec![dev]);

    let resp =
        handlers::dispatch_with_device(&kernel, &caller, Some(&dev_id), issue(PairScopeArg::Full))
            .await;
    assert!(
        matches!(resp, AdminResponseBody::PairToken(_)),
        "a full-scope device can mint Full: {resp:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_or_revoked_issuer_device_cannot_mint_broad_authority() {
    let (_dir, kernel) = fixture().await;

    let unknown_caller = pid("unknown_issuer_device");
    seed(&kernel, &unknown_caller, &["*"], vec![]);
    assert_missing_device_rejects_broad_mints(&kernel, &unknown_caller, "0000000000000000").await;
    assert_missing_device_rejects_broad_mints(&kernel, &unknown_caller, "not-a-key-id").await;

    let revoked_caller = pid("revoked_issuer_device");
    let revoked_device = full_device('f');
    let revoked_id = revoked_device.key_id.clone();
    seed(&kernel, &revoked_caller, &["*"], vec![revoked_device]);
    let response = handlers::dispatch(
        &kernel,
        &revoked_caller,
        AdminRequestKind::PairDeviceRevoke {
            principal: revoked_caller.clone(),
            key_id: revoked_id.clone(),
        },
    )
    .await;
    assert!(matches!(
        response,
        AdminResponseBody::PairDeviceRevoked { .. }
    ));
    assert_missing_device_rejects_broad_mints(&kernel, &revoked_caller, &revoked_id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn universal_scoped_mint_requires_effective_admin_capability() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("universal_scope_without_admin");
    seed_policy(&kernel, &caller, &["*"], &["self:auth:pair:admin"], vec![]);

    let req = issue(PairScopeArg::Explicit {
        allow: vec!["*".into()],
        deny: vec![],
    });
    let resp = handlers::dispatch_with_device(&kernel, &caller, None, req).await;
    match resp {
        AdminResponseBody::Error(msg) => assert!(
            msg.contains("universal `*`") && msg.contains("self:auth:pair:admin"),
            "universal scoped denial must name both the scope and required capability: {msg}"
        ),
        other => panic!("universal scoped mint without pair-admin must reject, got: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn universal_scoped_mint_is_accepted_with_admin_capability() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("universal_scope_with_admin");
    let dev = scoped_device('a', &["*"], &[]);
    let dev_id = dev.key_id.clone();
    seed(&kernel, &caller, &["*"], vec![dev]);

    let req = issue(PairScopeArg::Explicit {
        allow: vec!["*".into()],
        deny: vec![],
    });
    let resp = handlers::dispatch_with_device(&kernel, &caller, Some(&dev_id), req).await;
    assert!(
        matches!(resp, AdminResponseBody::PairToken(_)),
        "an issuer effectively holding pair-admin may mint a universal scoped device: {resp:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn scoped_issuer_cannot_bypass_admin_gate_with_universal_allow() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("attenuated_universal_issuer");
    let dev = scoped_device('a', &["*"], &["self:auth:pair:admin"]);
    let dev_id = dev.key_id.clone();
    seed(&kernel, &caller, &["*"], vec![dev]);

    let req = issue(PairScopeArg::Explicit {
        allow: vec!["*".into()],
        deny: vec![],
    });
    let resp = handlers::dispatch_with_device(&kernel, &caller, Some(&dev_id), req).await;
    match resp {
        AdminResponseBody::Error(msg) => assert!(
            msg.contains("self:auth:pair:admin"),
            "attenuated issuer denial must name the missing effective capability: {msg}"
        ),
        other => panic!("attenuated scoped issuer must not mint universal scope, got: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn use_only_scope_does_not_require_admin_capability() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("self_scope_without_admin");
    seed_policy(
        &kernel,
        &caller,
        &["self:*"],
        &["self:auth:pair:admin"],
        vec![],
    );

    let req = issue(PairScopeArg::Preset {
        name: "use-only".into(),
    });
    let resp = handlers::dispatch_with_device(&kernel, &caller, None, req).await;
    assert!(
        matches!(resp, AdminResponseBody::PairToken(_)),
        "self:* must remain an ordinary subset-checked scoped grant: {resp:?}"
    );
}

// ── Criterion 3: over-broad requested scope rejected at issue time ────

#[tokio::test(flavor = "multi_thread")]
async fn over_broad_scope_rejected_at_issue() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("narrow_issuer");
    // Holds only `self:auth:pair` (the issue cap) and `self:capsule:reload`.
    // It does NOT hold `self:capsule:install`, so requesting it must reject.
    seed(
        &kernel,
        &caller,
        &["self:auth:pair", "self:capsule:reload"],
        vec![],
    );

    let req = issue(PairScopeArg::Explicit {
        allow: vec!["self:capsule:install".into()],
        deny: vec![],
    });
    let resp = handlers::dispatch_with_device(&kernel, &caller, None, req).await;
    match resp {
        AdminResponseBody::Error(msg) => assert!(
            msg.contains("exceeds your authority") || msg.contains("self:capsule:install"),
            "over-broad scope must be rejected by the subset check: {msg}"
        ),
        other => panic!("over-broad scope must reject, got: {other:?}"),
    }

    // A scope the issuer DOES hold is accepted.
    let ok = issue(PairScopeArg::Explicit {
        allow: vec!["self:capsule:reload".into()],
        deny: vec![],
    });
    let resp = handlers::dispatch_with_device(&kernel, &caller, None, ok).await;
    assert!(
        matches!(resp, AdminResponseBody::PairToken(_)),
        "a held scope must be accepted: {resp:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn malformed_explicit_patterns_are_rejected_before_persistence() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("malformed_scope_issuer");
    seed(&kernel, &caller, &["self:*"], vec![]);

    for scope in [
        PairScopeArg::Explicit {
            allow: vec!["self:capsule;install".into()],
            deny: vec![],
        },
        PairScopeArg::Explicit {
            allow: vec!["self:capsule:reload".into()],
            deny: vec!["self:capsule;install".into()],
        },
    ] {
        let response = handlers::dispatch_with_device(&kernel, &caller, None, issue(scope)).await;
        match response {
            AdminResponseBody::Error(message) => assert!(
                message.contains("invalid device scope capability pattern"),
                "canonical capability validation must reject the scope: {message}"
            ),
            other => panic!("malformed explicit scope must reject, got: {other:?}"),
        }
    }

    let store = DurablePairTokenStore::new(
        kernel
            .principal_store
            .as_ref()
            .expect("principal store")
            .kv(),
    )
    .expect("pair-token storage");
    assert!(
        store
            .list()
            .await
            .expect("load pair-token store")
            .is_empty(),
        "invalid allow or deny patterns must never be persisted"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn valid_explicit_allow_and_deny_survive_issue_and_redeem() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("explicit_scope_issuer");
    seed(
        &kernel,
        &caller,
        &["self:auth:pair", "self:capsule:reload"],
        vec![],
    );
    let response = handlers::dispatch_with_device(
        &kernel,
        &caller,
        None,
        issue(PairScopeArg::Explicit {
            allow: vec!["self:capsule:reload".into()],
            deny: vec!["self:capsule:install".into()],
        }),
    )
    .await;
    let token = match response {
        AdminResponseBody::PairToken(token) => token.token,
        other => panic!("valid explicit scope must issue, got: {other:?}"),
    };
    assert!(
        token.starts_with("astrid_pair_"),
        "pair authority must be carried by the typed BLAKE3-era token"
    );

    let public_key = "d".repeat(64);
    let response = handlers::dispatch(
        &kernel,
        &PrincipalId::default(),
        AdminRequestKind::PairDeviceRedeem {
            token,
            public_key: public_key.clone(),
        },
    )
    .await;
    assert!(matches!(response, AdminResponseBody::PairTokenRedeemed(_)));

    let profile = load(&kernel, &caller);
    let child = profile
        .auth
        .device_by_key_id(&device_key_id_fingerprint(&public_key))
        .expect("redeemed device");
    assert_eq!(
        child.scope,
        DeviceScope::Scoped {
            allow: vec!["self:capsule:reload".into()],
            deny: vec!["self:capsule:install".into()],
        }
    );
    let redeemed_key_id = child.key_id.clone();
    drop(profile);

    let response = handlers::dispatch(
        &kernel,
        &caller,
        AdminRequestKind::PairDeviceRevoke {
            principal: caller.clone(),
            key_id: redeemed_key_id.clone(),
        },
    )
    .await;
    match response {
        AdminResponseBody::PairDeviceRevoked { key_id, .. } => {
            assert_eq!(key_id, redeemed_key_id);
        },
        other => panic!("redeemed BLAKE3 device identity must revoke, got: {other:?}"),
    }
    assert!(
        load(&kernel, &caller)
            .auth
            .device_by_key_id(&redeemed_key_id)
            .is_none(),
        "revoked redeemed device must no longer authorize"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn pairing_preserves_a_live_registration_and_rotates_after_revocation() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("device_registration");
    seed(&kernel, &caller, &["self:*"], vec![]);
    let mut legacy = load(&kernel, &caller);
    legacy.profile_version = 1;
    legacy
        .save(&kernel.astrid_home, &caller)
        .expect("save v1 profile");
    let public_key = "d".repeat(64);
    let key_id = device_key_id_fingerprint(&public_key);
    let redeem = async || {
        let response = handlers::dispatch(&kernel, &caller, issue(PairScopeArg::Full)).await;
        let AdminResponseBody::PairToken(token) = response else {
            panic!("pair token issue failed: {response:?}");
        };
        let response = handlers::dispatch(
            &kernel,
            &PrincipalId::default(),
            AdminRequestKind::PairDeviceRedeem {
                token: token.token,
                public_key: public_key.clone(),
            },
        )
        .await;
        let AdminResponseBody::PairTokenRedeemed(paired) = response else {
            panic!("pair token redeem failed: {response:?}");
        };
        assert_eq!(paired.principal, caller);
        assert_eq!(
            paired.principal_uid,
            Some(kernel.principal_directory.uid_for(&caller).unwrap())
        );
        assert_eq!(paired.key_id, key_id);
        let saved = load(&kernel, &caller)
            .auth
            .device_by_key_id(&key_id)
            .expect("device on disk")
            .registration_id
            .expect("fresh registration");
        assert_eq!(paired.registration_id, Some(saved));
        saved
    };
    let original = redeem().await;
    assert_eq!(redeem().await, original);
    let response = handlers::dispatch(
        &kernel,
        &caller,
        AdminRequestKind::PairDeviceRevoke {
            principal: caller.clone(),
            key_id: key_id.clone(),
        },
    )
    .await;
    assert!(matches!(
        response,
        AdminResponseBody::PairDeviceRevoked { .. }
    ));
    assert_ne!(redeem().await, original);
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_pair_provisioning_does_not_burn_the_token() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("retryable-pair");
    seed(&kernel, &caller, &["self:*"], vec![]);

    let issued =
        handlers::dispatch_with_device(&kernel, &caller, None, issue(PairScopeArg::Full)).await;
    let token = match issued {
        AdminResponseBody::PairToken(value) => value.token,
        other => panic!("pair-token issue must succeed: {other:?}"),
    };

    // Leave the valid profile in place for issuance, then corrupt it before
    // redeem. This exercises fallible preparation after the token has been
    // claimed, but before the claim is committed or released.
    let profile_path = PrincipalProfile::path_for(&kernel.astrid_home, &caller);
    let original = fs::read(&profile_path).expect("read seeded profile");
    fs::write(&profile_path, b"not valid profile toml").expect("inject profile failure");
    let public_key = "d".repeat(64);
    let failed = handlers::dispatch(
        &kernel,
        &PrincipalId::default(),
        AdminRequestKind::PairDeviceRedeem {
            token: token.clone(),
            public_key: public_key.clone(),
        },
    )
    .await;
    assert!(
        matches!(failed, AdminResponseBody::Error(_)),
        "profile load failure must fail the first redeem: {failed:?}"
    );

    let store = DurablePairTokenStore::new(
        kernel
            .principal_store
            .as_ref()
            .expect("principal store")
            .kv(),
    )
    .expect("pair-token storage");
    assert_eq!(
        store
            .list()
            .await
            .expect("read pair token after failure")
            .len(),
        1,
        "a provisioning failure must leave the pair token available for retry"
    );

    fs::write(&profile_path, original).expect("restore profile after injected failure");
    let retried = handlers::dispatch(
        &kernel,
        &PrincipalId::default(),
        AdminRequestKind::PairDeviceRedeem { token, public_key },
    )
    .await;
    assert!(
        matches!(retried, AdminResponseBody::PairTokenRedeemed(_)),
        "the same pair token must remain retryable after provisioning failure: {retried:?}"
    );
    assert!(
        store
            .list()
            .await
            .expect("read consumed pair token")
            .is_empty(),
        "successful retry consumes the pair token exactly once"
    );
}

// ── Coordinator correction: deny-inheritance (monotonic narrowing) ────

#[tokio::test(flavor = "multi_thread")]
async fn scoped_issuer_child_inherits_issuer_denies() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("deny_inheriting_issuer");
    // The issuer authenticates with a scoped device: allow self:*, deny
    // self:capsule:install. It holds self:auth:pair (issue cap) via self:*.
    let dev = scoped_device('a', &["self:*"], &["self:capsule:install"]);
    let dev_id = dev.key_id.clone();
    seed(&kernel, &caller, &["self:*"], vec![dev]);
    let authorization =
        crate::kernel_router::authorize_request(&kernel, &caller, Some(&dev_id), "self:auth:pair")
            .expect("authorize pair issuance");
    // An updated policy relaxes one restriction and introduces another.
    // Neither snapshot alone describes the scope that may be minted.
    let mut updated = load(&kernel, &caller);
    updated.auth.public_keys[0].scope = DeviceScope::Scoped {
        allow: vec!["self:*".into()],
        deny: vec!["self:capsule:remove".into()],
    };
    updated.save(&kernel.astrid_home, &caller).unwrap();
    kernel.profile_cache.invalidate(&caller);
    // The issuer requests a broad child: allow self:*. The stored child scope
    // must inherit the issuer's deny (self:capsule:install) so the child can
    // never exceed the parent on that cap.
    let req = issue(PairScopeArg::Explicit {
        allow: vec!["self:*".into()],
        deny: vec![],
    });
    let resp = handlers::dispatch_authorized(&kernel, &authorization, req).await;
    let token = match resp {
        AdminResponseBody::PairToken(t) => t.token,
        other => panic!("issue must succeed (allow self:* ⊆ issuer self:*): {other:?}"),
    };

    // Redeem to materialise the child device and inspect its stored scope.
    let pubkey = "c".repeat(64);
    let redeem = AdminRequestKind::PairDeviceRedeem {
        token,
        public_key: pubkey.clone(),
    };
    let resp = handlers::dispatch(&kernel, &PrincipalId::default(), redeem).await;
    assert!(
        matches!(resp, AdminResponseBody::PairTokenRedeemed(_)),
        "redeem must succeed: {resp:?}"
    );

    let profile = load(&kernel, &caller);
    let key_id = device_key_id_fingerprint(&pubkey);
    let child = profile
        .auth
        .device_by_key_id(&key_id)
        .expect("child device registered");
    match &child.scope {
        DeviceScope::Scoped { allow, deny } => {
            assert!(allow.iter().any(|a| a == "self:*"), "child keeps its allow");
            assert!(
                deny.iter().any(|d| d == "self:capsule:remove"),
                "child inherits current policy"
            );
            assert!(
                deny.iter().any(|d| d == "self:capsule:install"),
                "child must inherit the issuer's deny: {deny:?}"
            );
        },
        DeviceScope::Full => panic!("child must be Scoped, not Full"),
    }
}

#[tokio::test]
async fn queued_pair_issue_cannot_mint_after_issuer_removal() {
    queued_pair_denial(
        |profile| profile.auth.public_keys.clear(),
        "outside the authenticating device",
    )
    .await;
}

#[tokio::test]
async fn queued_pair_issue_cannot_mint_after_principal_disable() {
    queued_pair_denial(|profile| profile.enabled = false, "is disabled").await;
}

#[tokio::test]
async fn queued_pair_issue_cannot_mint_after_scope_narrows() {
    queued_pair_denial(
        |profile| {
            profile.auth.public_keys[0].scope = scoped_device('a', &["self:auth:pair"], &[]).scope;
        },
        "requested device scope exceeds",
    )
    .await;
}

#[tokio::test]
async fn queued_pair_issue_cannot_mint_after_the_same_key_is_repaired() {
    queued_pair_denial(
        |profile| {
            let replacement = scoped_device('a', &["self:*"], &[]);
            let previous = &mut profile.auth.public_keys[0];
            assert_eq!(previous.key_id, replacement.key_id);
            assert_ne!(previous.registration_id, replacement.registration_id);
            *previous = replacement;
        },
        "outside the authenticating device",
    )
    .await;
}

async fn queued_pair_denial(update: impl FnOnce(&mut PrincipalProfile), reason: &str) {
    let (_dir, kernel) = fixture().await;
    let caller = pid("queued_issuer");
    let dev = scoped_device('a', &["self:*"], &[]);
    let key = dev.key_id.clone();
    seed(&kernel, &caller, &["self:*"], vec![dev]);
    let authorization =
        crate::kernel_router::authorize_request(&kernel, &caller, Some(&key), "self:auth:pair")
            .unwrap();
    let store = DurablePairTokenStore::new(kernel.principal_store.as_ref().unwrap().kv()).unwrap();
    let guard = kernel.admin_write_lock.lock().await;
    let request = issue(PairScopeArg::Explicit {
        allow: vec!["self:*".into()],
        deny: vec![],
    });
    let mut queued = std::pin::pin!(handlers::dispatch_authorized(
        &kernel,
        &authorization,
        request
    ));
    tokio::select! {
        biased;
        result = &mut queued => panic!("pair issue completed under another writer: {result:?}"),
        () = std::future::ready(()) => {}
    }
    let mut profile = load(&kernel, &caller);
    update(&mut profile);
    // Leave the admitted profile cached: issuance must consult durable policy.
    profile.save(&kernel.astrid_home, &caller).unwrap();
    drop(guard);
    let result = queued.await;
    assert!(
        matches!(&result, AdminResponseBody::Error(message) if message.contains(reason)),
        "{result:?}"
    );
    assert!(store.list().await.unwrap().is_empty());
}

// ── Criterion 1 (socket/kernel path): use-only denied, use cap allowed ─

#[tokio::test(flavor = "multi_thread")]
async fn use_only_device_denied_pair_issue_but_holds_use_cap() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("use_only_principal");
    // use-only device: allow self:*, deny the pair caps + delegate. The
    // principal itself holds self:* (so it COULD pair from a full device).
    let dev = scoped_device(
        'a',
        &["self:*"],
        &["self:auth:pair", "self:auth:pair:admin", "delegate:self:*"],
    );
    let dev_id = dev.key_id.clone();
    seed(&kernel, &caller, &["self:*"], vec![dev]);

    // Drive the SAME `with_device_scope` attenuation the router's cap-gate
    // (`authorize_request`) applies on the socket path. The full router-path
    // denial is also proven in `enforcement_tests` via `send_admin_scoped`.
    let profile = load(&kernel, &caller);
    let groups = kernel.groups.load_full();
    let scope = profile
        .auth
        .device_by_key_id(&dev_id)
        .unwrap()
        .scope
        .clone();
    let check =
        astrid_capabilities::CapabilityCheck::new(&profile, groups.as_ref(), caller.clone())
            .with_device_scope(&scope);
    // The use cap (an allowed self cap) is admitted by the use-only device.
    assert!(
        check.require("self:capsule:reload").is_ok(),
        "use-only device must still exercise an allowed self cap"
    );
    // The pair cap is denied by the device scope even though the principal holds it.
    assert!(
        matches!(
            check.require("self:auth:pair"),
            Err(astrid_capabilities::PermissionError::DeviceScopeDenied { .. })
        ),
        "use-only device must be denied the pair cap at the gate"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn post_rename_sync_error_withholds_ack_and_invalidates_the_live_profile() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("device_owner");
    let key = full_device('a');
    let registration = key.registration_id;
    let id = key.key_id.clone();
    seed(&kernel, &caller, &["self:*"], vec![key]);
    assert!(
        kernel
            .profile_cache
            .resolve(&caller)
            .unwrap()
            .auth
            .device_by_key_id(&id)
            .is_some()
    );
    let mut session = kernel
        .device_sessions()
        .challenge(caller.clone())
        .unwrap()
        .bind(
            astrid_core::profile::DeviceKeyId::new(id.clone()).unwrap(),
            registration,
        )
        .unwrap();
    let mut revoke = std::pin::pin!(
        super::pair_device_handlers::revoke_with_failed_directory_sync(&kernel, &caller, &id)
    );
    tokio::select! {
        biased;
        _ = &mut revoke => panic!("retirement returned before the live socket drained"),
        () = session.retired() => {}
    }
    drop(session);
    let response = revoke.await;
    assert!(load(&kernel, &caller).auth.device_by_key_id(&id).is_none());
    assert!(
        matches!(response, AdminResponseBody::Error(message) if message.contains("persistence is unconfirmed"))
    );
    assert!(
        kernel
            .profile_cache
            .resolve(&caller)
            .unwrap()
            .auth
            .device_by_key_id(&id)
            .is_none()
    );
}

// ── Criterion 4: list + revoke; revoked device fails closed at the gate ─

#[tokio::test(flavor = "multi_thread")]
async fn list_and_revoke_round_trip_and_fail_closed() {
    let (_dir, kernel) = fixture().await;
    let caller = pid("device_owner");
    let full = full_device('a');
    let scoped = scoped_device('b', &["self:*"], &["self:auth:pair"]);
    let full_id = full.key_id.clone();
    let registration = scoped.registration_id;
    let scoped_id = scoped.key_id.clone();
    seed(&kernel, &caller, &["self:*"], vec![full, scoped]);

    // List returns both, with key_id + scope + label + created_at.
    let resp = handlers::dispatch(
        &kernel,
        &caller,
        AdminRequestKind::PairDeviceList {
            principal: caller.clone(),
        },
    )
    .await;
    let devices: Vec<DeviceKeyInfo> = match resp {
        AdminResponseBody::PairDeviceListed(d) => d,
        other => panic!("list must return PairDeviceListed: {other:?}"),
    };
    assert_eq!(devices.len(), 2, "both devices listed");
    assert!(devices.iter().any(|d| d.key_id == full_id));
    assert!(
        devices
            .iter()
            .any(|d| d.key_id == scoped_id && matches!(d.scope, DeviceScope::Scoped { .. })),
    );

    // Acknowledgement must follow release of the signed connection.
    let mut live = kernel
        .device_sessions()
        .challenge(caller.clone())
        .unwrap()
        .bind(
            astrid_core::profile::DeviceKeyId::new(scoped_id.clone()).unwrap(),
            registration,
        )
        .unwrap();
    let mut revoke = std::pin::pin!(handlers::dispatch(
        &kernel,
        &caller,
        AdminRequestKind::PairDeviceRevoke {
            principal: caller.clone(),
            key_id: scoped_id.clone(),
        },
    ));
    tokio::select! {
        biased;
        _ = &mut revoke => panic!("revocation acknowledged a live device session"),
        () = live.retired() => {}
    }
    drop(live);
    let resp = revoke.await;
    match resp {
        AdminResponseBody::PairDeviceRevoked { key_id, .. } => assert_eq!(key_id, scoped_id),
        other => panic!("revoke must return PairDeviceRevoked: {other:?}"),
    }

    // The device is gone from the profile; the cap-gate fails closed for it.
    let profile = load(&kernel, &caller);
    assert!(
        profile.auth.device_by_key_id(&scoped_id).is_none(),
        "revoked device removed from public_keys"
    );
    assert!(
        profile.auth.device_by_key_id(&full_id).is_some(),
        "the other device remains"
    );
    // Keypair method stays because a key remains.
    assert!(profile.auth.methods.contains(&AuthMethod::Keypair));

    // Revoking the last device drops the Keypair method.
    let resp = handlers::dispatch(
        &kernel,
        &caller,
        AdminRequestKind::PairDeviceRevoke {
            principal: caller.clone(),
            key_id: full_id.clone(),
        },
    )
    .await;
    assert!(matches!(resp, AdminResponseBody::PairDeviceRevoked { .. }));
    let profile = load(&kernel, &caller);
    assert!(profile.auth.public_keys.is_empty());
    assert!(
        !profile.auth.methods.contains(&AuthMethod::Keypair),
        "last keypair removal drops the Keypair auth method"
    );

    // Revoking an unknown key_id is a clear not-found error (fail-closed).
    let resp = handlers::dispatch(
        &kernel,
        &caller,
        AdminRequestKind::PairDeviceRevoke {
            principal: caller.clone(),
            key_id: "deadbeefdeadbeef".into(),
        },
    )
    .await;
    match resp {
        AdminResponseBody::Error(msg) => {
            assert!(msg.contains("no paired device"), "not-found error: {msg}");
        },
        other => panic!("unknown key_id must error, got: {other:?}"),
    }
}

// ── Criterion 6: audit redaction — scope/key_id but never raw key/token ─

#[test]
fn audit_params_carry_scope_and_key_id_never_raw_key_or_token() {
    use super::sanitize_admin_audit_params;

    // Issue: params carry the scope, no key, no token.
    let issue_req = AdminRequestKind::PairDeviceIssue {
        expires_secs: Some(300),
        label: Some("phone".into()),
        scope: PairScopeArg::Preset {
            name: "use-only".into(),
        },
    };
    let params = sanitize_admin_audit_params(&issue_req).expect("issue params");
    let s = params.to_string();
    assert!(s.contains("use-only"), "issue audit records the scope: {s}");
    assert!(!s.contains("public_key"), "issue audit has no raw key");
    assert!(!s.contains("\"token\""), "issue audit has no raw token");

    // List: params carry the principal only.
    let list_req = AdminRequestKind::PairDeviceList {
        principal: pid("alice"),
    };
    let params = sanitize_admin_audit_params(&list_req).expect("list params");
    let s = params.to_string();
    assert!(s.contains("alice"), "list audit records the principal");
    assert!(!s.contains("public_key"), "list audit has no key material");

    // Revoke: params carry the key_id (a non-secret fingerprint), no raw key.
    let revoke_req = AdminRequestKind::PairDeviceRevoke {
        principal: pid("alice"),
        key_id: "abc123def4567890".into(),
    };
    let params = sanitize_admin_audit_params(&revoke_req).expect("revoke params");
    let s = params.to_string();
    assert!(
        s.contains("abc123def4567890"),
        "revoke audit records key_id: {s}"
    );
    assert!(!s.contains("public_key"), "revoke audit has no raw key");

    // Redeem: token + public_key are fingerprinted, never raw.
    let redeem_req = AdminRequestKind::PairDeviceRedeem {
        token: "SUPERSECRETTOKEN".into(),
        public_key: "a".repeat(64),
    };
    let params = sanitize_admin_audit_params(&redeem_req).expect("redeem params");
    let s = params.to_string();
    assert!(
        !s.contains("SUPERSECRETTOKEN"),
        "redeem audit hides raw token: {s}"
    );
    assert!(
        !s.contains(&"a".repeat(64)),
        "redeem audit hides raw public_key"
    );
    assert!(
        s.contains("token_fingerprint"),
        "redeem audit keeps a token fp"
    );
    assert!(
        s.contains("public_key_fingerprint"),
        "redeem audit keeps a key fp"
    );
}

// ── Criterion 5: legacy bare keys load as Full devices (profile level) ─

#[test]
fn legacy_bare_public_keys_load_as_full_devices() {
    // A profile.toml written with legacy bare `ed25519:<hex>` strings (or bare
    // hex) in `public_keys` must load as Full-scope devices — zero behaviour
    // change for principals that predate per-device scope.
    let toml = format!(
        "profile_version = {}\n\
         enabled = true\n\
         groups = [\"agent\"]\n\
         [auth]\n\
         methods = [\"keypair\"]\n\
         public_keys = [\"ed25519:{}\", \"{}\"]\n",
        astrid_core::profile::CURRENT_PROFILE_VERSION,
        "a".repeat(64),
        "b".repeat(64),
    );
    let profile: PrincipalProfile = toml::from_str(&toml).expect("legacy profile parses");
    assert_eq!(profile.auth.public_keys.len(), 2);
    for dev in &profile.auth.public_keys {
        assert_eq!(
            dev.scope,
            DeviceScope::Full,
            "legacy bare key must migrate to Full scope"
        );
    }
}

#[cfg(unix)]
mod restart;

#[tokio::test]
async fn completed_revocation_cannot_replay_a_leftover_pair_activation() {
    use crate::pair_token::{DurablePairToken, PairActivation, hash_token, now_epoch};

    let (_temp, kernel) = fixture().await;
    let caller = pid("pending_activation_owner");
    seed(
        &kernel,
        &caller,
        &["self:auth:pair"],
        vec![full_device('b')],
    );
    let previous = load(&kernel, &caller);
    let device = full_device('a');
    let key = device.key_id.clone();
    let mut updated = previous.clone();
    updated.add_device(device);
    let row = DurablePairToken {
        token_hash: hash_token("activation awaiting retirement"),
        principal_uid: kernel.principal_directory.uid_for(&caller).unwrap(),
        expires_at_epoch: now_epoch().saturating_add(300),
        issued_at_epoch: now_epoch(),
        label: None,
        scope: DeviceScope::Full,
    };
    let activation =
        PairActivation::new(row.clone(), key.clone(), previous.clone(), updated.clone());
    let store = DurablePairTokenStore::new(kernel.principal_store.as_ref().unwrap().kv()).unwrap();
    assert!(store.issue(&row).await.unwrap());
    assert!(store.reserve_if_unchanged(&row).await.unwrap());
    assert!(store.commit_activation(&activation).await.unwrap());
    assert!(
        kernel
            .profile_cache
            .publish_pair_activation(&caller, &previous, &updated)
            .unwrap()
    );

    let reply = handlers::dispatch(
        &kernel,
        &caller,
        AdminRequestKind::PairDeviceRevoke {
            principal: caller.clone(),
            key_id: key,
        },
    )
    .await;
    assert!(
        matches!(reply, AdminResponseBody::PairDeviceRevoked { .. }),
        "{reply:?}"
    );
    assert_eq!(load(&kernel, &caller), previous);
    store
        .recover_activations(
            &kernel.principal_directory,
            &kernel.profile_cache,
            &kernel.capabilities,
        )
        .await
        .unwrap();
    assert_eq!(load(&kernel, &caller), previous);
}
