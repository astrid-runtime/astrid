use std::path::Path;
use std::sync::Arc;

use astrid_core::principal::PrincipalId;
use astrid_core::profile::{CapabilityPattern, GroupName, PrincipalProfile};
use astrid_events::kernel_api::AdminResponseBody;
use tracing::info;

use super::super::agent_delete::reserve_install_exclusion;
use super::super::handlers::{
    AGENT_IDENTITY_PLATFORM, err_bad_input, err_internal, err_profile, principal_profile_path,
    require_principal_exists, success_json,
};
use super::registration::{RegisteredPrincipal, register_new_principal};
use super::rollback::rollback_created_identity_unless_assigned;

/// Build, register, and provision a genuinely-new principal.
///
/// The collision + backfill decision is made by the caller (`agent_create`);
/// this runs only when no profile exists on disk. Must run under the admin
/// write lock held by the caller (the clone/inherit source is pinned across the
/// reads here).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn provision_new_principal(
    kernel: &Arc<crate::Kernel>,
    principal: PrincipalId,
    profile_path: std::path::PathBuf,
    groups: Vec<String>,
    grants: Vec<String>,
    inherit_from: Option<PrincipalId>,
    clone_from: Option<PrincipalId>,
    allow_admin_clone: bool,
    ownership: &super::super::handlers::creation_authority::CreationAuthority,
) -> AdminResponseBody {
    let install_guard = match reserve_install_exclusion(kernel, &principal) {
        Ok(guard) => guard,
        Err(response) => return response,
    };
    let install_fence = match reserve_clone_installs(kernel, clone_from.as_ref()) {
        Ok(fence) => fence,
        Err(response) => return response,
    };
    let RegisteredPrincipal { profile, user_id } = match register_new_principal(
        kernel,
        principal.clone(),
        profile_path.clone(),
        groups,
        grants,
        clone_from.clone(),
        allow_admin_clone,
    )
    .await
    {
        Ok(registered) => registered,
        Err(response) => return response,
    };
    let initialization = match ownership
        .assign_for_initialization(kernel, &principal)
        .await
    {
        Ok(initialization) => initialization,
        Err(response) => {
            rollback_created_identity_unless_assigned(kernel, &principal, user_id, &profile_path)
                .await;
            return response;
        },
    };

    let views = match publish_initial_profile(
        kernel,
        &principal,
        &profile,
        &profile_path,
        clone_from.as_ref(),
    )
    .await
    {
        Ok(views) => views,
        Err(ProfilePublicationFailure { message, views }) => {
            return super::rollback::rollback_failed_initialization_with_views(
                kernel,
                &install_guard,
                &initialization,
                views,
                err_internal(message),
            )
            .await;
        },
    };

    // State inheritance is OPT-IN. By default the new principal inherits
    // NOTHING — least privilege, and no silent leak of `default`'s env
    // typed env/secret control namespaces, KV namespaces, or (critically)
    // API keys into
    // every created agent. When the operator names a source — `inherit_from`
    // (state only) or `clone_from` (which copied the profile above and now
    // takes the same state copy) — we perform a full copy from THAT
    // principal: typed env control values, per-capsule KV namespaces, and
    // typed secret control values. The two are mutually exclusive, so at most one
    // is set. Best-effort — a copy failure logs a warn and leaves the agent in
    // a "needs manual setup" state but doesn't roll back the profile or the
    // home tree (those already succeeded; the confidentiality boundary holds
    // regardless). The source's existence was validated above.
    if let Some(source) = clone_from.as_ref().or(inherit_from.as_ref()) {
        super::super::inheritance::inherit_from_principal(kernel, source, &principal).await;
    }

    drop(views);
    drop(install_fence);
    warm_created_principal(kernel, principal.clone());

    info!(%principal, user_id = %user_id, "Layer 6 agent.create");
    success_json(serde_json::json!({
        "principal": principal.as_str(),
        "astrid_user_id": user_id,
    }))
}

fn reserve_clone_installs(
    kernel: &crate::Kernel,
    source: Option<&PrincipalId>,
) -> Result<Option<tokio::sync::OwnedRwLockWriteGuard<()>>, AdminResponseBody> {
    // Installs retain this fence even without environment changes. The admin
    // lock pins source identity/removal, while this nonblocking fence pins its
    // package inventory through copy. Waiting would invert install's lock order.
    source
        .map(|_| {
            Arc::clone(&kernel.env_install_fence)
                .try_write_owned()
                .map_err(|_| {
                    err_internal("capsule install in progress; retry the clone".to_owned())
                })
        })
        .transpose()
}

async fn lock_clone_inventory(
    kernel: &crate::Kernel,
    source: Option<&PrincipalId>,
    target: &PrincipalId,
) -> Result<(Vec<String>, Vec<crate::CapsuleViewGuard>), String> {
    let capsules = source
        .map(|source| installed_capsules(kernel, source))
        .transpose()?
        .unwrap_or_default();
    // Capsule grants describe the tool surface, not installed packages. Lock
    // every package we will copy before making the target profile visible.
    let views =
        super::initialization::lock_initializing_capsules(kernel, target, &capsules).await?;
    Ok((capsules, views))
}

/// Publication errors retain the initialization locks until rollback has
/// reserved the exact assignment and closed capsule admission.
struct ProfilePublicationFailure {
    message: String,
    views: Vec<crate::CapsuleViewGuard>,
}

async fn publish_initial_profile(
    kernel: &Arc<crate::Kernel>,
    principal: &PrincipalId,
    profile: &PrincipalProfile,
    profile_path: &Path,
    source: Option<&PrincipalId>,
) -> Result<Vec<crate::CapsuleViewGuard>, ProfilePublicationFailure> {
    let (capsules, views) = lock_clone_inventory(kernel, source, principal)
        .await
        .map_err(|message| ProfilePublicationFailure {
            message,
            views: Vec::new(),
        })?;
    if let Err(error) = profile.save_to_path(profile_path) {
        return Err(ProfilePublicationFailure {
            message: format!("profile save failed: {error}"),
            views,
        });
    }
    #[cfg(all(test, not(target_family = "wasm")))]
    super::super::state_tests_agent_derive::workspace::pause_after_profile_publication(principal)
        .await;
    #[cfg(all(test, not(target_family = "wasm")))]
    super::super::state_tests_agent_clone::inventory::pause_after_profile_publication(principal)
        .await;

    // Principal KV/content roots are UID-bound and provision lazily by the
    // authoritative runtime store. Do not recreate the released native
    // `~/.astrid/home/{alias}` tree here; that path is migration input only.
    if let Some(source) = source
        && let Err(error) =
            materialize_cloned_capsule_installs(kernel, source, principal, &capsules)
    {
        return Err(ProfilePublicationFailure {
            message: format!("capsule install clone failed: {error}"),
            views,
        });
    }
    #[cfg(all(test, not(target_family = "wasm")))]
    super::super::state_tests_agent_derive::initialization::pause_after_install(principal).await;
    Ok(views)
}

/// Read the source's durable installation set while the caller retains both
/// the admin identity lock and install fence. Runtime-loaded views and tool
/// grants are deliberately not inventory authorities.
fn installed_capsules(kernel: &crate::Kernel, source: &PrincipalId) -> Result<Vec<String>, String> {
    let store = kernel
        .principal_store
        .as_ref()
        .ok_or_else(|| "authoritative principal store is unavailable".to_owned())?;
    let uid = kernel
        .principal_directory
        .uid_for(source)
        .map_err(|error| format!("resolve source principal UID: {error}"))?;
    store
        .capsules()
        .list(&astrid_storage::StateOwner::Principal(uid))
        .map(|packages| {
            packages
                .into_iter()
                .map(|package| package.id().to_owned())
                .collect()
        })
        .map_err(|error| format!("read source capsule inventory: {error}"))
}

fn warm_created_principal(kernel: &Arc<crate::Kernel>, principal: PrincipalId) {
    let kernel = Arc::clone(kernel);
    astrid_runtime::spawn(async move {
        kernel.ensure_principal_loaded(&principal).await;
        kernel.publish_capsules_loaded_for(&principal).await;
    });
}

pub(super) fn materialize_cloned_capsule_installs(
    kernel: &crate::Kernel,
    source: &PrincipalId,
    target: &PrincipalId,
    capsules: &[String],
) -> Result<(), String> {
    let store = kernel
        .principal_store
        .as_ref()
        .ok_or_else(|| "authoritative principal store is unavailable".to_owned())?;
    let source_uid = kernel
        .principal_directory
        .uid_for(source)
        .map_err(|error| format!("resolve source principal UID: {error}"))?;
    let target_uid = kernel
        .principal_directory
        .uid_for(target)
        .map_err(|error| format!("resolve target principal UID: {error}"))?;
    let source_owner = astrid_storage::StateOwner::Principal(source_uid);
    let target_owner = astrid_storage::StateOwner::Principal(target_uid);
    for capsule in capsules {
        if store
            .capsules()
            .get_snapshot(&target_owner, capsule)
            .map_err(|error| format!("read target capsule '{capsule}': {error}"))?
            .is_some()
        {
            continue;
        }
        let snapshot = store
            .capsules()
            .get_snapshot(&source_owner, capsule)
            .map_err(|error| format!("read source capsule '{capsule}': {error}"))?
            .ok_or_else(|| format!("source capsule '{capsule}' is not installed"))?;
        store
            .capsules()
            .install(
                &target_owner,
                capsule,
                snapshot.package(),
                astrid_storage::CapsuleInstallExpectation::Absent,
            )
            .map_err(|error| format!("copy durable capsule '{capsule}' to target: {error}"))?;
    }
    Ok(())
}

/// Build the [`PrincipalProfile`] for a new agent.
///
/// With `clone_from`, the result is a full replica of that source's
/// capability and resource profile (groups, grants, revokes, capsule grants,
/// network, process, quotas). Deliberately NOT copied: the source's `auth`
/// (each principal keeps its own keys / authenticators — cloning is
/// profile+state, never credentials) and `enabled` flag (a fresh clone is
/// enabled even if the source was disabled); both fall back to
/// [`PrincipalProfile::default`].
/// Without `clone_from`, a fresh profile from the supplied `groups`/`grants`
/// (empty groups yields the built-in `agent` group).
///
/// Must run under the admin write lock — it reads the clone source's profile
/// from disk and the source must be pinned across the read. Returns the
/// [`AdminResponseBody`] error to propagate on rejection (bad source, or an
/// admin-conferring source without `allow_admin_clone`).
pub(super) fn build_create_profile(
    kernel: &Arc<crate::Kernel>,
    principal: &PrincipalId,
    groups: Vec<String>,
    grants: Vec<String>,
    clone_from: Option<&PrincipalId>,
    allow_admin_clone: bool,
) -> Result<PrincipalProfile, AdminResponseBody> {
    let Some(source) = clone_from else {
        let resolved_groups = if groups.is_empty() {
            vec![astrid_core::groups::BUILTIN_AGENT.to_string()]
        } else {
            groups
        };
        let groups = match resolved_groups
            .into_iter()
            .map(GroupName::new)
            .map(|result| result.map(String::from))
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(groups) => groups,
            Err(e) => return Err(err_bad_input(format!("group rejected: {e}"))),
        };
        let grants = match grants
            .into_iter()
            .map(CapabilityPattern::new)
            .map(|result| result.map(String::from))
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(grants) => grants,
            Err(e) => return Err(err_bad_input(format!("grant rejected: {e}"))),
        };
        return Ok(PrincipalProfile {
            groups,
            grants,
            ..PrincipalProfile::default()
        });
    };

    // Validate the clone source: a non-existent source must fail loudly rather
    // than silently producing an empty agent, and self-clone is meaningless.
    if source == principal {
        return Err(err_bad_input(format!(
            "clone_from source {source} is the same as the new principal"
        )));
    }
    let source_path = principal_profile_path(kernel, source);
    if let Err(e) = require_principal_exists(source, &source_path) {
        return Err(err_bad_input(format!("clone_from source rejected: {e}")));
    }
    let source_profile = match PrincipalProfile::load_from_path(&source_path) {
        Ok(p) => p,
        Err(e) => return Err(err_profile(source, &e)),
    };

    // Admin-source guard: replicating a profile that resolves to the universal
    // `*` mints a SECOND admin. Refuse unless the operator explicitly
    // acknowledges — mirrors `caps grant '*'` / `group create --caps '*'`.
    // Resolving through the live GroupConfig (not a literal scan) catches a
    // custom `unsafe_admin` group that confers `*`, not just the built-in
    // `admin` group or a bare `*` grant.
    let groups_cfg = kernel.groups.load_full();
    let confers_admin = astrid_capabilities::CapabilityCheck::new(
        &source_profile,
        groups_cfg.as_ref(),
        source.clone(),
    )
    .has("*");
    if confers_admin && !allow_admin_clone {
        return Err(err_bad_input(format!(
            "clone_from source {source} confers admin (resolves to `*`); pass \
             --unsafe-admin to clone an admin profile"
        )));
    }

    Ok(PrincipalProfile {
        groups: source_profile.groups,
        grants: source_profile.grants,
        revokes: source_profile.revokes,
        capsules: source_profile.capsules,
        network: source_profile.network,
        process: source_profile.process,
        quotas: source_profile.quotas,
        ..PrincipalProfile::default()
    })
}

/// Mint a per-principal ed25519 keypair and register it on `profile`.
///
/// The private key is written to `keys/<principal>.key` in SYSTEM custody
/// (0600) — outside the principal home, so the spawned-agent sandbox can deny
/// it while the operator's CLI (running as the OS user) can read it to sign a
/// handshake challenge. The public key is appended to `AuthConfig.public_keys`
/// as `ed25519:<hex>` and `AuthMethod::Keypair` is recorded, so the kernel-side
/// handshake can verify a signature against it (issue #45/#852). Returns the
/// error response to propagate on a filesystem failure.
pub(super) fn mint_principal_keypair(
    kernel: &Arc<crate::Kernel>,
    principal: &PrincipalId,
    profile: &mut PrincipalProfile,
) -> Result<[u8; 32], AdminResponseBody> {
    let keys_dir = kernel.astrid_home.keys_dir();
    if let Err(e) = std::fs::create_dir_all(&keys_dir) {
        return Err(err_internal(format!("keys dir create failed: {e}")));
    }
    let key_path = keys_dir.join(format!("{principal}.key"));
    // Reuse a key left by an interrupted provisioning attempt. The crypto
    // helper durably creates an owner-only key without replacement and returns
    // the winner if another process claimed the path first.
    let keypair = astrid_crypto::load_or_generate_keypair(&key_path)
        .map_err(|e| err_internal(format!("principal key load/create failed: {e}")))?;
    // Register the minted public key Full-scope: a principal's own bootstrap
    // keypair acts with the principal's full authority. Dedup by canonical
    // pubkey so a re-mint is idempotent.
    let pubkey_hex = keypair.export_public_key().to_hex();
    if profile.auth.device_by_pubkey(&pubkey_hex).is_none() {
        profile
            .auth
            .public_keys
            .push(astrid_core::profile::DeviceKey::new(
                pubkey_hex,
                astrid_core::profile::DeviceScope::Full,
                None,
                // Stamp the real mint epoch — `0` is the migrated-legacy-key
                // sentinel, so using it for a freshly minted key would show a
                // 1970 timestamp in `pair-device list` / audit.
                i64::try_from(crate::invite::now_epoch()).unwrap_or(0),
            ));
    }
    if !profile
        .auth
        .methods
        .contains(&astrid_core::profile::AuthMethod::Keypair)
    {
        profile
            .auth
            .methods
            .push(astrid_core::profile::AuthMethod::Keypair);
    }
    Ok(*keypair.public_key_bytes())
}

/// Backfill a missing per-principal keypair onto an EXISTING profile.
///
/// Per-connection auth (#45/#852) makes a freshly-created principal
/// mint+register a per-principal ed25519 keypair so it can sign the socket
/// handshake and be stamped as its own scoped identity. Principals created
/// BEFORE that feature landed are keyless (`auth.methods = []`,
/// `auth.public_keys = []`, no `keys/<principal>.key`), so the kernel falls
/// back to stamping their connections the no-capability `anonymous`.
///
/// This is the surgical heal for those principals: it adds the missing ed25519
/// credential and NOTHING else. It NEVER widens groups or grants, never alters
/// an existing keypair, and never touches network/process/quotas/home/state —
/// it is purely security-positive (moves a principal from "stamped `anonymous`,
/// no capability" to "authenticates as its own scoped identity").
///
/// `has_shaping_inputs` is true when the caller passed `clone_from`,
/// `inherit_from`, `groups`, or `grants`. A backfill is not a re-create, so any
/// shaping input against an existing principal keeps the hard "already exists"
/// error rather than being silently ignored.
///
/// Runs under the admin write lock held by the caller.
pub(crate) async fn backfill_keypair(
    kernel: &Arc<crate::Kernel>,
    principal: &PrincipalId,
    profile_path: &Path,
    has_shaping_inputs: bool,
) -> AdminResponseBody {
    // Shaping inputs against an existing principal: the caller meant create,
    // not heal. Reject loudly — never partially honour a re-create request.
    if has_shaping_inputs {
        return err_bad_input(format!("principal {principal} already exists"));
    }

    let mut profile = match PrincipalProfile::load_from_path(profile_path) {
        Ok(p) => p,
        Err(e) => return err_profile(principal, &e),
    };
    let original_profile = profile.clone();

    // "Keyless" = the profile carries no ed25519 credential.
    // `mint_principal_keypair` registers BOTH the `Keypair` auth method and an
    // `ed25519:<hex>` public key, so a principal with a keypair has at least one
    // of them. Treat the presence of EITHER as "already has a keypair" — we
    // never clobber or re-mint an existing credential. A present
    // `keys/<principal>.key` is corroborating, but the profile is the source of
    // truth the handshake verifies against, so we key the decision off it.
    let has_keypair = profile
        .auth
        .methods
        .contains(&astrid_core::profile::AuthMethod::Keypair)
        || !profile.auth.public_keys.is_empty();
    if has_keypair {
        return err_bad_input(format!("principal {principal} already exists"));
    }

    // Keyless: mint + register the missing keypair on the loaded profile. This
    // writes the private key to system custody under `keys/` (NOT the principal
    // home) and appends the public key + `Keypair` method — exactly as the
    // create path does, reusing the same helper.
    let initial_public_key = match mint_principal_keypair(kernel, principal, &mut profile) {
        Ok(public_key) => public_key,
        Err(resp) => return resp,
    };

    if let Err(e) = profile.validate() {
        return err_bad_input(format!("profile rejected: {e}"));
    }

    let user = match kernel
        .identity_store
        .resolve(AGENT_IDENTITY_PLATFORM, principal.as_str())
        .await
    {
        Ok(Some(user)) => user,
        Ok(None) => {
            return err_internal(format!(
                "principal {principal} has no identity record for keypair backfill"
            ));
        },
        Err(error) => {
            return err_internal(format!(
                "identity store lookup failed during keypair backfill: {error}"
            ));
        },
    };
    // Persist via the same save path create uses. Groups, grants, network,
    // process, quotas, and home are untouched — only `auth` changed.
    if let Err(e) = profile.save_to_path(profile_path) {
        return err_profile(principal, &e);
    }
    if let Err(error) = kernel
        .identity_store
        .bind_principal_identity(user.id, principal.clone(), initial_public_key)
        .await
    {
        return match original_profile.save_to_path(profile_path) {
            Ok(()) => err_internal(format!(
                "principal identity backfill failed; profile rolled back: {error}"
            )),
            Err(rollback) => err_internal(format!(
                "principal identity backfill failed ({error}) and profile rollback failed ({rollback})"
            )),
        };
    }
    // Drop any cached pre-backfill profile so the next handshake re-reads the
    // freshly-minted credential rather than the stale keyless copy.
    kernel.profile_cache.invalidate(principal);

    info!(%principal, "Layer 6 agent.create backfilled missing keypair");
    success_json(serde_json::json!({
        "principal": principal.as_str(),
        "backfilled_keypair": true,
        "message": format!("backfilled missing keypair for existing principal {principal}"),
    }))
}
