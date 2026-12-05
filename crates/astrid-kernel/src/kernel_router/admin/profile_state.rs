//! Bind an enabled-bit mutation to the profile incarnation selected at admission.
use astrid_core::{PrincipalId, PrincipalUid};
use astrid_storage::PrincipalDirectory;

#[derive(Debug)]
pub(in crate::kernel_router) struct ProfileStateTarget {
    principal: PrincipalId,
    uid: Option<PrincipalUid>,
    enabled: bool,
}

impl ProfileStateTarget {
    pub(super) fn capture(
        directory: &PrincipalDirectory,
        principal: &PrincipalId,
        enabled: bool,
    ) -> Self {
        directory.with_alias_binding(principal, |uid| Self {
            principal: principal.clone(),
            uid,
            enabled,
        })
    }

    pub(super) fn matches(&self, principal: &PrincipalId, enabled: bool) -> bool {
        self.principal == *principal && self.enabled == enabled
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    pub(super) const fn uid(&self) -> Option<PrincipalUid> {
        self.uid
    }

    /// Hold the directory read guard across the alias-addressed profile load and save.
    /// A rename or replacement waits for the callback, and a stale binding skips it.
    pub(super) fn commit<T>(
        &self,
        directory: &PrincipalDirectory,
        operation: impl FnOnce(&PrincipalId, bool) -> T,
    ) -> Option<T> {
        directory.with_alias_binding(&self.principal, |live| {
            (live == self.uid).then(|| operation(&self.principal, self.enabled))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel_router::admin::{handlers, request_authorization};
    use astrid_core::{dirs::AstridHome, profile::PrincipalProfile};
    use astrid_events::kernel_api::{AdminRequestKind, AdminResponseBody};

    #[tokio::test]
    async fn admitted_enable_and_disable_cannot_write_a_replacement_profile() {
        let dir = tempfile::tempdir().unwrap();
        let kernel = crate::test_kernel_with_home(AstridHome::from_path(dir.path())).await;
        let caller = PrincipalId::default();
        let caller_path = PrincipalProfile::path_for(&kernel.astrid_home, &caller);
        PrincipalProfile {
            groups: vec!["admin".to_owned()],
            ..PrincipalProfile::default()
        }
        .save_to_path(&caller_path)
        .unwrap();
        kernel.profile_cache.invalidate(&caller);

        for (index, enabled) in [(1, true), (2, false)] {
            let principal = PrincipalId::new(format!("profile-target-{index}")).unwrap();
            let alias = PrincipalId::new(format!("retired-target-{index}")).unwrap();
            let old = PrincipalUid::from_bytes([index; 32]);
            let replacement = PrincipalUid::from_bytes([index + 64; 32]);
            kernel
                .principal_directory
                .register(principal.clone(), old)
                .unwrap();
            let path = PrincipalProfile::path_for(&kernel.astrid_home, &principal);
            let original = PrincipalProfile {
                enabled: !enabled,
                ..PrincipalProfile::default()
            };
            original.save_to_path(&path).unwrap();

            let kind = if enabled {
                AdminRequestKind::AgentEnable {
                    principal: principal.clone(),
                }
            } else {
                AdminRequestKind::AgentDisable {
                    principal: principal.clone(),
                }
            };
            let context = request_authorization::AdminAuthorizationContext {
                caller: &caller,
                device_key_id: None,
                method: crate::kernel_router::admin::admin_request_method(&kind),
                required_cap: if enabled {
                    "agent:enable"
                } else {
                    "agent:disable"
                },
                target_principal: Some(&principal),
                audit_params: None,
            };
            let admitted = request_authorization::authorize_admin_request(&kernel, &context, &kind)
                .await
                .unwrap();
            kernel
                .principal_directory
                .rename(old, &principal, alias)
                .unwrap();
            kernel
                .principal_directory
                .register(principal.clone(), replacement)
                .unwrap();

            let stale = handlers::dispatch_authorized(&kernel, &admitted, kind.clone()).await;
            assert!(matches!(stale, AdminResponseBody::Error(_)), "{stale:?}");
            assert_eq!(
                PrincipalProfile::load_from_path(&path).unwrap().enabled,
                !enabled
            );

            let admitted = request_authorization::authorize_admin_request(&kernel, &context, &kind)
                .await
                .unwrap();
            let current = handlers::dispatch_authorized(&kernel, &admitted, kind).await;
            assert!(
                matches!(current, AdminResponseBody::Success(_)),
                "{current:?}"
            );
            assert_eq!(
                PrincipalProfile::load_from_path(&path).unwrap().enabled,
                enabled
            );
        }
    }
}
