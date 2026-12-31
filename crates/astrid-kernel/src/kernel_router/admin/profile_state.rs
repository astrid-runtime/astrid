//! Bind a profile operation to the caller and target selected at admission.
use astrid_core::{PrincipalId, PrincipalUid};
use astrid_storage::PrincipalDirectory;

mod profile_binding;

#[derive(Debug)]
pub(in crate::kernel_router) struct ProfileStateTarget<Operation = bool> {
    caller: (PrincipalId, Option<PrincipalUid>),
    principal: PrincipalId,
    uid: Option<PrincipalUid>,
    operation: Operation,
}

#[derive(Debug, PartialEq, Eq)]
pub(in crate::kernel_router) struct ProfileChanges {
    pub(super) add_groups: Vec<String>,
    pub(super) remove_groups: Vec<String>,
    pub(super) add_capsules: Vec<String>,
    pub(super) remove_capsules: Vec<String>,
}

pub(super) enum ProfileCommit<T> {
    CallerChanged,
    TargetChanged,
    Applied(T),
}

impl<Operation> ProfileStateTarget<Operation> {
    /// Only the reserved bootstrap alias may use an absent directory binding.
    pub(super) fn capture_for_caller(
        directory: &PrincipalDirectory,
        caller: &PrincipalId,
        expected: Option<PrincipalUid>,
        principal: &PrincipalId,
        operation: Operation,
    ) -> Result<Self, String> {
        let caller_uid = expected.or_else(|| directory.uid_for(caller).ok());
        if caller_uid.is_none() && *caller != PrincipalId::default() {
            return Err(format!(
                "profile mutation caller {caller} has no registered principal binding"
            ));
        }
        let uid = directory
            .with_alias_binding_for(Some((caller, caller_uid)), principal, |uid| uid)
            .ok_or_else(|| format!("profile mutation caller binding changed for {caller}"))?;
        if uid.is_none() && *principal != PrincipalId::default() {
            return Err(format!(
                "profile target {principal} does not exist or has no registered principal binding"
            ));
        }
        Ok(Self {
            caller: (caller.clone(), caller_uid),
            principal: principal.clone(),
            uid,
            operation,
        })
    }

    pub(super) fn matches(&self, principal: &PrincipalId, operation: &Operation) -> bool
    where
        Operation: PartialEq,
    {
        self.principal == *principal && self.operation == *operation
    }

    pub(super) const fn uid(&self) -> Option<PrincipalUid> {
        self.uid
    }

    /// Hold the directory read guard across the alias-addressed profile load and save.
    /// A rename or replacement waits for the callback, and a stale binding skips it.
    pub(super) fn commit<T, E>(
        &self,
        directory: &PrincipalDirectory,
        authorize: impl FnOnce() -> Result<(), E>,
        operation: impl FnOnce(&PrincipalId, &Operation) -> Result<T, E>,
    ) -> Result<ProfileCommit<T>, E> {
        let caller = Some((&self.caller.0, self.caller.1));
        let result = directory.with_alias_binding_for(caller, &self.principal, |live| {
            match profile_binding::apply(
                &self.principal,
                &self.operation,
                self.uid.as_ref().map(|uid| uid.as_bytes().as_slice()),
                live.as_ref().map(|uid| uid.as_bytes().as_slice()),
                authorize,
                operation,
            )? {
                Some(result) => result.map(ProfileCommit::Applied),
                None => Ok(ProfileCommit::TargetChanged),
            }
        });
        result.unwrap_or(Ok(ProfileCommit::CallerChanged))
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
                expected_uid: None,
                device: astrid_events::ipc::DeviceStamp::default(),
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

    #[tokio::test]
    async fn profile_mutation_rechecks_the_admitted_callers_policy_before_saving() {
        let dir = tempfile::tempdir().unwrap();
        let kernel = crate::test_kernel_with_home(AstridHome::from_path(dir.path())).await;
        let caller = PrincipalId::new("admin-operator").unwrap();
        let target = PrincipalId::new("policy-target").unwrap();
        let caller_uid = PrincipalUid::from_bytes([7; 32]);
        kernel
            .principal_directory
            .register(caller.clone(), caller_uid)
            .unwrap();
        kernel
            .principal_directory
            .register(target.clone(), PrincipalUid::from_bytes([8; 32]))
            .unwrap();
        let mut caller_profile = PrincipalProfile {
            groups: vec!["admin".to_owned()],
            ..PrincipalProfile::default()
        };
        caller_profile.save(&kernel.astrid_home, &caller).unwrap();
        PrincipalProfile::default()
            .save(&kernel.astrid_home, &target)
            .unwrap();
        let kind = AdminRequestKind::AgentDisable {
            principal: target.clone(),
        };
        let context = request_authorization::AdminAuthorizationContext {
            caller: &caller,
            expected_uid: Some(caller_uid),
            device: astrid_events::ipc::DeviceStamp::default(),
            method: crate::kernel_router::admin::admin_request_method(&kind),
            required_cap: "agent:disable",
            target_principal: Some(&target),
            audit_params: None,
        };
        let admitted = request_authorization::authorize_admin_request(&kernel, &context, &kind)
            .await
            .unwrap();
        caller_profile.groups.clear();
        caller_profile.save(&kernel.astrid_home, &caller).unwrap();

        let denied = handlers::dispatch_authorized(&kernel, &admitted, kind.clone()).await;
        assert!(matches!(denied, AdminResponseBody::Error(_)), "{denied:?}");
        assert!(
            PrincipalProfile::load_required(&kernel.astrid_home, &target)
                .unwrap()
                .enabled
        );
        caller_profile.groups.push("admin".to_owned());
        caller_profile.save(&kernel.astrid_home, &caller).unwrap();
        kernel
            .principal_directory
            .rename(
                caller_uid,
                &caller,
                PrincipalId::new("former-operator").unwrap(),
            )
            .unwrap();
        kernel
            .principal_directory
            .register(caller, PrincipalUid::from_bytes([9; 32]))
            .unwrap();

        let denied = handlers::dispatch_authorized(&kernel, &admitted, kind).await;
        assert!(
            matches!(denied, AdminResponseBody::Error(error) if error.contains("caller binding changed"))
        );
        assert!(
            PrincipalProfile::load_required(&kernel.astrid_home, &target)
                .unwrap()
                .enabled
        );
    }
}
