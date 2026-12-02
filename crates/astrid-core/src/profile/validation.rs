//! Semantic validation for [`PrincipalProfile`] and its nested configs.
//!
//! Validation runs on both load and save — a malformed profile on disk is
//! never silently accepted, and a malformed in-memory profile is never
//! persisted.

use crate::capability_grammar::validate_capability;

use super::{
    ApprovalsConfig, AuthConfig, BACKGROUND_PROCESSES_UPPER_BOUND, CURRENT_PROFILE_VERSION,
    DEFAULT_MAX_CPU_FUEL_PER_SEC, IN_FLIGHT_CALLS_UPPER_BOUND, NetworkConfig, PrincipalProfile,
    ProcessConfig, ProfileError, ProfileResult, Quotas, TIMEOUT_SECS_UPPER_BOUND,
};

impl PrincipalProfile {
    /// Enforce semantic validation rules. Invoked on both load and save.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::Invalid`] on the first failing rule; order
    /// of rule evaluation is not part of the public contract.
    pub fn validate(&self) -> ProfileResult<()> {
        if self.profile_version > CURRENT_PROFILE_VERSION {
            return Err(ProfileError::Invalid(format!(
                "profile_version {} exceeds supported version {}",
                self.profile_version, CURRENT_PROFILE_VERSION
            )));
        }
        if self.profile_version < super::DEVICE_REGISTRATION_PROFILE_VERSION
            && self
                .auth
                .public_keys
                .iter()
                .any(|key| key.registration_id.is_some())
        {
            return Err(ProfileError::Invalid(format!(
                "device registration IDs require profile_version {} or later, found {}",
                super::DEVICE_REGISTRATION_PROFILE_VERSION,
                self.profile_version
            )));
        }
        self.quotas.validate()?;
        self.auth.validate()?;
        self.typed_fields()?;
        self.network.validate()?;
        self.approvals.validate()?;
        self.process.validate()?;
        Ok(())
    }
}

impl Quotas {
    /// Replace a persisted `0` CPU rate with the documented default.
    ///
    /// Some 0.10.x profiles stored `0`. That value is not a valid rate
    /// (and is not an unlimited sentinel). Coerce on load so the home
    /// boots; the next save writes the default.
    pub(crate) fn coerce_legacy_zero_cpu_fuel(&mut self) {
        if self.max_cpu_fuel_per_sec == 0 {
            self.max_cpu_fuel_per_sec = DEFAULT_MAX_CPU_FUEL_PER_SEC;
        }
    }

    /// Validate quota bounds.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::Invalid`] if any quota is zero where
    /// non-zero is required, or exceeds its documented upper bound.
    pub fn validate(&self) -> ProfileResult<()> {
        if self.max_memory_bytes == 0 {
            return Err(ProfileError::Invalid(
                "quotas.max_memory_bytes must be > 0".into(),
            ));
        }
        if self.max_timeout_secs == 0 || self.max_timeout_secs > TIMEOUT_SECS_UPPER_BOUND {
            return Err(ProfileError::Invalid(format!(
                "quotas.max_timeout_secs must be in 1..={TIMEOUT_SECS_UPPER_BOUND}",
            )));
        }
        if self.max_ipc_throughput_bytes == 0 {
            return Err(ProfileError::Invalid(
                "quotas.max_ipc_throughput_bytes must be > 0".into(),
            ));
        }
        if self.max_background_processes > BACKGROUND_PROCESSES_UPPER_BOUND {
            return Err(ProfileError::Invalid(format!(
                "quotas.max_background_processes must be <= {BACKGROUND_PROCESSES_UPPER_BOUND}",
            )));
        }
        if self.max_storage_bytes == 0 {
            return Err(ProfileError::Invalid(
                "quotas.max_storage_bytes must be > 0".into(),
            ));
        }
        if self.max_cpu_fuel_per_sec == 0 {
            // Fail-closed: a zero CPU rate would trap every guest instruction
            // immediately. There is no "unlimited" sentinel — exemption is a
            // capability (`CAP_RESOURCES_UNBOUNDED`), never a quota value.
            return Err(ProfileError::Invalid(
                "quotas.max_cpu_fuel_per_sec must be > 0".into(),
            ));
        }
        if self.max_in_flight_calls == 0 || self.max_in_flight_calls > IN_FLIGHT_CALLS_UPPER_BOUND {
            return Err(ProfileError::Invalid(format!(
                "quotas.max_in_flight_calls must be in 1..={IN_FLIGHT_CALLS_UPPER_BOUND}",
            )));
        }
        Ok(())
    }
}

impl AuthConfig {
    /// Validate registered device keys. Method variants are enforced by serde
    /// via the closed [`AuthMethod`](super::AuthMethod) enum.
    ///
    /// Each [`DeviceKey`](super::DeviceKey) must carry a non-empty, 64-char
    /// lowercase-hex pubkey and a non-empty `key_id`. For a
    /// [`DeviceScope::Scoped`](super::DeviceScope::Scoped) device, every
    /// `allow`/`deny` pattern must be a syntactically valid capability string
    /// (same grammar as grants/revokes), so an attacker-crafted profile can't
    /// smuggle a shell-metachar or double-glob through the device scope and
    /// have it reach the matcher.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::Invalid`] on the first failing rule.
    pub fn validate(&self) -> ProfileResult<()> {
        let mut registered_ids = std::collections::HashSet::new();
        for key in &self.public_keys {
            validate_device_key(key)?;
            if !registered_ids.insert(key.key_id.as_str()) {
                return Err(ProfileError::Invalid(format!(
                    "auth.public_keys: duplicate device fingerprint {}",
                    key.key_id
                )));
            }
        }
        Ok(())
    }
}

/// Validate a single registered device key (pubkey shape + `key_id` presence +
/// scope-pattern grammar). Fail-closed: the first failing rule errors.
fn validate_device_key(key: &super::DeviceKey) -> ProfileResult<()> {
    use super::DeviceScope;

    key.typed_pubkey()
        .map_err(|e| ProfileError::Invalid(format!("auth.public_keys: {e}")))?;
    key.typed_key_id()
        .map_err(|e| ProfileError::Invalid(format!("auth.public_keys: {e}")))?;
    if let DeviceScope::Scoped { allow, deny } = &key.scope {
        for pattern in allow.iter().chain(deny.iter()) {
            validate_capability(pattern).map_err(|e| {
                ProfileError::Invalid(format!(
                    "auth.public_keys: device scope pattern {pattern:?} rejected: {e}"
                ))
            })?;
        }
    }
    Ok(())
}

impl NetworkConfig {
    /// Validate egress entries.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::Invalid`] if any entry is an empty string.
    /// Richer grammar checking is deferred to Layer 5.
    pub fn validate(&self) -> ProfileResult<()> {
        for pattern in &self.egress {
            if pattern.trim().is_empty() {
                return Err(ProfileError::Invalid(
                    "network.egress entries must be non-empty".into(),
                ));
            }
        }
        for (capsule_id, endpoints) in &self.capsule_egress {
            if capsule_id.trim().is_empty() {
                return Err(ProfileError::Invalid(
                    "network.capsule_egress keys (capsule ids) must be non-empty".into(),
                ));
            }
            for endpoint in endpoints {
                if endpoint.trim().is_empty() {
                    return Err(ProfileError::Invalid(
                        "network.capsule_egress endpoints must be non-empty".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl ApprovalsConfig {
    /// Validate remembered command-always grants.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::Invalid`] if a command is empty, or if a
    /// present `workspace_root` is empty.
    pub fn validate(&self) -> ProfileResult<()> {
        for grant in &self.command_always {
            if grant.location == super::CommandApprovalLocation::AstridWorkspace
                && grant.workspace_root.is_some()
            {
                return Err(ProfileError::Invalid(
                    "native command approval cannot carry a host path".into(),
                ));
            }
            if grant.command.trim().is_empty() {
                return Err(ProfileError::Invalid(
                    "approvals.command_always.command must be non-empty".into(),
                ));
            }
            if let Some(workspace) = &grant.workspace_root
                && workspace.trim().is_empty()
            {
                return Err(ProfileError::Invalid(
                    "approvals.command_always.workspace_root must be non-empty when set".into(),
                ));
            }
        }
        Ok(())
    }
}

impl ProcessConfig {
    /// Validate process-allow entries.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::Invalid`] if any entry is an empty string.
    /// Richer grammar checking is deferred to Layer 5.
    pub fn validate(&self) -> ProfileResult<()> {
        for entry in &self.allow {
            if entry.trim().is_empty() {
                return Err(ProfileError::Invalid(
                    "process.allow entries must be non-empty".into(),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)] // tests mutate a known-good baseline
mod tests {
    use super::*;

    // ── Quotas ────────────────────────────────────────────────────────

    #[test]
    fn rejects_zero_memory() {
        let mut p = PrincipalProfile::default();
        p.quotas.max_memory_bytes = 0;
        assert!(matches!(p.validate(), Err(ProfileError::Invalid(_))));
    }

    #[test]
    fn rejects_zero_timeout() {
        let mut p = PrincipalProfile::default();
        p.quotas.max_timeout_secs = 0;
        assert!(matches!(p.validate(), Err(ProfileError::Invalid(_))));
    }

    #[test]
    fn rejects_timeout_over_cap() {
        let mut p = PrincipalProfile::default();
        p.quotas.max_timeout_secs = TIMEOUT_SECS_UPPER_BOUND + 1;
        assert!(matches!(p.validate(), Err(ProfileError::Invalid(_))));
    }

    #[test]
    fn accepts_timeout_at_cap() {
        let mut p = PrincipalProfile::default();
        p.quotas.max_timeout_secs = TIMEOUT_SECS_UPPER_BOUND;
        p.validate().unwrap();
    }

    #[test]
    fn rejects_zero_ipc_throughput() {
        let mut p = PrincipalProfile::default();
        p.quotas.max_ipc_throughput_bytes = 0;
        assert!(matches!(p.validate(), Err(ProfileError::Invalid(_))));
    }

    #[test]
    fn rejects_background_procs_over_cap() {
        let mut p = PrincipalProfile::default();
        p.quotas.max_background_processes = BACKGROUND_PROCESSES_UPPER_BOUND + 1;
        assert!(matches!(p.validate(), Err(ProfileError::Invalid(_))));
    }

    #[test]
    fn accepts_background_procs_at_cap() {
        let mut p = PrincipalProfile::default();
        p.quotas.max_background_processes = BACKGROUND_PROCESSES_UPPER_BOUND;
        p.validate().unwrap();
    }

    #[test]
    fn rejects_zero_storage() {
        let mut p = PrincipalProfile::default();
        p.quotas.max_storage_bytes = 0;
        assert!(matches!(p.validate(), Err(ProfileError::Invalid(_))));
    }

    #[test]
    fn rejects_zero_cpu_fuel_per_sec() {
        let mut p = PrincipalProfile::default();
        p.quotas.max_cpu_fuel_per_sec = 0;
        assert!(matches!(p.validate(), Err(ProfileError::Invalid(_))));
    }

    #[test]
    fn rejects_in_flight_calls_out_of_bounds() {
        let mut p = PrincipalProfile::default();
        p.quotas.max_in_flight_calls = 0;
        assert!(matches!(p.validate(), Err(ProfileError::Invalid(_))));

        p.quotas.max_in_flight_calls = IN_FLIGHT_CALLS_UPPER_BOUND + 1;
        assert!(matches!(p.validate(), Err(ProfileError::Invalid(_))));
    }

    #[test]
    fn accepts_in_flight_calls_at_bounds() {
        let mut p = PrincipalProfile::default();
        p.quotas.max_in_flight_calls = 1;
        p.validate().unwrap();
        p.quotas.max_in_flight_calls = IN_FLIGHT_CALLS_UPPER_BOUND;
        p.validate().unwrap();
    }

    // ── Auth ──────────────────────────────────────────────────────────

    #[test]
    fn accepts_all_known_auth_methods() {
        use super::super::AuthMethod;
        let mut p = PrincipalProfile::default();
        p.auth.methods = vec![AuthMethod::Keypair, AuthMethod::Passkey, AuthMethod::System];
        p.validate().unwrap();
    }

    #[test]
    fn ambiguous_device_fingerprint_rejects_profile_and_authority() {
        use super::super::{AuthMethod, DeviceKey, DeviceScope};
        let mut profile = PrincipalProfile::default();
        let full = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
        let scoped = DeviceKey {
            scope: DeviceScope::Scoped {
                allow: vec![],
                deny: vec![],
            },
            ..full.clone()
        };
        profile.auth.methods.push(AuthMethod::Keypair);
        profile.auth.public_keys = vec![full.clone(), scoped];
        assert!(profile.validate().is_err());
        assert!(
            profile
                .active_device(&full.typed_key_id().unwrap())
                .is_none()
        );
    }

    #[test]
    fn accepts_full_scope_device_key() {
        use super::super::{DeviceKey, DeviceScope};
        let mut p = PrincipalProfile::default();
        p.auth.public_keys = vec![DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0)];
        p.validate().unwrap();
    }

    #[test]
    fn accepts_scoped_device_key_with_valid_patterns() {
        use super::super::{DeviceKey, DeviceScope};
        let mut p = PrincipalProfile::default();
        p.auth.public_keys = vec![DeviceKey::new(
            "b".repeat(64),
            DeviceScope::Scoped {
                allow: vec!["self:*".into()],
                deny: vec!["self:auth:pair".into()],
            },
            Some("laptop".into()),
            0,
        )];
        p.validate().unwrap();
    }

    #[test]
    fn active_device_returns_the_only_enabled_keypair() {
        use super::super::{AuthMethod, DeviceKey, DeviceScope};
        let mut profile = PrincipalProfile::default();
        profile.auth.methods.push(AuthMethod::Keypair);
        profile
            .auth
            .public_keys
            .push(DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0));
        let id = profile.auth.public_keys[0]
            .typed_key_id()
            .expect("registered fingerprint");
        assert_eq!(
            profile.active_keypair_keys().map(<[DeviceKey]>::len),
            Some(1)
        );
        assert_eq!(
            profile.active_device(&id).map(|key| key.key_id.as_str()),
            Some(profile.auth.public_keys[0].key_id.as_str())
        );
    }

    #[test]
    fn active_device_is_none_when_disabled() {
        use super::super::{AuthMethod, DeviceKey, DeviceScope};
        let mut profile = PrincipalProfile::default();
        profile.enabled = false;
        profile.auth.methods.push(AuthMethod::Keypair);
        profile
            .auth
            .public_keys
            .push(DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0));
        let id = profile.auth.public_keys[0]
            .typed_key_id()
            .expect("registered fingerprint");
        assert!(profile.active_keypair_keys().is_none());
        assert!(profile.active_device(&id).is_none());
    }

    #[test]
    fn active_device_is_none_without_keypair_method() {
        use super::super::{DeviceKey, DeviceScope};
        let mut profile = PrincipalProfile::default();
        profile
            .auth
            .public_keys
            .push(DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0));
        let id = profile.auth.public_keys[0]
            .typed_key_id()
            .expect("registered fingerprint");
        assert!(profile.active_keypair_keys().is_none());
        assert!(profile.active_device(&id).is_none());
    }

    #[test]
    fn active_device_is_none_for_an_empty_key_list() {
        use super::super::{AuthMethod, DeviceKey, DeviceScope};
        let mut profile = PrincipalProfile::default();
        profile.auth.methods.push(AuthMethod::Keypair);
        let probe = DeviceKey::new("b".repeat(64), DeviceScope::Full, None, 0);
        let id = probe.typed_key_id().expect("probe fingerprint");
        assert_eq!(
            profile.active_keypair_keys().map(<[DeviceKey]>::len),
            Some(0)
        );
        assert!(profile.active_device(&id).is_none());
    }

    #[test]
    fn active_device_selects_the_matching_fingerprint() {
        use super::super::{AuthMethod, DeviceKey, DeviceKeyId, DeviceScope};
        let mut profile = PrincipalProfile::default();
        profile.auth.methods.push(AuthMethod::Keypair);
        profile
            .auth
            .public_keys
            .push(DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0));
        profile
            .auth
            .public_keys
            .push(DeviceKey::new("b".repeat(64), DeviceScope::Full, None, 1));
        let first = profile.auth.public_keys[0].key_id.clone();
        let second = profile.auth.public_keys[1].key_id.clone();
        assert_ne!(first, second);
        let second_id = DeviceKeyId::new(second.clone()).expect("second fingerprint");
        assert_eq!(
            profile
                .active_device(&second_id)
                .map(|key| key.key_id.clone()),
            Some(second)
        );
        let missing = DeviceKey::new("c".repeat(64), DeviceScope::Full, None, 2);
        let missing_id = missing.typed_key_id().expect("absent fingerprint");
        assert!(profile.active_device(&missing_id).is_none());
    }

    #[test]
    fn active_device_denies_two_entries_for_one_fingerprint() {
        use super::super::{AuthMethod, DeviceKey, DeviceKeyId, DeviceScope};
        let mut profile = PrincipalProfile::default();
        let full = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
        let scoped = DeviceKey {
            scope: DeviceScope::Scoped {
                allow: vec![],
                deny: vec![],
            },
            ..full.clone()
        };
        profile.auth.methods.push(AuthMethod::Keypair);
        profile.auth.public_keys = vec![full.clone(), scoped];
        let id = DeviceKeyId::new(full.key_id).expect("duplicate fingerprint");
        assert_eq!(
            profile.active_keypair_keys().map(<[DeviceKey]>::len),
            Some(2)
        );
        assert!(profile.active_device(&id).is_none());
    }

    #[test]
    fn version_one_cannot_persist_a_versioned_registration() {
        use super::super::{DeviceKey, DeviceScope};
        let mut profile = PrincipalProfile {
            profile_version: 1,
            ..Default::default()
        };
        let device = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 1);
        assert!(device.registration_id.is_some());
        profile.auth.public_keys.push(device);
        match profile.validate() {
            Err(ProfileError::Invalid(reason)) => {
                assert!(
                    reason.contains("profile_version 2") && reason.contains("found 1"),
                    "{reason}"
                );
            },
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn rejects_device_key_with_bad_pubkey_len() {
        use super::super::{DeviceKey, DeviceScope};
        let mut p = PrincipalProfile::default();
        // Construct directly so the bad pubkey bypasses the deserialize-time
        // validation and reaches the profile validator.
        p.auth.public_keys = vec![DeviceKey {
            key_id: "deadbeef".into(),
            pubkey: "abc".into(),
            scope: DeviceScope::Full,
            label: None,
            created_at: 0,
            registration_id: None,
        }];
        assert!(matches!(p.validate(), Err(ProfileError::Invalid(_))));
    }

    #[test]
    fn rejects_device_key_with_empty_key_id() {
        use super::super::{DeviceKey, DeviceScope};
        let mut p = PrincipalProfile::default();
        p.auth.public_keys = vec![DeviceKey {
            key_id: String::new(),
            pubkey: "a".repeat(64),
            scope: DeviceScope::Full,
            label: None,
            created_at: 0,
            registration_id: None,
        }];
        assert!(matches!(p.validate(), Err(ProfileError::Invalid(_))));
    }

    #[test]
    fn rejects_device_scope_pattern_with_shell_metachar() {
        use super::super::{DeviceKey, DeviceScope};
        let mut p = PrincipalProfile::default();
        p.auth.public_keys = vec![DeviceKey::new(
            "c".repeat(64),
            DeviceScope::Scoped {
                allow: vec!["self:shutdown;rm".into()],
                deny: vec![],
            },
            None,
            0,
        )];
        let err = p.validate().unwrap_err();
        match err {
            ProfileError::Invalid(msg) => {
                assert!(msg.contains("device scope pattern"), "msg: {msg}");
            },
            other => panic!("expected Invalid, got: {other:?}"),
        }
    }

    #[test]
    fn rejects_device_pubkey_uppercase() {
        use super::super::{DeviceKey, DeviceScope};
        let mut p = PrincipalProfile::default();
        p.auth.public_keys = vec![DeviceKey {
            key_id: "deadbeef".into(),
            pubkey: "A".repeat(64),
            scope: DeviceScope::Full,
            label: None,
            created_at: 0,
            registration_id: None,
        }];
        assert!(matches!(p.validate(), Err(ProfileError::Invalid(_))));
    }

    // ── Groups ────────────────────────────────────────────────────────

    #[test]
    fn accepts_valid_group_names() {
        let mut p = PrincipalProfile::default();
        p.groups = vec![
            "admins".into(),
            "ops_team".into(),
            "agent-007".into(),
            "X".into(),
            "a".repeat(super::super::MAX_GROUP_NAME_LEN),
        ];
        p.validate().unwrap();
    }

    #[test]
    fn rejects_empty_group() {
        assert!(super::super::GroupName::new(String::new()).is_err());
    }

    #[test]
    fn rejects_group_with_bad_char() {
        assert!(super::super::GroupName::new("ops/team").is_err());
    }

    #[test]
    fn rejects_group_too_long() {
        assert!(
            super::super::GroupName::new("a".repeat(super::super::MAX_GROUP_NAME_LEN + 1)).is_err()
        );
    }

    // ── Capsule grants ────────────────────────────────────────────────

    #[test]
    fn accepts_valid_capsule_grants() {
        let mut p = PrincipalProfile::default();
        p.capsules = vec![
            "identity".into(),
            "registry".into(),
            "context-engine".into(),
            "openai-compat".into(),
            "a".repeat(super::super::MAX_CAPSULE_GRANT_LEN),
        ];
        p.validate().unwrap();
    }

    #[test]
    fn rejects_empty_capsule_grant() {
        assert!(super::super::CapsuleGrant::new(String::new()).is_err());
    }

    #[test]
    fn rejects_capsule_grant_with_uppercase() {
        assert!(super::super::CapsuleGrant::new("Identity").is_err());
    }

    #[test]
    fn rejects_capsule_grant_with_bad_char() {
        assert!(super::super::CapsuleGrant::new("ident_ity").is_err());
    }

    #[test]
    fn rejects_capsule_grant_too_long() {
        assert!(
            super::super::CapsuleGrant::new("a".repeat(super::super::MAX_CAPSULE_GRANT_LEN + 1))
                .is_err()
        );
    }

    // ── Grants / revokes (capability grammar) ─────────────────────────

    #[test]
    fn accepts_valid_grants_and_revokes() {
        let mut p = PrincipalProfile::default();
        p.grants = vec!["system:shutdown".into(), "self:*".into(), "*".into()];
        p.revokes = vec!["audit:read:alice".into(), "a:*:b".into()];
        p.validate().unwrap();
    }

    #[test]
    fn rejects_grant_with_shell_metachar() {
        assert!(super::super::CapabilityPattern::new("system:shutdown;rm").is_err());
    }

    #[test]
    fn rejects_grant_with_double_glob() {
        assert!(super::super::CapabilityPattern::new("capsule:**").is_err());
    }

    #[test]
    fn rejects_empty_grant_entry() {
        assert!(super::super::CapabilityPattern::new(String::new()).is_err());
    }

    #[test]
    fn rejects_revoke_with_trailing_colon() {
        assert!(super::super::CapabilityPattern::new("system:").is_err());
    }

    #[test]
    fn typed_field_errors_include_field_and_value() {
        let mut p = PrincipalProfile::default();
        p.grants = vec!["system:".into()];

        let err = p.validate().unwrap_err();
        match err {
            ProfileError::Invalid(msg) => {
                assert!(msg.contains("grants entry"), "msg: {msg}");
                assert!(msg.contains("\"system:\""), "msg: {msg}");
            },
            other => panic!("expected Invalid, got: {other:?}"),
        }
    }

    // ── Network / process ─────────────────────────────────────────────

    #[test]
    fn rejects_whitespace_egress() {
        let mut p = PrincipalProfile::default();
        p.network.egress = vec!["   ".into()];
        assert!(matches!(p.validate(), Err(ProfileError::Invalid(_))));
    }

    #[test]
    fn rejects_empty_process_allow() {
        let mut p = PrincipalProfile::default();
        p.process.allow = vec![String::new()];
        assert!(matches!(p.validate(), Err(ProfileError::Invalid(_))));
    }

    #[test]
    fn rejects_empty_command_always_command() {
        let mut p = PrincipalProfile::default();
        p.approvals
            .command_always
            .push(crate::profile::CommandAlwaysGrant {
                command: "   ".into(),
                location: super::super::CommandApprovalLocation::Hosted,
                workspace_root: None,
            });
        let err = p.validate().unwrap_err();
        match err {
            ProfileError::Invalid(msg) => assert!(msg.contains("command"), "msg: {msg}"),
            other => panic!("expected Invalid, got: {other:?}"),
        }
    }

    #[test]
    fn rejects_empty_command_always_workspace_root() {
        let mut p = PrincipalProfile::default();
        p.approvals
            .command_always
            .push(crate::profile::CommandAlwaysGrant {
                command: "git push".into(),
                workspace_root: Some("   ".into()),
                location: super::super::CommandApprovalLocation::Hosted,
            });
        let err = p.validate().unwrap_err();
        match err {
            ProfileError::Invalid(msg) => assert!(msg.contains("workspace_root"), "msg: {msg}"),
            other => panic!("expected Invalid, got: {other:?}"),
        }
    }

    #[test]
    fn accepts_command_always_with_workspace() {
        let mut p = PrincipalProfile::default();
        p.approvals
            .command_always
            .push(crate::profile::CommandAlwaysGrant {
                command: "git push".into(),
                workspace_root: Some("/tmp".into()),
                location: super::super::CommandApprovalLocation::Hosted,
            });
        p.validate().expect("valid command-always grant");
    }

    // ── Version gate ──────────────────────────────────────────────────

    #[test]
    fn rejects_future_version() {
        let mut p = PrincipalProfile::default();
        p.profile_version = CURRENT_PROFILE_VERSION + 1;
        let err = p.validate().unwrap_err();
        match err {
            ProfileError::Invalid(msg) => assert!(msg.contains("profile_version"), "msg: {msg}"),
            other => panic!("expected Invalid, got: {other:?}"),
        }
    }
}
