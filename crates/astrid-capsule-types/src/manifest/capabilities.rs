//! The `[capabilities]` block — what a capsule asks for from the OS.
//!
//! Every field is fail-closed by default (empty `Vec` or `false`). The kernel
//! security gates consult these allowlists before granting access.

use serde::{Deserialize, Serialize};

/// A collection of capabilities the capsule requests from the OS.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct CapabilitiesDef {
    /// Whether the capsule acts as a long-lived uplink/daemon (e.g. the CLI proxy).
    /// When true, the WASM execution timeout is disabled.
    #[serde(default)]
    pub uplink: bool,
    /// Network domains the capsule wants to access.
    #[serde(default)]
    pub net: Vec<String>,
    /// Scoped KV store access requests.
    /// Note: KV access is inherently scoped per-capsule at runtime,
    /// so this field is currently not enforced via a security gate, but
    /// is present for future cross-capsule KV request declarations.
    #[serde(default)]
    pub kv: Vec<String>,
    /// VFS read paths.
    #[serde(default)]
    pub fs_read: Vec<String>,
    /// VFS write paths.
    #[serde(default)]
    pub fs_write: Vec<String>,
    /// Legacy host process executions (the "Airlock Override").
    #[serde(default)]
    pub host_process: Vec<String>,
    /// Operator sub-grant of `host_process`: whether the capsule may spawn
    /// PERSISTENT (host-owned, instance-outliving) background processes via
    /// `astrid:process.spawn-persistent`, not just ephemeral `spawn-background`.
    ///
    /// Fail-closed (default `false`). `host_process` alone grants only
    /// ephemeral exec, whose child is reaped when the spawning instance resets.
    /// A persistent child survives the instance and — on macOS, which has no
    /// `die-with-parent` — a daemon hard-crash can orphan a still-sandboxed
    /// child, so persistence is an additional operator-reviewed opt-in on top
    /// of `host_process`. Without it, `spawn-persistent` returns
    /// `capability-denied` (the ephemeral `spawn` / `spawn-background` stay
    /// available under `host_process`).
    #[serde(default)]
    pub allow_persistent: bool,
    /// Unix/TCP socket bind addresses the capsule requires.
    #[serde(default)]
    pub net_bind: Vec<String>,
    /// Concurrent run-loop workers for a loopback TCP server capsule. Each worker
    /// is an independent Store running `run()` and accepting on the shared bound
    /// listener, so N workers serve N connections concurrently. None/1 = today's
    /// single-instance behavior. Only honored for run-loop capsules that declare
    /// a TCP `net_bind` (unix-only `unix:*` does not qualify) and no
    /// `host_process`. Interceptors force the count back to 1.
    #[serde(default)]
    pub bind_workers: Option<usize>,
    /// Outbound TCP destinations the capsule is allowed to connect to.
    ///
    /// Each entry is a `"host:port"` pattern. The `host` portion is a
    /// literal DNS name or `*` (universal — see security review note
    /// before allowing). The `port` portion is a decimal `u16` or `*`
    /// (any port for the named host). Empty list → no outbound TCP
    /// (fail-closed). Gated by the `astrid:capsule/net.net-connect-tcp`
    /// host fn; the same kernel-side SSRF airlock that gates
    /// `http-request` runs on the resolved IP after the capability
    /// check passes.
    #[serde(default)]
    pub net_connect: Vec<String>,
    /// Identity operations this capsule is allowed to perform.
    ///
    /// Valid values: `"resolve"` (read-only lookups), `"link"` (create/delete
    /// links, list links), `"admin"` (create users). The hierarchy is
    /// `admin > link > resolve` - higher levels imply all lower levels.
    ///
    /// An empty list means NO identity access (fail-closed).
    #[serde(default)]
    pub identity: Vec<String>,
    /// Whether the capsule may override or modify the system prompt via the
    /// prompt builder's hook pipeline.
    ///
    /// When `false` (default), hook responses from this capsule have their
    /// `systemPrompt`, `prependSystemContext`, and `appendSystemContext`
    /// fields stripped. Only `prependContext` (user-visible context) passes
    /// through.
    ///
    /// This is a critical security boundary: unprivileged capsules cannot
    /// inject arbitrary instructions into the LLM's system prompt.
    #[serde(default)]
    pub allow_prompt_injection: bool,
}

/// One exact expansion from a previously accepted capability snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityExpansion {
    /// Manifest capability field (`net_connect`, `fs_write`, and so on).
    pub name: String,
    /// Newly requested allowlist values, or `"enabled"` for a boolean flag.
    pub added: Vec<String>,
}

impl CapabilitiesDef {
    /// Merge another capability set into this one — the field-by-field UNION of
    /// both (allowlists concatenated, flags OR-ed). Used by discovery to fold
    /// each `[[component]].capabilities` into the root `[capabilities]` so the
    /// security gate — which reads only the root — sees everything a component
    /// declared.
    ///
    /// EXHAUSTIVE by construction: the destructuring `let` binds every field
    /// with no `..` rest pattern, so adding a field to `CapabilitiesDef` fails
    /// to compile here until it is handled. This is the guard against the
    /// silent-drop bug (#1232) where a hand-enumerated merge forgot fields
    /// (`net_connect`, `identity`, `bind_workers`, …), granting them nothing at
    /// load time even though `astrid capsule show` displayed them.
    pub fn merge_from(&mut self, other: &CapabilitiesDef) {
        let CapabilitiesDef {
            uplink,
            net,
            kv,
            fs_read,
            fs_write,
            host_process,
            allow_persistent,
            net_bind,
            net_connect,
            identity,
            allow_prompt_injection,
            bind_workers,
        } = other;
        self.uplink |= *uplink;
        self.allow_persistent |= *allow_persistent;
        self.allow_prompt_injection |= *allow_prompt_injection;
        self.net.extend(net.iter().cloned());
        self.kv.extend(kv.iter().cloned());
        self.fs_read.extend(fs_read.iter().cloned());
        self.fs_write.extend(fs_write.iter().cloned());
        self.host_process.extend(host_process.iter().cloned());
        self.net_bind.extend(net_bind.iter().cloned());
        self.net_connect.extend(net_connect.iter().cloned());
        self.identity.extend(identity.iter().cloned());
        // Scalar, not a list: a component declaring bind_workers wins over the
        // root default. Single-component capsules — the common case — simply
        // promote it up so the run-loop worker count is honoured at the gate.
        if bind_workers.is_some() {
            self.bind_workers = *bind_workers;
        }
    }

    /// Whether a serialized capability field counts as HELD: a non-empty
    /// allowlist (`Vec` → JSON array) or an enabled flag (`bool` → JSON
    /// `true`). Any other JSON shape is fail-closed (`false`) — a future
    /// capability field whose "held" meaning is neither of those two must opt
    /// in here deliberately rather than be silently reported.
    fn value_is_held(value: &serde_json::Value) -> bool {
        use super::capability_value::{CapabilityValue, is_held};
        let observed = match value {
            serde_json::Value::Bool(enabled) => CapabilityValue::Flag(*enabled),
            serde_json::Value::Array(allowlist) => CapabilityValue::Allowlist(allowlist.len()),
            _ => CapabilityValue::Other,
        };
        is_held(observed)
    }

    /// The capability NAMES this capsule declared in its `[capabilities]`
    /// manifest block (`host_process`, `net_connect`, `fs_read`, …) — the
    /// capability categories, NOT the scoped arguments within them
    /// (allowlists, `host:port`, paths).
    ///
    /// DERIVED from the struct itself, not a hand-maintained list: every field
    /// IS a capability, so the names are the struct's serialized field names
    /// (which are exactly the manifest TOML keys — no `#[serde(rename)]`),
    /// filtered to the ones that are held (a non-empty allowlist or an enabled
    /// flag). Adding a field to `CapabilitiesDef` therefore flows through
    /// `held_names` AND [`has`](Self::has) automatically — there is no parallel
    /// list to drift from the struct, which is the very code-vs-manifest drift
    /// this introspection surface exists to prevent. Returned sorted, so the
    /// order is deterministic and independent of serde's map ordering.
    ///
    /// Backs `astrid:sys/host.enumerate-capabilities`; `n` appears here iff
    /// [`has(n)`](Self::has) is true.
    pub fn held_names(&self) -> Vec<String> {
        let serde_json::Value::Object(fields) =
            serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
        else {
            return Vec::new();
        };
        let mut names: Vec<String> = fields
            .into_iter()
            .filter(|(_, value)| Self::value_is_held(value))
            .map(|(name, _)| name)
            .collect();
        names.sort_unstable();
        names
    }

    /// Whether this capsule holds the named capability — the per-name dual of
    /// [`held_names`](Self::held_names), derived from the same serialized form
    /// so the two cannot disagree. `has(n)` is true exactly when `n` is in
    /// `held_names()`. Unknown names are fail-closed (`false`), so this backs
    /// `astrid:sys/host.check-capsule-capability` directly.
    pub fn has(&self, name: &str) -> bool {
        let serde_json::Value::Object(fields) =
            serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
        else {
            return false;
        };
        fields.get(name).is_some_and(Self::value_is_held)
    }

    /// Return the exact authority this set adds beyond `approved`.
    ///
    /// The comparison is derived from the serialized struct so a newly-added
    /// capability field cannot be omitted from install review by a parallel
    /// hand-maintained field list. Boolean flags report `enabled`; allowlists
    /// report only new values. Unknown future JSON shapes fail conservatively
    /// by reporting the complete changed value when it is held.
    #[must_use]
    pub fn expansions_from(&self, approved: &Self) -> Vec<CapabilityExpansion> {
        let serde_json::Value::Object(requested) =
            serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
        else {
            return Vec::new();
        };
        let serde_json::Value::Object(previous) =
            serde_json::to_value(approved).unwrap_or(serde_json::Value::Null)
        else {
            return Vec::new();
        };

        let mut expansions = Vec::new();
        for (name, value) in requested {
            let old = previous.get(&name).unwrap_or(&serde_json::Value::Null);
            let added = match &value {
                serde_json::Value::Bool(true) if old != &serde_json::Value::Bool(true) => {
                    vec!["enabled".to_string()]
                },
                serde_json::Value::Array(values) => {
                    let old_values = old.as_array().map_or(&[][..], Vec::as_slice);
                    values
                        .iter()
                        .filter(|candidate| !old_values.contains(candidate))
                        .map(display_value)
                        .collect()
                },
                other if Self::value_is_held(other) && other != old => {
                    vec![display_value(other)]
                },
                _ => Vec::new(),
            };
            if !added.is_empty() {
                expansions.push(CapabilityExpansion { name, added });
            }
        }
        expansions.sort_unstable_by(|left, right| left.name.cmp(&right.name));
        expansions
    }
}

fn display_value(value: &serde_json::Value) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), ToString::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1232 regression + exhaustiveness guard: `merge_from` unions EVERY field.
    /// Both source structs are fully-populated literals (no `..Default`), so
    /// adding a field to `CapabilitiesDef` fails to compile here until this test
    /// covers it — the same forcing function `merge_from` itself relies on.
    #[test]
    fn merge_from_unions_every_field() {
        let mut base = CapabilitiesDef {
            uplink: false,
            net: vec!["a.example".into()],
            kv: vec!["k1".into()],
            fs_read: vec!["/r1".into()],
            fs_write: vec!["/w1".into()],
            host_process: vec!["/bin/a".into()],
            allow_persistent: false,
            net_bind: vec!["127.0.0.1:1".into()],
            net_connect: vec!["h1:1".into()],
            identity: vec!["resolve".into()],
            allow_prompt_injection: false,
            bind_workers: None,
        };
        let other = CapabilitiesDef {
            uplink: true,
            net: vec!["b.example".into()],
            kv: vec!["k2".into()],
            fs_read: vec!["/r2".into()],
            fs_write: vec!["/w2".into()],
            host_process: vec!["/bin/b".into()],
            allow_persistent: true,
            net_bind: vec!["127.0.0.1:2".into()],
            net_connect: vec!["h2:2".into()],
            identity: vec!["link".into()],
            allow_prompt_injection: true,
            bind_workers: Some(4),
        };
        base.merge_from(&other);

        // Allowlists are the concatenated union of both.
        assert_eq!(base.net, ["a.example", "b.example"].map(String::from));
        assert_eq!(base.kv, ["k1", "k2"].map(String::from));
        assert_eq!(base.fs_read, ["/r1", "/r2"].map(String::from));
        assert_eq!(base.fs_write, ["/w1", "/w2"].map(String::from));
        assert_eq!(base.host_process, ["/bin/a", "/bin/b"].map(String::from));
        assert_eq!(
            base.net_bind,
            ["127.0.0.1:1", "127.0.0.1:2"].map(String::from)
        );
        assert_eq!(base.net_connect, ["h1:1", "h2:2"].map(String::from)); // the field #1232 dropped
        assert_eq!(base.identity, ["resolve", "link"].map(String::from));
        // Flags requested only by the component are carried into the root.
        // Starting these false is important: a merge that accidentally ignored
        // the source flags would otherwise pass this exhaustiveness regression.
        assert!(base.uplink);
        assert!(base.allow_persistent);
        assert!(base.allow_prompt_injection);
        // Scalar, not a list: a component's worker count is promoted to the
        // root, which is what the security gate and the run-loop builder read.
        assert_eq!(base.bind_workers, Some(4));
    }

    /// A component that declares no worker count must not erase one the root
    /// already set — the mirror of the flag test below, for the scalar field.
    #[test]
    fn merge_from_preserves_root_bind_workers_when_component_is_silent() {
        let mut base = CapabilitiesDef {
            bind_workers: Some(8),
            ..CapabilitiesDef::default()
        };

        base.merge_from(&CapabilitiesDef::default());

        assert_eq!(base.bind_workers, Some(8));
    }

    #[test]
    fn merge_from_preserves_root_flags_when_component_flags_are_false() {
        let mut base = CapabilitiesDef {
            uplink: true,
            allow_persistent: true,
            allow_prompt_injection: true,
            ..CapabilitiesDef::default()
        };

        base.merge_from(&CapabilitiesDef::default());

        assert!(base.uplink);
        assert!(base.allow_persistent);
        assert!(base.allow_prompt_injection);
    }

    /// A fully-populated set: every list non-empty, every bool true. Every
    /// name must be reported by `held_names` AND answer true to `has`.
    #[test]
    fn held_names_and_has_agree_when_all_held() {
        let caps = CapabilitiesDef {
            uplink: true,
            net: vec!["example.com".into()],
            kv: vec!["scope".into()],
            fs_read: vec!["/r".into()],
            fs_write: vec!["/w".into()],
            host_process: vec!["bash".into()],
            allow_persistent: true,
            net_bind: vec!["127.0.0.1:0".into()],
            bind_workers: None,
            net_connect: vec!["host:443".into()],
            identity: vec!["resolve".into()],
            allow_prompt_injection: true,
        };
        let names = caps.held_names();
        let expected = [
            "allow_persistent",
            "allow_prompt_injection",
            "fs_read",
            "fs_write",
            "host_process",
            "identity",
            "kv",
            "net",
            "net_bind",
            "net_connect",
            "uplink",
        ];
        assert_eq!(
            names, expected,
            "deterministic, sorted order — all 11 fields"
        );
        for n in expected {
            assert!(caps.has(n), "has({n}) must agree with held_names");
        }

        // Derivation guard: with every field held, `held_names` must report
        // EVERY serialized field — not a hand-picked subset. A capability
        // added to `CapabilitiesDef` is then surfaced without editing this
        // module (and if its JSON shape is not bool/array, `value_is_held`
        // fails this on purpose, forcing a deliberate decision).
        let serde_json::Value::Object(fields) = serde_json::to_value(&caps).unwrap() else {
            panic!("CapabilitiesDef serializes to a JSON object");
        };
        // Deliberate decision, forced by the guard above: `bind_workers` is a
        // TUNING SCALAR, not a capability. It grants no authority — it only
        // parameterises an already-granted `net_bind` by saying how many worker
        // Stores serve the port. So it must not appear in `held_names`, which
        // answers "what does this capsule hold" for `astrid capsule show` and
        // the audit trail. Listing a worker count as a held capability would
        // misreport the security posture.
        //
        // Named rather than counted, so a future non-capability field trips
        // this same assertion and gets the same deliberate decision.
        const NON_CAPABILITY_FIELDS: &[&str] = &["bind_workers"];
        for name in NON_CAPABILITY_FIELDS {
            assert!(
                !caps.has(name),
                "{name} is not a capability and must not be reported as held"
            );
        }
        let capability_fields = fields
            .keys()
            .filter(|field| !NON_CAPABILITY_FIELDS.contains(&field.as_str()))
            .count();
        assert_eq!(
            names.len(),
            capability_fields,
            "held_names must cover every serialized capability field"
        );
    }

    /// The default (fail-closed) set holds nothing.
    #[test]
    fn default_holds_nothing() {
        let caps = CapabilitiesDef::default();
        assert!(caps.held_names().is_empty());
        for n in [
            "uplink",
            "net",
            "kv",
            "fs_read",
            "fs_write",
            "host_process",
            "allow_persistent",
            "net_bind",
            "net_connect",
            "identity",
            "allow_prompt_injection",
        ] {
            assert!(!caps.has(n), "empty set must not report {n}");
        }
    }

    /// Unknown capability names are fail-closed.
    #[test]
    fn unknown_name_is_false() {
        let caps = CapabilitiesDef {
            host_process: vec!["bash".into()],
            ..Default::default()
        };
        assert!(!caps.has("not_a_capability"));
        assert!(!caps.has(""));
        assert!(caps.has("host_process"));
        assert_eq!(caps.held_names(), vec!["host_process".to_string()]);
    }

    #[test]
    fn expansions_report_exact_new_values_and_flags() {
        let approved = CapabilitiesDef {
            fs_read: vec!["/existing".into()],
            net_connect: vec!["api.example:443".into()],
            ..Default::default()
        };
        let requested = CapabilitiesDef {
            fs_read: vec!["/existing".into(), "/new".into()],
            net_connect: vec!["api.example:443".into()],
            allow_prompt_injection: true,
            ..Default::default()
        };
        assert_eq!(
            requested.expansions_from(&approved),
            vec![
                CapabilityExpansion {
                    name: "allow_prompt_injection".into(),
                    added: vec!["enabled".into()],
                },
                CapabilityExpansion {
                    name: "fs_read".into(),
                    added: vec!["/new".into()],
                },
            ]
        );
    }

    #[test]
    fn reductions_do_not_count_as_expansion() {
        let approved = CapabilitiesDef {
            net_connect: vec!["*:*".into(), "api.example:443".into()],
            allow_persistent: true,
            ..Default::default()
        };
        let requested = CapabilitiesDef {
            net_connect: vec!["api.example:443".into()],
            ..Default::default()
        };
        assert!(requested.expansions_from(&approved).is_empty());
    }
}
