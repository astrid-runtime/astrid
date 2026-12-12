use std::collections::HashMap;
use std::sync::Arc;

use astrid_storage::build_secret_store;

use crate::engine::wasm::bindings::astrid::sys::host::Host as SysHost;
use crate::engine::wasm::test_fixtures::minimal_host_state;

fn make_host_state() -> crate::engine::wasm::host_state::HostState {
    minimal_host_state(tokio::runtime::Handle::current())
}

/// Regression for the v0.7 smoke-test gap: the gateway's
/// `POST /api/capsules/{id}/env/{field}` route writes overrides
/// to the host-only typed control namespace, but the kernel's
/// `get_config` host-fn used to only consult the manifest
/// defaults loaded into `self.config` at capsule boot — so the
/// route was effectively write-only for any principal other
/// than the load-time owner. The smoking gun was openai-compat:
/// `base_url` overridden to `http://localhost:1234` (LM Studio)
/// for a gateway-minted bearer still hit `api.openai.com` (the
/// manifest default). With the per-invocation overlay wired in,
/// the override now wins.
#[tokio::test]
async fn overlay_value_wins_over_manifest_default() {
    let mut state = make_host_state();
    state.config.insert(
        "base_url".into(),
        serde_json::Value::String("https://api.openai.com".into()),
    );

    let mut overlay = HashMap::new();
    overlay.insert("base_url".into(), "http://localhost:1234".into());
    state.invocation_env_overlay = Some(overlay);

    let value = state.get_config("base_url".into()).expect("host call");
    assert_eq!(value.as_deref(), Some("http://localhost:1234"));
}

#[tokio::test]
async fn manifest_default_used_when_overlay_missing_key() {
    let mut state = make_host_state();
    state.config.insert(
        "base_url".into(),
        serde_json::Value::String("https://api.openai.com".into()),
    );

    // Overlay installed but missing `base_url` — must fall
    // through to manifest defaults rather than returning None.
    let mut overlay = HashMap::new();
    overlay.insert("model".into(), "qwen3.5".into());
    state.invocation_env_overlay = Some(overlay);

    let value = state.get_config("base_url".into()).expect("host call");
    assert_eq!(value.as_deref(), Some("https://api.openai.com"));
}

#[tokio::test]
async fn no_overlay_falls_back_to_manifest_default() {
    let mut state = make_host_state();
    state
        .config
        .insert("model".into(), serde_json::Value::String("gpt-5.4".into()));

    // No overlay installed at all — single-tenant capsule load.
    assert!(state.invocation_env_overlay.is_none());

    let value = state.get_config("model".into()).expect("host call");
    assert_eq!(value.as_deref(), Some("gpt-5.4"));
}

#[tokio::test]
async fn secret_env_uses_principal_control_scope() {
    let principal = astrid_core::PrincipalId::new("agent-alice").unwrap();
    let principal_uid = astrid_core::PrincipalUid::from_bytes([0xA1; 32]);
    let backend = Arc::new(astrid_storage::MemoryKvStore::new());
    let scope = astrid_storage::ScopedKvStore::new(
        backend,
        astrid_storage::env::principal_secret_namespace(principal_uid, "test"),
    )
    .unwrap();
    let store = build_secret_store("test", scope, tokio::runtime::Handle::current());
    store.set("API_KEY", "control-scope-secret").unwrap();

    let mut state = make_host_state();
    state.principal = principal;
    state.capsule_id = crate::capsule::CapsuleId::new("test").unwrap();
    state.secret_env.insert("API_KEY".into());
    state.secret_store = store;

    assert_eq!(
        state.get_config("API_KEY".into()).expect("host call"),
        Some("control-scope-secret".into())
    );
    assert!(state.file_secret_root.is_none());
}
