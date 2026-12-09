use super::*;

#[test]
fn device_scope_full_roundtrips() {
    let scope = DeviceScope::Full;
    let json = serde_json::to_string(&scope).unwrap();
    assert_eq!(json, r#"{"type":"full"}"#);
    let back: DeviceScope = serde_json::from_str(&json).unwrap();
    assert_eq!(scope, back);
}

#[test]
fn device_scope_scoped_roundtrips() {
    let scope = DeviceScope::Scoped {
        allow: vec!["self:*".into()],
        deny: vec!["self:auth:pair".into()],
    };
    let json = serde_json::to_string(&scope).unwrap();
    let back: DeviceScope = serde_json::from_str(&json).unwrap();
    assert_eq!(scope, back);
    // Tagged on `type` with snake_case variant names.
    assert!(json.contains(r#""type":"scoped""#), "json: {json}");
}

#[test]
fn device_scope_preset_full_and_use_only() {
    assert_eq!(DeviceScope::preset("full"), Some(DeviceScope::Full));
    let use_only = DeviceScope::preset("use-only").expect("use-only preset");
    match use_only {
        DeviceScope::Scoped { allow, deny } => {
            assert_eq!(allow, vec!["self:*".to_string()]);
            assert!(deny.contains(&"self:auth:pair".to_string()));
            assert!(deny.contains(&"self:auth:pair:admin".to_string()));
            assert!(deny.contains(&"delegate:self:*".to_string()));
        },
        DeviceScope::Full => panic!("use-only must be Scoped, got DeviceScope::Full"),
    }
    assert_eq!(DeviceScope::preset("nonexistent"), None);
}

#[test]
fn ambiguous_device_removal_preserves_records_and_authentication_methods() {
    let device = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
    let id = DeviceKeyId::new(device.key_id.clone()).unwrap();
    let mut config = crate::profile::AuthConfig {
        methods: vec![crate::profile::AuthMethod::Keypair],
        public_keys: vec![device.clone(), device.clone()],
    };
    assert!(config.remove_device(&id).is_none());
    assert_eq!(config.public_keys, [device.clone(), device]);
    assert_eq!(config.methods, [crate::profile::AuthMethod::Keypair]);
}

#[test]
fn device_key_id_is_deterministic_blake3_and_short() {
    let hex = "a".repeat(64);
    let a = device_key_id_fingerprint(&hex);
    let b = device_key_id_fingerprint(&hex);
    assert_eq!(a, b, "fingerprint must be deterministic");
    assert_eq!(a, "472c51290d607f10");
    assert_eq!(a.len(), DEVICE_KEY_ID_HEX_LEN);
    assert_ne!(a, device_key_id_fingerprint(&"b".repeat(64)));
}

#[test]
fn device_key_id_newtype_validates_shape() {
    let id = DeviceKeyId::new("0123456789abcdef").unwrap();
    assert_eq!(id.as_str(), "0123456789abcdef");
    assert!(DeviceKeyId::new("0123456789abcde").is_err());
    assert!(DeviceKeyId::new("0123456789abcdeg").is_err());
    assert!(DeviceKeyId::new("0123456789ABCDEF").is_err());
}

#[test]
fn device_pubkey_newtype_normalizes_and_validates() {
    let pubkey = DevicePubkey::normalize(&format!(" ed25519:{} ", "A".repeat(64))).unwrap();
    assert_eq!(pubkey.as_str(), "a".repeat(64));
    assert_eq!(
        DeviceKeyId::for_pubkey(&pubkey).into_inner(),
        device_key_id_fingerprint(pubkey.as_str())
    );
    assert!(DevicePubkey::normalize("deadbeef").is_err());
    assert!(DevicePubkey::from_canonical("A".repeat(64)).is_err());
}

#[test]
fn device_pubkey_newtype_has_generic_string_traits() {
    let hex = "b".repeat(64);
    let pubkey = DevicePubkey::from_canonical(hex.clone()).unwrap();
    assert_eq!(pubkey.as_str(), hex);
    assert_eq!(pubkey, hex);
    assert_eq!(pubkey, hex.as_str());
    assert_eq!(pubkey.to_string(), hex);
    assert_eq!(String::from(pubkey.clone()), hex);

    let parsed: DevicePubkey<String> = hex.parse().unwrap();
    assert_eq!(parsed, hex);
    assert_eq!(DevicePubkey::try_from(hex.clone()).unwrap(), parsed);

    let json = serde_json::to_string(&pubkey).unwrap();
    assert_eq!(json, format!(r#""{hex}""#));
    let decoded: DevicePubkey<String> = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, hex);
}

#[test]
fn device_pubkey_deserialize_rejects_noncanonical_storage_form() {
    let prefixed = format!(r#""ed25519:{}""#, "c".repeat(64));
    assert!(serde_json::from_str::<DevicePubkey<String>>(&prefixed).is_err());

    let uppercase = format!(r#""{}""#, "C".repeat(64));
    assert!(serde_json::from_str::<DevicePubkey<String>>(&uppercase).is_err());
}

#[test]
fn device_key_new_derives_key_id_and_ed25519_entry() {
    let hex = "f".repeat(64);
    let key = DeviceKey::new(hex.clone(), DeviceScope::Full, None, 0);
    assert_eq!(key.key_id, device_key_id_fingerprint(&hex));
    assert_eq!(key.ed25519_entry(), format!("ed25519:{hex}"));
    assert!(key.matches_pubkey(&hex));
    assert!(!key.matches_pubkey(&"e".repeat(64)));
    assert_eq!(key.typed_key_id().unwrap(), key.key_id);
    assert_eq!(key.typed_pubkey().unwrap().as_str(), key.pubkey);
}

#[test]
fn device_key_serializes_as_struct() {
    let key = DeviceKey::new("a".repeat(64), DeviceScope::Full, Some("laptop".into()), 42);
    let json = serde_json::to_value(&key).unwrap();
    assert!(json.get("key_id").is_some());
    assert_eq!(json["pubkey"], "a".repeat(64));
    assert_eq!(json["scope"]["type"], "full");
    assert_eq!(json["label"], "laptop");
    assert_eq!(json["created_at"], 42);
}

#[test]
fn repeated_pairing_gets_a_new_identity_at_the_same_timestamp() {
    let pair = || DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 42);
    let first = pair();
    let second = pair();
    assert_eq!(first.key_id, second.key_id);
    assert!(first.registration_id.is_some());
    assert_ne!(first.registration_id, second.registration_id);
    let saved = toml::to_string(&first).unwrap();
    assert_eq!(toml::from_str::<DeviceKey>(&saved).unwrap(), first);
}

#[test]
fn loading_either_legacy_form_preserves_its_unversioned_identity() {
    let hex = "a".repeat(64);
    let bare = serde_json::json!(format!("ed25519:{hex}"));
    let structured = serde_json::json!({"pubkey": hex});
    for original in [bare, structured] {
        let device: DeviceKey = serde_json::from_value(original).unwrap();
        assert_eq!(device.registration_id, None);
        let saved = serde_json::to_value(&device).unwrap();
        assert!(saved.get("registration_id").is_none());
        assert_eq!(serde_json::from_value::<DeviceKey>(saved).unwrap(), device);
    }
}

#[test]
fn device_key_migrates_legacy_bare_prefixed_key() {
    // A legacy `"ed25519:<hex>"` string loads as a Full-scope device.
    let hex = "a".repeat(64);
    let json = format!(r#""ed25519:{hex}""#);
    let key: DeviceKey = serde_json::from_str(&json).unwrap();
    assert_eq!(key.pubkey, hex);
    assert_eq!(key.scope, DeviceScope::Full);
    assert_eq!(key.label, None);
    assert_eq!(key.created_at, 0);
    assert_eq!(key.key_id, device_key_id_fingerprint(&hex));
}

#[test]
fn device_key_migrates_legacy_bare_unprefixed_uppercase_key() {
    // Bare hex with no prefix, uppercased — normalised to lowercase Full.
    let hex_upper = "A".repeat(64);
    let json = format!(r#""{hex_upper}""#);
    let key: DeviceKey = serde_json::from_str(&json).unwrap();
    assert_eq!(key.pubkey, "a".repeat(64));
    assert_eq!(key.scope, DeviceScope::Full);
}

#[test]
fn device_key_bare_invalid_hex_is_error() {
    // A bare string that is not 64 hex chars is a hard deserialization
    // error — fail-closed, never a partially-trusted key.
    let bad_len = r#""deadbeef""#;
    assert!(serde_json::from_str::<DeviceKey>(bad_len).is_err());
    let non_hex = format!(r#""{}""#, "g".repeat(64));
    assert!(serde_json::from_str::<DeviceKey>(&non_hex).is_err());
    let prefixed_bad = format!(r#""ed25519:{}""#, "z".repeat(64));
    assert!(serde_json::from_str::<DeviceKey>(&prefixed_bad).is_err());
}

#[test]
fn device_key_full_struct_derives_missing_key_id() {
    let hex = "c".repeat(64);
    let json = format!(
        r#"{{"pubkey":"{hex}","scope":{{"type":"scoped","allow":["self:*"],"deny":[]}},"label":"phone","created_at":123}}"#
    );
    let key: DeviceKey = serde_json::from_str(&json).unwrap();
    assert_eq!(key.key_id, device_key_id_fingerprint(&hex));
    assert_eq!(key.label.as_deref(), Some("phone"));
    assert_eq!(key.created_at, 123);
    assert!(matches!(key.scope, DeviceScope::Scoped { .. }));
}

#[test]
fn device_key_full_struct_self_heals_legacy_sha256_key_id() {
    let hex = "a".repeat(64);
    let json =
        format!(r#"{{"key_id":"ffe054fe7ae0cb6d","pubkey":"{hex}","scope":{{"type":"full"}}}}"#);
    let key: DeviceKey = serde_json::from_str(&json).unwrap();
    assert_eq!(key.key_id, "472c51290d607f10");
    assert_eq!(key.key_id, device_key_id_fingerprint(&hex));
}

#[test]
fn device_key_full_struct_normalizes_pubkey() {
    // The struct form normalises its pubkey (strip `ed25519:`, lowercase)
    // exactly like the bare form, so the derived key_id and `matches_pubkey`
    // stay consistent regardless of how the pubkey was written on disk.
    let json = format!(r#"{{"pubkey":"ed25519:{}"}}"#, "A".repeat(64));
    let key: DeviceKey = serde_json::from_str(&json).unwrap();
    assert_eq!(key.pubkey, "a".repeat(64));
    assert_eq!(key.key_id, device_key_id_fingerprint(&"a".repeat(64)));
}

#[test]
fn device_key_full_struct_defaults_scope_to_full() {
    let hex = "d".repeat(64);
    let json = format!(r#"{{"pubkey":"{hex}"}}"#);
    let key: DeviceKey = serde_json::from_str(&json).unwrap();
    assert_eq!(key.scope, DeviceScope::Full);
    assert_eq!(key.label, None);
    assert_eq!(key.created_at, 0);
}

#[test]
fn device_key_full_struct_rejects_unknown_field() {
    let hex = "e".repeat(64);
    let json = format!(r#"{{"pubkey":"{hex}","bogus":true}}"#);
    // `deny_unknown_fields` on the struct mirror means a stray field is
    // not silently dropped. The untagged enum then falls through to the
    // Bare(String) arm, which rejects a non-string map — so the whole
    // parse is an error rather than an under-validated key.
    assert!(serde_json::from_str::<DeviceKey>(&json).is_err());
}
