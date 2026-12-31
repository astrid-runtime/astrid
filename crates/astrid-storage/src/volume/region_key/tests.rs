//! Compatibility with the original Unicode and path-component policy.

use super::{MAX_REGION_NAME_BYTES, VolumeRegion};

fn previously_accepted(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_REGION_NAME_BYTES
        && !name.starts_with('/')
        && !name.ends_with('/')
        && !name.contains('\\')
        && !name.chars().any(char::is_control)
        && !name
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
}

#[test]
fn region_name_preserves_unicode_control_classification() {
    for value in 0..=char::MAX as u32 {
        if let Some(character) = char::from_u32(value) {
            let mut encoded = [0; 4];
            let name = character.encode_utf8(&mut encoded);
            #[cfg(not(target_family = "wasm"))]
            assert_eq!(
                crate::storage_utf8::read_text(name.as_bytes()),
                Some(&*name)
            );
            assert_eq!(
                VolumeRegion::new(&*name).is_ok(),
                previously_accepted(name),
                "U+{value:04X}"
            );
        }
    }
}

#[cfg(not(target_family = "wasm"))]
#[test]
fn journal_utf8_agrees_with_std_on_malformed_boundaries() {
    for bytes in [
        &b""[..],
        b"name/\xc3\xa9/\xf0\x9f\x8c\x92",
        b"a/\x80",
        b"a/\xc0\xaf",
        b"a/\xc2",
        b"a/\xe0\x9f\xbf",
        b"a/\xed\xa0\x80",
        b"a/\xf0\x8f\xbf\xbf",
        b"a/\xf4\x90\x80\x80",
        b"a/\xf7\xbf\xbf\xbf",
        b"a/\xf0\x90\x80/",
        b"a/\xf4\x8f\xbf\xbf",
    ] {
        assert_eq!(
            crate::storage_utf8::read_text(bytes),
            str::from_utf8(bytes).ok()
        );
    }
}

#[test]
fn region_name_preserves_component_and_byte_boundaries() {
    for name in [
        "",
        "/a",
        "a/",
        "a//b",
        "a/./b",
        "a/../b",
        "a/.../b",
        "a/.b",
        "a/b..",
        "a/.",
        "a/..",
        "é/🜁.é",
        "é/\u{009f}/b",
        "é/\u{00a0}/b",
        &"é".repeat(256),
        &format!("{}a", "é".repeat(256)),
    ] {
        assert_eq!(
            VolumeRegion::new(name).is_ok(),
            previously_accepted(name),
            "{name:?}"
        );
    }
}
