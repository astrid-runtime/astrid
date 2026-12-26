//! Generation and constant-time verification of native mount lease tokens.

use base64::Engine as _;
use rand::{TryRng as _, rngs::SysRng};
use subtle::ConstantTimeEq as _;

pub(super) fn generate_lease_token() -> Result<(String, [u8; 32]), String> {
    let mut secret = [0_u8; 32];
    SysRng
        .try_fill_bytes(&mut secret)
        .map_err(|error| format!("generate mount lease token: {error}"))?;
    let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret);
    Ok(super::lease_authority::callback::bind_issued_credential(
        token,
        |token: &String| token_hash(token),
    ))
}

fn token_hash(token: &str) -> [u8; 32] {
    blake3::derive_key(
        "astrid native storage mount lease token v1",
        token.as_bytes(),
    )
}

pub(super) fn token_matches(expected: &[u8; 32], supplied: &str) -> bool {
    super::lease_authority::callback::compare_credential(
        expected,
        supplied,
        token_hash,
        |issued, supplied| bool::from(issued.ct_eq(supplied)),
    )
}
