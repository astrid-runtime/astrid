//! Fixed-width Base64 indices for an `FSKit` callback UUID.
use vstd::prelude::*;

verus! {

pub(crate) open spec fn uuid_index(id: u128, index: int) -> u8 {
    if index == 21 {
        ((id & 3) << 4) as u8
    } else {
        ((id >> (122 - 6 * index) as u32) & 0x3f) as u8
    }
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "the verified index is below 64 and each shift is bounded"
)]
pub(crate) fn fskit_uuid_index(id: u128, index: usize) -> (out: u8)
    requires index < 22,
    ensures out == uuid_index(id, index as int), out < 64,
{
    if index == 21 {
        let out = ((id & 3) << 4) as u8;
        assert(out < 64) by (bit_vector)
            requires out == (((id & 3) << 4) as u8);
        out
    } else {
        let shift = 122 - 6 * index;
        let out = ((id >> shift) & 0x3f) as u8;
        assert(out < 64) by (bit_vector)
            requires out == (((id >> shift) & 0x3f) as u8);
        out
    }
}

// Each alphabet range is disjoint and preserves the index within it.
pub(crate) open spec fn url_safe_symbol(index: u8) -> u8 {
    if index < 26 { (65 + index as int) as u8 }
    else if index < 52 { (97 + (index as int - 26)) as u8 }
    else if index < 62 { (48 + (index as int - 52)) as u8 }
    else if index == 62 { 45 }
    else { 95 }
}

#[allow(clippy::arithmetic_side_effects, reason = "the verifier bounds each alphabet range")]
pub(crate) fn fskit_url_safe_symbol(index: u8) -> (symbol: u8)
    requires index < 64,
    ensures symbol == url_safe_symbol(index), symbol < 128,
{
    if index < 26 { b'A' + index }
    else if index < 52 { b'a' + (index - 26) }
    else if index < 62 { b'0' + (index - 52) }
    else if index == 62 { b'-' }
    else { b'_' }
}

// A fixed-width UUID always emits 22 ASCII symbols without padding.
pub(crate) fn fskit_uuid_filename_bytes(id: u128) -> (out: Vec<u8>)
    ensures out@.len() == 22,
        forall|i: int| 0 <= i < 22 ==> #[trigger] out@[i] == url_safe_symbol(uuid_index(id, i)),
{
    let mut bytes = Vec::with_capacity(22);
    let mut index = 0;
    #[allow(clippy::arithmetic_side_effects, reason = "the verifier bounds the loop to 22 symbols")]
    while index < 22
        invariant
            0 <= index <= 22,
            bytes@.len() == index,
            forall|i: int| 0 <= i < index ==> #[trigger] bytes@[i] == url_safe_symbol(uuid_index(id, i)),
        decreases 22 - index,
    {
        bytes.push(fskit_url_safe_symbol(fskit_uuid_index(id, index)));
        index += 1;
    }
    bytes
}

// The alphabet is reversible even when the native filesystem folds ASCII case
// only if it preserves the case of socket names as distinct. This lemma is
// about exact filename bytes, before the native namespace interpretation.
proof fn equal_symbols_have_equal_indices(a: u8, b: u8)
    requires a < 64, b < 64, url_safe_symbol(a) == url_safe_symbol(b),
    ensures a == b,
{
}

proof fn equal_indices_have_equal_uuid(a: u128, b: u128)
    requires
        uuid_index(a, 0) == uuid_index(b, 0),
        uuid_index(a, 1) == uuid_index(b, 1),
        uuid_index(a, 2) == uuid_index(b, 2),
        uuid_index(a, 3) == uuid_index(b, 3),
        uuid_index(a, 4) == uuid_index(b, 4),
        uuid_index(a, 5) == uuid_index(b, 5),
        uuid_index(a, 6) == uuid_index(b, 6),
        uuid_index(a, 7) == uuid_index(b, 7),
        uuid_index(a, 8) == uuid_index(b, 8),
        uuid_index(a, 9) == uuid_index(b, 9),
        uuid_index(a, 10) == uuid_index(b, 10),
        uuid_index(a, 11) == uuid_index(b, 11),
        uuid_index(a, 12) == uuid_index(b, 12),
        uuid_index(a, 13) == uuid_index(b, 13),
        uuid_index(a, 14) == uuid_index(b, 14),
        uuid_index(a, 15) == uuid_index(b, 15),
        uuid_index(a, 16) == uuid_index(b, 16),
        uuid_index(a, 17) == uuid_index(b, 17),
        uuid_index(a, 18) == uuid_index(b, 18),
        uuid_index(a, 19) == uuid_index(b, 19),
        uuid_index(a, 20) == uuid_index(b, 20),
        uuid_index(a, 21) == uuid_index(b, 21),
    ensures a == b,
{
    assert(a == b) by (bit_vector) requires
        (((a >> 122) & 0x3f) as u8) == (((b >> 122) & 0x3f) as u8),
        (((a >> 116) & 0x3f) as u8) == (((b >> 116) & 0x3f) as u8),
        (((a >> 110) & 0x3f) as u8) == (((b >> 110) & 0x3f) as u8),
        (((a >> 104) & 0x3f) as u8) == (((b >> 104) & 0x3f) as u8),
        (((a >> 98) & 0x3f) as u8) == (((b >> 98) & 0x3f) as u8),
        (((a >> 92) & 0x3f) as u8) == (((b >> 92) & 0x3f) as u8),
        (((a >> 86) & 0x3f) as u8) == (((b >> 86) & 0x3f) as u8),
        (((a >> 80) & 0x3f) as u8) == (((b >> 80) & 0x3f) as u8),
        (((a >> 74) & 0x3f) as u8) == (((b >> 74) & 0x3f) as u8),
        (((a >> 68) & 0x3f) as u8) == (((b >> 68) & 0x3f) as u8),
        (((a >> 62) & 0x3f) as u8) == (((b >> 62) & 0x3f) as u8),
        (((a >> 56) & 0x3f) as u8) == (((b >> 56) & 0x3f) as u8),
        (((a >> 50) & 0x3f) as u8) == (((b >> 50) & 0x3f) as u8),
        (((a >> 44) & 0x3f) as u8) == (((b >> 44) & 0x3f) as u8),
        (((a >> 38) & 0x3f) as u8) == (((b >> 38) & 0x3f) as u8),
        (((a >> 32) & 0x3f) as u8) == (((b >> 32) & 0x3f) as u8),
        (((a >> 26) & 0x3f) as u8) == (((b >> 26) & 0x3f) as u8),
        (((a >> 20) & 0x3f) as u8) == (((b >> 20) & 0x3f) as u8),
        (((a >> 14) & 0x3f) as u8) == (((b >> 14) & 0x3f) as u8),
        (((a >> 8) & 0x3f) as u8) == (((b >> 8) & 0x3f) as u8),
        (((a >> 2) & 0x3f) as u8) == (((b >> 2) & 0x3f) as u8),
        (((a & 3) << 4) as u8) == (((b & 3) << 4) as u8),
    ;
}

/// Equality of the complete Base64 spelling determines the original UUID.
pub(crate) proof fn equal_fskit_filenames_have_equal_uuid(a: u128, b: u128, name: Seq<u8>)
    requires
        name.len() == 22,
        forall|i: int| 0 <= i < 22 ==> #[trigger] name[i] == url_safe_symbol(uuid_index(a, i)),
        forall|i: int| 0 <= i < 22 ==> #[trigger] name[i] == url_safe_symbol(uuid_index(b, i)),
    ensures a == b,
{
    assert forall|i: int| 0 <= i < 22 implies #[trigger] uuid_index(a, i) == uuid_index(b, i) by {
        assert(name[i] == url_safe_symbol(uuid_index(a, i)));
        assert(name[i] == url_safe_symbol(uuid_index(b, i)));
        let left = uuid_index(a, i);
        let right = uuid_index(b, i);
        let index = i as usize;
        assert(index as int == i);
        let shift = (122 - 6 * i) as u32;
        assert(left < 64 && right < 64) by (bit_vector)
            requires
                left == if index == 21 { ((a & 3) << 4) as u8 }
                    else { ((a >> shift) & 0x3f) as u8 },
                right == if index == 21 { ((b & 3) << 4) as u8 }
                    else { ((b >> shift) & 0x3f) as u8 },
        ;
        equal_symbols_have_equal_indices(left, right);
    }
    assert(uuid_index(a, 0) == uuid_index(b, 0));
    assert(uuid_index(a, 1) == uuid_index(b, 1));
    assert(uuid_index(a, 2) == uuid_index(b, 2));
    assert(uuid_index(a, 3) == uuid_index(b, 3));
    assert(uuid_index(a, 4) == uuid_index(b, 4));
    assert(uuid_index(a, 5) == uuid_index(b, 5));
    assert(uuid_index(a, 6) == uuid_index(b, 6));
    assert(uuid_index(a, 7) == uuid_index(b, 7));
    assert(uuid_index(a, 8) == uuid_index(b, 8));
    assert(uuid_index(a, 9) == uuid_index(b, 9));
    assert(uuid_index(a, 10) == uuid_index(b, 10));
    assert(uuid_index(a, 11) == uuid_index(b, 11));
    assert(uuid_index(a, 12) == uuid_index(b, 12));
    assert(uuid_index(a, 13) == uuid_index(b, 13));
    assert(uuid_index(a, 14) == uuid_index(b, 14));
    assert(uuid_index(a, 15) == uuid_index(b, 15));
    assert(uuid_index(a, 16) == uuid_index(b, 16));
    assert(uuid_index(a, 17) == uuid_index(b, 17));
    assert(uuid_index(a, 18) == uuid_index(b, 18));
    assert(uuid_index(a, 19) == uuid_index(b, 19));
    assert(uuid_index(a, 20) == uuid_index(b, 20));
    assert(uuid_index(a, 21) == uuid_index(b, 21));
    equal_indices_have_equal_uuid(a, b);
}

pub(crate) open spec fn durable_uuid_digit(id: u128, index: int) -> u8 {
    ((id >> (125 - 5 * index) as u32) & 31) as u8
}

pub(crate) open spec fn durable_uuid_symbol(digit: u8) -> u8 {
    if digit < 10 { (48 + digit as int) as u8 }
    else { (97 + digit as int - 10) as u8 }
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "the verified index bounds the shift and the mask bounds the extracted digit"
)]
fn fskit_durable_digit(id: u128, index: usize) -> (digit: u8)
    requires index < 26,
    ensures digit == durable_uuid_digit(id, index as int), digit < 32,
{
    let shift = 125 - 5 * index;
    let digit = ((id >> shift) & 31) as u8;
    assert(digit < 32) by (bit_vector)
        requires digit == (((id >> shift) & 31) as u8);
    digit
}

#[allow(clippy::arithmetic_side_effects, reason = "the verified digit bounds both alphabet intervals")]
fn fskit_durable_symbol(digit: u8) -> (symbol: u8)
    requires digit < 32,
    ensures symbol == durable_uuid_symbol(digit),
        48 <= symbol <= 57 || 97 <= symbol <= 118,
{
    if digit < 10 { b'0' + digit }
    else { b'a' + (digit - 10) }
}

/// Single-case spelling of a durable UUID, including the full suffix.
pub(crate) fn fskit_durable_filename_bytes(id: u128) -> (out: Vec<u8>)
    ensures out@.len() == 26,
        forall|i: int| 0 <= i < 26 ==> #[trigger] out@[i] == durable_uuid_symbol(durable_uuid_digit(id, i)),
        forall|i: int| 0 <= i < 26 ==> (48 <= #[trigger] out@[i] <= 57 || 97 <= out@[i] <= 118),
{
    let mut bytes = Vec::with_capacity(26);
    let mut index = 0;
    #[allow(clippy::arithmetic_side_effects, reason = "the verifier bounds the loop to 26 symbols")]
    while index < 26
        invariant
            0 <= index <= 26,
            bytes@.len() == index,
            forall|i: int| 0 <= i < index ==> #[trigger] bytes@[i] == durable_uuid_symbol(durable_uuid_digit(id, i)),
            forall|i: int| 0 <= i < index ==> (48 <= #[trigger] bytes@[i] <= 57 || 97 <= bytes@[i] <= 118),
        decreases 26 - index,
    {
        bytes.push(fskit_durable_symbol(fskit_durable_digit(id, index)));
        index += 1;
    }
    bytes
}

/// Every complete durable spelling selects one UUID.
#[cfg(verus_keep_ghost)]
pub(crate) proof fn equal_durable_fskit_names_have_equal_uuid(a: u128, b: u128, name: Seq<u8>)
    requires
        name.len() == 26,
        forall|i: int| 0 <= i < 26 ==> #[trigger] name[i] == durable_uuid_symbol(durable_uuid_digit(a, i)),
        forall|i: int| 0 <= i < 26 ==> #[trigger] name[i] == durable_uuid_symbol(durable_uuid_digit(b, i)),
    ensures a == b,
{
    assert forall|i: int| 0 <= i < 26 implies #[trigger] durable_uuid_digit(a, i) == durable_uuid_digit(b, i) by {
        let left = durable_uuid_digit(a, i);
        let right = durable_uuid_digit(b, i);
        let shift = (125 - 5 * i) as u32;
        assert(left < 32 && right < 32) by (bit_vector) requires
            left == (((a >> shift) & 31) as u8),
            right == (((b >> shift) & 31) as u8),
        ;
        assert(name[i] == durable_uuid_symbol(left));
        assert(name[i] == durable_uuid_symbol(right));
    }
    // Instantiate each group at a concrete shift for the bit-vector solver.
    assert(durable_uuid_digit(a, 0) == durable_uuid_digit(b, 0));
    assert(durable_uuid_digit(a, 1) == durable_uuid_digit(b, 1));
    assert(durable_uuid_digit(a, 2) == durable_uuid_digit(b, 2));
    assert(durable_uuid_digit(a, 3) == durable_uuid_digit(b, 3));
    assert(durable_uuid_digit(a, 4) == durable_uuid_digit(b, 4));
    assert(durable_uuid_digit(a, 5) == durable_uuid_digit(b, 5));
    assert(durable_uuid_digit(a, 6) == durable_uuid_digit(b, 6));
    assert(durable_uuid_digit(a, 7) == durable_uuid_digit(b, 7));
    assert(durable_uuid_digit(a, 8) == durable_uuid_digit(b, 8));
    assert(durable_uuid_digit(a, 9) == durable_uuid_digit(b, 9));
    assert(durable_uuid_digit(a, 10) == durable_uuid_digit(b, 10));
    assert(durable_uuid_digit(a, 11) == durable_uuid_digit(b, 11));
    assert(durable_uuid_digit(a, 12) == durable_uuid_digit(b, 12));
    assert(durable_uuid_digit(a, 13) == durable_uuid_digit(b, 13));
    assert(durable_uuid_digit(a, 14) == durable_uuid_digit(b, 14));
    assert(durable_uuid_digit(a, 15) == durable_uuid_digit(b, 15));
    assert(durable_uuid_digit(a, 16) == durable_uuid_digit(b, 16));
    assert(durable_uuid_digit(a, 17) == durable_uuid_digit(b, 17));
    assert(durable_uuid_digit(a, 18) == durable_uuid_digit(b, 18));
    assert(durable_uuid_digit(a, 19) == durable_uuid_digit(b, 19));
    assert(durable_uuid_digit(a, 20) == durable_uuid_digit(b, 20));
    assert(durable_uuid_digit(a, 21) == durable_uuid_digit(b, 21));
    assert(durable_uuid_digit(a, 22) == durable_uuid_digit(b, 22));
    assert(durable_uuid_digit(a, 23) == durable_uuid_digit(b, 23));
    assert(durable_uuid_digit(a, 24) == durable_uuid_digit(b, 24));
    assert(durable_uuid_digit(a, 25) == durable_uuid_digit(b, 25));
    assert(a == b) by (bit_vector) requires
        ((a >> 125) & 31) as u8 == ((b >> 125) & 31) as u8,
        ((a >> 120) & 31) as u8 == ((b >> 120) & 31) as u8,
        ((a >> 115) & 31) as u8 == ((b >> 115) & 31) as u8,
        ((a >> 110) & 31) as u8 == ((b >> 110) & 31) as u8,
        ((a >> 105) & 31) as u8 == ((b >> 105) & 31) as u8,
        ((a >> 100) & 31) as u8 == ((b >> 100) & 31) as u8,
        ((a >> 95) & 31) as u8 == ((b >> 95) & 31) as u8,
        ((a >> 90) & 31) as u8 == ((b >> 90) & 31) as u8,
        ((a >> 85) & 31) as u8 == ((b >> 85) & 31) as u8,
        ((a >> 80) & 31) as u8 == ((b >> 80) & 31) as u8,
        ((a >> 75) & 31) as u8 == ((b >> 75) & 31) as u8,
        ((a >> 70) & 31) as u8 == ((b >> 70) & 31) as u8,
        ((a >> 65) & 31) as u8 == ((b >> 65) & 31) as u8,
        ((a >> 60) & 31) as u8 == ((b >> 60) & 31) as u8,
        ((a >> 55) & 31) as u8 == ((b >> 55) & 31) as u8,
        ((a >> 50) & 31) as u8 == ((b >> 50) & 31) as u8,
        ((a >> 45) & 31) as u8 == ((b >> 45) & 31) as u8,
        ((a >> 40) & 31) as u8 == ((b >> 40) & 31) as u8,
        ((a >> 35) & 31) as u8 == ((b >> 35) & 31) as u8,
        ((a >> 30) & 31) as u8 == ((b >> 30) & 31) as u8,
        ((a >> 25) & 31) as u8 == ((b >> 25) & 31) as u8,
        ((a >> 20) & 31) as u8 == ((b >> 20) & 31) as u8,
        ((a >> 15) & 31) as u8 == ((b >> 15) & 31) as u8,
        ((a >> 10) & 31) as u8 == ((b >> 10) & 31) as u8,
        ((a >> 5) & 31) as u8 == ((b >> 5) & 31) as u8,
        ((a >> 0) & 31) as u8 == ((b >> 0) & 31) as u8,
    ;
}

/// Validate the offered endpoint using the observation of that same path.
pub(crate) fn verify_fskit_endpoint<P: ?Sized, E, Matches, Observe, PathError, SocketError>(
    expected: &P, offered: &P, owner: u32, matches: Matches, observe: Observe,
    wrong_path: PathError, wrong_socket: SocketError,
) -> (result: Result<(), E>)
    where Matches: FnOnce(&P, &P) -> bool,
        Observe: FnOnce(&P) -> Result<(bool, u32, u32), E>,
        PathError: FnOnce() -> E, SocketError: FnOnce() -> E,
    requires
        matches.requires((expected, offered)),
        matches.ensures((expected, offered), true) ==> observe.requires((offered,)),
        wrong_path.requires(()), wrong_socket.requires(()),
    ensures
        result.is_ok() ==> matches.ensures((expected, offered), true)
            && observe.ensures((offered,), Ok((true, owner, 0o600))),
        !matches.ensures((expected, offered), true) ==> result.is_err(),
        result matches Err(error) ==> wrong_path.ensures((), error)
            || wrong_socket.ensures((), error) || observe.ensures((offered,), Err(error)),
{
    if !matches(expected, offered) {
        return Err(wrong_path());
    }
    let (socket, uid, mode) = observe(offered)?;
    if !socket || uid != owner || mode != 0o600 {
        return Err(wrong_socket());
    }
    Ok(())
}

}
