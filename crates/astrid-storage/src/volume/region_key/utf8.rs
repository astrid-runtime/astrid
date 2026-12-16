//! UTF-8 validation for region names read from durable storage.

use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::utf8;

verus! {

/// Return the width of exactly one complete, canonical UTF-8 scalar.
fn scalar_width(bytes:&[u8]) -> (out:Option<usize>)
    ensures out.is_some()==utf8::valid_first_scalar(bytes@),
        out matches Some(width) ==> 0<width<=bytes.len()
            && width as int==utf8::length_of_first_scalar(bytes@),
{
    if bytes.is_empty() { return None; }
    let first=bytes[0];
    if first<=0x7f { return Some(1); }

    if bytes.len()<2 { return None; }
    let second=bytes[1];
    if !(0x80..=0xbf).contains(&second) { return None; }
    if (0xc0..=0xdf).contains(&first) {
        let code=(u32::from(first & 0x1f)<<6) | u32::from(second & 0x3f);
        assert(code==utf8::codepoint_width_2(first,second));
        assert(code<0xd800) by(bit_vector)
            requires code==(((first & 0x1f) as u32)<<6) | ((second & 0x3f) as u32),
        { }
        if code<0x80 { return None; }
        return Some(2);
    }

    if bytes.len()<3 { return None; }
    let third=bytes[2];
    if !(0x80..=0xbf).contains(&third) { return None; }
    if (0xe0..=0xef).contains(&first) {
        let code=(u32::from(first & 0x0f)<<12) | (u32::from(second & 0x3f)<<6)
            | u32::from(third & 0x3f);
        if code<0x800 || (0xd800..=0xdfff).contains(&code) { return None; }
        return Some(3);
    }

    if !(0xf0..=0xf7).contains(&first) || bytes.len()<4 { return None; }
    let fourth=bytes[3];
    if !(0x80..=0xbf).contains(&fourth) { return None; }
    let code=(u32::from(first & 0x07)<<18) | (u32::from(second & 0x3f)<<12)
        | (u32::from(third & 0x3f)<<6) | u32::from(fourth & 0x3f);
    if !(0x0001_0000..=0x0010_ffff).contains(&code) { return None; }
    Some(4)
}

/// Check the entire byte sequence before borrowing it as text.
#[allow(unsafe_code)]
pub(super) fn read_text(bytes:&[u8]) -> (out:Option<&str>)
    ensures out.is_some()==utf8::valid_utf8(bytes@),
        out matches Some(text) ==> utf8::encode_utf8(text@)==bytes@,
{
    let mut remaining=bytes;
    while !remaining.is_empty()
        invariant utf8::valid_utf8(bytes@)==utf8::valid_utf8(remaining@),
        decreases remaining.len(),
    {
        let Some(width)=scalar_width(remaining) else {
            assert(!utf8::valid_utf8(remaining@));
            return None;
        };
        let (_,next)=remaining.split_at(width);
        assert(next@ =~= utf8::pop_first_scalar(remaining@));
        assert(utf8::valid_utf8(remaining@)==utf8::valid_utf8(next@));
        remaining=next;
    }
    assert(utf8::valid_utf8(remaining@));
    // SAFETY: Every byte belongs to a complete UTF-8 scalar checked above.
    // The slice is borrowed immutably throughout the validation and conversion.
    let text=unsafe { str::from_utf8_unchecked(bytes) };
    Some(text)
}

}
