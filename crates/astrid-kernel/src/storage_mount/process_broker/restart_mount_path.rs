//! Decode the exact Linux mountinfo path escapes used by restart recovery.
use vstd::prelude::*;

verus! {

pub(super) open spec fn escaped(a: u8, b: u8, c: u8) -> Option<u8> {
    match (a,b,c) {
        (48,52,48) => Some(b' '),
        (48,49,49) => Some(b'\t'),
        (48,49,50) => Some(b'\n'),
        (49,51,52) => Some(b'\\'),
        _ => None,
    }
}

pub(super) closed spec fn decode(bytes: Seq<u8>) -> Option<Seq<u8>>
    decreases bytes.len(),
{
    if bytes.len() == 0 {
        Some(Seq::empty())
    } else if bytes[0] != b'\\' {
        match decode(bytes.skip(1)) {
            Some(tail) => Some(seq![bytes[0]] + tail),
            None => None,
        }
    } else if bytes.len() < 4 {
        None
    } else {
        match (escaped(bytes[1],bytes[2],bytes[3]), decode(bytes.skip(4))) {
            (Some(byte), Some(tail)) => Some(seq![byte] + tail),
            _ => None,
        }
    }
}

pub(super) fn decode_path(encoded: &[u8]) -> (out: Option<Vec<u8>>)
    ensures match out {
        Some(path) => encoded@.len() > 0 && encoded@[0] == b'/' && decode(encoded@) == Some(path@),
        None => encoded@.len() == 0 || encoded@[0] != b'/' || decode(encoded@).is_none(),
    },
{
    if encoded.first() != Some(&b'/') {
        return None;
    }
    let mut path = Vec::with_capacity(encoded.len());
    let mut cursor = 0usize;
    proof {
        assert(encoded@.skip(0) =~= encoded@);
        if let Some(tail) = decode(encoded@) {
            assert(path@ + tail =~= tail);
        }
    }
    while cursor < encoded.len()
        invariant
            encoded@.len() > 0 && encoded@[0] == b'/',
            cursor <= encoded.len(),
            decode(encoded@) == match decode(encoded@.skip(cursor as int)) {
                Some(tail) => Some(path@ + tail),
                None => None,
            },
        decreases encoded.len() - cursor,
    {
        let first = encoded[cursor];
        let ghost before = path@;
        let ghost remaining = encoded@.skip(cursor as int);
        proof {
            reveal_with_fuel(decode, 2);
            assert(remaining[0] == first);
        }
        let (value, width) = if first == b'\\' {
            if cursor.saturating_add(3) >= encoded.len() {
                assert(remaining.len() < 4);
                return None;
            }
            let a = encoded[cursor.saturating_add(1)];
            let b = encoded[cursor.saturating_add(2)];
            let c = encoded[cursor.saturating_add(3)];
            proof { assert(remaining[1] == a && remaining[2] == b && remaining[3] == c); }
            let value = match (a,b,c) {
                (b'0',b'4',b'0') => b' ',
                (b'0',b'1',b'1') => b'\t',
                (b'0',b'1',b'2') => b'\n',
                (b'1',b'3',b'4') => b'\\',
                _ => return None,
            };
            (value, 4usize)
        } else {
            (first, 1usize)
        };
        path.push(value);
        let next = cursor.saturating_add(width);
        proof {
            assert(encoded@.skip(next as int) =~= remaining.skip(width as int));
            assert(path@ =~= before + seq![value]);
            if let Some(tail) = decode(encoded@.skip(next as int)) {
                assert((before + (seq![value] + tail)) =~= path@ + tail);
            }
        }
        cursor = next;
    }
    proof {
        reveal(decode);
        assert(encoded@.skip(cursor as int) =~= Seq::<u8>::empty());
        assert(path@ + Seq::<u8>::empty() =~= path@);
    }
    Some(path)
}

}
