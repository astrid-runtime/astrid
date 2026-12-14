//! Exact nonzero decimal mount identities from Linux mountinfo.
use vstd::prelude::*;

verus! {

pub(super) closed spec fn decimal(bytes: Seq<u8>) -> Option<nat>
    decreases bytes.len(),
{
    if bytes.len() == 0 {
        Some(0)
    } else {
        let last = bytes.last();
        if b'0' <= last <= b'9' {
            match decimal(bytes.drop_last()) {
                Some(prefix) => Some((prefix * 10 + last - b'0') as nat),
                None => None,
            }
        } else {
            None
        }
    }
}

pub(super) fn parse_mount_number(bytes: &[u8]) -> (out: Option<u64>)
    ensures match out {
        Some(value) => value > 0 && decimal(bytes@) == Some(value as nat),
        None => match decimal(bytes@) {
            Some(value) => value == 0 || value > u64::MAX,
            None => true,
        },
    },
{
    let mut number = 0u64;
    let mut cursor = 0usize;
    let ghost length = bytes@.len();
    proof {
        reveal(decimal);
        assert(bytes@.take(0) =~= Seq::<u8>::empty());
    }
    while cursor < bytes.len()
        invariant cursor <= bytes.len(),
            decimal(bytes@.take(cursor as int)) == Some(number as nat),
        decreases bytes.len() - cursor,
    {
        let byte = bytes[cursor];
        let next = cursor.saturating_add(1);
        proof {
            reveal(decimal);
            assert(bytes@.take(next as int).last() == byte);
            assert(bytes@.take(next as int).drop_last() =~= bytes@.take(cursor as int));
        }
        let digit = byte.wrapping_sub(b'0');
        if digit > 9 {
            proof {
                assert(decimal(bytes@.take(next as int)).is_none());
                invalid_tail(bytes@, next as nat);
            }
            return None;
        }
        let digit = u64::from(digit);
        let ghost exact = number as nat * 10 + digit as nat;
        assert(decimal(bytes@.take(next as int)) == Some(exact));
        let Some(scaled) = number.checked_mul(10) else {
            proof { overflow_tail(bytes@, next as nat, exact); }
            return None;
        };
        let Some(value) = scaled.checked_add(digit) else {
            proof { overflow_tail(bytes@, next as nat, exact); }
            return None;
        };
        number = value;
        cursor = next;
    }
    assert(bytes@.take(length as int) =~= bytes@);
    if number == 0 { None } else { Some(number) }
}

proof fn invalid_tail(bytes: Seq<u8>, prefix: nat)
    requires prefix <= bytes.len(), decimal(bytes.take(prefix as int)).is_none(),
    ensures decimal(bytes).is_none(),
    decreases bytes.len(),
{
    reveal(decimal);
    if prefix == bytes.len() {
        assert(bytes.take(prefix as int) =~= bytes);
    } else {
        assert(bytes.drop_last().take(prefix as int) =~= bytes.take(prefix as int));
        invalid_tail(bytes.drop_last(), prefix);
    }
}

proof fn overflow_tail(bytes: Seq<u8>, prefix: nat, exact: nat)
    requires prefix <= bytes.len(), decimal(bytes.take(prefix as int)) == Some(exact),
        exact > u64::MAX,
    ensures decimal(bytes).is_some() ==> decimal(bytes).unwrap() > u64::MAX,
    decreases bytes.len(),
{
    reveal(decimal);
    if prefix == bytes.len() {
        assert(bytes.take(prefix as int) =~= bytes);
    } else {
        assert(bytes.drop_last().take(prefix as int) =~= bytes.take(prefix as int));
        overflow_tail(bytes.drop_last(), prefix, exact);
    }
}

}
