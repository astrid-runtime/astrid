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

pub(super) fn parse_mount_number(bytes: &[u8], start: usize, end: usize) -> (out: Option<u64>)
    requires start <= end <= bytes.len(),
    ensures match out {
        Some(value) => value > 0 && decimal(bytes@.subrange(start as int, end as int)) == Some(value as nat),
        None => match decimal(bytes@.subrange(start as int, end as int)) {
            Some(value) => value == 0 || value > u64::MAX,
            None => true,
        },
    },
{
    let mut number = 0u64;
    let mut cursor = start;
    let ghost selected = bytes@.subrange(start as int, end as int);
    proof {
        reveal(decimal);
        assert(selected.take(0) =~= Seq::<u8>::empty());
    }
    while cursor < end
        invariant start <= cursor <= end <= bytes.len(),
            selected == bytes@.subrange(start as int, end as int),
            decimal(selected.take((cursor - start) as int)) == Some(number as nat),
        decreases end - cursor,
    {
        let byte = bytes[cursor];
        let next = cursor.saturating_add(1);
        proof {
            reveal(decimal);
            assert(selected.len() == end - start);
            assert(next as int == cursor as int + 1);
            assert(selected[(cursor - start) as int] == byte);
            assert(selected.take((next - start) as int).last() == byte);
            assert(selected.take((next - start) as int).drop_last() =~= selected.take((cursor - start) as int));
        }
        let digit = byte.wrapping_sub(b'0');
        if digit > 9 {
            proof {
                assert(decimal(selected.take((next - start) as int)).is_none());
                invalid_tail(selected, (next - start) as nat);
            }
            return None;
        }
        let digit = u64::from(digit);
        let ghost exact = number as nat * 10 + digit as nat;
        assert(decimal(selected.take((next - start) as int)) == Some(exact));
        let Some(scaled) = number.checked_mul(10) else {
            proof { overflow_tail(selected, (next - start) as nat, exact); }
            return None;
        };
        let Some(value) = scaled.checked_add(digit) else {
            proof { overflow_tail(selected, (next - start) as nat, exact); }
            return None;
        };
        number = value;
        cursor = next;
    }
    assert(selected.take((end - start) as int) =~= selected);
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
