//! Shared runtime and operator policy for native `IPv4` octets.
use vstd::prelude::*;

verus! {

pub(crate) open spec fn blocked_prefix(first:u8, second:u8) -> bool {
    first == 0 || first == 10 || first == 127 || first == 255 ||
    (224 <= first && first <= 239) ||
    (first == 172 && 16 <= second && second <= 31) ||
    (first == 192 && second == 168) ||
    (first == 169 && second == 254) ||
    (first == 100 && 64 <= second && second <= 127)
}

pub(crate) fn blocked(octets:[u8;4]) -> (out:bool)
    ensures out == blocked_prefix(octets@[0],octets@[1]),
{
    let [first,second,_,_] = octets;
    first == 0 || first == 10 || first == 127 || first == 255 ||
    matches!(first,224..=239) ||
    (first == 172 && matches!(second,16..=31)) ||
    (first == 192 && second == 168) ||
    (first == 169 && second == 254) ||
    (first == 100 && matches!(second,64..=127))
}

}
