//! Shared block policy for native `IPv6` segments and embedded `IPv4` addresses.
#[cfg(not(verus_keep_ghost))]
use super::ipv4_policy;
#[cfg(verus_keep_ghost)]
use crate::ipv4_policy;
use vstd::prelude::*;

verus! {

pub(crate) open spec fn embedded_blocked(segment:u16) -> bool {
    ipv4_policy::blocked_prefix((segment >> 8) as u8, segment as u8)
}

pub(crate) open spec fn blocked_segments(s:Seq<u16>) -> bool {
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 &&
        (s[5] == 0 || s[5] == 0xffff) {
        embedded_blocked(s[6])
    } else {
        (s[0] & 0xff00) == 0xff00 ||
        (s[0] & 0xfe00) == 0xfc00 ||
        (s[0] & 0xffc0) == 0xfe80 ||
        (s[0] & 0xffc0) == 0xfec0 ||
        (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 &&
            s[4] == 0 && s[5] == 0 && embedded_blocked(s[6])) ||
        (s[0] == 0x2002 && embedded_blocked(s[1])) ||
        (s[0] == 0x2001 && s[1] == 0 &&
            (embedded_blocked(s[2]) || embedded_blocked(!s[6])))
    }
}

#[expect(clippy::cast_possible_truncation, reason = "the low octet is extracted from each IPv6 segment")]
fn embedded(hi:u16, lo:u16) -> (out:bool)
    ensures out == embedded_blocked(hi),
{
    ipv4_policy::blocked([(hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8])
}

pub(crate) fn blocked(segments:[u16;8]) -> (out:bool)
    ensures out == blocked_segments(segments@),
{
    let [first,second,third,fourth,fifth,sixth,seventh,last] = segments;
    // IPv4-compatible and IPv4-mapped addresses share the low 32 bits.
    // This also includes the IPv6 unspecified and loopback addresses.
    if first == 0 && second == 0 && third == 0 && fourth == 0 && fifth == 0 && (sixth == 0 || sixth == 0xffff) {
        return embedded(seventh,last);
    }
    (first & 0xff00) == 0xff00 ||
    (first & 0xfe00) == 0xfc00 ||
    (first & 0xffc0) == 0xfe80 ||
    (first & 0xffc0) == 0xfec0 ||
    // NAT64, 6to4 and Teredo.
    (first == 0x0064 && second == 0xff9b && third == 0 && fourth == 0 && fifth == 0 && sixth == 0 && embedded(seventh,last)) ||
    (first == 0x2002 && embedded(second,third)) ||
    (first == 0x2001 && second == 0 && (embedded(third,fourth) || embedded(!seventh,!last)))
}

}
