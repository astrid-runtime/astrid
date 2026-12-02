//! Address owner-scoped device compatibility fences independently of legacy global rows.
use vstd::prelude::*;

verus! {

/// The durable address family for owner-scoped device fences.
pub const DEVICE_OWNER_PREFIX: &str = "device-owner/";

/// Build the address from the canonical principal and fingerprint components.
#[must_use]
pub fn device_address(principal: &str, fingerprint: &str) -> (address: String)
    ensures address@ == DEVICE_OWNER_PREFIX@ + principal@ + "/"@ + fingerprint@,
{
    let mut address = DEVICE_OWNER_PREFIX.to_owned();
    address.push_str(principal);
    #[expect(clippy::single_char_add_str, reason = "Verus models String::push_str as sequence concatenation")]
    address.push_str("/");
    address.push_str(fingerprint);
    address
}


/// Canonical owner components contain no path separator, so equality of
/// addresses cannot identify two different owners.
proof fn distinct_owners(
    left: Seq<char>, right: Seq<char>, left_key: Seq<char>, right_key: Seq<char>,
)
    requires
        left != right,
        forall|i: int| 0 <= i < left.len() ==> left[i] != '/',
        forall|i: int| 0 <= i < right.len() ==> right[i] != '/',
    ensures DEVICE_OWNER_PREFIX@ + left + "/"@ + left_key
        != DEVICE_OWNER_PREFIX@ + right + "/"@ + right_key,
{
    reveal_strlit("/");
    let prefix = DEVICE_OWNER_PREFIX@;
    let a = prefix + left + "/"@ + left_key;
    let b = prefix + right + "/"@ + right_key;
    if a == b {
        if left.len() < right.len() {
            let i = (prefix.len() + left.len()) as int;
            assert(a[i] == '/');
            assert(b[i] == right[left.len() as int]);
        } else if right.len() < left.len() {
            let i = (prefix.len() + right.len()) as int;
            assert(b[i] == '/');
            assert(a[i] == left[right.len() as int]);
        } else {
            assert(left =~= right) by {
                assert forall|i: int| 0 <= i < left.len() implies left[i] == right[i] by {
                    let at = prefix.len() as int + i;
                    assert(a[at] == left[i]);
                    assert(b[at] == right[i]);
                }
            }
        }
    }
}

}
