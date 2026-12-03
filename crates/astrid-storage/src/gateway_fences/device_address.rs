//! Address owner-scoped device compatibility fences independently of legacy global rows.
use std::{collections::HashMap, hash::BuildHasher};
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use vstd::std_specs::hash::{builds_valid_hashers, hash_map_inv};

verus! {

broadcast use vstd::std_specs::hash::group_hash_axioms;

pub open spec fn fenced_at<S: BuildHasher>(live: &HashMap<String, u64, S>, address: Seq<char>, issued: u64) -> bool {
    exists |key: String| #[trigger] live@.contains_key(key)
        && key@ == address && issued <= live@[key]
}

fn rejects_at<S: BuildHasher>(live: &HashMap<String, u64, S>, address: &str, issued: u64) -> (denied: bool)
    requires hash_map_inv(live), builds_valid_hashers::<S>(),
    ensures denied == fenced_at(live,address@,issued),
{
    let found = live.get(address);
    match found {
        Some(at) => {
            proof {
                let key = choose |key: String| #[trigger] live@.contains_key(key)
                    && key@ == address@ && live@[key] == *at;
                if *at < issued {
                    assert forall |other: String| #[trigger] live@.contains_key(other)
                        && other@ == address@ implies live@[other] == *at by {
                        assert(other == key);
                    }
                }
            }
            issued <= *at
        },
        None => false,
    }
}

/// Reject at the exact owner's epoch, or at a historical global-device
/// epoch for a plain fingerprint. A scoped storage address cannot be
/// interpreted as a legacy fingerprint.
#[must_use]
pub fn rejects_device_bearer<S: BuildHasher>(
    live: &HashMap<String, u64, S>, owner: &str, fingerprint: &str, issued: u64,
) -> (denied: bool)
    requires hash_map_inv(live), builds_valid_hashers::<S>(),
    ensures denied == (
        fenced_at(live, DEVICE_OWNER_PREFIX@ + owner@ + "/"@ + fingerprint@, issued)
        || (!vstd::utf8::encode_utf8(fingerprint@).contains(b'/')
            && fenced_at(live, fingerprint@, issued))
    ),
{
    let scoped = device_address(owner, fingerprint);
    rejects_at(live, scoped.as_str(), issued)
        || (!fingerprint.as_bytes().contains(&b'/') && rejects_at(live, fingerprint, issued))
}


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
