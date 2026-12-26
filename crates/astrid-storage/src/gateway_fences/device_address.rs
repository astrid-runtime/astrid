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

/// Publish the maximum epoch at exactly the supplied device address.
pub(super) fn publish_device_epoch<S: BuildHasher>(
    live: &mut HashMap<String,u64,S>, address: String, epoch: u64,
)
    requires hash_map_inv(old(live)), builds_valid_hashers::<S>(),
    ensures hash_map_inv(final(live)), fenced_at(final(live),address@,epoch),
        forall |key: Seq<char>, issued: u64|
            #[trigger] fenced_at(final(live),key,issued)
                == (fenced_at(old(live),key,issued) || (key == address@ && issued <= epoch)),
{
    if rejects_at(live,address.as_str(),epoch) {
        proof {
            let key = choose |w: String| #[trigger] live@.contains_key(w)
                && w@ == address@ && epoch <= live@[w];
            assert forall |issued: u64| issued <= epoch implies
                #[trigger] fenced_at(live,address@,issued) by {
                assert(issued <= live@[key]);
            }
        }
        return;
    }
    let ghost before = live@;
    let ghost name = address@;
    let ghost written = address;
    let _replaced = live.insert(address, epoch);
    proof {
        let key = match _replaced {
            Some(previous) => choose |key: String| #[trigger] before.contains_key(key)
                && key@ == name && before[key] == previous && live@ == before.insert(key,epoch),
            None => written,
        };
        assert(live@ == before.insert(key,epoch) && key@ == name);
        assert(live@.contains_key(key) && live@[key] == epoch);
        assert(fenced_at(live,name,epoch));
        assert forall |issued: u64| #[trigger] fenced_at(live,name,issued) == (issued <= epoch)
            && (fenced_at(old(live),name,issued) ==> issued <= epoch) by {
            if fenced_at(live,name,issued) {
                let w = choose |w: String| #[trigger] live@.contains_key(w)
                    && w@ == name && issued <= live@[w];
                assert(w == key);
            }
            if fenced_at(old(live),name,issued) && issued > epoch {
                let w = choose |w: String| #[trigger] before.contains_key(w)
                    && w@ == name && issued <= before[w];
                assert(epoch <= before[w]);
                assert(fenced_at(old(live),name,epoch));
            }
        }
        assert forall |other: Seq<char>, issued: u64| other != name implies
            #[trigger] fenced_at(live,other,issued) == fenced_at(old(live),other,issued) by {
            if fenced_at(live,other,issued) {
                let witness = choose |w: String| #[trigger] live@.contains_key(w)
                    && w@ == other && issued <= live@[w];
                assert(witness != key && before.contains_key(witness) && before[witness] == live@[witness]);
            }
            if fenced_at(old(live),other,issued) {
                let witness = choose |w: String| #[trigger] before.contains_key(w)
                    && w@ == other && issued <= before[w];
                assert(witness != key && live@.contains_key(witness) && live@[witness] == before[witness]);
            }
        }
    };
}

pub open spec fn device_rejected<S: BuildHasher>(
    live: &HashMap<String, u64, S>, owner: Seq<char>, fingerprint: Seq<char>, issued: u64,
) -> bool {
    fenced_at(live, DEVICE_OWNER_PREFIX@ + owner + "/"@ + fingerprint, issued)
        || (!vstd::utf8::encode_utf8(fingerprint).contains(b'/')
            && fenced_at(live, fingerprint, issued))
}

/// Observe only the scoped publication for the original owner and device.
#[must_use]
pub fn rejects_owned_device_bearer<S: BuildHasher>(
    live: &HashMap<String, u64, S>, owner: &str, fingerprint: &str, issued: u64,
) -> (denied: bool)
    requires hash_map_inv(live), builds_valid_hashers::<S>(),
    ensures denied == fenced_at(live, DEVICE_OWNER_PREFIX@ + owner@ + "/"@ + fingerprint@, issued),
{
    let scoped = device_address(owner, fingerprint);
    rejects_at(live, scoped.as_str(), issued)
}

/// Reject at the exact owner's epoch, or at a historical global-device
/// epoch for a plain fingerprint. A scoped storage address cannot be
/// interpreted as a legacy fingerprint.
#[must_use]
pub fn rejects_device_bearer<S: BuildHasher>(
    live: &HashMap<String, u64, S>, owner: &str, fingerprint: &str, issued: u64,
) -> (denied: bool)
    requires hash_map_inv(live), builds_valid_hashers::<S>(),
    ensures denied == device_rejected(live,owner@,fingerprint@,issued),
{
    rejects_owned_device_bearer(live, owner, fingerprint, issued)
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
