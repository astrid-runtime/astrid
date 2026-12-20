use super::*;

verus! {

// Resolve the success receipt into an endpoint only if it preserves the
// issued UUID and namespace of the requested native provider.
fn resolve_reserved_mount_endpoint<E, Endpoint, Resolve>(
    reserved: Result<u128, E>, provider: u64, resolve: Resolve,
    Ghost(valid): Ghost<spec_fn(u64, u128, Endpoint) -> bool>,
) -> (out: Result<(u128, Endpoint), E>)
    where Resolve: FnOnce(u64, u128) -> Result<Endpoint, E>,
    requires
        forall|id: u128| reserved == Ok(id) ==> #[trigger] resolve.requires((provider, id)),
        forall|id: u128, endpoint: Endpoint|
            #[trigger] resolve.ensures((provider, id), Ok(endpoint))
                ==> valid(provider, id, endpoint),
    ensures
        reserved matches Err(error) ==> out == Err(error),
        out matches Ok((id, endpoint)) ==> reserved == Ok(id)
            && resolve.ensures((provider, id), Ok(endpoint))
            && valid(provider, id, endpoint),
{
    let id = reserved?;
    let endpoint = resolve(provider, id)?;
    Ok((id, endpoint))
}

// With a lossless endpoint name within the selected provider namespace,
// a newer sequence cannot resolve to the retired endpoint.
proof fn recovered_mount_endpoint_differs<Endpoint>(
    provider: u64, old_id: u128, new_id: u128, retired: Endpoint, fresh: Endpoint,
    valid: spec_fn(u64, u128, Endpoint) -> bool,
)
    requires
        old_id != new_id,
        valid(provider, old_id, retired), valid(provider, new_id, fresh),
        forall|a: u128, b: u128, endpoint: Endpoint|
            #[trigger] valid(provider, a, endpoint) && #[trigger] valid(provider, b, endpoint)
                ==> a == b,
    ensures retired != fresh,
{
}

// Represent the 22 URL-safe base64 indices for a 16-byte UUID. The
// first 20 indices consume 120 bits, and the final two consume the
// remaining byte followed by four fixed zero bits.
fn fskit_uuid_sextet_payload(id: u128) -> (payload: (u128, u16))
    ensures
        payload.0 == id >> 8,
        payload.1 < 4096,
        (payload.0 << 8) | ((payload.1 >> 4) as u128) == id,
{
    let first = id >> 8;
    let last = ((id & 0xff) as u16) << 4;
    assert((first << 8) | ((last >> 4) as u128) == id && last < 4096)
        by (bit_vector) requires
            first == id >> 8,
            last == (((id & 0xff) as u16) << 4),
    ;
    (first, last)
}

proof fn same_fskit_sextet_payload_has_same_uuid(
    a: u128, b: u128, first: u128, last: u16,
)
    requires
        (first << 8) | ((last >> 4) as u128) == a,
        (first << 8) | ((last >> 4) as u128) == b,
    ensures a == b,
{
}


fn fskit_native_suffix(id: u128) -> (suffix: (u8, u8))
    ensures suffix.0 == ((id >> 2) & 0x3f) as u8,
        suffix.1 == ((id & 3) << 4) as u8,
{
    (fskit_uuid_index(id, 20), fskit_uuid_index(id, 21))
}

fn fskit_recovered_filename_pair(a: u128, b: u128) -> (names: (Vec<u8>, Vec<u8>))
    requires a != b,
    ensures names.0@ != names.1@,
{
    let old = crate::fskit_name::fskit_uuid_filename_bytes(a);
    let fresh = crate::fskit_name::fskit_uuid_filename_bytes(b);
    proof {
        if old@ == fresh@ {
            crate::fskit_name::equal_fskit_filenames_have_equal_uuid(a, b, old@);
        }
    }
    (old, fresh)
}

// Durable v8 names use a single ASCII case. Fixed-width Base32 retains
// its final five bits even when the filesystem treats case as equal.
fn split_durable_fskit_uuid(id: u128) -> (parts: (u128, u8))
    ensures parts.1 < 32, (parts.0 << 5) | parts.1 as u128 == id,
{
    let high = id >> 5;
    let low = (id & 31) as u8;
    assert(low < 32 && (high << 5) | low as u128 == id)
        by (bit_vector) requires high == id >> 5, low == ((id & 31) as u8);
    (high, low)
}

proof fn equal_durable_fskit_digits_preserve_uuid(
    a: u128, b: u128, same_high: u128, same_low: u8,
)
    requires
        (same_high << 5) | same_low as u128 == a,
        (same_high << 5) | same_low as u128 == b,
    ensures a == b,
{
}


pub(crate) fn fskit_durable_recovered_filename_pair(a: u128, b: u128) -> (names: (Vec<u8>, Vec<u8>))
    requires a != b,
    ensures names.0@ != names.1@, names.0@.len() == 26, names.1@.len() == 26,
        forall|i: int| 0 <= i < 26 ==> (48 <= #[trigger] names.0@[i] <= 57 || 97 <= names.0@[i] <= 118),
        forall|i: int| 0 <= i < 26 ==> (48 <= #[trigger] names.1@[i] <= 57 || 97 <= names.1@[i] <= 118),
{
    let old = crate::fskit_name::fskit_durable_filename_bytes(a);
    let fresh = crate::fskit_name::fskit_durable_filename_bytes(b);
    proof {
        if old@ == fresh@ {
            crate::fskit_name::equal_durable_fskit_names_have_equal_uuid(a, b, old@);
        }
    }
    (old, fresh)
}

// ASCII case folding preserves the lengths, so a retained legacy name
// and a new durable name also remain distinct within one namespace.
fn fskit_legacy_and_durable_filename_pair(a: u128, b: u128) -> (names: (Vec<u8>, Vec<u8>))
    ensures names.0@.len() == 22, names.1@.len() == 26, names.0@ != names.1@,
{
    (
        crate::fskit_name::fskit_uuid_filename_bytes(a),
        crate::fskit_name::fskit_durable_filename_bytes(b),
    )
}

/// The cleanup adapter receives the retired endpoint, which differs from
/// the replacement endpoint under the same directory and exact-name relation.
fn retire_fskit_endpoint_after_recovery(
    retired_sequence: u64, recovered_sequence: u64, replacement_sequence: u64,
    namespace: u64, retired_root: u64, directory: u64,
) -> (selected: (Ghost<(u64, Seq<u8>)>, Ghost<(u64, Seq<u8>)>, Vec<u8>, Vec<u8>))
    requires
        retired_sequence <= recovered_sequence, recovered_sequence < replacement_sequence,
        namespace < (1u64 << 58),
    ensures
        selected.0@ == (retired_root, Seq::<u8>::empty()),
        selected.1@ == (directory, selected.2@),
        selected.1@ != (directory, selected.3@),
        selected.2@.len() == 26, selected.3@.len() == 26,
{
    let retired_id = mount_namespaced_uuid(retired_sequence, namespace);
    let replacement_id = mount_namespaced_uuid(replacement_sequence, namespace);
    assert(retired_id != replacement_id);
    let (retired, replacement) = fskit_durable_recovered_filename_pair(retired_id, replacement_id);
    let lease = (Ghost((retired_root, Seq::<u8>::empty())), Ghost((directory, retired@)));
    let (root, endpoint) = crate::mount_retirement::remove_selected_paths(
        &lease,
        |lease: &(Ghost<(u64, Seq<u8>)>, Ghost<(u64, Seq<u8>)>)|
            -> (paths: (Ghost<(u64, Seq<u8>)>, Ghost<(u64, Seq<u8>)>))
            ensures paths == *lease,
        { *lease },
        |root: Ghost<(u64, Seq<u8>)>, endpoint: Ghost<(u64, Seq<u8>)>|
            -> (outcome: (Ghost<(u64, Seq<u8>)>, Ghost<(u64, Seq<u8>)>))
            ensures outcome == (root, endpoint),
        { (root, endpoint) },
    );
    (root, endpoint, retired, replacement)
}

}
