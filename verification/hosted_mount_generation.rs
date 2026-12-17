//! Checked transition and wire encoding for a durable mount sequence.
use vstd::prelude::*;
use crate::fskit_name::fskit_uuid_index;

verus! {

// UUID version 8 distinguishes this sequence from previously issued v4 IDs.
// Put the two highest sequence bits above the RFC variant field.
fn mount_sequence_uuid(sequence: u64) -> (encoded: u128)
    ensures
        (encoded >> 76) & 0xf == 8,
        (encoded >> 62) & 3 == 2,
        (encoded & 0x3fff_ffff_ffff_ffff) | (((encoded >> 64) & 3) << 62) == sequence as u128,
        (encoded >> 80) == 0,
        (encoded >> 66) & 0x3ff == 0,
{
    let low = (sequence & 0x3fff_ffff_ffff_ffff) as u128;
    let high = (sequence >> 62) as u128;
    let encoded = (8u128 << 76) | (high << 64) | (2u128 << 62) | low;
    assert(
        ((encoded >> 76) & 0xf == 8)
        && ((encoded >> 62) & 3 == 2)
        && ((encoded & 0x3fff_ffff_ffff_ffff) | (((encoded >> 64) & 3) << 62) == sequence as u128)
        && (encoded >> 80) == 0
        && ((encoded >> 66) & 0x3ff) == 0
    ) by (bit_vector) requires
        low == (sequence & 0x3fff_ffff_ffff_ffffu64) as u128,
        high == (sequence >> 62) as u128,
        encoded == ((8u128 << 76) | (high << 64) | (2u128 << 62) | low),
    ;
    encoded
}

// The remaining 58 payload bits distinguish stores that share a native
// resource namespace. The adapter must establish namespace uniqueness.
fn mount_namespaced_uuid(sequence: u64, namespace: u64) -> (encoded: u128)
    requires namespace < (1u64 << 58),
    ensures
        (encoded >> 76) & 0xf == 8,
        (encoded >> 62) & 3 == 2,
        (encoded & 0x3fff_ffff_ffff_ffff) | (((encoded >> 64) & 3) << 62) == sequence as u128,
        (((encoded >> 80) << 10) | ((encoded >> 66) & 0x3ff)) == namespace as u128,
{
    let base = mount_sequence_uuid(sequence);
    let payload = namespace as u128;
    let encoded = base | ((payload & 0x3ff) << 66) | ((payload >> 10) << 80);
    assert(
        ((encoded >> 76) & 0xf == 8)
        && ((encoded >> 62) & 3 == 2)
        && ((encoded & 0x3fff_ffff_ffff_ffff) | (((encoded >> 64) & 3) << 62) == sequence as u128)
        && ((((encoded >> 80) << 10) | ((encoded >> 66) & 0x3ff)) == namespace as u128)
    ) by (bit_vector) requires
        namespace < (1u64 << 58),
        payload == namespace as u128,
        (base >> 76) & 0xf == 8,
        (base >> 62) & 3 == 2,
        (base & 0x3fff_ffff_ffff_ffff) | (((base >> 64) & 3) << 62) == sequence as u128,
        (base >> 80) == 0,
        (base >> 66) & 0x3ff == 0,
        encoded == (base | ((payload & 0x3ff) << 66) | ((payload >> 10) << 80)),
    ;
    encoded
}

// A native adapter must provide a durable compare-and-swap on the same
// system key. A mismatch or failed or ambiguous write releases no ID.
fn reserve_mount_sequence<E, Commit>(
    watermark: u64, namespace: u64, exhausted: E, commit: Commit,
) -> (out: Result<Option<(u64, u128)>, E>)
    where Commit: FnOnce(u64, u64) -> Result<bool, E>,
    requires
        namespace < (1u64 << 58),
        watermark < u64::MAX ==> commit.requires((watermark, (watermark + 1) as u64)),
    ensures
        watermark == u64::MAX ==> out == Err(exhausted),
        out matches Ok(Some((next, wire))) ==> {
            &&& next as int == watermark as int + 1
            &&& commit.ensures((watermark, next), Ok(true))
            &&& (wire >> 76) & 0xf == 8
            &&& (((wire >> 80) << 10) | ((wire >> 66) & 0x3ff)) == namespace as u128
            &&& (wire & 0x3fff_ffff_ffff_ffff) | (((wire >> 64) & 3) << 62) == next as u128
        },
        out == Ok(None) ==> watermark < u64::MAX
            && commit.ensures((watermark, (watermark + 1) as u64), Ok(false)),
{
    let next = watermark.checked_add(1).ok_or(exhausted)?;
    if !commit(watermark, next)? { return Ok(None); }
    Ok(Some((next, mount_namespaced_uuid(next, namespace))))
}

// The durable observation carries its namespace together with its watermark.
// CAS compares the whole observation so a namespace replacement cannot
// authorize issuance with a stale watermark read under another namespace.
#[derive(Clone, Copy)]
struct MountWatermark {
    namespace: u64,
    sequence: u64,
}

// The persisted record has two big-endian 64-bit fields. Use the same
// byte order for the decoder contract and the committed-row relation.
spec fn watermark_u64_be(bytes: Seq<u8>) -> u64
    recommends bytes.len() == 8,
{
    vstd::bytes::spec_u64_from_le_bytes(Seq::new(8, |i: int| bytes[7 - i]))
}

spec fn decoded_mount_watermark(bytes: Seq<u8>) -> Option<MountWatermark> {
    if bytes.len() != 16 {
        None
    } else {
        let namespace = watermark_u64_be(bytes.subrange(0, 8));
        if namespace >= (1u64 << 58) {
            None
        } else {
            Some(MountWatermark {
                namespace,
                sequence: watermark_u64_be(bytes.subrange(8, 16)),
            })
        }
    }
}

fn read_watermark_u64_be(bytes: &[u8]) -> (value: u64)
    requires bytes.len() == 8,
    ensures value == watermark_u64_be(bytes@),
{
    let mut reversed = Vec::new();
    let mut i = 0usize;
    while i < 8
        invariant
            bytes.len() == 8,
            i <= 8,
            reversed.len() == i,
            forall|j: int| 0 <= j < i ==> #[trigger] reversed@[j] == bytes@[7 - j],
        decreases 8 - i,
    {
        reversed.push(bytes[7 - i]);
        i += 1;
    }
    assert(reversed@ =~= Seq::new(8, |j: int| bytes@[7 - j]));
    vstd::bytes::u64_from_le_bytes(reversed.as_slice())
}

fn read_mount_watermark_bytes(bytes: &[u8]) -> (out: Option<MountWatermark>)
    ensures out == decoded_mount_watermark(bytes@),
{
    if bytes.len() != 16 {
        return None;
    }
    let namespace = read_watermark_u64_be(vstd::slice::slice_subrange(bytes, 0, 8));
    if namespace >= (1u64 << 58) {
        return None;
    }
    let sequence = read_watermark_u64_be(vstd::slice::slice_subrange(bytes, 8, 16));
    Some(MountWatermark { namespace, sequence })
}

// Keep absence, a failed storage read and malformed contents separate.
fn decode_recovered_mount_row<E>(
    row: Result<Option<Vec<u8>>, E>, absent: E, malformed: E,
) -> (out: Result<MountWatermark, E>)
    ensures out == match row {
        Err(error) => Err(error),
        Ok(None) => Err(absent),
        Ok(Some(bytes)) => match decoded_mount_watermark(bytes@) {
            Some(value) => Ok(value),
            None => Err(malformed),
        },
    },
{
    let bytes = row?.ok_or(absent)?;
    read_mount_watermark_bytes(bytes.as_slice()).ok_or(malformed)
}

// A recovered root selects one row from this owner's committed history.
// Unrelated root commits may preserve the row without advancing it.
proof fn recovered_mount_watermark_covers_acknowledged_row(
    rows: Seq<MountWatermark>, acknowledged: int, recovered: int,
)
    requires
        0 <= acknowledged <= recovered < rows.len(),
        forall|i: int| 0 <= i < rows.len() - 1 ==> {
            &&& (#[trigger] rows[i]).namespace == rows[i + 1].namespace
            &&& rows[i].sequence <= rows[i + 1].sequence
        },
    ensures
        rows[acknowledged].namespace == rows[recovered].namespace,
        rows[acknowledged].sequence <= rows[recovered].sequence,
    decreases recovered - acknowledged,
{
    if acknowledged < recovered {
        recovered_mount_watermark_covers_acknowledged_row(
            rows, acknowledged, recovered - 1,
        );
        assert(rows[recovered - 1].namespace == rows[recovered].namespace);
        assert(rows[recovered - 1].sequence <= rows[recovered].sequence);
    }
}

// Carry the exact owner's installed root into the row read. The reader
// supplies the projection and decoding contract for that root and key.
fn read_recovered_mount_watermark<P: Ord, E, Read>(
    recovered: &crate::hosted_recovered_roots::Loaded<P>,
    system: &P, missing: E, read: Read,
    Ghost(history_rows): Ghost<Map<crate::RootState, MountWatermark>>,
) -> (out: Result<MountWatermark, E>)
    where Read: FnOnce(crate::RootState) -> Result<MountWatermark, E>,
    requires
        vstd::std_specs::btree::btree_map_inv(&recovered.roots),
        vstd::laws_cmp::obeys_cmp::<P>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<P>(),
        recovered.roots@.dom() == recovered.history@.dom(),
        forall|p: P| #[trigger] recovered.history@.contains_key(p)
            ==> recovered.roots@[p] == recovered.history@[p].0,
        recovered.history@.contains_key(*system) ==> {
            let root = recovered.history@[*system].0;
            &&& history_rows.contains_key(root)
            &&& read.requires((root,))
            &&& forall|row: MountWatermark| #[trigger] read.ensures((root,), Ok(row))
                ==> row == history_rows[root]
        },
    ensures
        !recovered.history@.contains_key(*system) ==> out == Err(missing),
        out matches Ok(value) ==> {
            &&& recovered.history@.contains_key(*system)
            &&& value == history_rows[recovered.history@[*system].0]
        },
{
    let root = *recovered.roots.get(system).ok_or(missing)?;
    read(root)
}

fn reserve_observed_mount_watermark<E, Commit>(
    observed: MountWatermark, requested_namespace: u64, rejected: E, exhausted: E, commit: Commit,
) -> (out: Result<Option<(u64, u128)>, E>)
    where Commit: FnOnce(MountWatermark, MountWatermark) -> Result<bool, E>,
    requires
        observed.namespace == requested_namespace && requested_namespace < (1u64 << 58)
            && observed.sequence < u64::MAX
            ==> commit.requires((observed, MountWatermark {
                namespace: requested_namespace, sequence: (observed.sequence + 1) as u64,
            })),
    ensures
        (observed.namespace != requested_namespace || requested_namespace >= (1u64 << 58))
            ==> out == Err(rejected),
        out matches Ok(Some((next, wire))) ==> {
            &&& observed.namespace == requested_namespace
            &&& next as int == observed.sequence as int + 1
            &&& commit.ensures((observed, MountWatermark {
                namespace: requested_namespace, sequence: next,
            }), Ok(true))
            &&& (((wire >> 80) << 10) | ((wire >> 66) & 0x3ff)) == requested_namespace as u128
        },
{
    if observed.namespace != requested_namespace || requested_namespace >= (1u64 << 58) {
        return Err(rejected);
    }
    let commit_record = |before: u64, after: u64| -> (result: Result<bool, E>)
        requires before == observed.sequence, after as int == before as int + 1,
        ensures commit.ensures((observed, MountWatermark {
            namespace: requested_namespace, sequence: after,
        }), result),
    {
        commit(observed, MountWatermark { namespace: requested_namespace, sequence: after })
    };
    reserve_mount_sequence(observed.sequence, requested_namespace, exhausted, commit_record)
}

// The native issuer must use the receipt returned by the exact allocator
// it opened. A failed reservation never hands an ID to lease admission.
fn admit_mount_with_durable_id<E, Lease, Reserve, Admit>(
    store: u64, reserve: Reserve, admit: Admit,
) -> (out: Result<Lease, E>)
    where Reserve: FnOnce(u64) -> Result<u128, E>,
        Admit: FnOnce(u64, u128) -> Result<Lease, E>,
    requires
        reserve.requires((store,)),
        forall|id: u128| reserve.ensures((store,), Ok(id))
            ==> #[trigger] admit.requires((store, id)),
    ensures
        (exists|id: u128| #[trigger] reserve.ensures((store,), Ok(id))
            && admit.ensures((store, id), out))
        || (exists|error: E| #[trigger] reserve.ensures((store,), Err(error))
            && out == Err(error)),
{
    let id = reserve(store)?;
    admit(store, id)
}

// If recovery retains at least the last committed watermark, both the
// old acknowledged UUID and any legacy UUID v4 differ from the new ID.
proof fn acknowledged_mount_id_cannot_recur(
    previous: u64, recovered: u64, next: u64, prior_wire: u128, new_wire: u128, legacy: u128,
)
    requires
        previous <= recovered, recovered < next,
        (prior_wire & 0x3fff_ffff_ffff_ffff) | (((prior_wire >> 64) & 3) << 62) == previous as u128,
        (new_wire & 0x3fff_ffff_ffff_ffff) | (((new_wire >> 64) & 3) << 62) == next as u128,
        (new_wire >> 76) & 0xf == 8,
        (legacy >> 76) & 0xf == 4,
    ensures prior_wire != new_wire, legacy != new_wire,
{
}

proof fn replacement_id_differs_after_recovering_committed_rows(
    rows: Seq<MountWatermark>, acknowledged: int, recovered: int,
    replacement: u64, retired_wire: u128, replacement_wire: u128, legacy: u128,
)
    requires
        0 <= acknowledged <= recovered < rows.len(),
        forall|i: int| 0 <= i < rows.len() - 1 ==> {
            &&& (#[trigger] rows[i]).namespace == rows[i + 1].namespace
            &&& rows[i].sequence <= rows[i + 1].sequence
        },
        rows[recovered].sequence < replacement,
        (retired_wire & 0x3fff_ffff_ffff_ffff)
            | (((retired_wire >> 64) & 3) << 62) == rows[acknowledged].sequence as u128,
        (replacement_wire & 0x3fff_ffff_ffff_ffff)
            | (((replacement_wire >> 64) & 3) << 62) == replacement as u128,
        (replacement_wire >> 76) & 0xf == 8,
        (legacy >> 76) & 0xf == 4,
    ensures retired_wire != replacement_wire, legacy != replacement_wire,
{
    recovered_mount_watermark_covers_acknowledged_row(rows, acknowledged, recovered);
    acknowledged_mount_id_cannot_recur(
        rows[acknowledged].sequence, rows[recovered].sequence,
        replacement, retired_wire, replacement_wire, legacy,
    );
}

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


fn fskit_durable_recovered_filename_pair(a: u128, b: u128) -> (names: (Vec<u8>, Vec<u8>))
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
