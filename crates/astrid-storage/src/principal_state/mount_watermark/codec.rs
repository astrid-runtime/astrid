//! Checked wire format shared by native mount recovery and Verus.
use vstd::prelude::*;

verus! {

pub(crate) const MOUNT_WATERMARK_NAMESPACE: [u8; 30] = *b"system:control:mount-watermark";
pub(crate) const MOUNT_WATERMARK_KEY: [u8; 11] = *b"sequence-v1";

/// Select the single System control address used by mount allocation and recovery.
pub(crate) fn mount_watermark_location() -> (location: (&'static [u8], &'static [u8]))
    ensures location.0@ == b"system:control:mount-watermark"@,
        location.1@ == b"sequence-v1"@,
{
    (&MOUNT_WATERMARK_NAMESPACE, &MOUNT_WATERMARK_KEY)
}

/// Reject an observation that moves below the selected allocator floor.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn mount_watermark_covers(floor: (u64,u64), observed: (u64,u64)) -> (yes: bool)
    ensures yes == (observed.0 == floor.0 && observed.1 >= floor.1 && observed.0 < (1u64 << 58)),
{
    observed.0 == floor.0 && observed.1 >= floor.1 && observed.0 < (1u64 << 58)
}

/// Carry the exact observation into a retry without losing the boot floor.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn advance_mount_floor(
    floor: (u64, u64), observed: (u64, u64),
) -> (next: Option<(u64, u64)>)
    ensures next == if observed.0 == floor.0 && observed.1 >= floor.1 && observed.0 < (1u64 << 58) {
        Some(observed)
    } else {
        None
    },
{
    if mount_watermark_covers(floor, observed) { Some(observed) } else { None }
}

/// Continue only after a comparison miss, carrying the exact last observed floor.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn resolve_mount_reservation<T>(
    observed: (u64, u64), committed: Option<T>,
) -> (out: Result<T, (u64, u64)>)
    ensures out == match committed { Some(value) => Ok(value), None => Err(observed) },
{
    committed.ok_or(observed)
}

/// Publish only the exact successor of the observation accepted for this attempt.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn confirm_mount_reservation(
    observed: (u64, u64), committed: Option<(u64, u64)>,
) -> (out: Result<(u64, u64), Option<(u64, u64)>>)
    ensures match committed {
        None => out == Err(Some(observed)),
        Some(next) => out == if next.0 == observed.0
            && next.1 as int == observed.1 as int + 1 {
            Ok(next)
        } else { Err(None) },
    },
{
    let next = match resolve_mount_reservation(observed, committed) {
        Ok(next) => next,
        Err(retry) => return Err(Some(retry)),
    };
    if next.0 == observed.0 && observed.1.checked_add(1) == Some(next.1) {
        Ok(next)
    } else {
        Err(None)
    }
}

// UUID version 8 distinguishes this sequence from previously issued v4 IDs.
// Put the two highest sequence bits above the RFC variant field.
#[cfg(any(unix, windows, verus_keep_ghost))]
fn mount_sequence_uuid(sequence: u64) -> (encoded: u128)
    ensures
        (encoded >> 76) & 0xf == 8,
        (encoded >> 62) & 3 == 2,
        (encoded & 0x3fff_ffff_ffff_ffff) | (((encoded >> 64) & 3) << 62) == sequence as u128,
        (encoded >> 80) == 0,
        (encoded >> 66) & 0x3ff == 0,
{
    let low = u128::from(sequence & 0x3fff_ffff_ffff_ffff);
    let high = u128::from(sequence >> 62);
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
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn mount_namespaced_uuid(sequence: u64, namespace: u64) -> (encoded: u128)
    requires namespace < (1u64 << 58),
    ensures
        (encoded >> 76) & 0xf == 8,
        (encoded >> 62) & 3 == 2,
        (encoded & 0x3fff_ffff_ffff_ffff) | (((encoded >> 64) & 3) << 62) == sequence as u128,
        (((encoded >> 80) << 10) | ((encoded >> 66) & 0x3ff)) == namespace as u128,
{
    let base = mount_sequence_uuid(sequence);
    let payload = u128::from(namespace);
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

// The persisted record has two big-endian 64-bit fields. Use the same
// byte order for the decoder contract and the committed-row relation.
spec fn watermark_u64_be(bytes: Seq<u8>) -> u64
    recommends bytes.len() == 8,
{
    vstd::bytes::spec_u64_from_le_bytes(Seq::new(8, |i: int| bytes[7 - i]))
}

pub(crate) closed spec fn decoded_mount_watermark(bytes: Seq<u8>) -> Option<(u64, u64)> {
    if bytes.len() != 16 {
        None
    } else {
        let namespace = watermark_u64_be(bytes.subrange(0, 8));
        if namespace >= (1u64 << 58) {
            None
        } else {
            Some((namespace, watermark_u64_be(bytes.subrange(8, 16))))
        }
    }
}

pub(crate) proof fn canonical_mount_watermark(a: Seq<u8>, b: Seq<u8>, namespace: u64, sequence: u64)
    requires decoded_mount_watermark(a) == Some((namespace, sequence)),
        decoded_mount_watermark(b) == Some((namespace, sequence)),
    ensures a == b,
{
    same_watermark_word(a.subrange(0, 8), b.subrange(0, 8));
    same_watermark_word(a.subrange(8, 16), b.subrange(8, 16));
    assert(a =~= b) by {
        assert forall|i: int| 0 <= i < 16 implies a[i] == b[i] by {
            if i < 8 { assert(a.subrange(0, 8)[i] == b.subrange(0, 8)[i]); }
            else { assert(a.subrange(8, 16)[i - 8] == b.subrange(8, 16)[i - 8]); }
        }
    }
}

proof fn same_watermark_word(x: Seq<u8>, y: Seq<u8>)
    requires x.len() == 8, y.len() == 8, watermark_u64_be(x) == watermark_u64_be(y),
    ensures x == y,
{
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    let xr = Seq::new(8, |i: int| x[7 - i]);
    let yr = Seq::new(8, |i: int| y[7 - i]);
    assert(vstd::bytes::spec_u64_to_le_bytes(vstd::bytes::spec_u64_from_le_bytes(xr)) == xr);
    assert(vstd::bytes::spec_u64_to_le_bytes(vstd::bytes::spec_u64_from_le_bytes(yr)) == yr);
    assert(xr == yr);
    assert(x =~= y) by {
        assert forall|i: int| 0 <= i < 8 implies x[i] == y[i] by {
            assert(xr[7 - i] == yr[7 - i]);
        }
    }
}

/// Encode the exact namespace and sequence compared by the watermark CAS.
pub(crate) fn encode_mount_watermark_bytes(namespace: u64, sequence: u64) -> (row: Vec<u8>)
    requires namespace < (1u64 << 58),
    ensures decoded_mount_watermark(row@) == Some((namespace, sequence)), row.len() == 16,
{
    proof { vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes(); }
    let n = crate::storage_words::little_endian(namespace);
    let s = crate::storage_words::little_endian(sequence);
    let row = vec![n[7], n[6], n[5], n[4], n[3], n[2], n[1], n[0],
                  s[7], s[6], s[5], s[4], s[3], s[2], s[1], s[0]];
    assert(row.len() == 16);
    assert(Seq::new(8, |i: int| row@.subrange(0, 8)[7 - i]) =~= vstd::bytes::spec_u64_to_le_bytes(namespace));
    assert(Seq::new(8, |i: int| row@.subrange(8, 16)[7 - i]) =~= vstd::bytes::spec_u64_to_le_bytes(sequence));
    row
}

/// Advance within the observed namespace. Overflow cannot yield a reservation.
pub(crate) fn next_mount_watermark(namespace: u64, sequence: u64) -> (next: Option<(u64, u64)>)
    ensures next == if sequence == u64::MAX { None } else { Some((namespace, (sequence + 1) as u64)) },
{
    let next = sequence.checked_add(1)?;
    Some((namespace, next))
}

/// Prepare the exact rows for one compare-and-swap attempt.
pub(crate) fn mount_watermark_update(namespace: u64, sequence: u64)
    -> (out: Option<(u64, Vec<u8>, Vec<u8>)>)
    requires namespace < (1u64 << 58),
    ensures out.is_none() == (sequence == u64::MAX),
        out matches Some((next, expected, replacement)) ==>
            next as int == sequence as int + 1
            && decoded_mount_watermark(expected@) == Some((namespace, sequence))
            && decoded_mount_watermark(replacement@) == Some((namespace, next)),
{
    let (same_namespace, next) = next_mount_watermark(namespace, sequence)?;
    Some((next, encode_mount_watermark_bytes(namespace, sequence),
        encode_mount_watermark_bytes(same_namespace, next)))
}

/// Retain the planned successor separately from the two rows moved into CAS.
pub(crate) struct MountWatermarkCommit {
    namespace: u64,
    sequence: u64,
}

impl MountWatermarkCommit {
    pub(crate) closed spec fn successor(self) -> (u64, u64) {
        (self.namespace, self.sequence)
    }

    #[cfg(verus_keep_ghost)]
    pub(crate) fn sequence(&self) -> (sequence: u64)
        ensures sequence == self.successor().1,
    {
        self.sequence
    }

    pub(crate) fn prepare(namespace: u64, sequence: u64)
        -> (out: Option<(Self, Vec<u8>, Vec<u8>)>)
        requires namespace < (1u64 << 58),
        ensures out.is_none() == (sequence == u64::MAX),
            out matches Some((commit, expected, replacement)) ==>
                commit.successor() == (namespace, (sequence + 1) as u64)
                && decoded_mount_watermark(expected@) == Some((namespace, sequence))
                && decoded_mount_watermark(replacement@) == Some(commit.successor()),
    {
        let (sequence, expected, replacement) = mount_watermark_update(namespace, sequence)?;
        Some((Self { namespace, sequence }, expected, replacement))
    }

    pub(crate) fn finish(self, committed: bool) -> (out: Option<(u64, u64)>)
        ensures out == if committed { Some(self.successor()) } else { None },
    {
        accept_mount_watermark(self.namespace, self.sequence, committed)
    }
}

/// A comparison miss has no successor to publish and requires a new read.
pub(crate) fn accept_mount_watermark_update(next: u64, committed: bool)
    -> (out: Option<u64>)
    ensures out == if committed { Some(next) } else { None },
{
    if committed { Some(next) } else { None }
}

/// Preserve the observed namespace when accepting the reserved successor.
pub(crate) fn accept_mount_watermark(namespace: u64, next: u64, committed: bool)
    -> (out: Option<(u64, u64)>)
    ensures out == if committed { Some((namespace, next)) } else { None },
{
    let sequence = accept_mount_watermark_update(next, committed)?;
    Some((namespace, sequence))
}

#[allow(
    clippy::arithmetic_side_effects,
    reason = "Verus checks that i < 8 at both arithmetic operations"
)]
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

pub(crate) fn read_mount_watermark_bytes(bytes: &[u8]) -> (out: Option<(u64, u64)>)
    ensures out == decoded_mount_watermark(bytes@),
        out matches Some((namespace, _)) ==> namespace < (1u64 << 58),
{
    if bytes.len() != 16 {
        return None;
    }
    let namespace = read_watermark_u64_be(vstd::slice::slice_subrange(bytes, 0, 8));
    if namespace >= (1u64 << 58) {
        return None;
    }
    let sequence = read_watermark_u64_be(vstd::slice::slice_subrange(bytes, 8, 16));
    Some((namespace, sequence))
}

/// Decode startup's owned KV observation using the same wire decoder as replay.
pub(crate) fn decode_mount_watermark_observation<E>(
    row: Result<Option<Vec<u8>>, E>, malformed: E,
) -> (out: Result<Option<(u64,u64)>, E>)
    ensures out == match row {
        Err(error) => Err(error),
        Ok(None) => Ok(None),
        Ok(Some(bytes)) => match decoded_mount_watermark(bytes@) {
            Some(value) => Ok(Some(value)),
            None => Err(malformed),
        },
    },
{
    match row {
        Err(error) => Err(error),
        Ok(None) => Ok(None),
        Ok(Some(bytes)) => {
            let borrowed = bytes.as_slice();
            assert(borrowed@ =~= bytes@);
            match read_mount_watermark_row(Some(borrowed)) {
                Ok(value) => Ok(value),
                Err(()) => Err(malformed),
            }
        }
    }
}

/// Accept the startup observation only at the selected durable System root.
pub(super) fn require_recovered_root<W,E>(
    expected: Option<crate::storage_model::RootState>,
    observation: (Option<crate::storage_model::RootState>,Option<W>),
    mismatch: E,
) -> (out: Result<(Option<crate::storage_model::RootState>,Option<W>),E>)
    ensures out == if expected == observation.0 { Ok(observation) } else { Err(mismatch) },
{
    let same = match (expected,observation.0) {
        (Some(expected),Some(observed)) => expected.same(observed),
        (None,None) => true,
        _ => false,
    };
    if same { Ok(observation) } else { Err(mismatch) }
}

/// Decode the row returned by the same point read as its root.
pub(super) fn decode_rooted_observation<R,W,E,Decode>(
    point:Result<(Option<R>,Option<Vec<u8>>),E>,missing_root:E,decode:Decode,
) -> (out:Result<(Option<R>,Option<W>),E>)
    where Decode:FnOnce(Option<Vec<u8>>)->Result<Option<W>,E>,
    requires match point {
        Ok((root,row)) => (root.is_some() || row.is_none()) ==> decode.requires((row,)),
        Err(_) => true,
    },
    ensures match point {
        Err(error) => out==Err(error),
        Ok((root,row)) => if root.is_none() && row.is_some() { out==Err(missing_root) }
            else { match out {
                Ok((selected,value)) => selected==root && decode.ensures((row,),Ok(value)),
                Err(error) => decode.ensures((row,),Err(error)),
            } },
    },
{
    let (root,row)=point?;
    if root.is_none() && row.is_some() {
        return Err(missing_root);
    }
    let value=decode(row)?;
    Ok((root,value))
}

/// Decode the captured row only after its root matches startup recovery.
pub(super) fn admit_startup_watermark<W,E,Decode>(
    expected:Option<crate::storage_model::RootState>,
    point:Result<(Option<crate::storage_model::RootState>,Option<Vec<u8>>),E>,
    missing_root:E,mismatch:E,decode:Decode,
) -> (out:Result<(Option<crate::storage_model::RootState>,Option<W>),E>)
    where Decode:FnOnce(Option<Vec<u8>>)->Result<Option<W>,E>,
    requires match point {
        Ok((root,row)) => (root.is_some() || row.is_none()) && root == expected
            ==> decode.requires((row,)),
        Err(_) => true,
    },
    ensures match point {
        Err(error) => out==Err(error),
        Ok((root,row)) => if root.is_none() && row.is_some() { out==Err(missing_root) }
            else if root != expected { out==Err(mismatch) }
            else { match out {
                Ok((selected,value)) => selected==root && decode.ensures((row,),Ok(value)),
                Err(error) => decode.ensures((row,),Err(error)),
            } },
    },
{
    let (root,row)=point?;
    if root.is_none() && row.is_some() {
        return Err(missing_root);
    }
    let (root,row)=require_recovered_root(expected,(root,row),mismatch)?;
    let value=decode(row)?;
    Ok((root,value))
}

/// An absent row permits enrollment. A present malformed row must refuse it.
pub(crate) fn read_mount_watermark_row(row: Option<&[u8]>) -> (out: Result<Option<(u64, u64)>, ()>)
    ensures out == match row {
        None => Ok(None),
        Some(bytes) => match decoded_mount_watermark(bytes@) {
            None => Err(()),
            Some(value) => Ok(Some(value)),
        },
    },
{
    match row {
        None => Ok(None),
        Some(bytes) => match read_mount_watermark_bytes(bytes) {
            Some(value) => Ok(Some(value)),
            None => Err(()),
        },
    }
}

}
