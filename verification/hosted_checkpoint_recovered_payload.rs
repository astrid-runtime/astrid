//! Physical payload certificates for recovered checkpoint pages.
use super::*;

verus! {

/// Evidence for the checkpoint pages after recovery has selected an arena.
#[verifier::opaque]
pub(crate) open spec fn checkpoint_payloads_preserved<P: Ord>(
    levels: Seq<Seq<Page>>, recovered: &recovery::Loaded<P>, built: Map<ObjectId, ObjectRecord>,
    image: Seq<u8>, index: Map<ObjectId, ArenaLocation>, scheme: Scheme,
) -> bool {
    forall|d: int, i: int| 0 <= d < levels.len() && 0 <= i < levels[d].len() ==> {
        let page = #[trigger] levels[d][i];
        let id = page.object;
        &&& built.contains_key(id)
        &&& ObjectRecord::labels_ordered(built[id].contents().3)
        &&& recovered.records@.contains_key(id) ==> {
            &&& index.contains_key(id)
            &&& {
                let loc = index[id];
                let start = loc.offset as int + 52;
                &&& loc.payload_len <= usize::MAX
                &&& start + loc.payload_len <= image.len()
                &&& image.subrange(start, start + loc.payload_len)
                    == crate::recovered_record::encoding(scheme, id, built[id])
            }
        }
    }
}

/// The scanned recovery path derives the exact payloads from the accepted
/// index and identity relation. A same-ID collision remains a premise.
#[verifier::spinoff_prover]
pub(crate) proof fn checkpoint_payloads_from_arena_scan<P: Ord, I, C, H>(
    levels: Seq<Seq<Page>>, recovered: &recovery::Loaded<P>, built: Map<ObjectId, ObjectRecord>,
    image: Seq<u8>, index: Map<ObjectId, ArenaLocation>, scheme: Scheme,
    tail: Option<ArenaLocation>, end: u64, limit: u64, identify: I, checksum: C, hash: H,
)
    where I: Fn(&ObjectRecord) -> ObjectId, C: Fn(u64, &[u8]) -> [u8; 32],
        H: Fn([u8; 8], u64, &[u8]) -> [u8; 32],
    requires recovery::retained(recovered, image, index, scheme),
        crate::hosted_arena_scan::indexed(index, tail, image, end, limit, scheme, identify, checksum, hash),
        forall|d: int, i: int| 0 <= d < levels.len() && 0 <= i < levels[d].len() ==> {
            let page = #[trigger] levels[d][i];
            &&& built.contains_key(page.object)
            &&& ObjectRecord::labels_ordered(built[page.object].contents().3)
            &&& identify.ensures((&built[page.object],), page.object)
        },
        forall|a: &ObjectRecord, b: &ObjectRecord, id: ObjectId|
            #[trigger] identify.ensures((a,), id) && #[trigger] identify.ensures((b,), id) ==> a.same_contents(b),
    ensures checkpoint_payloads_preserved(levels, recovered, built, image, index, scheme),
{
    hide(crate::hosted_arena_scan::indexed);
    hide(crate::recovered_record::encoding);
    reveal(checkpoint_payloads_preserved);
    assert forall|d: int, i: int| 0 <= d < levels.len() && 0 <= i < levels[d].len() implies {
        let page = #[trigger] levels[d][i];
        let id = page.object;
        &&& built.contains_key(id)
        &&& ObjectRecord::labels_ordered(built[id].contents().3)
        &&& recovered.records@.contains_key(id) ==> {
            &&& index.contains_key(id)
            &&& {
                let loc = index[id];
                let start = loc.offset as int + 52;
                &&& loc.payload_len <= usize::MAX
                &&& start + loc.payload_len <= image.len()
                &&& image.subrange(start, start + loc.payload_len)
                    == crate::recovered_record::encoding(scheme, id, built[id])
            }
        }
    } by {
        let page = levels[d][i];
        let id = page.object;
        if recovered.records@.contains_key(id) {
            assert(index.contains_key(id));
            let observed = crate::hosted_arena_scan::indexed_canonical_payload(
                index, tail, id, image, end, limit, scheme, identify, checksum, hash,
            );
            let source = built[id];
            assert(identify.ensures((&built[id],), id));
            assert(identify.ensures((&source,), id));
            assert(observed.same_contents(&source));
            crate::hosted_record_roundtrip::same_canonical_payload(scheme, id, observed, source);
        }
    }
}

/// Derive checkpoint byte agreement from the records loaded by authenticated
/// preload. This evidence is independent of the index recovery strategy.
#[verifier::spinoff_prover]
pub(crate) proof fn checkpoint_payloads_from_preload<P: Ord, Identify: Fn(&ObjectRecord) -> [u8; 32]>(
    levels: Seq<Seq<Page>>, recovered: &recovery::Loaded<P>, built: Map<ObjectId, ObjectRecord>,
    image: Seq<u8>, index: Map<ObjectId, ArenaLocation>, scheme: Scheme, identify: Identify,
)
    requires recovery::retained(recovered, image, index, scheme),
        forall|d: int, i: int| 0 <= d < levels.len() && 0 <= i < levels[d].len() ==> {
            let page = #[trigger] levels[d][i];
            &&& built.contains_key(page.object)
            &&& ObjectRecord::labels_ordered(built[page.object].contents().3)
        },
        crate::hosted_journal_history::identified_by(recovered.records@, identify),
        crate::hosted_journal_history::identified_by(built, identify),
        forall|a: &ObjectRecord, b: &ObjectRecord, digest: [u8; 32]|
            #[trigger] identify.ensures((a,), digest) && #[trigger] identify.ensures((b,), digest)
                ==> a.same_contents(b),
    ensures checkpoint_payloads_preserved(levels, recovered, built, image, index, scheme),
{
    hide(crate::recovered_record::encoding);
    reveal(checkpoint_payloads_preserved);
    assert forall|d: int, i: int| 0 <= d < levels.len() && 0 <= i < levels[d].len()
        implies {
            let page = #[trigger] levels[d][i];
            let id = page.object;
            &&& built.contains_key(id)
            &&& ObjectRecord::labels_ordered(built[id].contents().3)
            &&& recovered.records@.contains_key(id) ==> {
                &&& index.contains_key(id)
                &&& {
                    let loc = index[id];
                    let start = loc.offset as int + 52;
                    &&& loc.payload_len <= usize::MAX
                    &&& start + loc.payload_len <= image.len()
                    &&& image.subrange(start, start + loc.payload_len)
                        == crate::recovered_record::encoding(scheme, id, built[id])
                }
            }
        } by {
        let id = levels[d][i].object;
        if built.contains_key(id) && recovered.records@.contains_key(id) {
            assert(index.contains_key(id));
            let observed = recovered.records@[id];
            let source = built[id];
            let actual = choose|digest: [u8; 32]| #[trigger] identify.ensures((&recovered.records@[id],), digest)
                && digest@ == id.digest();
            let expected = choose|digest: [u8; 32]| #[trigger] identify.ensures((&built[id],), digest)
                && digest@ == id.digest();
            assert(actual =~= expected);
            assert(observed.same_contents(&source));
            assert(crate::hosted_journal_history::media_record(image, (id, index[id]), scheme, observed));
            crate::hosted_journal_history::canonical_media_record(image, (id, index[id]), scheme, observed);
            crate::hosted_record_roundtrip::same_canonical_payload(scheme, id, observed, source);
        }
    }
}

/// An indexed read authenticates the complete payload before it can supply
/// checkpoint data, independently of how the selected index was recovered.
pub(crate) fn read_canonical_checkpoint_payload<M, Hash, Identify>(
    media: &M, loc: ArenaLocation, id: ObjectId, format: crate::indexed_frame::Format,
    hash: Hash, identify: Identify,
) -> (out: Result<(ObjectRecord, Vec<u8>), crate::indexed_frame::SingleError<M::Error>>)
    where M: crate::positional_read::Media,
        Hash: FnOnce([u8; 8], u64, &[u8]) -> [u8; 32],
        Identify: FnOnce(&ObjectRecord) -> [u8; 32],
    requires forall|n: u64, b: &[u8]| #[trigger] hash.requires((format.magic, n, b)),
        forall|r: &ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok((r, bytes)) ==> {
        let start = loc.offset as int + 52;
        &&& bytes.len() == loc.payload_len
        &&& start + loc.payload_len <= media.image().len()
        &&& media.image().subrange(start, start + loc.payload_len) == bytes@
        &&& bytes@ == crate::recovered_record::encoding(format.scheme, id, r)
        &&& (exists|digest: [u8; 32]| #[trigger] identify.ensures((&r,), digest) && digest@ == id.digest())
    },
{
    let (record, bytes) = crate::indexed_frame::read_single(media, loc, id, format, hash, identify)?;
    proof {
        crate::hosted_record_roundtrip::encoding_from_decode(bytes@, format.scheme, id, record);
    }
    Ok((record, bytes))
}

}
