//! One successful cold read of a single encoded record.
//!
//! The bytes are whatever persistence put in the media image. `indexed_frame::read`
//! decodes them through `verified_record::confirmed`, and `recovered_record::recover`
//! checks that same payload with the same identity callback. The callback is total
//! and is pinned only for records with this source's fields: its postcondition is
//! not `true`, and it is not replaced by a constant. Allocation, buffer capacity,
//! and media I/O remain failures in the general reader. For the concrete stable
//! image, only reference allocation can refuse a canonical record. Nothing here
//! equates recovered file bytes or makes full closure/publication return `Some`.
use vstd::prelude::*;

verus! {

/// The media image holds this record's production encoding at the indexed frame.
pub(crate) open spec fn framed_record(
    image: Seq<u8>, id: crate::ObjectId, loc: crate::ArenaLocation, magic: [u8; 8], version: u16,
    scheme: crate::root_wire::Scheme, source: crate::ObjectRecord,
) -> bool {
    let raw = crate::recovered_record::encoding(scheme, id, source);
    let start = loc.offset as int;
    &&& scheme.algorithm@ != seq![0u8, 0u8]
    &&& scheme.construction@ != seq![0u8, 0u8]
    &&& crate::ObjectRecord::labels_ordered(source.contents().3)
    &&& 40 <= loc.payload_len <= usize::MAX
    &&& raw.len() <= usize::MAX
    &&& raw.len() == loc.payload_len as int
    &&& start + 52 + loc.payload_len <= image.len()
    &&& start + 52 + loc.payload_len <= u64::MAX
    &&& image.subrange(start, start + 52 + loc.payload_len)
        == crate::arena_frame::header_bytes(magic, version, loc.payload_len, loc.checksum) + raw
}

/// The frame checksum is the caller's hash on this encoding, and that hash agrees
/// with itself on equal bytes. This is not a claim about Blake3.
pub(crate) open spec fn stable_checksum<H: Fn([u8; 8], u64, &[u8]) -> [u8; 32]>(
    hash: H, magic: [u8; 8], body: Seq<u8>, len: u64, sum: [u8; 32],
) -> bool {
    &&& forall|n: u64, bytes: &[u8]| #[trigger] hash.requires((magic, n, bytes))
    &&& (body.len() as u64) == len
    &&& crate::arena_frame::hashed(hash, magic, body, sum)
    &&& forall|left: &[u8], right: &[u8], first: [u8; 32], second: [u8; 32]|
        left@ == right@ && #[trigger] hash.ensures((magic, len, left), first)
            && #[trigger] hash.ensures((magic, len, right), second) ==> first == second
}

/// `identify` may return only this id's digest for a record with `source`'s fields.
/// A different decoded record is not pinned, so a second object cannot be forced `Ok`.
pub(crate) open spec fn pins_record<I: Fn(&crate::ObjectRecord) -> [u8; 32]>(
    identify: I, id: crate::ObjectId, source: crate::ObjectRecord,
) -> bool {
    &&& forall|record: &crate::ObjectRecord| #[trigger] identify.requires((record,))
    &&& forall|record: &crate::ObjectRecord, digest: [u8; 32]|
        crate::hosted_record_roundtrip::same_fields(*record, source)
            && #[trigger] identify.ensures((record,), digest) ==> digest@ == id.digest()
}

/// Failures the production reader can still return after the frame is well formed.
/// `Allocation` covers reference-row allocation only. Leaf records cannot take it.
pub(crate) enum PreloadError<E> { Capacity, Io(E), Allocation }

/// Header and canonical-body facts used to rule out every indexed failure except
/// reference allocation.
pub(crate) proof fn frame_opened(
    bytes: Seq<u8>, id: crate::ObjectId, loc: crate::ArenaLocation, magic: [u8; 8], version: u16,
    scheme: crate::root_wire::Scheme, source: crate::ObjectRecord,
)
    requires
        // The span is not the media image. These facts come from
        // framed_record(media.image(), ...) at the caller.
        bytes == crate::arena_frame::header_bytes(magic, version, loc.payload_len, loc.checksum)
            + crate::recovered_record::encoding(scheme, id, source),
        scheme.algorithm@ != seq![0u8, 0u8],
        scheme.construction@ != seq![0u8, 0u8],
        crate::ObjectRecord::labels_ordered(source.contents().3),
        40 <= loc.payload_len <= usize::MAX,
        crate::recovered_record::encoding(scheme, id, source).len() <= usize::MAX,
        crate::recovered_record::encoding(scheme, id, source).len() == loc.payload_len as int,
    ensures ({
        let raw = crate::recovered_record::encoding(scheme, id, source);
        &&& bytes.len() == 52 + loc.payload_len as int
        &&& bytes.take(8) == magic@
        &&& bytes.subrange(8, 10) == seq![version as u8, (version >> 8) as u8]
        &&& bytes[10] == 0 && bytes[11] == 0
        &&& vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(12,20))==loc.payload_len
        &&& crate::arena_span::declared(bytes) == loc.payload_len
        &&& bytes.subrange(20, 52) == loc.checksum@
        &&& bytes.skip(52) == raw
        &&& crate::verified_record::tag(raw, 0, scheme)
        &&& crate::verified_record::complete_body(raw, 40, scheme)
        &&& crate::verified_record::record_at(raw, 40, scheme, source)
        &&& id.digest() == raw.subrange(8, 40)
        &&& source.contents().3.len() == 0 ==> crate::verified_record::leaf_body(raw, 40)
    }),
{
    let raw = crate::recovered_record::encoding(scheme, id, source);
    let header = crate::arena_frame::header_bytes(magic, version, loc.payload_len, loc.checksum);
    assert(magic@.len() == 8 && loc.checksum@.len() == 32);
    assert(header == magic@ + seq![version as u8, (version >> 8) as u8, 0u8, 0u8]
        + vstd::bytes::spec_u64_to_le_bytes(loc.payload_len) + loc.checksum@);
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    assert(header.len() == 52);
    assert(bytes.take(8) =~= magic@);
    assert(bytes.subrange(8, 12) =~= seq![version as u8, (version >> 8) as u8, 0u8, 0u8]);
    assert(bytes.subrange(8, 10) =~= seq![version as u8, (version >> 8) as u8]);
    assert(bytes[10] == 0 && bytes[11] == 0);
    assert(bytes.subrange(12, 20) =~= vstd::bytes::spec_u64_to_le_bytes(loc.payload_len));
    assert(crate::arena_span::declared(bytes) == loc.payload_len);
    assert(bytes.subrange(20, 52) =~= loc.checksum@);
    assert(bytes.skip(52) =~= raw);
    crate::hosted_record_roundtrip::canonical_shape(raw, source, scheme, id);
}

/// Read one indexed frame from media and accept it only when both production
/// decoders agree. The general restart theorem is not specialized here.
#[verifier::spinoff_prover]
#[verifier::rlimit(80)]
pub(crate) fn preload_encoded_record<M, H, I>(
    media: &M, id: crate::ObjectId, loc: crate::ArenaLocation, magic: [u8; 8], version: u16,
    limit: u64, scheme: crate::root_wire::Scheme, hash: H, identify: I,
    Ghost(source): Ghost<crate::ObjectRecord>,
) -> (out: Result<crate::ObjectRecord, PreloadError<M::Error>>)
    where M: crate::positional_read::Media,
        H: Fn([u8; 8], u64, &[u8]) -> [u8; 32] + Copy,
        I: Fn(&crate::ObjectRecord) -> [u8; 32] + Copy,
    requires framed_record(media.image(), id, loc, magic, version, scheme, source),
        loc.payload_len <= limit,
        stable_checksum(hash, magic, crate::recovered_record::encoding(scheme, id, source),
            loc.payload_len, loc.checksum),
        pins_record(identify, id, source),
    ensures match out {
        Ok(record) => crate::hosted_record_roundtrip::same_fields(record, source)
            && crate::hosted_journal_history::identified(identify, id, record)
            && crate::hosted_journal_history::media_record(media.image(), (id, loc), scheme, record),
        Err(PreloadError::Io(error)) => crate::positional_read::failed_within(
            media, loc.offset, (52 + loc.payload_len) as nat, error),
        Err(PreloadError::Allocation) => source.contents().3.len() > 0,
        Err(PreloadError::Capacity) => true,
    },
{
    let size = 52 + loc.payload_len;
    let ghost raw = crate::recovered_record::encoding(scheme, id, source);
    let consume = |data: &[u8], base: u64| -> (result: Result<crate::ObjectRecord, crate::indexed_frame::Error>)
        requires base == loc.offset, crate::positional_read::interval(media, loc.offset, size, data),
        ensures match result {
            Ok(record) => crate::hosted_record_roundtrip::same_fields(record, source)
                && crate::hosted_journal_history::identified(identify, id, record)
                && crate::hosted_journal_history::media_record(media.image(), (id, loc), scheme, record),
            Err(error) => source.contents().3.len() > 0 && error matches crate::indexed_frame::Error::Record(
                crate::verified_record::Error::Decode(crate::verified_record::DecodeError::Record(
                    crate::verified_record::BodyError::Allocation))),
        },
    {
        decode_encoded_span(media,data,base,id,loc,magic,version,limit,scheme,hash,identify,Ghost(source))
    };
    match crate::positional_read::with_span(media, loc.offset, size, consume) {
        Ok(record) => Ok(record),
        Err(crate::positional_read::SpanError::Capacity) => Err(PreloadError::Capacity),
        Err(crate::positional_read::SpanError::Read(crate::positional_read::Error::Io(error))) => {
            Err(PreloadError::Io(error))
        },
        Err(crate::positional_read::SpanError::Consumer(error)) => {
            proof {
                let (bytes,at)=choose|bytes:&[u8],at:u64| crate::positional_read::interval(media,loc.offset,size,bytes)
                    && at==loc.offset && #[trigger] consume.ensures((bytes,at),Err(error));
                assert(source.contents().3.len() > 0);
            }
            Err(PreloadError::Allocation)
        },
        Err(crate::positional_read::SpanError::Read(_)) => {
            proof { assert(false); }
            unreachable!()
        },
    }
}
/// Decode a caller-owned span through the same indexed production decoder.
/// Unlike with_span this primitive does not allocate a positional buffer.
#[verifier::spinoff_prover]
#[verifier::rlimit(80)]
pub(crate) fn decode_encoded_span<M,H,I>(
    media:&M,data:&[u8],base:u64,id:crate::ObjectId,loc:crate::ArenaLocation,
    magic:[u8;8],version:u16,limit:u64,scheme:crate::root_wire::Scheme,hash:H,identify:I,
    Ghost(source):Ghost<crate::ObjectRecord>,
) -> (result:Result<crate::ObjectRecord,crate::indexed_frame::Error>)
    where M:crate::positional_read::Media,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires framed_record(media.image(),id,loc,magic,version,scheme,source),loc.payload_len<=limit,
        stable_checksum(hash,magic,crate::recovered_record::encoding(scheme,id,source),loc.payload_len,loc.checksum),
        pins_record(identify,id,source),base==loc.offset,
        crate::positional_read::interval(media,loc.offset,(52+loc.payload_len) as u64,data),
    ensures match result {
        Ok(record)=>crate::hosted_record_roundtrip::same_fields(record,source)
            && crate::hosted_journal_history::identified(identify,id,record)
            && crate::hosted_journal_history::media_record(media.image(),(id,loc),scheme,record),
        Err(error)=>source.contents().3.len()>0 && error matches crate::indexed_frame::Error::Record(
            crate::verified_record::Error::Decode(crate::verified_record::DecodeError::Record(
                crate::verified_record::BodyError::Allocation))),
    },
{
    let size=52+loc.payload_len;
    let ghost raw=crate::recovered_record::encoding(scheme,id,source);
        proof {
            assert(data@ == media.image().subrange(loc.offset as int, loc.offset as int + size as int));
            assert(size as int == 52 + loc.payload_len as int);
            assert(data@ == crate::arena_frame::header_bytes(magic, version, loc.payload_len, loc.checksum) + raw);
        }
        let format = crate::indexed_frame::Format { magic, version, limit, scheme };
        let read = crate::indexed_frame::read(data, base, loc, id, format, hash, identify);
        proof {
            frame_opened(data@, id, loc, magic, version, scheme, source);
            assert(data@.subrange(0,52+loc.payload_len as int) =~= data@);
            assert(data@.subrange(loc.offset as int-base as int,
                loc.offset as int-base as int+52+loc.payload_len as int) =~= data@);
            let body = data@.skip(52);
            assert(body =~= raw);
            assert(crate::indexed_frame::fits(data@, base, loc));
            let witness = choose|bytes: &[u8]| bytes@ == raw
                && #[trigger] hash.ensures((magic, raw.len() as u64, bytes), loc.checksum);
            assert forall|bytes: &[u8], digest: [u8; 32]|
                bytes@ == raw && #[trigger] hash.ensures((magic, loc.payload_len, bytes), digest)
                implies digest == loc.checksum by { assert(witness@ == bytes@); }
            match &read {
                Ok((record, payload)) => {
                    crate::hosted_record_roundtrip::unique_record(raw, scheme, *record, source);
                    assert(payload@ =~= body);
                },
                Err(crate::indexed_frame::Error::Bounds) => { assert(false); },
                Err(crate::indexed_frame::Error::Envelope(error)) => {
                    assert(crate::indexed_frame::envelope(data@,magic,version,loc,limit,hash,*error));
                    match error {
                        crate::arena_span::Error::Checksum=>{
                            let (bytes,sum)=choose|bytes:&[u8],sum:[u8;32]| bytes@==raw && sum!=loc.checksum
                                && #[trigger] hash.ensures((magic,loc.payload_len,bytes),sum);
                            assert(sum==loc.checksum);
                        },
                        _=>{},
                    }
                    assert(false);
                },
                Err(crate::indexed_frame::Error::Record(crate::verified_record::Error::Decode(
                    crate::verified_record::DecodeError::Tag(_)))) => { assert(false); },
                Err(crate::indexed_frame::Error::Record(crate::verified_record::Error::Identifier)) => {
                    assert(false);
                },
                Err(crate::indexed_frame::Error::Record(crate::verified_record::Error::Identity)) => {
                    let (record, digest) = choose|record: crate::ObjectRecord, digest: [u8; 32]|
                        digest@ != id.digest() && crate::verified_record::record_at(body, 40, scheme, record)
                        && #[trigger] identify.ensures((&record,), digest);
                    crate::hosted_record_roundtrip::unique_record(raw, scheme, record, source);
                    assert(false);
                },
                Err(crate::indexed_frame::Error::Record(crate::verified_record::Error::Decode(
                    crate::verified_record::DecodeError::Record(_)))) => {},
            }
        }
        let (decoded, payload) = match read {
            Ok(pair) => pair,
            Err(crate::indexed_frame::Error::Record(crate::verified_record::Error::Decode(
                crate::verified_record::DecodeError::Record(crate::verified_record::BodyError::Allocation),
            ))) => return Err(crate::indexed_frame::Error::Record(
                crate::verified_record::Error::Decode(crate::verified_record::DecodeError::Record(
                    crate::verified_record::BodyError::Allocation)))),
            Err(_) => { proof { assert(false); } unreachable!() },
        };
        let _ = decoded;
        let named = |record: &crate::ObjectRecord| -> (named_id: crate::ObjectId)
            ensures exists|digest: [u8; 32]| #[trigger] identify.ensures((record,), digest)
                && named_id.digest() == digest@,
        { crate::ObjectId::new(identify(record)) };
        match crate::recovered_record::recover(payload, scheme, named) {
            Ok((name, recovered)) => {
                proof {
                    assert(payload@ =~= raw);
                    crate::ObjectId::same_digest(name, id);
                    crate::hosted_record_roundtrip::unique_record(payload@, scheme, recovered, source);
                    let digest = choose|digest: [u8; 32]|
                        #[trigger] identify.ensures((&recovered,), digest) && name.digest() == digest@;
                    assert(digest@ == id.digest());
                    assert(crate::hosted_journal_history::identified(identify, id, recovered));
                    assert(payload@ =~= media.image().subrange(
                        loc.offset as int + 52, loc.offset as int + 52 + loc.payload_len as int));
                    crate::hosted_journal_history::certify_media_record(
                        media.image(), (id, loc), scheme, recovered);
                }
                Ok(recovered)
            },
            Err(crate::recovered_record::Error::Decode(crate::verified_record::DecodeError::Record(
                crate::verified_record::BodyError::Allocation,
            ))) => Err(crate::indexed_frame::Error::Record(
                crate::verified_record::Error::Decode(crate::verified_record::DecodeError::Record(
                    crate::verified_record::BodyError::Allocation)))),
            Err(error) => {
                proof {
                    assert(payload@ =~= raw);
                    match error {
                        crate::recovered_record::Error::Identity => {
                            let (record, actual) = choose|record: crate::ObjectRecord, actual: crate::ObjectId|
                                crate::verified_record::record_at(payload@, 40, scheme, record)
                                && #[trigger] named.ensures((&record,), actual)
                                && actual.digest() != payload@.subrange(8, 40);
                            let digest = choose|digest: [u8; 32]|
                                #[trigger] identify.ensures((&record,), digest) && actual.digest() == digest@;
                            crate::hosted_record_roundtrip::unique_record(payload@, scheme, record, source);
                            assert(digest@ == id.digest());
                            assert(false);
                        },
                        crate::recovered_record::Error::Canonical => {
                            let (record, name) = choose|record: crate::ObjectRecord, name: crate::ObjectId|
                                crate::verified_record::record_at(payload@, 40, scheme, record)
                                && name.digest() == payload@.subrange(8, 40)
                                && #[trigger] named.ensures((&record,), name)
                                && payload@ != crate::recovered_record::encoding(scheme, name, record);
                            crate::hosted_record_roundtrip::encoding_from_decode(payload@, scheme, name, record);
                            assert(false);
                        },
                        crate::recovered_record::Error::Overflow => { assert(false); },
                        crate::recovered_record::Error::Decode(_) => { assert(false); },
                    }
                }
                unreachable!()
            },
        }

}

/// On an intact stable image the production decoder can refuse a canonical
/// record only when reference-row allocation fails. This covers non-leaf graph
/// records as well as chunks; no recovered-content equality is a premise.
pub(crate) fn preload_stable_record<H,I>(
    media:&super::media::StableBytes,id:crate::ObjectId,loc:crate::ArenaLocation,
    magic:[u8;8],version:u16,limit:u64,scheme:crate::root_wire::Scheme,hash:H,identify:I,
    Ghost(source):Ghost<crate::ObjectRecord>,
) -> (out:Result<crate::ObjectRecord,PreloadError<()>>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires framed_record(media.bytes@,id,loc,magic,version,scheme,source),loc.payload_len<=limit,
        stable_checksum(hash,magic,crate::recovered_record::encoding(scheme,id,source),loc.payload_len,loc.checksum),
        pins_record(identify,id,source),
    ensures match out {
        Ok(record)=>crate::hosted_record_roundtrip::same_fields(record,source)
            && crate::hosted_journal_history::identified(identify,id,record)
            && crate::hosted_journal_history::media_record(media.bytes@,(id,loc),scheme,record),
        Err(error)=>source.contents().3.len()>0 && error is Allocation,
    },
{
    use crate::positional_read::Media;
    let size=52+loc.payload_len;
    assert(size<=media.bytes.len());
    assert(size<=usize::MAX);
    let mut buffer=Vec::new();buffer.resize(size as usize,0u8);
    let read=crate::positional_read::exact(media,loc.offset,buffer.as_mut_slice());
    proof {
        match read {
            Ok(())=>{},
            Err(crate::positional_read::Error::Io(error))=>{
                let at=choose|at:u64| loc.offset<=at<loc.offset as int+size
                    && #[trigger] media.io_error(at,error);
                assert(!media.io_error(at,error));
                assert(false);
            },
            _=>{assert(false);},
        }
    }
    let data=buffer.as_slice();
    assert(crate::positional_read::interval(media,loc.offset,size,data));
    match decode_encoded_span(media,data,loc.offset,id,loc,magic,version,
        limit,scheme,hash,identify,Ghost(source)) {
        Ok(record)=>Ok(record),Err(_)=>Err(PreloadError::Allocation),
    }
}

/// A record without references has no recoverable allocation-failure branch.
/// The owned positional buffer is filled by the checked exact-read loop.
pub(crate) fn preload_leaf_success<H,I>(
    media:&super::media::StableBytes,id:crate::ObjectId,loc:crate::ArenaLocation,
    magic:[u8;8],version:u16,limit:u64,scheme:crate::root_wire::Scheme,hash:H,identify:I,
    Ghost(source):Ghost<crate::ObjectRecord>,
) -> (out:crate::ObjectRecord)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires framed_record(media.bytes@,id,loc,magic,version,scheme,source),loc.payload_len<=limit,
        source.contents().3.len()==0,
        stable_checksum(hash,magic,crate::recovered_record::encoding(scheme,id,source),loc.payload_len,loc.checksum),
        pins_record(identify,id,source),
    ensures crate::hosted_record_roundtrip::same_fields(out,source),
        crate::hosted_journal_history::identified(identify,id,out),
        crate::hosted_journal_history::media_record(media.bytes@,(id,loc),scheme,out),
{
    match preload_stable_record(media,id,loc,magic,version,limit,scheme,hash,identify,Ghost(source)) {
        Ok(record)=>record,Err(_)=>{assert(false);unreached()},
    }
}

/// Wire-equivalent reference rows schedule the same owning targets even when
/// their allocated Rust representations differ.
proof fn same_owning_children(left:Seq<crate::ObjectReference>,right:Seq<crate::ObjectReference>)
    requires left.len()==right.len(),forall|i:int| 0<=i<left.len() ==>
        (#[trigger] left[i]).fields()==(#[trigger] right[i]).fields(),
    ensures crate::closure_walk::children(left)==crate::closure_walk::children(right),
    decreases left.len(),
{
    reveal_with_fuel(crate::closure_walk::children,1);
    if left.len()>0 {
        assert(left.first().fields()==right.first().fields());
        assert(<crate::ObjectReference as crate::closure_walk::Edge<crate::ObjectId>>::target(&left.first())
            ==<crate::ObjectReference as crate::closure_walk::Edge<crate::ObjectId>>::target(&right.first()));
        assert forall|i:int| 0<=i<left.skip(1).len() implies
            (#[trigger] left.skip(1)[i]).fields()==(#[trigger] right.skip(1)[i]).fields() by {
            assert(left.skip(1)[i]==left[i+1]);assert(right.skip(1)[i]==right[i+1]);
        }
        same_owning_children(left.skip(1),right.skip(1));
    }
}

/// A root or owning child discovered from decoded staged records remains in
/// the same staged index. This excludes a missing-object refusal without
/// assuming that preload returned a successful owner table.
pub(crate) proof fn staged_discovery_is_indexed(
    roots:Set<crate::ObjectId>,staged:Map<crate::ObjectId,crate::ObjectRecord>,
    decoded:Map<crate::ObjectId,crate::ObjectRecord>,
    index:Map<crate::ObjectId,crate::ArenaLocation>,id:crate::ObjectId,
)
    requires roots.subset_of(staged.dom()),staged.dom().subset_of(index.dom()),
        crate::journal_preload::closed_on(staged,staged.dom()),
        decoded.dom().subset_of(staged.dom()),
        forall|key:crate::ObjectId| decoded.contains_key(key) ==>
            #[trigger] crate::hosted_record_roundtrip::same_fields(decoded[key],staged[key]),
        crate::journal_preload::discovered(roots,decoded,id),
    ensures staged.contains_key(id),index.contains_key(id),
{
    if !roots.contains(id) {
        let parent=choose|parent:crate::ObjectId| decoded.contains_key(parent)
            && #[trigger] crate::journal_preload::outgoing(decoded,parent).contains(id);
        assert(decoded.contains_key(parent));
        assert(crate::hosted_record_roundtrip::same_fields(decoded[parent],staged[parent]));
        same_owning_children(decoded[parent].contents().3,staged[parent].contents().3);
        assert(crate::journal_preload::outgoing(staged,parent).contains(id));
        assert(crate::journal_preload::outgoing(staged,parent).subset_of(staged.dom()));
    }
}

/// Preserve staged correspondence across a successful singleton cold-read
/// wave. The next frontier is derived from the newly decoded owning edges.
pub(crate) proof fn decoded_wave_stays_staged(
    staged:Map<crate::ObjectId,crate::ObjectRecord>,
    before:Map<crate::ObjectId,crate::ObjectRecord>,
    after:Map<crate::ObjectId,crate::ObjectRecord>,next:Set<crate::ObjectId>,id:crate::ObjectId,
)
    requires staged.contains_key(id),before.dom().subset_of(staged.dom()),
        crate::journal_preload::closed_on(staged,staged.dom()),
        forall|key:crate::ObjectId| before.contains_key(key) ==>
            #[trigger] crate::hosted_record_roundtrip::same_fields(before[key],staged[key]),
        crate::journal_preload::wave(before,Set::empty().insert(id),after,next),
        crate::hosted_record_roundtrip::same_fields(after[id],staged[id]),
    ensures after.dom().subset_of(staged.dom()),next.subset_of(staged.dom()),
        forall|key:crate::ObjectId| after.contains_key(key) ==>
            #[trigger] crate::hosted_record_roundtrip::same_fields(after[key],staged[key]),
{
    assert forall|key:crate::ObjectId| after.contains_key(key) implies
        #[trigger] crate::hosted_record_roundtrip::same_fields(after[key],staged[key]) by {
        if key!=id {
            assert(before.contains_key(key));
            assert(before[key]==after[key]);
            assert(crate::hosted_record_roundtrip::same_fields(before[key],staged[key]));
        }
    }
    same_owning_children(after[id].contents().3,staged[id].contents().3);
    assert forall|child:crate::ObjectId| next.contains(child) implies staged.contains_key(child) by {
        let parent=choose|parent:crate::ObjectId| Set::empty().insert(id).contains(parent)
            && #[trigger] crate::journal_preload::outgoing(after,parent).contains(child);
        assert(parent==id);
        assert(crate::journal_preload::outgoing(staged,id).contains(child));
        assert(crate::journal_preload::outgoing(staged,id).subset_of(staged.dom()));
    }
}

/// Install an actual cold-read record through the native preload frontier
/// primitive. Owning targets come from the decoded wire record, so subsequent
/// reads cannot replace the staged child identities with an adapter's set.
pub(crate) fn preload_stable_wave<H,I>(
    mut table:std::collections::BTreeMap<crate::ObjectId,crate::ObjectRecord>,
    media:&super::media::StableBytes,id:crate::ObjectId,loc:crate::ArenaLocation,
    format:crate::indexed_frame::Format,hash:H,identify:I,
    Ghost(source):Ghost<crate::ObjectRecord>,
) -> (out:Result<(std::collections::BTreeMap<crate::ObjectId,crate::ObjectRecord>,
    std::collections::BTreeSet<crate::ObjectId>),PreloadError<()>>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires vstd::std_specs::btree::btree_map_inv(&table),!table@.contains_key(id),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        framed_record(media.bytes@,id,loc,format.magic,format.version,format.scheme,source),
        loc.payload_len<=format.limit,
        stable_checksum(hash,format.magic,crate::recovered_record::encoding(format.scheme,id,source),
            loc.payload_len,loc.checksum),pins_record(identify,id,source),
    ensures match out {
        Ok((after,next))=>vstd::std_specs::btree::btree_map_inv(&after)
            && vstd::std_specs::btree::btree_set_inv(&next)
            && crate::journal_preload::wave(table@,Set::empty().insert(id),after@,next@)
            && crate::hosted_record_roundtrip::same_fields(after@[id],source)
            && crate::hosted_journal_history::identified(identify,id,after@[id])
            && crate::hosted_journal_history::media_record(media.bytes@,(id,loc),format.scheme,after@[id])
            && next@==crate::closure_walk::children(source.contents().3).difference(table@.dom()),
        Err(error)=>source.contents().3.len()>0 && error is Allocation,
    },
{
    let record=preload_stable_record(media,id,loc,format.magic,format.version,format.limit,
        format.scheme,hash,identify,Ghost(source))?;
    let ghost before=table@;
    let ghost decoded=record;
    let mut next=std::collections::BTreeSet::new();
    crate::journal_preload::accept(&mut table,&mut next,id,record);
    proof {
        assert(Set::empty().insert(id)==Set::<crate::ObjectId>::empty().insert(id));
        assert(before.submap_of(table@));
        assert(table@.dom()==before.dom().insert(id));
        assert(next@==crate::closure_walk::children(decoded.contents().3).difference(before.dom()));
        same_owning_children(decoded.contents().3,source.contents().3);
        assert forall|key:crate::ObjectId| Set::empty().insert(id).contains(key) implies
            #[trigger] crate::journal_preload::outgoing(table@,key).subset_of(table@.dom().union(next@)) by {
            assert(key==id);
        }
        assert forall|child:crate::ObjectId| #[trigger] next@.contains(child) implies
            exists|key:crate::ObjectId| Set::empty().insert(id).contains(key)
                && #[trigger] crate::journal_preload::outgoing(table@,key).contains(child) by {
            assert(crate::journal_preload::outgoing(table@,id).contains(child));
        }
        assert(table@.dom()==before.dom().union(Set::empty().insert(id)));
        assert(crate::journal_preload::wave(before,Set::empty().insert(id),table@,next@));
    }
    Ok((table,next))
}

/// Compose the concrete cold read and native frontier insertion with the
/// staged-map invariant needed by the following preload iteration.
pub(crate) fn preload_staged_wave<H,I>(
    table:std::collections::BTreeMap<crate::ObjectId,crate::ObjectRecord>,
    media:&super::media::StableBytes,id:crate::ObjectId,loc:crate::ArenaLocation,
    format:crate::indexed_frame::Format,hash:H,identify:I,
    Ghost(staged):Ghost<Map<crate::ObjectId,crate::ObjectRecord>>,
) -> (out:Result<(std::collections::BTreeMap<crate::ObjectId,crate::ObjectRecord>,
    std::collections::BTreeSet<crate::ObjectId>),PreloadError<()>>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires vstd::std_specs::btree::btree_map_inv(&table),!table@.contains_key(id),staged.contains_key(id),
        table@.dom().subset_of(staged.dom()),crate::journal_preload::closed_on(staged,staged.dom()),
        forall|key:crate::ObjectId| table@.contains_key(key) ==>
            #[trigger] crate::hosted_record_roundtrip::same_fields(table@[key],staged[key]),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        framed_record(media.bytes@,id,loc,format.magic,format.version,format.scheme,staged[id]),
        loc.payload_len<=format.limit,
        stable_checksum(hash,format.magic,crate::recovered_record::encoding(format.scheme,id,staged[id]),
            loc.payload_len,loc.checksum),pins_record(identify,id,staged[id]),
    ensures match out {
        Ok((after,next))=>vstd::std_specs::btree::btree_map_inv(&after)
            && vstd::std_specs::btree::btree_set_inv(&next)
            && crate::journal_preload::wave(table@,Set::empty().insert(id),after@,next@)
            && after@.dom().subset_of(staged.dom()) && next@.subset_of(staged.dom())
            && (forall|key:crate::ObjectId| after@.contains_key(key) ==>
                #[trigger] crate::hosted_record_roundtrip::same_fields(after@[key],staged[key]))
            && crate::hosted_journal_history::identified(identify,id,after@[id])
            && crate::hosted_journal_history::media_record(media.bytes@,(id,loc),format.scheme,after@[id]),
        Err(error)=>staged[id].contents().3.len()>0 && error is Allocation,
    },
{
    let ghost before=table@;
    let (after,next)=preload_stable_wave(table,media,id,loc,format,hash,identify,Ghost(staged[id]))?;
    proof {decoded_wave_stays_staged(staged,before,after@,next@,id);}
    Ok((after,next))
}

/// The general constructed-record handoff. A canonical record is emitted by
/// the native encoder, persisted as bytes, and passed through the cold decoder.
/// An explicit allocation refusal is the only remaining recoverable failure;
/// no caller supplies a decoded record or a recovered-content success filter.
pub(crate) fn staged_record_cold<H,I>(
    source:&crate::ObjectRecord,identity:u64,scheme:crate::root_wire::Scheme,
    limit:u64,hash:H,identify:I,
) -> (out:Result<(crate::ObjectId,crate::ObjectRecord),PreloadError<()>>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires scheme.algorithm@!=seq![0u8,0u8],scheme.construction@!=seq![0u8,0u8],
        crate::ObjectRecord::labels_ordered(source.contents().3),
        forall|id:crate::ObjectId| crate::recovered_record::encoding(scheme,id,*source).len()<=limit
            && 52+crate::recovered_record::encoding(scheme,id,*source).len()<=isize::MAX,
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ARENA_MAGIC,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@
            && #[trigger] hash.ensures((crate::arena_frame::ARENA_MAGIC,n,a),d)
            && #[trigger] hash.ensures((crate::arena_frame::ARENA_MAGIC,n,b),e) ==> d==e,
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&crate::ObjectRecord,s:&crate::ObjectRecord,a:[u8;32],b:[u8;32]|
            crate::hosted_record_roundtrip::same_fields(*r,*s)
            && #[trigger] identify.ensures((r,),a) && #[trigger] identify.ensures((s,),b) ==> a==b,
    ensures match out {
        Ok((id,record))=>crate::hosted_record_roundtrip::same_fields(record,*source)
            && crate::hosted_journal_history::identified(identify,id,record),
        Err(error)=>source.contents().3.len()>0 && error is Allocation,
    },
{
    use crate::positional_read::Media;
    let digest=identify(source);
    let id=crate::ObjectId::new(digest);
    let mut encoded=Vec::new();
    let location=match super::persistence::append_staged_record(&mut encoded,source,id,scheme,
        crate::arena_frame::ARENA_MAGIC,crate::arena_frame::FRAME_VERSION,hash) {
        Some(location)=>location,None=>{assert(false);unreached()},
    };
    let medium=super::media::StableBytes::persist(encoded.as_slice(),identity);
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(crate::arena_frame::ARENA_MAGIC@.len()==8 && location.checksum@.len()==32);
        crate::hosted_record_roundtrip::canonical_shape(
            crate::recovered_record::encoding(scheme,id,*source),*source,scheme,id);
        assert(crate::arena_frame::header_bytes(crate::arena_frame::ARENA_MAGIC,crate::arena_frame::FRAME_VERSION,
            location.payload_len,location.checksum).len()==52);
        assert(medium.image().subrange(0,52+location.payload_len as int) =~= medium.image());
        assert(framed_record(medium.image(),id,location,crate::arena_frame::ARENA_MAGIC,
            crate::arena_frame::FRAME_VERSION,scheme,*source));
        assert(stable_checksum(hash,crate::arena_frame::ARENA_MAGIC,
            crate::recovered_record::encoding(scheme,id,*source),location.payload_len,location.checksum));
        assert(pins_record(identify,id,*source));
    }
    match preload_stable_record(&medium,id,location,crate::arena_frame::ARENA_MAGIC,
        crate::arena_frame::FRAME_VERSION,limit,scheme,hash,identify,Ghost(*source)) {
        Ok(record)=>Ok((id,record)),Err(error)=>Err(error),
    }
}

/// Construct, encode, persist and cold-decode a supported chunk. Its identifier
/// is obtained from the same callback used by the decoder, not caller-selected.
pub(crate) fn staged_chunk_cold_success<H,I>(
    bytes:Vec<u8>,version:crate::ObjectFormatVersion,identity:u64,scheme:crate::root_wire::Scheme,
    limit:u64,hash:H,identify:I,
) -> (out:(crate::ObjectId,crate::ObjectRecord))
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires scheme.algorithm@!=seq![0u8,0u8],scheme.construction@!=seq![0u8,0u8],
        bytes.len() as int+69<=limit,bytes.len() as int+121<=isize::MAX,
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ARENA_MAGIC,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@
            && #[trigger] hash.ensures((crate::arena_frame::ARENA_MAGIC,n,a),d)
            && #[trigger] hash.ensures((crate::arena_frame::ARENA_MAGIC,n,b),e) ==> d==e,
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&crate::ObjectRecord,s:&crate::ObjectRecord,a:[u8;32],b:[u8;32]|
            crate::hosted_record_roundtrip::same_fields(*r,*s)
            && #[trigger] identify.ensures((r,),a) && #[trigger] identify.ensures((s,),b) ==> a==b,
    ensures out.1.contents()==(crate::ObjectKind::Chunk,version.number(),bytes@,Seq::empty(),0,crate::ObjectClass::Data),
        crate::hosted_journal_history::identified(identify,out.0,out.1),
{
    let source=match super::record_construction::chunk(version,bytes) {
        Some(record)=>record,None=>{assert(false);unreached()},
    };
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert forall|id:crate::ObjectId| crate::recovered_record::encoding(scheme,id,source).len()<=limit
            && 52+crate::recovered_record::encoding(scheme,id,source).len()<=isize::MAX by {
            assert(crate::verified_record::reference_prefix(source.contents().3,0,scheme)==Seq::<u8>::empty());
            assert(crate::recovered_record::encoding(scheme,id,source).len()==69+source.contents().2.len());
        }
    }
    match staged_record_cold(&source,identity,scheme,limit,hash,identify) {
        Ok(pair)=>pair,Err(_)=>{assert(false);unreached()},
    }
}

/// Demonstrate the chunk witness on the overwrite emitter used by the selected
/// cancelled write. This does not restrict the general multi-chunk theorem.
pub(crate) fn overwrite_chunk_cold_success<H,I>(
    original:&[u8],patch:&[u8],offset:usize,version:crate::ObjectFormatVersion,identity:u64,
    scheme:crate::root_wire::Scheme,limit:u64,hash:H,identify:I,
) -> (out:(crate::ObjectId,crate::ObjectRecord))
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires offset<original.len(),patch.len()>0,offset as int+patch.len()<=usize::MAX,
        original.len() as int+121<=isize::MAX,offset as int+patch.len()+121<=isize::MAX,
        original.len() as int+69<=limit,offset as int+patch.len()+69<=limit,
        scheme.algorithm@!=seq![0u8,0u8],scheme.construction@!=seq![0u8,0u8],
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((crate::arena_frame::ARENA_MAGIC,n,b)),
        forall|n:u64,a:&[u8],b:&[u8],d:[u8;32],e:[u8;32]| a@==b@
            && #[trigger] hash.ensures((crate::arena_frame::ARENA_MAGIC,n,a),d)
            && #[trigger] hash.ensures((crate::arena_frame::ARENA_MAGIC,n,b),e) ==> d==e,
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&crate::ObjectRecord,s:&crate::ObjectRecord,a:[u8;32],b:[u8;32]|
            crate::hosted_record_roundtrip::same_fields(*r,*s)
            && #[trigger] identify.ensures((r,),a) && #[trigger] identify.ensures((s,),b) ==> a==b,
    ensures out.1.contents().2==crate::lease_model::hosted_owner_overwrite::overwrite_bytes(original@,patch@,offset as int),
        crate::hosted_journal_history::identified(identify,out.0,out.1),
{
    let bytes=crate::lease_model::hosted_owner_overwrite::owner_overwrite_stream(original,patch,offset,1);
    proof {reveal(crate::lease_model::hosted_owner_overwrite::overwrite_bytes);}
    staged_chunk_cold_success(bytes,version,identity,scheme,limit,hash,identify)
}

}
