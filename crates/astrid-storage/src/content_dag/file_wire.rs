//! Persisted fields of a version-one file descriptor.
use super::{ObjectClass, ObjectFormatVersion, ObjectId, ObjectKind, ObjectRecord};
use crate::storage_words::{little_endian, little_endian_u32, read_u32};
use vstd::prelude::*;

verus! {
pub(super) const LENGTH: usize = 40;
pub(super) const TAG: &[u8; 4] = &[1, 1, 0, 1];

pub(super) const V1_MINIMUM: u32 = 16 * 1024;
pub(super) const V1_AVERAGE: u32 = 64 * 1024;
pub(super) const V1_MAXIMUM: u32 = 256 * 1024;
pub(super) const V1_SEED: u64 = 0;

pub(super) open spec fn kv_profile_fields(min:u32,avg:u32,max:u32,seed:u64) -> bool {
    min == V1_MINIMUM && avg == V1_AVERAGE && max == V1_MAXIMUM && seed == V1_SEED
}

pub(super) fn is_kv_profile(min:u32,avg:u32,max:u32,seed:u64) -> (matches_profile:bool)
    ensures matches_profile == kv_profile_fields(min,avg,max,seed),
{
    min == V1_MINIMUM && avg == V1_AVERAGE && max == V1_MAXIMUM && seed == V1_SEED
}

pub(super) struct Header {
    pub(super) minimum: u32,
    pub(super) average: u32,
    pub(super) maximum: u32,
    pub(super) seed: u64,
    pub(super) logical: u64,
    pub(super) chunks: u64,
}

impl Header {
    pub(super) open spec fn wire(&self) -> Seq<u8> {
        TAG@ + crate::storage_words::word32(self.minimum)
            + crate::storage_words::word32(self.average)
            + crate::storage_words::word32(self.maximum)
            + vstd::bytes::spec_u64_to_le_bytes(self.seed)
            + vstd::bytes::spec_u64_to_le_bytes(self.logical)
            + vstd::bytes::spec_u64_to_le_bytes(self.chunks)
    }

    pub(super) fn encode(&self) -> (bytes: Vec<u8>)
        ensures bytes@ == self.wire(),
    {
        let mut bytes = Vec::with_capacity(LENGTH);
        bytes.extend_from_slice(TAG);
        bytes.extend_from_slice(&little_endian_u32(self.minimum));
        bytes.extend_from_slice(&little_endian_u32(self.average));
        bytes.extend_from_slice(&little_endian_u32(self.maximum));
        bytes.extend_from_slice(&little_endian(self.seed));
        bytes.extend_from_slice(&little_endian(self.logical));
        bytes.extend_from_slice(&little_endian(self.chunks));
        bytes
    }
}

pub(super) fn fixed<const N: usize>(bytes: &[u8], at: usize) -> (out: [u8; N])
    requires at + N <= bytes.len(),
    ensures out@ == bytes@.subrange(at as int, at + N),
{
    let mut word = [0; N];
    word.copy_from_slice(&bytes[at..at.saturating_add(N)]);
    word
}

pub(super) fn decode(bytes: &[u8]) -> (out: Option<Header>)
    ensures out.is_some() == (bytes.len() == LENGTH && bytes@.take(4) == TAG@),
        out matches Some(h) ==> h.wire() == bytes@ &&
            h.logical == vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(24,32)) &&
            h.chunks == vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(32,40)),
{
    if bytes.len() != LENGTH { return None; }
    if &bytes[..4] != TAG { return None; }
    assert(bytes@.take(4) =~= TAG@);
    let header = Header {
        minimum: read_u32(fixed(bytes, 4)),
        average: read_u32(fixed(bytes, 8)),
        maximum: read_u32(fixed(bytes, 12)),
        seed: u64::from_le_bytes(fixed(bytes, 16)),
        logical: u64::from_le_bytes(fixed(bytes, 24)),
        chunks: u64::from_le_bytes(fixed(bytes, 32)),
    };
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    }
    assert(header.wire() =~= bytes@);
    Some(header)
}

pub(super) const CONTENT: &[u8; 7] = b"content";

pub(super) open spec fn file_record(record: ObjectRecord, version: ObjectFormatVersion) -> bool {
    let r = record.contents();
    r.0 == ObjectKind::File && r.1 == version.number() && r.4 == 0 && r.5 == ObjectClass::Metadata
}

/// Structural descriptor conditions checked by the native parser, independent
/// of the embedding's chunking-profile policy.
pub(super) open spec fn supported_descriptor(record:ObjectRecord,version:ObjectFormatVersion,h:Header) -> bool {
    let r=record.contents();
    &&& file_record(record,version) && r.2==h.wire()
    &&& (h.logical==0 ==> h.chunks==0 && r.3.len()==0)
    &&& (h.logical>0 ==> h.chunks>0 && (h.chunks==1)==(h.logical<=h.maximum)
        && r.3.len()==1 && r.3[0].fields().0==CONTENT@ && r.3[0].fields().2 is Owns)
}

pub(super) proof fn same_header(a:Header,b:Header)
    requires a.wire()==b.wire(),
    ensures a.minimum==b.minimum,a.average==b.average,a.maximum==b.maximum,
        a.seed==b.seed,a.logical==b.logical,a.chunks==b.chunks,
{
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    assert(a.wire().subrange(4,8) =~= crate::storage_words::word32(a.minimum));
    assert(b.wire().subrange(4,8) =~= crate::storage_words::word32(b.minimum));
    crate::storage_words::unique_word32(a.minimum,b.minimum);
    assert(a.wire().subrange(8,12) =~= crate::storage_words::word32(a.average));
    assert(b.wire().subrange(8,12) =~= crate::storage_words::word32(b.average));
    crate::storage_words::unique_word32(a.average,b.average);
    assert(a.wire().subrange(12,16) =~= crate::storage_words::word32(a.maximum));
    assert(b.wire().subrange(12,16) =~= crate::storage_words::word32(b.maximum));
    crate::storage_words::unique_word32(a.maximum,b.maximum);
    assert(a.wire().subrange(16,24) =~= vstd::bytes::spec_u64_to_le_bytes(a.seed));
    assert(b.wire().subrange(16,24) =~= vstd::bytes::spec_u64_to_le_bytes(b.seed));
    assert(a.wire().subrange(24,32) =~= vstd::bytes::spec_u64_to_le_bytes(a.logical));
    assert(b.wire().subrange(24,32) =~= vstd::bytes::spec_u64_to_le_bytes(b.logical));
    assert(a.wire().subrange(32,40) =~= vstd::bytes::spec_u64_to_le_bytes(a.chunks));
    assert(b.wire().subrange(32,40) =~= vstd::bytes::spec_u64_to_le_bytes(b.chunks));
}

pub(super) open spec fn profile_refused<P,E,F:FnOnce(u32,u32,u32,u64)->Result<P,E>>(
    record:ObjectRecord,profile:F,error:E) -> bool {
    exists|h:Header| h.wire()==record.contents().2
        && #[trigger] profile.ensures((h.minimum,h.average,h.maximum,h.seed),Err(error))
}

pub(crate) enum Error<E> { Invalid(&'static str), Profile(E) }

pub(super) fn parse<P,E,F>(record: &ObjectRecord, version: ObjectFormatVersion, profile: F)
    -> (out: Result<(P,u64,u64,Option<ObjectId>), Error<E>>)
    where F: FnOnce(u32,u32,u32,u64) -> Result<P,E>,
    requires forall|a:u32,b:u32,c:u32,d:u64| #[trigger] profile.requires((a,b,c,d)),
    ensures out matches Ok((p,length,count,root)) ==> {
        let r = record.contents();
        &&& file_record(*record,version)
        &&& exists|h:Header| #[trigger] h.wire() == r.2 && h.logical == length && h.chunks == count
            && profile.ensures((h.minimum,h.average,h.maximum,h.seed),Ok(p))
            && (length > 0 ==> (count == 1) == (length <= h.maximum))
        &&& if length == 0 { count == 0 && root.is_none() && r.3.len() == 0 }
            else { count > 0 && r.3.len() == 1 && (root matches Some(id)
                && r.3[0].fields() == (CONTENT@,id,super::ReferenceKind::Owns)) }
    },
        out matches Err(Error::Invalid(_)) ==> !exists|h:Header| #[trigger] supported_descriptor(*record,version,h),
        out matches Err(Error::Profile(e)) ==> profile_refused(*record,profile,e),
{
    if !matches!(record.kind(),ObjectKind::File) || record.format_version().get() != version.get()
        || !matches!(record.class(),ObjectClass::Metadata) || record.logical_bytes() != 0 {
        return Err(Error::Invalid("invalid file object type or accounting"));
    }
    let Some(h) = decode(record.canonical_bytes()) else {
        proof {
            assert forall|source:Header| !#[trigger] supported_descriptor(*record,version,source) by {
                if supported_descriptor(*record,version,source) {
                    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
                    reveal(Header::wire);
                    assert(TAG@.len()==4);
                    assert(crate::storage_words::word32(source.minimum).len()==4);
                    assert(crate::storage_words::word32(source.average).len()==4);
                    assert(crate::storage_words::word32(source.maximum).len()==4);
                    assert(vstd::bytes::spec_u64_to_le_bytes(source.seed).len()==8);
                    assert(vstd::bytes::spec_u64_to_le_bytes(source.logical).len()==8);
                    assert(vstd::bytes::spec_u64_to_le_bytes(source.chunks).len()==8);
                    assert(source.wire().len()==40);
                    assert(LENGTH==40);
                    assert(source.wire().take(4) =~= TAG@);
                    assert(record.contents().2.len()==LENGTH && record.contents().2.take(4)==TAG@);
                }
            }
        }
        return Err(Error::Invalid("unsupported file chunking profile"));
    };
    proof {
        if exists|source:Header| #[trigger] supported_descriptor(*record,version,source) {
            let source=choose|source:Header| #[trigger] supported_descriptor(*record,version,source);
            same_header(source,h);
            assert(supported_descriptor(*record,version,h));
        }
    }
    let p = match profile(h.minimum,h.average,h.maximum,h.seed) {
        Ok(p) => p,
        Err(e) => {
            proof {assert(exists|source:Header| source.wire()==record.contents().2
                && #[trigger] profile.ensures((source.minimum,source.average,source.maximum,source.seed),Err(e))) by {
                assert(h.wire()==record.contents().2);
            }}
            proof {assert(profile_refused(*record,profile,e));}
            return Err::<(P,u64,u64,Option<ObjectId>),Error<E>>(Error::Profile(e));
        },
    };
    if h.logical != 0 && (h.chunks == 1) != (h.logical <= u64::from(h.maximum)) {
        return Err(Error::Invalid("file chunk count violates the whole-object threshold"));
    }
    let refs = record.references();
    if h.logical == 0 {
        if h.chunks != 0 || !refs.is_empty() {
            return Err(Error::Invalid("empty file has chunks or content"));
        }
        return Ok((p,0,0,None));
    }
    if h.chunks == 0 { return Err(Error::Invalid("non-empty file has no chunks")); }
    let invalid_edge = Error::Invalid("invalid file content reference");
    let [edge] = refs else { return Err(invalid_edge); };
    if edge.label_bytes() != CONTENT { return Err(invalid_edge); }
    assert(edge.fields().0 =~= CONTENT@);
    let id = edge.owning_target().ok_or(invalid_edge)?;
    Ok((p,h.logical,h.chunks,Some(id)))
}

pub(crate) enum LengthError<L,E> { Load(L), Decode(Error<E>), Mismatch }

/// Check the declared catalog charge against the immutable file selected by the leaf.
pub(crate) fn check_length<P,L,E,F,R>(file: ObjectId, declared: u64, version: ObjectFormatVersion,
    load: R, profile: F) -> (out: Result<(),LengthError<L,E>>)
    where R: FnOnce(ObjectId) -> Result<ObjectRecord,L>, F: FnOnce(u32,u32,u32,u64) -> Result<P,E>,
    requires load.requires((file,)),
        forall|a:u32,b:u32,c:u32,d:u64| #[trigger] profile.requires((a,b,c,d)),
    ensures out.is_ok() ==> exists|r:ObjectRecord,h:Header,p:P|
        #[trigger] load.ensures((file,),Ok(r)) && file_record(r,version)
        && #[trigger] h.wire() == r.contents().2 && h.logical == declared
        && #[trigger] profile.ensures((h.minimum,h.average,h.maximum,h.seed),Ok(p)),
        out matches Err(LengthError::Load(e)) ==> load.ensures((file,),Err(e)),
        out matches Err(LengthError::Mismatch) ==> exists|r:ObjectRecord,h:Header|
            #[trigger] load.ensures((file,),Ok(r)) && #[trigger] h.wire() == r.contents().2 && h.logical != declared,
{
    let record = match load(file) { Ok(r) => r, Err(e) => return Err(LengthError::Load(e)) };
    let decoded = match parse(&record, version, profile) {
        Ok(d) => d,
        Err(e) => return Err(LengthError::Decode(e)),
    };
    if decoded.1 != declared {
        proof {
            let h = choose|h:Header| #[trigger] h.wire() == record.contents().2 &&
                h.logical == decoded.1 && h.chunks == decoded.2 &&
                profile.ensures((h.minimum,h.average,h.maximum,h.seed),Ok(decoded.0)) &&
                (decoded.1 > 0 ==> (decoded.2 == 1) == (decoded.1 <= h.maximum));
            assert(h.logical != declared);
        }
        return Err(LengthError::Mismatch);
    }
    Ok(())
}
/// Release the opened descriptor only to a membership for that exact file.
pub(super) fn admit_membership<T, Identify: FnOnce(&T) -> ObjectId>(
    opened: T, member: ObjectId, identify: Identify,
) -> (out: Option<T>)
    requires identify.requires((&opened,)),
    ensures exists|file: ObjectId| #[trigger] identify.ensures((&opened,), file)
        && out == if file == member { Some(opened) } else { None },
{
    let file = identify(&opened);
    let out = if file.same(&member) { Some(opened) } else { None };
    proof {
        assert(exists|selected: ObjectId| #[trigger] identify.ensures((&opened,), selected)
            && out == if selected == member { Some(opened) } else { None }) by {
            assert(identify.ensures((&opened,), file));
        }
    }
    out
}

/// Reconstruct only the opened descriptor admitted by the supplied membership.
pub(super) fn read_member<T:Copy,V,E,Identify,Read,Reject>(
    opened:T,member:ObjectId,identify:Identify,read:Read,reject:Reject,
) -> (out:Result<V,E>)
    where Identify:FnOnce(&T)->ObjectId,Read:FnOnce(T)->Result<V,E>,Reject:FnOnce()->E,
    requires identify.requires((&opened,)),reject.requires(()),
        identify.ensures((&opened,),member) ==> read.requires((opened,)),
    ensures exists|file:ObjectId| #[trigger] identify.ensures((&opened,),file)
        && if file == member { read.ensures((opened,),out) }
            else { out matches Err(error) && reject.ensures((),error) },
{
    match admit_membership(opened,member,identify) {
        Some(admitted) => read(admitted),
        None => Err(reject()),
    }
}

/// Load the exact object named by the file or its selected tree edge.
pub(super) fn load_member<Record, E, Load, Missing>(
    object: ObjectId, load: Load, missing: Missing,
) -> (out: Result<Record,E>)
    where Load: FnOnce(ObjectId) -> Result<Option<Record>,E>, Missing: FnOnce(ObjectId) -> E,
    requires load.requires((object,)),
        load.ensures((object,),Ok(None)) ==> missing.requires((object,)),
    ensures match out {
        Ok(record) => load.ensures((object,),Ok(Some(record))),
        Err(error) => load.ensures((object,),Err(error)) ||
            (load.ensures((object,),Ok(None)) && missing.ensures((object,),error)),
    },
{
    match load(object)? {
        Some(record) => Ok(record),
        None => Err(missing(object)),
    }
}

/// Request the full extent of the exact opened descriptor.
pub(super) fn read_full<Opened,Value,E,Extent,Read>(
    opened:Opened,extent:Extent,read:Read,
) -> (out:Result<Value,E>)
    where Extent:FnOnce(&Opened)->u64,Read:FnOnce(Opened,u64,u64)->Result<Value,E>,
    requires extent.requires((&opened,)),
        forall|length:u64| #[trigger] extent.ensures((&opened,),length)
            ==> read.requires((opened,0u64,length)),
    ensures exists|length:u64| #[trigger] extent.ensures((&opened,),length)
        && #[trigger] read.ensures((opened,0u64,length),out),
{
    let length = extent(&opened);
    read(opened,0,length)
}

/// Return the exact bytes from the complete traversal, preserving any error.
pub(super) fn read_full_bytes<Opened,Delta,E,Extent,Read>(
    opened:Opened,extent:Extent,read:Read,
) -> (out:Result<Vec<u8>,E>)
    where Extent:FnOnce(&Opened)->u64,Read:FnOnce(Opened,u64,u64)->Result<(Vec<u8>,Delta),E>,
    requires extent.requires((&opened,)),
        forall|length:u64| #[trigger] extent.ensures((&opened,),length)
            ==> read.requires((opened,0u64,length)),
    ensures out.is_ok() ==> (exists|length:u64,delta:Delta| #![trigger
            extent.ensures((&opened,),length), read.ensures((opened,0u64,length),Ok((out->Ok_0,delta)))]
            extent.ensures((&opened,),length) && read.ensures((opened,0u64,length),Ok((out->Ok_0,delta)))),
        out matches Err(error) ==> (exists|length:u64| #[trigger] extent.ensures((&opened,),length)
            && read.ensures((opened,0u64,length),Err(error))),
{
    let (bytes,_delta) = read_full(opened,extent,read)?;
    proof {
        let length = choose|length:u64| #[trigger] extent.ensures((&opened,),length)
            && #[trigger] read.ensures((opened,0u64,length),Ok((bytes,_delta)));
        assert(extent.ensures((&opened,),length));
        let result: Result<Vec<u8>,E> = Ok(bytes);
        assert(result->Ok_0 == bytes);
        assert(read.ensures((opened,0u64,length),Ok((result->Ok_0,_delta))));
        assert(exists|n:u64,delta:Delta| #![trigger
            extent.ensures((&opened,),n), read.ensures((opened,0u64,n),Ok((result->Ok_0,delta)))]
            extent.ensures((&opened,),n) && read.ensures((opened,0u64,n),Ok((result->Ok_0,delta))));
    }
    Ok(bytes)
}

/// Return the buffer written by traversal, with no prior bytes in its input.
pub(super) fn read_buffer<T,E,Read>(read:Read) -> (out:Result<(Vec<u8>,T),E>)
    where Read:FnOnce(Vec<u8>)->Result<(Vec<u8>,T),E>,
    requires forall|bytes:Vec<u8>| bytes@.len() == 0 ==> #[trigger] read.requires((bytes,)),
    ensures exists|initial:Vec<u8>| initial@.len() == 0 && #[trigger] read.ensures((initial,),out),
{
    read(Vec::new())
}

/// Admit the exact requested interval against the opened file's logical extent.
pub(super) fn range_end(offset:u64,length:u64,logical_bytes:u64) -> (out:Option<u64>)
    ensures out == if offset + length <= logical_bytes { Some((offset + length) as u64) } else { None },
{
    let end = offset.checked_add(length)?;
    if end <= logical_bytes { Some(end) } else { None }
}

/// Release a traversal result only when the output matches the requested extent.
pub(super) fn complete_range<T, E>(
    expected: usize, written: usize, result: T, mismatch: impl FnOnce() -> E,
) -> (out: Result<T, E>)
    requires expected != written ==> mismatch.requires(()),
    ensures if expected == written { out == Ok(result) }
        else { out matches Err(error) && mismatch.ensures((), error) },
{
    if expected == written { Ok(result) } else { Err(mismatch()) }
}

}
