//! ASTWAL2 Commit body. All counts and the sequence are little-endian u64s.
pub(super) use super::root_wire::little_endian;
use super::{physical_wire, record_wire};
use vstd::prelude::*;

verus! {

pub(super) const LENGTH: usize = 72;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Counts {
    pub(super) sequence: u64,
    pub(super) logical: u64,
    pub(super) objects: u64,
    pub(super) roots: u64,
    pub(super) bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Marker {
    pub(super) counts: Counts,
    pub(super) digest: [u8;32],
}

/// Physical position and exact marker emitted by the transaction writer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WalCommitDescriptor {
    pub(super) begin: u64,
    pub(super) offset: u64,
    pub(super) length: u64,
    pub(super) marker: Marker,
}

impl WalCommitDescriptor {
    /// Retain the coordinates and marker of the frame the writer just appended.
    pub(super) fn appended(begin:u64,offset:u64,length:u64,marker:Marker) -> (out:Self)
        ensures out.begin==begin, out.offset==offset, out.length==length, out.marker==marker,
    { Self {begin,offset,length,marker} }

    /// Accept only the scanner frontier immediately after this committed frame.
    pub(super) fn matches_resume(&self,offset:u64,sequence:Option<u64>) -> (out:bool)
        ensures out == (offset as int == self.offset as int + self.length
            && sequence == Some(self.marker.counts.sequence)),
    {
        self.offset.checked_add(self.length)==Some(offset)
            && sequence==Some(self.marker.counts.sequence)
    }

    #[cfg(verus_keep_ghost)]
    pub(super) fn publication(&self) -> (out:(u64,Option<u64>,Marker))
        ensures out.0 == self.begin && out.2 == self.marker,
            out.1.is_some() == (self.offset as int + self.length <= u64::MAX),
            out.1 matches Some(end) ==> end == self.offset as int + self.length,
    { (self.begin,self.offset.checked_add(self.length),self.marker) }
}

pub(super) enum Mismatch { Sequence, Logical, Objects, Roots, Bytes, Digest }

impl Counts {
    pub(super) open spec fn first_mismatch(&self, observed:&Self) -> Option<Mismatch> {
        if self.sequence!=observed.sequence {Some(Mismatch::Sequence)}
        else if self.logical!=observed.logical {Some(Mismatch::Logical)}
        else if self.objects!=observed.objects {Some(Mismatch::Objects)}
        else if self.roots!=observed.roots {Some(Mismatch::Roots)}
        else if self.bytes!=observed.bytes {Some(Mismatch::Bytes)}
        else {None}
    }

    pub(super) fn validate(&self, observed: &Self) -> (result: Result<(),Mismatch>)
        ensures result.is_ok() == (*self == *observed), !(result matches Err(Mismatch::Digest)),
            result matches Err(e) ==> self.first_mismatch(observed)==Some(e),
    {
        if self.sequence != observed.sequence { return Err(Mismatch::Sequence); }
        if self.logical != observed.logical { return Err(Mismatch::Logical); }
        if self.objects != observed.objects { return Err(Mismatch::Objects); }
        if self.roots != observed.roots { return Err(Mismatch::Roots); }
        if self.bytes != observed.bytes { return Err(Mismatch::Bytes); }
        Ok(())
    }
}

impl Marker {
    pub(super) open spec fn wire(&self) -> Seq<u8> {
        vstd::bytes::spec_u64_to_le_bytes(self.counts.sequence)
        + vstd::bytes::spec_u64_to_le_bytes(self.counts.logical)
        + vstd::bytes::spec_u64_to_le_bytes(self.counts.objects)
        + vstd::bytes::spec_u64_to_le_bytes(self.counts.roots)
        + vstd::bytes::spec_u64_to_le_bytes(self.counts.bytes)
        + self.digest@
    }

    pub(super) fn encode(&self) -> (body: [u8;72])
        ensures body@ == self.wire(),
    {
        let mut body = [0;72];
        body[..8].copy_from_slice(&little_endian(self.counts.sequence));
        body[8..16].copy_from_slice(&little_endian(self.counts.logical));
        body[16..24].copy_from_slice(&little_endian(self.counts.objects));
        body[24..32].copy_from_slice(&little_endian(self.counts.roots));
        body[32..40].copy_from_slice(&little_endian(self.counts.bytes));
        body[40..].copy_from_slice(&self.digest);
        assert(body@ =~= self.wire());
        body
    }

    pub(super) open spec fn payload(&self) -> Seq<u8> {
        seq![4u8,0u8,0u8,0u8] + vstd::bytes::spec_u64_to_le_bytes(self.counts.sequence)
            + vstd::bytes::spec_u64_to_le_bytes(self.counts.logical) + self.wire()
    }

    /// Both the logical header and the marker body come from this transaction.
    pub(super) fn frame<H>(&self, mut frame:Vec<u8>, hash:H) -> (out:Option<Vec<u8>>)
        where H:FnOnce([u8;8],u64,&[u8])->[u8;32],
        requires forall|p:&[u8],n:u64| #[trigger] hash.requires((physical_wire::MAGIC,n,p)),
        ensures out.is_some() == (frame.len() == physical_wire::WIDTH),
            out matches Some(bytes) ==> exists|p:&[u8],sum:[u8;32]| p@ == self.payload() &&
                #[trigger] hash.ensures((physical_wire::MAGIC,p.len() as u64,p),sum) &&
                bytes@ == (physical_wire::Envelope {version:1,size:p.len() as u64,checksum:sum}).wire() + p@,
    {
        if frame.len() != physical_wire::WIDTH { return None; }
        let header = record_wire::Header { kind:record_wire::WalRecordKind::Commit.tag(), flags:0, reserved:[0;2],
            sequence:little_endian(self.counts.sequence), ordinal:little_endian(self.counts.logical) };
        header.append(&mut frame,&self.encode());
        assert(frame@.skip(52) =~= self.payload());
        if !physical_wire::seal(frame.as_mut_slice(),0,hash) { return None; }
        Some(frame)
    }

    pub(super) fn digest_matches(&self, observed: &[u8;32]) -> (matches: bool)
        ensures matches == (self.digest@ == observed@),
    {
        if self.digest.as_slice() != observed.as_slice() { return false; }
        assert(self.digest@ =~= observed@);
        true
    }
}

/// Scanner evidence carried by the Commit event. Construction requires the
/// observed counters and the full digest of the scanner's logical records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct CheckedMarker(Marker);

impl CheckedMarker {
    pub(super) closed spec fn marker(&self) -> Marker { self.0 }
    pub(super) fn counts(&self) -> (c: &Counts) ensures *c == self.marker().counts { &self.0.counts }

    #[cfg(verus_keep_ghost)]
    pub(super) fn matches_publication(&self, expected: &Marker) -> (matches:bool)
        ensures matches == (self.marker() == *expected),
    {
        if self.0.counts.validate(&expected.counts).is_err() { return false; }
        if !self.0.digest_matches(&expected.digest) { return false; }
        assert(self.0.digest == expected.digest);
        assert(self.0 == *expected);
        true
    }
}

impl Marker {
    pub(super) fn confirm<F>(self, observed: &Counts, finish_digest: F)
        -> (out: Result<CheckedMarker,Mismatch>) where F: FnOnce() -> [u8;32],
        requires finish_digest.requires(()),
        ensures
            out matches Ok(checked) ==> checked.marker() == self && self.counts == *observed
                && finish_digest.ensures((),self.digest),
            out matches Err(Mismatch::Digest) ==> self.counts == *observed && exists|d:[u8;32]|
                #[trigger] finish_digest.ensures((),d) && d@ != self.digest@,
            out.is_err() && !(out matches Err(Mismatch::Digest)) ==> self.counts != *observed,
            out matches Err(e) ==> (e is Digest || self.counts.first_mismatch(observed)==Some(e)),
    {
        self.counts.validate(observed)?;
        let digest = finish_digest();
        if !self.digest_matches(&digest) { return Err(Mismatch::Digest); }
        assert(digest == self.digest);
        Ok(CheckedMarker(self))
    }
}

pub(super) proof fn unique_marker(decoded: Marker, marker: Marker)
    requires decoded.wire() == marker.wire(),
    ensures decoded == marker,
{
    vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
    assert(decoded.counts == marker.counts) by {
        assert(decoded.wire().subrange(0,8) =~= vstd::bytes::spec_u64_to_le_bytes(decoded.counts.sequence));
        assert(decoded.wire().subrange(8,16) =~= vstd::bytes::spec_u64_to_le_bytes(decoded.counts.logical));
        assert(decoded.wire().subrange(16,24) =~= vstd::bytes::spec_u64_to_le_bytes(decoded.counts.objects));
        assert(decoded.wire().subrange(24,32) =~= vstd::bytes::spec_u64_to_le_bytes(decoded.counts.roots));
        assert(decoded.wire().subrange(32,40) =~= vstd::bytes::spec_u64_to_le_bytes(decoded.counts.bytes));
        assert(marker.wire().subrange(0,8) =~= vstd::bytes::spec_u64_to_le_bytes(marker.counts.sequence));
        assert(marker.wire().subrange(8,16) =~= vstd::bytes::spec_u64_to_le_bytes(marker.counts.logical));
        assert(marker.wire().subrange(16,24) =~= vstd::bytes::spec_u64_to_le_bytes(marker.counts.objects));
        assert(marker.wire().subrange(24,32) =~= vstd::bytes::spec_u64_to_le_bytes(marker.counts.roots));
        assert(marker.wire().subrange(32,40) =~= vstd::bytes::spec_u64_to_le_bytes(marker.counts.bytes));
    }
    assert(decoded.wire().skip(40) =~= decoded.digest@);
    assert(marker.wire().skip(40) =~= marker.digest@);
    assert(decoded.digest@ =~= marker.digest@);
    assert(decoded.digest == marker.digest);
    assert(decoded == marker);
}

/// The begin position and marker travel together from admission to batch release.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct AdmittedCommit {
    begin: u64,
    checked: CheckedMarker,
}

impl AdmittedCommit {
    pub(super) closed spec fn begin(self) -> u64 {self.begin}
    pub(super) closed spec fn marker(self) -> Marker {self.checked.marker()}
    /// Use the writer's descriptor format for this scanner-admitted frame.
    pub(super) fn descriptor(self,offset:u64,length:u64) -> (out:WalCommitDescriptor)
        ensures out.begin==self.begin(),out.offset==offset,out.length==length,
            out.marker==self.marker(),
    {
        WalCommitDescriptor::appended(self.begin,offset,length,self.checked.0)
    }

    pub(super) fn parts(self) -> (out:(u64,CheckedMarker))
        ensures out.0==self.begin() && out.1.marker()==self.marker(),
    {(self.begin,self.checked)}
}

pub(super) enum AdmissionError {
    ZeroRoots,
    Length,
    ZeroSequence,
    Mismatch(Mismatch, u64),
}

/// Issue the scanner's Commit evidence only for the exact observed transaction.
pub(super) fn admit<F:FnOnce()->[u8;32]>(begin:u64, body:&[u8], observed:&Counts, finish:F)
    -> (out:Result<AdmittedCommit, AdmissionError>)
    requires finish.requires(()),
    ensures
        forall|m:Marker| #[trigger] m.wire()==body@ && m.counts==*observed && observed.sequence!=0 &&
            observed.roots!=0 && (forall|d:[u8;32]| #[trigger] finish.ensures((),d) ==> d==m.digest)
            ==> (out matches Ok(checked) && checked.marker()==m),
        (out matches Err(AdmissionError::ZeroRoots)) == (observed.roots == 0),
        (out matches Err(AdmissionError::Length)) == (observed.roots != 0 && body.len() != LENGTH),
        out matches Ok(checked) ==> checked.begin()==begin && checked.marker().wire() == body@ && checked.marker().counts == *observed
            && observed.sequence != 0 && observed.roots != 0 && finish.ensures((),checked.marker().digest),
        out matches Err(AdmissionError::ZeroSequence) ==> forall|m:Marker| #[trigger] m.wire()==body@ ==> m.counts.sequence==0,
        out matches Err(AdmissionError::Mismatch(reason,seq)) ==> forall|m:Marker| #[trigger] m.wire()==body@
            ==> m.counts.sequence==seq && seq!=0 && match reason {
                Mismatch::Digest => m.counts==*observed && exists|d:[u8;32]| #[trigger] finish.ensures((),d) && d@!=m.digest@,
                _ => m.counts!=*observed && m.counts.first_mismatch(observed)==Some(reason),
            },
{
    proof { vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes(); }
    if observed.roots==0 { return Err(AdmissionError::ZeroRoots); }
    let marker=decode(body).ok_or(AdmissionError::Length)?;
    assert forall|m:Marker| #[trigger] m.wire()==body@ implies m==marker by { unique_marker(m,marker); }
    if marker.counts.sequence==0 { return Err(AdmissionError::ZeroSequence); }
    match marker.confirm(observed,finish) {
        Ok(checked)=>Ok(AdmittedCommit {begin,checked}),
        Err(reason)=>Err(AdmissionError::Mismatch(reason,marker.counts.sequence)),
    }
}

fn word(body: &[u8], at: usize) -> (number: u64)
    requires at as int + 8 <= body.len(),
    ensures number == vstd::bytes::spec_u64_from_le_bytes(body@.subrange(at as int,at as int + 8)),
{
    let mut bytes = [0;8];
    bytes.copy_from_slice(&body[at..at.saturating_add(8)]);
    u64::from_le_bytes(bytes)
}

pub(super) fn decode(body: &[u8]) -> (marker: Option<Marker>)
    ensures marker.is_some() == (body.len() == LENGTH),
        marker matches Some(m) ==> m.wire() == body@,
{
    if body.len() != LENGTH { return None; }
    let counts = Counts { sequence: word(body,0), logical: word(body,8), objects: word(body,16),
        roots: word(body,24), bytes: word(body,32) };
    let mut digest = [0;32];
    digest.copy_from_slice(&body[40..]);
    let marker = Marker { counts, digest };
    proof { vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes(); }
    assert(marker.wire() =~= body@);
    Some(marker)
}

}
