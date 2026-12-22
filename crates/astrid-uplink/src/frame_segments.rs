//! Boundaries of length-prefixed frames across partial socket reads and writes.

use vstd::prelude::*;

verus! {

/// Encode the exact frame returned by the message projector.
pub(super) fn encode_wire_frame<'a, Message, Frame, Bytes, Error, Project, Encode>(
    message: &'a Message, project: Project, encode: Encode,
) -> (encoded: Result<Bytes, Error>)
    where Project: FnOnce(&'a Message) -> Result<Frame, Error>, Encode: FnOnce(Frame) -> Result<Bytes, Error>,
    requires
        project.requires((message,)),
        forall|frame: Frame| #[trigger] project.ensures((message,), Ok(frame))
            ==> encode.requires((frame,)),
    ensures (encoded matches Err(error) && project.ensures((message,), Err(error)))
        || (exists|frame: Frame| #[trigger] project.ensures((message,), Ok(frame))
            && #[trigger] encode.ensures((frame,), encoded)),
{
    let frame = project(message)?;
    let encoded = encode(frame);
    proof {
        assert(exists|projected: Frame| #[trigger] project.ensures((message,), Ok(projected))
            && #[trigger] encode.ensures((projected,), encoded)) by {
            assert(project.ensures((message,), Ok(frame)) && encode.ensures((frame,), encoded));
        }
    }
    encoded
}

/// Preserve an already-serialized payload, using the fallback for typed payloads.
pub(super) fn select_wire_payload<Raw, Payload, Error, Preserve, Fallback>(
    raw: Option<Raw>, preserve: Preserve, fallback: Fallback,
) -> (out: Result<Payload, Error>)
    where Preserve: FnOnce(Raw) -> Payload, Fallback: FnOnce() -> Result<Payload, Error>,
    requires
        raw matches Some(value) ==> preserve.requires((value,)),
        raw.is_none() ==> fallback.requires(()),
    ensures match raw {
        Some(value) => out matches Ok(payload) && preserve.ensures((value,), payload),
        None => fallback.ensures((), out),
    },
{
    match raw {
        Some(value) => Ok(preserve(value)),
        None => fallback(),
    }
}

/// Fields carried from an admitted IPC message to the native wire object.
pub(super) struct WireFields<Topic, Payload, Source, Principal, Owner> {
    pub topic: Topic,
    pub payload: Payload,
    pub source: Source,
    pub principal: Option<Principal>,
    pub owner: Option<Owner>,
}

pub(super) fn wire_fields<Topic, Payload, Source, Principal, Owner>(
    topic: Topic, payload: Payload, source: Source, principal: Option<Principal>, owner: Option<Owner>,
) -> (fields: WireFields<Topic, Payload, Source, Principal, Owner>)
    ensures fields.topic == topic, fields.payload == payload, fields.source == source,
        fields.principal == principal, fields.owner == owner,
{
    WireFields { topic, payload, source, principal, owner }
}

/// Give the wire-object builder the exact projected values, including optional fields.
pub(super) fn build_wire_object<Topic, Payload, Source, Principal, Owner, Object, Build>(
    fields: WireFields<Topic, Payload, Source, Principal, Owner>, build: Build,
) -> (object: Object)
    where Build: FnOnce(Topic, Payload, Source, Option<Principal>, Option<Owner>) -> Object,
    requires build.requires((fields.topic, fields.payload, fields.source, fields.principal, fields.owner)),
    ensures build.ensures((fields.topic, fields.payload, fields.source, fields.principal, fields.owner), object),
{
    build(fields.topic, fields.payload, fields.source, fields.principal, fields.owner)
}

/// Construct the wire header for this body, rejecting unrepresentable lengths.
#[expect(clippy::cast_possible_truncation, reason = "Verus checks exact representability of the four wire bytes")]
pub(super) fn body_prefix(body: &[u8]) -> (prefix: Option<[u8; 4]>)
    ensures
        prefix.is_some() == (body.len() <= u32::MAX),
        prefix matches Some(bytes) ==> (
            bytes[0] as int * 16_777_216 + bytes[1] as int * 65_536
            + bytes[2] as int * 256 + bytes[3] as int == body.len()
        ),
{
    if body.len() > u32::MAX as usize { return None; }
    let n = body.len() as u32;
    let upper = n / 256;
    let high = upper / 256;
    Some([(high / 256) as u8, (high % 256) as u8, (upper % 256) as u8, (n % 256) as u8])
}

/// Decode the four-byte length used by both native IPC readers.
#[expect(clippy::arithmetic_side_effects, reason = "Verus checks exact u32 representability")]
pub(super) fn frame_length(prefix: &[u8]) -> (length: u32)
    requires prefix.len() >= 4,
    ensures length == declared(prefix@),
{
    u32::from(prefix[0]) * 16_777_216 + u32::from(prefix[1]) * 65_536
        + u32::from(prefix[2]) * 256 + u32::from(prefix[3])
}

/// Maximum body admitted by the native raw-frame reader.
pub(super) const RAW_NATIVE_BODY_LIMIT: usize = 50 * 1024 * 1024;

/// Restrict a modeled raw-frame reader to its requested budget and the native ceiling.
pub(super) fn raw_native_body_limit(requested: usize) -> (limit: usize)
    ensures limit == if requested <= RAW_NATIVE_BODY_LIMIT { requested } else { RAW_NATIVE_BODY_LIMIT },
{
    if requested <= RAW_NATIVE_BODY_LIMIT { requested } else { RAW_NATIVE_BODY_LIMIT }
}

/// Admit a frame body length before allocating or reading it.
pub(super) fn bounded_body_length(prefix: &[u8], limit: usize) -> (length: Result<usize, u32>)
    requires prefix.len() >= 4,
    ensures length == if declared(prefix@) <= limit {
        Ok(declared(prefix@) as usize)
    } else {
        Err(declared(prefix@) as u32)
    },
{
    let count = frame_length(prefix);
    if count as usize > limit { Err(count) } else { Ok(count as usize) }
}

/// Advance a body read only by a nonempty count within the offered suffix.
pub(super) fn advance_body_read(delivered: usize, length: usize, count: usize) -> (next: Option<usize>)
    ensures
        next.is_some() == (delivered <= length && 0 < count <= length - delivered),
        next matches Some(next_count) ==> next_count == delivered + count && next_count <= length,
{
    if delivered > length || count == 0 || count > length.saturating_sub(delivered) {
        return None;
    }
    delivered.checked_add(count)
}

/// Release the original body only at its declared read boundary.
pub(super) fn complete_body(body: &[u8], delivered: usize, declared_length: usize)
    -> (complete: Option<&[u8]>)
    ensures complete == if delivered == declared_length && body.len() == declared_length {
        Some(body)
    } else {
        None
    },
{
    if delivered == declared_length && body.len() == declared_length { Some(body) } else { None }
}

/// A complete body borrows the original buffer and carries its consumption boundary.
pub(super) enum Incoming<'a> {
    Incomplete,
    Oversized(u32),
    Complete { body: &'a [u8], consumed: usize },
}

pub(super) open spec fn declared(bytes: Seq<u8>) -> int
    recommends bytes.len() >= 4,
{
    bytes[0] as int * 16_777_216 + bytes[1] as int * 65_536
        + bytes[2] as int * 256 + bytes[3] as int
}

/// The four-byte native header is a canonical big-endian length.
pub(super) proof fn equal_length_prefix(a: Seq<u8>, b: Seq<u8>)
    requires a.len() >= 4, b.len() >= 4, declared(a) == declared(b),
    ensures a.take(4) == b.take(4),
{
    let a_tail = a[1] as int * 65_536 + a[2] as int * 256 + a[3] as int;
    let b_tail = b[1] as int * 65_536 + b[2] as int * 256 + b[3] as int;
    assert(0 <= a_tail < 16_777_216 && 0 <= b_tail < 16_777_216);
    assert(a[0] == b[0]);
    let a_tail = a[2] as int * 256 + a[3] as int;
    let b_tail = b[2] as int * 256 + b[3] as int;
    assert(0 <= a_tail < 65_536 && 0 <= b_tail < 65_536);
    assert(a[1] == b[1]);
    assert(a[2] == b[2]);
    assert(a[3] == b[3]);
    assert(a.take(4) =~= b.take(4));
}

#[expect(clippy::arithmetic_side_effects, reason = "Verus proves the header fits u32 and the consumed count fits the buffered slice")]
pub(super) fn incoming(bytes: &[u8], limit: usize) -> (result: Incoming<'_>)
    ensures
        match result {
            Incoming::Incomplete => bytes.len() < 4 || (
                declared(bytes@) <= limit && bytes.len() < 4 + declared(bytes@)),
            Incoming::Oversized(n) => bytes.len() >= 4 && n == declared(bytes@) && n > limit,
            Incoming::Complete { body, consumed } => bytes.len() >= 4
                && declared(bytes@) <= limit && consumed == 4 + declared(bytes@)
                && consumed <= bytes.len() && body@ == bytes@.subrange(4, consumed as int),
        },
{
    if bytes.len() < 4 { return Incoming::Incomplete; }
    let len = match bounded_body_length(bytes, limit) {
        Ok(len) => len,
        Err(len) => return Incoming::Oversized(len),
    };
    let (_, payload) = bytes.split_at(4);
    if payload.len() < len { return Incoming::Incomplete; }
    let (body, _) = payload.split_at(len);
    Incoming::Complete { body, consumed: 4 + len }
}

pub(super) enum WriteProgress {
    Advanced,
    WriteZero,
    BeyondOffer,
}

/// Retain the exact encoded body with its corresponding length prefix.
pub(super) fn prepare_wire_body(body: &[u8]) -> (prepared: Option<([u8; 4], &[u8])>)
    ensures
        prepared.is_some() == (body.len() <= u32::MAX),
        prepared matches Some((prefix, original)) ==> original == body
            && (prefix[0] as int * 16_777_216 + prefix[1] as int * 65_536
                + prefix[2] as int * 256 + prefix[3] as int == body.len()),
{
    Some((body_prefix(body)?, body))
}

pub(super) struct FrameSegments<'a> {
    prefix: &'a [u8],
    body: &'a [u8],
}

impl<'a> FrameSegments<'a> {
    pub(super) closed spec fn remaining(&self) -> Seq<u8> {
        self.prefix@ + self.body@
    }

    pub(super) fn new(prefix: &'a [u8; 4], body: &'a [u8]) -> (frame: Self)
        ensures
            frame.remaining() == prefix@ + body@,
            frame.prefix_remaining() == 4,
            frame.offered() == 4,
    {
        Self { prefix: prefix.as_slice(), body }
    }

    pub(super) closed spec fn prefix_remaining(&self) -> nat {
        self.prefix@.len()
    }

    pub(super) closed spec fn offered(&self) -> nat {
        if self.prefix.len() == 0 { self.body@.len() } else { self.prefix@.len() }
    }

    pub(super) proof fn offer_stays_in_current_segment(&self)
        ensures
            self.offered() == if self.prefix_remaining() == 0 {
                self.remaining().len()
            } else { self.prefix_remaining() },
    {
    }

    pub(super) fn next(&self) -> (bytes: &'a [u8])
        ensures
            bytes@ == self.remaining().take(bytes.len() as int),
            bytes.len() == self.offered(),
            bytes.len() <= self.remaining().len(),
            (bytes.len() == 0) == (self.remaining().len() == 0),
    {
        if self.prefix.is_empty() { self.body } else { self.prefix }
    }

    /// Construct the final flush only after the offered frame is complete.
    pub(super) fn flush_when_complete<T, Flush>(&self, flush: Flush) -> (out: Option<T>)
        where Flush: FnOnce() -> T,
        requires self.remaining().len() == 0 ==> flush.requires(()),
        ensures
            out.is_some() == (self.remaining().len() == 0),
            out matches Some(value) ==> flush.ensures((), value),
    {
        if self.next_write().is_none() { Some(flush()) } else { None }
    }

    /// Borrow the next nonempty segment, or signal that it is time to flush.
    pub(super) fn next_write(&self) -> (offer: Option<&'a [u8]>)
        ensures
            offer.is_none() == (self.remaining().len() == 0),
            offer matches Some(bytes) ==> bytes.len() > 0 && bytes.len() == self.offered()
                && bytes.len() <= self.remaining().len()
                && bytes@ == self.remaining().take(bytes.len() as int),
    {
        let bytes = self.next();
        if bytes.is_empty() { None } else { Some(bytes) }
    }

    /// Classify one completed write before polling the transport again.
    pub(super) fn record_write(&mut self, count: usize) -> (progress: WriteProgress)
        ensures
            matches!(progress, WriteProgress::Advanced) == (0 < count <= old(self).offered()),
            matches!(progress, WriteProgress::WriteZero) == (count == 0),
            matches!(progress, WriteProgress::BeyondOffer) == (count > old(self).offered()),
            final(self).prefix_remaining() == if matches!(progress, WriteProgress::Advanced)
                && count <= old(self).prefix_remaining() {
                old(self).prefix_remaining() - count
            } else {
                old(self).prefix_remaining() as int
            },
            final(self).offered() == if final(self).prefix_remaining() == 0 {
                final(self).remaining().len()
            } else {
                final(self).prefix_remaining()
            },
            final(self).remaining() == if matches!(progress, WriteProgress::Advanced) {
                old(self).remaining().skip(count as int)
            } else {
                old(self).remaining()
            },
    {
        if count == 0 {
            WriteProgress::WriteZero
        } else if self.accept(count) {
            WriteProgress::Advanced
        } else {
            WriteProgress::BeyondOffer
        }
    }

    /// Apply the count returned by a write of the current offered slice.
    pub(super) fn complete_write(&mut self, _offered: &'a [u8], count: usize)
        -> (progress: WriteProgress)
        requires
            _offered.len() == old(self).offered(),
            _offered@ == old(self).remaining().take(_offered.len() as int),
        ensures
            progress is Advanced <==> 0 < count <= _offered.len(),
            progress is WriteZero <==> count == 0,
            progress is BeyondOffer <==> count > _offered.len(),
            final(self).prefix_remaining() == if progress is Advanced
                && count <= old(self).prefix_remaining() {
                old(self).prefix_remaining() - count
            } else { old(self).prefix_remaining() as int },
            progress is Advanced ==> old(self).remaining()
                == _offered@.take(count as int) + final(self).remaining(),
            !(progress is Advanced) ==> final(self).remaining() == old(self).remaining(),
    {
        let progress = self.record_write(count);
        proof {
            if progress is Advanced {
                let before = old(self).remaining();
                assert(_offered@.take(count as int) =~= before.take(count as int));
                assert(before.take(count as int) + before.skip(count as int) =~= before);
            }
        }
        progress
    }

    /// Only a successful backend write can advance the offered frame.
    pub(super) fn complete_write_result<E>(
        &mut self, offered: &'a [u8], outcome: Result<usize, E>,
    ) -> (progress: Result<WriteProgress, E>)
        requires
            offered.len() == old(self).offered(),
            offered@ == old(self).remaining().take(offered.len() as int),
        ensures
            forall|error: E| outcome == Err(error) ==> progress == Err(error)
                && final(self).remaining() == old(self).remaining()
                && final(self).prefix_remaining() == old(self).prefix_remaining(),
            outcome matches Ok(count) ==> progress.is_ok()
                && (progress == Ok(WriteProgress::Advanced)) == (0 < count <= offered.len())
                && (progress == Ok(WriteProgress::WriteZero)) == (count == 0)
                && (progress == Ok(WriteProgress::BeyondOffer)) == (count > offered.len())
                && final(self).prefix_remaining() == if 0 < count <= old(self).prefix_remaining()
                    && count <= offered.len() {
                    old(self).prefix_remaining() - count
                } else { old(self).prefix_remaining() as int }
                && final(self).remaining() == if 0 < count <= offered.len() {
                    old(self).remaining().skip(count as int)
                } else { old(self).remaining() }
                && (progress == Ok(WriteProgress::Advanced) ==> old(self).remaining()
                    == offered@.take(count as int) + final(self).remaining()),
    {
        Ok(self.complete_write(offered, outcome?))
    }

    /// Advance only by a positive count reported for the slice actually offered.
    pub(super) fn accept(&mut self, count: usize) -> (ok: bool)
        ensures
            ok == (0 < count <= old(self).offered()),
            final(self).prefix_remaining() == if ok && count <= old(self).prefix_remaining() {
                old(self).prefix_remaining() - count
            } else {
                old(self).prefix_remaining() as int
            },
            final(self).offered() == if final(self).prefix_remaining() == 0 {
                final(self).remaining().len()
            } else {
                final(self).prefix_remaining()
            },
            final(self).remaining() == if ok { old(self).remaining().skip(count as int) }
                else { old(self).remaining() },
    {
        let segment = if self.prefix.is_empty() { &mut self.body } else { &mut self.prefix };
        if count == 0 || count > segment.len() {
            return false;
        }
        let (_, suffix) = segment.split_at(count);
        *segment = suffix;
        true
    }
}

}
