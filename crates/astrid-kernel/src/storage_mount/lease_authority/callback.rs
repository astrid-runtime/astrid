//! Admission of a decoded operation on a private storage mount callback.
use super::worker::Worker;
use astrid_core::storage_filesystem::StorageFilesystemOperationV1 as Operation;
use vstd::prelude::*;
// Reply types are also supplied by the standalone verification crate.
#[cfg(verus_keep_ghost)]
use crate::{StorageFilesystemReply, StorageFilesystemResponseV1, StorageFilesystemResponseV2};
#[cfg(not(verus_keep_ghost))]
use astrid_core::storage_filesystem::{
    StorageFilesystemReply, StorageFilesystemResponseV1, StorageFilesystemResponseV2,
};

#[path = "callback/deadline_sample.rs"]
mod deadline_sample;
#[path = "callback/selected_reply.rs"]
mod selected_reply;
pub(crate) use selected_reply::complete_selected_reply_poll;
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) use selected_reply::{SelectedConnectionFrame, SelectedConnectionReply};
#[cfg(verus_keep_ghost)]
#[path = "callback/destination_copy.rs"]
mod destination_copy;
verus! {

/// Select the exact available prefix of the admitted byte range.
pub(crate) fn read_length(file_length: u64, offset: u64, requested: u64) -> (length: u64)
    ensures
        length == selected_read_length(file_length, offset, requested),
        length <= requested,
        offset >= file_length ==> length == 0,
        offset < file_length ==> length as int + offset as int <= file_length,
        offset < file_length && requested as int + offset as int <= file_length
            ==> length == requested,
        offset < file_length && requested as int + offset as int > file_length
            ==> length as int + offset as int == file_length,
{
    let available = file_length.saturating_sub(offset);
    if requested <= available { requested } else { available }
}

/// Feed both backend operations the same exact selected path.
pub(crate) fn read_selected<P, E, Bytes, Stat, Read>(
    path: &P, offset: u64, requested: u64, stat: Stat, read: Read,
) -> (result: Result<Bytes, E>)
    where Stat: FnOnce(&P) -> Result<u64, E>, Read: FnOnce(&P, u64, u64) -> Result<Bytes, E>,
    requires
        stat.requires((path,)),
        forall|size: u64| stat.ensures((path,), Ok(size))
            ==> read.requires((path, offset, selected_read_length(size, offset, requested))),
    ensures
        (exists|size: u64| #[trigger] stat.ensures((path,), Ok(size))
            && read.ensures((path, offset, selected_read_length(size, offset, requested)), result))
        || (result matches Err(error) && stat.ensures((path,), Err(error))),
{
    let size = stat(path)?;
    let length = read_length(size, offset, requested);
    read(path, offset, length)
}

pub(crate) open spec fn selected_read_length(size: u64, offset: u64, requested: u64) -> u64 {
    let available = if offset >= size { 0 } else { (size - offset) as u64 };
    if requested <= available { requested } else { available }
}

/// Bind a nonempty write to its end offset and the resulting file extent.
pub(crate) fn write_extent(
    old: u64, offset: u64, count: u64,
) -> (extent: Option<(u64, u64)>)
    ensures
        extent.is_some() == (offset as int + count as int <= i64::MAX as int
            && old <= i64::MAX as u64),
        extent matches Some((end, length)) ==> end as int == offset as int + count as int
            && length == if end > old { end } else { old },
{
    let end = offset.checked_add(count)?;
    let length = if end > old { end } else { old };
    if length > i64::MAX as u64 { None } else { Some((end, length)) }
}

/// A replacement stream emits one contiguous span from one source per read.
pub(crate) enum ReplacementSpan {
    Done,
    Patch(usize, usize),
    Original(usize),
    Zero(usize),
}

#[expect(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "Verus checks the addition, subtraction, and pointer-width bounds"
)]
pub(crate) fn replacement_span(
    old: u64, new: u64, offset: u64, patch_length: usize, at: u64, capacity: usize,
) -> (span: ReplacementSpan)
    requires offset as int + patch_length as int <= u64::MAX as int,
    ensures match span {
        ReplacementSpan::Done => at >= new || capacity == 0,
        ReplacementSpan::Patch(start, count) =>
            0 < count <= capacity && at as int + count as int <= new
            && at as int == offset as int + start as int
            && start as int + count as int <= patch_length,
        ReplacementSpan::Original(count) =>
            0 < count <= capacity && at as int + count as int <= new
            && at as int + count as int <= old
            && (at as int + count as int <= offset || at as int >= offset as int + patch_length as int),
        ReplacementSpan::Zero(count) =>
            0 < count <= capacity && at as int + count as int <= new && at >= old
            && (at as int + count as int <= offset || at as int >= offset as int + patch_length as int)
            && (at < offset ==> at as int + count as int <= offset),
    },
{
    if at >= new || capacity == 0 { return ReplacementSpan::Done; }
    // Supported targets use at most 64-bit usize.
    let capacity = capacity as u64;
    let end = offset + patch_length as u64;
    let limit = if new - at < capacity { new - at } else { capacity };
    if offset <= at && at < end {
        let count = if end - at < limit { end - at } else { limit };
        ReplacementSpan::Patch((at - offset) as usize, count as usize)
    } else {
        let boundary = if at < offset && offset < new { offset } else { new };
        let limit = if boundary - at < limit { boundary - at } else { limit };
        if at < old {
            let count = if old - at < limit { old - at } else { limit };
            ReplacementSpan::Original(count as usize)
        } else {
            ReplacementSpan::Zero(limit as usize)
        }
    }
}

/// Advance a replacement reader only by bytes actually produced in the current span.
pub(crate) fn advance_replacement_cursor(
    position: u64, produced: usize, extent: u64,
) -> (next: Option<u64>)
    ensures next.is_some() == (position as int + produced as int <= extent),
        next matches Some(end) ==> end as int == position as int + produced as int,
{
    let end = position.checked_add(produced as u64)?;
    if end <= extent { Some(end) } else { None }
}

/// Admit only the materialized gap before the patch or resized end.
pub(crate) fn replacement_gap_fits(
    old: u64, new: u64, offset: u64, budget: u64,
) -> (fits: bool)
    ensures fits == ((if offset <= new { offset } else { new }) as int <= old as int + budget as int),
{
    let boundary = if offset <= new { offset } else { new };
    if boundary <= old { true } else {
        #[expect(clippy::arithmetic_side_effects, reason = "Verus checks the guarded subtraction")]
        let gap = boundary - old;
        gap <= budget
    }
}

/// Bind the replacement publication to the selected path and exact stream inputs.
pub(crate) fn publish_replacement<P,R,E,Gap,Publish>(
    path:&P,span:(u64,u64,u64),data:&[u8],budget:u64,gap:Gap,publish:Publish,
) -> (out:Result<R,E>)
    where Gap:FnOnce()->E, Publish:FnOnce(&P,u64,u64,u64,&[u8])->Result<R,E>,
    requires gap.requires(()),
        (if span.2 <= span.1 { span.2 } else { span.1 }) as int <= span.0 as int + budget as int
        ==> publish.requires((path,span.0,span.1,span.2,data)),
    ensures if (if span.2 <= span.1 { span.2 } else { span.1 }) as int <= span.0 as int + budget as int {
        publish.ensures((path,span.0,span.1,span.2,data),out)
    } else { out matches Err(error) && gap.ensures((),error) },
{
    let (old,new,offset) = span;
    if !replacement_gap_fits(old,new,offset,budget) { return Err(gap()); }
    publish(path,old,new,offset,data)
}

/// Render a write acknowledgement only from a successful publication.
pub(crate) fn acknowledge_write<R,E,A,Reply>(
    publication:Result<R,E>,length:u64,acknowledge:A,
) -> (out:Result<Reply,E>)
    where A:FnOnce(R,u64)->Reply,
    requires publication matches Ok(root) ==> acknowledge.requires((root,length)),
    ensures match publication {
        Ok(root) => out matches Ok(reply) && acknowledge.ensures((root,length),reply),
        Err(error) => out == Err(error),
    },
{
    let root = publication?;
    Ok(acknowledge(root,length))
}

/// A cache miss may fall back, while an append failure propagates unchanged.
pub(crate) fn acknowledge_append<R,E,A,Reply>(
    publication:Result<Option<R>,E>,length:u64,acknowledge:A,
) -> (out:Result<Option<Reply>,E>)
    where A:FnOnce(R,u64)->Reply,
    requires publication matches Ok(Some(root)) ==> acknowledge.requires((root,length)),
    ensures match publication {
        Ok(Some(root)) => out matches Ok(Some(reply)) && acknowledge.ensures((root,length),reply),
        Ok(None) => out == Ok(None),
        Err(error) => out == Err(error),
    },
{
    let Some(root) = publication? else { return Ok(None); };
    Ok(Some(acknowledge_write(Ok(root),length,acknowledge)?))
}

/// Borrow the exact patch bytes selected for the next stream span.
#[expect(clippy::arithmetic_side_effects, reason = "Verus checks the slice end fits in usize")]
pub(crate) fn patch_bytes(data: &[u8], start: usize, count: usize) -> (bytes: &[u8])
    requires start as int + count as int <= data@.len(),
    ensures bytes@ == data@.subrange(start as int, start as int + count as int),
{
    proof {
        assert(data.len() as int == data@.len());
        assert(data.len() <= usize::MAX);
    }
    assert(start as int + count as int <= usize::MAX);
    let end = start + count;
    let selected = vstd::slice::slice_subrange(data, start, end);
    assert(selected@ =~= data@.subrange(start as int, end as int));
    selected
}

/// Read the requested original span from the supplied source.
pub(crate) fn read_original_span<F, E, Read>(
    source: &F, position: u64, count: usize, read: Read,
) -> (result: Result<Option<Vec<u8>>, E>)
    where Read: FnOnce(&F, u64, u64) -> Result<Vec<u8>, E>,
    requires read.requires((source, position, count as u64)),
    ensures match result {
        Ok(Some(bytes)) => bytes@.len() == count
            && read.ensures((source, position, count as u64), Ok(bytes)),
        Ok(None) => exists|bytes: Vec<u8>|
            #[trigger] read.ensures((source, position, count as u64), Ok(bytes))
            && bytes@.len() != count,
        Err(error) => read.ensures((source, position, count as u64), Err(error)),
    },
{
    let bytes = read(source, position, count as u64)?;
    if bytes.len() == count { Ok(Some(bytes)) } else { Ok(None) }
}

/// Bytes selected by one read of the replacement stream.
pub(crate) enum ReplacementChunk<'a> {
    End,
    Patch(&'a [u8]),
    Original(Vec<u8>),
    Zero(usize),
}

/// Select one concrete chunk and the next cursor for both the native reader and verifier.
pub(crate) fn replacement_chunk<'a,P,E,Read>(
    source:&P, span:(u64,u64,u64), data:&'a [u8], position:u64, capacity:usize, read:Read,
) -> (out:Result<Option<(u64,ReplacementChunk<'a>)>,E>)
    where Read:FnOnce(&P,u64,u64)->Result<Vec<u8>,E>,
    requires span.2 as int + data@.len() <= u64::MAX as int,
        forall|count:u64| #[trigger] read.requires((source,position,count)),
    ensures
        out matches Err(e) ==> exists|n:u64| #[trigger] read.ensures((source,position,n),Err(e)) && position as int + n as int <= span.0,
        out == Ok(None) ==> exists|n:u64,v:Vec<u8>| #[trigger] read.ensures((source,position,n),Ok(v)) && position as int + n as int <= span.0 && v@.len() != n,
        out matches Ok(Some((end,chunk))) ==> match chunk {
            ReplacementChunk::End => end == position && (position >= span.1 || capacity == 0),
            ReplacementChunk::Patch(bytes) => 0 < bytes@.len() <= capacity
                && end as int == position as int + bytes@.len() && end <= span.1
                && span.2 <= position && end as int <= span.2 as int + data@.len()
                && bytes@ == data@.subrange(position as int - span.2,end as int - span.2),
            ReplacementChunk::Original(bytes) => 0 < bytes@.len() <= capacity
                && end as int == position as int + bytes@.len() && end <= span.1 && end <= span.0
                && (end <= span.2 || position as int >= span.2 as int + data@.len())
                && read.ensures((source,position,bytes@.len() as u64),Ok(bytes)),
            ReplacementChunk::Zero(count) => 0 < count <= capacity
                && end as int == position as int + count && end <= span.1 && position >= span.0
                && (end <= span.2 || position as int >= span.2 as int + data@.len()),
        },
{
    let (old,new,offset) = span;
    let (count, chunk) = match replacement_span(old,new,offset,data.len(),position,capacity) {
        ReplacementSpan::Done => return Ok(Some((position,ReplacementChunk::End))),
        ReplacementSpan::Patch(start,count) => (count, ReplacementChunk::Patch(patch_bytes(data,start,count))),
        ReplacementSpan::Original(count) => {
            let Some(bytes) = read_original_span(source,position,count,read)? else { return Ok(None); };
            (count, ReplacementChunk::Original(bytes))
        },
        ReplacementSpan::Zero(count) => (count, ReplacementChunk::Zero(count)),
    };
    let Some(end) = advance_replacement_cursor(position,count,new) else { assert(false); return Ok(None); };
    Ok(Some((end,chunk)))
}

/// Render the selected result through its matching wire adapter.
pub(crate) fn render_result<S, E, Reply, Success, Failure>(
    result: Result<S, E>, success: Success, failure: Failure,
) -> (reply: Reply)
    where Success: FnOnce(S) -> Reply, Failure: FnOnce(E) -> Reply,
    requires
        result matches Ok(value) ==> success.requires((value,)),
        result matches Err(error) ==> failure.requires((error,)),
    ensures
        result matches Ok(value) ==> success.ensures((value,), reply),
        result matches Err(error) ==> failure.ensures((error,), reply),
{
    match result {
        Ok(value) => success(value),
        Err(error) => failure(error),
    }
}

/// Keep a response attached to the exact lease that dispatched it.
pub(crate) struct BoundReply<L, R> {
    lease: L,
    reply: R,
}

impl<L, R> BoundReply<L, R> {
    pub(crate) closed spec fn binding(self) -> (L, R) { (self.lease, self.reply) }

    pub(crate) fn new(lease: L, reply: R) -> (bound: Self)
        ensures bound.binding() == (lease, reply),
    {
        Self { lease, reply }
    }

    pub(crate) fn into_parts(self) -> (parts: (L, R))
        ensures parts == self.binding(),
    {
        (self.lease, self.reply)
    }
}

/// Advance only over the bytes reported written by a successful poll.
pub(crate) fn reply_remainder(bytes: &[u8], written: usize) -> (out: Option<&[u8]>)
    ensures
        out.is_some() == (0 < written <= bytes.len()),
        out matches Some(rest) ==> rest@ == bytes@.skip(written as int)
            && rest.len() < bytes.len(),
{
    if written == 0 || written > bytes.len() { None } else { Some(bytes.split_at(written).1) }
}

/// Pair the reply with the accepted transport only for its issuing lease.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) fn select_connection_reply<L, R, S, Matches>(
    connection: &L, stream: S, bound: BoundReply<L, R>, matches: Matches,
) -> (reply: Option<SelectedConnectionReply<S, L, R>>)
    where Matches: FnOnce(&L, &L) -> bool,
    requires matches.requires((connection, &bound.binding().0)),
    ensures
        matches.ensures((connection, &bound.binding().0), reply.is_some()),
        reply matches Some(selected) ==> selected.selection() == (stream, bound),
{
    if matches(connection, &bound.lease) { Some(SelectedConnectionReply::new(stream, bound)) } else { None }
}

/// Keep the frame prefix ahead of the body across short writes.
pub(crate) struct ReplyCursor<'a> {
    prefix: &'a [u8],
    body: &'a [u8],
}

/// Invalid progress from the transport while a reply is still pending.
#[cfg(any(unix, windows, verus_keep_ghost))]
pub(crate) enum ReplyWriteError { Zero, Overrun }

impl<'a> ReplyCursor<'a> {
    pub(crate) closed spec fn remaining(self) -> Seq<u8> {
        self.prefix@ + self.body@
    }

    pub(crate) closed spec fn offered_len(self) -> nat {
        if self.prefix@.len() > 0 { self.prefix@.len() } else { self.body@.len() }
    }

    pub(crate) fn new(prefix: &'a [u8; 4], body: &'a [u8]) -> (cursor: Self)
        ensures cursor.remaining() == prefix@ + body@, cursor.offered_len() == 4,
    {
        Self { prefix: prefix.as_slice(), body }
    }

    pub(crate) fn next(&self) -> (part: Option<&'a [u8]>)
        ensures part.is_none() == (self.remaining().len() == 0),
            part matches Some(bytes) ==> bytes.len() > 0
                && bytes.len() == self.offered_len()
                && bytes.len() <= self.remaining().len()
                && bytes@ == self.remaining().take(bytes.len() as int),
    {
        if !self.prefix.is_empty() { Some(self.prefix) }
        else if !self.body.is_empty() { Some(self.body) }
        else { None }
    }

    /// Advance by exactly the progress reported for the offered slice.
    #[cfg(any(unix, windows, verus_keep_ghost))]
    pub(crate) fn accept_write(self, written: usize) -> (result: Result<Self, ReplyWriteError>)
        ensures (result matches Err(ReplyWriteError::Zero)) == (written == 0),
            (result matches Err(ReplyWriteError::Overrun)) == (written as int > self.offered_len()),
            result matches Ok(cursor) ==> 0 < written as int <= self.offered_len()
                && cursor.remaining() == self.remaining().skip(written as int)
                && cursor.offered_len() == if written as int == self.offered_len() {
                    cursor.remaining().len()
                } else { (self.offered_len() - written) as nat },
    {
        if written == 0 { return Err(ReplyWriteError::Zero); }
        self.advance(written).ok_or(ReplyWriteError::Overrun)
    }

    pub(crate) fn advance(self, written: usize) -> (out: Option<Self>)
        ensures out matches Some(cursor) ==> 0 < written <= self.remaining().len()
            && cursor.remaining() == self.remaining().skip(written as int)
            && cursor.offered_len() == if written as int == self.offered_len() {
                cursor.remaining().len()
            } else { (self.offered_len() - written) as nat },
            out.is_some() == (0 < written as int <= self.offered_len()),
    {
        if self.prefix.is_empty() {
            let body = reply_remainder(self.body, written)?;
            assert(self.prefix@ + body@ =~= self.remaining().skip(written as int));
            Some(Self { prefix: self.prefix, body })
        } else {
            let prefix = reply_remainder(self.prefix, written)?;
            assert(prefix@ + self.body@ =~= self.remaining().skip(written as int));
            Some(Self { prefix, body: self.body })
        }
    }
}

pub(crate) open spec fn frame_prefix(value: u32) -> Seq<u8> {
    seq![(value >> 24) as u8, ((value >> 16) & 0xff) as u8,
        ((value >> 8) & 0xff) as u8, (value & 0xff) as u8]
}

/// Encode the length of the exact body selected by the reply writer.
pub(crate) fn encode_frame_prefix(value: u32) -> (bytes: [u8; 4])
    ensures bytes@ == frame_prefix(value),
{
    [
        (value >> 24) as u8,
        ((value >> 16) & 0xff) as u8,
        ((value >> 8) & 0xff) as u8,
        (value & 0xff) as u8,
    ]
}

pub(crate) enum ReplyFrameError { Limit, Unrepresentable }

/// Prepare a prefix only for a body that fits both framing limits.
pub(crate) fn reply_frame_prefix(length: usize, limit: usize)
    -> (result: Result<[u8; 4], ReplyFrameError>)
    ensures match result {
        Ok(prefix) => length <= limit && length as int <= u32::MAX as int
            && prefix@ == frame_prefix(length as u32),
        Err(ReplyFrameError::Limit) => length > limit,
        Err(ReplyFrameError::Unrepresentable) => length <= limit && length as int > u32::MAX as int,
    },
{
    if length > limit { return Err(ReplyFrameError::Limit); }
    match u32::try_from(length) {
        Ok(length) => Ok(encode_frame_prefix(length)),
        Err(_) => Err(ReplyFrameError::Unrepresentable),
    }
}

/// Keep exactly the serialized bytes used to compute the frame prefix.
pub(crate) fn prepare_reply_frame(body: Vec<u8>, limit: usize)
    -> (out: Result<([u8; 4], Vec<u8>), ReplyFrameError>)
    ensures match out {
        Ok((prefix, framed)) => framed == body && framed@ == body@ && body@.len() <= limit
            && body@.len() <= u32::MAX as int && prefix@ == frame_prefix(body@.len() as u32),
        Err(ReplyFrameError::Limit) => body@.len() > limit,
        Err(ReplyFrameError::Unrepresentable) => body@.len() <= limit && body@.len() > u32::MAX as int,
    },
{
    let prefix = reply_frame_prefix(body.len(), limit)?;
    Ok((prefix, body))
}

/// Distinguish serializer failures from an encoded body outside frame limits.
pub(crate) enum EncodeReplyError<E> { Serialize(E), Frame(ReplyFrameError) }

pub(crate) struct EncodedReply<L> {
    pub(crate) lease: L,
    pub(crate) requires_live: bool,
    pub(crate) prefix: [u8; 4],
    pub(crate) body: Vec<u8>,
}

/// Use the selected protocol serializer and keep its exact bytes in the frame.
pub(crate) fn encode_reply_frame<L,E,V1,V2>(
    bound:BoundReply<L,StorageFilesystemReply>, stale_message:&str, v1:V1, v2:V2, limit:usize,
) -> (out:Result<EncodedReply<L>,EncodeReplyError<E>>)
    where V1:FnOnce(StorageFilesystemResponseV1)->Result<Vec<u8>,E>,
        V2:FnOnce(StorageFilesystemResponseV2)->Result<Vec<u8>,E>,
    requires match bound.binding().1 {
        StorageFilesystemReply::V1(frame) => v1.requires((frame,)),
        StorageFilesystemReply::V2(frame) => v2.requires((frame,)),
    },
    ensures out matches Ok(EncodedReply { lease, requires_live:live, prefix, body }) ==> lease == bound.binding().0
        && live == bound.binding().1.needs_live_lease(stale_message)
        && body@.len() <= limit
        && body@.len() <= u32::MAX as int
        && prefix@ == frame_prefix(body@.len() as u32)
        && match bound.binding().1 {
            StorageFilesystemReply::V1(frame) => v1.ensures((frame,),Ok(body)),
            StorageFilesystemReply::V2(frame) => v2.ensures((frame,),Ok(body)),
        },
{
    let (lease,reply) = bound.into_parts();
    let live = reply.requires_live_lease(stale_message);
    let body = match reply.serialize_with(v1,v2) {
        Ok(body) => body,
        Err(error) => return Err(EncodeReplyError::Serialize(error)),
    };
    let ghost serialized = body;
    match prepare_reply_frame(body,limit) {
        Ok((prefix,framed)) => {
            assert(serialized@ == framed@);
            // The framing helper returns its original vector.
            assert(serialized == framed);
            Ok(EncodedReply { lease, requires_live:live, prefix, body:framed })
        },
        Err(error) => Err(EncodeReplyError::Frame(error)),
    }
}

/// Decode the four wire bytes in network order.
pub(crate) fn decode_frame_prefix(bytes: [u8; 4]) -> (value: u32)
    ensures frame_prefix(value) == bytes@,
{
    let [first, second, third, fourth] = bytes;
    let value = (u32::from(first) << 24) | (u32::from(second) << 16)
        | (u32::from(third) << 8) | u32::from(fourth);
    assert(frame_prefix(value) =~= bytes@) by {
        assert((value >> 24) as u8 == first && ((value >> 16) & 0xff) as u8 == second
            && ((value >> 8) & 0xff) as u8 == third && (value & 0xff) as u8 == fourth)
            by (bit_vector) requires value == ((first as u32) << 24 | (second as u32) << 16
                | (third as u32) << 8 | fourth as u32);
    }
    value
}

/// Return the frame length only when it fits the configured request limit.
pub(crate) fn request_frame_length(bytes: [u8; 4], limit: usize) -> (length: Option<usize>)
    ensures
        forall|declared: u32| #[trigger] frame_prefix(declared) == bytes@ ==> (
            if declared as int <= limit as int { length == Some(declared as usize) }
            else { length.is_none() }),
        length matches Some(accepted) ==> accepted <= limit && frame_prefix(accepted as u32) == bytes@,
{
    let declared = decode_frame_prefix(bytes);
    proof {
        assert forall|other: u32| #[trigger] frame_prefix(other) == bytes@ implies other == declared by {
            assert(other == declared) by (bit_vector) requires
                (other >> 24) as u8 == (declared >> 24) as u8,
                ((other >> 16) & 0xff) as u8 == ((declared >> 16) & 0xff) as u8,
                ((other >> 8) & 0xff) as u8 == ((declared >> 8) & 0xff) as u8,
                (other & 0xff) as u8 == (declared & 0xff) as u8;
        }
    }
    if u64::from(declared) <= limit as u64 { Some(declared as usize) } else { None }
}

/// Carry the original correlation and credential through operation decoding.
pub(crate) fn decode_envelope<I, T, Wire, Decoded, E, Decode>(
    request_id: I, token: T, operation: Wire, decode: Decode,
) -> (result: Result<(I, T, Decoded), E>)
    where Decode: FnOnce(Wire) -> Result<Decoded, E>,
    requires decode.requires((operation,)),
    ensures match result {
        Ok((id, credential, effect)) => id == request_id && credential == token
            && decode.ensures((operation,), Ok(effect)),
        Err(error) => decode.ensures((operation,), Err(error)),
    },
{
    match decode(operation) {
        Ok(effect) => Ok((request_id, token, effect)),
        Err(error) => Err(error),
    }
}

/// Retain the generated credential together with its own digest.
pub(crate) fn bind_issued_credential<T, Hash>(token: T, hash: Hash)
    -> (issued: (T, [u8; 32]))
    where Hash: FnOnce(&T) -> [u8; 32],
    requires hash.requires((&token,)),
    ensures issued.0 == token, hash.ensures((&token,), issued.1),
{
    let digest = hash(&token);
    (token, digest)
}

/// Compare the issued digest with the digest of the supplied credential.
pub(crate) fn compare_credential<S: ?Sized, Hash, Compare>(
    issued: &[u8; 32],
    supplied: &S,
    hash: Hash,
    compare: Compare,
) -> (accepted: bool)
    where Hash: FnOnce(&S) -> [u8; 32], Compare: FnOnce(&[u8; 32], &[u8; 32]) -> bool,
    requires
        hash.requires((supplied,)),
        forall|digest: [u8; 32]| hash.ensures((supplied,), digest)
            ==> compare.requires((issued, &digest)),
    ensures
        exists|digest: [u8; 32]| hash.ensures((supplied,), digest)
            && compare.ensures((issued, &digest), accepted),
{
    let digest = hash(supplied);
    compare(issued, &digest)
}

/// Route a result-bearing reply through expiry. A fixed stale notice needs
/// only the surrounding lease gate because it carries no backend result.
pub(crate) fn poll_reply<T, P, L>(
    requires_live: bool, poll: P, while_live: L,
) -> (result: Option<T>)
    where P: FnOnce() -> T, L: FnOnce(P) -> Option<T>,
    requires
        requires_live ==> while_live.requires((poll,)),
        !requires_live ==> poll.requires(()),
    ensures
        requires_live ==> while_live.ensures((poll,), result),
        !requires_live ==> (result matches Some(value) && poll.ensures((), value)),
{
    if requires_live { while_live(poll) } else { Some(poll()) }
}

/// Preserve the exact poll result across the work and expiry gates.
#[allow(clippy::option_option)] // The outer option is the work gate's observation.
pub(crate) fn finish_reply_poll<T>(observed: Option<Option<T>>) -> (result: Option<T>)
    ensures result == match observed {
        Some(value) => value,
        None => None,
    },
{
    observed.unwrap_or(None)
}

/// Preserve an admitted transport observation or construct the denial.
pub(crate) fn transport_poll_result<T, Deny>(observed: Option<T>, deny: Deny) -> (result: T)
    where Deny: FnOnce() -> T,
    requires observed.is_none() ==> deny.requires(()),
    ensures match observed {
        Some(poll) => result == poll,
        None => deny.ensures((), result),
    },
{
    match observed {
        Some(poll) => poll,
        None => deny(),
    }
}

/// Only a fully decoded request may be submitted to the dispatcher.
pub(crate) fn decoded_request<T, E>(read: Result<Option<T>, E>) -> (request: Option<T>)
    ensures request == match read {
        Ok(value) => value,
        Err(_) => None,
    },
{
    read.unwrap_or(None)
}

pub(crate) struct ClockObservation {
    pub(crate) within_idle: bool,
    pub(crate) now: Option<u64>,
    pub(crate) expires: u64,
}

impl ClockObservation {
    pub(crate) open spec fn valid(self) -> bool {
        self.within_idle && (self.now matches Some(sec) && sec <= self.expires)
    }

    pub(crate) fn permits(&self) -> (accepted: bool)
        ensures accepted == self.valid(),
    {
        match self.now {
            Some(sec) => self.within_idle && sec <= self.expires,
            None => false,
        }
    }
}

/// Construct a deadline only when both clocks can represent the idle window.
pub(crate) fn idle_cutoffs<T, AddMonotonic>(
    wall: Option<u64>, idle_secs: u64, monotonic: AddMonotonic,
) -> (cutoffs: Option<(T, u64)>)
    where AddMonotonic: FnOnce() -> Option<T>,
    requires monotonic.requires(()),
    ensures
        wall.is_none() ==> cutoffs.is_none(),
        wall matches Some(second) && second as int + idle_secs as int > u64::MAX as int
            ==> cutoffs.is_none(),
        cutoffs matches Some((end, expires)) ==> monotonic.ensures((), Some(end))
            && (wall matches Some(second) && expires as int == second as int + idle_secs as int),
        (wall matches Some(second) && second as int + idle_secs as int <= u64::MAX as int)
            && cutoffs.is_none() ==> monotonic.ensures((), None),
{
    let end = monotonic()?;
    let expires = wall?.checked_add(idle_secs)?;
    Some((end, expires))
}

/// A missing cutoff records terminal expiry. Renewal may replace both
/// cutoffs only after a successful observation of the previous deadline.
pub(crate) struct IdleDeadline<T> {
    pub(crate) monotonic: Option<T>,
    pub(crate) epoch_secs: u64,
}

impl<T> IdleDeadline<T> {
    pub(crate) fn observe(&mut self, within_idle: bool, now: Option<u64>) -> (live: bool)
        ensures
            live == (old(self).monotonic.is_some() && (ClockObservation {
                within_idle, now, expires: old(self).epoch_secs,
            }).valid()),
            final(self).epoch_secs == old(self).epoch_secs,
            final(self).monotonic == if live { old(self).monotonic } else { None },
    {
        let observation = ClockObservation { within_idle, now, expires: self.epoch_secs };
        let live = self.monotonic.is_some() && observation.permits();
        if !live {
            self.monotonic = None;
        }
        live
    }

    pub(crate) fn observe_then_poll<R, Poll: FnOnce() -> R>(
        &mut self, within_idle: bool, now: Option<u64>, poll: Poll,
    ) -> (result: Option<R>)
        requires old(self).monotonic.is_some() && (ClockObservation {
            within_idle, now, expires: old(self).epoch_secs,
        }).valid() ==> poll.requires(()),
        ensures
            result.is_some() == (old(self).monotonic.is_some() && (ClockObservation {
                within_idle, now, expires: old(self).epoch_secs,
            }).valid()),
            final(self).epoch_secs == old(self).epoch_secs,
            final(self).monotonic == if result.is_some() { old(self).monotonic } else { None },
            result matches Some(value) ==> poll.ensures((), value),
    {
        if self.observe(within_idle, now) { Some(poll()) } else { None }
    }

    pub(crate) fn renew<Next>(&mut self, within_idle: bool, now: Option<u64>, next: Next)
        where Next: FnOnce() -> Option<(T, u64)>,
        requires old(self).monotonic.is_some() && (ClockObservation {
            within_idle, now, expires: old(self).epoch_secs,
        }).valid() ==> next.requires(()),
        ensures
            final(self).monotonic.is_some() ==> old(self).monotonic.is_some()
                && (ClockObservation { within_idle, now, expires: old(self).epoch_secs }).valid(),
            final(self).monotonic.is_none() ==> final(self).epoch_secs == old(self).epoch_secs,
            final(self).monotonic.is_none() && old(self).monotonic.is_some()
                && (ClockObservation { within_idle, now, expires: old(self).epoch_secs }).valid()
                ==> next.ensures((), None),
            final(self).monotonic matches Some(cutoff) ==> next.ensures((), Some((cutoff, final(self).epoch_secs))),
    {
        if self.observe(within_idle, now) {
            if let Some((monotonic, epoch_secs)) = next() {
                self.monotonic = Some(monotonic);
                self.epoch_secs = epoch_secs;
            } else {
                self.monotonic = None;
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OperationClass { Read, Write, Sync }

pub(crate) open spec fn access_class(operation: Operation) -> OperationClass {
    match operation {
        Operation::Write { .. } | Operation::SetLength { .. } | Operation::Create { .. }
            | Operation::Remove { .. } | Operation::Rename { .. } => OperationClass::Write,
        Operation::VolumeInfo | Operation::Stat { .. } | Operation::ReadDirectory { .. }
            | Operation::Read { .. } => OperationClass::Read,
        Operation::Sync => OperationClass::Sync,
    }
}

pub(super) fn operation_class(operation: &Operation) -> (class: OperationClass)
    ensures class == access_class(*operation),
{
    match operation {
        Operation::VolumeInfo | Operation::Stat { .. } | Operation::ReadDirectory { .. }
            | Operation::Read { .. } => OperationClass::Read,
        Operation::Write { .. }
        | Operation::SetLength { .. }
        | Operation::Create { .. }
        | Operation::Remove { .. }
        | Operation::Rename { .. } => OperationClass::Write,
        Operation::Sync => OperationClass::Sync,
    }
}

impl OperationClass {
    pub(crate) fn records_mutation(self) -> (records: bool)
        ensures records == (self == Self::Write),
    {
        matches!(self, Self::Write)
    }

    pub(crate) open spec fn dirty_after(self, succeeded: bool) -> Option<bool> {
        if !succeeded { None } else {
            match self { Self::Read => None, Self::Write => Some(true), Self::Sync => Some(false) }
        }
    }

    pub(crate) fn dirty_update(self, succeeded: bool) -> (update: Option<bool>)
        ensures update == self.dirty_after(succeeded),
    {
        if !succeeded { return None; }
        match self {
            Self::Read => None,
            Self::Write => Some(true),
            Self::Sync => Some(false),
        }
    }

    /// Account for the observed backend result without changing its payload.
    pub(crate) fn finish<S, E, Account>(
        self, result: Result<S, E>, account: Account,
    ) -> (outcome: Result<S, E>)
        where Account: FnOnce(Option<bool>),
        requires account.requires((self.dirty_after(result.is_ok()),)),
        ensures outcome == result, account.ensures((self.dirty_after(result.is_ok()),), ()),
    {
        account(self.dirty_update(result.is_ok()));
        result
    }

    pub(crate) fn permits(self, writable: bool) -> (accepted: bool)
        ensures accepted == (self != Self::Write || writable),
    {
        match self { Self::Read | Self::Sync => true, Self::Write => writable }
    }
    pub(crate) fn requires_serialization(self) -> (serialized: bool)
        ensures serialized == (self == Self::Write || self == Self::Sync),
    {
        match self { Self::Read => false, Self::Write | Self::Sync => true }
    }
}

/// Execute and account for one filesystem result under the worker's admission.
pub(crate) fn complete_filesystem<P,G,T,S,E,Execute,Account>(
    admission:(&P,&G),target:T,operation:Operation,class:OperationClass,
    execute:Execute,account:Account,
) -> (out:Result<S,E>)
    where Execute:FnOnce(&P,&G,T,Operation)->Result<S,E>,
        Account:FnOnce(Option<bool>),
    requires execute.requires((admission.0,admission.1,target,operation)),
        forall|result:Result<S,E>| #[trigger] execute.ensures((admission.0,admission.1,target,operation),result)
            ==> account.requires((class.dirty_after(result.is_ok()),)),
    ensures execute.ensures((admission.0,admission.1,target,operation),out),
        account.ensures((class.dirty_after(out.is_ok()),),()),
{
    let result = execute(admission.0,admission.1,target,operation);
    class.finish(result,account)
}

/// Queue a filesystem worker only with the fence required by this operation.
pub(crate) fn prepare_worker<G,T,Matches>(guard: Option<G>, live_after_wait: bool,
    target: T, operation: Operation, matches: Matches)
    -> (work: Option<Worker<Option<G>, (T, Operation, OperationClass)>>)
    where Matches: FnOnce(&G, &T) -> bool,
    requires guard matches Some(held) ==> matches.requires((&held, &target)),
    ensures
        access_class(operation) == OperationClass::Read ==> work.is_some() == guard.is_none(),
        access_class(operation) != OperationClass::Read && (!live_after_wait || guard.is_none())
            ==> work.is_none(),
        access_class(operation) != OperationClass::Read && live_after_wait
            ==> (guard matches Some(held) ==> matches.ensures((&held, &target), work.is_some())),
        work matches Some(worker) ==> worker.binding() == (guard, (target, operation, access_class(operation))),
{
    let class = operation_class(&operation);
    if class.requires_serialization() {
        if !live_after_wait { return None; }
        let held = guard.as_ref()?;
        if !matches(held, &target) { return None; }
    } else if guard.is_some() { return None; }
    Some(Worker::new(guard, (target, operation, class)))
}

/// Interpret the credential match for the lease that owns this listener.
pub(crate) fn authenticates_live_lease<F: FnOnce() -> bool>(
    live: bool, credential_matches: F,
) -> (accepted: bool)
    requires live ==> credential_matches.requires(()),
    ensures !live ==> !accepted, live ==> credential_matches.ensures((), accepted),
{
    live && credential_matches()
}

/// One-use evidence for the effect executor. Only admission can construct it.
pub(crate) struct Admitted<L, O> {
    lease: L,
    operation: O,
    class: OperationClass,
}

impl<L, O> Admitted<L, O> {
    pub(crate) closed spec fn binding(self) -> (L, O, OperationClass) {
        (self.lease, self.operation, self.class)
    }
}

/// Immutable scope and backing selected when the lease is issued.
pub(crate) struct Issued<T, B> {
    pub(crate) scope: T,
    pub(crate) backing: B,
}

impl<T, B> Issued<T, B> {
    /// Read the scope and backing from the same issued allocation.
    pub(crate) fn scope_and_backing(&self) -> (fields: (&T, &B))
        ensures *fields.0 == self.scope, *fields.1 == self.backing,
    { (&self.scope, &self.backing) }

    pub(crate) fn bind<L>(&self, lease: L) -> (bound: Destinations<L, &T, &B>)
        ensures bound.parts().0 == lease, *bound.parts().1 == self.scope, *bound.parts().2 == self.backing,
    {
        let (mount, backing) = self.scope_and_backing();
        Destinations { lease, mount, backing }
    }
}

pub(crate) struct Destinations<L, T, H> {
    lease: L,
    mount: T,
    backing: H,
}

impl<L, T, H> Destinations<L, T, H> {
    pub(crate) closed spec fn parts(self) -> (L, T, H) {
        (self.lease, self.mount, self.backing)
    }
}

pub(crate) enum Effect<L, T, H> {
    Volume(L, T, H),
    Filesystem(L, T, H, Operation, OperationClass),
}

impl<L, T, H> Admitted<Destinations<L, T, H>, Operation> {
    pub(crate) fn into_effect(self) -> (effect: Effect<L, T, H>)
        ensures
            (effect is Volume) == (self.binding().1 is VolumeInfo),
            effect matches Effect::Volume(lease, scope, backing) ==> lease == self.binding().0.parts().0 &&
                scope == self.binding().0.parts().1 && backing == self.binding().0.parts().2,
            effect matches Effect::Filesystem(lease, target, home, op, class) ==>
                lease == self.binding().0.parts().0 && target == self.binding().0.parts().1 &&
                home == self.binding().0.parts().2 && op == self.binding().1 && class == self.binding().2,
    {
        let destinations = self.lease;
        match self.operation {
            Operation::VolumeInfo => Effect::Volume(destinations.lease, destinations.mount, destinations.backing),
            operation => Effect::Filesystem(destinations.lease, destinations.mount,
                destinations.backing, operation, self.class),
        }
    }
}

pub(crate) enum Admission<L, O> { Stale, Unauthorized, ReadOnly, Accepted(Admitted<L, O>) }

/// Keep the wire correlation identity with the decision for this operation.
pub(crate) fn admit_request<I, L>(
    id: I, lease: L, live: bool, authenticated: bool, writable: bool, operation: Operation,
) -> (request: (I, Admission<L, Operation>))
    ensures
        request.0 == id,
        (request.1 is Stale) == !live,
        (request.1 is Unauthorized) == (live && !authenticated),
        (request.1 is ReadOnly) == (live && authenticated && access_class(operation) == OperationClass::Write && !writable),
        (request.1 is Accepted) == (live && authenticated && (access_class(operation) != OperationClass::Write || writable)),
        request.1 matches Admission::Accepted(actual) ==>
            actual.binding() == (lease, operation, access_class(operation)),
{
    (id, admit(lease, live, authenticated, writable, operation))
}

pub(crate) fn admit<L>(
    lease: L, live: bool, authenticated: bool, writable: bool, operation: Operation,
) -> (outcome: Admission<L, Operation>)
    ensures
        (outcome is Stale) == !live,
        (outcome is Unauthorized) == (live && !authenticated),
        (outcome is ReadOnly) == (live && authenticated && access_class(operation) == OperationClass::Write && !writable),
        (outcome is Accepted) == (live && authenticated && (access_class(operation) != OperationClass::Write || writable)),
        outcome matches Admission::Accepted(actual) ==> actual.binding() == (lease, operation, access_class(operation)),
{
    let class = operation_class(&operation);
    if !live { Admission::Stale }
    else if !authenticated { Admission::Unauthorized }
    else if !class.permits(writable) { Admission::ReadOnly }
    else { Admission::Accepted(Admitted { lease, operation, class }) }
}

}
