//! Compose retired-registry observations with native reply delivery.
use super::{
    MountRegistryChange, mount_registry_after, mount_registry_changes_for_key, mount_registry_commit_prefix,
    mount_registry_commit_prefix_cuts_at_read, mount_registry_key_after,
    mount_registry_suffix_after_selected_removal, observe_registry_at_read,
    refuse_missing_mount_management,
};
use vstd::prelude::*;
use vstd::string::StringSliceAdditionalSpecFns;

verus! {

// The production lookup adapter supplies the exact slot observed by
// its read guard. Compose that observation with history after live retirement.
type ParsedMountReply<'a> = (&'a str, (Option<&'a str>, RetiredMountReplies));

type RetiredMountReplies = (Result<(), String>, Result<(), String>, Result<(), String>);

// The codec supplies both the serialized payload measured by egress and the
// complete frame body written by the socket, for the same refusal.
type EncodedMountReply = (Vec<u8>, Vec<u8>);

// The adapter projects the exact admitted reply fields into the wire object.
fn encode_admitted_mount_wire_frame<'a, Message, Frame, Fields, Project, Encode>(
    message: &'a Message, Ghost(fields): Ghost<Fields>, project: Project, encode: Encode,
    Ghost(wire_fields): Ghost<spec_fn(Frame) -> Fields>,
) -> (encoded: Result<Vec<u8>, u8>)
    where Project: FnOnce(&'a Message) -> Result<Frame, u8>, Encode: FnOnce(Frame) -> Result<Vec<u8>, u8>,
    requires
        project.requires((message,)),
        forall|frame: Frame| #[trigger] project.ensures((message,), Ok(frame))
            ==> wire_fields(frame) == fields && encode.requires((frame,)),
    ensures encoded.is_ok() ==> exists|frame: Frame|
        #[trigger] project.ensures((message,), Ok(frame))
        && #[trigger] encode.ensures((frame,), encoded) && wire_fields(frame) == fields,
{
    let encoded = crate::native_frame_segments::encode_wire_frame(message, project, encode);
    proof {
        if encoded.is_ok() {
            let frame = choose|frame: Frame| #[trigger] project.ensures((message,), Ok(frame))
                && #[trigger] encode.ensures((frame,), encoded);
            assert(wire_fields(frame) == fields);
            assert(exists|projected: Frame| #[trigger] project.ensures((message,), Ok(projected))
                && #[trigger] encode.ensures((projected,), encoded) && wire_fields(projected) == fields) by {
                assert(project.ensures((message,), Ok(frame)) && encode.ensures((frame,), encoded));
            }
        }
    }
    encoded
}

type Fields<'a, Payload> = crate::native_frame_segments::WireFields<&'a str, &'a Payload, u128, &'a str, u128>;

// Compose direct wire-field projection with the production encoder adapter.
fn encode_projected_mount_wire_fields<'a, Payload, Encode>(
    message: &'a (&'a str, Payload, u128, Option<&'a str>, Option<u128>), encode: Encode,
) -> (result: Result<Vec<u8>, u8>)
    where Encode: FnOnce(crate::native_frame_segments::WireFields<&'a str, &'a Payload, u128, &'a str, u128>)
        -> Result<Vec<u8>, u8>,
    requires forall|frame: crate::native_frame_segments::WireFields<&'a str, &'a Payload, u128, &'a str, u128>|
        encode.requires((frame,)),
    ensures result.is_ok() ==> exists|frame: crate::native_frame_segments::WireFields<&'a str, &'a Payload, u128, &'a str, u128>|
        #[trigger] encode.ensures((frame,), result)
        && frame.topic == message.0 && *frame.payload == message.1 && frame.source == message.2
        && frame.principal == message.3 && frame.owner == message.4,
{
    let project = |source: &'a (&'a str, Payload, u128, Option<&'a str>, Option<u128>)|
        -> (projected: Result<Fields<'a, Payload>, u8>)
        ensures projected matches Ok(frame) && frame.topic == source.0 && *frame.payload == source.1
            && frame.source == source.2 && frame.principal == source.3 && frame.owner == source.4,
    {
        Ok(crate::native_frame_segments::wire_fields(source.0, &source.1, source.2, source.3, source.4))
    };
    let result = encode_admitted_mount_wire_frame(
        message, Ghost(*message), project, encode,
        Ghost(|frame: Fields<'a, Payload>| (frame.topic, *frame.payload, frame.source, frame.principal, frame.owner)),
    );
    proof {
        if result.is_ok() {
            let frame = choose|frame: Fields<'a, Payload>| #[trigger] project.ensures((message,), Ok(frame))
                && #[trigger] encode.ensures((frame,), result)
                && (frame.topic, *frame.payload, frame.source, frame.principal, frame.owner) == *message;
            assert(exists|projected: Fields<'a, Payload>| #[trigger] encode.ensures((projected,), result)
                && projected.topic == message.0 && *projected.payload == message.1 && projected.source == message.2
                && projected.principal == message.3 && projected.owner == message.4) by {
                assert(encode.ensures((frame,), result));
            }
        }
    }
    result
}

fn build_admitted_mount_wire_object<'a, Payload, Object, Build>(
    topic: &'a str, payload: &'a Payload, source: u128, principal: Option<&'a str>,
    owner: Option<u128>, build: Build,
) -> (object: Object)
    where Build: FnOnce(&'a str, &'a Payload, u128, Option<&'a str>, Option<u128>) -> Object,
    requires build.requires((topic, payload, source, principal, owner)),
    ensures build.ensures((topic, payload, source, principal, owner), object),
{
    let fields = crate::native_frame_segments::wire_fields(topic, payload, source, principal, owner);
    crate::native_frame_segments::build_wire_object(fields, build)
}

spec fn mount_body_observed(chunks: Seq<&[u8]>, body: Seq<u8>) -> bool {
    exists|used: int| 0 <= used <= chunks.len()
        && #[trigger] mount_read_bytes(chunks, used) == body
        && (forall|i: int| 0 <= i < used ==> #[trigger] chunks[i]@.len() > 0)
}

// Successful client reads reconstruct the body from the exact bytes
// observed on each socket poll and the shared checked count transition.
fn complete_mount_reply_read<'a>(
    body: &'a [u8], declared: usize, chunks: &[&[u8]],
) -> (complete: Option<&'a [u8]>)
    ensures complete.is_some() ==> complete == Some(body) && body.len() == declared
        && mount_body_observed(chunks@, body@),
{
    if body.len() != declared { return None; }
    let mut delivered = 0;
    let mut used = 0;
    while delivered < declared && used < chunks.len()
        invariant body.len() == declared, delivered <= declared, used <= chunks.len(),
            body@.take(delivered as int) == mount_read_bytes(chunks@, used as int),
            forall|i: int| 0 <= i < used ==> #[trigger] chunks@[i]@.len() > 0,
        decreases chunks.len() - used,
    {
        let chunk = chunks[used];
        let next = crate::native_frame_segments::advance_body_read(delivered, declared, chunk.len())?;
        let (_, suffix) = body.split_at(delivered);
        let (expected, _) = suffix.split_at(chunk.len());
        if expected != chunk { return None; }
        proof {
            assert(expected@ =~= chunk@);
            reveal_with_fuel(mount_read_bytes, 2);
            assert(mount_read_bytes(chunks@, used as int + 1)
                == mount_read_bytes(chunks@, used as int) + chunk@);
            assert(body@.take(next as int) =~= body@.take(delivered as int) + expected@);
        }
        delivered = next;
        used += 1;
    }
    let complete = crate::native_frame_segments::complete_body(body, delivered, declared);
    proof {
        if complete.is_some() {
            assert(body@.take(delivered as int) =~= body@);
            assert(mount_body_observed(chunks@, body@)) by {
                assert(mount_read_bytes(chunks@, used as int) == body@);
            }
        }
    }
    complete
}

spec fn mount_read_bytes(chunks: Seq<&[u8]>, used: int) -> Seq<u8>
    decreases used,
{
    if used <= 0 { Seq::empty() } else { mount_read_bytes(chunks, used - 1) + chunks[used - 1]@ }
}

// A successful parser supplies one native frame from which both fields are projected.
fn project_mount_reply_frame<'a, Frame: 'a, Payload: 'a, Parse, Topic, Body>(
    bytes: &'a [u8], parse: Parse, topic: Topic, payload: Body,
) -> (parts: Option<(&'a Frame, Option<&'a str>, Option<&'a Payload>)>)
    where Parse: FnOnce(&'a [u8]) -> Result<&'a Frame, ()>,
        Topic: FnOnce(&'a Frame) -> Option<&'a str>,
        Body: FnOnce(&'a Frame) -> Option<&'a Payload>,
    requires parse.requires((bytes,)),
        forall|frame: &'a Frame| #[trigger] parse.ensures((bytes,), Ok(frame))
            ==> topic.requires((frame,)) && payload.requires((frame,)),
    ensures parts matches Some((frame, name, body)) ==>
        parse.ensures((bytes,), Ok(frame))
        && topic.ensures((frame,), name) && payload.ensures((frame,), body),
{
    let frame = crate::native_admin_reply::decode_frame(bytes, parse).ok()?;
    let (name, body) = crate::native_admin_reply::frame_parts(frame, topic, payload);
    Some((frame, name, body))
}

spec fn mount_reply_frame_body(bytes: &[u8], limit: usize, body: &[u8]) -> bool {
    &&& bytes.len() >= 4
    &&& crate::native_frame_segments::declared(bytes@) <= limit
    &&& 4 + crate::native_frame_segments::declared(bytes@) <= bytes.len()
    &&& body@ == bytes@.subrange(4, 4 + crate::native_frame_segments::declared(bytes@))
}

// The kernel holds the profile scope and native registration fence view
// before the writer checks the separate connection retirement signal.
fn mount_socket_scope_released(scope_live: bool, registration_retired: bool) -> (released: bool)
    ensures released == (scope_live && !registration_retired),
{
    scope_live && crate::native_device_fence_address::release_pair(false, registration_retired, || ()).is_some()
}

// The guard-owning adapter must read the retirement map for the same
// authenticated owner, fingerprint and registration used for this poll.
pub(crate) fn poll_under_mount_fence<'a, Guard, Lookup, Effect, T>(
    guard: &'a Guard, owner: &'a [u8; 32], fingerprint: &'a str, registration: Option<u128>,
    Ghost(retired): Ghost<Set<([u8; 32], Seq<char>, Option<u128>)>>, lookup: Lookup, effect: Effect,
) -> (released: Option<T>)
    where Lookup: FnOnce(&'a Guard, &'a [u8; 32], &'a str, Option<u128>) -> bool,
        Effect: FnOnce(&'a Guard) -> T,
    requires
        lookup.requires((guard, owner, fingerprint, registration)),
        forall|found: bool| #[trigger] lookup.ensures((guard, owner, fingerprint, registration), found)
            ==> found == retired.contains((*owner, fingerprint@, registration)),
        !retired.contains((*owner, fingerprint@, registration)) ==> effect.requires((guard,)),
    ensures
        released.is_some() == !retired.contains((*owner, fingerprint@, registration)),
        released matches Some(value) ==> effect.ensures((guard,), value),
{
    let fenced = crate::native_device_fence_address::registration_retired(
        guard, owner, Some(fingerprint), registration, lookup,
    );
    crate::native_device_fence_address::release_under_view(guard, false, fenced, effect)
}

pub(crate) fn mount_socket_scope_from_guarded_row<'a, Guard, Lookup>(
    guard: &'a Guard, owner: &'a [u8; 32], fingerprint: &'a str, registration: Option<u128>,
    Ghost(retired): Ghost<Set<([u8; 32], Seq<char>, Option<u128>)>>, lookup: Lookup,
) -> (released: bool)
    where Lookup: FnOnce(&'a Guard, &'a [u8; 32], &'a str, Option<u128>) -> bool,
    requires
        lookup.requires((guard, owner, fingerprint, registration)),
        forall|found: bool| #[trigger] lookup.ensures((guard, owner, fingerprint, registration), found)
            ==> found == retired.contains((*owner, fingerprint@, registration)),
    ensures released == !retired.contains((*owner, fingerprint@, registration)),
{
    poll_under_mount_fence(guard, owner, fingerprint, registration, Ghost(retired), lookup, |_| ()).is_some()
}

// The kernel obtains this snapshot under the selected principal's binding.
fn mount_scope_with_held_profile<'a, Guards, Snapshot, FenceView, Lookup>(
    guards: Guards, snapshot: Result<Snapshot, crate::native_profile_handoff::GatewayResponseAuthorization>,
    fence_view: &'a FenceView, owner: &'a [u8; 32], rows: &'a [crate::hosted_device_profile::Registration],
    enabled: bool, keypair: bool, fingerprint: &'a str, generation: Option<u128>,
    Ghost(retired): Ghost<Set<([u8; 32], Seq<char>, Option<u128>)>>, lookup: Lookup,
) -> (released: Result<bool, crate::native_profile_handoff::GatewayResponseAuthorization>)
    where Lookup: FnOnce(&'a FenceView, &'a [u8; 32], &'a str, Option<u128>) -> bool,
    requires lookup.requires((fence_view, owner, fingerprint, generation)),
        forall|found: bool| #[trigger] lookup.ensures((fence_view, owner, fingerprint, generation), found)
            ==> found == retired.contains((*owner, fingerprint@, generation)),
    ensures
        snapshot matches Err(reason) ==> released == Err(reason),
        snapshot.is_ok() ==> released == Ok(
        enabled && keypair
        && (exists|i: int| crate::hosted_device_profile::eligible(rows@, fingerprint, generation, i))
        && !retired.contains((*owner, fingerprint@, generation))
    ),
{
    crate::native_profile_handoff::with_profile_guards(
        guards, snapshot, owner, rows,
        |_: &Guards, _: &Snapshot, uid: &'a [u8; 32], snapshot: &'a [crate::hosted_device_profile::Registration]|
            -> (allowed: bool)
            requires uid == owner, snapshot == rows,
            ensures allowed == (
                enabled && keypair
                && (exists|i: int| crate::hosted_device_profile::eligible(rows@, fingerprint, generation, i))
                && !retired.contains((*owner, fingerprint@, generation))
            ),
        {
            if crate::hosted_device_profile::resolve(enabled, keypair, snapshot, fingerprint, generation).is_none() {
                return false;
            }
            mount_socket_scope_from_guarded_row(
                fence_view, uid, fingerprint, generation, Ghost(retired), lookup,
            )
        },
    )
}

#[derive(Clone, Copy)]
pub(crate) enum MountWritePoll {
    ProfileContended,
    Scoped { scope_live: bool, registration_retired: bool, device_live: bool, result: Result<Option<usize>, u8> },
}

pub(crate) open spec fn write_prefix_authorized(polls: Seq<MountWritePoll>, used: int) -> bool
    decreases used,
{
    if used <= 0 {
        true
    } else {
        let permitted = match polls[used - 1] {
            MountWritePoll::ProfileContended => true,
            MountWritePoll::Scoped { scope_live, registration_retired, device_live, .. } => scope_live && !registration_retired && device_live,
        };
        permitted && write_prefix_authorized(polls, used - 1)
    }
}

pub(crate) open spec fn write_prefix_bytes(polls: Seq<MountWritePoll>, used: int) -> int
    decreases used,
{
    if used <= 0 {
        0
    } else {
        let accepted = match polls[used - 1] {
            MountWritePoll::Scoped { result: Ok(Some(count)), .. } => count as int,
            _ => 0,
        };
        write_prefix_bytes(polls, used - 1) + accepted
    }
}

/// Every retained write count belongs to a single offered segment.
pub(crate) open spec fn write_prefix_segment_bounded(
    polls: Seq<MountWritePoll>, used: int, total: int,
) -> bool
    decreases used,
{
    if used <= 0 {
        true
    } else {
        let before = write_prefix_bytes(polls, used - 1);
        let valid = match polls[used - 1] {
            MountWritePoll::ProfileContended
            | MountWritePoll::Scoped { result: Ok(None), .. } => true,
            MountWritePoll::Scoped { result: Ok(Some(count)), .. } =>
                0 < count && count <= if before < 4 { 4 - before } else { total - before },
            MountWritePoll::Scoped { result: Err(_), .. } => false,
        };
        0 <= before < total && valid && write_prefix_segment_bounded(polls, used - 1, total)
    }
}

/// A complete delivery history exposes authorization, cursor and retry facts
/// at every index. This lets a consumer check a single poll without replaying
/// or guessing earlier counts.
pub(crate) proof fn mount_write_history_step(
    polls: Seq<MountWritePoll>, used: int, total: int, index: int,
)
    requires
        0 <= index < used <= polls.len(),
        write_prefix_authorized(polls, used),
        write_prefix_segment_bounded(polls, used, total),
        forall|i: int| 1 <= i < used && #[trigger] polls[i] is ProfileContended
            ==> !(polls[i - 1] is ProfileContended),
    ensures
        0 <= write_prefix_bytes(polls, index) < total,
        match polls[index] {
            MountWritePoll::ProfileContended =>
                (index == 0 || !(polls[index - 1] is ProfileContended))
                && write_prefix_bytes(polls, index + 1) == write_prefix_bytes(polls, index),
            MountWritePoll::Scoped { scope_live, registration_retired, device_live, result } =>
                scope_live && !registration_retired && device_live
                && match result {
                    Ok(None) => write_prefix_bytes(polls, index + 1) == write_prefix_bytes(polls, index),
                    Ok(Some(count)) => 0 < count
                        && count <= if write_prefix_bytes(polls, index) < 4 {
                            4 - write_prefix_bytes(polls, index)
                        } else { total - write_prefix_bytes(polls, index) }
                        && write_prefix_bytes(polls, index + 1) == write_prefix_bytes(polls, index) + count,
                    Err(_) => false,
                },
        },
    decreases used - index,
{
    reveal_with_fuel(write_prefix_segment_bounded, 2);
    reveal_with_fuel(write_prefix_authorized, 2);
    if index + 1 < used {
        assert(write_prefix_segment_bounded(polls, used - 1, total));
        assert(write_prefix_authorized(polls, used - 1));
        mount_write_history_step(polls, used - 1, total, index);
    } else {
        reveal_with_fuel(write_prefix_bytes, 2);
    }
}

/// Replay the backend observations that precede flush. Pending does not
/// advance the cursor. Loss of authority stops before offering more bytes.
pub(crate) fn write_scoped_mount_reply<'a>(
    prefix: &'a [u8; 4], body: &'a [u8], polls: &[MountWritePoll],
) -> (out: Option<(crate::native_frame_segments::FrameSegments<'a>, usize)>)
    ensures out matches Some((frame, used)) ==> frame.remaining().len() == 0
        && 0 < used <= polls.len()
        && write_prefix_authorized(polls@, used as int)
        && write_prefix_segment_bounded(polls@, used as int, (prefix@ + body@).len() as int)
        && (forall|i: int| 1 <= i < used && #[trigger] polls@[i] is ProfileContended
            ==> !(polls@[i - 1] is ProfileContended))
        && write_prefix_bytes(polls@, used as int) == (prefix@ + body@).len(),
{
    let mut frame = crate::native_frame_segments::FrameSegments::new(prefix, body);
    let mut used = 0;
    let mut retrying = false;
    while used < polls.len()
        invariant
            used <= polls.len(),
            retrying == (used > 0 && polls@[used - 1] is ProfileContended),
            forall|i: int| 1 <= i < used && #[trigger] polls@[i] is ProfileContended
                ==> !(polls@[i - 1] is ProfileContended),
            0 <= write_prefix_bytes(polls@, used as int) <= (prefix@ + body@).len(),
            frame.remaining() =~= (prefix@ + body@).skip(write_prefix_bytes(polls@, used as int)),
            frame.prefix_remaining() == if write_prefix_bytes(polls@, used as int) < 4 {
                4 - write_prefix_bytes(polls@, used as int)
            } else { 0 },
            write_prefix_authorized(polls@, used as int),
            write_prefix_segment_bounded(polls@, used as int, (prefix@ + body@).len() as int),
        decreases polls.len() - used,
    {
        if frame.next_write().is_none() {
            return Some((frame, used));
        }
        let ghost written_before = write_prefix_bytes(polls@, used as int);
        assert(written_before < (prefix@ + body@).len());
        let MountWritePoll::Scoped { scope_live, registration_retired, device_live, result: observed } = polls[used] else {
            if !crate::hosted_broker_reply::publish_mount_contention(retrying) {
                return None;
            }
            proof {
                reveal_with_fuel(write_prefix_authorized, 2);
                reveal_with_fuel(write_prefix_bytes, 2);
                reveal_with_fuel(write_prefix_segment_bounded, 2);
                assert(write_prefix_segment_bounded(polls@, (used as int) + 1, (prefix@ + body@).len() as int));
                assert(write_prefix_authorized(polls@, (used as int) + 1));
                assert(write_prefix_bytes(polls@, (used as int) + 1) == write_prefix_bytes(polls@, used as int));
            }
            retrying = true;
            used += 1;
            continue;
        };
        retrying = false;
        proof { frame.offer_stays_in_current_segment(); }
        let ghost remaining = frame.remaining();
        let ghost prefix_before = frame.prefix_remaining();
        let ghost written = write_prefix_bytes(polls@, used as int);
        let released = mount_socket_scope_released(scope_live, registration_retired);
        let result = crate::hosted_broker_reply::poll_mount_sync_segment(
            &mut frame, released, !device_live,
            |_: &'a [u8]| -> (result: Result<Option<usize>, u8>)
                ensures result == observed,
            { observed },
        )?;
        match result {
            Ok(None) => {
                assert(observed == Ok(None));
                assert(frame.remaining() == remaining);
                assert(frame.prefix_remaining() == prefix_before);
            },
            Ok(Some(crate::native_frame_segments::WriteProgress::Advanced)) => {
                let ghost count = observed.unwrap().unwrap();
                assert(0 < count <= remaining.len());
                assert(frame.remaining() =~= remaining.skip(count as int));
                proof {
                    if prefix_before > 0 {
                        assert(count <= prefix_before);
                    }
                }
            },
            Err(error) => {
                assert(observed == Err(error));
                assert(frame.remaining() == remaining);
                return None;
            },
            _ => return None,
        }
        assert(scope_live && !registration_retired && device_live);
        proof {
            reveal_with_fuel(write_prefix_authorized, 2);
            reveal_with_fuel(write_prefix_bytes, 2);
            reveal_with_fuel(write_prefix_segment_bounded, 2);
            let count = match observed { Ok(Some(count)) => count as int, _ => 0 };
            assert(write_prefix_authorized(polls@, (used as int) + 1));
            assert(write_prefix_bytes(polls@, (used as int) + 1) == written + count);
            assert(write_prefix_segment_bounded(polls@, (used as int) + 1, (prefix@ + body@).len() as int));
            assert(0 <= written + count <= (prefix@ + body@).len());
            assert(frame.prefix_remaining() == if written + count < 4 { 4 - written - count } else { 0 });
            assert(frame.remaining() =~= (prefix@ + body@).skip(written + count));
        }
        used += 1;
    }
    if frame.next_write().is_some() { None } else { Some((frame, used)) }
}

#[derive(Clone, Copy)]
pub(crate) enum MountFlushPoll {
    ProfileContended,
    Scoped { scope_live: bool, registration_retired: bool, device_live: bool, result: Result<Option<()>, u8> },
}

spec fn flush_prefix_waits(polls: Seq<MountFlushPoll>, used: int) -> bool
    decreases used,
{
    if used <= 0 {
        true
    } else {
        let waits = match polls[used - 1] {
            MountFlushPoll::ProfileContended => used == 1 || !(polls[used - 2] is ProfileContended),
            MountFlushPoll::Scoped { scope_live, registration_retired, device_live, result } =>
                scope_live && !registration_retired && device_live && result == Ok(None),
        };
        waits && flush_prefix_waits(polls, used - 1)
    }
}

pub(crate) closed spec fn flush_completed(polls: Seq<MountFlushPoll>, index: int) -> bool {
    &&& 0 <= index < polls.len()
    &&& flush_prefix_waits(polls, index)
    &&& match polls[index] {
        MountFlushPoll::Scoped { scope_live, registration_retired, device_live, result } =>
            scope_live && !registration_retired && device_live && result == Ok(Some(())),
        MountFlushPoll::ProfileContended => false,
    }
}

/// A completed frame is released only after a fresh authorized flush succeeds.
pub(crate) fn flush_scoped_mount_reply(
    frame: &crate::native_frame_segments::FrameSegments<'_>, polls: &[MountFlushPoll],
) -> (out: Option<usize>)
    requires frame.remaining().len() == 0,
    ensures out matches Some(index) ==> flush_completed(polls@, index as int),
{
    let mut index = 0;
    let mut retrying = false;
    while index < polls.len()
        invariant
            frame.remaining().len() == 0,
            index <= polls.len(),
            retrying == (index > 0 && polls@[index - 1] is ProfileContended),
            flush_prefix_waits(polls@, index as int),
        decreases polls.len() - index,
    {
        let sample = polls[index];
        assert(sample == polls@[index as int]);
        match sample {
            MountFlushPoll::ProfileContended => {
                if !crate::hosted_broker_reply::publish_mount_contention(retrying) {
                    return None;
                }
                retrying = true;
            },
            MountFlushPoll::Scoped { scope_live, registration_retired, device_live, result } => {
                retrying = false;
                let released = mount_socket_scope_released(scope_live, registration_retired);
                let status = crate::hosted_broker_reply::poll_mount_sync_flush(frame, released, !device_live,
                    || -> (out: Result<Option<()>, u8>) ensures out == result { result })?;
                assert(scope_live && !registration_retired && device_live && status == result);
                if status == Ok(Some(())) && result == Ok(Some(())) {
                    assert(flush_completed(polls@, index as int));
                    return Some(index);
                }
                if status != Ok(None) || result != Ok(None) {
                    return None;
                }
            },
        }
        proof { reveal_with_fuel(flush_prefix_waits, 2); }
        assert(flush_prefix_waits(polls@, (index as int) + 1));
        index += 1;
    }
    None
}

spec fn observed_decoded_mount_reply<'a, Encode, Decode>(
    bytes: &'a [u8], limit: usize, read_chunks: Seq<&[u8]>, response_topic: &str, request_id: &str,
    replies: RetiredMountReplies, retained: nat, queue_budget: usize, principal_len: usize,
    encode: Encode, decode: Decode,
) -> bool
    where Encode: FnOnce(&RetiredMountReplies) -> Option<EncodedMountReply>,
        Decode: FnOnce(&'a [u8]) -> Result<&'a ParsedMountReply<'a>, ()>,
{
    exists|body: &'a [u8], parsed: &'a ParsedMountReply<'a>, encoded: EncodedMountReply|
                #![trigger decode.ensures((body,), Ok(parsed)), encode.ensures((&replies,), Some(encoded))]
                decode.ensures((body,), Ok(parsed))
                && encode.ensures((&replies,), Some(encoded)) && body@ == encoded.1@
                && retained + crate::native_delivery_queue::estimated_charge(
                    Some(encoded.0.len()), response_topic.spec_bytes().len() as usize,
                    principal_len,
                ) <= queue_budget
                && mount_reply_frame_body(bytes, limit, body)
                && mount_body_observed(read_chunks, body@)
                && parsed.0@ == response_topic@ && parsed.1.1 == replies
                && (parsed.1.0 matches Some(id) && id@ == request_id@)
}

fn live_retirement_refuses_later_registry_lookup<'a, Table, Guard, Row, Lookup, Cleanup, Remove, Missing, ReadAfter, Get, CopyLease, Authorize, Encode, Decode>(
    retired: u128, allocation: u64, table: &Table, guard: &Guard, replaced: String,
    lookup: Lookup, cleanup: Cleanup, remove: Remove, missing: Missing, read_after: ReadAfter,
    Ghost(before): Ghost<Map<u128, u64>>, Ghost(expected_after): Ghost<Map<u128, u64>>,
    Ghost(changes): Ghost<Seq<MountRegistryChange<u64>>>, Ghost(value): Ghost<spec_fn(Row) -> u64>,
    Ghost(commits): Ghost<Seq<int>>, Ghost(read_point): Ghost<int>,
    get: Get, copy_lease: CopyLease, authorize: Authorize,
    missing_mount: String, missing_sync: String, missing_revoke: String, stale: String,
    bytes: &'a [u8], write_polls: &[MountWritePoll], read_chunks: &[&[u8]], limit: usize,
    queue: crate::native_delivery_queue::DeliveryQueue<(Vec<u8>, Option<u64>)>,
    registered_writer: crate::native_delivery_queue::Writer<'_>,
    handshake_writer: crate::native_delivery_queue::Writer<'_>,
    registered_uid: Option<&[u8; 32]>,
    ahead: usize, queue_slots: usize, queue_budget: usize,
    enqueue_before_dequeue: &[bool],
    mut arrivals: Vec<((Vec<u8>, Option<u64>), usize, bool)>,
    configured_publisher: Option<u64>, presented_publisher: Option<u64>,
    captured_owner: Option<u128>, socket_owner: u128,
    offered: &crate::native_recipient::Address<'_>, socket: &crate::native_recipient::Address<'_>,
    socket_uid: Option<&[u8; 32]>, current_uid: Option<&[u8; 32]>,
    captured_uid: Option<&[u8; 32]>, require_uid: bool,
    flush_polls: &[MountFlushPoll],
    response_topic: &str, request_id: &str, encode: Encode, decode: Decode,
) -> (result: Result<Option<(Result<(), String>, Result<(), String>, Result<(), String>)>, String>)
    where Lookup: FnOnce(&Table, &Guard, &u128) -> Option<u64>,
        Cleanup: FnOnce(&Table, &Guard, &u64) -> Result<(), String>,
        Remove: FnOnce(&Table, &Guard, &u128, &u64) -> bool, Missing: FnOnce() -> String,
        ReadAfter: FnOnce(&Table, &Guard, &u128) -> Option<u64>,
        Get: FnOnce(&Table, &u128) -> Option<Row>, CopyLease: FnOnce(&Row) -> u64,
        Authorize: FnOnce(u64) -> Result<u64, String>,
        Encode: FnOnce(&RetiredMountReplies) -> Option<EncodedMountReply>,
        Decode: FnOnce(&'a [u8]) -> Result<&'a ParsedMountReply<'a>, ()>,
    requires
        queue.consistent(),
        ahead == queue.contents().len(),
        registered_writer.owner == socket_owner,
        socket.principal matches Some(principal) && principal@ == registered_writer.principal.spec_bytes(),
        socket.registration == registered_writer.registration,
        match (socket.device, registered_writer.fingerprint) {
            (Some(device), Some(fingerprint)) => device@ == fingerprint.spec_bytes(),
            (None, None) => true,
            _ => false,
        },
        forall|body: &'a [u8]| mount_reply_frame_body(bytes, limit, body)
            ==> #[trigger] decode.requires((body,)),
        encode.requires((&(Err(missing_mount), Err(missing_sync), Err(missing_revoke)),)),
        forall|replies: &RetiredMountReplies, encoded: EncodedMountReply, body: &'a [u8],
            parsed: &'a ParsedMountReply<'a>|
            #![trigger encode.ensures((replies,), Some(encoded)), decode.ensures((body,), Ok(parsed))]
            encode.ensures((replies,), Some(encoded)) && body@ == encoded.1@
            && decode.ensures((body,), Ok(parsed)) ==> parsed.1.1 == *replies,
        before.get(retired) == Some(allocation),
        lookup.requires((table, guard, &retired)),
        forall|observed: Option<u64>| #[trigger] lookup.ensures((table, guard, &retired), observed)
            ==> observed == Some(allocation),
        cleanup.requires((table, guard, &allocation)),
        cleanup.ensures((table, guard, &allocation), Ok(()))
            ==> remove.requires((table, guard, &retired, &allocation)),
        remove.ensures((table, guard, &retired, &allocation), false) ==> missing.requires(()),
        forall|removed: bool| #[trigger] remove.ensures((table, guard, &retired, &allocation), removed)
            ==> removed && expected_after == before.remove(retired),
        expected_after == before.remove(retired),
        read_after.requires((table, guard, &retired)),
        forall|observed: Option<u64>| #[trigger] read_after.ensures((table, guard, &retired), observed)
            ==> observed == expected_after.get(retired),
        forall|i: int| 0 <= i < changes.len() ==> match #[trigger] changes[i] {
            MountRegistryChange::Publish(key, _) => key != retired,
            MountRegistryChange::RemoveObserved(..) => true,
        },
        commits.len() == changes.len(),
        forall|i: int, j: int| 0 <= i < j < commits.len()
            ==> #[trigger] commits[i] < #[trigger] commits[j],
        get.requires((table, &retired)),
        get.ensures((table, &retired), None) ==> mount_registry_key_after(
            expected_after.get(retired),
            mount_registry_changes_for_key(changes.take(mount_registry_commit_prefix(commits, read_point)), retired),
            retired,
        ).is_none(),
        forall|row: &Row| #[trigger] get.ensures((table, &retired), Some(*row))
            ==> copy_lease.requires((row,)) && mount_registry_key_after(
                expected_after.get(retired),
                mount_registry_changes_for_key(
                    changes.take(mount_registry_commit_prefix(commits, read_point)), retired,
                ),
                retired,
            ) == Some(value(*row)),
        forall|row: &Row, lease: u64| #[trigger] copy_lease.ensures((row,), lease)
            ==> lease == value(*row),
    ensures
        result matches Ok(Some(replies)) ==> (response_topic.spec_bytes() == b"astrid.v1.admin.response.storage.mount.status"@
                || response_topic.spec_bytes() == b"astrid.v1.admin.response.storage.mount.sync"@
                || response_topic.spec_bytes() == b"astrid.v1.admin.response.storage.mount.revoke"@)
            && !b"astrid.v1.response."@.is_prefix_of(response_topic.spec_bytes())
            && registered_writer.matches(&handshake_writer)
            && (match registered_uid {
                Some(uid) => socket_uid matches Some(peer) && peer@ == uid@,
                None => socket_uid.is_none(),
            })
            && !queue.terminal() && ahead < queue_slots
            && configured_publisher.is_some() && presented_publisher == configured_publisher
            && captured_owner == Some(socket_owner)
            && crate::native_recipient::present_equal(offered.principal, socket.principal)
            && (offered.device.is_some() ==> crate::native_recipient::present_equal(offered.device, socket.device)
                && offered.registration == socket.registration)
            && (match socket_uid {
                Some(uid) => (current_uid matches Some(live_uid) && live_uid@ == uid@)
                    && (match captured_uid { Some(target) => target@ == uid@, None => true }),
                None => !require_uid && captured_uid.is_none(),
            })
            && (exists|i: int| #[trigger] flush_completed(flush_polls@, i)),
        result matches Ok(Some(replies)) ==> replies == (Err(missing_mount), Err(missing_sync), Err(missing_revoke)),
        result matches Ok(Some(_)) ==>
            (exists|used: int| 0 < used <= write_polls.len()
                && #[trigger] write_prefix_authorized(write_polls@, used)
                && write_prefix_bytes(write_polls@, used) == bytes.len()
                && write_prefix_segment_bounded(write_polls@, used, bytes.len() as int)
                && (forall|i: int| 1 <= i < used && #[trigger] write_polls@[i] is ProfileContended
                    ==> !(write_polls@[i - 1] is ProfileContended))),
        result matches Ok(Some(_)) ==> (exists|prefix: [u8; 4], payload: Seq<u8>| bytes@ == prefix@ + payload
                && prefix@ == bytes@.take(4)
                && crate::native_frame_segments::declared(prefix@) == payload.len()),
        result matches Ok(Some(replies)) ==> observed_decoded_mount_reply(
            bytes, limit, read_chunks@, response_topic, request_id, replies,
            queue.retained(), queue_budget, match offered.principal { Some(p) => p.len(), None => 0 },
            encode, decode,
        ),
        result.is_ok() ==> get.ensures((table, &retired), None),
        result.is_ok() ==> read_after.ensures((table, guard, &retired), None),
{
    let ghost initial_retained = queue.retained();
    let receipt = crate::hosted_mount_retirement_receipts::observed_native_retirement_leaves_key_absent(
        table, guard, retired, allocation, replaced, Ghost(before), Ghost(expected_after),
        lookup, cleanup, remove, missing, read_after,
    )?;
    assert(receipt == (retired, None));
    assert(read_after.ensures((table, guard, &retired), None));
    let ghost after = expected_after;
    proof {
        let removal = seq![MountRegistryChange::RemoveObserved(retired, allocation)];
        reveal_with_fuel(mount_registry_after, 2);
        assert(removal.drop_last() =~= Seq::<MountRegistryChange<u64>>::empty());
        assert(removal.last() == MountRegistryChange::RemoveObserved(retired, allocation));
        assert(after == mount_registry_after(before, removal));
        mount_registry_suffix_after_selected_removal(before, after, retired, allocation, changes);
        mount_registry_commit_prefix_cuts_at_read(commits, read_point);
        assert(!mount_registry_after(after,
            changes.take(mount_registry_commit_prefix(commits, read_point))).contains_key(retired));
    }
    let lookup = |installed: &Table, key: &u128| -> (entry: Option<u64>)
        requires *installed == *table, *key == retired,
        ensures entry.is_none(), get.ensures((installed, key), None),
    {
        observe_registry_at_read(installed, key, get, copy_lease,
            Ghost(after), Ghost(changes), Ghost(commits), Ghost(read_point), Ghost(value))
    };
    let result = crate::storage_lease_requester::resolve_from_live_table(table, &retired, lookup, authorize);
    assert(get.ensures((table, &retired), None));
    let (status, revoke) =
        refuse_missing_mount_management(result, missing_mount, missing_revoke, stale);
    let ghost expected_sync = missing_sync;
    let sync = crate::storage_lease_requester::begin_sync(
        Ok(None::<u64>),
        || -> (error: String) ensures error == expected_sync { missing_sync },
        String::new(),
        |_: &u64| -> (live: bool) requires false { false },
        |_: &u64| -> (permit: Option<()>) requires false { None },
        || -> (error: String) requires false { String::new() },
    );
    let replies = (
        render_retired_management_error(status),
        render_retired_management_error(sync),
        render_retired_management_error(revoke),
    );
    let recipient =
        crate::hosted_broker_reply::reply_recipient::capture_reply_recipient(captured_owner, captured_uid);
    let mut owner = None;
    let mut reply_uid = None;
    crate::hosted_broker_reply::reply_recipient::stamp_reply_recipient(&mut owner, &mut reply_uid, recipient);
    if !crate::native_recipient::management_owner(owner, socket_owner)
        || !crate::native_recipient::admits(
            offered, socket, true, false, crate::native_recipient::FrameKind::Ordinary,
        )
        || !crate::native_transport_identity::allows(socket_uid, current_uid, reply_uid, require_uid)
    {
        return Ok(None);
    }
    let Some((payload, encoded)) = encode(&replies) else { return Ok(None); };
    let ghost emitted_pair = (payload, encoded);
    if !crate::native_topic_policy::requires_mount_reply_publisher(response_topic.as_bytes()) {
        return Ok(None);
    }
    let (stamp, admit) = crate::kernel_reply_stamp::prepare_ipc(
        configured_publisher.as_ref(), presented_publisher.as_ref(),
        |expected: &u64, actual: &u64| -> (equal: bool)
            ensures equal == (*expected == *actual),
        { *expected == *actual },
    );
    if !admit || stamp.is_none() {
        return Ok(None);
    }
    let observed = (encoded.as_slice(), stamp.copied());
    if !crate::native_topic_policy::admits_mount_reply(
        &observed, response_topic.as_bytes(),
        |event: &(&[u8], Option<u64>)| -> (authentic: bool)
            ensures authentic == (configured_publisher.is_some() && event.1 == configured_publisher),
        { configured_publisher.is_some() && event.1 == configured_publisher },
    ) {
        return Ok(None);
    }
    let stamp = stamp.copied();
    if !crate::native_transport_identity::same_captured_uid(registered_uid, socket_uid) {
        return Ok(None);
    }
    let Some(mut queue) = crate::native_delivery_queue::bind_writer(registered_writer, handshake_writer, queue)
    else {
        return Ok(None);
    };
    let ghost pending = queue.contents();
    let ghost retained = queue.retained();
    assert(retained == initial_retained);
    let ghost published = (encoded, stamp);
    let principal_bytes = match offered.principal { Some(principal) => principal.len(), None => 0 };
    let charged = crate::native_delivery_queue::frame_charge(
        Some(payload.len()), response_topic.as_bytes().len(), principal_bytes,
    );
    if !queue.enqueue((encoded, stamp), charged, queue_slots, queue_budget, false) {
        return Ok(None);
    }

    // The queue lock serializes these transitions. A schedule entry selects
    // either another producer admission or one writer dequeue. Producers
    // append behind the refusal, or overflow closes the entire queue.
    assert(queue.contents() == pending.push((published, charged)));
    assert(queue.contents()[ahead as int] == (published, charged));
    let mut received = 0;
    let mut step = 0;
    while received < ahead || (step < enqueue_before_dequeue.len() && enqueue_before_dequeue[step])
        invariant
            received <= ahead,
            step <= enqueue_before_dequeue.len(),
            !queue.terminal(),
            (ahead - received) < queue.contents().len(),
            queue.contents()[ahead - received] == (published, charged),
            get.ensures((table, &retired), None),
            read_after.ensures((table, guard, &retired), None),
        decreases enqueue_before_dequeue.len() - step, ahead - received,
    {
        let ghost remaining = queue.contents();
        let arrival = if step < enqueue_before_dequeue.len() {
            let arrival = enqueue_before_dequeue[step];
            step += 1;
            arrival
        } else {
            false
        };
        if arrival {
            let Some((event, bytes, reply_overflow)) = arrivals.pop() else {
                return Ok(None);
            };
            if !queue.enqueue(event, bytes, queue_slots, queue_budget, reply_overflow) {
                assert(queue.terminal() && queue.contents().len() == 0);
                return Ok(None);
            }
            assert(queue.contents()[ahead - received] == remaining[ahead - received]);
        } else {
            assert(received < ahead);
            let receipt = queue.receive();
            assert(receipt matches crate::native_delivery_queue::Receipt::Event(_));
            assert(queue.contents()[ahead - received - 1] == remaining[ahead - received]);
            received += 1;
        }
    }
    assert(received == ahead);
    assert(queue.contents()[0] == (published, charged));
    // Check even under guest classification: mount replies are in the admin
    // namespace and already passed the separate kernel publisher check.
    let allows = |_: &(Vec<u8>, Option<u64>)| -> (allowed: bool)
        ensures allowed == !b"astrid.v1.response."@.is_prefix_of(response_topic.spec_bytes()),
    {
        !crate::native_topic_policy::requires_guest_response_ticket(true, response_topic.as_bytes())
    };
    let wrap = |event: (Vec<u8>, Option<u64>)| -> (admitted: ((Vec<u8>, Option<u64>), ()))
        ensures admitted.0 == event,
    { (event, ()) };
    let crate::native_delivery_queue::Selection::Event(((encoded, published_stamp), ())) =
        queue.receive_selected(allows).map_event(wrap)
    else {
        return Ok(None);
    };
    assert((encoded, published_stamp) == published);
    assert(retained + charged <= queue_budget);
    // A mount reply reaches the wire encoder without chat-payload rewriting.
    if crate::native_topic_policy::reconciles_stream(response_topic.as_bytes()) {
        return Ok(None);
    }
    let Some((prefix, body)) = crate::native_frame_segments::prepare_wire_body(encoded.as_slice())
    else { return Ok(None); };
    let Some((frame, used)) = write_scoped_mount_reply(&prefix, body, write_polls)
    else {
        return Ok(None);
    };
    if frame.next_write().is_some() {
        return Ok(None);
    }
    let Some(flushed) = flush_scoped_mount_reply(&frame, flush_polls) else {
        return Ok(None);
    };
    assert(flush_completed(flush_polls@, flushed as int));
    // The observed receive stream must contain the same prefix and body
    // accepted by the guarded writer, including the four header bytes.
    if bytes.len() < prefix.len() { return Ok(None); }
    let (received_prefix, _) = bytes.split_at(prefix.len());
    if received_prefix != prefix.as_slice() { return Ok(None); }
    assert(received_prefix@ =~= prefix@);
    let crate::native_frame_segments::Incoming::Complete { body, consumed } =
        crate::native_frame_segments::incoming(bytes, limit) else { return Ok(None); };
    if consumed != bytes.len() {
        return Ok(None);
    }
    if body != encoded.as_slice() {
        return Ok(None);
    }
    assert(body@ == encoded@);
    proof {
        assert(received_prefix@ == bytes@.take(4));
        assert(body@ == bytes@.skip(4));
        assert(bytes@ =~= prefix@ + encoded@);
    }
    assert(exists|header: [u8; 4], payload: Seq<u8>| bytes@ == header@ + payload
        && header@ == bytes@.take(4)
        && crate::native_frame_segments::declared(header@) == payload.len()) by {
        assert(crate::native_frame_segments::declared(prefix@) == encoded.len());
        assert(bytes@ == prefix@ + encoded@);
    }
    assert(mount_reply_frame_body(bytes, limit, body));
    assert(exists|n: int| 0 < n <= write_polls.len()
        && #[trigger] write_prefix_authorized(write_polls@, n)
        && write_prefix_bytes(write_polls@, n) == bytes.len()
        && write_prefix_segment_bounded(write_polls@, n, bytes.len() as int)
        && (forall|i: int| 1 <= i < n && #[trigger] write_polls@[i] is ProfileContended
            ==> !(write_polls@[i - 1] is ProfileContended))) by {
        assert(0 < used as int <= write_polls.len());
        assert(write_prefix_bytes(write_polls@, used as int) == (prefix@ + encoded@).len());
        assert(bytes.len() == 4 + body.len());
    };
    let Some(body) = complete_mount_reply_read(body, encoded.len(), read_chunks)
    else { return Ok(None); };
    let Some((parsed, reply_topic, payload)) = project_mount_reply_frame(
        body, decode,
        |frame: &'a ParsedMountReply<'a>| -> (topic: Option<&'a str>)
            ensures topic == Some(frame.0),
        { Some(frame.0) },
        |frame: &'a ParsedMountReply<'a>| -> (payload: Option<&'a (Option<&'a str>, RetiredMountReplies)>)
            ensures payload == Some(&frame.1),
        { Some(&frame.1) },
    ) else { return Ok(None); };
    let Some(payload) = crate::native_admin_reply::matching_payload(response_topic, reply_topic, payload)
    else { return Ok(None); };
    let Some(reply_topic) = reply_topic else { return Ok(None); };
    // The typed kernel retirement response is the bare payload. Its
    // flattened fields have no compatibility type tag.
    let wrapped = crate::native_admin_reply::compatibility_value(
        payload,
        |_: &'a (Option<&'a str>, RetiredMountReplies)| -> (tagged: bool)
            ensures !tagged,
        { false },
        |_: &'a (Option<&'a str>, RetiredMountReplies)| -> Option<&'a (Option<&'a str>, RetiredMountReplies)>
            requires false,
        { None },
    );
    assert(wrapped.is_none());
    let decoded = crate::native_admin_reply::decode_payload(
        payload, wrapped,
        |value: &'a (Option<&'a str>, RetiredMountReplies)| -> (out: Result<&'a (Option<&'a str>, RetiredMountReplies), ()>)
            ensures out == Ok(value),
        { Ok(value) },
    ).ok().unwrap();
    let reply_id = decoded.0;
    let received = &decoded.1;
    assert(reply_topic@ == response_topic@);
    let selected = crate::native_admin_reply::select_body(request_id, reply_id, received);
    let Some(selected) = selected else { return Ok(None); };
    assert(reply_id matches Some(id) && id@ == request_id@);
    assert(decode.ensures((body,), Ok(parsed)));
    assert(*selected == replies);
    // Return the selected client body. Equality to the writer's body is a
    // consequence of the checked correspondence, not the source of the result.
    let received = (selected.0.clone(), selected.1.clone(), selected.2.clone());
    assert(received == replies);
    assert(encode.ensures((&replies,), Some(emitted_pair)));
    assert(observed_decoded_mount_reply(
        bytes, limit, read_chunks@, response_topic, request_id, replies,
        initial_retained, queue_budget, principal_bytes, encode, decode,
    )) by {
        assert(decode.ensures((body,), Ok(parsed)));
        assert(encode.ensures((&replies,), Some(emitted_pair)));
    }
    Ok(Some(received))
}

// Use the same reply selection as the production management dispatcher.
fn render_retired_management_error<L>(outcome: Result<L, String>) -> (reply: Result<(), String>)
    requires outcome.is_err(),
    ensures reply == Err(outcome->Err_0),
{
    crate::mount_retirement::render_management_result(
        outcome,
        |_: L| -> (reply: Result<(), String>) requires false { Ok(()) },
        |error: String| -> (reply: Result<(), String>) ensures reply == Err(error) { Err(error) },
    )
}

}
