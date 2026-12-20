//! Apply guarded native write results to the mount reply frame cursor.
use super::mount_socket_poll::{finish_mount_socket_observation, mount_write_backend_sample};
use vstd::prelude::*;

verus! {

/// Compose one scoped backend poll with the active frame cursor.
pub(crate) fn poll_mount_sync_segment<'a, Poll>(
    frame: &mut crate::native_frame_segments::FrameSegments<'a>,
    scope_live: bool, retired: bool, poll: Poll,
) -> (status: Option<Result<Option<crate::native_frame_segments::WriteProgress>, u8>>)
    where Poll: FnOnce(&'a [u8]) -> Result<Option<usize>, u8>,
    requires
        forall|bytes: &'a [u8]| scope_live && !retired && bytes.len() > 0
            && bytes.len() == old(frame).offered()
            && bytes@ == old(frame).remaining().take(bytes.len() as int)
            ==> #[trigger] poll.requires((bytes,)),
    ensures
        status.is_some() == (scope_live && !retired && old(frame).remaining().len() > 0),
        status == Some(Ok(None)) ==> exists|bytes: &'a [u8]|
            #[trigger] poll.ensures((bytes,), Ok(None))
            && bytes.len() == old(frame).offered()
            && bytes@ == old(frame).remaining().take(bytes.len() as int),
        forall|error: u8| status == Some(Err(error)) ==> exists|bytes: &'a [u8]|
            #[trigger] poll.ensures((bytes,), Err(error))
            && bytes.len() == old(frame).offered()
            && bytes@ == old(frame).remaining().take(bytes.len() as int),
        final(frame).remaining() == old(frame).remaining()
            || (status matches Some(Ok(Some(crate::native_frame_segments::WriteProgress::Advanced)))),
        !(status matches Some(Ok(Some(crate::native_frame_segments::WriteProgress::Advanced))))
            ==> final(frame).prefix_remaining() == old(frame).prefix_remaining(),
        status matches Some(Ok(Some(crate::native_frame_segments::WriteProgress::Advanced))) ==>
            exists|bytes: &'a [u8], count: usize| #[trigger] poll.ensures((bytes,), Ok(Some(count)))
                && bytes.len() == old(frame).offered()
                && bytes@ == old(frame).remaining().take(bytes.len() as int)
                && 0 < count <= bytes.len()
                && final(frame).prefix_remaining() == if count <= old(frame).prefix_remaining() {
                    old(frame).prefix_remaining() - count
                } else { old(frame).prefix_remaining() as int }
                && old(frame).remaining() == bytes@.take(count as int) + final(frame).remaining(),
{
    let bytes = frame.next_write()?;
    let poll_witness = Ghost(poll);
    let decision = finish_mount_socket_observation(
        Ok(scope_live), retired, false,
        || -> (observed: (Result<Option<usize>, u8>, bool))
            requires poll.requires((bytes,)),
            ensures poll.ensures((bytes,), observed.0), !observed.1,
        { (crate::native_transport_identity::write_offered_socket_slice(bytes, poll), false) },
    );
    let result = mount_write_backend_sample::<Poll>(bytes, decision, poll_witness)?;
    let ghost sample = result;
    let outcome = update_mount_write_cursor(frame, bytes, result);
    proof {
        if outcome.is_some() {
            assert(poll.ensures((bytes,), sample));
        }
    }
    outcome
}

/// Apply a backend sample to the exact offered cursor position. A scoped
/// refusal is filtered before this step, so only backend completion counts.
pub(crate) fn update_mount_write_cursor<'a>(
    frame: &mut crate::native_frame_segments::FrameSegments<'a>,
    bytes: &'a [u8], result: Result<Option<usize>, u8>,
) -> (status: Option<Result<Option<crate::native_frame_segments::WriteProgress>, u8>>)
    requires
        bytes.len() == old(frame).offered(),
        bytes@ == old(frame).remaining().take(bytes.len() as int),
    ensures
        status.is_some(),
        status == Some(Ok(None)) ==> result == Ok(None),
        forall|error: u8| status == Some(Err(error)) ==> result == Err(error),
        result == Ok(None) ==> status == Some(Ok(None)),
        forall|error: u8| result == Err(error) ==> status == Some(Err(error)),
        forall|count: usize| result == Ok(Some(count)) ==> match status {
            Some(Ok(Some(crate::native_frame_segments::WriteProgress::Advanced))) => 0 < count <= bytes.len(),
            Some(Ok(Some(crate::native_frame_segments::WriteProgress::WriteZero))) => count == 0,
            Some(Ok(Some(crate::native_frame_segments::WriteProgress::BeyondOffer))) => count > bytes.len(),
            _ => false,
        },
        final(frame).remaining() == old(frame).remaining()
            || (status matches Some(Ok(Some(crate::native_frame_segments::WriteProgress::Advanced)))),
        !(status matches Some(Ok(Some(crate::native_frame_segments::WriteProgress::Advanced))))
            ==> final(frame).prefix_remaining() == old(frame).prefix_remaining(),
        status matches Some(Ok(Some(crate::native_frame_segments::WriteProgress::Advanced))) ==>
            (exists|count: usize| result == Ok(Some(count))
                && 0 < count <= bytes.len()
                && final(frame).prefix_remaining() == if count <= old(frame).prefix_remaining() {
                    old(frame).prefix_remaining() - count
                } else { old(frame).prefix_remaining() as int }
                && old(frame).remaining() == bytes@.take(count as int) + final(frame).remaining()),
{
    match result {
        Ok(Some(count)) => {
            let completed = frame.complete_write_result::<u8>(bytes, Ok(count));
            let Ok(progress) = completed else { return None; };
            Some(Ok(Some(progress)))
        },
        Ok(None) => {
            Some(Ok(None))
        },
        Err(error) => {
            let completed = frame.complete_write_result(bytes, Err(error));
            assert(completed == Err(error));
            let Err(failure) = completed else { return None; };
            Some(Err(failure))
        },
    }
}

}
