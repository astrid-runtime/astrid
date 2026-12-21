//! Carry the selected transport and bound reply together to the writer.
#[cfg(any(unix, windows, verus_keep_ghost))]
use super::{
    BoundReply, EncodeReplyError, EncodedReply, StorageFilesystemReply,
    StorageFilesystemResponseV1, StorageFilesystemResponseV2, encode_reply_frame,
};
#[cfg(any(unix, windows, verus_keep_ghost))]
use vstd::prelude::*;

#[cfg(any(unix, windows, verus_keep_ghost))]
verus! {

pub(crate) struct SelectedConnectionReply<S, L, R> {
    stream: S,
    reply: BoundReply<L, R>,
}

impl<S, L, R> SelectedConnectionReply<S, L, R> {
    pub(crate) closed spec fn selection(self) -> (S, BoundReply<L, R>) {
        (self.stream, self.reply)
    }

    pub(super) fn new(stream: S, reply: BoundReply<L, R>) -> (selected: Self)
        ensures selected.selection() == (stream, reply),
    {
        Self { stream, reply }
    }

    pub(crate) fn into_parts(self) -> (parts: (S, BoundReply<L, R>))
        ensures parts == self.selection(),
    {
        (self.stream, self.reply)
    }
}

/// An encoded frame may be written only through its selected transport.
pub(crate) struct SelectedConnectionFrame<S, L> {
    stream: S,
    frame: EncodedReply<L>,
}

impl<S, L> SelectedConnectionFrame<S, L> {
    pub(crate) closed spec fn selection(self) -> (S, EncodedReply<L>) {
        (self.stream, self.frame)
    }

    #[cfg(test)]
    pub(crate) fn for_test(stream: S, frame: EncodedReply<L>) -> Self {
        Self { stream, frame }
    }

    pub(crate) fn into_parts(self) -> (parts: (S, EncodedReply<L>))
        ensures parts == self.selection(),
    {
        (self.stream, self.frame)
    }
}

impl<S, L> SelectedConnectionReply<S, L, StorageFilesystemReply> {
    pub(crate) fn encode<E, V1, V2>(
        self, stale: &str, v1: V1, v2: V2, limit: usize,
    ) -> (out: Result<SelectedConnectionFrame<S, L>, EncodeReplyError<E>>)
        where
            V1: FnOnce(StorageFilesystemResponseV1) -> Result<Vec<u8>, E>,
            V2: FnOnce(StorageFilesystemResponseV2) -> Result<Vec<u8>, E>,
        requires match self.selection().1.binding().1 {
            StorageFilesystemReply::V1(frame) => v1.requires((frame,)),
            StorageFilesystemReply::V2(frame) => v2.requires((frame,)),
        },
        ensures out matches Ok(result) ==> {
            let (stream, encoded) = result.selection();
            let (selected, bound) = self.selection();
            let (lease, reply) = bound.binding();
            &&& stream == selected && encoded.lease == lease
            &&& encoded.requires_live == reply.needs_live_lease(stale)
            &&& encoded.body@.len() <= limit
            &&& encoded.body@.len() <= u32::MAX as int
            &&& encoded.prefix@ == super::frame_prefix(encoded.body@.len() as u32)
            &&& match reply {
                StorageFilesystemReply::V1(frame) => v1.ensures((frame,), Ok(encoded.body)),
                StorageFilesystemReply::V2(frame) => v2.ensures((frame,), Ok(encoded.body)),
            }
        },
    {
        let (stream, bound) = self.into_parts();
        let frame = encode_reply_frame(bound, stale, v1, v2, limit)?;
        Ok(SelectedConnectionFrame { stream, frame })
    }
}

}
