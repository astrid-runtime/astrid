use super::*;

verus! {

impl<T> MountReplyWake<T> {
    // A flush that was ready in the I/O schedule can still be refused by
    // the lifecycle gate before the adapter polls the transport.
    fn sealed_completion(cutoff: u64, now: u64, value: T) -> (wake: Self)
        ensures wake.sealed, !wake.cancelled, !wake.permits(),
            wake.completion() == Some(Ok(value)),
    {
        Self {
            renewals: Vec::new(),
            cutoff,
            cancelled: false,
            sealed: true,
            within_idle: true,
            now: Some(now),
            ready: Some(Ok(value)),
        }
    }

}

// Use the same frame loop with an already-ready flush whose wake seals the
// gate. If writes did not seal it, a seal here proves the entire frame had
// been accepted, but the client still cannot receive a flush success.
fn sealed_flush_withholds_completed_mount_reply(
    gate: &mut crate::runtime_work_state::State,
    initial_deadline: storage_callback::IdleDeadline<u64>,
    prefix: &[u8; 4], body: &[u8], writes: &[MountReplyWake<usize>],
    cutoff: u64, now: u64,
) -> (out: (Result<bool,u8>,Ghost<Seq<u8>>, Ghost<nat>))
    requires !old(gate).parts().0,
        forall|i: int| 0 <= i < writes@.len() ==> !#[trigger] writes@[i].seals(),
    ensures out.0 != Ok(true),
        final(gate).parts().0 ==> out.1@ == prefix@ + body@ && out.2@ == writes@.len(),
{
    let flush = MountReplyWake::sealed_completion(cutoff, now, ());
    let flushes = [flush];
    let result = flush_mount_reply_wakes(gate, initial_deadline, prefix, body, writes, &flushes);
    assert(flushes@[0].completion() == Some(Ok(())));
    assert(!flushes@[0].permits());
    result
}

// Even a completely written frame still needs an open work gate at flush.
pub(super) fn mount_reply_flush_requires_complete_frame<R, Flush>(
    prefix: &[u8; 4], body: &[u8], counts: &[usize],
    gate: &crate::runtime_work_state::State, flush: Flush,
) -> (receipt: Option<(R, Ghost<Seq<u8>>)>)
    where Flush: FnOnce() -> R,
    requires !gate.parts().0 ==> flush.requires(()),
    ensures receipt matches Some((result, sent)) ==>
        !gate.parts().0 && sent@ == prefix@ + body@ && flush.ensures((), result),
        gate.parts().0 ==> receipt.is_none(),
{
    let (complete, sent) = mount_reply_write_trace(prefix, body, counts)?;
    if !complete { return None; }
    let result = gate.while_open(flush)?;
    Some((result, sent))
}

}
