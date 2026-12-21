//! Compose partial transport progress with the mount lease fence.
use crate::runtime_work_state::State;
use vstd::prelude::*;

verus! {

// A successful prefix poll accepted by the transport does not authorize
// another poll for the body after this lease's fence has closed.
fn seal_between_reply_polls<T, U, P: FnOnce() -> T, B: FnOnce() -> U>(
    state: &mut State, prefix: P, body: B,
) -> (result: Option<T>)
    requires !old(state).parts().0, prefix.requires(()),
    ensures final(state).parts() == (true, old(state).parts().1),
        result matches Some(value) && prefix.ensures((), value),
{
    let prefix_result = state.while_open(prefix);
    state.close();
    let body_result = state.while_open(body);
    assert(body_result.is_none());
    prefix_result
}

// Exercise the actual frame cursor with a partially accepted prefix, then
// close the same work gate before offering another part or flushing.
fn seal_after_mount_reply_progress<T, W, F>(
    state: &mut State, prefix: &[u8; 4], body: &[u8], written: usize,
    write: W, flush: F,
) -> (result: Option<(Option<T>, Option<T>)>)
    where W: FnOnce(&[u8]) -> T, F: FnOnce() -> T,
    requires !old(state).parts().0, 0 < written <= 4,
        forall|bytes: &[u8]| write.requires((bytes,)),
    ensures final(state).parts() == (true, old(state).parts().1),
        result == Some((None, None)),
{
    let cursor = crate::storage_callback::ReplyCursor::new(prefix, body);
    assert(cursor.offered_len() == 4);
    let advanced = cursor.advance(written);
    state.close();
    let remaining = advanced?.next();
    let write_result = match remaining {
        Some(bytes) => state.while_open(|| write(bytes)),
        None => None,
    };
    let flush_result = state.while_open(flush);
    Some((write_result, flush_result))
}

// A write result belongs to the exact slice offered while the gate was
// held. Sealing before local cursor accounting does not discard that result.
fn account_mount_write_across_seal<'a, Write, Next>(
    gate: &mut State, cursor: crate::storage_callback::ReplyCursor<'a>,
    write: Write, next: Next, seal_before_accounting: bool,
) -> (out: Option<crate::storage_callback::ReplyCursor<'a>>)
    where Write: FnOnce(&'a [u8]) -> usize, Next: FnOnce() -> (),
    requires
        !old(gate).parts().0,
        forall|bytes: &'a [u8]| bytes@ == cursor.remaining().take(cursor.offered_len() as int)
            && bytes@.len() == cursor.offered_len() ==> write.requires((bytes,)),
    ensures
        final(gate).parts() == (true, old(gate).parts().1),
        cursor.remaining().len() > 0 ==> exists|bytes: &'a [u8], count: usize|
            #[trigger] write.ensures((bytes,), count)
            && bytes@ == cursor.remaining().take(cursor.offered_len() as int)
            && bytes@.len() == cursor.offered_len()
            && out.is_some() == (0 < count <= bytes@.len()),
        out matches Some(advanced) ==> exists|bytes: &'a [u8], count: usize|
            #[trigger] write.ensures((bytes,), count)
            && bytes@ == cursor.remaining().take(cursor.offered_len() as int)
            && bytes@.len() == cursor.offered_len()
            && 0 < count <= bytes@.len()
            && advanced.remaining() == cursor.remaining().skip(count as int),
{
    let advanced = match cursor.next() {
        None => {
            gate.close();
            None
        },
        Some(offered) => {
            let written = gate.while_open(|| -> (count: usize)
                ensures write.ensures((offered,), count)
            { write(offered) }).unwrap();
            if seal_before_accounting {
                gate.close();
            }
            let advanced = cursor.accept_write(written).ok();
            proof {
                assert(advanced.is_some() == (0 < written <= offered@.len()));
                assert(exists|bytes: &'a [u8], count: usize|
                    #[trigger] write.ensures((bytes,), count)
                    && bytes@ == cursor.remaining().take(cursor.offered_len() as int)
                    && bytes@.len() == cursor.offered_len()
                    && advanced.is_some() == (0 < count <= bytes@.len())) by {
                    assert(write.ensures((offered,), written));
                }
            }
            if !seal_before_accounting {
                gate.close();
            }
            advanced
        },
    };
    let denied = gate.while_open(next);
    assert(denied.is_none());
    advanced
}


}
