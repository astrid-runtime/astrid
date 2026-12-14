//! Read the exact retained byte interval for a persistent process cursor.
use std::collections::VecDeque;
use vstd::prelude::*;

verus! {

pub(super) fn select<'a, T>(stdout: &'a T, stderr: &'a T, want_stdout: bool) -> (out: &'a T)
    ensures out == if want_stdout { stdout } else { stderr },
{
    if want_stdout { stdout } else { stderr }
}

pub(super) fn read(
    buffer: &VecDeque<u8>,
    front: u64,
    cursor: Option<u64>,
    max: usize,
) -> (out: (Vec<u8>, u64, u64))
    ensures ({
        let length = buffer@.len() as int;
        let requested = match cursor { Some(offset) => offset, None => front };
        let available = if length > u64::MAX - front { u64::MAX - front } else { length };
        let relative = if requested <= front { 0 }
            else if requested - front >= available { available }
            else { requested - front };
        let count = if available - relative > max { max as int } else { available - relative };
        out.0@ == buffer@.subrange(relative as int, (relative + count) as int)
            && out.1 == front + relative + count
            && out.2 == if requested < front { front - requested } else { 0 }
    }),
{
    let requested = match cursor { Some(offset) => offset, None => front };
    let available = (buffer.len() as u64).min(u64::MAX.saturating_sub(front)) as usize;
    let relative = requested.saturating_sub(front).min(available as u64) as usize;
    let count = (available - relative).min(max);
    let mut data = Vec::with_capacity(count);
    let mut i = 0;
    while i < count
        invariant
            relative + count <= buffer@.len(),
            relative + count <= usize::MAX,
            i <= count,
            data@ == buffer@.subrange(relative as int, (relative + i) as int),
        decreases count - i,
    {
        data.push(buffer[relative + i]);
        i += 1;
        assert(data@ =~= buffer@.subrange(relative as int, (relative + i) as int));
    }
    let next = front + relative as u64 + count as u64;
    (data, next, front.saturating_sub(requested))
}

}
