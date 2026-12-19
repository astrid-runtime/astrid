//! Read the exact retained byte interval for a persistent process cursor.
use std::collections::VecDeque;
use vstd::prelude::*;

use super::spawn_admission;

verus! {

/// Build reader inputs only when both handles were acquired.
pub(crate) fn pipe_pair<Out,Err>(
    stdout:Option<Out>, stderr:Option<Err>,
) -> (out:Option<(Out,Err)>)
    ensures out == match (stdout,stderr) {
        (Some(stdout),Some(stderr)) => Some((stdout,stderr)),
        _ => None,
    },
{
    Some((stdout?,stderr?))
}

/// Deliver each original typed descriptor to its corresponding reader.
pub(super) fn start_readers<S,Out,Err,A,B,C,D>(
    core:&S, pipes:(Out,Err), stdout:A, stderr:B,
) -> (out:(C,D))
    where A:FnOnce(&S,Out)->C, B:FnOnce(&S,Err)->D,
    requires stdout.requires((core,pipes.0)), stderr.requires((core,pipes.1)),
    ensures stdout.ensures((core,pipes.0),out.0), stderr.ensures((core,pipes.1),out.1),
{
    (stdout(core,pipes.0),stderr(core,pipes.1))
}

/// Publish clean EOF only for the selected stream and only on a successful zero-byte read.
pub(super) fn observe_eof<E>(
    stdout:&mut bool, stderr:&mut bool, want_stdout:bool, observation:Result<usize,E>,
)
    ensures *final(stdout) == (*old(stdout) || (want_stdout && observation == Ok(0))),
        *final(stderr) == (*old(stderr) || (!want_stdout && observation == Ok(0))),
{
    if matches!(observation, Ok(0)) {
        if want_stdout { *stdout = true; }
        else { *stderr = true; }
    }
}

/// A clean end requires confirmed exit, the selected pipe's EOF, and cursor completion.
pub(super) fn drained(exited:bool, clean_eof:bool, next:u64, end:u64) -> (out:bool)
    ensures out == (exited && clean_eof && next >= end),
{
    exited && clean_eof && next >= end
}

/// Borrow the exact initialized prefix reported by the pipe read.
pub(super) fn read_prefix(chunk:&[u8], count:usize) -> (out:Option<&[u8]>)
    ensures if count <= chunk@.len() {
        out matches Some(bytes) && bytes@ == chunk@.take(count as int)
    } else {
        out.is_none()
    },
{
    let (bytes, _) = chunk.split_at_checked(count)?;
    assert(bytes@ =~= chunk@.take(count as int));
    Some(bytes)
}

/// Carry the selected stream and its initialized bytes together through publication.
pub(super) fn route_prefix(chunk:&[u8], count:usize, stdout:bool)
    -> (out:Option<(bool,&[u8])>)
    ensures if count <= chunk@.len() {
        out matches Some((direction,bytes)) && direction == stdout && bytes@ == chunk@.take(count as int)
    } else {
        out.is_none()
    },
{
    let bytes = read_prefix(chunk,count)?;
    Some((stdout,bytes))
}

/// A backpressured chunk leaves the ring unchanged. Otherwise retain the newest bytes.
pub(super) fn append(buffer:&mut VecDeque<u8>, incoming:&[u8], capacity:usize, backpressure:bool)
    -> (out:Option<usize>)
    ensures ({
        let joined = old(buffer)@ + incoming@;
        if backpressure && joined.len() > capacity {
            out.is_none() && final(buffer)@ == old(buffer)@
        } else {
            let evicted = if joined.len() > capacity { (joined.len() - capacity) as int } else { 0 };
            out matches Some(count) && count == evicted && final(buffer)@ == joined.skip(evicted)
        }
    }),
{
    let before = buffer.len();
    if backpressure && (before > capacity || incoming.len() > capacity - before) {
        return None;
    }
    Some(spawn_admission::append_log_bytes(buffer,incoming,capacity))
}

/// Consume the retained bytes and advance their absolute cursor without wrapping.
pub(super) fn drain(buffer:&mut VecDeque<u8>, front:&mut u64) -> (out:Vec<u8>)
    ensures out@ == old(buffer)@, final(buffer)@.len() == 0,
        *final(front) == if *old(front) + out@.len() > u64::MAX {
            u64::MAX as int
        } else {
            *old(front) + out@.len()
        },
{
    let out = spawn_admission::drain_log_bytes(buffer);
    *front = front.saturating_add(out.len() as u64);
    out
}

/// Drain and return the original standard streams in their respective positions.
pub(super) fn drain_pair(
    stdout:&mut VecDeque<u8>, stdout_front:&mut u64,
    stderr:&mut VecDeque<u8>, stderr_front:&mut u64,
) -> (out:(Vec<u8>,Vec<u8>))
    ensures out.0@ == old(stdout)@, out.1@ == old(stderr)@,
        final(stdout)@.len() == 0, final(stderr)@.len() == 0,
        *final(stdout_front) == if *old(stdout_front) + out.0@.len() > u64::MAX {
            u64::MAX as int
        } else {
            *old(stdout_front) + out.0@.len()
        },
        *final(stderr_front) == if *old(stderr_front) + out.1@.len() > u64::MAX {
            u64::MAX as int
        } else {
            *old(stderr_front) + out.1@.len()
        },
{
    let stdout = drain(stdout,stdout_front);
    let stderr = drain(stderr,stderr_front);
    (stdout,stderr)
}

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
