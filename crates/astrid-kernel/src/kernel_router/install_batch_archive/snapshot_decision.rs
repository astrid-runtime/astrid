//! Return the original copied archive only when the measured length agrees.
use vstd::prelude::*;

verus! {

pub(crate) const MAX_SOURCE_BYTES: u64 = 64 * 1024 * 1024;

pub(super) fn read_limit(measured: u64) -> (out: Option<u64>)
    ensures out == if measured <= MAX_SOURCE_BYTES { Some((measured + 1) as u64) } else { None },
{
    if measured <= MAX_SOURCE_BYTES {
        Some(measured.saturating_add(1))
    } else {
        None
    }
}

pub(super) fn accept<T>(measured: u64, copied: u64, snapshot: T) -> (out: Option<T>)
    ensures out == (if measured == copied { Some(snapshot) } else { None }),
{
    if measured == copied { Some(snapshot) } else { None }
}

pub(super) fn queued_read<T, F: FnOnce() -> T>(waiting: bool, read: F) -> (out: Option<T>)
    requires waiting ==> read.requires(()),
    ensures !waiting ==> out.is_none(),
        waiting ==> (out matches Some(value) && read.ensures((), value)),
{
    if waiting { Some(read()) } else { None }
}

}
