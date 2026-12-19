//! Position the history scan after the previous page's boundary.
use vstd::prelude::*;

verus! {
pub(super) fn run_position(last: Option<u64>, count: usize, ts: u64) -> (next: usize)
    ensures next as int == if last == Some(ts) {
        if count == usize::MAX { count as int } else { count as int + 1 }
    } else { 1int },
{
    match last {
        Some(t) if t == ts => count.saturating_add(1),
        _ => 1,
    }
}

/// Identity cursors discard the anchor itself. Legacy cursors count all
/// stable-filter matches in the timestamp run, including hidden rows.
#[derive(Clone, Copy)]
pub(super) enum Boundary {
    Beginning,
    Seeking(u128),
    AfterAnchor,
    Legacy(u64, usize),
}

impl Boundary {
    pub(super) fn new(anchor: Option<u128>, timestamp: Option<u64>, offset: usize) -> (b: Self)
        ensures b == match anchor {
            Some(id) => Self::Seeking(id),
            None => match timestamp { Some(t) => Self::Legacy(t, offset), None => Self::Beginning },
        },
    {
        match anchor {
            Some(id) => Self::Seeking(id),
            None => match timestamp { Some(t) => Self::Legacy(t, offset), None => Self::Beginning },
        }
    }

    pub(super) fn consider(&mut self, id: u128, ts: u64, position: usize) -> (after: bool)
        ensures
            after == match *old(self) {
                Self::Beginning | Self::AfterAnchor => true,
                Self::Seeking(_) => false,
                Self::Legacy(t, offset) => ts < t || (ts == t && position > offset),
            },
            *final(self) == match *old(self) {
                Self::Seeking(anchor) if id == anchor => Self::AfterAnchor,
                previous => previous,
            },
    {
        match *self {
            Self::Seeking(anchor) => {
                if anchor == id { *self = Self::AfterAnchor; }
                false
            },
            Self::Legacy(t, offset) => ts < t || (ts == t && position > offset),
            Self::Beginning | Self::AfterAnchor => true,
        }
    }

    pub(super) fn missing_anchor(&self) -> (missing: bool)
        ensures missing == (*self is Seeking),
    {
        matches!(self, Self::Seeking(_))
    }
}
}
