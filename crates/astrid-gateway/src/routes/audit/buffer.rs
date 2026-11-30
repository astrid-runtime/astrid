//! Buffer admitted rows and remember the exact row used for continuation.
use super::{page, position::Boundary};
use vstd::prelude::*;

verus! {
pub(super) open spec fn narrows(previous: Option<&str>, current: Option<&str>) -> bool {
    previous matches Some(p) ==> (current matches Some(c) && p@ == c@)
}

pub(super) fn continues(previous: Option<&str>, current: Option<&str>) -> (ok: bool)
    ensures ok == narrows(previous, current),
{
    match previous {
        None => true,
        Some(p) => match current { Some(c) => p == c, None => false },
    }
}

#[derive(Clone, Copy)]
pub(super) struct Coordinate {
    pub(super) id: u128,
    pub(super) timestamp: u64,
    pub(super) offset: usize,
}

pub(super) struct Buffer<'a, R> {
    pub(super) rows: Vec<R>,
    pub(super) last: Option<(Coordinate, Option<&'a str>)>,
    pub(super) continuation: bool,
    pub(super) limit: usize,
    pub(super) scope: Option<&'a str>,
}

impl<'a, R> Buffer<'a, R> {
    pub(super) fn new(limit: usize, scope: Option<&'a str>) -> (b: Self)
        ensures b.rows@ == Seq::<R>::empty(), b.last.is_none(), !b.continuation, b.limit == limit, b.scope == scope,
    {
        Self { rows: Vec::new(), last: None, continuation: false, limit, scope }
    }

    /// Return true when the first candidate beyond a full page ends the walk.
    pub(super) fn consider<F: Fn(&R) -> Option<&str>>(
        &mut self, boundary: &mut Boundary, at: Coordinate, row: R,
        filter: Option<&'a str>, owner: F,
    ) -> (result: Result<bool, ()>)
        requires filter.is_some() ==> owner.requires((&row,)),
        ensures
            final(self).limit == old(self).limit,
            result.is_err() == !narrows(old(self).scope, filter),
            result.is_err() ==> (*final(self) == *old(self) && *final(boundary) == *old(boundary)),
            result.is_ok() ==> final(self).scope == filter,
            result.is_ok() ==> *final(boundary) == match *old(boundary) {
                Boundary::Seeking(anchor) if anchor == at.id => Boundary::AfterAnchor,
                previous => previous,
            },
            result matches Ok(stop) ==> ({
                let after = match *old(boundary) {
                    Boundary::Seeking(_) => false,
                    Boundary::Legacy(t, n) => at.timestamp < t || (at.timestamp == t && at.offset > n),
                    _ => true,
                };
                let added = final(self).rows.len() > old(self).rows.len();
                &&& stop == (after && old(self).rows.len() >= old(self).limit)
                &&& ((!after || stop) ==> !added)
                &&& ((after && !stop && filter.is_none()) ==> added)
                &&& (filter matches Some(p) ==> (after && !stop) ==> exists |field: Option<&str>|
                    owner.ensures((&row,), field) && (added == (field matches Some(v) && v@ == p@)))
                &&& final(self).rows@ == if added { old(self).rows@.push(row) } else { old(self).rows@ }
                &&& (added ==> final(self).last == Some((at, filter)))
                &&& (!added ==> final(self).last == old(self).last)
                &&& final(self).continuation == (old(self).continuation || (after && !added))
            }),
    {
        if !continues(self.scope, filter) { return Err(()); }
        self.scope = filter;
        if !boundary.consider(at.id, at.timestamp, at.offset) { return Ok(false); }
        if page::full(&self.rows, self.limit) {
            self.continuation = true;
            return Ok(true);
        }
        if page::append(&mut self.rows, row, filter, owner) {
            self.last = Some((at, filter));
        } else {
            self.continuation = true;
        }
        Ok(false)
    }

    pub(super) fn finish(self) -> (result: (Vec<R>, Option<(Coordinate, Option<&'a str>)>))
        ensures result.0 == self.rows, result.1 == if self.rows.len() == self.limit && self.continuation {
            self.last
        } else { None },
    {
        let cursor = if self.rows.len() == self.limit && self.continuation { self.last } else { None };
        (self.rows, cursor)
    }
}
}
