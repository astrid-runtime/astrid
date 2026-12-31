//! Buffer admitted rows and remember the exact row used for continuation.
use super::{
    page,
    position::{self, Boundary},
};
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

type Continuation<'a> = (Coordinate, Option<&'a str>);

pub(super) struct Buffer<'a, R> {
    pub(super) boundary: Boundary,
    pub(super) previous_ts: Option<u64>,
    pub(super) position: usize,
    pub(super) rows: Vec<R>,
    pub(super) last: Option<Continuation<'a>>,
    pub(super) continuation: bool,
    pub(super) limit: usize,
    pub(super) scope: Option<&'a str>,
}

impl<'a, R> Buffer<'a, R> {
    pub(super) fn new(limit: usize, scope: Option<&'a str>, boundary: Boundary) -> (b: Self)
        ensures b.rows@ == Seq::<R>::empty(), b.last.is_none(), !b.continuation, b.limit == limit, b.scope == scope,
            b.boundary == boundary, b.previous_ts.is_none(), b.position == 0,
    {
        Self { boundary, previous_ts: None, position: 0, rows: Vec::new(), last: None, continuation: false, limit, scope }
    }

    /// Observe policy narrowing without adding a row to the cursor's position.
    pub(super) fn restrict_scope(&mut self, filter: Option<&'a str>) -> (result: Result<(), ()>)
        ensures
            if narrows(old(self).scope, filter) {
                result.is_ok() && *final(self) == Self { scope: filter, ..*old(self) }
            } else { result.is_err() && *final(self) == *old(self) },
    {
        if !continues(self.scope, filter) { return Err(()); }
        self.scope = filter;
        Ok(())
    }

    /// Return true when the first candidate beyond a full page ends the walk.
    pub(super) fn consider<F: Fn(&R) -> Option<&str>>(
        &mut self, id: u128, timestamp: u64, row: R,
        filter: Option<&'a str>, owner: F,
    ) -> (result: Result<bool, ()>)
        requires filter.is_some() ==> owner.requires((&row,)),
        ensures
            final(self).limit == old(self).limit,
            result.is_err() == !narrows(old(self).scope, filter),
            result.is_err() ==> *final(self) == *old(self),
            result.is_ok() ==> final(self).scope == filter,
            result.is_ok() ==> final(self).previous_ts == Some(timestamp),
            result.is_ok() ==> final(self).position as int == if old(self).previous_ts == Some(timestamp) {
                if old(self).position == usize::MAX { usize::MAX as int } else { old(self).position as int + 1 }
            } else { 1int },
            result.is_ok() ==> final(self).boundary == match old(self).boundary {
                Boundary::Seeking(anchor) if anchor == id => Boundary::AfterAnchor,
                previous => previous,
            },
            result matches Ok(stop) ==> ({
                let at = Coordinate { id, timestamp, offset: final(self).position };
                let after = match old(self).boundary {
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
        self.restrict_scope(filter)?;
        self.position = position::run_position(self.previous_ts, self.position, timestamp);
        self.previous_ts = Some(timestamp);
        let at = Coordinate { id, timestamp, offset: self.position };
        if !self.boundary.consider(id, timestamp, at.offset) { return Ok(false); }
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

    pub(super) fn finish(self) -> (out: Option<(Vec<R>, Option<Continuation<'a>>)>)
        ensures
            out.is_none() == (self.boundary is Seeking),
            out matches Some(result) ==> (result.0 == self.rows && result.1 == if self.rows.len() == self.limit && self.continuation {
                self.last
            } else { None }),
    {
        if self.boundary.missing_anchor() { return None; }
        let cursor = if self.rows.len() == self.limit && self.continuation { self.last } else { None };
        Some((self.rows, cursor))
    }
}
}
