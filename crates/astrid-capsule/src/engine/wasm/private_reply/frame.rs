//! Host frame ownership shared by the runtime hook and the proof harness.

use vstd::prelude::*;

verus! {
pub(super) struct Frame<Permit> {
    depth: usize,
    pending: Option<(usize, Permit)>,
}

impl<Permit> Frame<Permit> {
    pub(super) closed spec fn level(&self) -> usize { self.depth }

    pub(super) closed spec fn bound(&self) -> Option<(usize, Permit)> { self.pending }

    pub(super) closed spec fn valid(&self) -> bool {
        match self.pending {
            None => true,
            Some((owner, _)) => 0 < owner <= self.depth,
        }
    }

    fn new() -> (frame: Self)
        ensures frame.valid(), frame.level() == 0, frame.bound().is_none(),
    {
        Self { depth: 0, pending: None }
    }

    pub(super) fn enter(&mut self) -> (entered: bool)
        requires old(self).valid(),
        ensures
            final(self).valid(),
            final(self).bound() == old(self).bound(),
            entered == (old(self).level() < usize::MAX),
            final(self).level() as int == old(self).level() as int + if entered { 1int } else { 0int },
    {
        if let Some(next) = self.depth.checked_add(1) {
            self.depth = next;
            true
        } else {
            false
        }
    }

    pub(super) fn bind(&mut self, permit: Permit) -> (bound: bool)
        requires old(self).valid(),
        ensures
            final(self).valid(),
            final(self).level() == old(self).level(),
            bound == (old(self).level() > 0 && old(self).bound().is_none()),
            final(self).bound() == if bound { Some((old(self).level(), permit)) } else { old(self).bound() },
    {
        if self.depth == 0 || self.pending.is_some() {
            return false;
        }
        self.pending = Some((self.depth, permit));
        true
    }

    pub(super) fn at_root(&self) -> (clear: bool)
        requires self.valid(),
        ensures clear == (self.level() == 0), clear ==> self.bound().is_none(),
    {
        self.depth == 0
    }

    pub(super) fn permit(&self) -> (permit: Option<&Permit>)
        ensures match self.bound() {
            None => permit.is_none(),
            Some((_, value)) => permit matches Some(found) && *found == value,
        },
    {
        match &self.pending {
            Some((_, permit)) => Some(permit),
            None => None,
        }
    }

    pub(super) fn leave(&mut self) -> (out: Result<Option<Permit>, ()>)
        requires old(self).valid(),
        ensures
            final(self).valid(),
            match out {
                Err(()) => old(self).level() == 0 && final(self).level() == 0
                    && final(self).bound() == old(self).bound(),
                Ok(released) => final(self).level() as int == old(self).level() as int - 1
                    && match old(self).bound() {
                        None => final(self).bound().is_none() && released.is_none(),
                        Some((owner, permit)) => if owner == old(self).level() {
                            final(self).bound().is_none() && released == Some(permit)
                        } else {
                            final(self).bound() == old(self).bound() && released.is_none()
                        },
                    },
            },
    {
        let Some(parent) = self.depth.checked_sub(1) else {
            return Err(());
        };
        let release = match self.pending.take() {
            Some((owner, permit)) if owner == self.depth => Some(permit),
            pending => {
                self.pending = pending;
                None
            },
        };
        self.depth = parent;
        Ok(release)
    }
}
}

impl<Permit> Default for Frame<Permit> {
    fn default() -> Self {
        Self::new()
    }
}
