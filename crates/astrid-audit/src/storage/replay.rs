//! Bind append-intent replay and any conflict readback to one storage projection.
use vstd::prelude::*;

verus! {
pub(super) struct Projection<'a> {
    pub(super) namespace: &'a str,
    pub(super) key: &'a str,
    pub(super) expected: Option<&'a [u8]>,
    pub(super) next: &'a [u8],
}

impl<'a> Projection<'a> {
    pub(super) fn install<T, F>(&self, cas: F) -> (out: T)
        where F: FnOnce(&'a str, &'a str, Option<&'a [u8]>, &'a [u8]) -> T,
        requires cas.requires((self.namespace, self.key, self.expected, self.next)),
        ensures cas.ensures((self.namespace, self.key, self.expected, self.next), out),
    {
        cas(self.namespace, self.key, self.expected, self.next)
    }

    pub(super) fn read_after_conflict<T, F>(&self, swapped: bool, read: F) -> (out: Option<T>)
        where F: FnOnce(&'a str, &'a str) -> T,
        requires !swapped ==> read.requires((self.namespace, self.key)),
        ensures out.is_none() == swapped,
            out matches Some(value) ==> read.ensures((self.namespace, self.key), value),
    {
        if swapped { None } else { Some(read(self.namespace, self.key)) }
    }

    pub(super) fn confirms(&self, current: Option<&[u8]>) -> (matched: bool)
        ensures matched == (current matches Some(bytes) && bytes@ == self.next@),
    {
        let Some(bytes) = current else { return false; };
        if bytes.len() != self.next.len() { return false; }
        let mut i = 0;
        while i < bytes.len()
            invariant current == Some(bytes), i <= bytes.len(), bytes.len() == self.next.len(),
                forall|j: int| 0 <= j < i ==> bytes@[j] == self.next@[j],
            decreases bytes.len() - i,
        {
            if bytes[i] != self.next[i] { return false; }
            i = i.saturating_add(1);
        }
        assert(bytes@ =~= self.next@);
        true
    }
}
/// Keep a storage error intact and refuse a conflicting canonical projection.
pub(super) fn require_projection<E, Conflict:FnOnce()->E>(
    installed:Result<bool,E>, conflict:Conflict,
) -> (out:Result<(),E>)
    requires installed == Ok(false) ==> conflict.requires(()),
    ensures match installed {
        Ok(true) => out == Ok(()),
        Err(error) => out == Err(error),
        Ok(false) => out matches Err(error) && conflict.ensures((),error),
    },
{
    if installed? { Ok(()) } else { Err(conflict()) }
}

}
