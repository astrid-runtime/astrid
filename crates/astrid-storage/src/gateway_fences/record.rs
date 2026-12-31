//! Bind epoch reads, CAS replacements, and fail-closed writes to one KV record.
use super::epoch;
use vstd::prelude::*;

verus! {
/// Fixed host-only namespace for gateway revocation state.
pub const REVOCATION_NAMESPACE: &str = "system:gateway:revocations";
/// Tie the recovery request to the same namespace as the point writers.
pub fn scan<T,V,F>(visit: V, fetch: F) -> (out: T)
    where F: FnOnce(&'static str, V) -> T,
    requires fetch.requires((REVOCATION_NAMESPACE, visit)),
    ensures fetch.ensures((REVOCATION_NAMESPACE, visit), out),
{
    fetch(REVOCATION_NAMESPACE, visit)
}

/// Decode an epoch from the fixed revocation namespace.
#[must_use]
pub fn decode_row(namespace: &str, value: &[u8]) -> (out: Option<u64>)
    ensures out == if namespace@ == REVOCATION_NAMESPACE@ && value.len() == 8 {
        Some(vstd::bytes::spec_u64_from_le_bytes(value@))
    } else { None },
{
    if namespace == REVOCATION_NAMESPACE { epoch::decode(value) } else { None }
}

pub(crate) struct Record<'a> {
    pub(crate) namespace: &'a str,
    pub(crate) key: &'a str,
}

pub(crate) enum Completion<E> {
    Acknowledged(u64),
    Retry,
    Fallback(E),
}

pub(crate) fn complete<E>(next: u64, result: Result<bool, E>) -> (out: Completion<E>)
    ensures out == match result {
        Ok(true) => Completion::Acknowledged(next), Ok(false) => Completion::Retry,
        Err(cause) => Completion::Fallback(cause),
    },
{
    match result {
        Ok(true) => Completion::Acknowledged(next), Ok(false) => Completion::Retry,
        Err(cause) => Completion::Fallback(cause),
    }
}

pub(crate) fn finish_fallback<E>(result: Result<(), E>) -> (out: Result<u64, E>)
    ensures out == match result { Ok(()) => Ok(u64::MAX), Err(e) => Err(e) },
{
    match result { Ok(()) => Ok(u64::MAX), Err(e) => Err(e) }
}

impl<'a> Record<'a> {
    pub(crate) fn at(key: &'a str) -> (record: Self)
        ensures record.key == key, record.namespace == REVOCATION_NAMESPACE,
    {
        Self { namespace: REVOCATION_NAMESPACE, key }
    }

    pub(crate) fn read<T, F>(&self, get: F) -> (out: T)
        where F: FnOnce(&'a str, &'a str) -> T,
        requires get.requires((self.namespace, self.key)),
        ensures get.ensures((self.namespace, self.key), out),
    {
        get(self.namespace, self.key)
    }

    pub(crate) fn replace<'b, T, F>(&self, expected: Option<&'b [u8]>, next: u64, cas: F) -> (out: T)
        where F: FnOnce(&'a str, &'a str, Option<&'b [u8]>, Vec<u8>) -> T,
        requires forall|bytes: Vec<u8>| bytes@ == vstd::bytes::spec_u64_to_le_bytes(next)
            ==> #[trigger] cas.requires((self.namespace, self.key, expected, bytes)),
        ensures exists|bytes: Vec<u8>| bytes@ == vstd::bytes::spec_u64_to_le_bytes(next)
            && #[trigger] cas.ensures((self.namespace, self.key, expected, bytes), out),
    {
        cas(self.namespace, self.key, expected, epoch::encode(next))
    }

    pub(crate) fn tombstone<T, F>(&self, set: F) -> (out: T)
        where F: FnOnce(&'a str, &'a str, Vec<u8>) -> T,
        requires forall|bytes: Vec<u8>| bytes@ == vstd::bytes::spec_u64_to_le_bytes(u64::MAX)
            ==> #[trigger] set.requires((self.namespace, self.key, bytes)),
        ensures exists|bytes: Vec<u8>| bytes@ == vstd::bytes::spec_u64_to_le_bytes(u64::MAX)
            && #[trigger] set.ensures((self.namespace, self.key, bytes), out),
    {
        set(self.namespace, self.key, epoch::encode(u64::MAX))
    }
}
}
