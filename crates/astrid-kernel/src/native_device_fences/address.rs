//! Shared native registration address and release decision.
use vstd::prelude::*;

verus! {
pub(super) const NAMESPACE: &str = "system:native:retired-devices";
pub(super) const LEGACY: &str = "legacy";


pub(super) fn key(owner: &str, fingerprint: &str, generation: Option<&str>) -> (out: String)
    ensures out@ == owner@ + "/"@ + fingerprint@ + "/"@ +
        match generation { Some(value) => value@, None => LEGACY@ },
{
    let mut out = owner.to_owned();
    #[expect(clippy::single_char_add_str, reason = "Verus models string concatenation")]
    out.push_str("/");
    out.push_str(fingerprint);
    #[expect(clippy::single_char_add_str, reason = "Verus models string concatenation")]
    out.push_str("/");
    out.push_str(match generation { Some(value) => value, None => LEGACY });
    out
}

pub(super) fn valid_marker(namespace: &str, marker: &[u8]) -> (valid: bool)
    ensures valid == (namespace@ == NAMESPACE@ && marker.len() == 1 && marker[0] == 1),
{
    namespace == NAMESPACE && marker.len() == 1 && marker[0] == 1
}

/// Pass the same address and canonical marker to the durable writer.
#[expect(clippy::vec_init_then_push, reason = "Verus checks the marker contents through Vec::push")]
pub(super) fn persist<'a, T, F>(key: &'a str, write: F) -> (out: T)
    where F: FnOnce(&'static str, &'a str, Vec<u8>) -> T,
    requires forall|value: Vec<u8>| value@ == seq![1u8]
        ==> #[trigger] write.requires((NAMESPACE, key, value)),
    ensures exists|value: Vec<u8>| value@ == seq![1u8]
        && #[trigger] write.ensures((NAMESPACE, key, value), out),
{
    let mut marker = Vec::new();
    marker.push(1);
    write(NAMESPACE, key, marker)
}

/// Open the reader on the same durable namespace as publication.
pub(super) fn scan<T, V, F>(visitor: V, open: F) -> (out: T)
    where F: FnOnce(&'static str, V) -> T,
    requires open.requires((NAMESPACE, visitor)),
    ensures open.ensures((NAMESPACE, visitor), out),
{
    open(NAMESPACE, visitor)
}

/// Check retirement at the exact owner, fingerprint and optional generation.
pub(super) fn registration_retired<'a, View, Owner, Generation, Lookup>(
    view: &'a View,
    owner: &'a Owner,
    fingerprint: Option<&'a str>,
    generation: Option<Generation>,
    lookup: Lookup,
) -> (retired: bool)
    where Lookup: FnOnce(&'a View, &'a Owner, &'a str, Option<Generation>) -> bool,
    requires fingerprint matches Some(key) ==> lookup.requires((view, owner, key, generation)),
    ensures match fingerprint {
        Some(key) => lookup.ensures((view, owner, key, generation), retired),
        None => !retired,
    },
{
    match fingerprint {
        Some(key) => lookup(view, owner, key, generation),
        None => false,
    }
}

pub(super) fn release<T, F: FnOnce() -> T>(retired: bool, operation: F) -> (out: Option<T>)
    requires !retired ==> operation.requires(()),
    ensures
        retired ==> out.is_none(),
        !retired ==> (out matches Some(value) && operation.ensures((), value)),
{
    if retired { None } else { Some(operation()) }
}
pub(super) fn release_pair<T, F: FnOnce() -> T>(caller_retired: bool, responder_retired: bool, operation: F) -> (out: Option<T>)
    requires !caller_retired && !responder_retired ==> operation.requires(()),
    ensures
        caller_retired || responder_retired ==> out.is_none(),
        !caller_retired && !responder_retired ==> (out matches Some(value) && operation.ensures((), value)),
{
    release(caller_retired || responder_retired, operation)
}
/// Keep the checked fence view borrowed through the entire release callback.
pub(super) fn release_under_view<'a, View, T, Effect>(
    view: &'a View, caller_retired: bool, responder_retired: bool, operation: Effect,
) -> (out: Option<T>)
    where Effect: FnOnce(&'a View) -> T,
    requires !caller_retired && !responder_retired ==> operation.requires((view,)),
    ensures
        caller_retired || responder_retired ==> out.is_none(),
        !caller_retired && !responder_retired ==> (
            out matches Some(value) && operation.ensures((view,), value)
        ),
{
    release_pair(
        caller_retired, responder_retired,
        || -> (value: T)
            requires operation.requires((view,)),
            ensures operation.ensures((view,), value),
        { operation(view) },
    )
}

}
