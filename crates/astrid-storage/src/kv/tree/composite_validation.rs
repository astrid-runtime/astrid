//! Validate the physical namespace and key stored in a KV tree.
use vstd::prelude::*;

verus! {

pub(super) enum Error {
    Separator,
    NonCanonical,
    NamespaceUtf8,
    KeyUtf8,
}

pub(super) open spec fn canonical(bytes: Seq<u8>) -> bool {
    exists|separator: int| 0 < separator < bytes.len() - 1
        && #[trigger] bytes[separator] == 0
        && (forall|i: int| 0 <= i < bytes.len() && i != separator ==> #[trigger] bytes[i] != 0)
        && vstd::utf8::valid_utf8(bytes.take(separator))
        && vstd::utf8::valid_utf8(bytes.skip(separator + 1))
}

pub(super) fn validate(bytes: &[u8]) -> (result: Result<(), Error>)
    ensures result.is_ok() == canonical(bytes@),
{
    let mut cursor = 0;
    let mut separator: Option<usize> = None;
    while cursor < bytes.len()
        invariant cursor <= bytes.len(),
            separator matches Some(at) ==> at < cursor && bytes@[at as int] == 0,
            forall|i: int| 0 <= i < cursor && #[trigger] bytes@[i] == 0 ==>
                separator == Some(i as usize),
        decreases bytes.len() - cursor,
    {
        if bytes[cursor] == 0 {
            if separator.is_some() {
                assert(!canonical(bytes@));
                return Err(Error::NonCanonical);
            }
            separator = Some(cursor);
        }
        cursor = cursor.saturating_add(1);
    }
    let Some(at) = separator else {
        assert(!canonical(bytes@));
        return Err(Error::Separator);
    };
    if at == 0 || at.saturating_add(1) == bytes.len() {
        assert(!canonical(bytes@));
        return Err(Error::NonCanonical);
    }
    let (namespace, tail) = bytes.split_at(at);
    let (_, key) = tail.split_at(1);
    assert(namespace@ =~= bytes@.take(at as int));
    assert(key@ =~= bytes@.skip(at as int + 1));
    if crate::storage_utf8::read_text(namespace).is_none() {
        assert(!canonical(bytes@));
        return Err(Error::NamespaceUtf8);
    }
    if crate::storage_utf8::read_text(key).is_none() {
        assert(!canonical(bytes@));
        return Err(Error::KeyUtf8);
    }
    assert(canonical(bytes@)) by {
        assert(bytes@[at as int] == 0);
        assert forall|i: int| 0 <= i < bytes.len() && i != at implies #[trigger] bytes@[i] != 0 by {};
    }
    Ok(())
}

#[cfg(verus_keep_ghost)]
pub(super) fn check(bytes: &[u8]) -> (result: Result<(), ()>)
    ensures result.is_ok() == canonical(bytes@),
{
    match validate(bytes) {
        Ok(()) => Ok(()),
        Err(_) => Err(()),
    }
}

#[cfg(verus_keep_ghost)]
pub(super) fn refusal(bytes: &[u8]) -> (result: Option<()>)
    ensures result.is_none() == canonical(bytes@),
{
    check(bytes).err()
}

}
