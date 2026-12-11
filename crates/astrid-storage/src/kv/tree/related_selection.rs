//! Thread one captured snapshot through a dependent point read.
use vstd::prelude::*;

verus! {

/// Keep a selected logical key paired with the address produced for it.
pub(super) fn address_target<Key, Encode: FnOnce(&[u8], &Key) -> Vec<u8>>(
    namespace: &[u8], key: Key, encode: Encode,
) -> (out: (Key, Vec<u8>))
    requires encode.requires((namespace, &key)),
    ensures out.0 == key, encode.ensures((namespace, &key), out.1),
{
    let address = encode(namespace, &key);
    (key, address)
}

/// An overlay deletion is authoritative just like an overlay value.
pub(super) fn projected_value<'a, V, E, Read, CopyValue>(
    overlay: Option<&'a Option<V>>, read: Read, copy: CopyValue,
) -> (out: Result<Option<V>, E>)
    where Read: FnOnce() -> Result<Option<V>, E>, CopyValue: FnOnce(&'a V) -> V,
    requires overlay.is_none() ==> read.requires(()),
        match overlay {
            Some(entry) => match entry { Some(value) => copy.requires((value,)), None => true },
            None => true,
        },
    ensures match overlay {
        None => read.ensures((), out),
        Some(entry) => match entry {
            None => out == Ok(None),
            Some(stored) => out matches Ok(Some(value)) && copy.ensures((stored,), value),
        },
    },
{
    match overlay {
        Some(entry) => match entry {
            Some(value) => Ok(Some(copy(value))),
            None => Ok(None),
        },
        None => read(),
    }
}

/// Select only a certificate for the exact captured checkpoint tree.
pub(super) fn checkpoint_certificate<C, Root: FnOnce(&C) -> Option<super::ObjectId>>(
    tree: Option<super::ObjectId>, boundary: Option<C>, root: Root,
) -> (out: Option<C>)
    requires boundary matches Some(certificate) ==> root.requires((&certificate,)),
    ensures match boundary {
        None => out.is_none(),
        Some(certificate) => exists|observed: Option<super::ObjectId>|
            #[trigger] root.ensures((&certificate,), observed)
            && out == if observed == tree { Some(certificate) } else { None },
    },
{
    let certificate = boundary?;
    let observed = root(&certificate);
    let matches = match (observed, tree) {
        (Some(observed), Some(tree)) => observed.same(&tree),
        (None, None) => true,
        _ => false,
    };
    let out = if matches { Some(certificate) } else { None };
    proof {
        assert(exists|actual: Option<super::ObjectId>|
            #[trigger] root.ensures((&certificate,), actual)
            && out == if actual == tree { Some(certificate) } else { None }) by {
            assert(root.ensures((&certificate,), observed));
        }
    }
    out
}

/// A certified value read requires the carrying owner and a nonempty matching tree.
pub(super) fn admits_certified_slot(
    owner_matches: bool, tree: Option<super::ObjectId>, certificate: Option<super::ObjectId>,
) -> (out: bool)
    ensures out == (owner_matches && certificate.is_some() && certificate == tree),
{
    match (certificate, tree) {
        (Some(certificate), Some(tree)) => owner_matches && certificate.same(&tree),
        _ => false,
    }
}

/// Admit an opened descriptor only for the file and length selected by the spill record.
pub(super) fn opened_value_matches(
    file: super::ObjectId, opened: super::ObjectId, declared: u64, observed: u64, profile_matches: bool,
) -> (out: bool)
    ensures out == (file == opened && declared == observed && profile_matches),
{
    file.same(&opened) && declared == observed && profile_matches
}

pub(super) fn read_pair<C, H, K, Row, Key, V, E, First, Select, Read>(
    context: C, header: &H, first: K, load: First, select: Select, read: Read,
) -> (out: Result<Option<(Key, V)>, E>)
    where
        First: FnOnce(C, &H, K) -> Result<(C, Option<Row>), E>,
        Select: FnOnce(Row) -> Result<Key, E>,
        Read: FnOnce(C, &H, &Key) -> Result<Option<V>, E>,
    requires
        load.requires((context, header, first)),
        forall|next: C, row: Row|
            #[trigger] load.ensures((context, header, first), Ok((next, Some(row))))
            ==> select.requires((row,)),
        forall|next: C, row: Row, key: Key|
            #[trigger] load.ensures((context, header, first), Ok((next, Some(row))))
            && #[trigger] select.ensures((row,), Ok(key))
            ==> read.requires((next, header, &key)),
    ensures match out {
        Ok(Some(_)) => exists|next: C, row: Row, key: Key, value: V|
            #[trigger] load.ensures((context, header, first), Ok((next, Some(row))))
            && #[trigger] select.ensures((row,), Ok(key))
            && #[trigger] read.ensures((next, header, &key), Ok(Some(value)))
            && out == Ok(Some((key, value))),
        Ok(None) => (exists|next: C|
            #[trigger] load.ensures((context, header, first), Ok((next, None))))
            || (exists|next: C, row: Row, key: Key|
                #[trigger] load.ensures((context, header, first), Ok((next, Some(row))))
                && #[trigger] select.ensures((row,), Ok(key))
                && #[trigger] read.ensures((next, header, &key), Ok(None))),
        Err(error) => load.ensures((context, header, first), Err(error))
            || (exists|next: C, row: Row|
                #[trigger] load.ensures((context, header, first), Ok((next, Some(row))))
                && #[trigger] select.ensures((row,), Err(error)))
            || (exists|next: C, row: Row, key: Key|
                #[trigger] load.ensures((context, header, first), Ok((next, Some(row))))
                && #[trigger] select.ensures((row,), Ok(key))
                && #[trigger] read.ensures((next, header, &key), Err(error))),
    },
{
    let (next_context, row) = load(context, header, first)?;
    let Some(row) = row else {
        proof {
            assert(exists|next: C|
                #[trigger] load.ensures((context, header, first), Ok((next, None)))) by {
                assert(load.ensures((context, header, first), Ok((next_context, None))));
            }
        }
        return Ok(None);
    };
    let key = select(row)?;
    let value = match read(next_context, header, &key) {
        Ok(value) => value,
        Err(error) => {
            proof {
                assert(exists|next: C, selected: Row, target: Key|
                    #[trigger] load.ensures((context, header, first), Ok((next, Some(selected))))
                    && #[trigger] select.ensures((selected,), Ok(target))
                    && #[trigger] read.ensures((next, header, &target), Err(error))) by {
                    assert(load.ensures((context, header, first), Ok((next_context, Some(row))))
                        && select.ensures((row,), Ok(key))
                        && read.ensures((next_context, header, &key), Err(error)));
                }
            }
            return Err(error);
        },
    };
    if let Some(value) = value {
        let result = Ok(Some((key, value)));
        proof {
            assert(exists|next: C, selected: Row, target: Key, observed: V|
                #[trigger] load.ensures((context, header, first), Ok((next, Some(selected))))
                && #[trigger] select.ensures((selected,), Ok(target))
                && #[trigger] read.ensures((next, header, &target), Ok(Some(observed)))
                && result == Ok(Some((target, observed)))) by {
                assert(load.ensures((context, header, first), Ok((next_context, Some(row))))
                    && select.ensures((row,), Ok(key))
                    && read.ensures((next_context, header, &key), Ok(Some(value))));
            }
        }
        result
    } else {
        proof {
            assert(exists|next: C, selected: Row, target: Key|
                #[trigger] load.ensures((context, header, first), Ok((next, Some(selected))))
                && #[trigger] select.ensures((selected,), Ok(target))
                && #[trigger] read.ensures((next, header, &target), Ok(None))) by {
                assert(load.ensures((context, header, first), Ok((next_context, Some(row))))
                    && select.ensures((row,), Ok(key))
                    && read.ensures((next_context, header, &key), Ok(None)));
            }
        }
        Ok(None)
    }
}

}
