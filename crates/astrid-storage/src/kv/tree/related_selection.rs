//! Thread one captured snapshot through a dependent point read.
#[cfg(not(verus_keep_ghost))]
use super::encoding;
#[cfg(verus_keep_ghost)]
use crate::encoding;
#[cfg(not(verus_keep_ghost))]
use crate::kv::KvEntry;
#[cfg(verus_keep_ghost)]
use crate::kv_entry::KvEntry;
use vstd::prelude::*;

verus! {

/// Keep a selected logical key paired with the address produced for it.
#[cfg(verus_keep_ghost)]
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

/// Publish a namespaced row from the dependent read at the captured header.
#[expect(clippy::manual_map, reason = "Verus needs the concrete mapping to connect both row shapes")]
pub(super) fn read_entry<C,H,K,Row,E,First,Select,Read>(
    request:(C,&H,K),namespace:(&[u8],String),load:First,select:Select,read:Read,
) -> (out:Result<Option<KvEntry>,E>)
    where First:FnOnce(C,&H,K)->Result<(C,Option<Row>),E>,
        Select:FnOnce(Row)->Result<(String,Vec<u8>),E>,
        Read:FnOnce(C,&H,&Vec<u8>)->Result<Option<Vec<u8>>,E>,
    requires load.requires((request.0,request.1,request.2)),
        forall|next:C,row:Row|
            #[trigger] load.ensures((request.0,request.1,request.2),Ok((next,Some(row)))) ==> select.requires((row,)),
        forall|next:C,row:Row,key:String,key_bytes:Vec<u8>,bytes:&Vec<u8>|
            #[trigger] load.ensures((request.0,request.1,request.2),Ok((next,Some(row)))) &&
            #[trigger] select.ensures((row,),Ok((key,key_bytes))) &&
            bytes@ == namespace.0@ + seq![0u8] + key_bytes@
            ==> #[trigger] read.requires((next,request.1,bytes)),
    ensures out matches Ok(Some(entry)) ==> entry.namespace == namespace.1 &&
        exists|next:C,row:Row,key_bytes:Vec<u8>,bytes:&Vec<u8>|
            #[trigger] load.ensures((request.0,request.1,request.2),Ok((next,Some(row)))) &&
            #[trigger] select.ensures((row,),Ok((entry.key,key_bytes))) &&
            bytes@ == namespace.0@ + seq![0u8] + key_bytes@ &&
            #[trigger] read.ensures((next,request.1,bytes),Ok(Some(entry.value))),
{
    let ns = namespace.0;
    let address = |row:Row| -> (out:Result<(String,Vec<u8>,Vec<u8>),E>)
        requires select.requires((row,)),
        ensures out matches Ok((key,key_bytes,bytes)) ==> select.ensures((row,),Ok((key,key_bytes))) &&
            bytes@ == ns@ + seq![0u8] + key_bytes@,
    {
        let (key,key_bytes) = select(row)?;
        let bytes = encoding::composite(ns,key_bytes.as_slice());
        Ok((key,key_bytes,bytes))
    };
    let lookup = |context:C,header:&H,target:&(String,Vec<u8>,Vec<u8>)| -> (out:Result<Option<Vec<u8>>,E>)
        requires read.requires((context,header,&target.2)),
        ensures read.ensures((context,header,&target.2),out),
    {
        read(context,header,&target.2)
    };
    let pair = read_pair(request.0,request.1,request.2,load,address,lookup)?;
    let published = match pair {
        Some(((key,_,physical),value)) => Some(((key,physical),value)),
        None => None,
    };
    let entry = KvEntry::from_related(namespace.1,published);
    proof {
        if let Some(entry) = &entry {
            let (next,row,target,value) = choose|next:C,row:Row,target:(String,Vec<u8>,Vec<u8>),value:Vec<u8>|
                #[trigger] load.ensures((request.0,request.1,request.2),Ok((next,Some(row)))) &&
                #[trigger] address.ensures((row,),Ok(target)) &&
                #[trigger] lookup.ensures((next,request.1,&target),Ok(Some(value))) &&
                pair == Some((target,value));
            assert(published == Some(((target.0,target.2),value)));
            assert(entry.key == target.0 && entry.value == value);
            assert(exists|c:C,first:Row,key_bytes:Vec<u8>,bytes:&Vec<u8>|
                #[trigger] load.ensures((request.0,request.1,request.2),Ok((c,Some(first)))) &&
                #[trigger] select.ensures((first,),Ok((entry.key,key_bytes))) &&
                bytes@ == namespace.0@ + seq![0u8] + key_bytes@ &&
                #[trigger] read.ensures((c,request.1,bytes),Ok(Some(entry.value)))) by {
                assert(read.ensures((next,request.1,&target.2),Ok(Some(entry.value))));
            }
        }
    }
    Ok(entry)
}

}
