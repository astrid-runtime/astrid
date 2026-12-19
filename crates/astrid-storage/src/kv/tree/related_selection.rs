//! Thread one captured snapshot through a dependent point read.
#[cfg(not(verus_keep_ghost))]
use super::{encoding, overlay::OverlayMap};
#[cfg(verus_keep_ghost)]
use crate::encoding;
#[cfg(not(verus_keep_ghost))]
use crate::kv::KvEntry;
#[cfg(verus_keep_ghost)]
use crate::kv_entry::KvEntry;
#[cfg(verus_keep_ghost)]
use crate::overlay::OverlayMap;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::string::StringSliceAdditionalSpecFns;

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

/// Consult the captured overlay at this exact physical key before reading the checkpoint.
pub(super) fn read_projected<Read, E>(
    overlay: &OverlayMap, key: &[u8], read: Read,
) -> (out: Result<Option<Vec<u8>>, E>)
    where Read: FnOnce(&[u8]) -> Result<Option<Vec<u8>>, E>,
    requires overlay.value_at(key@).is_none() ==> read.requires((key,)),
    ensures match overlay.value_at(key@) {
        None => read.ensures((key,), out),
        Some(None) => out == Ok(None),
        Some(Some(value)) => out matches Ok(Some(bytes)) && bytes@ == value@,
    },
{
    projected_value(
        overlay.get(key),
        || -> (result: Result<Option<Vec<u8>>, E>)
            requires read.requires((key,)),
            ensures read.ensures((key,), result),
        { read(key) },
        |value: &Vec<u8>| -> (copy: Vec<u8>) ensures copy@ == value@, { value.clone() },
    )
}

/// Read the overlay and checkpoint through the same captured header.
pub(super) fn read_captured_projection<'a, Header, Overlay, Checkpoint, E>(
    header: &'a Header, key: &[u8], overlay: Overlay, checkpoint: Checkpoint,
) -> (out: Result<Option<Vec<u8>>, E>)
    where Overlay: FnOnce(&'a Header) -> &'a OverlayMap,
        Checkpoint: FnOnce(&'a Header, &[u8]) -> Result<Option<Vec<u8>>, E>,
    requires overlay.requires((header,)),
        forall|rows: &'a OverlayMap| #[trigger] overlay.ensures((header,), rows)
            && rows.value_at(key@).is_none() ==> checkpoint.requires((header, key)),
    ensures exists|rows: &'a OverlayMap| #[trigger] overlay.ensures((header,), rows)
        && match rows.value_at(key@) {
            None => checkpoint.ensures((header, key), out),
            Some(None) => out == Ok(None),
            Some(Some(value)) => out matches Ok(Some(bytes)) && bytes@ == value@,
        },
{
    let rows = overlay(header);
    let out = read_projected(rows, key,
        |key_at: &[u8]| -> (out: Result<Option<Vec<u8>>, E>)
            requires checkpoint.requires((header, key_at)),
            ensures checkpoint.ensures((header, key_at), out),
        { checkpoint(header, key_at) },
    );
    assert(exists|actual: &'a OverlayMap| #[trigger] overlay.ensures((header,), actual)
        && match actual.value_at(key@) {
            None => checkpoint.ensures((header, key), out),
            Some(None) => out == Ok(None),
            Some(Some(value)) => out matches Ok(Some(bytes)) && bytes@ == value@,
        }) by {
        assert(overlay.ensures((header,), rows));
    }
    out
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

/// Send the requested key to the checkpoint reader selected by this boundary.
pub(super) fn read_checkpoint<'a, State, C, T, Root, Certified, Ordinary>(
    state: State, tree: Option<super::ObjectId>, boundary: Option<C>, key: &'a [u8],
    root: Root, certified: Certified, ordinary: Ordinary,
) -> (out: T)
    where Root: FnOnce(&C) -> Option<super::ObjectId>,
        Certified: FnOnce(State, Option<super::ObjectId>, &'a [u8], C) -> T,
        Ordinary: FnOnce(State, Option<super::ObjectId>, &'a [u8]) -> T,
    requires ordinary.requires((state,tree,key)),
        boundary matches Some(certificate) ==> root.requires((&certificate,))
            && (root.ensures((&certificate,), tree) ==> certified.requires((state,tree,key,certificate))),
    ensures match boundary {
        None => ordinary.ensures((state,tree,key),out),
        Some(certificate) => exists|observed: Option<super::ObjectId>|
            #[trigger] root.ensures((&certificate,), observed)
            && if observed == tree { certified.ensures((state,tree,key,certificate),out) }
                else { ordinary.ensures((state,tree,key),out) },
    },
{
    match checkpoint_certificate(tree, boundary, root) {
        Some(certificate) => certified(state,tree,key,certificate),
        None => ordinary(state,tree,key),
    }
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

/// Use the certificate only for the carrying owner and its nonempty root.
pub(super) fn read_slot<'a, S, C, T, Certified, Ordinary>(
    slot: &'a S, certificate: C, owner_matches: bool,
    tree: Option<super::ObjectId>, sealed: Option<super::ObjectId>,
    certified: Certified, ordinary: Ordinary,
) -> (out: T)
    where Certified: FnOnce(&'a S, C) -> T, Ordinary: FnOnce(&'a S) -> T,
    requires certified.requires((slot, certificate)), ordinary.requires((slot,)),
    ensures if owner_matches && tree.is_some() && tree == sealed {
        certified.ensures((slot, certificate), out)
    } else { ordinary.ensures((slot,), out) },
{
    if admits_certified_slot(owner_matches, tree, sealed) {
        certified(slot, certificate)
    } else {
        ordinary(slot)
    }
}

/// Resolve only the slot returned by lookup, preserving absence and errors.
pub(super) fn resolve_lookup<S, V, E, Resolve>(
    slot: Result<Option<S>, E>, resolve: Resolve,
) -> (out: Result<Option<V>, E>)
    where Resolve: FnOnce(&S) -> Result<V, E>,
    requires forall|selected: &S| slot == Ok(Some(*selected)) ==> #[trigger] resolve.requires((selected,)),
    ensures match slot {
        Err(error) => out == Err(error),
        Ok(None) => out == Ok(None),
        Ok(Some(slot)) => exists|selected: &S, value: Result<V,E>|
            *selected == slot && #[trigger] resolve.ensures((selected,), value) &&
                out == match value { Ok(value) => Ok(Some(value)), Err(error) => Err(error) },
    },
{
    let Some(slot) = slot? else { return Ok(None); };
    let selected = &slot;
    let value = resolve(selected);
    assert(exists|s: &S| *s == slot && #[trigger] resolve.ensures((s,), value)) by {
        assert(resolve.ensures((selected,), value));
    }
    match value {
        Ok(value) => Ok(Some(value)),
        Err(error) => Err(error),
    }
}

/// Resolve a checkpoint value from the exact tree and key supplied to lookup.
pub(super) fn lookup_and_resolve<'a, State, S, V, E, Lookup, Resolve>(
    state: State, tree: Option<super::ObjectId>, key: &'a [u8], lookup: Lookup, resolve: Resolve,
) -> (out: Result<Option<V>, E>)
    where Lookup: FnOnce(State, Option<super::ObjectId>, &'a [u8]) -> Result<(State, Option<S>), E>,
        Resolve: FnOnce(State, &S) -> Result<V, E>,
    requires lookup.requires((state, tree, key)),
        forall|next: State, slot: &S| #[trigger] lookup.ensures((state, tree, key), Ok((next, Some(*slot))))
            ==> resolve.requires((next, slot)),
    ensures (out matches Err(error) && lookup.ensures((state, tree, key), Err(error)))
        || (out == Ok(None) && exists|next: State|
            #[trigger] lookup.ensures((state, tree, key), Ok((next, None))))
        || (exists|next: State, slot: &S, value: Result<V, E>|
            #[trigger] lookup.ensures((state, tree, key), Ok((next, Some(*slot))))
            && #[trigger] resolve.ensures((next, slot), value)
            && out == match value { Ok(value) => Ok(Some(value)), Err(error) => Err(error) }),
{
    let (next, slot) = lookup(state, tree, key)?;
    resolve_lookup(Ok(slot), |selected: &S| -> (out: Result<V,E>)
        requires slot == Some(*selected), resolve.requires((next, selected)),
        ensures resolve.ensures((next, selected), out),
    { resolve(next, selected) })
}

/// Read only the content admitted from the exact opened descriptor.
pub(super) fn read_opened<Opened, Admitted, Value, E, Admit, Read>(
    opened: Opened, admit: Admit, read: Read,
) -> (out: Result<Value, E>)
    where Admit: FnOnce(Opened) -> Result<Admitted, E>,
        Read: FnOnce(Admitted) -> Result<Value, E>,
    requires admit.requires((opened,)),
        forall|admitted: Admitted| #[trigger] admit.ensures((opened,), Ok(admitted))
            ==> read.requires((admitted,)),
    ensures (out matches Err(error) && admit.ensures((opened,), Err(error)))
        || (exists|admitted: Admitted| #[trigger] admit.ensures((opened,), Ok(admitted))
            && #[trigger] read.ensures((admitted,), out)),
{
    let admitted = admit(opened)?;
    let out = read(admitted);
    assert(admit.ensures((opened,), Ok(admitted)));
    out
}

/// Release the opened value only after checking its own descriptor.
pub(super) fn validate_opened<Opened, Describe>(
    opened: Opened, file: super::ObjectId, declared: u64, describe: Describe,
) -> (out: Option<Opened>)
    where Describe: FnOnce(&Opened) -> (super::ObjectId,u64,bool),
    requires describe.requires((&opened,)),
    ensures exists|metadata: (super::ObjectId,u64,bool)|
        #[trigger] describe.ensures((&opened,), metadata) &&
            out == if metadata.0 == file && metadata.1 == declared && metadata.2 { Some(opened) } else { None },
{
    let metadata = describe(&opened);
    let out = if opened_value_matches(file, metadata.0, declared, metadata.1, metadata.2) {
        Some(opened)
    } else { None };
    assert(describe.ensures((&opened,), metadata));
    out
}

/// Open the wrapper's file, then validate that very descriptor before release.
pub(super) fn open_value<Opened, E, Open, Describe, Mismatch>(
    file: super::ObjectId, declared: u64, open: Open, describe: Describe, mismatch: Mismatch,
) -> (out: Result<Opened,E>)
    where Open: FnOnce(super::ObjectId) -> Result<Opened,E>,
        Describe: FnOnce(&Opened) -> (super::ObjectId,u64,bool), Mismatch: FnOnce() -> E,
    requires open.requires((file,)), mismatch.requires(()),
        forall|opened: &Opened| #[trigger] open.ensures((file,), Ok(*opened))
            ==> describe.requires((opened,)),
    ensures (out matches Err(error) && open.ensures((file,), Err(error))) ||
        (exists|opened: &Opened, metadata: (super::ObjectId,u64,bool)|
            #[trigger] open.ensures((file,), Ok(*opened)) &&
            #[trigger] describe.ensures((opened,), metadata) &&
            if metadata.0 == file && metadata.1 == declared && metadata.2 { out == Ok(*opened) }
            else { out matches Err(error) && mismatch.ensures((), error) }),
{
    let opened = open(file)?;
    let result = match validate_opened(opened, file, declared, describe) {
        Some(validated) => Ok(validated),
        None => Err(mismatch()),
    };
    let ghost opened_ref = &opened;
    assert(open.ensures((file,), Ok(*opened_ref)));
    result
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

pub(super) open spec fn entry_refuses<C,H,Row,E,F,S,R>(
    request:(C,&H,&str),namespace:&str,load:F,select:S,read:R,error:E,
) -> bool
    where F:FnOnce(C,&H,Vec<u8>)->Result<(C,Option<Row>),E>,
        S:FnOnce(Row)->Result<String,E>,
        R:FnOnce(C,&H,&Vec<u8>)->Result<Option<Vec<u8>>,E>,
{
    (exists|first:Vec<u8>|
            first@ == namespace.spec_bytes() + seq![0u8] + request.2.spec_bytes() &&
            #[trigger] load.ensures((request.0,request.1,first),Err(error))) ||
            (exists|first:Vec<u8>,next:C,row:Row|
                first@ == namespace.spec_bytes() + seq![0u8] + request.2.spec_bytes() &&
                #[trigger] load.ensures((request.0,request.1,first),Ok((next,Some(row)))) &&
                #[trigger] select.ensures((row,),Err(error))) ||
            (exists|first:Vec<u8>,next:C,row:Row,key:String,text:&str,bytes:&Vec<u8>|
                first@ == namespace.spec_bytes() + seq![0u8] + request.2.spec_bytes() &&
                #[trigger] load.ensures((request.0,request.1,first),Ok((next,Some(row)))) &&
                #[trigger] select.ensures((row,),Ok(key)) &&
                text@ == key@ && bytes@ == namespace.spec_bytes() + seq![0u8] + #[trigger] text.spec_bytes() &&
                #[trigger] read.ensures((next,request.1,bytes),Err(error)))
}

/// Publish a namespaced row from the dependent read at the captured header.
#[expect(
    clippy::too_many_lines,
    reason = "keep proof witnesses next to their read and refusal branches"
)]
pub(super) fn read_entry<C,H,Row,E,First,Select,Read>(
    request:(C,&H,&str),namespace:&str,load:First,select:Select,read:Read,
) -> (out:Result<Option<KvEntry>,E>)
    where First:FnOnce(C,&H,Vec<u8>)->Result<(C,Option<Row>),E>,
        Select:FnOnce(Row)->Result<String,E>,
        Read:FnOnce(C,&H,&Vec<u8>)->Result<Option<Vec<u8>>,E>,
    requires forall|first:Vec<u8>|
        first@ == namespace.spec_bytes() + seq![0u8] + request.2.spec_bytes() ==>
            #[trigger] load.requires((request.0,request.1,first)),
        forall|first:Vec<u8>,next:C,row:Row|
            first@ == namespace.spec_bytes() + seq![0u8] + request.2.spec_bytes() &&
            #[trigger] load.ensures((request.0,request.1,first),Ok((next,Some(row)))) ==> select.requires((row,)),
        forall|first:Vec<u8>,next:C,row:Row,key:String,text:&str,bytes:&Vec<u8>|
            first@ == namespace.spec_bytes() + seq![0u8] + request.2.spec_bytes() &&
            #[trigger] load.ensures((request.0,request.1,first),Ok((next,Some(row)))) &&
            #[trigger] select.ensures((row,),Ok(key)) &&
            text@ == key@ && bytes@ == namespace.spec_bytes() + seq![0u8] + #[trigger] text.spec_bytes()
            ==> #[trigger] read.requires((next,request.1,bytes)),
    ensures match out {
        Ok(Some(entry)) => entry.namespace@ == namespace@ &&
        exists|first:Vec<u8>,next:C,row:Row,text:&str,bytes:&Vec<u8>|
            first@ == namespace.spec_bytes() + seq![0u8] + request.2.spec_bytes() &&
            #[trigger] load.ensures((request.0,request.1,first),Ok((next,Some(row)))) &&
            #[trigger] select.ensures((row,),Ok(entry.key)) &&
            text@ == entry.key@ && bytes@ == namespace.spec_bytes() + seq![0u8] + #[trigger] text.spec_bytes() &&
            #[trigger] read.ensures((next,request.1,bytes),Ok(Some(entry.value))),
        Ok(None) => (exists|first:Vec<u8>,next:C|
            first@ == namespace.spec_bytes() + seq![0u8] + request.2.spec_bytes() &&
            #[trigger] load.ensures((request.0,request.1,first),Ok((next,None)))) ||
            (exists|first:Vec<u8>,next:C,row:Row,key:String,text:&str,bytes:&Vec<u8>|
                first@ == namespace.spec_bytes() + seq![0u8] + request.2.spec_bytes() &&
                #[trigger] load.ensures((request.0,request.1,first),Ok((next,Some(row)))) &&
                #[trigger] select.ensures((row,),Ok(key)) &&
                text@ == key@ && bytes@ == namespace.spec_bytes() + seq![0u8] + #[trigger] text.spec_bytes() &&
                #[trigger] read.ensures((next,request.1,bytes),Ok(None))),
        Err(error) => entry_refuses(request,namespace,load,select,read,error),
    },
{
    let ns = namespace.as_bytes();
    let first = encoding::composite(ns,request.2.as_bytes());
    let ghost namespace_bytes = ns@;
    let address = |row:Row| -> (out:Result<(String,Vec<u8>),E>)
        requires select.requires((row,)),
        ensures match out {
            Ok((key,bytes)) => select.ensures((row,),Ok(key)) &&
                (exists|text:&str| #[trigger] text.spec_bytes() == bytes@.skip(namespace_bytes.len() as int+1) &&
                    text@ == key@ && bytes@ == namespace_bytes + seq![0u8] + #[trigger] text.spec_bytes()),
            Err(error) => select.ensures((row,),Err(error)),
        },
    {
        let key = select(row)?;
        let text = key.as_str();
        let bytes = encoding::composite(ns,text.as_bytes());
        proof {
            assert(bytes@.skip(namespace_bytes.len() as int+1) =~= text.spec_bytes());
            assert(exists|t:&str| #[trigger] t.spec_bytes() == bytes@.skip(namespace_bytes.len() as int+1) &&
                t@ == key@ && bytes@ == namespace_bytes + seq![0u8] + t.spec_bytes());
        }
        Ok((key,bytes))
    };
    let lookup = |context:C,header:&H,target:&(String,Vec<u8>)| -> (out:Result<Option<Vec<u8>>,E>)
        requires read.requires((context,header,&target.1)),
        ensures read.ensures((context,header,&target.1),out),
    {
        read(context,header,&target.1)
    };
    let paired = read_pair(request.0,request.1,first,load,address,lookup);
    let pair = match paired {
        Ok(pair) => pair,
        Err(error) => {
            proof {
                if load.ensures((request.0,request.1,first),Err(error)) {
                    assert(exists|source:Vec<u8>|
                        source@ == namespace.spec_bytes() + seq![0u8] + request.2.spec_bytes() &&
                        #[trigger] load.ensures((request.0,request.1,source),Err(error)));
                } else if exists|next:C,row:Row|
                    #[trigger] load.ensures((request.0,request.1,first),Ok((next,Some(row)))) &&
                    #[trigger] address.ensures((row,),Err(error)) {
                    let (next,row) = choose|next:C,row:Row|
                        #[trigger] load.ensures((request.0,request.1,first),Ok((next,Some(row)))) &&
                        #[trigger] address.ensures((row,),Err(error));
                    assert(exists|source:Vec<u8>,context:C,selected:Row|
                        source@ == namespace.spec_bytes() + seq![0u8] + request.2.spec_bytes() &&
                        #[trigger] load.ensures((request.0,request.1,source),Ok((context,Some(selected)))) &&
                        #[trigger] select.ensures((selected,),Err(error))) by {
                        assert(select.ensures((row,),Err(error)));
                    }
                } else {
                    let (next,row,target) = choose|next:C,row:Row,target:(String,Vec<u8>)|
                        #[trigger] load.ensures((request.0,request.1,first),Ok((next,Some(row)))) &&
                        #[trigger] address.ensures((row,),Ok(target)) &&
                        #[trigger] lookup.ensures((next,request.1,&target),Err(error));
                    assert(exists|source:Vec<u8>,context:C,selected:Row,key:String,text:&str,bytes:&Vec<u8>|
                        source@ == namespace.spec_bytes() + seq![0u8] + request.2.spec_bytes() &&
                        #[trigger] load.ensures((request.0,request.1,source),Ok((context,Some(selected)))) &&
                        #[trigger] select.ensures((selected,),Ok(key)) &&
                        text@ == key@ && bytes@ == namespace.spec_bytes() + seq![0u8] + #[trigger] text.spec_bytes() &&
                        #[trigger] read.ensures((context,request.1,bytes),Err(error))) by {
                        assert(read.ensures((next,request.1,&target.1),Err(error)));
                    }
                }
                assert(entry_refuses(request,namespace,load,select,read,error));
            }
            return Err(error);
        },
    };
    let entry = KvEntry::from_related(namespace.to_owned(),pair);
    proof {
        if let Some(entry) = &entry {
            let (next,row,target,value) = choose|next:C,row:Row,target:(String,Vec<u8>),value:Vec<u8>|
                #[trigger] load.ensures((request.0,request.1,first),Ok((next,Some(row)))) &&
                #[trigger] address.ensures((row,),Ok(target)) &&
                #[trigger] lookup.ensures((next,request.1,&target),Ok(Some(value))) &&
                pair == Some((target,value));
            assert(entry.key == target.0 && entry.value == value);
            assert(exists|source:Vec<u8>,c:C,selected:Row,text:&str,bytes:&Vec<u8>|
                source@ == namespace.spec_bytes() + seq![0u8] + request.2.spec_bytes() &&
                #[trigger] load.ensures((request.0,request.1,source),Ok((c,Some(selected)))) &&
                #[trigger] select.ensures((selected,),Ok(entry.key)) &&
                text@ == entry.key@ && bytes@ == namespace.spec_bytes() + seq![0u8] + #[trigger] text.spec_bytes() &&
                #[trigger] read.ensures((c,request.1,bytes),Ok(Some(entry.value)))) by {
                assert(read.ensures((next,request.1,&target.1),Ok(Some(entry.value))));
                assert(load.ensures((request.0,request.1,first),Ok((next,Some(row)))));
            }
        } else if exists|next:C| #[trigger] load.ensures((request.0,request.1,first),Ok((next,None))) {
            let next = choose|next:C| #[trigger] load.ensures((request.0,request.1,first),Ok((next,None)));
            assert(exists|source:Vec<u8>,context:C|
                source@ == namespace.spec_bytes() + seq![0u8] + request.2.spec_bytes() &&
                #[trigger] load.ensures((request.0,request.1,source),Ok((context,None)))) by {
                assert(load.ensures((request.0,request.1,first),Ok((next,None))));
            }
        } else {
            let (next,row,target) = choose|next:C,row:Row,target:(String,Vec<u8>)|
                #[trigger] load.ensures((request.0,request.1,first),Ok((next,Some(row)))) &&
                #[trigger] address.ensures((row,),Ok(target)) &&
                #[trigger] lookup.ensures((next,request.1,&target),Ok(None));
            assert(exists|source:Vec<u8>,context:C,selected:Row,key:String,text:&str,bytes:&Vec<u8>|
                source@ == namespace.spec_bytes() + seq![0u8] + request.2.spec_bytes() &&
                #[trigger] load.ensures((request.0,request.1,source),Ok((context,Some(selected)))) &&
                #[trigger] select.ensures((selected,),Ok(key)) &&
                text@ == key@ && bytes@ == namespace.spec_bytes() + seq![0u8] + #[trigger] text.spec_bytes() &&
                #[trigger] read.ensures((context,request.1,bytes),Ok(None))) by {
                assert(read.ensures((next,request.1,&target.1),Ok(None)));
            }
        }
    }
    Ok(entry)
}

}
