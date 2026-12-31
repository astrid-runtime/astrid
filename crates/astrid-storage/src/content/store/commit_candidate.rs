//! Bind a content commit's lineage and state references to the root used for CAS.
use super::{
    ObjectClass, ObjectFormatVersion, ObjectId, ObjectKind, ObjectRecord, ObjectReference,
    ReferenceKind, ReferenceLabel, RootState, transaction_records,
};
use std::collections::BTreeMap;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq},
    laws_eq::obeys_concrete_eq,
    std_specs::btree::btree_map_inv,
};

verus! {

pub(super) const PARENT: &[u8;6] = b"parent";
pub(super) const STATE: &[u8;5] = super::header_graph::STATE;

pub(super) open spec fn references(before:Seq<ObjectReference>, after:Seq<ObjectReference>,
    expected:Option<RootState>, state:ObjectId) -> bool {
    &&& after.len() == before.len() + (if expected.is_some() { 2int } else { 1int })
    &&& after.take(before.len() as int) == before
    &&& after.last().fields() == (STATE@,state,ReferenceKind::Owns)
    &&& expected matches Some(root) ==> after[before.len() as int].fields() == (PARENT@,root.commit,ReferenceKind::Lineage)
}

pub(super) enum MetadataError {
    NonCanonicalReferences,
    Collision(ObjectId),
}

pub(super) open spec fn metadata(record:ObjectRecord, kind:ObjectKind, version:ObjectFormatVersion,
    refs:Seq<ObjectReference>) -> bool {
    record.contents() == (kind,version.number(),Seq::empty(),refs,0,ObjectClass::Metadata)
}

/// Validate the sorted references and stage exactly the record used to derive its identity.
pub(super) fn stage_metadata<F:FnOnce(&ObjectRecord)->ObjectId>(
    records:&mut BTreeMap<ObjectId,ObjectRecord>, kind:ObjectKind, version:ObjectFormatVersion,
    refs:Vec<ObjectReference>, identify:F) -> (out:Result<ObjectId,MetadataError>)
    requires btree_map_inv(old(records)), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_concrete_eq::<ObjectRecord>(), forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
    ensures btree_map_inv(final(records)),
        match out {
            Err(MetadataError::NonCanonicalReferences) => !ObjectRecord::labels_ordered(refs@) && final(records)@ == old(records)@,
            Err(MetadataError::Collision(id)) => ObjectRecord::labels_ordered(refs@) && final(records)@ == old(records)@ &&
                old(records)@.contains_key(id) && exists|r:ObjectRecord| metadata(r,kind,version,refs@) &&
                    old(records)@[id] != r && #[trigger] identify.ensures((&r,),id),
            Ok(id) => ObjectRecord::labels_ordered(refs@) && final(records)@.contains_key(id) && ({
                let r = final(records)@[id];
                &&& metadata(r,kind,version,refs@)
                &&& identify.ensures((&r,),id)
                &&& final(records)@ == old(records)@.insert(id,r)
                &&& !old(records)@.contains_key(id) || old(records)@[id] == r
            }),
        },
{
    let record = ObjectRecord::from_fields(kind,version,Vec::new(),refs,0,ObjectClass::Metadata)
        .ok_or(MetadataError::NonCanonicalReferences)?;
    assert(metadata(record,kind,version,refs@));
    match transaction_records::stage(records,record,identify) {
        Ok(id) => {
            assert(records@[id] == record);
            Ok(id)
        },
        Err(id) => {
            assert(exists|r:ObjectRecord| metadata(r,kind,version,refs@) &&
                old(records)@[id] != r && #[trigger] identify.ensures((&r,),id)) by {
                assert(identify.ensures((&record,),id));
            }
            Err(MetadataError::Collision(id))
        },
    }
}

pub(super) struct CatalogWriteConflict;

/// Bind an optional held-file requirement to the root used for this write attempt.
pub(super) fn catalog_write_root(
    root:Option<RootState>,held:Option<ObjectId>,observed:Option<ObjectId>,
) -> (out:Result<Option<RootState>,CatalogWriteConflict>)
    ensures out == if held.is_none() || held == observed { Ok(root) } else { Err(CatalogWriteConflict) },
{
    if held.is_some() && !RootState::matches_entry(held,observed) { return Err(CatalogWriteConflict); }
    Ok(root)
}

pub(super) enum IdenticalFile {
    Changed,
    Retained(Option<RootState>),
}

/// An identical staged file can reuse only the root of its existing entry.
pub(super) fn retained_identical_file_root(
    root: Option<RootState>, previous: Option<ObjectId>, staged: ObjectId,
) -> (retained: IdenticalFile)
    ensures retained == if previous == Some(staged) { IdenticalFile::Retained(root) } else { IdenticalFile::Changed },
{
    if RootState::matches_entry(Some(staged), previous) {
        IdenticalFile::Retained(root)
    } else {
        IdenticalFile::Changed
    }
}

/// Complete the catalog write with the file selected by the committed descriptor.
pub(super) fn complete_catalog_publication<D, T, Finish>(
    outcome: crate::engine::CommitOutcome, descriptor: D, finish: Finish,
) -> (out: T)
    where Finish: FnOnce(RootState, u64, D) -> T,
    requires finish.requires((outcome.binding().0, outcome.binding().1, descriptor)),
    ensures finish.ensures((outcome.binding().0, outcome.binding().1, descriptor), out),
{
    outcome.complete(
        |root: RootState, count: u64| -> (out: T)
            requires (root, count) == outcome.binding(),
            ensures finish.ensures((root, count, descriptor), out),
        { finish(root, count, descriptor) },
    )
}

pub(super) struct Candidate<P> {
    owner: P,
    expected: Option<RootState>,
    refs: Vec<ObjectReference>,
}

fn label(bytes:&[u8]) -> (out:ReferenceLabel)
    ensures out.value()@ == bytes@,
{
    let mut owned = Vec::with_capacity(bytes.len());
    owned.extend_from_slice(bytes);
    ReferenceLabel::new(owned)
}

/// Add the published catalog as the state record's owning content edge.
pub(super) fn state_with_catalog(mut refs:Vec<ObjectReference>, catalog:Option<ObjectId>)
    -> (out:Vec<ObjectReference>)
    ensures match catalog {
        None => out@ == refs@,
        Some(id) => out.len() == refs.len() + 1 && out@.take(refs.len() as int) == refs@
            && out@.last().fields() == (super::component_labels::CONTENT@,id,ReferenceKind::Owns),
    },
{
    let ghost original = refs@;
    if let Some(id) = catalog {
        refs.push(ObjectReference::owns(label(super::component_labels::CONTENT),id));
        assert(refs@.take(original.len() as int) =~= original);
    }
    refs
}

/// Canonical metadata staging uses the same references, in label order.
pub(super) fn sort_metadata_references(mut refs: Vec<ObjectReference>)
    -> (sorted: Vec<ObjectReference>)
    requires obeys_cmp::<ObjectReference>(),
    ensures sorted.len() == refs.len(), sorted@.to_multiset() == refs@.to_multiset(),
        refs.len()==2 && (ObjectRecord::label_before(refs@[0].fields().0,refs@[1].fields().0)
            || ObjectRecord::label_before(refs@[1].fields().0,refs@[0].fields().0))
            ==> ObjectRecord::labels_ordered(sorted@),
{
    // Metadata commonly has only the parent and state links. Compare their
    // actual labels directly; equal labels retain the full reference ordering
    // below and are subsequently refused by the metadata constructor.
    let ghost original=refs@;
    if refs.len()==2 {
        if refs[0].label_before(&refs[1]) { return refs; }
        if refs[1].label_before(&refs[0]) {
            refs.swap(0,1);
            proof {
                broadcast use vstd::seq_lib::group_to_multiset_ensures;
                vstd::seq_lib::to_multiset_update(original,0,original[1]);
                vstd::seq_lib::to_multiset_update(original.update(0,original[1]),1,original[0]);
                assert(refs@.to_multiset() =~= original.to_multiset());
            }
            return refs;
        }
    }
    refs.sort();
    refs
}

impl<P> Candidate<P> {
    pub(super) closed spec fn parts(&self) -> (P,Option<RootState>,Vec<ObjectReference>) {
        (self.owner,self.expected,self.refs)
    }

    pub(super) fn new(owner:P, expected:Option<RootState>, prior:Vec<ObjectReference>, state:ObjectId)
        -> (out:Self)
        ensures out.parts().0 == owner, out.parts().1 == expected,
            references(prior@,out.parts().2@,expected,state),
    {
        let mut refs = prior;
        if let Some(previous) = expected {
            refs.push(ObjectReference::new(label(PARENT),previous.commit,ReferenceKind::Lineage));
        }
        refs.push(ObjectReference::owns(label(STATE),state));
        assert(refs@.take(prior@.len() as int) =~= prior@);
        Self {owner,expected,refs}
    }

    pub(super) fn seal<B,E,S>(self,seal:S) -> (out:Result<(P,Option<RootState>,ObjectId,B),E>)
        where S:FnOnce(Vec<ObjectReference>) -> Result<(ObjectId,B),E>,
        requires seal.requires((self.parts().2,)),
        ensures out matches Err(e) ==> seal.ensures((self.parts().2,),Err(e)),
            out matches Ok((p,r,id,b)) ==> p == self.parts().0 && r == self.parts().1
                && seal.ensures((self.parts().2,),Ok((id,b))),
    {
        let (commit,records) = seal(self.refs)?;
        Ok((self.owner,self.expected,commit,records))
    }
}
}

#[cfg(test)]
mod tests;
