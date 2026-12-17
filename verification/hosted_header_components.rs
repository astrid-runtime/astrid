//! Each state reference must have an owner before it can influence a header.
use crate::{header_components as c,ObjectReference,ObjectId,ReferenceKind,RootState};
use vstd::prelude::*;

verus! {
/// Rewriting the content catalog preserves the exact KV component edge.
fn replace_catalog_preserving_kv<P,C,E,F,Q>(
    owner: &P, root: RootState, refs: &[ObjectReference], at: usize,
    catalog: F, charge: Q, replacement: Option<ObjectId>,
) -> (out: Result<Vec<ObjectReference>,c::Error<E>>)
    where F:Fn(&P,ObjectId,RootState)->Result<C,E>,
        Q:Fn(&P,c::Charge,&ObjectReference,RootState)->Result<u64,E>,
    requires at < refs.len(), refs@[at as int].fields().0 == b"kv"@,
        forall|id:ObjectId| #[trigger] catalog.requires((owner,id,root)),
        forall|k:c::Charge,r:&ObjectReference| #[trigger] charge.requires((owner,k,r,root)),
    ensures out matches Ok(edges) ==> edges@.map_values(|edge:ObjectReference| edge.fields())
        .contains(refs@[at as int].fields()),
{
    let parts = c::fold(owner,root,refs,catalog,charge)?;
    let ghost preserved = parts.preserved@;
    let ghost keep = |r:ObjectReference| r.fields().0 != crate::component_labels::CONTENT@;
    proof {
        let edge = refs@[at as int];
        assert(refs@.contains(edge));
        assert(edge.fields().0.len() == 2);
        assert(crate::component_labels::CONTENT@.len() == 7);
        assert(keep(edge));
        refs@.lemma_filter_contains(keep, at as int);
        let kept = refs@.filter(keep);
        let i = choose|i:int| 0 <= i < kept.len() && #[trigger] kept[i] == edge;
        let fields = |r:ObjectReference| r.fields();
        assert(preserved.map_values(fields) == kept.map_values(fields));
        assert(preserved.map_values(fields).len() == preserved.len());
        assert(kept.map_values(fields).len() == kept.len());
        assert(preserved.len() == kept.len());
        assert(preserved.map_values(fields)[i] == edge.fields());
        assert(preserved[i].fields() == edge.fields());
        assert(preserved.map_values(fields).contains(edge.fields()));
    }
    let edges = crate::commit_candidate::state_with_catalog(parts.preserved,replacement);
    proof {
        let fields = |r:ObjectReference| r.fields();
        let prior = refs@[at as int].fields();
        let i = choose|i:int| 0 <= i < preserved.len() && #[trigger] preserved[i].fields() == prior;
        assert(edges@[i] == preserved[i]);
        assert(edges@.map_values(fields)[i] == prior);
    }
    Ok(edges)
}

/// A canonical permutation preserves the selected edge when the
/// production metadata stager builds the immutable state record.
fn stage_content_state_with_kv<F:FnOnce(&crate::ObjectRecord)->ObjectId>(
    records: &mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    version: crate::ObjectFormatVersion, refs: Vec<ObjectReference>,
    edge: ObjectReference, identify: F,
) -> (out: Result<ObjectId,crate::commit_candidate::MetadataError>)
    requires
        vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        vstd::laws_cmp::obeys_cmp::<ObjectReference>(), refs@.contains(edge),
        edge.fields().0 == b"kv"@,
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(id) ==>
        final(records)@.contains_key(id)
        && final(records)@[id].contents().3.contains(edge),
{
    let ghost before = refs@;
    let sorted = crate::commit_candidate::sort_metadata_references(refs);
    let ghost ordered = sorted@;
    let id = crate::commit_candidate::stage_metadata(
        records,crate::ObjectKind::PrincipalState,version,sorted,identify,
    )?;
    proof {
        broadcast use vstd::seq_lib::group_to_multiset_ensures;
        assert(before.to_multiset().count(edge) > 0);
        assert(ordered.to_multiset().count(edge) > 0);
        assert(ordered.contains(edge));
        assert(records@[id].contents().3 == ordered);
    }
    Ok(id)
}

/// The candidate submitted from this attempt points to the staged state
/// whose references include the original owning KV edge.
fn stage_content_candidate_with_kv<P,F:FnOnce(&crate::ObjectRecord)->ObjectId>(
    records: &mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    owner: P, expected: RootState, prior: Vec<ObjectReference>,
    version: crate::ObjectFormatVersion, refs: Vec<ObjectReference>,
    edge: ObjectReference, identify: F,
) -> (out: Result<crate::commit_candidate::Candidate<P>,crate::commit_candidate::MetadataError>)
    requires
        vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        vstd::laws_cmp::obeys_cmp::<ObjectReference>(), refs@.contains(edge),
        edge.fields().0 == b"kv"@,
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok(candidate) ==> {
        let (p, root, links) = candidate.parts();
        let state = links@.last().fields().1;
        &&& p == owner && root == Some(expected)
        &&& links@.last().fields() == (crate::commit_candidate::STATE@,state,ReferenceKind::Owns)
        &&& final(records)@.contains_key(state)
        &&& final(records)@[state].contents().3.contains(edge)
    },
{
    let state = stage_content_state_with_kv(records,version,refs,edge,identify)?;
    Ok(crate::commit_candidate::Candidate::new(owner,Some(expected),prior,state))
}

/// Seal the candidate using the production metadata sorter and stager.
/// The staged commit retains every candidate reference, including state.
fn seal_content_candidate<P,F:FnOnce(&crate::ObjectRecord)->ObjectId>(
    candidate: crate::commit_candidate::Candidate<P>,
    records: std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    version: crate::ObjectFormatVersion, identify: F,
) -> (out: Result<(P,Option<RootState>,ObjectId,std::collections::BTreeMap<ObjectId,crate::ObjectRecord>),
    crate::commit_candidate::MetadataError>)
    requires
        vstd::std_specs::btree::btree_map_inv(&records),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        vstd::laws_cmp::obeys_cmp::<ObjectReference>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures out matches Ok((owner,prior,id,staged)) ==> {
        &&& owner == candidate.parts().0 && prior == candidate.parts().1
        &&& staged@.contains_key(id)
        &&& staged@[id].contents().0 == crate::ObjectKind::Commit
        &&& staged@[id].contents().3.to_multiset() == candidate.parts().2@.to_multiset()
        &&& forall|existing: ObjectId| #[trigger] records@.contains_key(existing)
            ==> staged@.contains_key(existing) && staged@[existing] == records@[existing]
    },
{
    let ghost before = records@;
    candidate.seal(move |refs: Vec<ObjectReference>| -> (result: Result<
        (ObjectId,std::collections::BTreeMap<ObjectId,crate::ObjectRecord>),
        crate::commit_candidate::MetadataError>)
        ensures result matches Ok((id,staged)) ==> {
            &&& staged@.contains_key(id)
            &&& staged@[id].contents().0 == crate::ObjectKind::Commit
            &&& staged@[id].contents().3.to_multiset() == refs@.to_multiset()
            &&& forall|existing: ObjectId| #[trigger] before.contains_key(existing)
                ==> staged@.contains_key(existing) && staged@[existing] == before[existing]
        },
    {
        let mut records = records;
        let sorted = crate::commit_candidate::sort_metadata_references(refs);
        let id = crate::commit_candidate::stage_metadata(
            &mut records,crate::ObjectKind::Commit,version,sorted,identify,
        )?;
        Ok((id,records))
    })
}

/// The underlying content transaction declares the same owner, CAS
/// predecessor, commit and staged rows that leave candidate sealing.
fn declare_content_root<P>(
    sealed: (P,Option<RootState>,ObjectId,Vec<(ObjectId,crate::ObjectRecord)>),
) -> (out: crate::root_declaration::Declaration<P,std::sync::Arc<()>>)
    ensures
        out.payload().principal == sealed.0,
        out.payload().expected == sealed.1,
        out.payload().commit == sealed.2,
        out.payload().records@ == sealed.3@,
        out.proof_source() is Untrusted,
{
    let (owner,expected,commit,rows) = sealed;
    crate::root_declaration::Declaration::untrusted(owner,expected,commit,rows)
}

/// For the native full-row submission, retain the exact sealed
/// commit and staged state records under their original IDs.
proof fn declared_content_metadata_keeps_watermark_edge<P>(
    proposal: &crate::root_declaration::Declaration<P,std::sync::Arc<()>>,
    staged: Map<ObjectId,crate::ObjectRecord>, state: ObjectId, kv: ObjectReference,
)
    requires
        crate::transaction_records::represents(staged,proposal.payload().records@),
        staged.contains_key(proposal.payload().commit), staged.contains_key(state),
        crate::header_graph::state_edge(staged[proposal.payload().commit]) matches Some(edge)
            && edge.fields() == (crate::commit_candidate::STATE@,state,ReferenceKind::Owns),
        staged[state].contents().3.contains(kv), kv.fields().0 == b"kv"@,
    ensures exists|commit_row:int,state_row:int|
        0 <= commit_row < proposal.payload().records.len()
        && 0 <= state_row < proposal.payload().records.len()
        && #[trigger] proposal.payload().records@[commit_row].0 == proposal.payload().commit
        && #[trigger] proposal.payload().records@[state_row].0 == state
        && (crate::header_graph::state_edge(proposal.payload().records@[commit_row].1)
            matches Some(edge) && edge.fields() == (crate::commit_candidate::STATE@,state,ReferenceKind::Owns))
        && proposal.payload().records@[state_row].1.contents().3.contains(kv),
{
    let rows = proposal.payload().records@;
    let commit = proposal.payload().commit;
    let c = choose|i:int| 0 <= i < rows.len() && #[trigger] rows[i].0 == commit;
    let s = choose|i:int| 0 <= i < rows.len() && #[trigger] rows[i].0 == state;
    assert(rows[c].1 == staged[commit]);
    assert(rows[s].1 == staged[state]);
}

fn decode_one<P,C,E,F,Q>(owner:&P,root:RootState,refs:&[ObjectReference],catalog:F,charge:Q)
    -> (out:Result<c::Components<C>,c::Error<E>>)
    where F:Fn(&P,ObjectId,RootState)->Result<C,E>,Q:Fn(&P,c::Charge,&ObjectReference,RootState)->Result<u64,E>,
    requires refs.len()==1, forall|id:ObjectId| #[trigger] catalog.requires((owner,id,root)),
        forall|k:c::Charge,r:&ObjectReference| #[trigger] charge.requires((owner,k,r,root)),
    ensures ({
        let r = refs@[0];
        let (label,id,kind) = r.fields();
        let kv = label == b"kv"@;
        let ws = label.len() >= 10 && label.take(10) == b"workspace/"@;
        match out {
            Ok(p) => {
                &&& kind == ReferenceKind::Owns
                &&& if label == b"content"@ {
                    p.preserved.len()==0 && p.other_bytes==0 &&
                        (p.catalog matches Some(cat) && catalog.ensures((owner,id,root),Ok(cat)))
                } else {
                    p.catalog.is_none() && p.preserved.len()==1 && p.preserved@[0].fields()==r.fields() &&
                    if kv || ws {charge.ensures((owner,if kv {c::Charge::Kv} else {c::Charge::Workspace},&r,root),Ok(p.other_bytes))}
                    else {p.other_bytes==0}
                }
            },
            Err(c::Error::NotOwning) => kind != ReferenceKind::Owns,
            Err(c::Error::Overflow) => false,
            Err(c::Error::Storage(e)) => kind == ReferenceKind::Owns && if label == b"content"@ {
                catalog.ensures((owner,id,root),Err(e))
            } else {
                (kv || ws) && charge.ensures((owner,if kv {c::Charge::Kv} else {c::Charge::Workspace},&r,root),Err(e))
            },
        }
    }),
{
    let out = c::fold(owner,root,refs,catalog,charge);
    proof {
        let r = refs@[0];
        if let Ok(p) = &out {
            let obs = choose|obs:Seq<c::Observation<C>>| obs.len()==1 && p.other_bytes==#[trigger] c::total(obs) &&
                p.catalog==c::last_catalog(obs) && forall|j:int| 0<=j<obs.len() ==> c::accepted(owner,root,&refs@[j],#[trigger] obs[j],catalog,charge);
            assert(c::accepted(owner,root,&r,obs[0],catalog,charge));
            assert(obs.drop_last() =~= Seq::empty());
            reveal_with_fuel(c::total,2); reveal_with_fuel(c::last_catalog,2);
            let keep = |r:ObjectReference| r.fields().0 != b"content"@;
            assert(refs@.drop_last() =~= Seq::empty());
            assert(refs@.filter(keep) == if keep(r) {seq![r]} else {Seq::empty()}) by { reveal_with_fuel(Seq::filter,2); }
            let fields = |r:ObjectReference| r.fields();
            assert(p.preserved@.map_values(fields) == refs@.filter(keep).map_values(fields));
            assert(p.preserved@.map_values(fields).len() == p.preserved.len());
            assert(refs@.filter(keep).map_values(fields).len() == refs@.filter(keep).len());
            if keep(r) {assert(p.preserved@.map_values(fields)[0] == r.fields());}
            assert(c::total(obs) == match obs[0] { c::Observation::Bytes(n)=> n as nat, _=>0 });
            assert(c::last_catalog(obs) == match obs[0] { c::Observation::Catalog(cat)=>Some(cat), _=>None });
            if r.fields().0 == b"content"@ {
                assert(p.catalog matches Some(cat) && catalog.ensures((owner,r.fields().1,root),Ok(cat)));
            } else if r.fields().0 == b"kv"@ { assert(charge.ensures((owner,c::Charge::Kv,&r,root),Ok(p.other_bytes))); }
            else if c::workspace(r.fields().0) { assert(charge.ensures((owner,c::Charge::Workspace,&r,root),Ok(p.other_bytes))); }
        } else if let Err(e) = &out {
            let (obs,n) = choose|obs:Seq<c::Observation<C>>,n:u64| obs.len()<refs.len()
                && (forall|j:int| 0<=j<obs.len() ==> c::accepted(owner,root,&refs@[j],#[trigger] obs[j],catalog,charge))
                && #[trigger] c::failure(owner,root,&refs@[obs.len() as int],c::total(obs),n,*e,catalog,charge);
            assert(obs =~= Seq::empty());
            assert(c::total(obs)==0);
            assert(c::failure(owner,root,&r,0,n,*e,catalog,charge));
            assert(!(*e is Overflow));
        }
    }
    out
}
proof fn catalog_position<C>(obs: Seq<c::Observation<C>>, result: C)
    requires c::last_catalog(obs) == Some(result),
    ensures exists|i:int| 0 <= i < obs.len()
        && #[trigger] obs[i] == c::Observation::Catalog(result),
    decreases obs.len(),
{
    assert(obs.len() > 0);
    if obs.last() is Catalog {
        assert(obs[obs.len() - 1] == c::Observation::Catalog(result));
    } else {
        catalog_position(obs.drop_last(),result);
        let i = choose|i:int| 0 <= i < obs.drop_last().len()
            && #[trigger] obs.drop_last()[i] == c::Observation::Catalog(result);
        assert(obs[i] == obs.drop_last()[i]);
    }
}

pub(super) open spec fn predecessor_catalog_edge<P,C,E,L,F>(
    owner: &P, prior: RootState, load: L, catalog: F, value: C,
) -> bool
    where L: Fn(&P,ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,E>,
        F: Fn(&P,ObjectId,RootState)->Result<C,E>,
{
    exists|g:crate::header_graph::Graph,i:int|
        #![trigger load.ensures((owner,prior.commit),Ok(g.commit)), g.state.contents().3[i]]
        load.ensures((owner,prior.commit),Ok(g.commit))
        && load.ensures((owner,g.state_id),Ok(g.state))
        && (crate::header_graph::state_edge(*g.commit) matches Some(edge)
            && edge.fields() == (b"state"@,g.state_id,ReferenceKind::Owns))
        && 0 <= i < g.state.contents().3.len()
        && (g.state.contents().3[i].fields() matches (label,id,kind)
            && label == b"content"@ && kind == ReferenceKind::Owns
            && catalog.ensures((owner,id,prior),Ok(value)))
}

/// Follow the predecessor commit's state edge to the catalog loaded for the owner.
pub(super) fn predecessor_content_catalog<P,C,E,L,F,Q>(
    owner: &P, prior: RootState, version: crate::ObjectFormatVersion,
    load: L, catalog: F, charge: Q,
) -> (out: Option<C>)
    where L: Fn(&P,ObjectId)->Result<std::sync::Arc<crate::ObjectRecord>,E>,
        F: Fn(&P,ObjectId,RootState)->Result<C,E>,
        Q: Fn(&P,c::Charge,&ObjectReference,RootState)->Result<u64,E>,
    requires forall|id:ObjectId| #[trigger] load.requires((owner,id)),
        forall|id:ObjectId| #[trigger] catalog.requires((owner,id,prior)),
        forall|k:c::Charge,r:&ObjectReference| #[trigger] charge.requires((owner,k,r,prior)),
    ensures out matches Some(value) ==> predecessor_catalog_edge(owner,prior,load,catalog,value),
{
    let g = crate::header_graph::read(owner,prior,version,load).ok()?;
    catalog_from_state(owner,prior,&g.state,catalog,charge)
}

/// Decode the catalog component from a previously authenticated state record.
pub(super) fn catalog_from_state<P,C,E,F,Q>(
    owner:&P,prior:RootState,state:&crate::ObjectRecord,catalog:F,charge:Q,
) -> (out:Option<C>)
    where F:Fn(&P,ObjectId,RootState)->Result<C,E>,
        Q:Fn(&P,c::Charge,&ObjectReference,RootState)->Result<u64,E>,
    requires forall|id:ObjectId| #[trigger] catalog.requires((owner,id,prior)),
        forall|k:c::Charge,r:&ObjectReference| #[trigger] charge.requires((owner,k,r,prior)),
    ensures out matches Some(value) ==> exists|i:int| 0 <= i < state.contents().3.len()
        && ((#[trigger] state.contents().3[i]).fields() matches (label,id,kind)
            && label == b"content"@ && kind == ReferenceKind::Owns
            && catalog.ensures((owner,id,prior),Ok(value))),
{
    let refs = state.references();
    let parts = c::fold(owner,prior,refs,catalog,charge).ok()?;
    proof {
        if let Some(value) = &parts.catalog {
            let obs = choose|obs:Seq<c::Observation<C>>| obs.len() == refs.len()
                && parts.other_bytes == #[trigger] c::total(obs)
                && parts.catalog == c::last_catalog(obs)
                && forall|j:int| 0 <= j < obs.len() ==>
                    c::accepted(owner,prior,&refs@[j],#[trigger] obs[j],catalog,charge);
            catalog_position(obs,*value);
            let i = choose|i:int| 0 <= i < obs.len()
                && #[trigger] obs[i] == c::Observation::Catalog(*value);
            assert(c::accepted(owner,prior,&refs@[i],obs[i],catalog,charge));
            assert(refs@[i].fields().0 == b"content"@);
        }
    }
    parts.catalog
}

}
