//! Construct and collision-check the selected owner metadata.
use super::*;

verus! {
/// Layouts emitted for the selected content-only overwrite, distinct from System KV metadata.
pub(crate) open spec fn selected_metadata(row:crate::ObjectRecord,version:ObjectFormatVersion) -> bool {
    (crate::header_graph::structural(row,crate::ObjectKind::PrincipalState,version)
        && row.contents().3.len()==1 && row.contents().3[0].fields().0==b"content"@)
    || (crate::header_graph::structural(row,crate::ObjectKind::Commit,version) && row.contents().3.len()==2)
}

/// Stage the owning state and commit records using the production metadata
/// constructor. The resulting commit's content root is therefore constructed,
/// rather than supplied to the recovery adapter as a desired equality.
#[verifier::opaque]
pub(crate) open spec fn fresh_owner_metadata<F:Fn(&crate::ObjectRecord)->ObjectId>(
    records:Map<ObjectId,crate::ObjectRecord>,version:ObjectFormatVersion,identify:F,
) -> bool {
    exists|state:ObjectId,commit:ObjectId| state!=commit
        && !records.contains_key(state) && !records.contains_key(commit)
        && forall|row:crate::ObjectRecord,id:ObjectId| #[trigger] identify.ensures((&row,),id) ==>
            (crate::header_graph::structural(row,crate::ObjectKind::PrincipalState,version) ==> id==state)
            && (crate::header_graph::structural(row,crate::ObjectKind::Commit,version) ==> id==commit)
}

/// Fresh selected content metadata identities leave unrelated System metadata unconstrained.
#[verifier::opaque]
pub(crate) open spec fn fresh_selected_metadata<F:Fn(&crate::ObjectRecord)->ObjectId>(
    records:Map<ObjectId,crate::ObjectRecord>,version:ObjectFormatVersion,identify:F,
) -> bool {
    exists|state:ObjectId,commit:ObjectId| state!=commit
        && !records.contains_key(state) && !records.contains_key(commit)
        && forall|row:crate::ObjectRecord,id:ObjectId| #[trigger] identify.ensures((&row,),id) && selected_metadata(row,version) ==>
            (row.contents().0 is PrincipalState ==> id==state) && (row.contents().0 is Commit ==> id==commit)
}

pub(crate) fn stage_owner_content_root<F>(
    records:&mut std::collections::BTreeMap<ObjectId,crate::ObjectRecord>,
    version:ObjectFormatVersion,catalog:ObjectId,
    state_components:Vec<crate::ObjectReference>,prior:Vec<crate::ObjectReference>,
    predecessor:Option<crate::RootState>,identify:F,
) -> (out:Result<ObjectId,crate::commit_candidate::MetadataError>)
    where F:Fn(&crate::ObjectRecord)->ObjectId+Copy,
    requires vstd::std_specs::btree::btree_map_inv(old(records)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectRecord>(),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectReference>(),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures vstd::std_specs::btree::btree_map_inv(final(records)),
        state_components.len()==0 && prior.len()==0
            && fresh_owner_metadata(old(records)@,version,identify)
            ==> out.is_ok(),
        state_components.len()==0 && prior.len()==0 && predecessor.is_some()
            && fresh_selected_metadata(old(records)@,version,identify) ==> out.is_ok(),
        out matches Err(crate::commit_candidate::MetadataError::NonCanonicalReferences) ==>
            state_components.len()>0 || prior.len()>0,
        out matches Err(crate::commit_candidate::MetadataError::Collision(id)) ==>
            final(records)@.contains_key(id) && exists|row:crate::ObjectRecord|
                #[trigger] identify.ensures((&row,),id) && final(records)@[id]!=row
                && (crate::header_graph::structural(row,crate::ObjectKind::PrincipalState,version)
                    || crate::header_graph::structural(row,crate::ObjectKind::Commit,version))
                && (state_components.len()==0 && prior.len()==0 && predecessor.is_some() ==> selected_metadata(row,version)),
        out matches Ok(commit) ==> forall|id:ObjectId| final(records)@.contains_key(id)
            && !old(records)@.contains_key(id) ==> identify.ensures((&(#[trigger] final(records)@[id]),),id)
                && (final(records)@[id].contents().0 is PrincipalState || final(records)@[id].contents().0 is Commit),
        out matches Ok(_) ==> final(records)@.len()<=old(records)@.len()+2,
        state_components.len()==0 && prior.len()==0 && out.is_ok() ==>
            forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id) ==> {
                let row=#[trigger] final(records)@[id];
                &&& row.contents().2.len()==0 && row.contents().3.len()<=2
                &&& crate::ObjectRecord::labels_ordered(row.contents().3)
                &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            },
        state_components.len()==0 && prior.len()==0 && old(records)@.contains_key(catalog)
            && crate::journal_preload::closed_on(old(records)@,old(records)@.dom()) && out.is_ok()
            ==> crate::journal_preload::closed_on(final(records)@,final(records)@.dom()),
        state_components.len()==0 && prior.len()==0 && predecessor.is_some() && old(records)@.contains_key(catalog)
            && fresh_selected_metadata(old(records)@,version,identify) && out.is_ok() ==>
                forall|initial_rank:Map<ObjectId,nat>,bound:nat| #[trigger] super::rank::ranked_records(old(records)@,initial_rank,bound) ==>
                    exists|next:Map<ObjectId,nat>| #[trigger] super::rank::ranked_records(final(records)@,next,bound+2),
        out matches Ok(commit) ==> final(records)@.contains_key(commit)
            && crate::header_graph::structural(final(records)@[commit],crate::ObjectKind::Commit,version),
        out matches Ok(commit) ==> exists|state:ObjectId,edge:crate::ObjectReference|
            final(records)@.contains_key(state)
            && crate::header_graph::structural(final(records)@[state],crate::ObjectKind::PrincipalState,version)
            && crate::header_graph::state_edge(final(records)@[commit])==Some(edge)
            && edge.fields()==(b"state"@,state,crate::ReferenceKind::Owns)
            && (state_components.len()==0 ==> final(records)@[state].contents().3.len()==1
                && final(records)@[state].contents().3[0].fields()==(b"content"@,catalog,crate::ReferenceKind::Owns)),
        out matches Ok(commit) ==> forall|root:crate::RootState| root.commit==commit ==>
            owner_catalog(final(records)@,root,catalog),
        forall|prior:ObjectId| #[trigger] old(records)@.contains_key(prior) ==>
            final(records)@.contains_key(prior) && final(records)@[prior]==old(records)@[prior],
{
    let ghost components=state_components@;
    let state_refs=crate::commit_candidate::state_with_catalog(state_components,Some(catalog));
    let ghost unsorted_state=state_refs@;
    let ghost content_edge=state_refs@[state_refs.len() as int-1];
    let state_refs=crate::commit_candidate::sort_metadata_references(state_refs);
    let ghost sorted_state=state_refs@;
    proof {
        if state_components.len()==0 {
            assert(state_refs.len()==1);
            assert(crate::ObjectRecord::labels_ordered(state_refs@));
        }
    }
    let state=match crate::commit_candidate::stage_metadata(records,crate::ObjectKind::PrincipalState,
        version,state_refs,identify) {
        Ok(state)=>state,
        Err(error)=>{
            proof {
                if let crate::commit_candidate::MetadataError::Collision(id)=error {
                    let row=choose|row:crate::ObjectRecord|
                        crate::commit_candidate::metadata(row,crate::ObjectKind::PrincipalState,version,sorted_state)
                        && records@[id]!=row && #[trigger] identify.ensures((&row,),id);
                    assert(crate::header_graph::structural(row,crate::ObjectKind::PrincipalState,version));
                    if fresh_owner_metadata(old(records)@,version,identify) {
                        reveal(fresh_owner_metadata);
                        let (fresh_state,fresh_commit)=choose|st:ObjectId,co:ObjectId| st!=co
                            && !old(records)@.contains_key(st) && !old(records)@.contains_key(co)
                            && forall|candidate:crate::ObjectRecord,key:ObjectId| #[trigger] identify.ensures((&candidate,),key) ==>
                                (crate::header_graph::structural(candidate,crate::ObjectKind::PrincipalState,version) ==> key==st)
                                && (crate::header_graph::structural(candidate,crate::ObjectKind::Commit,version) ==> key==co);
                        assert(id==fresh_state);
                        assert(old(records)@.contains_key(id));
                        assert(false);
                    }
                    if state_components.len()==0 {
                        broadcast use vstd::seq_lib::group_to_multiset_ensures;
                        assert(unsorted_state.len()==1 && sorted_state.len()==1);
                        assert(unsorted_state.to_multiset().count(content_edge)>0);
                        assert(sorted_state.contains(content_edge));
                        assert(sorted_state[0]==content_edge);
                        assert(selected_metadata(row,version));
                        if fresh_selected_metadata(old(records)@,version,identify) {
                            reveal(fresh_selected_metadata);
                            let (st,co)=choose|st:ObjectId,co:ObjectId| st!=co
                                && !old(records)@.contains_key(st) && !old(records)@.contains_key(co)
                                && forall|candidate:crate::ObjectRecord,key:ObjectId| #[trigger] identify.ensures((&candidate,),key)
                                    && selected_metadata(candidate,version) ==>
                                    (candidate.contents().0 is PrincipalState ==> key==st) && (candidate.contents().0 is Commit ==> key==co);
                            assert(id==st);
                            assert(false);
                        }
                    }
                    assert(exists|candidate:crate::ObjectRecord| #[trigger] identify.ensures((&candidate,),id)
                        && records@[id]!=candidate
                        && (crate::header_graph::structural(candidate,crate::ObjectKind::PrincipalState,version)
                            || crate::header_graph::structural(candidate,crate::ObjectKind::Commit,version))
                        && (state_components.len()==0 && prior.len()==0 && predecessor.is_some() ==> selected_metadata(candidate,version))) by {
                        assert(identify.ensures((&row,),id));
                    }
                }
            }
            return Err(error);
        },
    };
    let ghost middle=records@;
    let mut commit_refs=prior;
    if let Some(previous)=predecessor {
        let mut label=Vec::new();label.extend_from_slice(b"parent");
        commit_refs.push(crate::ObjectReference::new(crate::ReferenceLabel::new(label),
            previous.commit,crate::ReferenceKind::Lineage));
    }
    let mut label=Vec::new();label.extend_from_slice(b"state");
    commit_refs.push(crate::ObjectReference::owns(crate::ReferenceLabel::new(label),state));
    let ghost unsorted_links=commit_refs@;
    let ghost state_edge=commit_refs@[commit_refs.len() as int-1];
    proof {
        if prior.len()==0 && predecessor.is_some() {
            assert(unsorted_links.len()==2);
            assert(unsorted_links[0].fields().0==b"parent"@);
            assert(unsorted_links[1].fields().0==b"state"@);
            reveal_byteslit(b"parent");
            reveal_byteslit(b"state");
            assert(b"parent"@.take(0)==b"state"@.take(0));
            assert(crate::ObjectRecord::label_before(b"parent"@,b"state"@)) by {
                assert(b"parent"@[0]<b"state"@[0]);
            }
        }
    }
    let commit_refs=crate::commit_candidate::sort_metadata_references(commit_refs);
    let ghost links=commit_refs@;
    proof {
        if prior.len()==0 {
            if predecessor.is_none() {
                assert(commit_refs.len()==1);
                assert(crate::ObjectRecord::labels_ordered(commit_refs@));
            } else {
                assert(commit_refs.len()==2);
                assert(unsorted_links.len()==2);
                assert(unsorted_links[0].fields().0==b"parent"@);
                assert(unsorted_links[1].fields().0==b"state"@);
                assert(crate::ObjectRecord::labels_ordered(commit_refs@));
            }
        }
    }
    let commit=match crate::commit_candidate::stage_metadata(records,crate::ObjectKind::Commit,
        version,commit_refs,identify) {
        Ok(commit)=>commit,
        Err(error)=>{
            proof {
                if let crate::commit_candidate::MetadataError::Collision(id)=error {
                    let row=choose|row:crate::ObjectRecord|
                        crate::commit_candidate::metadata(row,crate::ObjectKind::Commit,version,links)
                        && records@[id]!=row && #[trigger] identify.ensures((&row,),id);
                    assert(crate::header_graph::structural(row,crate::ObjectKind::Commit,version));
                    if fresh_owner_metadata(old(records)@,version,identify) {
                        reveal(fresh_owner_metadata);
                        let (fresh_state,fresh_commit)=choose|st:ObjectId,co:ObjectId| st!=co
                            && !old(records)@.contains_key(st) && !old(records)@.contains_key(co)
                            && forall|candidate:crate::ObjectRecord,key:ObjectId| #[trigger] identify.ensures((&candidate,),key) ==>
                                (crate::header_graph::structural(candidate,crate::ObjectKind::PrincipalState,version) ==> key==st)
                                && (crate::header_graph::structural(candidate,crate::ObjectKind::Commit,version) ==> key==co);
                        assert(id==fresh_commit);
                        assert(!old(records)@.contains_key(id));
                        assert(id==state);
                        assert(identify.ensures((&middle[state],),state));
                        assert(crate::header_graph::structural(middle[state],crate::ObjectKind::PrincipalState,version));
                        assert(state==fresh_state);
                        assert(false);
                    }
                    if prior.len()==0 && predecessor.is_some() {
                        assert(links.len()==2);
                        assert(selected_metadata(row,version));
                        if state_components.len()==0 && fresh_selected_metadata(old(records)@,version,identify) {
                            reveal(fresh_selected_metadata);
                            let (st,co)=choose|st:ObjectId,co:ObjectId| st!=co
                                && !old(records)@.contains_key(st) && !old(records)@.contains_key(co)
                                && forall|candidate:crate::ObjectRecord,key:ObjectId| #[trigger] identify.ensures((&candidate,),key)
                                    && selected_metadata(candidate,version) ==>
                                    (candidate.contents().0 is PrincipalState ==> key==st) && (candidate.contents().0 is Commit ==> key==co);
                            assert(id==co);
                            assert(id==state);
                            broadcast use vstd::seq_lib::group_to_multiset_ensures;
                            assert(sorted_state.len()==1);
                            assert(unsorted_state.to_multiset().count(content_edge)>0);
                            assert(sorted_state.contains(content_edge));
                            assert(sorted_state[0]==content_edge);
                            assert(selected_metadata(middle[state],version));
                            assert(identify.ensures((&middle[state],),state));
                            assert(state==st);
                            assert(false);
                        }
                    }
                    assert(exists|candidate:crate::ObjectRecord| #[trigger] identify.ensures((&candidate,),id)
                        && records@[id]!=candidate
                        && (crate::header_graph::structural(candidate,crate::ObjectKind::PrincipalState,version)
                            || crate::header_graph::structural(candidate,crate::ObjectKind::Commit,version))
                        && (state_components.len()==0 && prior.len()==0 && predecessor.is_some() ==> selected_metadata(candidate,version))) by {
                        assert(identify.ensures((&row,),id));
                    }
                }
            }
            return Err(error);
        },
    };
    proof {
        assert(final(records)@[state]==middle[state]);
        if state_components.len()==0 && prior.len()==0 {
            assert forall|j:int| 0<=j<links.len() implies (#[trigger] links[j]).fields().0.len()<=7 by {
                broadcast use vstd::seq_lib::group_to_multiset_ensures;
                assert(links.contains(links[j]));
                assert(links.to_multiset().count(links[j])>0);
                assert(unsorted_links.contains(links[j]));
                let k=unsorted_links.index_of(links[j]);
                assert(0<=k<unsorted_links.len());
            }

        }

        assert forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id)
            implies identify.ensures((&(#[trigger] final(records)@[id]),),id)
                && (final(records)@[id].contents().0 is PrincipalState || final(records)@[id].contents().0 is Commit) by {
            if id==commit {assert(identify.ensures((&final(records)@[commit],),commit));}
            else {assert(id==state);assert(final(records)@[id]==middle[state]);}
        }

        broadcast use vstd::seq_lib::group_to_multiset_ensures;
        assert(unsorted_state.contains(content_edge));
        assert(unsorted_state.to_multiset().count(content_edge)>0);
        assert(sorted_state.to_multiset().count(content_edge)>0);
        assert(sorted_state.contains(content_edge));
        let content_at=sorted_state.index_of(content_edge);
        assert(final(records)@[state].contents().3[content_at].fields()
            ==(b"content"@,catalog,crate::ReferenceKind::Owns));
        assert(unsorted_links.contains(state_edge));
        assert(unsorted_links.to_multiset().count(state_edge)>0);
        assert(links.to_multiset().count(state_edge)>0);
        assert(links.contains(state_edge));
        let state_at=links.index_of(state_edge);
        assert(links[state_at].fields().0==crate::header_graph::STATE@);
        crate::reference_lookup::canonical_row(links,state_at,0,links.len() as int);
        assert(crate::reference_lookup::selected(links,crate::header_graph::STATE@,0,links.len() as int)==Some(state_edge));
        assert(crate::header_graph::state_edge(final(records)@[commit])==Some(state_edge));
        assert(crate::header_graph::structural(final(records)@[commit],crate::ObjectKind::Commit,version));
        assert(crate::header_graph::structural(final(records)@[state],crate::ObjectKind::PrincipalState,version));
        if state_components.len()==0 {
            assert(unsorted_state.len()==1 && sorted_state.len()==1);
            assert(content_at==0);
        }
        if state_components.len()==0 && prior.len()==0 {
            assert forall|id:ObjectId| final(records)@.contains_key(id) && !old(records)@.contains_key(id) implies {
                let row=#[trigger] final(records)@[id];
                &&& row.contents().2.len()==0 && row.contents().3.len()<=2
                &&& crate::ObjectRecord::labels_ordered(row.contents().3)
                &&& forall|j:int| 0<=j<row.contents().3.len() ==> (#[trigger] row.contents().3[j]).fields().0.len()<=7
            } by {
                if id!=commit {
                    assert(id==state);
                    assert(sorted_state.len()==1);
                }
            }
        }
        if state_components.len()==0 && prior.len()==0 && old(records)@.contains_key(catalog)
            && crate::journal_preload::closed_on(old(records)@,old(records)@.dom()) {
            reveal_with_fuel(crate::closure_walk::children,3);
            assert(crate::closure_walk::children(final(records)@[state].contents().3)==Set::empty().insert(catalog));
            assert forall|j:int| 0<=j<links.len() && links[j].fields().2 is Owns
                implies (#[trigger] links[j]).fields().1==state by {
                assert(links.contains(links[j]));
                assert(links.to_multiset().count(links[j])>0);
                assert(unsorted_links.to_multiset().count(links[j])>0);
                assert(unsorted_links.contains(links[j]));
                let at=unsorted_links.index_of(links[j]);
                assert(0<=at<unsorted_links.len());
            }
            assert(crate::closure_walk::children(links).subset_of(Set::empty().insert(state)));
            assert(old(records)@.dom().subset_of(final(records)@.dom()));
            assert forall|id:ObjectId| final(records)@.contains_key(id) implies
                #[trigger] crate::journal_preload::outgoing(final(records)@,id).subset_of(final(records)@.dom()) by {
                if id==commit {
                    assert(crate::journal_preload::outgoing(final(records)@,id)==crate::closure_walk::children(links));
                    assert(final(records)@.contains_key(state));
                } else if id==state {
                    assert(crate::journal_preload::outgoing(final(records)@,id)==Set::empty().insert(catalog));
                    assert(final(records)@.contains_key(catalog));
                } else {
                    assert(old(records)@.contains_key(id));
                    assert(final(records)@[id]==old(records)@[id]);
                    assert(crate::journal_preload::outgoing(old(records)@,id).subset_of(old(records)@.dom()));
                }
            }
        }
        if state_components.len()==0 && prior.len()==0 && predecessor.is_some() && old(records)@.contains_key(catalog)
            && fresh_selected_metadata(old(records)@,version,identify) {
            reveal(fresh_selected_metadata);
            let (st,co)=choose|st:ObjectId,co:ObjectId| st!=co
                && !old(records)@.contains_key(st) && !old(records)@.contains_key(co)
                && forall|row:crate::ObjectRecord,id:ObjectId| #[trigger] identify.ensures((&row,),id) && selected_metadata(row,version) ==>
                    (row.contents().0 is PrincipalState ==> id==st) && (row.contents().0 is Commit ==> id==co);
            assert(selected_metadata(middle[state],version));
            assert(selected_metadata(final(records)@[commit],version));
            assert(identify.ensures((&middle[state],),state));
            assert(identify.ensures((&final(records)@[commit],),commit));
            assert(state==st && commit==co);
            reveal_with_fuel(crate::closure_walk::children,3);
            assert(crate::closure_walk::children(middle[state].contents().3)==Set::empty().insert(catalog));
            assert forall|j:int| 0<=j<links.len() && links[j].fields().2 is Owns
                implies (#[trigger] links[j]).fields().1==state by {
                assert(links.contains(links[j]));
                assert(links.to_multiset().count(links[j])>0);
                assert(unsorted_links.contains(links[j]));
                let at=unsorted_links.index_of(links[j]);
            }
            assert(crate::closure_walk::children(links).subset_of(Set::empty().insert(state)));
            assert forall|initial_rank:Map<ObjectId,nat>,bound:nat| #[trigger] super::rank::ranked_records(old(records)@,initial_rank,bound)
                implies exists|next:Map<ObjectId,nat>| #[trigger] super::rank::ranked_records(final(records)@,next,bound+2) by {
                let middle_rank=super::rank::insert(old(records)@,middle,state,middle[state],initial_rank,bound);
                let next=super::rank::insert(middle,final(records)@,commit,final(records)@[commit],middle_rank,bound+1);
                assert(exists|rank:Map<ObjectId,nat>| #[trigger] super::rank::ranked_records(final(records)@,rank,bound+2)) by {
                    assert(super::rank::ranked_records(final(records)@,next,bound+2));
                }
            }
        }
        assert(exists|selected:ObjectId,edge:crate::ObjectReference|
            final(records)@.contains_key(selected)
            && crate::header_graph::structural(final(records)@[selected],crate::ObjectKind::PrincipalState,version)
            && crate::header_graph::state_edge(final(records)@[commit])==Some(edge)
            && edge.fields()==(b"state"@,selected,crate::ReferenceKind::Owns)
            && (state_components.len()==0 ==> final(records)@[selected].contents().3.len()==1
                && final(records)@[selected].contents().3[0].fields()==(b"content"@,catalog,crate::ReferenceKind::Owns))) by {
            assert(state_edge.fields()==(b"state"@,state,crate::ReferenceKind::Owns));
            assert(final(records)@.contains_key(state));
            assert(crate::header_graph::structural(final(records)@[state],crate::ObjectKind::PrincipalState,version));
            assert(crate::header_graph::state_edge(final(records)@[commit])==Some(state_edge));
            assert(state_components.len()==0 ==> final(records)@[state].contents().3.len()==1
                && final(records)@[state].contents().3[0].fields()==(b"content"@,catalog,crate::ReferenceKind::Owns));
        }
        assert forall|prior:ObjectId| old(records)@.contains_key(prior) implies
            final(records)@.contains_key(prior) && final(records)@[prior]==old(records)@[prior] by {}
        assert forall|root:crate::RootState| root.commit==commit implies
            owner_catalog(final(records)@,root,catalog) by {
            assert(crate::header_graph::state_edge(final(records)@[commit]) matches Some(edge)
                && edge.fields()==(b"state"@,state,crate::ReferenceKind::Owns));
        }
    }
    Ok(commit)
}


}
