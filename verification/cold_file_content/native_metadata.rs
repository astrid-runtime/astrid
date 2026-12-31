//! Stage supported owner metadata through the native collision-checking map.
use vstd::prelude::*;
use crate::{ObjectId,ObjectRecord,ObjectFormatVersion};
use std::collections::BTreeMap;
verus! {
#[verifier::spinoff_prover]
#[verifier::rlimit(40)]
pub(crate) fn stage<F>(initial:BTreeMap<ObjectId,ObjectRecord>,version:ObjectFormatVersion,
    leaf:ObjectId,parent:ObjectId,ids:[ObjectId;2],identify:F)
    -> (out:(ObjectId,BTreeMap<ObjectId,ObjectRecord>))
    where F:Fn(&ObjectRecord)->ObjectId+Copy,
    requires vstd::std_specs::btree::btree_map_inv(&initial),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<ObjectRecord>(),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectReference>(),
        !initial@.contains_key(ids@[0]),!initial@.contains_key(ids@[1]),ids@[0]!=ids@[1],
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|r:&ObjectRecord,id:ObjectId| #[trigger] identify.ensures((r,),id) ==>
            (r.contents().0 is PrincipalState && r.contents().3.len()==1 && r.contents().3[0].fields().0==b"content"@ ==> id==ids@[0])
            && (r.contents().0 is Commit && r.contents().3.len()==2 ==> id==ids@[1]),
    ensures out.0==ids@[1],vstd::std_specs::btree::btree_map_inv(&out.1),
        initial@.submap_of(out.1@),
        out.1@.dom()==initial@.dom().insert(ids@[0]).insert(ids@[1]),
        identify.ensures((&out.1@[ids@[0]],),ids@[0]),identify.ensures((&out.1@[ids@[1]],),ids@[1]),
        crate::header_graph::structural(out.1@[ids@[0]],crate::ObjectKind::PrincipalState,version),
        crate::header_graph::structural(out.1@[ids@[1]],crate::ObjectKind::Commit,version),
        forall|id:ObjectId| initial@.contains_key(id) ==> out.1@.contains_key(id) && (#[trigger] out.1@[id])==initial@[id],
        out.1@.contains_key(ids@[0]),out.1@.contains_key(ids@[1]),
        forall|root:crate::RootState| root.commit==out.0 ==> super::owner_catalog(out.1@,root,leaf),
        out.1@[ids@[0]].contents().3.len()==1,
        out.1@[ids@[0]].contents().3[0].fields()==(b"content"@,leaf,crate::ReferenceKind::Owns),
        out.1@[ids@[1]].contents().3.len()==2,
        out.1@[ids@[1]].contents().3[0].fields()==(b"parent"@,parent,crate::ReferenceKind::Lineage),
        out.1@[ids@[1]].contents().3[1].fields()==(b"state"@,ids@[0],crate::ReferenceKind::Owns),
{
    let mut records=initial;
    let refs=crate::commit_candidate::state_with_catalog(Vec::new(),Some(leaf));
    let ghost unsorted=refs@;
    let refs=crate::commit_candidate::sort_metadata_references(refs);
    proof {
        broadcast use vstd::seq_lib::group_to_multiset_ensures;
        assert(unsorted.len()==1);
        assert(refs.len()==1);
        assert(unsorted.contains(unsorted[0]));
        assert(unsorted.to_multiset().count(unsorted[0])>0);
        assert(refs@.contains(unsorted[0]));
        assert(refs@[0]==unsorted[0]);
        assert(refs@[0].fields().0==b"content"@);
    }
    let ghost state_links=refs@;
    let state=match crate::commit_candidate::stage_metadata(&mut records,crate::ObjectKind::PrincipalState,version,refs,identify) {
        Ok(id)=>id,
        Err(crate::commit_candidate::MetadataError::NonCanonicalReferences)=>{assert(false);vstd::pervasive::unreached()},
        Err(crate::commit_candidate::MetadataError::Collision(id))=>{
            proof {
                let record=choose|record:ObjectRecord| crate::commit_candidate::metadata(record,crate::ObjectKind::PrincipalState,version,state_links)
                    && #[trigger] identify.ensures((&record,),id);
                assert(record.contents().3.len()==1);
                assert(record.contents().3[0].fields().0==b"content"@);
                assert(id==ids@[0]);
            }
            assert(false);vstd::pervasive::unreached()
        },
    };
    proof {
        let record=records@[state];
        assert(identify.ensures((&record,),state));
        assert(record.contents().0 is PrincipalState);
        assert(record.contents().3.len()==1);
        assert(record.contents().3[0].fields().0==b"content"@);
        assert(state==ids@[0]);
        assert(!records@.contains_key(ids@[1]));
    }
    let commit_record=super::constructed_rows::lineage_commit(version,parent,state);
    let mut refs=Vec::new();
    refs.push(commit_record.references()[0].duplicate());refs.push(commit_record.references()[1].duplicate());
    let ghost commit_links=refs@;
    let commit=match crate::commit_candidate::stage_metadata(&mut records,crate::ObjectKind::Commit,version,refs,identify) {
        Ok(id)=>id,
        Err(crate::commit_candidate::MetadataError::NonCanonicalReferences)=>{assert(false);vstd::pervasive::unreached()},
        Err(crate::commit_candidate::MetadataError::Collision(id))=>{
            proof {
                let record=choose|record:ObjectRecord| crate::commit_candidate::metadata(record,crate::ObjectKind::Commit,version,commit_links)
                    && #[trigger] identify.ensures((&record,),id);
                assert(id==ids@[1]);
            }
            assert(false);vstd::pervasive::unreached()
        },
    };
    proof {
        let record=records@[commit];
        assert(identify.ensures((&record,),commit));
        assert(record.contents().0 is Commit);
        assert(commit==ids@[1]);
        let links=records@[commit].contents().3;
        assert(ObjectRecord::labels_ordered(links));
        crate::reference_lookup::canonical_row(links,1,0,2);
        assert(crate::header_graph::state_edge(records@[commit])==Some(links[1]));
        assert forall|root:crate::RootState| root.commit==commit implies super::owner_catalog(records@,root,leaf) by {
            assert(records@[ids@[0]].contents().3[0].fields()==(b"content"@,leaf,crate::ReferenceKind::Owns));
        }
    }
    (commit,records)
}
}
