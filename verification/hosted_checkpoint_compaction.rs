//! Bind compacted slots to the authenticated predecessor records.
use crate::{
    ArenaLocation, ObjectFormatVersion, ObjectId, ObjectRecord, checkpoint_fold as fold,
    checkpoint_totals::NodeTotals, delta_chain::{self, Head, Step},
    hosted_journal_history::media_record, hosted_recovered_roots::{self, Loaded},
    projection_record::{self, ROOT_LABEL}, root_wire::Scheme,
};
use vstd::{laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq, obeys_cmp_deep_eq}, prelude::*};

verus! {

spec fn step_head(steps: Seq<Step>, end: Option<ObjectId>, i: int) -> Head {
    let step = steps[i];
    Head::Delta {
        previous: if i + 1 < steps.len() { Some(steps[i + 1].object) } else { end },
        depth: step.depth, delta_bytes: step.delta_bytes, mutations: step.mutations,
        totals: step.totals,
    }
}

spec fn authenticated_head<P: Ord, K, F: Fn(&[u8]) -> Option<K>>(
    recovered: &Loaded<P>, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>,
    scheme: Scheme, id: ObjectId, version: ObjectFormatVersion, check: F, head: Head,
) -> bool {
    recovered.records@.contains_key(id) && exists|record: ObjectRecord|
        #[trigger] media_record(image, (id, index[id]), scheme, record)
        && record.same_contents(&recovered.records@[id])
        && projection_record::valid(&record, version, ROOT_LABEL, check, Ok(head))
}

proof fn certify_head<P: Ord, K, F: Fn(&[u8]) -> Option<K>>(
    recovered: &Loaded<P>, image: &Seq<u8>, index: &Map<ObjectId, ArenaLocation>,
    scheme: Scheme, id: ObjectId, version: ObjectFormatVersion, check: F,
    head: Head, record: &ObjectRecord,
)
    requires hosted_recovered_roots::retained(recovered, *image, *index, scheme),
        recovered.records@.contains_key(id),
        media_record(*image, (id, (*index)[id]), scheme, *record),
        projection_record::valid(record, version, ROOT_LABEL, check, Ok(head)),
    ensures authenticated_head(recovered, *image, *index, scheme, id, version, check, head),
{
    hosted_recovered_roots::reread_retained_record(recovered, *image, *index, scheme, id, record);
}

spec fn authenticated_chain<P: Ord, K, F: Fn(&[u8]) -> Option<K>>(
    recovered: &Loaded<P>, image: Seq<u8>, index: Map<ObjectId, ArenaLocation>,
    scheme: Scheme, head: ObjectId, tree: Option<ObjectId>, depth: u64,
    version: ObjectFormatVersion, check: F, updates: &fold::SlotUpdates,
    steps: Seq<Step>, end: Option<ObjectId>,
) -> bool {
    fold::chain_slots(steps) == updates.deep_view()
        && steps.len() == depth
        && (steps.len() != 0 ==> steps[0].object == head)
        && (steps.len() == 0 ==> end == Some(head))
        && (forall|i: int| 0 <= i < steps.len() ==>
            #[trigger] authenticated_head(recovered, image, index, scheme, steps[i].object,
                version, check, step_head(steps, end, i)))
        && match end {
            Some(id) => exists|totals: NodeTotals|
                #[trigger] authenticated_head(recovered, image, index, scheme, id, version,
                    check, Head::Checkpoint { tree, totals }),
            None => tree.is_none(),
        }
}

fn collect_retained_checkpoint_slots<P: Ord, E, K, F, Load>(
    recovered: &Loaded<P>, owner: &P, head: ObjectId, tree: Option<ObjectId>, depth: u64,
    version: ObjectFormatVersion, scheme: Scheme, load: Load, check: F,
    Ghost(image): Ghost<Seq<u8>>, Ghost(index): Ghost<Map<ObjectId, ArenaLocation>>,
) -> (out: Result<fold::SlotUpdates, fold::FoldError<projection_record::LoadError<E, K>>>)
    where F: Fn(&[u8]) -> Option<K> + Copy,
        Load: Fn(&P, ObjectId) -> Result<ObjectRecord, E> + Copy,
    requires
        hosted_recovered_roots::retained(recovered, image, index, scheme),
        obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        obeys_cmp::<Vec<u8>>(), obeys_cmp_deep_eq::<Vec<u8>>(),
        forall|p: &P, id: ObjectId| #[trigger] load.requires((p, id)),
        forall|key: &[u8]| #[trigger] check.requires((key,)),
        forall|p: &P, id: ObjectId, record: ObjectRecord|
            #[trigger] load.ensures((p, id), Ok(record)) ==> recovered.records@.contains_key(id)
                && media_record(image, (id, index[id]), scheme, record),
    ensures out matches Ok(updates) ==> exists|steps: Seq<Step>, end: Option<ObjectId>|
        #[trigger] authenticated_chain(recovered, image, index, scheme, head, tree, depth,
            version, check, &updates, steps, end),
{
    let ghost stable = &image;
    let ghost locations = &index;
    let read = |p: &P, id: ObjectId|
        -> (result: Result<Head, projection_record::LoadError<E, K>>)
        ensures result matches Ok(decoded) ==> authenticated_head(
            recovered, *stable, *locations, scheme, id, version, check, decoded),
    {
        let result = projection_record::read_owned_at(p, id, version, ROOT_LABEL, load, check);
        proof {
            if let Ok(decoded) = &result {
                let record = choose|r: ObjectRecord| #[trigger] load.ensures((p, id), Ok(r))
                    && projection_record::valid(&r, version, ROOT_LABEL, check, Ok(*decoded));
                certify_head(recovered, stable, locations, scheme, id, version, check,
                    *decoded, &record);
            }
        }
        result
    };
    let out = fold::collect(owner, Some(head), tree, depth, read);
    proof {
        if let Ok(updates) = &out {
            let (steps, end) = choose|steps: Seq<Step>, end: Option<ObjectId>|
                #[trigger] fold::follows(owner, Some(head), steps, end, read)
                && fold::ends_at(owner, steps, end, tree, read)
                && steps.len() == depth && fold::chain_slots(steps) == updates.deep_view();
            if steps.len() == 0 {
                delta_chain::empty_end(owner, head, steps, end, read);
            } else {
                delta_chain::at(owner, head, steps, end, read, 0);
            }
            assert forall|i: int| 0 <= i < steps.len() implies
                #[trigger] authenticated_head(recovered, image, index, scheme, steps[i].object,
                    version, check, step_head(steps, end, i)) by {
                delta_chain::at(owner, head, steps, end, read, i);
                assert(read.ensures((owner, steps[i].object), Ok(step_head(steps, end, i))));
            }
            if let Some(id) = end {
                let totals = choose|totals: NodeTotals|
                    #[trigger] read.ensures((owner, id), Ok(Head::Checkpoint { tree, totals }));
                assert(authenticated_head(recovered, image, index, scheme, id, version,
                    check, Head::Checkpoint { tree, totals }));
            }
            assert(authenticated_chain(recovered, image, index, scheme, head, tree, depth,
                version, check, updates, steps, end));
        }
    }
    out
}

}
