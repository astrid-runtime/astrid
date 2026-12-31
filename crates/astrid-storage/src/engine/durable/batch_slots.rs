//! Keep each cached or fetched object in its original request slots.
use super::ObjectId;
use std::{collections::BTreeMap, sync::Arc};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq},
    std_specs::{btree::btree_map_inv, iter::IteratorSpec},
};

verus! {
pub(super) struct Batch<R> {
    pub(super) records: Vec<Option<Arc<R>>>,
    pub(super) missing: BTreeMap<ObjectId,Vec<usize>>,
}

pub(super) open spec fn waiting(map:Map<ObjectId,Vec<usize>>,key:ObjectId,i:int) -> bool {
    map.contains_key(key) && 0 <= i <= usize::MAX && map[key]@.contains(i as usize)
}

pub(super) open spec fn indexed(map:Map<ObjectId,Vec<usize>>,ids:Seq<ObjectId>) -> bool {
    forall|key:ObjectId,j:int| #[trigger] waiting(map,key,j) ==> 0 <= j < ids.len() && ids[j] == key
}

fn remember(map:&mut BTreeMap<ObjectId,Vec<usize>>,key:ObjectId,i:usize)
    requires btree_map_inv(old(map)),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
    ensures btree_map_inv(final(map)), forall|k:ObjectId,j:int| #[trigger] waiting(final(map)@,k,j) ==
        (waiting(old(map)@,k,j) || (k == key && j == i)),
{
    broadcast use vstd::seq_lib::lemma_seq_contains_after_push;
    if let Some(indices) = map.get_mut(&key) { indices.push(i); }
    else { map.insert(key,vec![i]); }
    assert forall|k:ObjectId,j:int| #[trigger] waiting(map@,k,j) ==
        (waiting(old(map)@,k,j) || (k == key && j == i)) by {
        if k == key && old(map)@.contains_key(key) {
            assert(map@[key]@ == old(map)@[key]@.push(i));
        }
    };
}

pub(super) fn prepare<P,R,F>(owner:&P,ids:&[ObjectId],lookup:F) -> (out:Batch<R>)
    where F:Fn(&P,ObjectId)->Option<Arc<R>>,
    requires obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        forall|id:ObjectId| #[trigger] lookup.requires((owner,id)),
    ensures out.records.len() == ids.len(), btree_map_inv(&out.missing), indexed(out.missing@,ids@),
        forall|i:int| 0 <= i < ids.len() ==> #[trigger] lookup.ensures((owner,ids@[i]),out.records@[i])
            && (out.records@[i].is_none() == waiting(out.missing@,ids@[i],i)),
{
    let mut missing = BTreeMap::new();
    let mut records = Vec::with_capacity(ids.len());
    let mut i = 0usize;
    while i < ids.len()
        invariant i <= ids.len(), records.len() == i, btree_map_inv(&missing),
            obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
            forall|id:ObjectId| #[trigger] lookup.requires((owner,id)),
            forall|k:ObjectId,j:int| #[trigger] waiting(missing@,k,j) ==> 0 <= j < i && ids@[j] == k,
            forall|j:int| 0 <= j < i ==> #[trigger] lookup.ensures((owner,ids@[j]),records@[j])
                && (records@[j].is_none() == waiting(missing@,ids@[j],j)),
        decreases ids.len()-i,
    {
        let id = ids[i];
        let record = lookup(owner,id);
        if record.is_none() { remember(&mut missing,id,i); }
        let ghost prior = records@;
        records.push(record);
        assert forall|j:int| 0 <= j <= i implies #[trigger] lookup.ensures((owner,ids@[j]),records@[j])
            && (records@[j].is_none() == waiting(missing@,ids@[j],j)) by {
            if j < i { assert(lookup.ensures((owner,ids@[j]),prior[j])); }
        }
        i = i.saturating_add(1);
    }
    Batch { records, missing }
}

/// Install the cache result in every requested position missing this exact key.
fn install<R>(records:&mut [Option<Arc<R>>],missing:&BTreeMap<ObjectId,Vec<usize>>,
    id:ObjectId,record:&Arc<R>)
    requires btree_map_inv(missing),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        forall|j:int| #[trigger] waiting(missing@,id,j) ==> j < old(records).len(),
    ensures final(records).len() == old(records).len(),
        forall|j:int| 0 <= j < old(records).len() ==> #[trigger] final(records)@[j] ==
            if waiting(missing@,id,j) { Some(*record) } else { old(records)@[j] },
{
    let Some(indices) = missing.get(&id) else { return; };
    let mut i = 0usize;
    while i < indices.len()
        invariant i <= indices.len(), records.len() == old(records).len(), missing@.contains_key(id),
            missing@[id] == *indices,
            forall|j:int| #[trigger] waiting(missing@,id,j) ==> j < old(records).len(),
            forall|j:int| 0 <= j < records.len() ==> #[trigger] records@[j] ==
                if indices@.take(i as int).contains(j as usize) { Some(*record) } else { old(records)@[j] },
        decreases indices.len()-i,
    {
        let index = indices[i];
        assert(indices@.contains(index));
        assert(waiting(missing@,id,index as int));
        broadcast use vstd::seq_lib::lemma_seq_contains_after_push;
        records[index] = Some(Arc::clone(record));
        assert(indices@.take(i as int+1) =~= indices@.take(i as int).push(index));
        i = i.saturating_add(1);
    }
    assert(indices@.take(i as int) =~= indices@);
}

pub(super) fn publish<P,R,F>(batch:&mut Batch<R>,owner:&P,id:ObjectId,loaded:R,insert:F)
    where F:FnOnce(&P,ObjectId,R)->Arc<R>,
    requires btree_map_inv(&old(batch).missing),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        insert.requires((owner,id,loaded)),
        forall|j:int| #[trigger] waiting(old(batch).missing@,id,j) ==> j < old(batch).records.len(),
    ensures final(batch).missing == old(batch).missing, final(batch).records.len() == old(batch).records.len(),
        exists|cached:Arc<R>| #[trigger] insert.ensures((owner,id,loaded),cached) &&
            forall|j:int| 0 <= j < old(batch).records.len() ==> #[trigger] final(batch).records@[j] ==
                if waiting(old(batch).missing@,id,j) { Some(cached) } else { old(batch).records@[j] },
{
    let cached = insert(owner,id,loaded);
    install(batch.records.as_mut_slice(),&batch.missing,id,&cached);
}
pub(super) struct CapturedMisses<R,L> {
    pub(super) pending:Vec<(ObjectId,R)>,
    pub(super) locations:Vec<(ObjectId,L)>,
}

/// Every source outcome either contributes its exact row or witnesses absence.
pub(super) open spec fn captured_key<R,L,P,I>(id:ObjectId,records:Seq<(ObjectId,R)>,
    locations:Seq<(ObjectId,L)>,pending:P,index:I) -> bool
    where P:Fn(ObjectId)->Option<R>, I:Fn(ObjectId)->Option<L>,
{
    ||| exists|record:R| #[trigger] records.contains((id,record)) && pending.ensures((id,),Some(record))
    ||| pending.ensures((id,),None) && (
        index.ensures((id,),None)
        || exists|at:L| #[trigger] locations.contains((id,at)) && index.ensures((id,),Some(at))
    )
}

proof fn capture_keys_extend(ids:Seq<ObjectId>,n:int,pending:Seq<ObjectId>,indexed:Seq<ObjectId>,
    next_pending:Seq<ObjectId>,next_indexed:Seq<ObjectId>)
    requires 0 <= n < ids.len(),
        pending.no_duplicates(), indexed.no_duplicates(),
        pending.to_set().disjoint(indexed.to_set()),
        pending.to_set().subset_of(ids.take(n).to_set()),
        indexed.to_set().subset_of(ids.take(n).to_set()),
        !pending.to_set().contains(ids[n]), !indexed.to_set().contains(ids[n]),
        (next_pending == pending && next_indexed == indexed)
            || (next_pending == pending.push(ids[n]) && next_indexed == indexed)
            || (next_pending == pending && next_indexed == indexed.push(ids[n])),
    ensures next_pending.no_duplicates(), next_indexed.no_duplicates(),
        next_pending.to_set().disjoint(next_indexed.to_set()),
        next_pending.to_set().subset_of(ids.take(n+1).to_set()),
        next_indexed.to_set().subset_of(ids.take(n+1).to_set()),
{
    broadcast use vstd::seq_lib::lemma_seq_contains_after_push;
    let prefix = ids.take(n);
    let extended = ids.take(n+1);
    let id = ids[n];
    assert(extended =~= prefix.push(id));
    prefix.to_set_ensures();
    extended.to_set_ensures();
    pending.to_set_ensures();
    indexed.to_set_ensures();
    next_pending.to_set_ensures();
    next_indexed.to_set_ensures();
    assert(next_pending.no_duplicates()) by {
        assert forall|i:int,j:int| 0 <= i < j < next_pending.len() implies
            #[trigger] next_pending[i] != #[trigger] next_pending[j] by {
            if j == pending.len() {
                assert(pending.contains(next_pending[i]));
                assert(next_pending[j] == id);
            }
        };
    };
    assert(next_indexed.no_duplicates()) by {
        assert forall|i:int,j:int| 0 <= i < j < next_indexed.len() implies
            #[trigger] next_indexed[i] != #[trigger] next_indexed[j] by {
            if j == indexed.len() {
                assert(indexed.contains(next_indexed[i]));
                assert(next_indexed[j] == id);
            }
        };
    };
    assert forall|key:ObjectId| #[trigger] next_pending.to_set().contains(key) implies
        extended.to_set().contains(key) && !next_indexed.to_set().contains(key) by {
        if pending.contains(key) {
            assert(pending.to_set().contains(key));
            assert(prefix.to_set().contains(key));
            assert(prefix.contains(key));
            assert(!indexed.to_set().contains(key));
            assert(!indexed.contains(key));
            if next_indexed.contains(key) { assert(key == id); }
        } else {
            assert(key == id);
            assert(next_indexed == indexed);
        }
    };
    assert forall|key:ObjectId| #[trigger] next_indexed.to_set().contains(key) implies
        extended.to_set().contains(key) by {
        if indexed.contains(key) {
            assert(indexed.to_set().contains(key));
            assert(prefix.to_set().contains(key));
            assert(prefix.contains(key));
        }
        else { assert(key == id); }
    };
}

/// Check pending WAL first for every missing object, consulting the index only on a miss.
#[expect(clippy::too_many_lines, reason = "Verus loop invariants and proof blocks account for most lines")]
pub(super) fn capture_misses<R,L,P,I>(missing:&BTreeMap<ObjectId,Vec<usize>>,pending:P,index:I)
    -> (out:CapturedMisses<R,L>)
    where P:Fn(ObjectId)->Option<R>, I:Fn(ObjectId)->Option<L>,
    requires btree_map_inv(missing), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        forall|id:ObjectId| #[trigger] pending.requires((id,)),
        forall|id:ObjectId| #[trigger] index.requires((id,)),
    ensures
        out.pending@.map(|_,row:(ObjectId,R)| row.0).no_duplicates(),
        out.locations@.map(|_,row:(ObjectId,L)| row.0).no_duplicates(),
        out.pending@.map(|_,row:(ObjectId,R)| row.0).to_set().disjoint(
            out.locations@.map(|_,row:(ObjectId,L)| row.0).to_set()),
        forall|id:ObjectId| #[trigger] missing@.contains_key(id) ==>
            captured_key(id,out.pending@,out.locations@,pending,index),
        forall|i:int| 0 <= i < out.pending.len() ==> {
            let row = #[trigger] out.pending@[i];
            &&& missing@.contains_key(row.0)
            &&& pending.ensures((row.0,),Some(row.1))
        },
        forall|i:int| 0 <= i < out.locations.len() ==> {
            let row = #[trigger] out.locations@[i];
            &&& missing@.contains_key(row.0)
            &&& pending.ensures((row.0,),None)
            &&& index.ensures((row.0,),Some(row.1))
        },
{
    broadcast use vstd::seq_lib::lemma_seq_contains_after_push;
    let mut records:Vec<(ObjectId,R)> = Vec::new();
    let mut locations:Vec<(ObjectId,L)> = Vec::new();
    let mut keys = missing.keys();
    let ghost original = keys.remaining();
    assert forall|i:int| 0 <= i < original.len() implies missing@.contains_key(*#[trigger] original[i]) by {
        assert(original.unref()[i] == *original[i]);
        assert(original.unref().contains(*original[i]));
        assert(original.unref().to_set().contains(*original[i]));
    };
    let ghost ids = original.unref();
    assert forall|i:int,j:int| 0 <= i < j < ids.len() implies #[trigger] ids[i] != #[trigger] ids[j] by {
        assert(ids[i] == *original[i]);
        assert(ids[j] == *original[j]);
        assert(original[i] != original[j]);
        if ids[i] == ids[j] {
            assert(original[i] == original[j]);
        }
    };
    assert(ids.no_duplicates());
    let ghost mut visited = 0int;
    loop
        invariant 0 <= visited <= missing.len(), original.len() == missing.len(),
            keys.remaining() == original.skip(visited), original.unref().to_set() == missing@.dom(),
            ids == original.unref(), ids.no_duplicates(),
            records@.map(|_,row:(ObjectId,R)| row.0).no_duplicates(),
            locations@.map(|_,row:(ObjectId,L)| row.0).no_duplicates(),
            records@.map(|_,row:(ObjectId,R)| row.0).to_set().disjoint(
                locations@.map(|_,row:(ObjectId,L)| row.0).to_set()),
            records@.map(|_,row:(ObjectId,R)| row.0).to_set().subset_of(ids.take(visited).to_set()),
            locations@.map(|_,row:(ObjectId,L)| row.0).to_set().subset_of(ids.take(visited).to_set()),
            forall|i:int| 0 <= i < visited ==>
                captured_key(*#[trigger] original[i],records@,locations@,pending,index),
            forall|i:int| 0 <= i < original.len() ==> missing@.contains_key(*#[trigger] original[i]),
            forall|id:ObjectId| #[trigger] pending.requires((id,)),
            forall|id:ObjectId| #[trigger] index.requires((id,)),
            forall|i:int| 0 <= i < records.len() ==> {
                let row = #[trigger] records@[i];
                &&& missing@.contains_key(row.0)
                &&& pending.ensures((row.0,),Some(row.1))
            },
            forall|i:int| 0 <= i < locations.len() ==> {
                let row = #[trigger] locations@[i];
                &&& missing@.contains_key(row.0)
                &&& pending.ensures((row.0,),None)
                &&& index.ensures((row.0,),Some(row.1))
            },
        decreases missing.len()-visited,
    {
        let Some(key) = keys.next() else {
            assert(visited == original.len());
            assert forall|id:ObjectId| #[trigger] missing@.contains_key(id)
                implies captured_key(id,records@,locations@,pending,index) by {
                assert(original.unref().to_set().contains(id));
                assert(original.unref().contains(id));
                let i = choose|i:int| 0 <= i < original.len() && #[trigger] original.unref()[i] == id;
                assert(original.unref()[i] == *original[i]);
                assert(captured_key(*original[i],records@,locations@,pending,index));
            };
            return CapturedMisses { pending:records, locations };
        };
        assert(key == original[visited]);
        let id = *key;
        assert(missing@.contains_key(id));
        let ghost prior_records = records@;
        let ghost prior_locations = locations@;
        let ghost pending_ids = prior_records.map(|_,row:(ObjectId,R)| row.0);
        let ghost indexed_ids = prior_locations.map(|_,row:(ObjectId,L)| row.0);
        proof {
            assert(ids[visited] == id);
            let prefix = ids.take(visited);
            prefix.to_set_ensures();
            assert(!prefix.contains(id)) by {
                if prefix.contains(id) {
                    let j = choose|j:int| 0 <= j < prefix.len() && prefix[j] == id;
                    assert(ids[j] == id);
                }
            };
            assert(!pending_ids.to_set().contains(id) && !indexed_ids.to_set().contains(id));
        }
        let observed = pending(id);
        if let Some(record) = observed {
            assert(observed == Some(record));
            let ghost before = records@;
            records.push((id,record));
            assert(records@ =~= before.push((id,record)));
            assert(records@[before.len() as int] == (id,record));
            assert(records@.contains((id,record)));
            assert(captured_key(id,records@,locations@,pending,index));
            assert forall|i:int| 0 <= i < records.len() implies {
                let row = #[trigger] records@[i];
                &&& missing@.contains_key(row.0)
                &&& pending.ensures((row.0,),Some(row.1))
            } by {
                if i < before.len() { assert(records@[i] == before[i]); }
                else {
                    assert(records@[i] == (id,record));
                    assert(pending.ensures((id,),Some(record)));
                }
            };
        } else {
            assert(observed == None::<R>);
            let location = index(id);
            if let Some(at) = location {
                assert(location == Some(at));
                let ghost before = locations@;
                locations.push((id,at));
                assert(locations@ =~= before.push((id,at)));
                assert(locations@[before.len() as int] == (id,at));
                assert(locations@.contains((id,at)));
                assert(captured_key(id,records@,locations@,pending,index));
                assert forall|i:int| 0 <= i < locations.len() implies {
                    let row = #[trigger] locations@[i];
                    &&& missing@.contains_key(row.0)
                    &&& pending.ensures((row.0,),None)
                    &&& index.ensures((row.0,),Some(row.1))
                } by {
                    if i < before.len() { assert(locations@[i] == before[i]); }
                    else {
                        assert(locations@[i] == (id,at));
                        assert(pending.ensures((id,),None) && index.ensures((id,),Some(at)));
                    }
                };
            } else {
                assert(location == None::<L>);
                assert(index.ensures((id,),None));
                assert(captured_key(id,records@,locations@,pending,index));
            }
        }
        proof {
            let pending_after = records@.map(|_,row:(ObjectId,R)| row.0);
            let indexed_after = locations@.map(|_,row:(ObjectId,L)| row.0);
            if records.len() > prior_records.len() {
                assert(pending_after =~= pending_ids.push(id));
                assert(indexed_after == indexed_ids);
            } else if locations.len() > prior_locations.len() {
                assert(indexed_after =~= indexed_ids.push(id));
                assert(pending_after == pending_ids);
            }
            capture_keys_extend(ids,visited,pending_ids,indexed_ids,pending_after,indexed_after);
            assert forall|row:(ObjectId,R)| #[trigger] prior_records.contains(row) implies records@.contains(row) by {
                let i = choose|i:int| 0 <= i < prior_records.len() && #[trigger] prior_records[i] == row;
                assert(records@[i] == prior_records[i]);
            };
            assert forall|row:(ObjectId,L)| #[trigger] prior_locations.contains(row) implies locations@.contains(row) by {
                let i = choose|i:int| 0 <= i < prior_locations.len() && #[trigger] prior_locations[i] == row;
                assert(locations@[i] == prior_locations[i]);
            };
            assert forall|i:int| 0 <= i <= visited implies
                captured_key(*#[trigger] original[i],records@,locations@,pending,index) by {
                let key = *original[i];
                if i < visited {
                    assert(captured_key(key,prior_records,prior_locations,pending,index));
                    if exists|r:R| #[trigger] prior_records.contains((key,r)) && pending.ensures((key,),Some(r)) {
                        let r = choose|r:R| #[trigger] prior_records.contains((key,r)) && pending.ensures((key,),Some(r));
                        assert(records@.contains((key,r)));
                    } else if !index.ensures((key,),None) {
                        let at = choose|at:L| #[trigger] prior_locations.contains((key,at)) && index.ensures((key,),Some(at));
                        assert(locations@.contains((key,at)));
                    }
                } else {
                    assert(key == id);
                }
            };
            visited = visited + 1;
        };
    }
}

/// Pending records take precedence over indexed records for the same key.
pub(super) open spec fn overlay<R>(base:Map<ObjectId,R>,rows:Seq<(ObjectId,R)>) -> Map<ObjectId,R>
    decreases rows.len(),
{
    if rows.len() == 0 { base }
    else { overlay(base,rows.drop_last()).insert(rows.last().0,rows.last().1) }
}

pub(super) fn merge_pending<R>(indexed:&mut BTreeMap<ObjectId,R>,pending:Vec<(ObjectId,R)>,
    Ghost(rows):Ghost<Seq<(ObjectId,R)>>)
    requires btree_map_inv(old(indexed)), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
        rows == pending@,
    ensures btree_map_inv(final(indexed)), final(indexed)@ == overlay(old(indexed)@,rows),
{
    let mut remaining = pending.into_iter();
    let ghost mut n = 0int;
    assert(rows.take(0) =~= Seq::empty());
    loop
        invariant 0 <= n <= rows.len(), remaining.remaining() == rows.skip(n),
            btree_map_inv(indexed), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
            indexed@ == overlay(old(indexed)@,rows.take(n)),
        decreases rows.len()-n,
    {
        let Some((id,record)) = remaining.next() else {
            assert(n == rows.len());
            assert(rows.take(n) =~= rows);
            return;
        };
        assert(rows[n] == (id,record));
        assert(rows.take(n+1).drop_last() =~= rows.take(n));
        assert(rows.take(n+1).last() == (id,record));
        indexed.insert(id,record);
        proof { n = n + 1; };
    }
}

/// The miss rows and their generation come from one acquired writer view.
pub(super) struct BatchSnapshot<R,L> {
    pub(super) misses:CapturedMisses<R,L>,
    pub(super) generation:u64,
}

pub(super) fn capture_guarded<G,R,L,E,F>(
    acquired:Result<G,E>,missing:&BTreeMap<ObjectId,Vec<usize>>,capture:F,
) -> (out:Result<BatchSnapshot<R,L>,E>)
    where F:FnOnce(G,&BTreeMap<ObjectId,Vec<usize>>)->BatchSnapshot<R,L>,
    requires acquired matches Ok(guard) ==> capture.requires((guard,missing)),
    ensures match acquired {
        Err(error) => out == Err(error),
        Ok(guard) => out matches Ok(snapshot) && capture.ensures((guard,missing),snapshot),
    },
{
    Ok(capture(acquired?,missing))
}

/// Publish against the generation sampled while the acquired writer stays held.
pub(super) fn confirm_guarded<G,E,F>(
    acquired:Result<G,E>,read:BatchRead,generation:F,
) -> (out:Result<Option<(G,BatchPublication)>,E>)
    where F:FnOnce(&G)->u64,
    requires forall|guard:&G| acquired == Ok(*guard) ==> #[trigger] generation.requires((guard,)),
    ensures match acquired {
        Err(error) => out == Err(error),
        Ok(guard) => match out {
            Ok(Some((held,permit))) => held == guard && permit.generation() == read.captured()
                && (exists|g:&G| *g == guard && #[trigger] generation.ensures((g,),permit.generation())),
            Ok(None) => exists|g:&G,value:u64| *g == guard &&
                #[trigger] generation.ensures((g,),value) && value != read.captured(),
            Err(_) => false,
        },
    },
{
    let guard = acquired?;
    let value = generation(&guard);
    assert(generation.ensures((&guard,),value));
    let ghost captured = read.captured();
    if let Some(permit) = read.confirm(value) {
        assert(permit.generation() == value && value == captured);
        assert(exists|g:&G| *g == guard && #[trigger] generation.ensures((g,),permit.generation()));
        Ok(Some((guard,permit)))
    } else {
        assert(value != captured);
        assert(exists|g:&G,v:u64| *g == guard && #[trigger] generation.ensures((g,),v) && v != captured);
        Ok(None)
    }
}

/// A reader matched to the generation captured with the batch's locations.
pub(super) struct BatchRead {
    generation:u64,
}

impl BatchRead {
    pub(super) closed spec fn captured(&self) -> u64 { self.generation }

    pub(super) fn begin(captured:u64,reader:u64) -> (out:Option<Self>)
        ensures out.is_some() == (captured == reader),
            out matches Some(read) ==> read.captured() == captured && read.captured() == reader,
    {
        if captured == reader { Some(Self { generation:captured }) } else { None }
    }

    /// Confirm the captured generation while the caller holds the engine lock.
    pub(super) fn confirm(self,current:u64) -> (out:Option<BatchPublication>)
        ensures out.is_some() == (self.captured() == current),
            out matches Some(permit) ==> permit.generation() == self.captured()
                && permit.generation() == current,
    {
        if self.generation == current { Some(BatchPublication { #[cfg(verus_keep_ghost)] generation:current }) } else { None }
    }
}

pub(super) struct BatchPublication {
    #[cfg(verus_keep_ghost)]
    generation:u64,
}

impl BatchPublication {
    pub(super) closed spec fn generation(&self) -> u64 { self.generation }
}

pub(super) open spec fn ready<R>(missing:Map<ObjectId,Vec<usize>>,loaded:Seq<(ObjectId,R)>,id:ObjectId,slot:int) -> bool {
    waiting(missing,id,slot) && (exists|i:int| 0 <= i < loaded.len() && #[trigger] loaded[i].0 == id)
}

/// Move each map entry to the publication list in key order.
pub(super) fn publication_rows<R>(mut map:BTreeMap<ObjectId,R>,
    Ghost(original):Ghost<Map<ObjectId,R>>) -> (out:Vec<(ObjectId,R)>)
    requires btree_map_inv(&map), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(), original == map@,
    ensures
        forall|i:int| 0 <= i < out.len() ==> original.contains_key(#[trigger] out@[i].0)
            && original[out@[i].0] == out@[i].1,
        forall|id:ObjectId| #[trigger] original.contains_key(id)
            ==> exists|i:int| 0 <= i < out.len() && #[trigger] out@[i].0 == id,
{
    let mut rows:Vec<(ObjectId,R)> = Vec::with_capacity(map.len());
    loop
        invariant btree_map_inv(&map), obeys_cmp::<ObjectId>(), obeys_cmp_concrete_eq::<ObjectId>(),
            map@.submap_of(original),
            forall|i:int| 0 <= i < rows.len() ==> {
                let row = #[trigger] rows@[i];
                original.contains_key(row.0) && original[row.0] == row.1 && !map@.contains_key(row.0)
            },
            forall|id:ObjectId| #[trigger] original.contains_key(id) && !map@.contains_key(id)
                ==> exists|i:int| 0 <= i < rows.len() && #[trigger] rows@[i].0 == id,
        decreases map.len(),
    {
        let mut keys = map.keys();
        let ghost available = keys.remaining();
        let Some(id) = keys.next().copied() else {
            assert(available.len() == 0);
            assert(map.len() == 0);
            assert(map@.dom() =~= Set::empty());
            return rows;
        };
        assert(id == *available[0]);
        assert(available.unref()[0] == id);
        proof { available.unref().to_set_ensures(); }
        assert(available.unref().contains(id));
        assert(map@.contains_key(id));
        let ghost prior = map@;
        let ghost before = map.len();
        assert(before > 0);
        let record = map.remove(&id).expect("the first key belongs to this map");
        assert(map@ == prior.remove(id));
        assert(map.len() < before);
        let ghost previous = rows@;
        rows.push((id,record));
        assert(rows@ =~= previous.push((id,record)));
        assert forall|i:int| 0 <= i < rows.len() implies {
            let row = #[trigger] rows@[i];
            original.contains_key(row.0) && original[row.0] == row.1 && !map@.contains_key(row.0)
        } by {
            if i < previous.len() { assert(rows@[i] == previous[i]); }
            else { assert(rows@[i] == (id,record)); }
        };
        assert forall|key:ObjectId| #[trigger] original.contains_key(key) && !map@.contains_key(key)
            implies exists|i:int| 0 <= i < rows.len() && #[trigger] rows@[i].0 == key by {
            if key == id {
                assert(rows@[previous.len() as int].0 == key);
            } else {
                let i = choose|i:int| 0 <= i < previous.len() && #[trigger] previous[i].0 == key;
                assert(rows@[i] == previous[i]);
            }
        };
    }
}

/// Offer the fetched record to the cache and return that same allocation.
pub(super) fn retain_fetched<R,F>(record:R,retain:F) -> (out:Arc<R>)
    where F:FnOnce(Arc<R>),
    requires forall|shared:Arc<R>| *shared == record ==> #[trigger] retain.requires((shared,)),
    ensures *out == record, retain.ensures((out,),()),
{
    let shared = Arc::new(record);
    retain(Arc::clone(&shared));
    shared
}

pub(super) type BatchWitness<R> = (Seq<(ObjectId,R)>,spec_fn(ObjectId,Arc<R>)->bool);

/// Publish fetched records in order, preserving the provenance of every slot.
pub(super) fn publish_all<P,R,F>(_permit:BatchPublication,batch:&mut Batch<R>,owner:&P,_ids:&[ObjectId],
    loaded:Vec<(ObjectId,R)>,insert:F,
    Ghost(witness):Ghost<BatchWitness<R>>)
    where F:Fn(&P,ObjectId,R)->Arc<R>,
    requires btree_map_inv(&old(batch).missing),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        indexed(old(batch).missing@,_ids@), old(batch).records.len() == _ids.len(), witness.0 == loaded@,
        forall|key:ObjectId,r:R| #[trigger] insert.requires((owner,key,r)),
        forall|i:int| 0 <= i < _ids.len() && (#[trigger] old(batch).records@[i]).is_some() ==>
            (witness.1)(_ids@[i],old(batch).records@[i].unwrap()),
        forall|i:int,cached:Arc<R>| 0 <= i < loaded@.len()
            && #[trigger] insert.ensures((owner,loaded@[i].0,loaded@[i].1),cached)
            ==> (witness.1)(loaded@[i].0,cached),
    ensures
        forall|i:int| 0 <= i < _ids.len() && ready(old(batch).missing@,witness.0,_ids@[i],i)
            ==> (#[trigger] final(batch).records@[i]).is_some(),
        final(batch).missing == old(batch).missing, final(batch).records.len() == _ids.len(),
        forall|i:int| 0 <= i < _ids.len() && (#[trigger] final(batch).records@[i]).is_some()
            ==> (witness.1)(_ids@[i],final(batch).records@[i].unwrap()),
        forall|i:int| 0 <= i < _ids.len() && !waiting(old(batch).missing@,_ids@[i],i)
            ==> #[trigger] final(batch).records@[i] == old(batch).records@[i],
{
    let ghost records = witness.0;
    let mut iter = loaded.into_iter();
    let ghost mut position = 0int;
    loop
        invariant records == witness.0, 0 <= position <= records.len(), iter.remaining() == records.skip(position),
            batch.missing == old(batch).missing, btree_map_inv(&batch.missing),
            indexed(batch.missing@,_ids@), batch.records.len() == _ids.len(),
            forall|i:int| 0 <= i < _ids.len() && ready(batch.missing@,records.take(position),_ids@[i],i)
                ==> (#[trigger] batch.records@[i]).is_some(),
            obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
            forall|key:ObjectId,r:R| #[trigger] insert.requires((owner,key,r)),
            forall|i:int,cached:Arc<R>| 0 <= i < records.len()
                && #[trigger] insert.ensures((owner,records[i].0,records[i].1),cached)
                ==> (witness.1)(records[i].0,cached),
            forall|i:int| 0 <= i < _ids.len() && (#[trigger] batch.records@[i]).is_some()
                ==> (witness.1)(_ids@[i],batch.records@[i].unwrap()),
            forall|i:int| 0 <= i < _ids.len() && !waiting(batch.missing@,_ids@[i],i)
                ==> #[trigger] batch.records@[i] == old(batch).records@[i],
        decreases records.len()-position,
    {
        let Some((id,record)) = iter.next() else {
            assert(position == records.len());
            assert(records.take(position) =~= witness.0);
            return;
        };
        assert((id,record) == records[position]);
        let ghost before = batch.records@;
        assert forall|j:int| #[trigger] waiting(batch.missing@,id,j) implies j < batch.records.len() by {}
        let put = |p:&P,key:ObjectId,r:R| -> (cached:Arc<R>)
            requires insert.requires((p,key,r)),
            ensures insert.ensures((p,key,r),cached),
        { insert(p,key,r) };
        publish(batch,owner,id,record,put);
        proof {
            let kept = choose|cached:Arc<R>| #[trigger] put.ensures((owner,id,record),cached)
                && forall|i:int| 0 <= i < _ids.len() ==> #[trigger] batch.records@[i] ==
                    if waiting(batch.missing@,id,i) { Some(cached) } else { before[i] };
            assert(insert.ensures((owner,records[position].0,records[position].1),kept));
            assert((witness.1)(id,kept));
            assert forall|i:int| 0 <= i < _ids.len() implies {
                let row = #[trigger] batch.records@[i];
                &&& row.is_some() ==> (witness.1)(_ids@[i],row.unwrap())
                &&& !waiting(batch.missing@,_ids@[i],i) ==> row == old(batch).records@[i]
            } by {
                if waiting(batch.missing@,id,i) {
                    assert(_ids@[i] == id);
                    assert(batch.records@[i] == Some(kept));
                } else {
                    assert(batch.records@[i] == before[i]);
                }
            }
            assert forall|i:int| 0 <= i < _ids.len()
                && ready(batch.missing@,records.take(position+1),_ids@[i],i)
                implies (#[trigger] batch.records@[i]).is_some() by {
                if waiting(batch.missing@,id,i) {
                    assert(batch.records@[i] == Some(kept));
                } else {
                    let j = choose|j:int| 0 <= j < position+1 && #[trigger] records.take(position+1)[j].0 == _ids@[i];
                    assert(records.take(position+1)[j] == records[j]);
                    assert(j < position);
                    assert(records.take(position)[j] == records[j]);
                    assert(ready(batch.missing@,records.take(position),_ids@[i],i));
                    assert(before[i].is_some());
                    assert(batch.records@[i] == before[i]);
                }
            }
            position = position + 1;
        };
    }
}
}
