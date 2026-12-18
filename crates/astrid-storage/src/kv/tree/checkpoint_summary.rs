//! Validate the order and aggregate advertised by a checkpoint branch.
use super::ObjectId;
use super::{
    checkpoint_descent::Loaded,
    checkpoint_page::{Branch, Leaf, Node},
    checkpoint_range::Child,
    checkpoint_totals::{NodeTotals, TotalOverflow},
    checkpoint_value::ValueSlot,
    encoding,
};
use std::collections::BTreeMap;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{
    laws_cmp::{obeys_cmp, obeys_cmp_concrete_eq},
    std_specs::btree::btree_map_inv,
};

verus! {

pub(super) open spec fn ordered<I>(rows:Seq<Child<I,NodeTotals>>, n:nat) -> bool {
    forall|i:int| 1 <= i < n ==> encoding::below(rows[i-1].lower_bound@, #[trigger] rows[i].lower_bound@)
}

pub(super) open spec fn counts<I>(rows:Seq<Child<I,NodeTotals>>, n:nat) -> (nat,nat,nat)
    decreases n,
{
    if n == 0 { (0,0,0) } else {
        let prev = counts(rows,(n-1) as nat);
        let t = rows[n-1].totals;
        (prev.0+t.entries as nat,prev.1+t.logical_bytes as nat,prev.2+t.quota_bytes as nat)
    }
}

proof fn monotone<I>(rows:Seq<Child<I,NodeTotals>>,a:nat,b:nat)
    requires a <= b <= rows.len(),
    ensures counts(rows,a).0 <= counts(rows,b).0 && counts(rows,a).1 <= counts(rows,b).1 &&
        counts(rows,a).2 <= counts(rows,b).2,
    decreases b-a,
{
    if b > a { monotone(rows,a,(b-1) as nat); }
}

pub(super) proof fn entry_count_prefix<I>(rows: Seq<Child<I, NodeTotals>>, a: nat, b: nat)
    requires a <= b <= rows.len(),
    ensures counts(rows, a).0 <= counts(rows, b).0,
{
    monotone(rows, a, b);
}

pub(super) fn sum<I>(rows:&[Child<I,NodeTotals>]) -> (out:Option<NodeTotals>)
    ensures ({
        let c = counts(rows@,rows.len() as nat);
        &&& out.is_some() == (c.0 <= u64::MAX && c.1 <= u64::MAX && c.2 <= u64::MAX)
        &&& out matches Some(t) ==> (t.entries as nat,t.logical_bytes as nat,t.quota_bytes as nat) == c
    }),
{
    let mut i = 0usize;
    let mut total = NodeTotals {entries:0,logical_bytes:0,quota_bytes:0};
    while i < rows.len()
        invariant i <= rows.len(),
            (total.entries as nat,total.logical_bytes as nat,total.quota_bytes as nat) == counts(rows@,i as nat),
        decreases rows.len()-i,
    {
        let value = rows[i].totals;
        proof { monotone(rows@,i as nat+1,rows.len() as nat); }
        total = total.checked_add(value).ok()?;
        i = i.saturating_add(1);
    }
    Some(total)
}

pub(super) open spec fn pending_children(children:Seq<Child<ObjectId,NodeTotals>>,n:int)
    -> Seq<(ObjectId,bool)>
{
    Seq::new(n as nat, |i:int| (children[children.len()-1-i].object,false))
}

/// Push the parent completion behind every child, preserving their wire order on pop.
pub(super) fn schedule_validation(
    stack:&mut Vec<(ObjectId,bool)>,parent:ObjectId,children:&[Child<ObjectId,NodeTotals>],
)
    ensures final(stack)@ == old(stack)@.push((parent,true))
        + pending_children(children@,children.len() as int),
{
    let ghost prefix = stack@.push((parent,true));
    stack.push((parent,true));
    let mut remaining = children.len();
    assert(pending_children(children@,0) =~= Seq::<(ObjectId,bool)>::empty());
    while remaining > 0
        invariant remaining <= children.len(),
            prefix == old(stack)@.push((parent,true)),
            stack@ == prefix + pending_children(children@,children.len()-remaining),
        decreases remaining,
    {
        let ghost previous = stack@;
        let ghost scheduled = children.len()-remaining;
        remaining = remaining.saturating_sub(1);
        let child = children[remaining].object;
        stack.push((child,false));
        assert(pending_children(children@,scheduled+1) =~=
            pending_children(children@,scheduled).push((child,false)));
        assert(stack@ =~= prefix + pending_children(children@,scheduled+1)) by {
            assert(stack@ == previous.push((child,false)));
        };
    }
}

pub(super) enum ValidationMark { Visiting, Complete }

/// Mark the scheduled page as visiting and report any prior visit.
pub(super) fn enter_validation(marks:&mut BTreeMap<ObjectId,ValidationMark>,id:ObjectId) -> (prior:Option<ValidationMark>)
    requires btree_map_inv(old(marks)),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
    ensures btree_map_inv(final(marks)),final(marks)@ == old(marks)@.insert(id,ValidationMark::Visiting),
        prior == old(marks)@.get(id),
{
    marks.insert(id,ValidationMark::Visiting)
}

pub(super) enum ExpansionError<E> { Cycle, Reused, Source(E) }

pub(super) open spec fn loaded_children(handle:Loaded) -> Seq<Child<ObjectId,NodeTotals>> {
    match handle.node {
        Node::Leaf(_) => Seq::empty(),
        Node::Branch(branch) => branch.children@,
    }
}

/// Mark and load the scheduled page before making any new stack entries.
pub(super) fn expand_validation<S,E,Load>(
    stack:&mut Vec<(ObjectId,bool)>,marks:&mut BTreeMap<ObjectId,ValidationMark>,
    state:S,object:ObjectId,load:Load,
) -> (out:Result<(S,Loaded),ExpansionError<E>>)
    where Load:FnOnce(S,ObjectId)->Result<(S,Loaded),E>,
    requires btree_map_inv(old(marks)),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        !old(marks)@.contains_key(object) ==> load.requires((state,object)),
    ensures btree_map_inv(final(marks)),final(marks)@ == old(marks)@.insert(object,ValidationMark::Visiting),
        match out {
            Ok((next,page)) => !old(marks)@.contains_key(object) &&
                load.ensures((state,object),Ok((next,page))) && final(stack)@ ==
                    old(stack)@.push((object,true)) + pending_children(loaded_children(page),loaded_children(page).len() as int),
            Err(error) => final(stack)@ == old(stack)@ && match error {
                ExpansionError::Cycle => old(marks)@.get(object) == Some(ValidationMark::Visiting),
                ExpansionError::Reused => old(marks)@.get(object) == Some(ValidationMark::Complete),
                ExpansionError::Source(e) => !old(marks)@.contains_key(object) && load.ensures((state,object),Err(e)),
            },
        },
{
    match enter_validation(marks,object) {
        Some(ValidationMark::Visiting) => return Err(ExpansionError::Cycle),
        Some(ValidationMark::Complete) => return Err(ExpansionError::Reused),
        None => {},
    }
    assert(!old(marks)@.contains_key(object));
    let (next,page) = match load(state,object) {
        Ok(result) => result,
        Err(error) => return Err(ExpansionError::Source(error)),
    };
    assert(load.ensures((state,object),Ok((next,page))));
    let children = match &page.node {
        Node::Branch(branch) => branch.children.as_slice(),
        Node::Leaf(_) => &[],
    };
    assert(children@ == loaded_children(page));
    schedule_validation(stack,object,children);
    Ok((next,page))
}

/// Mark the exact completed page without changing any other traversal marks.
pub(super) fn finish_validation(marks:&mut BTreeMap<ObjectId,ValidationMark>,id:ObjectId)
    requires btree_map_inv(old(marks)),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
    ensures btree_map_inv(final(marks)),final(marks)@ == old(marks)@.insert(id,ValidationMark::Complete),
{
    marks.insert(id,ValidationMark::Complete);
}

/// Load, validate and publish the summary for the scheduled completion address.
pub(super) fn complete_validation<S,V,E,Load,Validate>(
    marks:&mut BTreeMap<ObjectId,ValidationMark>,computed:BTreeMap<ObjectId,V>,
    state:S,object:ObjectId,load:Load,validate:Validate,
) -> (out:Result<(S,BTreeMap<ObjectId,V>),E>)
    where Load:FnOnce(S,ObjectId)->Result<(S,Loaded),E>,
        Validate:FnOnce(S,Loaded,BTreeMap<ObjectId,V>)->Result<(S,BTreeMap<ObjectId,V>,V),E>,
    requires btree_map_inv(old(marks)),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        load.requires((state,object)),
        forall|next:S,page:Loaded| #[trigger] load.ensures((state,object),Ok((next,page))) ==>
            validate.requires((next,page,computed)),
        forall|next:S,page:Loaded,after:S,remaining:BTreeMap<ObjectId,V>,summary:V|
            #[trigger] validate.ensures((next,page,computed),Ok((after,remaining,summary))) ==> btree_map_inv(&remaining),
    ensures btree_map_inv(final(marks)),
        match out {
            Ok((after,done)) => btree_map_inv(&done)
                && final(marks)@ == old(marks)@.insert(object,ValidationMark::Complete)
                && (exists|next:S,page:Loaded,remaining:BTreeMap<ObjectId,V>,summary:V|
                    #[trigger] load.ensures((state,object),Ok((next,page))) &&
                    #[trigger] validate.ensures((next,page,computed),Ok((after,remaining,summary))) &&
                    done@ == remaining@.insert(object,summary)),
            Err(error) => final(marks)@ == old(marks)@ && (load.ensures((state,object),Err(error)) ||
                exists|next:S,page:Loaded| #[trigger] load.ensures((state,object),Ok((next,page))) &&
                    #[trigger] validate.ensures((next,page,computed),Err(error))),
        },
{
    let (next,page) = load(state,object)?;
    let ghost loaded = page;
    let ghost loaded_state = next;
    let (after,mut remaining,summary) = validate(next,page,computed)?;
    let ghost pending = remaining;
    assert(load.ensures((state,object),Ok((loaded_state,loaded))));
    assert(validate.ensures((loaded_state,loaded,computed),Ok((after,pending,summary))));
    assert(btree_map_inv(&remaining));
    remaining.insert(object,summary);
    assert(btree_map_inv(&remaining));
    finish_validation(marks,object);
    assert(marks@ == old(marks)@.insert(object,ValidationMark::Complete));
    assert(exists|next:S,page:Loaded,rest:BTreeMap<ObjectId,V>,value:V|
        #[trigger] load.ensures((state,object),Ok((next,page))) &&
        #[trigger] validate.ensures((next,page,computed),Ok((after,rest,value))) &&
        remaining@ == rest@.insert(object,value)) by {
        assert(remaining@ == pending@.insert(object,summary));
    };
    let out = Ok((after,remaining));
    assert(out matches Ok((s,done)) && s == after && done == remaining);
    assert(out is Ok);
    out
}

/// Consume completed validation at the scheduled object address exactly once.
pub(super) fn take_validated<V>(computed:&mut BTreeMap<ObjectId,V>,id:ObjectId) -> (out:Option<V>)
    requires btree_map_inv(old(computed)),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
    ensures btree_map_inv(final(computed)),final(computed)@ == old(computed)@.remove(id),
        out == old(computed)@.get(id),
{
    computed.remove(&id)
}

/// Consume the completed child named by the authenticated branch pointer.
pub(super) fn take_validated_child<V>(computed:&mut BTreeMap<ObjectId,V>,pointer:&Child<ObjectId,NodeTotals>)
    -> (out:Option<V>)
    requires btree_map_inv(old(computed)),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
    ensures btree_map_inv(final(computed)),final(computed)@ == old(computed)@.remove(pointer.object),
        out == old(computed)@.get(pointer.object),
{
    take_validated(computed,pointer.object)
}

/// Consume the summaries at the first `count` parent pointers, in wire order.
pub(super) open spec fn consumed<V>(before:Map<ObjectId,V>,pointers:Seq<Child<ObjectId,NodeTotals>>,
    count:int,after:Map<ObjectId,V>,rows:Seq<V>) -> bool {
    let ids = Seq::new(count as nat,|i:int| pointers[i].object);
    &&& rows.len() == count
    &&& ids.no_duplicates()
    &&& after == before.remove_keys(ids.to_set())
    &&& forall|i:int| 0 <= i < count ==> before.get(pointers[i].object) == Some(#[trigger] rows[i])
}

/// Take every completed child exactly once and return the summaries in parent order.
pub(super) fn take_validated_children<V>(
    computed:&mut BTreeMap<ObjectId,V>,pointers:&[Child<ObjectId,NodeTotals>],
) -> (out:Result<Vec<V>,ObjectId>)
    requires btree_map_inv(old(computed)),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
    ensures btree_map_inv(final(computed)),
        match out {
            Ok(rows) => consumed(old(computed)@,pointers@,pointers.len() as int,final(computed)@,rows@),
            Err(missing) => exists|i:int,rows:Seq<V>| 0 <= i < pointers.len() &&
                #[trigger] consumed(old(computed)@,pointers@,i,final(computed)@,rows) &&
                pointers@[i].object == missing && !final(computed)@.contains_key(missing),
        },
{
    let mut rows = Vec::with_capacity(pointers.len());
    let mut i = 0usize;
    let ghost before = computed@;
    assert(consumed(before,pointers@,0,computed@,rows@)) by {
        let ids = Seq::<ObjectId>::new(0,|j:int| pointers@[j].object);
        assert(ids.len() == 0);
        assert(ids.no_duplicates());
        assert(ids.to_set() =~= Set::empty());
        assert(computed@ =~= before.remove_keys(ids.to_set()));
    };
    while i < pointers.len()
        invariant i <= pointers.len(), btree_map_inv(computed),
            before == old(computed)@, obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
            consumed(before,pointers@,i as int,computed@,rows@),
        decreases pointers.len()-i,
    {
        let pointer = &pointers[i];
        let ghost prior = computed@;
        let ghost prefix = rows@;
        let Some(summary) = take_validated_child(computed,pointer) else {
            assert(computed@ =~= prior);
            return Err(pointer.object);
        };
        rows.push(summary);
        proof {
            let ids = Seq::new(i as nat,|j:int| pointers@[j].object);
            let next = Seq::new(i as nat+1,|j:int| pointers@[j].object);
            assert(next =~= ids.push(pointer.object));
            ids.lemma_push_to_set_commute(pointer.object);
            assert(!ids.to_set().contains(pointer.object));
            assert(next.no_duplicates()) by {
                assert forall|a:int,b:int| 0 <= a < b < next.len() implies next[a] != next[b] by {
                    if b == i { assert(ids.to_set().contains(ids[a])); }
                }
            }
            assert(computed@ =~= before.remove_keys(next.to_set()));
            assert forall|j:int| 0 <= j <= i implies before.get(pointers@[j].object) == Some(#[trigger] rows@[j]) by {
                if j < i { assert(rows@[j] == prefix[j]); }
            }
            assert(consumed(before,pointers@,i as int+1,computed@,rows@));
        }
        i = i.saturating_add(1);
    }
    Ok(rows)
}

pub(super) open spec fn matches_validated_child<I>(pointer:&Child<I,NodeTotals>,parent_level:u16,
    minimum:Seq<u8>,level:u16,totals:NodeTotals) -> bool {
    pointer.lower_bound@ == minimum && pointer.level == level && pointer.totals == totals
        && level as int + 1 == parent_level
}

/// Compare the advertised child against the independently validated summary.
pub(super) fn admits_validated_child<I>(pointer:&Child<I,NodeTotals>,parent_level:u16,
    minimum:&[u8],level:u16,totals:NodeTotals) -> (accepted:bool)
    ensures accepted == matches_validated_child(pointer,parent_level,minimum@,level,totals),
{
    matches!(encoding::bytewise_cmp(&pointer.lower_bound,minimum),std::cmp::Ordering::Equal)
        && pointer.level == level && pointer.totals.entries == totals.entries
        && pointer.totals.logical_bytes == totals.logical_bytes
        && pointer.totals.quota_bytes == totals.quota_bytes
        && level.checked_add(1) == Some(parent_level)
}

#[derive(Debug)]
pub(super) struct ValidatedNode {
    pub(super) minimum_key:Vec<u8>,
    pub(super) maximum_key:Vec<u8>,
    pub(super) level:u16,
    pub(super) totals:NodeTotals,
}

pub(super) enum LeafSummaryError<E> { Value {index:Ghost<usize>,error:E}, Empty }

pub(super) open spec fn checked_leaf_values<'a,E,F:Fn(&'a ValueSlot)->Result<(),E>>(
    leaf:&'a Leaf<ValueSlot,NodeTotals>,count:int,check:F,
) -> bool {
    forall|i:int| 0 <= i < count ==> #[trigger] check.ensures((&leaf.entries@[i].value,),Ok(()))
}

/// Validate every recorded value and derive the bounds and totals of the loaded leaf.
pub(super) fn summarize_leaf<'a,E,F:Fn(&'a ValueSlot)->Result<(),E>>(
    leaf:&'a Leaf<ValueSlot,NodeTotals>,check:F,
) -> (out:Result<ValidatedNode,LeafSummaryError<E>>)
    requires forall|slot:&'a ValueSlot| #[trigger] check.requires((slot,)),
    ensures match out {
        Ok(summary) => leaf.entries.len() > 0 &&
            checked_leaf_values(leaf,leaf.entries.len() as int,check) &&
            summary.minimum_key@ == leaf.entries@.first().key@ &&
            summary.maximum_key@ == leaf.entries@.last().key@ &&
            summary.level == 0 && summary.totals == leaf.totals,
        Err(LeafSummaryError::Empty) => leaf.entries.len() == 0,
        Err(LeafSummaryError::Value {index,error}) => index@ < leaf.entries.len() &&
            checked_leaf_values(leaf,index@ as int,check) &&
            check.ensures((&leaf.entries@[index@ as int].value,),Err(error)),
    },
{
    let rows = leaf.entries.as_slice();
    let mut i = 0usize;
    while i < rows.len()
        invariant i <= rows.len(), rows@ == leaf.entries@,
            checked_leaf_values(leaf,i as int,check),
            forall|j:int| 0 <= j < i ==> #[trigger] check.ensures((&leaf.entries@[j].value,),Ok(())),
            forall|slot:&'a ValueSlot| #[trigger] check.requires((slot,)),
        decreases rows.len()-i,
    {
        let slot = &rows[i].value;
        let observed = check(slot);
        assert(check.ensures((slot,),observed));
        match observed {
            Ok(_unit) => {
                assert(_unit == ());
                assert(observed == Ok(_unit));
            },
            Err(error) => {
                assert(observed == Err(error));
                assert(check.ensures((slot,),Err(error)));
                assert(slot == &leaf.entries@[i as int].value);
                assert(check.ensures((&leaf.entries@[i as int].value,),Err(error)));
                return Err(LeafSummaryError::Value {index:Ghost(i),error});
            },
        }
        assert forall|j:int| 0 <= j <= i implies #[trigger] check.ensures((&leaf.entries@[j].value,),Ok(())) by {
            if j == i { assert(slot == &leaf.entries@[j].value); }
        }
        assert(checked_leaf_values(leaf,i as int+1,check));
        i = i.saturating_add(1);
    }
    let Some(first) = rows.first() else {return Err(LeafSummaryError::Empty);};
    let Some(last) = rows.last() else {return Err(LeafSummaryError::Empty);};
    Ok(ValidatedNode {
        minimum_key:first.key.clone(),maximum_key:last.key.clone(),level:0,totals:leaf.totals,
    })
}

pub(super) enum BranchValidationError { Summary, Overlap }

pub(super) open spec fn admitted_prefix(branch:&Branch<ObjectId,NodeTotals>,children:Seq<ValidatedNode>,n:int) -> bool {
    forall|i:int| 0 <= i < n ==> {
        let child = #[trigger] children[i];
        &&& matches_validated_child(&branch.children@[i],branch.level,child.minimum_key@,child.level,child.totals)
        &&& i > 0 ==> encoding::below(children[i-1].maximum_key@,child.minimum_key@)
    }
}

/// Check each consumed summary and the preceding range before moving to its neighbor.
pub(super) fn admit_branch_children(branch:&Branch<ObjectId,NodeTotals>,children:&[ValidatedNode])
    -> (out:Result<(),BranchValidationError>)
    ensures out.is_ok() ==> children.len() == branch.children.len() &&
        admitted_prefix(branch,children@,children.len() as int),
{
    if children.len() != branch.children.len() {return Err(BranchValidationError::Summary);}
    let mut i = 0usize;
    while i < children.len()
        invariant i <= children.len(), children.len() == branch.children.len(),
            admitted_prefix(branch,children@,i as int),
        decreases children.len()-i,
    {
        let child = &children[i];
        if !admits_validated_child(&branch.children[i],branch.level,&child.minimum_key,child.level,child.totals) {
            return Err(BranchValidationError::Summary);
        }
        if i > 0 && !encoding::bytewise_less(&children[i.saturating_sub(1)].maximum_key,&child.minimum_key) {
            return Err(BranchValidationError::Overlap);
        }
        assert(admitted_prefix(branch,children@,i as int+1)) by {
            assert forall|j:int| 0 <= j <= i implies {
                let child = #[trigger] children@[j];
                &&& matches_validated_child(&branch.children@[j],branch.level,child.minimum_key@,child.level,child.totals)
                &&& j > 0 ==> encoding::below(children@[j-1].maximum_key@,child.minimum_key@)
            } by {
                if j == i && i > 0 { assert(children@[i as int-1].maximum_key@ == children@[i.saturating_sub(1) as int].maximum_key@); }
            }
        };
        i = i.saturating_add(1);
    }
    Ok(())
}

pub(super) open spec fn validated_totals(children:Seq<ValidatedNode>,n:nat) -> (nat,nat,nat)
    decreases n,
{
    if n == 0 { (0,0,0) } else {
        let old = validated_totals(children,(n-1) as nat);
        let t = children[n-1].totals;
        (old.0+t.entries as nat,old.1+t.logical_bytes as nat,old.2+t.quota_bytes as nat)
    }
}

pub(super) enum BranchSummaryError { Admission(BranchValidationError), Overflow(TotalOverflow), Totals, Empty }

pub(super) open spec fn summarized_branch(
    branch:&Branch<ObjectId,NodeTotals>,children:Seq<ValidatedNode>,summary:ValidatedNode,
) -> bool {
    &&& children.len() == branch.children.len() && children.len() > 0
    &&& admitted_prefix(branch,children,children.len() as int)
    &&& summary.minimum_key@ == children.first().minimum_key@
    &&& summary.maximum_key@ == children.last().maximum_key@
    &&& summary.level == branch.level && summary.totals == branch.totals
    &&& (summary.totals.entries as nat,summary.totals.logical_bytes as nat,summary.totals.quota_bytes as nat)
        == validated_totals(children,children.len() as nat)
}

/// Derive the parent summary from the validated children and check its advertised totals.
pub(super) fn summarize_branch(branch:&Branch<ObjectId,NodeTotals>,children:&[ValidatedNode])
    -> (out:Result<ValidatedNode,BranchSummaryError>)
    ensures out matches Ok(summary) ==> summarized_branch(branch,children@,summary),
{
    match admit_branch_children(branch,children) {
        Ok(()) => {},
        Err(error) => return Err(BranchSummaryError::Admission(error)),
    }
    let mut total = NodeTotals {entries:0,logical_bytes:0,quota_bytes:0};
    let mut i = 0usize;
    while i < children.len()
        invariant i <= children.len(),
            (total.entries as nat,total.logical_bytes as nat,total.quota_bytes as nat) == validated_totals(children@,i as nat),
        decreases children.len()-i,
    {
        total = match total.checked_add(children[i].totals) {
            Ok(sum) => sum,
            Err(error) => return Err(BranchSummaryError::Overflow(error)),
        };
        i = i.saturating_add(1);
    }
    if total.entries != branch.totals.entries || total.logical_bytes != branch.totals.logical_bytes
        || total.quota_bytes != branch.totals.quota_bytes {
        return Err(BranchSummaryError::Totals);
    }
    let Some(first) = children.first() else {return Err(BranchSummaryError::Empty);};
    let Some(last) = children.last() else {return Err(BranchSummaryError::Empty);};
    Ok(ValidatedNode {
        minimum_key:first.minimum_key.clone(),maximum_key:last.maximum_key.clone(),
        level:branch.level,totals:total,
    })
}

pub(super) enum PageValidationError<E> { Leaf(LeafSummaryError<E>), MissingChild, Branch(BranchSummaryError) }

pub(super) open spec fn validated_page<'a,E,F:Fn(&'a ValueSlot)->Result<(),E>>(
    handle:&'a Loaded,before:Map<ObjectId,ValidatedNode>,after:Map<ObjectId,ValidatedNode>,
    summary:ValidatedNode,check:F,
) -> bool {
    match &handle.node {
        Node::Leaf(leaf) => after == before && leaf.entries.len() > 0
            && checked_leaf_values(leaf,leaf.entries.len() as int,check)
            && summary.minimum_key@ == leaf.entries@.first().key@
            && summary.maximum_key@ == leaf.entries@.last().key@
            && summary.level == 0 && summary.totals == leaf.totals,
        Node::Branch(branch) => exists|children:Seq<ValidatedNode>|
            #[trigger] consumed(before,branch.children@,branch.children.len() as int,after,children)
                && #[trigger] summarized_branch(branch,children,summary),
    }
}

/// Validate a single loaded page against its leaf values or its completed children.
pub(super) fn validate_loaded_page<'a,E,F:Fn(&'a ValueSlot)->Result<(),E>>(
    handle:&'a Loaded,computed:&mut BTreeMap<ObjectId,ValidatedNode>,check:F,
) -> (out:Result<ValidatedNode,PageValidationError<E>>)
    requires btree_map_inv(old(computed)),obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        forall|slot:&'a ValueSlot| #[trigger] check.requires((slot,)),
    ensures btree_map_inv(final(computed)),
        out matches Ok(summary) ==> validated_page(handle,old(computed)@,final(computed)@,summary,check),
{
    match &handle.node {
        Node::Leaf(leaf) => match summarize_leaf(leaf,check) {
            Ok(summary) => Ok(summary),
            Err(error) => Err(PageValidationError::Leaf(error)),
        },
        Node::Branch(branch) => {
            let Ok(children) = take_validated_children(computed,&branch.children) else {
                return Err(PageValidationError::MissingChild);
            };
            match summarize_branch(branch,&children) {
                Ok(summary) => {
                    assert(validated_page(handle,old(computed)@,computed@,summary,check)) by {
                        assert(consumed(old(computed)@,branch.children@,branch.children.len() as int,computed@,children@));
                        assert(summarized_branch(branch,children@,summary));
                    }
                    Ok(summary)
                },
                Err(error) => Err(PageValidationError::Branch(error)),
            }
        },
    }
}

pub(super) enum TraversalError<E> { Expansion(ObjectId,ExpansionError<E>), Completion(E), Root(ObjectId) }

pub(super) open spec fn completed_summary<S,V,E,L,F>(address:ObjectId,summary:V,load:L,validate:F) -> bool
    where L:Fn(S,ObjectId)->Result<(S,Loaded),E>,
        F:Fn(S,Loaded,BTreeMap<ObjectId,V>)->Result<(S,BTreeMap<ObjectId,V>,V),E>,
{
    exists|before:S,next:S,after:S,page:Loaded,prior:BTreeMap<ObjectId,V>,remaining:BTreeMap<ObjectId,V>|
        #[trigger] load.ensures((before,address),Ok((next,page))) &&
        #[trigger] validate.ensures((next,page,prior),Ok((after,remaining,summary)))
}

#[cfg(verus_keep_ghost)]
pub(super) type Completion<S,V> = (ObjectId,V,S,S,S,Loaded,BTreeMap<ObjectId,V>,BTreeMap<ObjectId,V>);

/// Every summary available to a completed page came from an earlier completion.
pub(super) open spec fn completion_history<S,V,E,L,F>(history:Seq<Completion<S,V>>,load:L,validate:F) -> bool
    where L:Fn(S,ObjectId)->Result<(S,Loaded),E>,
        F:Fn(S,Loaded,BTreeMap<ObjectId,V>)->Result<(S,BTreeMap<ObjectId,V>,V),E>,
{
    forall|i:int| 0 <= i < history.len() ==> {
        let (id,summary,before,next,after,page,prior,remaining) = #[trigger] history[i];
        &&& load.ensures((before,id),Ok((next,page)))
        &&& validate.ensures((next,page,prior),Ok((after,remaining,summary)))
        &&& (forall|key:ObjectId| #[trigger] prior@.contains_key(key) ==>
            exists|j:int| 0 <= j < i && (#[trigger] history[j]).0 == key && history[j].1 == prior@[key])
    }
}

pub(super) open spec fn completed_tree<S,V,E,L,F>(root:ObjectId,summary:V,load:L,validate:F) -> bool
    where L:Fn(S,ObjectId)->Result<(S,Loaded),E>,
        F:Fn(S,Loaded,BTreeMap<ObjectId,V>)->Result<(S,BTreeMap<ObjectId,V>,V),E>,
{
    exists|history:Seq<Completion<S,V>>,i:int| #[trigger] completion_history(history,load,validate)
        && 0 <= i < history.len() && (#[trigger] history[i]).0 == root && history[i].1 == summary
}

/// Traverse the scheduled checkpoint and return only the root's completed summary.
#[verifier::exec_allows_no_decreases_clause]
pub(super) fn validate_postorder<S,V,E,L,F>(state:S,root:ObjectId,load:L,validate:F)
    -> (out:Result<V,TraversalError<E>>)
    where L:Fn(S,ObjectId)->Result<(S,Loaded),E>+Copy,
        F:Fn(S,Loaded,BTreeMap<ObjectId,V>)->Result<(S,BTreeMap<ObjectId,V>,V),E>+Copy,
    requires obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        forall|s:S,address:ObjectId| #[trigger] load.requires((s,address)),
        forall|s:S,page:Loaded,prior:BTreeMap<ObjectId,V>| btree_map_inv(&prior) ==> #[trigger] validate.requires((s,page,prior)),
        forall|s:S,page:Loaded,prior:BTreeMap<ObjectId,V>,after:S,remaining:BTreeMap<ObjectId,V>,summary:V|
            #[trigger] validate.ensures((s,page,prior),Ok((after,remaining,summary))) ==>
                btree_map_inv(&remaining) && (forall|id:ObjectId| #[trigger] remaining@.contains_key(id) ==>
                    prior@.contains_key(id) && remaining@[id] == prior@[id]),
    ensures out matches Ok(summary) ==> completed_summary(root,summary,load,validate) && completed_tree(root,summary,load,validate),
{
    let mut marks = BTreeMap::new();
    let mut computed = BTreeMap::new();
    let mut stack = Vec::new();
    stack.push((root,false));
    let mut current = state;
    let ghost mut history = Seq::<Completion<S,V>>::empty();
    while let Some((address,expanded)) = stack.pop()
        invariant obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
            btree_map_inv(&marks),btree_map_inv(&computed),
            forall|s:S,address:ObjectId| #[trigger] load.requires((s,address)),
            forall|s:S,page:Loaded,prior:BTreeMap<ObjectId,V>| btree_map_inv(&prior) ==> #[trigger] validate.requires((s,page,prior)),
            forall|s:S,page:Loaded,prior:BTreeMap<ObjectId,V>,after:S,remaining:BTreeMap<ObjectId,V>,summary:V|
                #[trigger] validate.ensures((s,page,prior),Ok((after,remaining,summary))) ==>
                    btree_map_inv(&remaining) && (forall|id:ObjectId| #[trigger] remaining@.contains_key(id) ==>
                        prior@.contains_key(id) && remaining@[id] == prior@[id]),
            completion_history(history,load,validate),
            forall|address:ObjectId| #[trigger] computed@.contains_key(address) ==>
                completed_summary(address,computed@[address],load,validate)
                && (exists|i:int| 0 <= i < history.len() && (#[trigger] history[i]).0 == address
                    && history[i].1 == computed@[address]),
    {
        if expanded {
            let ghost before = current;
            let ghost prior = computed;
            match complete_validation(&mut marks,computed,current,address,load,validate) {
                Ok((after,done)) => {
                    proof {
                        let (next,page,remaining,summary) = choose|next:S,page:Loaded,remaining:BTreeMap<ObjectId,V>,summary:V|
                            #[trigger] load.ensures((before,address),Ok((next,page))) &&
                            #[trigger] validate.ensures((next,page,prior),Ok((after,remaining,summary))) &&
                            done@ == remaining@.insert(address,summary);
                        assert(completed_summary(address,summary,load,validate));
                        let earlier = history;
                        let step = (address,summary,before,next,after,page,prior,remaining);
                        history = earlier.push(step);
                        assert forall|i:int| 0 <= i < history.len() implies {
                            let (id,value,b,n,a,p,old,rest) = #[trigger] history[i];
                            &&& load.ensures((b,id),Ok((n,p)))
                            &&& validate.ensures((n,p,old),Ok((a,rest,value)))
                            &&& (forall|key:ObjectId| #[trigger] old@.contains_key(key) ==>
                                exists|j:int| 0 <= j < i && (#[trigger] history[j]).0 == key && history[j].1 == old@[key])
                        } by {
                            if i < earlier.len() {
                                assert(history[i] == earlier[i]);
                                assert forall|key:ObjectId| #[trigger] history[i].6@.contains_key(key) implies
                                    exists|j:int| 0 <= j < i && (#[trigger] history[j]).0 == key &&
                                        history[j].1 == history[i].6@[key] by {
                                    let j = choose|j:int| 0 <= j < i && (#[trigger] earlier[j]).0 == key &&
                                        earlier[j].1 == earlier[i].6@[key];
                                    assert(history[j] == earlier[j]);
                                }
                            } else {
                                assert(history[i] == step);
                                assert forall|key:ObjectId| #[trigger] prior@.contains_key(key) implies
                                    exists|j:int| 0 <= j < i && (#[trigger] history[j]).0 == key &&
                                        history[j].1 == prior@[key] by {
                                    let j = choose|j:int| 0 <= j < earlier.len() && (#[trigger] earlier[j]).0 == key &&
                                        earlier[j].1 == prior@[key];
                                    assert(history[j] == earlier[j]);
                                }
                            }
                        }
                        assert(completion_history(history,load,validate));
                        assert forall|id:ObjectId| #[trigger] done@.contains_key(id) implies
                            completed_summary(id,done@[id],load,validate)
                            && (exists|i:int| 0 <= i < history.len() && (#[trigger] history[i]).0 == id
                                && history[i].1 == done@[id]) by {
                            if id != address {
                                assert(remaining@.contains_key(id));
                                assert(prior@.contains_key(id));
                                assert(done@[id] == prior@[id]);
                                let i = choose|i:int| 0 <= i < earlier.len() && (#[trigger] earlier[i]).0 == id
                                    && earlier[i].1 == prior@[id];
                                assert(history[i] == earlier[i]);
                            } else {
                                assert(history[earlier.len() as int] == step);
                                assert(done@[id] == summary);
                            }
                        }
                    }
                    current = after;
                    computed = done;
                },
                Err(error) => return Err(TraversalError::Completion(error)),
            }
        } else {
            match expand_validation(&mut stack,&mut marks,current,address,load) {
                Ok((next,_)) => current = next,
                Err(error) => return Err(TraversalError::Expansion(address,error)),
            }

        }
    }
    match take_validated(&mut computed,root) {
        Some(summary) => {
            assert(completed_tree(root,summary,load,validate));
            Ok(summary)
        },
        None => Err(TraversalError::Root(root)),
    }
}

/// A successful traversal retains the page law for every completion in its history.
pub(super) open spec fn validated_checkpoint<S,E,L,F>(root:ObjectId,summary:ValidatedNode,load:L,check:F) -> bool
    where L:Fn(S,ObjectId)->Result<(S,Loaded),E>, F:Fn(&ValueSlot)->Result<(),E>,
{
    exists|history:Seq<Completion<S,ValidatedNode>>,r:int|
        0 <= r < history.len() && (#[trigger] history[r]).0 == root && history[r].1 == summary
        && (forall|i:int| 0 <= i < history.len() ==> {
            let (id,value,before,next,_,page,prior,remaining) = #[trigger] history[i];
            &&& load.ensures((before,id),Ok((next,page)))
            &&& validated_page(&page,prior@,remaining@,value,check)
            &&& (forall|key:ObjectId| #[trigger] prior@.contains_key(key) ==>
                exists|j:int| 0 <= j < i && (#[trigger] history[j]).0 == key && history[j].1 == prior@[key])
        })
}

/// Run the verified traversal with the concrete leaf and branch validator.
#[cfg(verus_keep_ghost)]
pub(super) fn validate_checkpoint<S,E,L,F,A>(state:S,root:ObjectId,load:L,check:F,map_error:A)
    -> (out:Result<ValidatedNode,TraversalError<E>>)
    where L:Fn(S,ObjectId)->Result<(S,Loaded),E>+Copy,
        F:Fn(&ValueSlot)->Result<(),E>+Copy, A:Fn(ObjectId,PageValidationError<E>)->E+Copy,
    requires obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        forall|s:S,id:ObjectId| #[trigger] load.requires((s,id)),
        forall|slot:&ValueSlot| #[trigger] check.requires((slot,)),
        forall|id:ObjectId,e:PageValidationError<E>| #[trigger] map_error.requires((id,e)),
    ensures out matches Ok(summary) ==> validated_checkpoint(root,summary,load,check),
{
    let validate = |state:S,page:Loaded,mut prior:BTreeMap<ObjectId,ValidatedNode>|
        -> (out:Result<(S,BTreeMap<ObjectId,ValidatedNode>,ValidatedNode),E>)
        requires btree_map_inv(&prior),
        ensures out matches Ok((_,remaining,summary)) ==>
            btree_map_inv(&remaining) &&
            validated_page(&page,prior@,remaining@,summary,check) &&
            (forall|id:ObjectId| #[trigger] remaining@.contains_key(id) ==>
                prior@.contains_key(id) && remaining@[id] == prior@[id]),
    {
        // The traversal supplies well-formed ordered maps throughout.
        let ghost before = prior@;
        match validate_loaded_page(&page,&mut prior,check) {
            Ok(summary) => {
                proof {
                    if page.node is Branch {
                        let branch = page.node->Branch_0;
                        let rows = choose|rows:Seq<ValidatedNode>|
                            #[trigger] consumed(before,branch.children@,branch.children.len() as int,prior@,rows)
                            && summarized_branch(&branch,rows,summary);
                        assert(consumed(before,branch.children@,branch.children.len() as int,prior@,rows));
                    }
                }
                Ok((state,prior,summary))
            },
            Err(error) => Err(map_error(page.object,error)),
        }
    };
    let result = validate_postorder(state,root,load,validate);
    proof {
        if let Ok(summary) = &result {
            let (history,r) = choose|history:Seq<Completion<S,ValidatedNode>>,r:int|
                #[trigger] completion_history(history,load,validate)
                && 0 <= r < history.len() && (#[trigger] history[r]).0 == root && history[r].1 == *summary;
            assert forall|i:int| 0 <= i < history.len() implies {
                let (id,value,before,next,_,page,prior,remaining) = #[trigger] history[i];
                &&& load.ensures((before,id),Ok((next,page)))
                &&& validated_page(&page,prior@,remaining@,value,check)
                &&& (forall|key:ObjectId| #[trigger] prior@.contains_key(key) ==>
                    exists|j:int| 0 <= j < i && (#[trigger] history[j]).0 == key && history[j].1 == prior@[key])
            } by {
                let (_,value,_,next,after,page,prior,remaining) = history[i];
                assert(validate.ensures((next,page,prior),Ok((after,remaining,value))));
            }
            assert(validated_checkpoint(root,*summary,load,check));
        }
    }
    result
}

/// Check fence ordering before evaluating sums, preserving native error precedence.
fn canonical<I>(rows:&[Child<I,NodeTotals>],expected:NodeTotals) -> (out:Option<bool>)
    ensures out == if !ordered(rows@,rows.len() as nat) { Some(false) } else {
        let c = counts(rows@,rows.len() as nat);
        if c.0 > u64::MAX || c.1 > u64::MAX || c.2 > u64::MAX { None }
        else { Some(c == (expected.entries as nat,expected.logical_bytes as nat,expected.quota_bytes as nat)) }
    },
{
    let mut i = 1usize;
    while i < rows.len()
        invariant 1 <= i && ordered(rows@,i as nat),
        decreases rows.len()-i,
    {
        if !encoding::bytewise_less(&rows[i.saturating_sub(1)].lower_bound,&rows[i].lower_bound) {
            assert(!encoding::below(rows@[i as int-1].lower_bound@,rows@[i as int].lower_bound@));
            assert(!ordered(rows@,rows.len() as nat));
            return Some(false);
        }
        i = i.saturating_add(1);
    }
    let t = sum(rows)?;
    Some(t.entries == expected.entries && t.logical_bytes == expected.logical_bytes && t.quota_bytes == expected.quota_bytes)
}

pub(super) enum FinishError { Trailing, NonCanonical, Overflow }

pub(super) open spec fn finished<I>(end:usize,length:usize,level:u16,children:Vec<Child<I,NodeTotals>>,totals:NodeTotals)
    -> Result<Branch<I,NodeTotals>,FinishError> {
        let c = counts(children@,children.len() as nat);
        if end != length { Err(FinishError::Trailing) }
        else if !ordered(children@,children.len() as nat) { Err(FinishError::NonCanonical) }
        else if c.0 > u64::MAX || c.1 > u64::MAX || c.2 > u64::MAX { Err(FinishError::Overflow) }
        else if c != (totals.entries as nat,totals.logical_bytes as nat,totals.quota_bytes as nat) {
            Err(FinishError::NonCanonical)
        } else { Ok(Branch {level,children,totals}) }
}

pub(super) fn finish<I>(end:usize, length:usize, level:u16, children:Vec<Child<I,NodeTotals>>, totals:NodeTotals)
    -> (out:Result<Branch<I,NodeTotals>,FinishError>)
    ensures out == finished(end,length,level,children,totals),
{
    if end != length { return Err(FinishError::Trailing); }
    match canonical(&children,totals) {
        None => Err(FinishError::Overflow),
        Some(false) => Err(FinishError::NonCanonical),
        Some(true) => Ok(Branch {level,children,totals}),
    }
}
}
