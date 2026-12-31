//! Extent selection and namespace agreement during journal replay.
use super::state_update::recovered_truncate;
use super::{
    Extent, ReadExtent, RegionState, overlap_in_scan, push_overlap, push_truncate,
    recovered_overlay, replaced_prefix, truncate_in_scan, truncate_map_key, truncated_prefix,
};
use crate::hosted_volume_region_move::{MoveStep, batch_edge, batch_trace};
use vstd::prelude::*;

verus! {

/// Sorted, complete overlap scans of the same extent map select the same
/// old rows. The native BTreeMap scan supplies the ordering.
pub(super) open spec fn selects_write_overlaps(
    map:Map<u64,Extent>,write:ReadExtent,rows:Seq<ReadExtent>,
) -> bool {
    &&& forall|i:int| 0<=i<rows.len() ==> {
        let row=#[trigger] rows[i];
        &&& row.start<write.stop && write.start<row.stop
        &&& map.contains_key(row.start)
        &&& map[row.start]==(Extent{logical_end:row.stop,physical_offset:row.physical})
    }
    &&& forall|i:int,j:int| 0<=i<j<rows.len() ==> (#[trigger] rows[i]).start<(#[trigger] rows[j]).start
    &&& forall|key:u64| #[trigger] map.contains_key(key)
        && key<write.stop && write.start<map[key].logical_end
        ==> exists|i:int| 0<=i<rows.len() && (#[trigger] rows[i]).start==key
}

pub(super) proof fn equal_overlay_selections(
    map:Map<u64,Extent>,write:ReadExtent,left:Seq<ReadExtent>,right:Seq<ReadExtent>,
)
    requires selects_write_overlaps(map,write,left), selects_write_overlaps(map,write,right),
    ensures left==right,
    decreases left.len(),
{
    if left.len()==0 {
        if right.len()>0 {
            let key=right[0].start;
            assert(exists|i:int| 0<=i<left.len() && (#[trigger] left[i]).start==key);
        }
    } else {
        let key=left[0].start;
        let j=choose|j:int| 0<=j<right.len() && (#[trigger] right[j]).start==key;
        let other=right[0].start;
        let i=choose|i:int| 0<=i<left.len() && (#[trigger] left[i]).start==other;
        assert(i==0 && j==0);
        assert(left[0]==right[0]);
        let tail_map=map.remove(key);
        let left_tail=left.drop_first();
        let right_tail=right.drop_first();
        proof_overlap_tail(map,write,left);
        proof_overlap_tail(map,write,right);
        equal_overlay_selections(tail_map,write,left_tail,right_tail);
        assert(left.len()==right.len());
        assert forall|at:int| 0<=at<left.len() implies left[at]==right[at] by {
            if at>0 {
                assert(left[at]==left_tail[at-1]);
                assert(right[at]==right_tail[at-1]);
            }
        }
        assert(left =~= right);
    }
}

proof fn proof_overlap_tail(map:Map<u64,Extent>,write:ReadExtent,rows:Seq<ReadExtent>)
    requires selects_write_overlaps(map,write,rows), rows.len()>0,
    ensures selects_write_overlaps(map.remove(rows[0].start),write,rows.drop_first()),
{
    let tail=rows.drop_first();
    let removed=rows[0].start;
    let remainder=map.remove(removed);
    assert forall|i:int| 0<=i<tail.len() implies {
        let item=#[trigger] tail[i];
        &&& item.start<write.stop && write.start<item.stop
        &&& remainder.contains_key(item.start)
        &&& remainder[item.start]==(Extent{logical_end:item.stop,physical_offset:item.physical})
    } by {
        assert(tail[i]==rows[i+1]);
        assert(rows[0].start<rows[i+1].start);
    }
    assert forall|i:int,j:int| 0<=i<j<tail.len() implies
        (#[trigger] tail[i]).start<(#[trigger] tail[j]).start by {
        assert(tail[i]==rows[i+1] && tail[j]==rows[j+1]);
    }
    assert forall|key:u64| #[trigger] remainder.contains_key(key)
        && key<write.stop && write.start<remainder[key].logical_end
        implies exists|i:int| 0<=i<tail.len() && (#[trigger] tail[i]).start==key by {
        let i=choose|i:int| 0<=i<rows.len() && (#[trigger] rows[i]).start==key;
        assert(i>0);
        assert(tail[i-1]==rows[i]);
    }
}

/// Once native selection meets the sorted, complete overlap contract,
/// the production overlay fold yields one extent map for a recovered write.
pub(super) proof fn recovered_overlays_agree(
    initial:Map<u64,Extent>,write:ReadExtent,left:Seq<ReadExtent>,right:Seq<ReadExtent>,
    left_result:Map<u64,Extent>,right_result:Map<u64,Extent>,
)
    requires selects_write_overlaps(initial,write,left), selects_write_overlaps(initial,write,right),
        left_result==replaced_prefix(initial,left,left.len() as nat,write.start,write.stop)
            .insert(write.start,Extent{logical_end:write.stop,physical_offset:write.physical}),
        right_result==replaced_prefix(initial,right,right.len() as nat,write.start,write.stop)
            .insert(write.start,Extent{logical_end:write.stop,physical_offset:write.physical}),
    ensures left_result==right_result,
{
    equal_overlay_selections(initial,write,left,right);
}

/// Compare the entire recovered region after equal replayed overwrites.
proof fn recovered_region_transitions_agree<Page>(
    before_left:&RegionState<Page>,before_right:&RegionState<Page>,
    after_left:&RegionState<Page>,after_right:&RegionState<Page>,write:ReadExtent,
    left:Seq<ReadExtent>,right:Seq<ReadExtent>,
)
    requires before_left.extents@==before_right.extents@,
        before_left.length==before_right.length,
        before_left.root==before_right.root, before_left.base_limit==before_right.base_limit,
        selects_write_overlaps(before_left.extents@,write,left),
        selects_write_overlaps(before_right.extents@,write,right),
        after_left.extents@==replaced_prefix(before_left.extents@,left,left.len() as nat,write.start,write.stop)
            .insert(write.start,Extent{logical_end:write.stop,physical_offset:write.physical}),
        after_right.extents@==replaced_prefix(before_right.extents@,right,right.len() as nat,write.start,write.stop)
            .insert(write.start,Extent{logical_end:write.stop,physical_offset:write.physical}),
        after_left.length==if before_left.length>write.stop {before_left.length} else {write.stop},
        after_right.length==if before_right.length>write.stop {before_right.length} else {write.stop},
        after_left.root==before_left.root, after_right.root==before_right.root,
        after_left.base_limit==before_left.base_limit, after_right.base_limit==before_right.base_limit,
    ensures after_left.extents@==after_right.extents@, after_left.length==after_right.length,
        after_left.root==after_right.root, after_left.base_limit==after_right.base_limit,
{
    recovered_overlays_agree(before_left.extents@,write,left,right,after_left.extents@,after_right.extents@);
}

spec fn regions_agree<Page>(left:RegionState<Page>,right:RegionState<Page>) -> bool {
    left.length==right.length && left.extents@==right.extents@
        && left.root==right.root && left.base_limit==right.base_limit
}

spec fn namespaces_agree<K,Page>(
    left:Map<K,RegionState<Page>>,right:Map<K,RegionState<Page>>,
) -> bool {
    &&& left.dom()==right.dom()
    &&& forall|name:K| #[trigger] left.contains_key(name)
        ==> regions_agree(left[name],right[name])
}

/// Compose the checked named-region borrow with a matching write result.
/// The old namespaces can use different backing map allocations.
proof fn replayed_region_update_preserves_namespace_agreement<K,Page>(
    before_left:Map<K,RegionState<Page>>,before_right:Map<K,RegionState<Page>>,
    after_left:Map<K,RegionState<Page>>,after_right:Map<K,RegionState<Page>>,
    name:K,left:RegionState<Page>,right:RegionState<Page>,
)
    requires namespaces_agree(before_left,before_right),
        regions_agree(left,right),
        after_left==before_left.insert(name,left),
        after_right==before_right.insert(name,right),
    ensures namespaces_agree(after_left,after_right),
{
    assert(after_left.dom() =~= after_right.dom());
    assert forall|key:K| #[trigger] after_left.contains_key(key)
        implies regions_agree(after_left[key],after_right[key]) by {
        if key==name {
            assert(after_left[key]==left && after_right[key]==right);
        } else {
            assert(before_left.contains_key(key));
            assert(after_left[key]==before_left[key] && after_right[key]==before_right[key]);
        }
    }
}

/// A write applied through the checked overlay on each view preserves the
/// entire namespace relation for the recorded region and all other keys.
proof fn replayed_overwrite_keeps_namespace_agreement<K,Page>(
    before_left:Map<K,RegionState<Page>>,before_right:Map<K,RegionState<Page>>,
    after_left:Map<K,RegionState<Page>>,after_right:Map<K,RegionState<Page>>,
    name:K,left:&RegionState<Page>,right:&RegionState<Page>,
    left_selection:&[ReadExtent],right_selection:&[ReadExtent],write:ReadExtent,length:u64,
)
    requires namespaces_agree(before_left,before_right), before_left.contains_key(name),
        selects_write_overlaps(before_left[name].extents@,write,left_selection@),
        selects_write_overlaps(before_right[name].extents@,write,right_selection@),
        recovered_overlay(before_left[name],*left,left_selection@,write,length),
        recovered_overlay(before_right[name],*right,right_selection@,write,length),
        length==if before_left[name].length>write.stop {before_left[name].length} else {write.stop},
        after_left==before_left.insert(name,*left),
        after_right==before_right.insert(name,*right),
    ensures namespaces_agree(after_left,after_right),
{
    assert(regions_agree(before_left[name],before_right[name]));
    recovered_region_transitions_agree(
        &before_left[name],&before_right[name],left,right,write,left_selection@,right_selection@,
    );
    replayed_region_update_preserves_namespace_agreement(
        before_left,before_right,after_left,after_right,name,*left,*right,
    );
}

/// Replay Create inserts the same empty state on both views, or rejects
/// the same duplicate name and leaves both predecessor namespaces intact.
proof fn replayed_create_preserves_namespace_agreement<K,Page>(
    before_left:Map<K,RegionState<Page>>,before_right:Map<K,RegionState<Page>>,
    after_left:Map<K,RegionState<Page>>,after_right:Map<K,RegionState<Page>>,
    name:K,left:RegionState<Page>,right:RegionState<Page>,left_created:bool,right_created:bool,
)
    requires namespaces_agree(before_left,before_right),
        left_created==!before_left.contains_key(name),
        right_created==!before_right.contains_key(name),
        left.length==0, left.extents@.is_empty(), left.root is None, left.base_limit==0,
        right.length==0, right.extents@.is_empty(), right.root is None, right.base_limit==0,
        after_left==if left_created {before_left.insert(name,left)} else {before_left},
        after_right==if right_created {before_right.insert(name,right)} else {before_right},
    ensures left_created==right_created,
        namespaces_agree(after_left,after_right),
        left_created ==> after_left[name]==left && after_right[name]==right,
        !left_created ==> after_left==before_left && after_right==before_right,
{
    assert(left_created==right_created);
    if left_created {
        assert(left.extents@ =~= right.extents@);
        replayed_region_update_preserves_namespace_agreement(
            before_left,before_right,after_left,after_right,name,left,right,
        );
    }
}

/// A checked Remove has the same success status on both namespace views
/// and preserves agreement for every region other than the removed name.
proof fn replayed_remove_preserves_namespace_agreement<K,Page>(
    before_left:Map<K,RegionState<Page>>,before_right:Map<K,RegionState<Page>>,
    after_left:Map<K,RegionState<Page>>,after_right:Map<K,RegionState<Page>>,
    name:K,left_removed:bool,right_removed:bool,
)
    requires namespaces_agree(before_left,before_right),
        left_removed==before_left.contains_key(name),
        right_removed==before_right.contains_key(name),
        after_left==before_left.remove(name),
        after_right==before_right.remove(name),
    ensures left_removed==right_removed,
        !after_left.contains_key(name), !after_right.contains_key(name),
        namespaces_agree(after_left,after_right),
{
    assert(after_left.dom() =~= after_right.dom());
    assert forall|key:K| #[trigger] after_left.contains_key(key)
        implies regions_agree(after_left[key],after_right[key]) by {
        assert(key!=name && before_left.contains_key(key));
        assert(after_left[key]==before_left[key] && after_right[key]==before_right[key]);
    }
}

/// The namespace effect of a successful checked Rename or Replace.
proof fn replayed_move_preserves_namespace_agreement<K,Page>(
    before_left:Map<K,RegionState<Page>>,before_right:Map<K,RegionState<Page>>,
    after_left:Map<K,RegionState<Page>>,after_right:Map<K,RegionState<Page>>,
    source:K,destination:K,replace:bool,
)
    requires namespaces_agree(before_left,before_right),
        before_left.contains_key(source), before_left.contains_key(destination)==replace,
        after_left==before_left.remove(source).insert(destination,before_left[source]),
        after_right==before_right.remove(source).insert(destination,before_right[source]),
    ensures namespaces_agree(after_left,after_right),
        after_left.contains_key(destination), after_right.contains_key(destination),
        regions_agree(after_left[destination],before_right[source]),
        source!=destination ==> !after_left.contains_key(source) && !after_right.contains_key(source),
{
    assert(before_right.contains_key(source));
    assert(before_right.contains_key(destination)==replace);
    assert(after_left.dom() =~= after_right.dom());
    assert forall|key:K| #[trigger] after_left.contains_key(key)
        implies regions_agree(after_left[key],after_right[key]) by {
        if key==destination {
            assert(after_left[key]==before_left[source] && after_right[key]==before_right[source]);
        } else {
            assert(key!=source && before_left.contains_key(key));
            assert(after_left[key]==before_left[key] && after_right[key]==before_right[key]);
        }
    }
}

/// Compose complete production batch traces once the actual descriptor
/// outputs have matching keys for each decoded item.
proof fn metadata_replay_preserves_namespace_agreement<T,K,Page,L,R>(
    items:Seq<T>,left:Seq<Map<K,RegionState<Page>>>,right:Seq<Map<K,RegionState<Page>>>,
    describe_left:L,describe_right:R,index:int,
)
    where L:Fn(&T)->MoveStep<K>, R:Fn(&T)->MoveStep<K>,
    requires left.len()==items.len()+1, right.len()==items.len()+1,
        batch_trace(items,left,left[0],describe_left),
        batch_trace(items,right,right[0],describe_right),
        namespaces_agree(left[0],right[0]), 0<=index<left.len(),
        forall|i:int,l:MoveStep<K>,r:MoveStep<K>| 0<=i<items.len()
            && #[trigger] describe_left.ensures((&items[i],),l)
            && #[trigger] describe_right.ensures((&items[i],),r)
            ==> l.source==r.source && l.destination==r.destination && l.replace==r.replace,
    ensures namespaces_agree(left[index],right[index]),
    decreases index,
{
    if index>0 {
        let i=index-1;
        metadata_replay_preserves_namespace_agreement(items,left,right,describe_left,describe_right,i);
        let old_left=left[i];
        let old_right=right[i];
        let new_left=left[index];
        let new_right=right[index];
        reveal(batch_trace);
        assert(0<=i<left.len()-1 && 0<=i<right.len()-1);
        assert(batch_edge(&items[i],left[i],left[i+1],describe_left));
        assert(batch_edge(&items[i],right[i],right[i+1],describe_right));
        let l=choose|step:MoveStep<K>| #[trigger] describe_left.ensures((&items[i],),step)
            && old_left.contains_key(step.source)
            && old_left.contains_key(step.destination)==step.replace
            && new_left==old_left.remove(step.source).insert(step.destination,old_left[step.source]);
        let r=choose|step:MoveStep<K>| #[trigger] describe_right.ensures((&items[i],),step)
            && old_right.contains_key(step.source)
            && old_right.contains_key(step.destination)==step.replace
            && new_right==old_right.remove(step.source).insert(step.destination,old_right[step.source]);
        assert(l.source==r.source && l.destination==r.destination && l.replace==r.replace);
        replayed_move_preserves_namespace_agreement(
            old_left,old_right,new_left,new_right,l.source,l.destination,l.replace,
        );
    }
}

/// A complete ordered source view and the native range bounds are enough
/// to show that every overlapping map row survives the bounded filter.
proof fn bounded_overlay_scan_covers(
    map:Map<u64,Extent>,write:ReadExtent,source:Seq<ReadExtent>,selected:Seq<ReadExtent>,
    previous:int,first:u64,
)
    requires write.start<write.stop, -1<=previous<source.len(),
        previous>=0 ==> source[previous].start<=write.start,
        forall|i:int| previous<i<source.len() ==> (#[trigger] source[i]).start>write.start,
        forall|i:int,j:int| 0<=i<j<source.len() ==> (#[trigger] source[i]).stop<=(#[trigger] source[j]).start,
        first==if previous>=0 && source[previous].stop>write.start {source[previous].start} else {write.start},
        forall|key:u64| #[trigger] map.contains_key(key) ==> exists|i:int|
            0<=i<source.len() && (#[trigger] source[i]).start==key
            && source[i].stop==map[key].logical_end && source[i].physical==map[key].physical_offset,
        forall|i:int| 0<=i<source.len() && first<=(#[trigger] source[i]).start<write.stop
            && source[i].stop>write.start ==> selected.contains(source[i]),
    ensures forall|key:u64| #[trigger] map.contains_key(key)
        && key<write.stop && write.start<map[key].logical_end
        ==> exists|i:int| 0<=i<selected.len() && (#[trigger] selected[i]).start==key,
{
    assert forall|key:u64| #[trigger] map.contains_key(key)
        && key<write.stop && write.start<map[key].logical_end
        implies exists|i:int| 0<=i<selected.len() && (#[trigger] selected[i]).start==key by {
        let index=choose|i:int| 0<=i<source.len() && (#[trigger] source[i]).start==key
            && source[i].stop==map[key].logical_end && source[i].physical==map[key].physical_offset;
        overlap_in_scan(source,write.start,write.stop,previous,first,index);
        let row=source[index];
        assert(selected.contains(row));
        let found=choose|i:int| 0<=i<selected.len() && selected[i]==row;
        assert(selected[found].start==key);
    }
}
proof fn filter_preserves_extent_order(source:Seq<ReadExtent>,keep:spec_fn(ReadExtent)->bool)
    requires forall|i:int,j:int| 0<=i<j<source.len() ==> (#[trigger] source[i]).start<(#[trigger] source[j]).start,
    ensures ({
        let out=source.filter(keep);
        forall|i:int,j:int| 0<=i<j<out.len() ==> (#[trigger] out[i]).start<(#[trigger] out[j]).start
    }),
    decreases source.len(),
{
    if source.len()>0 {
        let prefix=source.drop_last();
        let last=source.last();
        assert forall|i:int,j:int| 0<=i<j<prefix.len() implies
            (#[trigger] prefix[i]).start<(#[trigger] prefix[j]).start by {
            assert(prefix[i]==source[i] && prefix[j]==source[j]);
        }
        filter_preserves_extent_order(prefix,keep);
        prefix.lemma_filter_push(last,keep);
        assert(prefix.push(last) =~= source);
        let filtered=prefix.filter(keep);
        let out=source.filter(keep);
        assert forall|i:int,j:int| 0<=i<j<out.len() implies
            (#[trigger] out[i]).start<(#[trigger] out[j]).start by {
            if j<filtered.len() {
                assert(out[i]==filtered[i] && out[j]==filtered[j]);
            } else {
                assert(j==filtered.len() && keep(last));
                assert(out[i]==filtered[i] && out[j]==last);
                assert(filtered.contains(out[i]));
                prefix.lemma_filter_contains_rev(keep,out[i]);
                let at=choose|at:int| 0<=at<prefix.len() && prefix[at]==out[i];
                assert(prefix[at]==source[at] && last==source[source.len()-1]);
            }
        }
    }
}

/// Derive completeness from the exact bounded iterator and the checked
/// overlap filter, without asking the caller to supply filtered membership.
proof fn exact_range_filter_covers_overlay(
    map:Map<u64,Extent>,write:ReadExtent,source:Seq<ReadExtent>,observed:Seq<ReadExtent>,
    selected:Seq<ReadExtent>,previous:int,first:u64,
)
    requires write.start<write.stop, -1<=previous<source.len(),
        previous>=0 ==> source[previous].start<=write.start,
        forall|i:int| previous<i<source.len() ==> (#[trigger] source[i]).start>write.start,
        forall|i:int,j:int| 0<=i<j<source.len() ==> (#[trigger] source[i]).stop<=(#[trigger] source[j]).start,
        first==if previous>=0 && source[previous].stop>write.start {source[previous].start} else {write.start},
        forall|key:u64| #[trigger] map.contains_key(key) ==> exists|i:int|
            0<=i<source.len() && (#[trigger] source[i]).start==key
            && source[i].stop==map[key].logical_end && source[i].physical==map[key].physical_offset,
        forall|i:int| 0<=i<source.len() ==> {
            let row=#[trigger] source[i];
            &&& row.start<row.stop
            &&& map.contains_key(row.start)
            &&& map[row.start]==(Extent{logical_end:row.stop,physical_offset:row.physical})
        },
        observed==source.filter(|row:ReadExtent| first<=row.start<write.stop),
        selected==observed.filter(|row:ReadExtent| row.start<write.stop && write.start<row.stop),
    ensures selects_write_overlaps(map,write,selected),
{
    assert forall|i:int| 0<=i<source.len() && first<=(#[trigger] source[i]).start<write.stop
        && source[i].stop>write.start implies selected.contains(source[i]) by {
        source.lemma_filter_contains(|row:ReadExtent| first<=row.start<write.stop,i);
        let at=choose|j:int| 0<=j<observed.len() && observed[j]==source[i];
        observed.lemma_filter_contains(|row:ReadExtent| row.start<write.stop && write.start<row.stop,at);
    }
    bounded_overlay_scan_covers(map,write,source,selected,previous,first);
    assert forall|i:int,j:int| 0<=i<j<source.len() implies
        (#[trigger] source[i]).start<(#[trigger] source[j]).start by {
        assert(source[i].start<source[i].stop<=source[j].start);
    }
    filter_preserves_extent_order(source,|row:ReadExtent| first<=row.start<write.stop);
    filter_preserves_extent_order(observed,|row:ReadExtent| row.start<write.stop && write.start<row.stop);
    assert forall|i:int| 0<=i<selected.len() implies {
        let row=#[trigger] selected[i];
        &&& row.start<write.stop && write.start<row.stop
        &&& map.contains_key(row.start)
        &&& map[row.start]==(Extent{logical_end:row.stop,physical_offset:row.physical})
    } by {
        let row=selected[i];
        observed.lemma_filter_pred(|r:ReadExtent| r.start<write.stop && write.start<r.stop,i);
        assert(selected.contains(row));
        observed.lemma_filter_contains_rev(|r:ReadExtent| r.start<write.stop && write.start<r.stop,row);
        source.lemma_filter_contains_rev(|r:ReadExtent| first<=r.start<write.stop,row);
        let at=choose|at:int| 0<=at<source.len() && source[at]==row;
    }
}

/// Fold the production filter over ordered range observations. It preserves
/// the order and contains exactly those observed rows that overlap.
fn collect_overlay_observations(observed:&[ReadExtent],write:ReadExtent)
    -> (out:Vec<ReadExtent>)
    ensures out@==observed@.filter(|row:ReadExtent| row.start<write.stop && write.start<row.stop),
{
    let mut selected=Vec::new();
    let mut index=0usize;
    while index<observed.len()
        invariant index<=observed.len(),
            selected@==observed@.take(index as int).filter(
                |row:ReadExtent| row.start<write.stop && write.start<row.stop),
        decreases observed.len()-index,
    {
        let row=observed[index];
        push_overlap(&mut selected,row,write.start,write.stop);
        proof {
            let old=observed@.take(index as int);
            assert(observed@.take(index as int+1) =~= old.push(row));
            old.lemma_filter_push(row,|r:ReadExtent| r.start<write.stop && write.start<r.stop);
            assert(old.push(row).filter(|r:ReadExtent| r.start<write.stop && write.start<r.stop)
                =~= selected@);
        }
        index=index.saturating_add(1);
    }
    assert(observed@.take(index as int) =~= observed@);
    selected
}

/// Fold the same selection step as native truncation over a supplied suffix.
fn collect_truncate_observations(observed:&[ReadExtent],length:u64) -> (out:Vec<ReadExtent>)
    ensures out@==observed@.filter(|row:ReadExtent| row.start>=length || row.stop>length),
{
    let mut selected=Vec::new();
    let mut index=0usize;
    while index<observed.len()
        invariant index<=observed.len(),
            selected@==observed@.take(index as int).filter(
                |row:ReadExtent| row.start>=length || row.stop>length),
        decreases observed.len()-index,
    {
        let row=observed[index];
        push_truncate(&mut selected,row,length);
        proof {
            let old=observed@.take(index as int);
            let affected=|r:ReadExtent| r.start>=length || r.stop>length;
            assert(observed@.take(index as int+1) =~= old.push(row));
            old.lemma_filter_push(row,affected);
            assert(old.push(row).filter(affected) =~= selected@);
        }
        index=index.saturating_add(1);
    }
    assert(observed@.take(index as int) =~= observed@);
    selected
}

/// Rows supplied by the native truncate scan must come from the old map
/// and cover every extent whose bytes can change at the new logical end.
spec fn selects_truncate_rows(map:Map<u64,Extent>,rows:Seq<ReadExtent>,length:u64) -> bool {
    &&& forall|i:int| 0<=i<rows.len() ==> {
        let row=#[trigger] rows[i];
        map.contains_key(row.start)
            && map[row.start]==(Extent{logical_end:row.stop,physical_offset:row.physical})
    }
    &&& forall|key:u64| #[trigger] map.contains_key(key)
        && (key>=length || map[key].logical_end>length)
        ==> exists|i:int| 0<=i<rows.len() && (#[trigger] rows[i]).start==key
}

/// The inclusive suffix scan and affected-row filter preserve source
/// fidelity and include the crossing predecessor when there is one.
proof fn bounded_truncate_selection(
    map:Map<u64,Extent>,source:Seq<ReadExtent>,observed:Seq<ReadExtent>,
    selected:Seq<ReadExtent>,length:u64,previous:int,first:u64,
)
    requires -1<=previous<source.len(),
        previous>=0 ==> source[previous].start<=length,
        forall|i:int| previous<i<source.len() ==> (#[trigger] source[i]).start>length,
        forall|i:int,j:int| 0<=i<j<source.len() ==> (#[trigger] source[i]).stop<=(#[trigger] source[j]).start,
        first==if previous>=0 && source[previous].stop>length {source[previous].start} else {length},
        forall|key:u64| #[trigger] map.contains_key(key) ==> exists|i:int|
            0<=i<source.len() && (#[trigger] source[i]).start==key
            && source[i].stop==map[key].logical_end,
        forall|i:int| 0<=i<source.len() ==> {
            let row=#[trigger] source[i];
            &&& row.start<row.stop
            &&& map.contains_key(row.start)
            &&& map[row.start]==(Extent{logical_end:row.stop,physical_offset:row.physical})
        },
        observed==source.filter(|row:ReadExtent| first<=row.start),
        selected==observed.filter(|row:ReadExtent| row.start>=length || row.stop>length),
    ensures selects_truncate_rows(map,selected,length),
{
    let suffix=|row:ReadExtent| first<=row.start;
    let affected=|row:ReadExtent| row.start>=length || row.stop>length;
    assert forall|i:int| 0<=i<selected.len() implies {
        let row=#[trigger] selected[i];
        map.contains_key(row.start)
            && map[row.start]==(Extent{logical_end:row.stop,physical_offset:row.physical})
    } by {
        let row=selected[i];
        assert(selected.contains(row));
        observed.lemma_filter_contains_rev(affected,row);
        source.lemma_filter_contains_rev(suffix,row);
        let at=choose|j:int| 0<=j<source.len() && source[j]==row;
    }
    assert forall|key:u64| #[trigger] map.contains_key(key)
        && (key>=length || map[key].logical_end>length)
        implies exists|i:int| 0<=i<selected.len() && (#[trigger] selected[i]).start==key by {
        let i=choose|i:int| 0<=i<source.len() && (#[trigger] source[i]).start==key
            && source[i].stop==map[key].logical_end;
        let row=source[i];
        truncate_in_scan(source,length,previous,first,i);
        source.lemma_filter_contains(suffix,i);
        let at=choose|j:int| 0<=j<observed.len() && observed[j]==row;
        observed.lemma_filter_contains(affected,at);
    }
}

/// Matching truncations preserve the exact retained extent offsets, the
/// paged root, and the base visibility limit, independent of scan order.
proof fn recovered_truncations_agree<Page>(
    before_left:RegionState<Page>,before_right:RegionState<Page>,
    after_left:RegionState<Page>,after_right:RegionState<Page>,
    left:Seq<ReadExtent>,right:Seq<ReadExtent>,length:u64,
)
    requires regions_agree(before_left,before_right),
        selects_truncate_rows(before_left.extents@,left,length),
        selects_truncate_rows(before_right.extents@,right,length),
        after_left.extents@==truncated_prefix(before_left.extents@,left,left.len() as nat,length),
        after_right.extents@==truncated_prefix(before_right.extents@,right,right.len() as nat,length),
        after_left.length==length, after_right.length==length,
        after_left.root==before_left.root, after_right.root==before_right.root,
        after_left.base_limit==if before_left.base_limit<length {before_left.base_limit} else {length},
        after_right.base_limit==if before_right.base_limit<length {before_right.base_limit} else {length},
    ensures regions_agree(after_left,after_right),
{
    let l=after_left.extents@;
    let r=after_right.extents@;
    assert forall|key:u64| (#[trigger] l.contains_key(key) == #[trigger] r.contains_key(key))
        && (l.contains_key(key) ==> l[key]==r[key]) by {
        truncate_map_key(before_left.extents@,left,left.len() as nat,length,key);
        truncate_map_key(before_right.extents@,right,right.len() as nat,length,key);
    }
    assert(l.dom() =~= r.dom());
    assert forall|key:u64| l.contains_key(key) implies #[trigger] l[key]==r[key] by {
        assert(r.contains_key(key));
    }
    assert(l =~= r);
}

/// Apply the two checked truncation results to the same decoded key and
/// retain agreement on every other region in the namespace.
proof fn replayed_truncate_keeps_namespace_agreement<K,Page>(
    before_left:Map<K,RegionState<Page>>,before_right:Map<K,RegionState<Page>>,
    after_left:Map<K,RegionState<Page>>,after_right:Map<K,RegionState<Page>>,
    name:K,left:RegionState<Page>,right:RegionState<Page>,
    left_selection:Seq<ReadExtent>,right_selection:Seq<ReadExtent>,length:u64,
)
    requires namespaces_agree(before_left,before_right), before_left.contains_key(name),
        selects_truncate_rows(before_left[name].extents@,left_selection,length),
        selects_truncate_rows(before_right[name].extents@,right_selection,length),
        recovered_truncate(before_left[name],left,left_selection,length),
        recovered_truncate(before_right[name],right,right_selection,length),
        after_left==before_left.insert(name,left),
        after_right==before_right.insert(name,right),
    ensures namespaces_agree(after_left,after_right),
{
    assert(regions_agree(before_left[name],before_right[name]));
    recovered_truncations_agree(
        before_left[name],before_right[name],left,right,left_selection,right_selection,length,
    );
    replayed_region_update_preserves_namespace_agreement(
        before_left,before_right,after_left,after_right,name,left,right,
    );
}


}
