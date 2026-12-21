//! Native registry row selection and conditional retirement.
use vstd::prelude::*;

verus! {

/// Model the native conditional removal while the owning writer is borrowed.
fn remove_selected_registry_slot(
    registry:&u64,guard:&u64,id:&u128,selected:&u64,observed:Option<(&u128,u64)>,
) -> (out:bool)
    ensures out == (*registry == *guard && (observed matches Some((key,row)) && *key == *id && row == *selected)),
{
    use crate::mount_reservation::bind_registry_writer;
    use crate::mount_retirement::{matches_registry_removal,remove_from_live_table};
    let Some((table,locked)) = bind_registry_writer(
        registry,guard,
        |table:&&u64,held:&&u64| -> (same:bool) ensures same == (**table == **held),
        {**table == **held},
        |table:&u64,held:&u64| -> (bound:(&u64,&u64)) ensures bound == (table,held),
        {(table,held)},
    ) else {return false;};
    remove_from_live_table(table,locked,id,selected,
        |table:&u64,held:&u64,key:&u128,lease:&u64| -> (row:Option<u64>)
            requires (*table,*held) == (*registry,*guard),*key == *id,*lease == *selected,
            ensures row == if observed matches Some((actual,row)) && *actual == *key && row == *lease
                {Some(*lease)} else {None},
        {
            let Some((actual,row)) = observed else {return None;};
            let matched = matches_registry_removal(key,actual,lease,&row,
                |wanted:&u128,actual:&u128| -> (same:bool) ensures same == (*wanted == *actual),
                { *wanted == *actual },
                |wanted:&u64,actual:&u64| -> (same:bool) ensures same == (*wanted == *actual),
                { *wanted == *actual },
            );
            if matched {Some(row)} else {None}
        },
    )
}

/// Reflect the exact conditional removal into the ordered map model.
fn remove_selected_registry_map(
    entries:&mut std::collections::BTreeMap<u128,u64>,registry:&u64,guard:&u64,
    id:&u128,selected:&u64,
) -> (removed:bool)
    requires vstd::std_specs::btree::btree_map_inv(old(entries)),
        vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(entries)),
        removed == (*registry == *guard && old(entries)@.get(*id) == Some(*selected)),
        final(entries)@ == if removed {old(entries)@.remove(*id)} else {old(entries)@},
        forall|key:u128| key != *id ==> #[trigger] final(entries)@.get(key) == old(entries)@.get(key),
{
    let row = match entries.get(id) {Some(row) => Some(*row),None => None};
    assert(row == old(entries)@.get(*id));
    let remove = remove_selected_registry_slot(registry,guard,id,selected,
        if let Some(row) = row {Some((id,row))} else {None});
    if remove {
        let _removed = entries.remove(id);
    }
    proof {
        assert forall|key:u128| key != *id implies
            #[trigger] final(entries)@.get(key) == old(entries)@.get(key) by {}
    }
    remove
}

/// Confirm absence by looking up the same key in the returned map state.
fn remove_and_confirm_registry_map(
    entries:std::collections::BTreeMap<u128,u64>,registry:&u64,guard:&u64,
    id:&u128,selected:&u64,
) -> (out:(std::collections::BTreeMap<u128,u64>,bool))
    requires vstd::std_specs::btree::btree_map_inv(&entries),
        vstd::laws_cmp::obeys_cmp::<u128>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<u128>(),
    ensures vstd::std_specs::btree::btree_map_inv(&out.0),
        out.1 == (*registry == *guard && entries@.get(*id) == Some(*selected)),
        out.0@ == if out.1 {entries@.remove(*id)} else {entries@},
        out.1 ==> !out.0@.contains_key(*id),
{
    let mut table = entries;
    let removed = remove_selected_registry_map(&mut table,registry,guard,id,selected);
    if !removed {
        return (table,false);
    }
    let absent = !table.contains_key(id);
    (table,absent)
}

}
