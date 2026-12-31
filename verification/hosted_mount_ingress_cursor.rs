//! Broadcast cursor advancement and slot identity across lag and wraparound.
use vstd::prelude::*;

verus! {

/// At a stable receive snapshot, lag moves the cursor to the oldest retained
/// slot. Ordinals count successful broadcasts, including non-IPC events, and
/// are independent of the sequence stamp carried inside the IPC envelope.
pub(super) fn next_ordinal(next: u64, capacity: u64, cursor: u64) -> (out: Option<u64>)
    requires cursor <= next, capacity > 0,
    ensures out == {
        let oldest = if next >= capacity { next as int - capacity } else { 0 };
        let effective = if cursor >= oldest { cursor as int } else { oldest };
        if effective < next { Some(effective as u64) } else { None }
    },
    out matches Some(ordinal) ==>
        ordinal < next && cursor <= ordinal && next as int - capacity <= ordinal,
{
    proof {
        let cycle = u64::MAX as int + 1;
        vstd::arithmetic::div_mod::lemma_small_mod(next as nat, cycle as nat);
        vstd::arithmetic::div_mod::lemma_small_mod(cursor as nat, cycle as nat);
        wrapped_poll_matches_logical(next, capacity, cursor, next as int, cursor as int);
    }
    next_wrapped_ordinal(next, capacity, cursor)
}

/// Any number of lag observations between receive polls advances the
/// cursor to the latest oldest-retained position. An overwritten ordinal
/// cannot reappear after a later overwrite.
pub(super) proof fn compose_lag_cursors(initial: int, tails: Seq<int>, capacity: int, count: nat)
    requires 0 <= initial, 0 < capacity, count <= tails.len(),
        forall|i: int| 0 <= i < tails.len() ==> 0 <= #[trigger] tails[i],
        forall|i: int, j: int|
            #![trigger tails[i], tails[j]]
            0 <= i <= j < tails.len() ==> tails[i] <= tails[j],
    ensures cursor_after_lag(initial, tails, capacity, count) == if count == 0 { initial } else {
        let oldest = tails[count - 1] - capacity;
        if initial >= oldest { initial } else { oldest }
    },
    decreases count,
{
    if count > 0 {
        compose_lag_cursors(initial, tails, capacity, (count - 1) as nat);
        if count > 1 {
            assert(tails[count - 2] <= tails[count - 1]);
        }
    }
}

pub(super) open spec fn cursor_after_lag(initial: int, tails: Seq<int>, capacity: int, count: nat) -> int
    recommends count <= tails.len(),
    decreases count,
{
    if count == 0 { initial } else {
        let prior = cursor_after_lag(initial, tails, capacity, (count - 1) as nat);
        let oldest = tails[count - 1] - capacity;
        if prior >= oldest { prior } else { oldest }
    }
}

/// Interpret a stable Tokio poll from wrapped indices. The logical distance
/// from the cursor to the tail must fit in one counter cycle.
fn next_wrapped_ordinal(tail: u64, capacity: u64, cursor: u64) -> (out: Option<u64>)
    requires capacity > 0,
    ensures out == {
        let distance = tail.wrapping_sub(cursor);
        if distance == 0 { None }
        else if distance > capacity { Some(tail.wrapping_sub(capacity)) }
        else { Some(cursor) }
    },
{
    let distance = tail.wrapping_sub(cursor);
    if distance == 0 { None }
    else if distance > capacity { Some(tail.wrapping_sub(capacity)) }
    else { Some(cursor) }
}

/// Encode two logical ordinals that are at most one cycle apart.
proof fn wrapped_distance(tail: int, cursor: int)
    requires 0 <= cursor <= tail, tail - cursor <= u64::MAX,
    ensures
        ((tail % (u64::MAX as int + 1)) as u64)
            .wrapping_sub((cursor % (u64::MAX as int + 1)) as u64) == tail - cursor,
{
    let cycle = u64::MAX as int + 1;
    let distance = tail - cursor;
    vstd::arithmetic::div_mod::lemma_fundamental_div_mod(tail, cycle);
    vstd::arithmetic::div_mod::lemma_fundamental_div_mod(cursor, cycle);
    vstd::arithmetic::div_mod::lemma_fundamental_div_mod(distance, cycle);
    assert(tail == cursor + distance);
    assert(tail % cycle == (cursor % cycle + distance) % cycle) by {
        vstd::arithmetic::div_mod::lemma_add_mod_noop(cursor, distance, cycle);
    }
    let start = cursor % cycle;
    let end = tail % cycle;
    assert(0 <= start < cycle && 0 <= end < cycle);
    if start + distance < cycle {
        assert(end == start + distance) by {
            vstd::arithmetic::div_mod::lemma_small_mod((start + distance) as nat, cycle as nat);
        }
    } else {
        let remainder = start + distance - cycle;
        assert(end == remainder) by {
            vstd::arithmetic::div_mod::lemma_add_mod_noop(remainder, cycle, cycle);
            vstd::arithmetic::div_mod::lemma_small_mod(remainder as nat, cycle as nat);
            assert(cycle % cycle == 0);
        }
    }
}

/// Relate one stable receive observation to logical ordinals even when
/// the physical tail and cursor lie on opposite sides of counter wrap.
proof fn wrapped_poll_matches_logical(
    tail: u64, capacity: u64, cursor: u64, logical_tail: int, logical_cursor: int,
)
    requires
        capacity > 0,
        0 <= logical_cursor <= logical_tail,
        logical_tail - logical_cursor <= u64::MAX,
        tail == logical_tail % (u64::MAX as int + 1),
        cursor == logical_cursor % (u64::MAX as int + 1),
    ensures
        tail.wrapping_sub(cursor) == logical_tail - logical_cursor,
        logical_tail - logical_cursor > capacity ==> {
            &&& tail.wrapping_sub(capacity) == (logical_tail - capacity) % (u64::MAX as int + 1)
            &&& tail.wrapping_sub(capacity).wrapping_sub(cursor)
                == logical_tail - logical_cursor - capacity
        },
{
    wrapped_distance(logical_tail, logical_cursor);
    if logical_tail - logical_cursor > capacity {
        let oldest = logical_tail - capacity as int;
        let cycle = u64::MAX as int + 1;
        wrapped_distance(logical_tail, oldest);
        wrapped_distance(oldest, logical_cursor);
        let encoded_oldest = (oldest % cycle) as u64;
        assert(tail.wrapping_sub(encoded_oldest) == capacity);
        assert(tail.wrapping_sub(capacity) == encoded_oldest);
    }
}

/// Equality of physical slot positions identifies the exact publication
/// provided the receiver and the observed slot are within one cycle.
proof fn matching_slot_position_is_same_publication(
    slot: int, cursor: int,
)
    requires
        slot >= 0, cursor >= 0,
        slot - cursor <= u64::MAX,
        cursor - slot <= u64::MAX,
        slot % (u64::MAX as int + 1) == cursor % (u64::MAX as int + 1),
    ensures slot == cursor,
{
    if cursor <= slot {
        wrapped_distance(slot, cursor);
    } else {
        wrapped_distance(cursor, slot);
    }
}

/// A locked observation of a retained slot can refine Tokio's direct
/// receive branch. Its distance from the cursor follows from the common
/// tail and the ring bound. The event held in the slot comes from the
/// publication at the receiver cursor.
proof fn retained_slot_matches_receiver<Event>(
    slot_position: u64, cursor_position: u64,
    slot: int, cursor: int, tail: int, capacity: u64,
    publications: Map<int, Event>, received: Event,
)
    requires
        0 <= slot < tail,
        tail - capacity <= slot,
        0 <= cursor <= tail,
        tail - cursor <= u64::MAX,
        publications.contains_key(slot), received == publications[slot],
        slot_position == slot % (u64::MAX as int + 1),
        cursor_position == cursor % (u64::MAX as int + 1),
    ensures
        slot_position == cursor_position ==> slot == cursor
            && 0 < tail - cursor <= capacity
            && publications.contains_key(cursor) && received == publications[cursor],
{
    if slot_position == cursor_position {
        matching_slot_position_is_same_publication(slot, cursor);
    }
}

}
