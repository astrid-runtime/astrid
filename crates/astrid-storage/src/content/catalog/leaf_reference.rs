//! Resolve the owning file edge of a decoded catalog leaf.
use super::summary::{
    CatalogRoot, CatalogValidation, ValidatedRange, child_summaries_match, decode_summary,
};
use super::{ContentName, ObjectId, ObjectRecord};
use vstd::prelude::*;

#[path = "leaf_reference/driver.rs"]
mod driver;
#[path = "leaf_reference/node.rs"]
mod node;
pub(super) use driver::EntryDriver;
#[cfg(verus_keep_ghost)]
pub(super) use node::checked_node_fields;
pub(super) use node::{
    LoadEntryError, NodeDecodeError, NodeEntryError, NodeFields, decode_node_fields,
    load_node_entry,
};

verus! {

/// Admit only the directory metadata representation of a catalog node.
pub(super) fn catalog_node_type(
    record:&ObjectRecord,version:crate::storage_model::ObjectFormatVersion,
) -> (out:bool)
    ensures out == (record.contents().0 is Directory && record.contents().1 == version.number()
        && record.contents().5 is Metadata),
{
    let kind = record.kind();
    let class = record.class();
    matches!(kind,crate::storage_model::ObjectKind::Directory)
        && record.format_version().get() == version.get()
        && matches!(class,crate::storage_model::ObjectClass::Metadata)
}

pub(super) fn file_target(record: &ObjectRecord) -> (target: Option<ObjectId>)
    ensures target == if record.contents().3.len() == 1
        && record.contents().3[0].fields().0 == b"file"@
        && record.contents().3[0].fields().2 is Owns {
        Some(record.contents().3[0].fields().1)
    } else { None },
{
    let references = record.references();
    if references.len() != 1 { return None; }
    let reference = &references[0];
    let label = b"file".as_slice();
    assert(label@ == b"file"@);
    let observed = reference.label_bytes();
    if observed != label { return None; }
    assert(observed@ =~= label@);
    reference.owning_target()
}

/// The catalog leaf stores its logical length and key length in distinct words.
pub(super) fn leaf_fields(bytes: &[u8]) -> (fields: Option<(u64,u64)>)
    ensures fields.is_some() == (bytes.len() >= 17),
        fields matches Some((logical,name_len)) ==>
            logical == vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(1,9))
            && name_len == vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(9,17)),
{
    let mut cursor = 1;
    let logical = crate::storage_fields::fixed::<8>(bytes,&mut cursor).ok()?;
    let name_len = crate::storage_fields::fixed::<8>(bytes,&mut cursor).ok()?;
    Some((u64::from_le_bytes(logical),u64::from_le_bytes(name_len)))
}

/// Select the complete stored filename only when it fills the leaf payload.
#[expect(clippy::arithmetic_side_effects, reason = "Verus checks the length before subtracting")]
pub(super) fn leaf_name_bytes(bytes: &[u8], name_len: usize) -> (name: Option<&[u8]>)
    ensures name.is_some() == (bytes.len() as int == 17 + name_len as int),
        name matches Some(field) ==> field@ == bytes@.subrange(17,bytes@.len() as int),
{
    let length = bytes.len();
    if length < 17 || length - 17 != name_len { return None; }
    Some(vstd::slice::slice_subrange(bytes,17,length))
}

pub(super) const LEAF_TAG:u8 = 0;
pub(super) const LEAF_FIXED_BYTES:usize = 17;

pub(super) enum LeafDecodeError {
    Shape,
    Overflow,
    NameLength,
    Reference,
    LogicalLength,
}

/// Resolve the exact persisted spelling, owning file and logical length.
pub(super) fn decode_leaf_fields(record:&ObjectRecord) -> (out:Result<(&[u8],ObjectId,u64),LeafDecodeError>)
    ensures out matches Ok((name,file,logical)) ==> {
        let fields = record.contents();
        &&& fields.2.len() >= LEAF_FIXED_BYTES && fields.2[0] == LEAF_TAG
        &&& name@ == fields.2.subrange(17,fields.2.len() as int)
        &&& name.len() == vstd::bytes::spec_u64_from_le_bytes(fields.2.subrange(9,17))
        &&& logical == fields.4 && logical == vstd::bytes::spec_u64_from_le_bytes(fields.2.subrange(1,9))
        &&& fields.3.len() == 1
        &&& fields.3[0].fields().0 == b"file"@ && fields.3[0].fields().1 == file
        &&& fields.3[0].fields().2 is Owns
    },
{
    let bytes = record.canonical_bytes();
    if bytes.len() < LEAF_FIXED_BYTES || bytes[0] != LEAF_TAG || record.references().len() != 1 {
        return Err(LeafDecodeError::Shape);
    }
    let (logical,length) = leaf_fields(bytes).ok_or(LeafDecodeError::Overflow)?;
    let width = usize::try_from(length).map_err(|_| LeafDecodeError::Overflow)?;
    let spelling = leaf_name_bytes(bytes,width).ok_or(LeafDecodeError::NameLength)?;
    let file = file_target(record).ok_or(LeafDecodeError::Reference)?;
    if record.logical_bytes() != logical { return Err(LeafDecodeError::LogicalLength); }
    Ok((spelling,file,logical))
}

/// Resolve the left and right owning edges in the catalog branch record.
pub(super) fn branch_targets(record: &ObjectRecord) -> (targets: Option<(ObjectId,ObjectId)>)
    ensures targets == if record.contents().3.len() == 2
        && record.contents().3[0].fields().0 == b"left"@
        && record.contents().3[1].fields().0 == b"right"@
        && record.contents().3[0].fields().2 is Owns
        && record.contents().3[1].fields().2 is Owns {
        Some((record.contents().3[0].fields().1,record.contents().3[1].fields().1))
    } else { None },
{
    let refs = record.references();
    if refs.len() != 2 { return None; }
    let left = &refs[0];
    let right = &refs[1];
    let left_label = b"left".as_slice();
    let right_label = b"right".as_slice();
    assert(left_label@ == b"left"@ && right_label@ == b"right"@);
    let observed_left = left.label_bytes();
    let observed_right = right.label_bytes();
    if observed_left != left_label || observed_right != right_label { return None; }
    assert(observed_left@ =~= left_label@);
    assert(observed_right@ =~= right_label@);
    let left_target = left.owning_target()?;
    let right_target = right.owning_target()?;
    Some((left_target,right_target))
}

/// Read the Patricia branch bit from its persisted word.
pub(super) fn branch_bit(bytes: &[u8]) -> (bit: Option<u64>)
    ensures bit.is_some() == (bytes.len() >= 9),
        bit matches Some(value) ==> value == vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(1,9)),
{
    let mut cursor = 1;
    let field = crate::storage_fields::fixed::<8>(bytes,&mut cursor).ok()?;
    Some(u64::from_le_bytes(field))
}

pub(super) const BRANCH_TAG:u8 = 1;
pub(super) const BRANCH_BYTES:usize = 57;

pub(super) enum BranchDecodeError {
    Shape,
    References,
    Overflow,
    VisibleBytes,
}

pub(super) open spec fn persisted_child(bytes:Seq<u8>,at:int) -> super::summary::CatalogSummary {
    super::summary::CatalogSummary {
        logical_bytes: vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(at,at+8)),
        quota_bytes: vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(at+8,at+16)),
        entries: vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(at+16,at+24)),
    }
}

/// Decode the branch after the common node kind and version check.
pub(super) fn decode_branch_record(record:&ObjectRecord) -> (out:Result<BranchChildren,BranchDecodeError>)
    ensures out matches Ok((left,right,bit)) ==> {
        let fields = record.contents();
        let bytes = fields.2;
        &&& bytes.len() == BRANCH_BYTES && bytes[0] == BRANCH_TAG && fields.4 == 0
        &&& fields.3.len() == 2
        &&& fields.3[0].fields().0 == b"left"@ && fields.3[0].fields().1 == left.object
        &&& fields.3[0].fields().2 is Owns
        &&& fields.3[1].fields().0 == b"right"@ && fields.3[1].fields().1 == right.object
        &&& fields.3[1].fields().2 is Owns
        &&& bit == vstd::bytes::spec_u64_from_le_bytes(bytes.subrange(1,9))
        &&& left.summary == persisted_child(bytes,9) && right.summary == persisted_child(bytes,33)
        &&& left.summary.logical_bytes + right.summary.logical_bytes <= u64::MAX
        &&& left.summary.quota_bytes + right.summary.quota_bytes <= u64::MAX
        &&& left.summary.entries + right.summary.entries <= u64::MAX
    },
{
    let bytes = record.canonical_bytes();
    if bytes.len() != BRANCH_BYTES || bytes[0] != BRANCH_TAG || record.references().len() != 2 {
        return Err(BranchDecodeError::Shape);
    }
    let (left,right) = branch_targets(record).ok_or(BranchDecodeError::References)?;
    let bit = branch_bit(bytes).ok_or(BranchDecodeError::Overflow)?;
    let left_summary = decode_summary(bytes,9).ok_or(BranchDecodeError::Overflow)?;
    let right_summary = decode_summary(bytes,33).ok_or(BranchDecodeError::Overflow)?;
    super::summary::CatalogSummary::join(left_summary,right_summary).ok_or(BranchDecodeError::Overflow)?;
    if record.logical_bytes() != 0 {
        return Err(BranchDecodeError::VisibleBytes);
    }
    Ok((CatalogRoot::from_summary(left,left_summary),CatalogRoot::from_summary(right,right_summary),bit))
}

pub(super) open spec fn padded_byte(bytes:Seq<u8>,index:int) -> u8 {
    if 0 <= index < bytes.len() { bytes[index] } else { 0 }
}

fn byte_at(bytes:&[u8],index:usize) -> (out:u8)
    ensures out == padded_byte(bytes@,index as int),
{
    if index < bytes.len() { bytes[index] } else { 0 }
}

/// Locate the earliest differing byte under the catalog's zero padding.
pub(super) fn first_differing_byte(left:&[u8],right:&[u8]) -> (out:Option<(usize,u8)>)
    ensures match out {
        Some((i,xor)) => (i < left.len() || i < right.len())
            && xor == padded_byte(left@,i as int) ^ padded_byte(right@,i as int) && xor != 0
            && (forall|j:int| 0 <= j < i ==> #[trigger] padded_byte(left@,j) == padded_byte(right@,j)),
        None => forall|j:int| 0 <= j ==> #[trigger] padded_byte(left@,j) == padded_byte(right@,j),
    },
{
    let limit = if left.len() >= right.len() { left.len() } else { right.len() };
    let mut i = 0usize;
    while i < limit
        invariant i <= limit, limit == if left.len() >= right.len() { left.len() } else { right.len() },
            forall|j:int| 0 <= j < i ==> #[trigger] padded_byte(left@,j) == padded_byte(right@,j),
        decreases limit-i,
    {
        let l = byte_at(left,i);
        let r = byte_at(right,i);
        let xor = l ^ r;
        if xor != 0 { return Some((i,xor)); }
        assert(l == r) by (bit_vector) requires l ^ r == 0;
        i = i.saturating_add(1);
    }
    None
}

/// Index the most significant set bit of a nonzero difference byte.
#[expect(clippy::arithmetic_side_effects, reason = "Verus checks the bounded shift and index")]
pub(super) fn first_difference_in_byte(xor:u8) -> (out:Option<u8>)
    ensures out.is_some() == (xor != 0),
        out matches Some(i) ==> i < 8 && xor & (0x80u8 >> i) != 0
            && (forall|j:u8| j < i ==> xor & (#[trigger] (0x80u8 >> j)) == 0),
{
    let mut i = 0u8;
    while i < 8
        invariant i <= 8, forall|j:u8| j < i ==> xor & (#[trigger] (0x80u8 >> j)) == 0,
        decreases 8-i,
    {
        if xor & (0x80u8 >> i) != 0 {
            assert(xor != 0) by (bit_vector) requires xor & (0x80u8 >> i) != 0;
            return Some(i);
        }
        i += 1;
    }
    proof {
        assert(xor & (0x80u8 >> 0u8) == 0);
        assert(xor & 0x80u8 == 0) by (bit_vector)
            requires xor & (0x80u8 >> 0u8) == 0;
        assert(xor & (0x80u8 >> 1u8) == 0);
        assert(xor & 0x40u8 == 0) by (bit_vector)
            requires xor & (0x80u8 >> 1u8) == 0;
        assert(xor & (0x80u8 >> 2u8) == 0);
        assert(xor & 0x20u8 == 0) by (bit_vector)
            requires xor & (0x80u8 >> 2u8) == 0;
        assert(xor & (0x80u8 >> 3u8) == 0);
        assert(xor & 0x10u8 == 0) by (bit_vector)
            requires xor & (0x80u8 >> 3u8) == 0;
        assert(xor & (0x80u8 >> 4u8) == 0);
        assert(xor & 0x08u8 == 0) by (bit_vector)
            requires xor & (0x80u8 >> 4u8) == 0;
        assert(xor & (0x80u8 >> 5u8) == 0);
        assert(xor & 0x04u8 == 0) by (bit_vector)
            requires xor & (0x80u8 >> 5u8) == 0;
        assert(xor & (0x80u8 >> 6u8) == 0);
        assert(xor & 0x02u8 == 0) by (bit_vector)
            requires xor & (0x80u8 >> 6u8) == 0;
        assert(xor & (0x80u8 >> 7u8) == 0);
        assert(xor & 0x01u8 == 0) by (bit_vector)
            requires xor & (0x80u8 >> 7u8) == 0;
        assert(xor == 0) by (bit_vector)
            requires xor & 0x80u8 == 0, xor & 0x40u8 == 0,
                xor & 0x20u8 == 0, xor & 0x10u8 == 0, xor & 0x08u8 == 0,
                xor & 0x04u8 == 0, xor & 0x02u8 == 0, xor & 0x01u8 == 0;
    }
    None
}

/// Return the earliest differing bit in the padded key stream.
pub(super) fn first_key_difference(left:&[u8],right:&[u8]) -> (out:Option<u64>)
    ensures out matches Some(bit) ==> {
        let byte = bit as int / 8;
        let within = (bit % 8) as u8;
        let xor = padded_byte(left@,byte) ^ padded_byte(right@,byte);
        &&& xor & (0x80u8 >> within) != 0
        &&& forall|j:int| 0 <= j < byte ==> #[trigger] padded_byte(left@,j) == padded_byte(right@,j)
        &&& forall|j:u8| j < within ==> xor & (#[trigger] (0x80u8 >> j)) == 0
    },
{
    let (byte, xor) = first_differing_byte(left,right)?;
    let within = first_difference_in_byte(xor)?;
    let prefix = u64::try_from(byte).ok()?.checked_mul(8)?;
    let bit = prefix.checked_add(u64::from(within))?;
    assert(bit as int / 8 == byte as int && bit % 8 == within as u64) by (nonlinear_arith)
        requires within < 8, bit as int == byte as int * 8 + within as int;
    Some(bit)
}

/// Test the four boundary routes and canonical split of a validated branch.
pub(super) fn partition_routes(
    ordered:bool,left:[bool;2],right:[bool;2],
    first_difference:u64,split:u64,
) -> (out:bool)
    ensures out == (ordered && !left[0] && !left[1] && right[0] && right[1]
        && first_difference == split),
{
    ordered && !left[0] && !left[1] && right[0] && right[1] && first_difference == split
}

pub(super) open spec fn partition_bit(name:&ContentName,bit:u64) -> bool {
    let key = vstd::utf8::encode_utf8(name.spelling());
    padded_byte(key,bit as int / 8) & (0x80u8 >> (bit % 8) as u8) != 0
}

pub(super) open spec fn canonical_partition(bit:u64,
    left:&ValidatedRange<ContentName>,
    right:&ValidatedRange<ContentName>,
) -> bool {
    let a = vstd::utf8::encode_utf8(left.max.spelling());
    let b = vstd::utf8::encode_utf8(right.min.spelling());
    let byte = bit as int / 8;
    let within = (bit % 8) as u8;
    let xor = padded_byte(a,byte) ^ padded_byte(b,byte);
    &&& crate::byte_order::below(a,b)
    &&& !partition_bit(&left.min,bit) && !partition_bit(&left.max,bit)
    &&& partition_bit(&right.min,bit) && partition_bit(&right.max,bit)
    &&& xor & (0x80u8 >> within) != 0
    &&& forall|j:int| 0 <= j < byte ==> #[trigger] padded_byte(a,j) == padded_byte(b,j)
    &&& forall|j:u8| j < within ==> xor & (#[trigger] (0x80u8 >> j)) == 0
}

/// Check the exact completed child ranges. A missing bit position is an overflow.
pub(super) fn check_catalog_partition(bit:u64,
    left:&ValidatedRange<ContentName>,
    right:&ValidatedRange<ContentName>,
) -> (out:Option<bool>)
    ensures out == Some(true) ==> canonical_partition(bit,left,right),
{
    let left_key = left.max.as_str().as_bytes();
    let right_key = right.min.as_str().as_bytes();
    let ordered = crate::byte_order::bytewise_less(left_key,right_key);
    let left_min = ordered && left.min.catalog_bit(bit)?;
    let left_max = ordered && !left_min && left.max.catalog_bit(bit)?;
    let right_min = ordered && !left_min && !left_max && right.min.catalog_bit(bit)?;
    let right_max = right_min && right.max.catalog_bit(bit)?;
    let first_difference = if right_max {
        first_key_difference(left_key,right_key)?
    } else {
        bit
    };
    Some(partition_routes(ordered,[left_min,left_max],[right_min,right_max],first_difference,bit))
}

/// A validated Patricia descent uses strictly increasing bit positions.
pub(super) fn advances_bit(parent: Option<u64>, next: u64) -> (advances: bool)
    ensures advances == (parent matches Some(previous) ==> previous < next),
{
    match parent { Some(previous) => previous < next, None => true }
}

/// Refuse a catalog node that this traversal has already entered.
pub(super) fn enter_node(
    seen:&mut std::collections::BTreeSet<ObjectId>,id:ObjectId,
) -> (fresh:bool)
    requires vstd::std_specs::btree::btree_set_inv(old(seen)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
    ensures vstd::std_specs::btree::btree_set_inv(final(seen)),
        fresh == !old(seen)@.contains(id), final(seen)@ == old(seen)@.insert(id),
{
    seen.insert(id)
}

/// Work on the exact entering or exiting node of catalog validation.
#[derive(Clone,Copy)]
pub(super) enum ValidationVisit<R,N> {
    Enter(R,Option<u64>),
    Exit(ObjectId,N),
}

/// Take only the next pending visit in the traversal's depth-first order.
pub(super) fn next_validation<V>(stack:&mut Vec<V>) -> (out:Option<V>)
    ensures match out {
        None => old(stack)@.len() == 0 && final(stack)@ == old(stack)@,
        Some(visit) => old(stack)@.len() > 0 && visit == old(stack)@.last()
            && final(stack)@ == old(stack)@.drop_last(),
    },
{
    stack.pop()
}

/// Execute a popped catalog visit against the traversal's live state.
pub(super) trait ValidationDriver<R,N> {
    type Error;

    spec fn ready(&self) -> bool;

    spec fn step(&self, prior:&Self, visit:ValidationVisit<R,N>,
        pending:Seq<ValidationVisit<R,N>>, next:Seq<ValidationVisit<R,N>>,
        out:Result<(),Self::Error>) -> bool;

    fn visit(&mut self, visit:ValidationVisit<R,N>, pending:&mut Vec<ValidationVisit<R,N>>)
        -> (out:Result<(),Self::Error>)
        requires old(self).ready(),
        ensures out is Ok ==> final(self).ready(),
            final(self).step(old(self),visit,old(pending)@,final(pending)@,out);
}

pub(super) open spec fn accepted_visit<R,N,D:ValidationDriver<R,N>>(
    driver:&D,prior:&D,visit:ValidationVisit<R,N>,
    pending:Seq<ValidationVisit<R,N>>,next:Seq<ValidationVisit<R,N>>,
) -> bool {
    exists|out:Result<(),D::Error>| out is Ok && #[trigger] driver.step(prior,visit,pending,next,out)
}

pub(super) open spec fn accepted_visits<R,N,D:ValidationDriver<R,N>>(
    stacks:Seq<Seq<ValidationVisit<R,N>>>, states:Seq<D>,
) -> bool {
    &&& stacks.len() == states.len()
    &&& stacks.len() > 0
    &&& forall|i:int| 0 <= i && i + 1 < stacks.len() ==> {
        &&& (#[trigger] stacks[i]).len() > 0
        &&& accepted_visit(&states[i+1],&states[i],stacks[i].last(),stacks[i].drop_last(),stacks[i+1])
    }
}

pub(super) open spec fn drained_validation<R,N,D:ValidationDriver<R,N>>(
    original:Seq<ValidationVisit<R,N>>, initial:D, pending:Seq<ValidationVisit<R,N>>,
    driver:D, out:Result<(),D::Error>,
) -> bool {
    exists|stacks:Seq<Seq<ValidationVisit<R,N>>>, states:Seq<D>|
        #[trigger] accepted_visits::<R,N,D>(stacks,states)
        && stacks[0] == original && states[0] == initial
        && match out {
            Ok(()) => stacks.last() == pending && states.last() == driver && pending.len() == 0,
            Err(error) => stacks.last().len() > 0
                && driver.step(&states.last(),stacks.last().last(),stacks.last().drop_last(),pending,Err(error)),
        }
}

/// Drain the depth-first stack, returning the first rejected visit unchanged.
#[verifier::exec_allows_no_decreases_clause]
pub(super) fn drain_validation<R,N,D:ValidationDriver<R,N>>(
    pending:&mut Vec<ValidationVisit<R,N>>, driver:&mut D,
) -> (out:Result<(),D::Error>)
    requires old(driver).ready(),
    ensures out is Ok ==> final(driver).ready(),
        drained_validation(old(pending)@,*old(driver),final(pending)@,*final(driver),out),
{
    let ghost mut stacks = seq![pending@];
    let ghost mut states = seq![*driver];
    loop
        invariant
            driver.ready(),
            accepted_visits::<R,N,D>(stacks,states),
            stacks[0] == old(pending)@ && states[0] == *old(driver),
            stacks.last() == pending@ && states.last() == *driver,
    {
        let ghost before = pending@;
        let ghost prior = *driver;
        let Some(visit) = next_validation(pending) else {
            assert(drained_validation(old(pending)@,*old(driver),pending@,*driver,Ok(())));
            return Ok(());
        };
        let ghost selected = visit;
        let ghost after_pop = pending@;
        let outcome = driver.visit(visit,pending);
        assert(selected == before.last() && after_pop == before.drop_last());
        assert(driver.step(&prior,selected,after_pop,pending@,outcome));
        if let Err(error) = outcome {
            assert(drained_validation(old(pending)@,*old(driver),pending@,*driver,Err(error)));
            return Err(error);
        }
        proof {
            assert(outcome is Ok);
            assert(accepted_visit(driver,&prior,before.last(),before.drop_last(),pending@));
            let next_stacks = stacks.push(pending@);
            let next_states = states.push(*driver);
            assert forall|i:int| 0 <= i && i + 1 < next_stacks.len() implies {
                &&& (#[trigger] next_stacks[i]).len() > 0
                &&& accepted_visit(&next_states[i+1],&next_states[i],next_stacks[i].last(),
                    next_stacks[i].drop_last(),next_stacks[i+1])
            } by {
                if i + 1 < stacks.len() {
                    assert(stacks[i].len() > 0);
                    assert(accepted_visit(&states[i+1],&states[i],stacks[i].last(),
                        stacks[i].drop_last(),stacks[i+1]));
                } else {
                    assert(i == stacks.len() - 1 && stacks[i] == before && states[i] == prior);
                    assert(accepted_visit(driver,&prior,before.last(),before.drop_last(),pending@));
                }
            };
            assert(accepted_visits::<R,N,D>(next_stacks,next_states));
            stacks = next_stacks;
            states = next_states;
        };
    }
}

/// Schedule both children before the branch's postorder validation.
pub(super) fn push_branch<C>(
    stack:&mut Vec<C>, left:C,right:C,exit:C,
)
    ensures final(stack)@ == old(stack)@.push(exit).push(right).push(left),
{
    stack.push(exit);
    stack.push(right);
    stack.push(left);
}

pub(super) type BranchChildren = (CatalogRoot,CatalogRoot,u64);

/// Enqueue exactly the decoded children and the matching postorder exit.
pub(super) fn schedule_validation_branch(
    stack:&mut Vec<ValidationVisit<CatalogRoot,BranchChildren>>,
    parent:CatalogRoot,parent_bit:Option<u64>,left:CatalogRoot,right:CatalogRoot,bit:u64,
) -> (scheduled:bool)
    ensures scheduled == (parent_bit matches Some(previous) ==> previous < bit),
        final(stack)@ == if scheduled {
            old(stack)@.push(ValidationVisit::Exit(parent.object,(left,right,bit)))
                .push(ValidationVisit::Enter(right,Some(bit)))
                .push(ValidationVisit::Enter(left,Some(bit)))
        } else { old(stack)@ },
{
    if !advances_bit(parent_bit,bit) { return false; }
    push_branch(
        stack,
        ValidationVisit::Enter(left,Some(bit)),
        ValidationVisit::Enter(right,Some(bit)),
        ValidationVisit::Exit(parent.object,(left,right,bit)),
    );
    true
}

/// Record a completed validation under the node that produced it.
pub(super) fn record_validation<V>(
    results:&mut std::collections::BTreeMap<ObjectId,V>,id:ObjectId,result:V,
)
    requires vstd::std_specs::btree::btree_map_inv(old(results)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(results)),
        final(results)@ == old(results)@.insert(id,result),
{
    let _ = results.insert(id,result);
}

/// Take the completed result for the exact scheduled object.
pub(super) fn take_validation<V>(
    results:&mut std::collections::BTreeMap<ObjectId,V>,id:ObjectId,
) -> (out:Option<V>)
    requires vstd::std_specs::btree::btree_map_inv(old(results)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(results)),
        final(results)@ == old(results)@.remove(id),
        out == if old(results)@.contains_key(id) {Some(old(results)@[id])} else {None},
{
    results.remove(&id)
}

pub(super) enum RootValidationError {
    MissingRoot,
    Incomplete,
}

/// Accept the selected root only after all pending visits and child rows are consumed.
pub(super) fn finish_catalog_validation<V,T>(
    pending:&[V],
    results:&mut std::collections::BTreeMap<ObjectId,ValidatedRange<T>>,
    root:CatalogRoot,
) -> (out:Result<CatalogValidation,RootValidationError>)
    requires vstd::std_specs::btree::btree_map_inv(old(results)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(results)),
        if pending@.len() != 0 {
            out == Err(RootValidationError::Incomplete) && final(results)@ == old(results)@
        } else {
            &&& final(results)@ == old(results)@.remove(root.object)
            &&& out == if !old(results)@.contains_key(root.object) {
                Err(RootValidationError::MissingRoot)
            } else if old(results)@.dom() == Set::empty().insert(root.object)
                && old(results)@[root.object].summary == root.summary {
                Ok(CatalogValidation {root:Some(root.object),summary:root.summary})
            } else {
                Err(RootValidationError::Incomplete)
            }
        },
{
    if !pending.is_empty() { return Err(RootValidationError::Incomplete); }
    let range = take_validation(results,root.object).ok_or(RootValidationError::MissingRoot)?;
    root.finish_validation(results.is_empty(),range.summary)
        .ok_or(RootValidationError::Incomplete)
}

#[derive(Clone,Copy)]
pub(super) enum BranchExitError {
    MissingRight,
    MissingLeft,
    ChildTotals,
    Partition,
    Overflow,
}

/// Replace the two exact validated children with their checked parent.
pub(super) fn finish_catalog_branch(
    results:&mut std::collections::BTreeMap<ObjectId,ValidatedRange<ContentName>>,
    parent:ObjectId,left:CatalogRoot,right:CatalogRoot,bit:u64,
) -> (out:Result<(),BranchExitError>)
    requires vstd::std_specs::btree::btree_map_inv(old(results)),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
    ensures vstd::std_specs::btree::btree_map_inv(final(results)),
        out is Ok ==> {
            let before = old(results)@;
            let l = before[left.object];
            let r = before[right.object];
            let joined = final(results)@[parent];
            &&& left.object != right.object
            &&& before.contains_key(left.object) && before.contains_key(right.object)
            &&& l.summary == left.summary && r.summary == right.summary
            &&& canonical_partition(bit,&l,&r)
            &&& final(results)@ == before.remove(right.object).remove(left.object).insert(parent,joined)
            &&& joined.min == l.min && joined.max == r.max
            &&& joined.summary.logical_bytes == l.summary.logical_bytes + r.summary.logical_bytes
            &&& joined.summary.quota_bytes == l.summary.quota_bytes + r.summary.quota_bytes
            &&& joined.summary.entries == l.summary.entries + r.summary.entries
        },
{
    let r = take_validation(results,right.object).ok_or(BranchExitError::MissingRight)?;
    let l = take_validation(results,left.object).ok_or(BranchExitError::MissingLeft)?;
    if !child_summaries_match(left.summary,right.summary,l.summary,r.summary) {
        return Err(BranchExitError::ChildTotals);
    }
    if !check_catalog_partition(bit,&l,&r).ok_or(BranchExitError::Overflow)? {
        return Err(BranchExitError::Partition);
    }
    let joined = ValidatedRange::join(l,r).ok_or(BranchExitError::Overflow)?;
    record_validation(results,parent,joined);
    Ok(())
}

type CatalogVisit = ValidationVisit<CatalogRoot,BranchChildren>;
type Range = ValidatedRange<ContentName>;

/// The adapter exposes its completed ranges to the actual root acceptance gate.
pub(super) trait CatalogDriver: ValidationDriver<CatalogRoot,BranchChildren> {
    spec fn completed(&self) -> Map<ObjectId,Range>;

    fn into_results(self) -> (results:std::collections::BTreeMap<ObjectId,Range>)
        requires self.ready(),
        ensures vstd::std_specs::btree::btree_map_inv(&results), results@ == self.completed();
}

/// State shared by the checked traversal driver and the native visit handlers.
pub(super) struct CatalogState {
    seen:std::collections::BTreeSet<ObjectId>,
    results:std::collections::BTreeMap<ObjectId,Range>,
}

impl CatalogState {
    pub(super) closed spec fn seen(&self) -> Set<ObjectId> { self.seen@ }
    pub(super) closed spec fn results(&self) -> Map<ObjectId,Range> { self.results@ }
    pub(super) closed spec fn valid(&self) -> bool {
        vstd::std_specs::btree::btree_set_inv(&self.seen)
            && vstd::std_specs::btree::btree_map_inv(&self.results)
    }

    pub(super) fn new() -> (state:Self)
        ensures state.valid(), state.seen() == Set::<ObjectId>::empty(),
            state.results() == Map::<ObjectId,Range>::empty(),
    {
        Self { seen:std::collections::BTreeSet::new(), results:std::collections::BTreeMap::new() }
    }

    pub(super) fn enter(&mut self,root:CatalogRoot) -> (fresh:bool)
        requires old(self).valid(), vstd::laws_cmp::obeys_cmp::<ObjectId>(),
            vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        ensures final(self).valid(), final(self).seen() == old(self).seen().insert(root.object),
            final(self).results() == old(self).results(), fresh == !old(self).seen().contains(root.object),
    {
        enter_node(&mut self.seen,root.object)
    }

    pub(super) fn record_leaf(&mut self,root:CatalogRoot,range:Range)
        requires old(self).valid(), vstd::laws_cmp::obeys_cmp::<ObjectId>(),
            vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        ensures final(self).valid(), final(self).seen() == old(self).seen(),
            final(self).results() == old(self).results().insert(root.object,range),
    {
        record_validation(&mut self.results,root.object,range);
    }

    pub(super) fn finish_branch(&mut self,parent:ObjectId,(left,right,bit):BranchChildren)
        -> (out:Result<(),BranchExitError>)
        requires old(self).valid(), vstd::laws_cmp::obeys_cmp::<ObjectId>(),
            vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        ensures final(self).valid(), final(self).seen() == old(self).seen(),
            out is Ok ==> {
                let before = old(self).results();
                let l = before[left.object];
                let r = before[right.object];
                let joined = final(self).results()[parent];
                &&& left.object != right.object
                &&& before.contains_key(left.object) && before.contains_key(right.object)
                &&& l.summary == left.summary && r.summary == right.summary
                &&& canonical_partition(bit,&l,&r)
                &&& final(self).results() == before.remove(right.object).remove(left.object).insert(parent,joined)
                &&& joined.min == l.min && joined.max == r.max
                &&& joined.summary.logical_bytes == l.summary.logical_bytes + r.summary.logical_bytes
                &&& joined.summary.quota_bytes == l.summary.quota_bytes + r.summary.quota_bytes
                &&& joined.summary.entries == l.summary.entries + r.summary.entries
            },
    {
        finish_catalog_branch(&mut self.results,parent,left,right,bit)
    }

    pub(super) fn into_results(self) -> (results:std::collections::BTreeMap<ObjectId,Range>)
        requires self.valid(),
        ensures vstd::std_specs::btree::btree_map_inv(&results), results@ == self.results(),
    {
        self.results
    }
}

pub(super) enum CheckedEnter {
    Leaf(Range),
    Branch(BranchChildren),
}

pub(super) enum LeafEntryError<E> { Overflow, Summary, File(E) }

/// Bind the leaf charge and owning file check before returning its range.
pub(super) fn check_leaf_entry<E,Check>(
    expected:super::summary::CatalogSummary,name:&ContentName,file:ObjectId,logical:u64,check:Check,
) -> (out:Result<CheckedEnter,LeafEntryError<E>>)
    where Check:FnOnce(ObjectId,u64)->Result<(),E>,
    requires check.requires((file,logical)),
    ensures out matches Ok(CheckedEnter::Leaf(range)) ==>
        check.ensures((file,logical),Ok(())) && range.summary == expected
        && range.summary.logical_bytes == logical && range.summary.entries == 1
        && range.summary.quota_bytes == logical + vstd::utf8::encode_utf8(name.spelling()).len()
        && range.min.spelling() == name.spelling() && range.max.spelling() == name.spelling(),
        out is Ok ==> out matches Ok(CheckedEnter::Leaf(_)),
        out matches Err(LeafEntryError::File(error)) ==> check.ensures((file,logical),Err(error)),
{
    let summary = super::summary::CatalogSummary::leaf(name.as_str().as_bytes(),logical)
        .ok_or(LeafEntryError::Overflow)?;
    if !summary.matches(expected) { return Err(LeafEntryError::Summary); }
    let duplicate = |key:&ContentName| -> (copy:ContentName)
        ensures copy.spelling() == key.spelling(),
    { key.duplicate() };
    match super::summary::check_leaf(name,summary,file,logical,check,duplicate) {
        Ok(range) => Ok(CheckedEnter::Leaf(range)),
        Err(error) => Err(LeafEntryError::File(error)),
    }
}

pub(super) enum BranchEntryError { Overflow, Summary }

/// Produce the branch admission result only for the pending parent's summary.
pub(super) fn check_branch_entry(root:CatalogRoot,(left,right,bit):BranchChildren)
    -> (out:Result<CheckedEnter,BranchEntryError>)
    ensures match out {
        Ok(action) => action == CheckedEnter::Branch((left,right,bit))
            && root.summary.logical_bytes == left.summary.logical_bytes + right.summary.logical_bytes
            && root.summary.quota_bytes == left.summary.quota_bytes + right.summary.quota_bytes
            && root.summary.entries == left.summary.entries + right.summary.entries,
        Err(BranchEntryError::Overflow) => left.summary.logical_bytes + right.summary.logical_bytes > u64::MAX
            || left.summary.quota_bytes + right.summary.quota_bytes > u64::MAX
            || left.summary.entries + right.summary.entries > u64::MAX,
        Err(BranchEntryError::Summary) => root.summary.logical_bytes != left.summary.logical_bytes + right.summary.logical_bytes
            || root.summary.quota_bytes != left.summary.quota_bytes + right.summary.quota_bytes
            || root.summary.entries != left.summary.entries + right.summary.entries,
    },
{
    match super::summary::matches_branch_summary(root.summary,left.summary,right.summary) {
        Some(true) => Ok(CheckedEnter::Branch((left,right,bit))),
        Some(false) => Err(BranchEntryError::Summary),
        None => Err(BranchEntryError::Overflow),
    }
}

pub(super) enum EnterError<E> {
    Repeated,
    Check(E),
    Split,
}

/// Admit a fresh node, then apply only the result checked for that exact visit.
pub(super) fn apply_catalog_enter<E,Check>(
    state:&mut CatalogState,pending:&mut Vec<CatalogVisit>,root:CatalogRoot,parent_bit:Option<u64>,
    check:Check,
) -> (out:Result<(),EnterError<E>>)
    where Check:FnOnce(CatalogRoot)->Result<CheckedEnter,E>,
    requires old(state).valid(), vstd::laws_cmp::obeys_cmp::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        !old(state).seen().contains(root.object) ==> check.requires((root,)),
    ensures final(state).valid(),
        final(state).seen() == old(state).seen().insert(root.object),
        match out {
            Ok(()) => !old(state).seen().contains(root.object) && (
                (exists|range:Range| #[trigger] check.ensures((root,),Ok(CheckedEnter::Leaf(range)))
                    && final(state).results() == old(state).results().insert(root.object,range)
                    && final(pending)@ == old(pending)@)
                || (exists|left:CatalogRoot,right:CatalogRoot,bit:u64|
                    #[trigger] check.ensures((root,),Ok(CheckedEnter::Branch((left,right,bit))))
                    && (parent_bit matches Some(previous) ==> previous < bit)
                    && final(state).results() == old(state).results()
                    && final(pending)@ == old(pending)@.push(ValidationVisit::Exit(root.object,(left,right,bit)))
                        .push(ValidationVisit::Enter(right,Some(bit))).push(ValidationVisit::Enter(left,Some(bit))))
            ),
            Err(error) => final(state).results() == old(state).results() && final(pending)@ == old(pending)@
                && match error {
                    EnterError::Repeated => old(state).seen().contains(root.object),
                    EnterError::Check(reason) => !old(state).seen().contains(root.object) && check.ensures((root,),Err(reason)),
                    EnterError::Split => !old(state).seen().contains(root.object)
                        && exists|left:CatalogRoot,right:CatalogRoot,bit:u64|
                            #[trigger] check.ensures((root,),Ok(CheckedEnter::Branch((left,right,bit))))
                            && (parent_bit matches Some(previous) && previous >= bit),
                },
        },
{
    if !state.enter(root) { return Err(EnterError::Repeated); }
    match check(root) {
        Err(error) => return Err(EnterError::Check(error)),
        Ok(CheckedEnter::Leaf(range)) => {
            state.record_leaf(root,range);
        },
        Ok(CheckedEnter::Branch((left,right,bit))) => {
            if !schedule_validation_branch(pending,root,parent_bit,left,right,bit) {
                return Err(EnterError::Split);
            }
        },
    }
    Ok(())
}

pub(super) enum VisitError<E> {
    Enter(ObjectId,EnterError<E>),
    Exit(ObjectId,BranchExitError),
}

pub(super) open spec fn catalog_visit_effect<Check,E>(
    prior:&CatalogState,next:&CatalogState,visit:CatalogVisit,pending:Seq<CatalogVisit>,after:Seq<CatalogVisit>,
    check:Check,
) -> bool where Check:FnOnce(CatalogRoot)->Result<CheckedEnter,E> {
    match visit {
            ValidationVisit::Enter(root,parent_bit) =>
                !prior.seen().contains(root.object)
                && next.seen() == prior.seen().insert(root.object)
                && ((exists|range:Range| #[trigger] check.ensures((root,),Ok(CheckedEnter::Leaf(range)))
                    && next.results() == prior.results().insert(root.object,range)
                    && after == pending)
                || (exists|left:CatalogRoot,right:CatalogRoot,bit:u64|
                    #[trigger] check.ensures((root,),Ok(CheckedEnter::Branch((left,right,bit))))
                    && (parent_bit matches Some(previous) ==> previous < bit)
                    && next.results() == prior.results()
                    && after == pending.push(ValidationVisit::Exit(root.object,(left,right,bit)))
                        .push(ValidationVisit::Enter(right,Some(bit))).push(ValidationVisit::Enter(left,Some(bit))))),
            ValidationVisit::Exit(parent,(left,right,bit)) => {
                let before = prior.results();
                let l = before[left.object];
                let r = before[right.object];
                let joined = next.results()[parent];
                &&& after == pending && next.seen() == prior.seen()
                &&& left.object != right.object && before.contains_key(left.object) && before.contains_key(right.object)
                &&& l.summary == left.summary && r.summary == right.summary
                &&& canonical_partition(bit,&l,&r)
                &&& next.results() == before.remove(right.object).remove(left.object).insert(parent,joined)
                &&& joined.min == l.min && joined.max == r.max
                &&& joined.summary.logical_bytes == l.summary.logical_bytes + r.summary.logical_bytes
                &&& joined.summary.quota_bytes == l.summary.quota_bytes + r.summary.quota_bytes
                &&& joined.summary.entries == l.summary.entries + r.summary.entries
            },
    }
}

/// Apply the state transition for the exact visit selected by the driver.
pub(super) fn apply_catalog_visit<E,Check>(
    state:&mut CatalogState,pending:&mut Vec<CatalogVisit>,visit:CatalogVisit,check:Check,
) -> (out:Result<(),VisitError<E>>)
    where Check:FnOnce(CatalogRoot)->Result<CheckedEnter,E>,
    requires old(state).valid(), vstd::laws_cmp::obeys_cmp::<ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        match visit {
            ValidationVisit::Enter(root,_) => !old(state).seen().contains(root.object)
                ==> check.requires((root,)),
            ValidationVisit::Exit(_,_) => true,
        },
    ensures final(state).valid(),
        out is Ok ==> catalog_visit_effect(old(state),final(state),visit,old(pending)@,final(pending)@,check),
{
    match visit {
        ValidationVisit::Enter(root,bit) => match apply_catalog_enter(state,pending,root,bit,check) {
            Ok(()) => Ok(()),
            Err(error) => Err(VisitError::Enter(root.object,error)),
        },
        ValidationVisit::Exit(parent,children) => match state.finish_branch(parent,children) {
            Ok(()) => Ok(()),
            Err(error) => Err(VisitError::Exit(parent,error)),
        },
    }
}

pub(super) enum ValidationError<E> {
    Visit(E),
    Root(RootValidationError),
}

pub(super) open spec fn accepted_root<D:CatalogDriver>(root:CatalogRoot,initial:D,finished:D) -> bool {
    &&& drained_validation(
        seq![CatalogVisit::Enter(root,None)],initial,Seq::<CatalogVisit>::empty(),finished,Ok(()),
    )
    &&& finished.completed().dom() == Set::empty().insert(root.object)
    &&& finished.completed()[root.object].summary == root.summary
}

pub(super) fn validate_from_driver<D:CatalogDriver>(root:CatalogRoot,mut driver:D)
    -> (out:Result<CatalogValidation,ValidationError<D::Error>>)
    requires driver.ready(), vstd::laws_cmp::obeys_cmp::<ObjectId>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
    ensures out matches Ok(validated) ==>
        validated.root == Some(root.object) && validated.summary == root.summary
        && exists|finished:D| #[trigger] accepted_root(root,driver,finished),
{
    let ghost initial = driver;
    let mut pending = Vec::new();
    pending.push(CatalogVisit::Enter(root,None));
    assert(pending@ =~= seq![CatalogVisit::Enter(root,None)]);
    let status = drain_validation(&mut pending,&mut driver);
    let ghost finished = driver;
    if let Err(error) = status {
        return Err(ValidationError::Visit(error));
    }
    assert(status is Ok);
    assert(drained_validation(seq![CatalogVisit::Enter(root,None)],initial,pending@,finished,Ok(())));
    assert(pending@ =~= Seq::<CatalogVisit>::empty());
    let mut results = driver.into_results();
    let outcome = finish_catalog_validation(pending.as_slice(),&mut results,root);
    match outcome {
        Ok(validation) => {
            assert(accepted_root(root,initial,finished));
            Ok(validation)
        },
        Err(error) => Err(ValidationError::Root(error)),
    }
}


/// A completed lookup returns its result; a branch supplies the next object.
pub(super) enum LookupStep<C,V> {
    Done(Option<V>),
    Branch(C),
}

/// Run one catalog step using the exact requested object and key.
pub(super) fn lookup_step<C,V,E,Read>(
    object: ObjectId, name: &super::ContentName, read: Read,
) -> (out: Result<LookupStep<C,V>,E>)
    where Read: FnOnce(ObjectId,&super::ContentName)->Result<LookupStep<C,V>,E>,
    requires read.requires((object,name)),
    ensures read.ensures((object,name),out),
{
    read(object,name)
}

/// Keep the owner and object identity through a scoped record read.
pub(crate) fn required_record<P,E,Load,Missing>(
    owner: &P, object: ObjectId, load: Load, missing: Missing,
) -> (out: Result<ObjectRecord,E>)
    where Load: FnOnce(&P,ObjectId)->Result<Option<ObjectRecord>,E>,
        Missing: FnOnce(ObjectId)->E,
    requires load.requires((owner,object)), missing.requires((object,)),
    ensures match out {
        Ok(record) => load.ensures((owner,object),Ok(Some(record))),
        Err(error) => load.ensures((owner,object),Err(error))
            || (load.ensures((owner,object),Ok(None)) && missing.ensures((object,),error)),
    },
{
    match load(owner,object)? {
        Some(record) => Ok(record),
        None => Err(missing(object)),
    }
}

}
