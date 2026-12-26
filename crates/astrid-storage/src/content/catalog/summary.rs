//! Checked accounting shared by catalog construction and validation.
use vstd::prelude::*;

verus! {
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CatalogSummary {
    pub(crate) logical_bytes: u64,
    pub(crate) quota_bytes: u64,
    pub(crate) entries: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CatalogRoot {
    pub(crate) object: crate::storage_model::ObjectId,
    pub(crate) summary: CatalogSummary,
}

impl CatalogRoot {
    /// Preserve the owner-selected object when attaching its decoded summary.
    pub(super) fn from_summary(object: crate::storage_model::ObjectId, summary: CatalogSummary) -> (out: Self)
        ensures out.object == object, out.summary == summary,
    {
        Self { object, summary }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CatalogValidation {
    pub(crate) root: Option<crate::storage_model::ObjectId>,
    pub(crate) summary: CatalogSummary,
}

impl CatalogRoot {
    /// Accept validation only when the walk consumed every pending result and
    /// returned the summary of this root.
    pub(super) fn finish_validation(self, remaining_empty: bool, summary: CatalogSummary)
        -> (out: Option<CatalogValidation>)
        ensures out == if remaining_empty && summary == self.summary {
            Some(CatalogValidation {root: Some(self.object), summary})
        } else { None },
    {
        if remaining_empty && summary.matches(self.summary) {
            Some(CatalogValidation {root: Some(self.object), summary})
        } else { None }
    }
}

/// Compare the pending parent's charge to the sum of its decoded child charges.
pub(super) fn matches_branch_summary(
    parent:CatalogSummary,left:CatalogSummary,right:CatalogSummary,
) -> (out:Option<bool>)
    ensures (out is Some) == (left.logical_bytes + right.logical_bytes <= u64::MAX
        && left.quota_bytes + right.quota_bytes <= u64::MAX
        && left.entries + right.entries <= u64::MAX),
        out == Some(true) <==> (parent.logical_bytes == left.logical_bytes + right.logical_bytes
            && parent.quota_bytes == left.quota_bytes + right.quota_bytes
            && parent.entries == left.entries + right.entries),
{
    Some(CatalogSummary::join(left,right)?.matches(parent))
}

/// A validated range carries exact accounting and its extreme keys.
pub(super) struct ValidatedRange<T> {
    pub(super) summary: CatalogSummary,
    pub(super) min: T,
    pub(super) max: T,
}

impl<T> ValidatedRange<T> {
    /// Join the child totals and preserve the outer bounds in branch order.
    pub(super) fn join(left:Self,right:Self) -> (out:Option<Self>)
        ensures out.is_some() == (left.summary.logical_bytes + right.summary.logical_bytes <= u64::MAX
            && left.summary.quota_bytes + right.summary.quota_bytes <= u64::MAX
            && left.summary.entries + right.summary.entries <= u64::MAX),
            out matches Some(r) ==> r.min == left.min && r.max == right.max
                && r.summary.logical_bytes == left.summary.logical_bytes + right.summary.logical_bytes
                && r.summary.quota_bytes == left.summary.quota_bytes + right.summary.quota_bytes
                && r.summary.entries == left.summary.entries + right.summary.entries,
    {
        Some(Self {
            summary: CatalogSummary::join(left.summary,right.summary)?,
            min: left.min,
            max: right.max,
        })
    }
}

/// Publish a leaf result only after validating the file associated with it.
pub(super) fn check_leaf<T,E,Check>(
    name:&T,summary:CatalogSummary,file:crate::storage_model::ObjectId,length:u64,
    check:Check,duplicate:impl Fn(&T)->T,
) -> (out:Result<ValidatedRange<T>,E>)
    where Check:FnOnce(crate::storage_model::ObjectId,u64)->Result<(),E>,
    requires check.requires((file,length)), duplicate.requires((name,)),
    ensures match out {
        Ok(range) => check.ensures((file,length),Ok(())) && range.summary == summary
            && duplicate.ensures((name,),range.min) && duplicate.ensures((name,),range.max),
        Err(error) => check.ensures((file,length),Err(error)),
    },
{
    check(file,length)?;
    Ok(ValidatedRange {summary,min:duplicate(name),max:duplicate(name)})
}

/// Compare the summaries taken from both completed child slots.
pub(super) fn child_summaries_match(
    expected_left: CatalogSummary, expected_right: CatalogSummary,
    actual_left: CatalogSummary, actual_right: CatalogSummary,
) -> (out: bool)
    ensures out == (expected_left == actual_left && expected_right == actual_right),
{
    expected_left.matches(actual_left) && expected_right.matches(actual_right)
}

/// Decode the three consecutive accounting words at a catalog summary offset.
pub(super) fn decode_summary(bytes:&[u8],offset:usize) -> (out:Option<CatalogSummary>)
    ensures out.is_some() == (offset as int + 24 <= bytes.len()),
        out matches Some(summary) ==> {
            let at = offset as int;
            &&& summary.logical_bytes == vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(at,at+8))
            &&& summary.quota_bytes == vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(at+8,at+16))
            &&& summary.entries == vstd::bytes::spec_u64_from_le_bytes(bytes@.subrange(at+16,at+24))
        },
{
    let mut cursor = offset;
    let logical = crate::storage_fields::fixed::<8>(bytes,&mut cursor).ok()?;
    let quota = crate::storage_fields::fixed::<8>(bytes,&mut cursor).ok()?;
    let entries = crate::storage_fields::fixed::<8>(bytes,&mut cursor).ok()?;
    Some(CatalogSummary {
        logical_bytes: u64::from_le_bytes(logical),
        quota_bytes: u64::from_le_bytes(quota),
        entries: u64::from_le_bytes(entries),
    })
}

/// Bind a cached validation to the exact catalog object being decoded.
pub(crate) fn matches_root(expected: crate::storage_model::ObjectId, observed: Option<crate::storage_model::ObjectId>) -> (out: bool)
    ensures out == (observed == Some(expected)),
{
    crate::storage_model::RootState::matches_entry(Some(expected), observed)
}

impl CatalogSummary {
    /// Compare all accounting fields of a decoded and validated root.
    pub(crate) fn matches(self, other: Self) -> (out: bool)
        ensures out == (self == other),
    {
        self.logical_bytes == other.logical_bytes
            && self.quota_bytes == other.quota_bytes
            && self.entries == other.entries
    }

    pub(super) fn leaf(name: &[u8], logical: u64) -> (out: Option<Self>)
        ensures
            out.is_some() == (logical + name.len() <= u64::MAX),
            out matches Some(s) ==> s.logical_bytes == logical
                && s.quota_bytes == logical + name.len() && s.entries == 1,
    {
        let quota = logical.checked_add(u64::try_from(name.len()).ok()?)?;
        Some(Self { logical_bytes: logical, quota_bytes: quota, entries: 1 })
    }

    pub(super) fn join(left: Self, right: Self) -> (out: Option<Self>)
        ensures
            out.is_some() == (left.logical_bytes + right.logical_bytes <= u64::MAX
                && left.quota_bytes + right.quota_bytes <= u64::MAX
                && left.entries + right.entries <= u64::MAX),
            out matches Some(s) ==> s.logical_bytes == left.logical_bytes + right.logical_bytes
                && s.quota_bytes == left.quota_bytes + right.quota_bytes
                && s.entries == left.entries + right.entries,
    {
        Some(Self {
            logical_bytes: left.logical_bytes.checked_add(right.logical_bytes)?,
            quota_bytes: left.quota_bytes.checked_add(right.quota_bytes)?,
            entries: left.entries.checked_add(right.entries)?,
        })
    }
}
}
