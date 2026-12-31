//! Bounded-memory traversal of the authoritative immutable index.

use std::io;

use super::checkpoint_wire::{
    BranchRangeVisitor, CountPage, LeafRangeVisitor, TreeCountError, checked_traversal_page,
    checked_visible_page, verify_counted_tree, visit_branch_children, visit_leaf_range,
};
use super::codec::{IndexedExtent, Page};
use super::reference::{ExtentRange, PageRef};

/// Reads the named record and verifies its envelope, sequence and checksum.
/// Traversal separately verifies that the decoded page matches its descriptor.
pub(in crate::volume::hosted) trait PageReader {
    fn read_page(&self, reference: PageRef) -> io::Result<Page>;
}

/// Opening a checkpoint must visit the complete tree before publishing its
/// namespace. A successful range lookup is not a substitute for this check.
pub(in crate::volume::hosted) fn verify_tree(
    reader: &impl PageReader,
    root: PageRef,
) -> io::Result<()> {
    verify_counted_tree(
        &|reference| {
            let page = checked_traversal_page(
                reference,
                |reference| reader.read_page(reference),
                Page::validate_reference,
            )?;
            Ok(match page {
                Page::Leaf(entries) => CountPage::Leaf(entries.len() as u64),
                Page::Branch(children) => CountPage::Branch(children),
            })
        },
        &|reference: PageRef| reference.level().get(),
        root,
        root.level().get(),
        root.extent_count().get(),
    )
    .map_err(|error| match error {
        TreeCountError::Read(error) => error,
        TreeCountError::Level => invalid("extent-index traversal child level does not descend"),
        TreeCountError::Overflow => invalid("extent-index traversal count overflow"),
        TreeCountError::Mismatch => invalid("extent-index traversal count mismatch"),
    })
}

pub(in crate::volume::hosted) fn visit_range(
    reader: &impl PageReader,
    root: PageRef,
    range: ExtentRange,
    visitor: &mut impl FnMut(IndexedExtent) -> io::Result<()>,
) -> io::Result<()> {
    visit(reader, root, Some(range), visitor)
}

/// Visits leaf identities without reading their payloads. This is only for
/// updating an index whose complete tree was validated before namespace use.
pub(super) fn visit_leaf_refs(
    reader: &impl PageReader,
    reference: PageRef,
    visitor: &mut impl FnMut(PageRef) -> io::Result<()>,
) -> io::Result<()> {
    if reference.level().get() == 0 {
        return visitor(reference);
    }
    let page = checked_traversal_page(
        reference,
        |reference| reader.read_page(reference),
        Page::validate_reference,
    )?;
    let Page::Branch(children) = page else {
        return Err(invalid("extent-index branch reference names a leaf"));
    };
    for child in children {
        visit_leaf_refs(reader, child, visitor)?;
    }
    Ok(())
}

fn visit(
    reader: &impl PageReader,
    reference: PageRef,
    range: Option<ExtentRange>,
    visitor: &mut impl FnMut(IndexedExtent) -> io::Result<()>,
) -> io::Result<()> {
    let read = |reference| reader.read_page(reference);
    let page = if let Some(range) = range {
        let bounds = reference.range();
        let Some(page) = checked_visible_page(
            reference,
            bounds.start(),
            bounds.end(),
            range.start(),
            range.end(),
            read,
            Page::validate_reference,
        )?
        else {
            return Ok(());
        };
        page
    } else {
        checked_traversal_page(reference, read, Page::validate_reference)?
    };
    match page {
        Page::Leaf(entries) => {
            if let Some(range) = range {
                visit_leaf_range(
                    &entries,
                    range.start(),
                    range.end(),
                    |entry: &IndexedExtent| {
                        let bounds = entry.range();
                        (bounds.start(), bounds.end())
                    },
                    &mut RangeVisitor(visitor),
                )?;
            } else {
                for entry in entries {
                    visitor(entry)?;
                }
            }
        },
        Page::Branch(children) => {
            // require_child enforces a strictly decreasing level and backward
            // physical identity. At most one bounded page is held per level.
            visit_branch_children(
                &children,
                &mut BranchVisitor(&mut |child| visit(reader, child, range, visitor)),
            )?;
        },
    }
    Ok(())
}

struct RangeVisitor<'a, F>(&'a mut F);

impl<T, F: FnMut(T) -> io::Result<()>> LeafRangeVisitor<T> for RangeVisitor<'_, F> {
    type Error = io::Error;

    fn visit(&mut self, entry: T) -> io::Result<()> {
        (self.0)(entry)
    }
}

struct BranchVisitor<'a, F>(&'a mut F);

impl<T, F: FnMut(T) -> io::Result<()>> BranchRangeVisitor<T, IndexedExtent>
    for BranchVisitor<'_, F>
{
    type Error = io::Error;

    fn visit_child(&mut self, child: T) -> io::Result<()> {
        (self.0)(child)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
#[path = "traversal_tests.rs"]
mod tests;
