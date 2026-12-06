//! Deny projection edits that overlap protected native runtime paths.
#[cfg(verus_keep_ghost)]
use astrid_core::storage_filesystem::component;
use astrid_core::storage_filesystem::{relative_path, starts_with_component};
use vstd::prelude::*;

verus! {

#[expect(clippy::needless_range_loop, reason = "Verus checks the protected prefix by index")]
pub(super) fn permits(path: &[u8], excluded: bool, protected: &[&[u8]]) -> (allowed: bool)
    ensures allowed == (path@.len() > 0 && relative_path::canonical(path@) && !excluded
        && forall|i: int| 0 <= i < protected@.len() ==>
            !component(path@, #[trigger] protected@[i]@) && !component(protected@[i]@, path@)),
{
    if path.is_empty() || excluded || !relative_path::is_canonical(path) { return false; }
    for i in 0..protected.len()
        invariant forall|j: int| 0 <= j < i ==>
            !component(path@, #[trigger] protected@[j]@) && !component(protected@[j]@, path@),
    {
        let name = protected[i];
        if starts_with_component(path, name) || starts_with_component(name, path) { return false; }
    }
    true
}

}
