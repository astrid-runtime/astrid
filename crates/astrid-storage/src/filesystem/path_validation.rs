//! Join directory spellings in the authoritative content namespace.

use vstd::prelude::*;

verus! {

/// Preserve the directory spelling and the entire validated relative suffix.
pub(super) fn join(base: &str, relative: String) -> (path: String)
    ensures path@ == if base@.len() == 0 { relative@ }
        else if relative@.len() == 0 { base@ }
        else { base@.push('/') + relative@ },
{
    if base.is_empty() { return relative; }
    let mut path = base.to_owned();
    if !relative.is_empty() {
        path.push('/');
        path.push_str(relative.as_str());
    }
    path
}

}
