//! Admission policy for lexical and resolved sandbox path observations.
use vstd::prelude::*;

verus! {

#[derive(Clone, Copy)]
pub(super) struct PathPair<T> {
    pub(super) lexical: T,
    pub(super) resolved: T,
}

/// Copy-on-write masks have no exception. A built-in mask can admit a
/// descendant only inside the configured home container in both views.
pub(super) fn permits<T: Copy>(
    grant: PathPair<T>, mask: PathPair<T>, home: Option<PathPair<T>>,
    overlap: impl Fn(T, T) -> bool,
    same_path: impl Fn(T, T) -> bool,
    contains: impl Fn(T, T) -> bool,
) -> (allowed: bool)
    requires
        overlap.requires((grant.lexical,mask.lexical)),
        overlap.requires((grant.resolved,mask.resolved)),
        home matches Some(home) ==> same_path.requires((mask.lexical,home.lexical))
            && contains.requires((grant.lexical,mask.lexical))
            && contains.requires((grant.resolved,home.resolved)),
    ensures
        allowed ==> overlap.ensures((grant.lexical,mask.lexical),false)
                && overlap.ensures((grant.resolved,mask.resolved),false)
            || (home matches Some(home)
                && same_path.ensures((mask.lexical,home.lexical),true)
                && contains.ensures((grant.lexical,mask.lexical),true)
                && contains.ensures((grant.resolved,home.resolved),true)),
        !allowed ==> overlap.ensures((grant.lexical,mask.lexical),true)
            || overlap.ensures((grant.resolved,mask.resolved),true),
{
    if !overlap(grant.lexical,mask.lexical) && !overlap(grant.resolved,mask.resolved) {
        return true;
    }
    if let Some(home) = home {
        same_path(mask.lexical,home.lexical)
            && contains(grant.lexical,mask.lexical)
            && contains(grant.resolved,home.resolved)
    } else {
        false
    }
}

}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn home_exception_requires_containment_in_both_path_views() {
        let mask = PathPair {
            lexical: Path::new("/home-container"),
            resolved: Path::new("/resolved-home"),
        };
        let child = PathPair {
            lexical: Path::new("/home-container/user"),
            resolved: Path::new("/resolved-home/user"),
        };
        let outside = PathPair {
            resolved: Path::new("/outside"),
            ..child
        };
        let admitted = |grant, home| {
            permits(
                grant,
                mask,
                home,
                super::super::paths_overlap,
                |a, b| a == b,
                Path::starts_with,
            )
        };
        assert!(admitted(child, Some(mask)));
        assert!(!admitted(child, None));
        assert!(!admitted(outside, Some(mask)));
        assert!(!admitted(
            PathPair {
                lexical: Path::new("/unrelated"),
                ..child
            },
            None,
        ));
    }
}
