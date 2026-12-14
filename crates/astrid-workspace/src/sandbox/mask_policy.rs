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

verus! {

/// Preserve position and require one resolved observation per original path.
pub(super) fn pair_paths<L: Copy, R: Copy>(
    lexical: &[L], resolved: &[R],
) -> (out: Option<Vec<(L,R)>>)
    ensures match out {
        None => lexical@.len() != resolved@.len(),
        Some(pairs) => pairs@.len() == lexical@.len()
            && lexical@.len() == resolved@.len()
            && forall|i: int| 0 <= i < pairs@.len() ==> #[trigger]
                pairs@[i] == (lexical@[i],resolved@[i]),
    },
{
    if lexical.len() != resolved.len() {
        return None;
    }
    let mut pairs = Vec::with_capacity(lexical.len());
    let mut i = 0;
    while i < lexical.len()
        invariant
            i <= lexical.len(),
            lexical.len() == resolved.len(),
            pairs@.len() == i,
            forall|j: int| 0 <= j < i ==> #[trigger] pairs@[j] == (lexical@[j],resolved@[j]),
        decreases lexical.len() - i,
    {
        pairs.push((lexical[i],resolved[i]));
        i = i.wrapping_add(1);
    }
    Some(pairs)
}

/// Success requires an absent refusal at every position in the batch.
pub(super) fn check_all<T, E>(
    items: &[T], refusal: impl Fn(&T) -> Option<E>,
) -> (out: Result<(), E>)
    requires forall|i: int| 0 <= i < items@.len() ==> #[trigger] refusal.requires((&items@[i],)),
    ensures
        out.is_ok() ==> forall|i: int| 0 <= i < items@.len() ==> #[trigger]
            refusal.ensures((&items@[i],),None),
        forall|e: E| out == Err(e) ==> exists|i: int| 0 <= i < items@.len()
            && #[trigger] refusal.ensures((&items@[i],),Some(e)),
{
    let mut i = 0;
    while i < items.len()
        invariant
            i <= items.len(),
            forall|j: int| 0 <= j < items@.len() ==> #[trigger] refusal.requires((&items@[j],)),
            forall|j: int| 0 <= j < i ==> #[trigger] refusal.ensures((&items@[j],),None),
        decreases items.len() - i,
    {
        let decision = refusal(&items[i]);
        assert(refusal.ensures((&items@[i as int],),decision));
        if let Some(error) = decision {
            return Err(error);
        }
        assert(refusal.ensures((&items@[i as int],),None));
        i = i.wrapping_add(1);
    }
    Ok(())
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
