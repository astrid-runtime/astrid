//! Walk missing path components until the native resolver finds an ancestor.
use vstd::prelude::*;

verus! {

pub(super) enum Observation<P, A, C, E> {
    Resolved(A),
    Missing { parent: P, component: C },
    Refused(E),
}

pub(super) trait Pathfinder<P, A, C, E> {
    spec fn rank(&self, path: P) -> nat;
    spec fn observed(&self, path: P, result: Observation<P,A,C,E>) -> bool;

    fn observe(&self, path: P) -> (result: Observation<P,A,C,E>)
        ensures self.observed(path,result),
            result matches Observation::Missing { parent, component: _ }
                ==> self.rank(parent) < self.rank(path);
}

/// Probe the exact requested path, then only the parents reported missing.
/// Return the selected resolution and the missing components in discovery order.
pub(super) fn find<P: Copy, A, C, E, O: Pathfinder<P,A,C,E>>(
    request: P, resolver: &O,
) -> (out: Result<(A,Vec<C>),E>)
    ensures forall|ancestor: A, suffix: Vec<C>| out == Ok((ancestor,suffix)) ==>
        exists|visited: Seq<P>|
            visited.len() == suffix@.len() + 1
            && visited[0] == request
            && #[trigger] resolver.observed(visited.last(),Observation::Resolved(ancestor))
            && forall|i: int| 0 <= i < suffix@.len() ==> #[trigger]
                resolver.observed(visited[i],Observation::Missing {
                    parent: visited[i+1], component: suffix@[i],
                }),
{
    let mut cursor = request;
    let mut missing = Vec::new();
    let ghost mut visited = seq![request];
    loop
        invariant
            visited.len() == missing@.len() + 1,
            visited[0] == request,
            visited.last() == cursor,
            forall|i: int| 0 <= i < missing@.len() ==> #[trigger]
                resolver.observed(visited[i],Observation::Missing {
                    parent: visited[i+1], component: missing@[i],
                }),
        decreases resolver.rank(cursor),
    {
        let observation = resolver.observe(cursor);
        assert(resolver.observed(cursor,observation));
        match observation {
            Observation::Resolved(ancestor) => {
                assert(resolver.observed(visited.last(),Observation::Resolved(ancestor)));
                assert(exists|paths: Seq<P>| paths.len() == missing@.len() + 1
                    && paths[0] == request
                    && #[trigger] resolver.observed(paths.last(),Observation::Resolved(ancestor))
                    && forall|i: int| 0 <= i < missing@.len() ==> #[trigger]
                        resolver.observed(paths[i],Observation::Missing {
                            parent: paths[i+1], component: missing@[i],
                        }));
                return Ok((ancestor,missing));
            },
            Observation::Missing { parent, component } => {
                let ghost old_paths = visited;
                let ghost old_suffix = missing@;
                assert(resolver.observed(cursor,Observation::Missing { parent, component }));
                let ghost end = old_suffix.len() as int;
                missing.push(component);
                proof {
                    visited = visited.push(parent);
                    assert forall|i: int| 0 <= i < missing@.len() implies #[trigger]
                        resolver.observed(visited[i],Observation::Missing {
                            parent: visited[i+1], component: missing@[i],
                        }) by {
                        if i == end {
                            assert(old_paths[end] == cursor);
                        } else {
                            assert(visited[i] == old_paths[i]);
                            assert(visited[i+1] == old_paths[i+1]);
                            assert(missing@[i] == old_suffix[i]);
                        }
                    }
                }
                cursor = parent;
            },
            Observation::Refused(error) => return Err(error),
        }
    }
}

}
