//! Independent consumer of the native sandbox command payload contract.
use crate::command_payload::{self, CommandSink, Payload};
use vstd::prelude::*;

verus! {

fn require_native_payload<'a, A: ?Sized, D: ?Sized, S: CommandSink<'a, A, D>>(
    outer: &mut S, inner: &Payload<'a, A, D>, clear_env: bool,
)
    ensures
        final(outer).argv() == old(outer).argv().push(inner.program) + inner.args@,
        final(outer).environment() ==
            (if clear_env { Seq::empty() } else { old(outer).environment() }) + inner.environment@,
        final(outer).inherits_environment() == (!clear_env && old(outer).inherits_environment()),
        inner.directory.is_some() ==> final(outer).directory() == inner.directory,
{
    command_payload::append_payload(outer, inner, clear_env)
}

fn require_bind_modes<P: Copy>(read: &[P], write: &[P])
    -> (out: Vec<crate::bwrap_flags::GrantRequest<P>>)
    ensures
        out@.len() == read@.len() + write@.len(),
        forall|i: int| 0 <= i < read@.len() ==> #[trigger] out@[i]
            == (crate::bwrap_flags::GrantRequest { path: read@[i], read_only: true }),
        forall|i: int| 0 <= i < write@.len() ==> #[trigger] out@[read@.len() + i]
            == (crate::bwrap_flags::GrantRequest { path: write@[i], read_only: false }),
{
    crate::bwrap_flags::grant_requests(read,write)
}

fn require_exact_grant_rows<'a,P,G,S: crate::bwrap_flags::BindSink<'a,P,G>>(
    command: &mut S, grants: &'a [(crate::bwrap_flags::GrantRequest<P>,G)],
)
    ensures
        final(command).bindings().len() == old(command).bindings().len() + grants@.len(),
        forall|i: int| 0 <= i < grants@.len() ==> #[trigger]
            final(command).bindings()[old(command).bindings().len() + i] == &grants@[i],
{
    crate::bwrap_flags::append_binds(command,grants)
}

fn require_matching_bind_identity<Request, F, P, E>(
    request: Request,
    open: impl FnOnce(Request) -> Result<F, E>,
    read_link: impl FnOnce(&F) -> Result<P, E>,
    absolute: impl FnOnce(&P) -> bool,
    file_id: impl FnOnce(&F) -> Result<(u64,u64), E>,
    path_id: impl FnOnce(&P) -> Result<(u64,u64), E>,
    resolve: impl FnOnce(&P) -> Result<P, E>,
) -> (out: Result<(P,F), crate::bind_source::BindSourceError<E>>)
    requires
        open.requires((request,)),
        forall|f: F| #[trigger] open.ensures((request,),Ok(f))
            ==> read_link.requires((&f,)) && file_id.requires((&f,)),
        forall|f: F, p: P| #[trigger] read_link.ensures((&f,),Ok(p))
            ==> absolute.requires((&p,)) && path_id.requires((&p,)) && resolve.requires((&p,)),
    ensures forall|destination: P, file: F| out == Ok((destination,file)) ==>
        open.ensures((request,),Ok(file)) && exists|source: P|
            #[trigger] read_link.ensures((&file,),Ok(source))
            && resolve.ensures((&source,),Ok(destination))
            && exists|id: (u64,u64)| #[trigger] file_id.ensures((&file,),Ok(id))
                && #[trigger] path_id.ensures((&source,),Ok(id)),
{
    crate::bind_source::validate(request, open, read_link, absolute, file_id, path_id, resolve)
}


fn require_complete_descriptor_inheritance<F, E, H: crate::bind_source::ExecDescriptors<F,E>>(
    hook: &mut H, files: &[F],
) -> (out: Result<(), E>)
    ensures out.is_ok() ==> final(hook).inherited() == old(hook).inherited() + files@,
{
    crate::bind_source::prepare_exec(hook, files)
}


fn require_no_copy_on_write_overlap<T: Copy>(
    grant: crate::mask_policy::PathPair<T>, mask: crate::mask_policy::PathPair<T>,
    overlap: impl Fn(T,T) -> bool,
) -> (allowed: bool)
    requires overlap.requires((grant.lexical,mask.lexical)),
        overlap.requires((grant.resolved,mask.resolved)),
    ensures allowed ==> overlap.ensures((grant.lexical,mask.lexical),false)
        && overlap.ensures((grant.resolved,mask.resolved),false),
{
    crate::mask_policy::permits(grant, mask, None, overlap, |_,_| false, |_,_| false)
}

fn require_resolved_home_containment<T: Copy>(
    grant: crate::mask_policy::PathPair<T>, mask: crate::mask_policy::PathPair<T>,
    home: crate::mask_policy::PathPair<T>, overlap: impl Fn(T,T) -> bool,
    same: impl Fn(T,T) -> bool, contains: impl Fn(T,T) -> bool,
) -> (allowed: bool)
    requires overlap.requires((grant.lexical,mask.lexical)),
        overlap.requires((grant.resolved,mask.resolved)),
        same.requires((mask.lexical,home.lexical)),
        contains.requires((grant.lexical,mask.lexical)),
        contains.requires((grant.resolved,home.resolved)),
    ensures allowed && !overlap.ensures((grant.resolved,mask.resolved),false)
        ==> contains.ensures((grant.resolved,home.resolved),true),
{
    crate::mask_policy::permits(grant, mask, Some(home), overlap, same, contains)
}


fn require_complete_mask_batch<T, E>(items: &[T], refusal: impl Fn(&T) -> Option<E>)
    -> (out: Result<(),E>)
    requires forall|i: int| 0 <= i < items@.len() ==> #[trigger] refusal.requires((&items@[i],)),
    ensures out.is_ok() ==> forall|i: int| 0 <= i < items@.len() ==> #[trigger]
        refusal.ensures((&items@[i],),None),
{
    crate::mask_policy::check_all(items, refusal)
}


fn require_exact_missing_suffix<C, P: crate::mask_policy::SuffixPath<C>>(
    path: &mut P, missing: Vec<C>,
)
    ensures final(path).appended() == old(path).appended() + missing@.reverse(),
{
    crate::mask_policy::restore_suffix(path, missing)
}


fn require_exact_native_ancestor<P: Copy,A,C,E,O: crate::sandbox_ancestor::Pathfinder<P,A,C,E>>(
    request: P, resolver: &O,
) -> (out: Result<(A,Vec<C>),E>)
    ensures forall|ancestor: A, suffix: Vec<C>| out == Ok((ancestor,suffix)) ==>
        exists|visited: Seq<P>| visited.len() == suffix@.len() + 1
            && visited[0] == request
            && #[trigger] resolver.observed(visited.last(),crate::sandbox_ancestor::Observation::Resolved(ancestor))
            && forall|i: int| 0 <= i < suffix@.len() ==> #[trigger]
                resolver.observed(visited[i],crate::sandbox_ancestor::Observation::Missing {
                    parent: visited[i+1], component: suffix@[i],
                }),
{
    crate::sandbox_ancestor::find(request,resolver)
}


fn require_exact_resolved_mask_pairs<T: Copy,R,E>(
    paths: &[T], resolve: impl Fn(T) -> Result<R,E>,
) -> (out: Result<Vec<(T,R)>,E>)
    requires forall|i: int| 0 <= i < paths@.len() ==> #[trigger] resolve.requires((paths@[i],)),
    ensures forall|pairs: Vec<(T,R)>| out == Ok(pairs) ==>
        pairs@.len() == paths@.len()
            && forall|i: int| 0 <= i < pairs@.len() ==> #[trigger] pairs@[i].0 == paths@[i]
                && resolve.ensures((paths@[i],),Ok(pairs@[i].1)),
{
    crate::mask_policy::resolve_pairs(paths,resolve)
}


fn require_native_bind_argument_order<A>(
    read_only: bool, fd: A, destination: A, encode: impl Fn(&'static str) -> A,
) -> (args: Vec<A>)
    requires encode.requires(("--ro-bind-fd",)), encode.requires(("--bind-fd",)),
    ensures args@.len() == 3 && args@[1] == fd && args@[2] == destination,
        read_only ==> encode.ensures(("--ro-bind-fd",),args@[0]),
        !read_only ==> encode.ensures(("--bind-fd",),args@[0]),
{
    crate::bwrap_flags::descriptor_args(read_only,fd,destination,encode)
}


fn require_native_command_boundary<A>(encode: impl Fn(&'static str) -> A) -> (out: Vec<A>)
    requires forall|s: &'static str| #[trigger] encode.requires((s,)),
    ensures out@.len() == 4 && encode.ensures(("--",),out@[3]),
{
    crate::bwrap_flags::native_process_suffix(encode)
}


}
