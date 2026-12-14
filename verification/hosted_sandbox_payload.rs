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

fn require_read_only_prefix<'a, G, S: crate::bwrap_flags::BindSink<'a, G>>(
    command: &mut S, grants: &'a [G], read_only_count: usize,
)
    ensures
        final(command).bindings().len() == old(command).bindings().len() + grants@.len(),
        forall|i: int| 0 <= i < grants@.len() ==> #[trigger]
            final(command).bindings()[old(command).bindings().len() + i]
            == (&grants@[i], i < read_only_count as int),
{
    crate::bwrap_flags::append_binds(command, grants, read_only_count);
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


}
