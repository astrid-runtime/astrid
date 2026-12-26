//! Independent consumer for an overlapping request and host environment key.
use crate::process_command::{self, Builder, Step};
use vstd::prelude::*;

verus! {

fn shared_directory_requires_projection<T, R: Copy, P, E>(
    path: T, workspace: R, denied: E,
    default: impl FnOnce(R) -> P,
    relative: impl FnOnce(R, T) -> Result<P, E>,
    home: impl FnOnce(T) -> Result<P, E>,
    fleet: impl FnOnce(R, T) -> Result<P, E>,
) -> (out: Result<(P, Option<R>), E>)
    ensures out == Err(denied),
{
    process_command::select_directory(
        process_command::DirectoryRequest::Shared(path),
        process_command::DirectoryRoots { workspace, shared: None }, denied,
        default, relative, home, fleet,
    )
}

fn shared_directory_carries_exact_grant<T, R: Copy, P, E>(
    path: T, workspace: R, root: R, denied: E,
    default: impl FnOnce(R) -> P,
    relative: impl FnOnce(R, T) -> Result<P, E>,
    home: impl FnOnce(T) -> Result<P, E>,
    fleet: impl FnOnce(R, T) -> Result<P, E>,
) -> (out: Result<(P, Option<R>), E>)
    requires fleet.requires((root,path)),
    ensures forall|p: P, grant: Option<R>| out == Ok((p,grant))
        ==> grant == Some(root) && fleet.ensures((root,path),Ok(p)),
{
    process_command::select_directory(
        process_command::DirectoryRequest::Shared(path),
        process_command::DirectoryRoots { workspace, shared: Some(root) }, denied,
        default, relative, home, fleet,
    )
}

fn require_contained_directory<Root, Request, P, E>(
    root: Root, request: Request, errors: (E, E),
    relative: impl FnOnce(Request) -> bool,
    resolve_root: impl FnOnce(Root) -> P,
    resolve_child: impl FnOnce(&P, Request) -> Option<P>,
    contains: impl FnOnce(&P, &P) -> bool,
) -> (out: Result<P, E>)
    where Request: Copy,
    requires
        relative.requires((request,)),
        resolve_root.requires((root,)),
        forall|p: P| #[trigger] resolve_root.ensures((root,),p)
            ==> resolve_child.requires((&p,request)),
        forall|p: P, child: P| #[trigger] resolve_root.ensures((root,),p)
            && #[trigger] resolve_child.ensures((&p,request),Some(child))
            ==> contains.requires((&p,&child)),
    ensures forall|child: P| out == Ok(child) ==> relative.ensures((request,),true)
        && exists|p: P| #[trigger] resolve_root.ensures((root,),p)
        && #[trigger] resolve_child.ensures((&p,request),Some(child))
        && contains.ensures((&p,&child),true),
{
    process_command::contained_directory(
        root, request, errors, relative, resolve_root, resolve_child, contains,
    )
}

fn overlapping_setting<'a, D, B: Builder<'a, D>>(
    program: &'a str, args: &'a [String], cwd: D,
    request: &'a [(String, String)], host: &'a [(String, String)],
) -> (cmd: B)
    requires request.len() == 1, host.len() == 1, request@[0].0@ == host@[0].0@,
    ensures
        cmd.steps().len() == 6,
        cmd.steps()[0] == Step::Program(program),
        cmd.steps()[1] == Step::Arguments(args),
        cmd.steps()[2] == Step::Directory(cwd),
        cmd.steps()[3] == Step::Clear,
        cmd.steps()[4] == Step::Set(request@[0].0@, request@[0].1@),
        cmd.steps()[5] == Step::Set(request@[0].0@, host@[0].1@),
{
    process_command::build(program, args, cwd, request, host)
}

fn require_exact_sandbox_command<'a, D, B, Paths, Output, Wrap>(
    program: &'a str, args: &'a [String], cwd: D, environment: &'a [(String, String)],
    injections: &'a [(String, String)], paths: Paths, wrap: Wrap,
) -> (out: Output)
    where B: crate::process_command::Builder<'a, D>, Wrap: FnOnce(&B, Paths) -> Output,
    requires forall|builder: B| #[trigger] builder.steps()
        == crate::process_command::command_steps(program, args, cwd, environment, injections)
        ==> wrap.requires((&builder, paths)),
    ensures exists|builder: B| #[trigger] builder.steps()
        == crate::process_command::command_steps(program, args, cwd, environment, injections)
        && #[trigger] wrap.ensures((&builder, paths), out),
{
    crate::process_command::build_and_wrap(program, args, cwd, environment, injections, paths, wrap)
}


}
