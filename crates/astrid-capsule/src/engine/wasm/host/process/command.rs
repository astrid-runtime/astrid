//! Construct the command passed to the hosted sandbox wrapper.
use vstd::prelude::*;

verus! {

pub(super) enum DirectoryRequest<T> {
    Default,
    Workspace(T),
    Home(T),
    Shared(T),
}

pub(super) struct DirectoryRoots<R> {
    pub(super) workspace: R,
    pub(super) shared: Option<R>,
}

/// Select the resolver using the classified request and return the shared
/// grant root only when the exact shared resolution succeeds.
pub(super) fn select_directory<T, R, P, E>(
    request: DirectoryRequest<T>, roots: DirectoryRoots<R>, denied: E,
    default: impl FnOnce(R) -> P,
    relative: impl FnOnce(R, T) -> Result<P, E>,
    home: impl FnOnce(T) -> Result<P, E>,
    fleet: impl FnOnce(R, T) -> Result<P, E>,
) -> (out: Result<(P, Option<R>), E>)
    where R: Copy,
    requires match request {
        DirectoryRequest::Default => default.requires((roots.workspace,)),
        DirectoryRequest::Workspace(path) => relative.requires((roots.workspace,path)),
        DirectoryRequest::Home(path) => home.requires((path,)),
        DirectoryRequest::Shared(path) => match roots.shared {
            Some(root) => fleet.requires((root,path)),
            None => true,
        },
    },
    ensures match request {
        DirectoryRequest::Default => exists|p: P| #[trigger] default.ensures((roots.workspace,),p)
            && out == Ok((p,None)),
        DirectoryRequest::Workspace(path) => exists|r: Result<P,E>|
            #[trigger] relative.ensures((roots.workspace,path),r) && match r {
                Ok(p) => out == Ok((p,None)),
                Err(e) => out == Err(e),
            },
        DirectoryRequest::Home(path) => exists|r: Result<P,E>|
            #[trigger] home.ensures((path,),r) && match r {
                Ok(p) => out == Ok((p,None)),
                Err(e) => out == Err(e),
            },
        DirectoryRequest::Shared(path) => match roots.shared {
            None => out == Err(denied),
            Some(root) => exists|r: Result<P,E>| #[trigger] fleet.ensures((root,path),r)
                && match r {
                    Ok(p) => out == Ok((p,Some(root))),
                    Err(e) => out == Err(e),
                },
        },
    },
{
    match request {
        DirectoryRequest::Default => Ok((default(roots.workspace),None)),
        DirectoryRequest::Workspace(path) => match relative(roots.workspace,path) {
            Ok(p) => Ok((p,None)),
            Err(e) => Err(e),
        },
        DirectoryRequest::Home(path) => match home(path) {
            Ok(p) => Ok((p,None)),
            Err(e) => Err(e),
        },
        DirectoryRequest::Shared(path) => match roots.shared {
            None => Err(denied),
            Some(root) => match fleet(root,path) {
                Ok(p) => Ok((p,Some(root))),
                Err(e) => Err(e),
            },
        },
    }
}

/// Resolve against the selected root and require containment of the exact native candidate.
pub(super) fn contained_directory<Root, Request, P, E>(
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
    ensures
        forall|child: P| out == Ok(child) ==> relative.ensures((request,),true)
            && exists|p: P| #[trigger] resolve_root.ensures((root,),p)
            && #[trigger] resolve_child.ensures((&p,request),Some(child))
            && contains.ensures((&p,&child),true),
        forall|e: E| out == Err(e) ==> e == errors.0 || e == errors.1,
{
    let (boundary, invalid) = errors;
    if !relative(request) {
        return Err(boundary);
    }
    assert(relative.ensures((request,), true));
    let resolved_root = resolve_root(root);
    assert(resolve_root.ensures((root,), resolved_root));
    let candidate = resolve_child(&resolved_root, request);
    assert(resolve_child.ensures((&resolved_root, request), candidate));
    let Some(child) = candidate else {
        return Err(invalid);
    };
    assert(resolve_child.ensures((&resolved_root, request), Some(child)));
    let inside = contains(&resolved_root, &child);
    if !inside {
        return Err(boundary);
    }
    assert(contains.ensures((&resolved_root, &child),true));
    assert(exists|p: P| #[trigger] resolve_root.ensures((root,),p)
        && #[trigger] resolve_child.ensures((&p,request),Some(child))
        && contains.ensures((&p,&child),true));
    Ok(child)
}

/// Proof-only history of calls to the native command builder.
#[allow(dead_code)]
pub(super) ghost enum Step<'a, D> {
    Program(&'a str),
    Arguments(&'a [String]),
    Directory(D),
    Clear,
    Set(Seq<char>, Seq<char>),
}

pub(super) trait Builder<'a, D>: Sized {
    spec fn steps(&self) -> Seq<Step<'a, D>>;

    fn new(program: &'a str) -> (builder: Self)
        ensures builder.steps() == seq![Step::Program(program)];

    fn arguments(&mut self, args: &'a [String])
        ensures final(self).steps() == old(self).steps().push(Step::Arguments(args));

    fn directory(&mut self, cwd: D)
        ensures final(self).steps() == old(self).steps().push(Step::Directory(cwd));

    fn clear_environment(&mut self)
        ensures final(self).steps() == old(self).steps().push(Step::Clear);

    fn set(&mut self, key: &str, value: &str)
        ensures final(self).steps() == old(self).steps().push(Step::Set(key@, value@));
}

pub(super) open spec fn assignments<'a, D>(env: &'a [(String, String)]) -> Seq<Step<'a, D>> {
    Seq::new(env@.len(), |i: int| Step::Set(env@[i].0@, env@[i].1@))
}

fn apply_environment<'a, D, B: Builder<'a, D>>(builder: &mut B, env: &'a [(String, String)])
    ensures final(builder).steps() == old(builder).steps() + assignments(env),
{
    let mut i = 0;
    while i < env.len()
        invariant
            i <= env.len(),
            builder.steps() == old(builder).steps() + assignments(env).take(i as int),
        decreases env.len() - i,
    {
        let pair = &env[i];
        builder.set(pair.0.as_str(), pair.1.as_str());
        assert(assignments::<D>(env).take(i as int + 1) =~=
            assignments::<D>(env).take(i as int).push(Step::Set(pair.0@, pair.1@)));
        i += 1;
    }
    assert(assignments::<D>(env).take(i as int) =~= assignments::<D>(env));
}

pub(super) open spec fn command_steps<'a, D>(
    program: &'a str, args: &'a [String], cwd: D,
    environment: &'a [(String, String)], injections: &'a [(String, String)],
) -> Seq<Step<'a, D>> {
    seq![Step::Program(program), Step::Arguments(args), Step::Directory(cwd), Step::Clear]
        + assignments(environment) + assignments(injections)
}

/// Wrap the exact prepared command with the selected sandbox inputs.
pub(super) fn build_and_wrap<'a, D, B, Paths, Output, Wrap>(
    program: &'a str, args: &'a [String], cwd: D, environment: &'a [(String, String)],
    injections: &'a [(String, String)], paths: Paths, wrap: Wrap,
) -> (out: Output)
    where B: Builder<'a, D>, Wrap: FnOnce(&B, Paths) -> Output,
    requires forall|builder: B| #[trigger] builder.steps()
        == command_steps(program, args, cwd, environment, injections)
        ==> wrap.requires((&builder, paths)),
    ensures exists|builder: B| #[trigger] builder.steps()
        == command_steps(program, args, cwd, environment, injections)
        && #[trigger] wrap.ensures((&builder, paths), out),
{
    let builder: B = build(program, args, cwd, environment, injections);
    assert(builder.steps() == command_steps(program, args, cwd, environment, injections));
    let out = wrap(&builder, paths);
    assert(wrap.ensures((&builder, paths), out));
    out
}

pub(super) fn build<'a, D, B: Builder<'a, D>>(
    program: &'a str, args: &'a [String], cwd: D,
    environment: &'a [(String, String)], injections: &'a [(String, String)],
) -> (builder: B)
    ensures builder.steps() == seq![Step::Program(program), Step::Arguments(args),
        Step::Directory(cwd), Step::Clear] + assignments(environment) + assignments(injections),
{
    let mut builder = B::new(program);
    builder.arguments(args);
    builder.directory(cwd);
    builder.clear_environment();
    apply_environment(&mut builder, environment);
    apply_environment(&mut builder, injections);
    builder
}

}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::process::Command;

    #[test]
    fn process_builder_preserves_program_arguments_and_directory() {
        let cwd = tempfile::tempdir().unwrap();
        let args = ["", "two words", "--", "λ"].map(str::to_owned);
        let cmd: Command = super::build("bin/program name", &args, cwd.path(), &[], &[]);
        assert_eq!(cmd.get_program(), OsStr::new("bin/program name"));
        assert!(cmd.get_args().eq(args.iter().map(OsStr::new)));
        assert_eq!(cmd.get_current_dir(), Some(cwd.path()));
    }

    #[cfg(unix)]
    #[test]
    fn process_builder_clears_inheritance_and_applies_host_injections_last() {
        let cwd = tempfile::tempdir().unwrap();
        let environment = [
            ("REQUEST".to_owned(), "guest value".to_owned()),
            ("DUP".to_owned(), "first".to_owned()),
            ("DUP".to_owned(), "second".to_owned()),
        ];
        let injections = [("REQUEST".to_owned(), "host value".to_owned())];
        let mut cmd: Command =
            super::build("/usr/bin/env", &[], cwd.path(), &environment, &injections);
        let output = cmd.output().unwrap();
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        let mut lines: Vec<_> = stdout.lines().collect();
        lines.sort_unstable();
        assert_eq!(lines, ["DUP=second", "REQUEST=host value"]);
    }
}
