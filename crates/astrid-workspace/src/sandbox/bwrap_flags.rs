//! Finish the wrapper options after mounts, before the guest executable and argv.
use vstd::prelude::*;

verus! {

pub(super) fn finish<A,F:Fn(&'static str)->A>(args: &mut Vec<A>, network: bool, encode:F)
    requires forall|s:&'static str| #[trigger] encode.requires((s,)),
    ensures ({
        let before = old(args)@;
        let after = final(args)@;
        let i = before.len() as int;
        &&& after.take(i) == before
        &&& after.len() == i + (if network { 4int } else { 3int })
        &&& encode.ensures(("--unshare-all",),after[i])
        &&& network ==> encode.ensures(("--share-net",),after[i+1])
        &&& encode.ensures(("--die-with-parent",),after[after.len()-2])
        &&& encode.ensures(("--",),after.last())
    }),
{
    args.push(encode("--unshare-all"));
    if network { args.push(encode("--share-net")); }
    args.push(encode("--die-with-parent"));
    args.push(encode("--"));
}

/// Build the same final option suffix for the direct native process wrapper.
pub(super) fn native_process_suffix<A,F:Fn(&'static str)->A>(encode: F) -> (out: Vec<A>)
    requires forall|s:&'static str| #[trigger] encode.requires((s,)),
    ensures out@.len() == 4,
        encode.ensures(("--unshare-all",),out@[0]),
        encode.ensures(("--share-net",),out@[1]),
        encode.ensures(("--die-with-parent",),out@[2]),
        encode.ensures(("--",),out@[3]),
{
    let mut args = Vec::new();
    finish(&mut args,true,encode);
    args
}

/// Encode a descriptor bind as three separate arguments in parser order.
pub(super) fn descriptor_args<A, F: Fn(&'static str) -> A>(
    read_only: bool, fd: A, target: A, encode: F,
) -> (args: Vec<A>)
    requires encode.requires(("--ro-bind-fd",)), encode.requires(("--bind-fd",)),
    ensures args@.len() == 3,
        args@[1] == fd,
        args@[2] == target,
        encode.ensures((if read_only { "--ro-bind-fd" } else { "--bind-fd" },),args@[0]),
{
    let option = if read_only { "--ro-bind-fd" } else { "--bind-fd" };
    vec![encode(option), fd, target]
}

pub(super) enum LaunchOption<A> {
    ReadOnlyFile { fd: A, target: A },
    ReadOnlyData { mode: A, fd: A, target: A },
    Report { fd: A },
}

pub(super) fn launch_option_args<A, F: Fn(&'static str) -> A>(
    option: LaunchOption<A>,
    encode: F,
) -> (args: Vec<A>)
    requires forall|s: &'static str| #[trigger] encode.requires((s,)),
    ensures match option {
        LaunchOption::ReadOnlyFile { fd, target } => args@.len() == 3
            && encode.ensures(("--ro-bind-fd",), args@[0]) && args@[1] == fd && args@[2] == target,
        LaunchOption::ReadOnlyData { mode, fd, target } => args@.len() == 5
            && encode.ensures(("--perms",), args@[0]) && args@[1] == mode
            && encode.ensures(("--ro-bind-data",), args@[2]) && args@[3] == fd && args@[4] == target,
        LaunchOption::Report { fd } => args@.len() == 2
            && encode.ensures(("--info-fd",), args@[0]) && args@[1] == fd,
    },
{
    match option {
        LaunchOption::ReadOnlyFile { fd, target } => descriptor_args(true, fd, target, encode),
        LaunchOption::ReadOnlyData { mode, fd, target } => vec![
            encode("--perms"), mode, encode("--ro-bind-data"), fd, target,
        ],
        LaunchOption::Report { fd } => vec![encode("--info-fd"), fd],
    }
}

pub(super) fn insert_before_end<A, F: Fn(&A) -> bool>(
    args: &mut Vec<A>,
    options: Vec<A>,
    is_end: F,
) -> (inserted: bool)
    requires old(args)@.len() > 0 ==> is_end.requires((&old(args)@.last(),)),
    ensures ({
        let before = old(args)@;
        let after = final(args)@;
        if before.len() == 0 {
            !inserted && after == before
        } else {
            is_end.ensures((&before.last(),), inserted)
                && if inserted {
                    after == before.drop_last() + options@ + seq![before.last()]
                } else {
                    after == before
                }
        }
    }),
{
    let Some(end) = args.pop() else {
        return false;
    };
    if !is_end(&end) {
        args.push(end);
        return false;
    }
    let mut selected = options;
    args.append(&mut selected);
    args.push(end);
    true
}

}

verus! {

#[derive(Clone, Copy)]
pub(super) struct GrantRequest<P> {
    pub(super) path: P,
    pub(super) read_only: bool,
}

pub(super) open spec fn requests<P>(paths: Seq<P>, read_only: bool) -> Seq<GrantRequest<P>> {
    Seq::new(paths.len(), |i: int| GrantRequest { path: paths[i], read_only })
}

fn tag<P: Copy>(out: &mut Vec<GrantRequest<P>>, paths: &[P], read_only: bool)
    ensures final(out)@ == old(out)@ + requests(paths@,read_only),
{
    let mut i = 0;
    while i < paths.len()
        invariant
            i <= paths.len(),
            out@ == old(out)@ + requests(paths@,read_only).take(i as int),
        decreases paths.len() - i,
    {
        let request = GrantRequest { path: paths[i], read_only };
        out.push(request);
        assert(requests(paths@,read_only)[i as int] == request);
        assert(requests(paths@,read_only).take(i as int + 1) =~=
            requests(paths@,read_only).take(i as int).push(request));
        i = i.wrapping_add(1);
    }
    assert(requests(paths@,read_only).take(i as int) =~= requests(paths@,read_only));
}

pub(super) fn grant_requests<P: Copy>(read: &[P], write: &[P]) -> (out: Vec<GrantRequest<P>>)
    ensures out@ == requests(read@,true) + requests(write@,false),
{
    let mut out = Vec::new();
    tag(&mut out, read, true);
    tag(&mut out, write, false);
    out
}

pub(super) trait BindSink<'a, P, G> {
    spec fn bindings(&self) -> Seq<&'a (GrantRequest<P>,G)>;

    fn bind(&mut self, grant: &'a (GrantRequest<P>,G))
        ensures final(self).bindings() == old(self).bindings().push(grant);
}

/// Emit the exact acquired grant rows, including their original access tags.
pub(super) fn append_binds<'a, P, G, S: BindSink<'a, P, G>>(
    sink: &mut S, grants: &'a [(GrantRequest<P>,G)],
)
    ensures final(sink).bindings() == old(sink).bindings() + Seq::new(
        grants@.len(), |i: int| &grants@[i],
    ),
{
    let ghost entries = Seq::new(
        grants@.len(), |i: int| &grants@[i],
    );
    let mut i = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            entries == Seq::new(grants@.len(), |j: int| &grants@[j]),
            sink.bindings() == old(sink).bindings() + entries.take(i as int),
        decreases grants.len() - i,
    {
        sink.bind(&grants[i]);
        assert(entries[i as int] == &grants@[i as int]);
        assert(entries.take(i as int + 1) =~= entries.take(i as int).push(entries[i as int]));
        i = i.wrapping_add(1);
    }
    assert(entries.take(i as int) =~= entries);
}

}
