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
        LaunchOption::ReadOnlyFile { fd, target } => vec![encode("--ro-bind-fd"), fd, target],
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

pub(super) trait BindSink<'a, Grant> {
    spec fn bindings(&self) -> Seq<(&'a Grant, bool)>;

    fn bind(&mut self, grant: &'a Grant, read_only: bool)
        ensures final(self).bindings() == old(self).bindings().push((grant,read_only));
}

/// The leading read-only grants and subsequent writable grants are emitted
/// from the exact opened resource rows, in their original order.
pub(super) fn append_binds<'a, Grant, S: BindSink<'a, Grant>>(
    sink: &mut S, grants: &'a [Grant], read_only_count: usize,
)
    ensures final(sink).bindings() == old(sink).bindings() + Seq::new(
        grants@.len(), |i: int| (&grants@[i], i < read_only_count as int),
    ),
{
    let ghost entries = Seq::new(
        grants@.len(), |i: int| (&grants@[i], i < read_only_count as int),
    );
    let mut i = 0;
    while i < grants.len()
        invariant
            i <= grants.len(),
            entries == Seq::new(grants@.len(), |j: int| (&grants@[j], j < read_only_count as int)),
            sink.bindings() == old(sink).bindings() + entries.take(i as int),
        decreases grants.len() - i,
    {
        sink.bind(&grants[i], i < read_only_count);
        assert(entries[i as int] == (&grants@[i as int], i < read_only_count));
        assert(entries.take(i as int + 1) =~= entries.take(i as int).push(entries[i as int]));
        i = i.wrapping_add(1);
    }
    assert(entries.take(i as int) =~= entries);
}

}
