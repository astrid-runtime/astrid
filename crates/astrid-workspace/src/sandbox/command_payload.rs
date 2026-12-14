//! Copy the prepared child payload after the platform sandbox arguments.
use vstd::prelude::*;

verus! {

pub(super) struct Payload<'a, A: ?Sized, D: ?Sized> {
    pub(super) program: &'a A,
    pub(super) args: &'a [&'a A],
    pub(super) environment: &'a [(&'a A, Option<&'a A>)],
    pub(super) directory: Option<&'a D>,
}

pub(super) trait CommandSink<'a, A: ?Sized, D: ?Sized> {
    spec fn argv(&self) -> Seq<&'a A>;
    spec fn environment(&self) -> Seq<(&'a A, Option<&'a A>)>;
    spec fn directory(&self) -> Option<&'a D>;

    fn append(&mut self, argument: &'a A)
        ensures final(self).argv() == old(self).argv().push(argument),
            final(self).environment() == old(self).environment(),
            final(self).directory() == old(self).directory();

    fn override_variable(&mut self, key: &'a A, value: Option<&'a A>)
        ensures final(self).argv() == old(self).argv(),
            final(self).environment() == old(self).environment().push((key,value)),
            final(self).directory() == old(self).directory();

    fn change_directory(&mut self, directory: &'a D)
        ensures final(self).argv() == old(self).argv(),
            final(self).environment() == old(self).environment(),
            final(self).directory() == Some(directory);
}

pub(super) fn append_payload<'a, A: ?Sized, D: ?Sized, S: CommandSink<'a, A, D>>(
    sink: &mut S, payload: &Payload<'a, A, D>,
)
    ensures
        final(sink).argv() == old(sink).argv().push(payload.program) + payload.args@,
        final(sink).environment() == old(sink).environment() + payload.environment@,
        final(sink).directory() == if payload.directory.is_some() {
            payload.directory
        } else {
            old(sink).directory()
        },
{
    sink.append(payload.program);
    let mut i = 0;
    while i < payload.args.len()
        invariant
            i <= payload.args.len(),
            sink.argv() == old(sink).argv().push(payload.program) + payload.args@.take(i as int),
            sink.environment() == old(sink).environment(),
            sink.directory() == old(sink).directory(),
        decreases payload.args.len() - i,
    {
        sink.append(payload.args[i]);
        assert(payload.args@.take(i as int + 1) =~=
            payload.args@.take(i as int).push(payload.args@[i as int]));
        i = i.wrapping_add(1);
    }
    assert(payload.args@.take(i as int) =~= payload.args@);

    let mut i = 0;
    while i < payload.environment.len()
        invariant
            i <= payload.environment.len(),
            sink.argv() == old(sink).argv().push(payload.program) + payload.args@,
            sink.environment() == old(sink).environment() + payload.environment@.take(i as int),
            sink.directory() == old(sink).directory(),
        decreases payload.environment.len() - i,
    {
        let (key,value) = payload.environment[i];
        sink.override_variable(key,value);
        assert(payload.environment@.take(i as int + 1) =~=
            payload.environment@.take(i as int).push(payload.environment@[i as int]));
        i = i.wrapping_add(1);
    }
    assert(payload.environment@.take(i as int) =~= payload.environment@);
    if let Some(directory) = payload.directory {
        sink.change_directory(directory);
    }
}

}
