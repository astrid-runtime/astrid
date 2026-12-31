"""Proof defects for hosted stream dispatch and subscriptions."""

from pathlib import Path

from .common import replace_once


def defects():
    splice = Path("crates/astrid-capsule/src/engine/wasm/host/io/splice.rs")
    splice_trace = Path("verification/hosted_io_splice.rs")
    yield (
        "poll caller publication treats denied device admission as absent",
        Path("crates/astrid-capsule/src/engine/wasm/host/io/dispatch.rs"),
        lambda s: replace_once(s, "            Err(())=>PollDevice::Denied,\n        };", "            Err(())=>PollDevice::Absent,\n        };"),
    )
    yield (
        "poll stamp drops its live device without a retirement signal",
        Path("crates/astrid-capsule/src/engine/wasm/host/io/dispatch.rs"),
        lambda s: replace_once(s, "if signalled(session) { *self=Self::Retired; }", "*self=Self::Retired;"),
    )
    yield (
        "private watcher is published as a borrowed parent",
        Path("crates/astrid-capsule/src/engine/wasm/host/io/dispatch.rs"),
        lambda s: replace_once(s, "{\n    create(table,parent,true)\n}", "{\n    create(table,parent,false)\n}"),
    )
    yield (
        "TCP watcher starts a fresh accept despite a pending connection",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/reservation.rs"),
        lambda s: replace_once(s, "else if reserved {ReadinessStart::Reserved}", "else if false {ReadinessStart::Reserved}"),
    )
    yield (
        "TCP readiness subscription may resolve a different listener",
        Path("crates/astrid-capsule/src/engine/wasm/host/net/reservation.rs"),
        lambda s: replace_once(s, "let listener=lookup(&table,requested)?;", "let listener=lookup(&table,0)?;"),
    )
    yield (
        "poll caller admission ignores the runtime generation",
        Path("crates/astrid-capsule/src/engine/wasm/host/io/dispatch.rs"),
        lambda s: replace_once(s, "same(observed,expected) && observed_generation==expected_generation", "same(observed,expected)"),
    )
    yield (
        "poll accepts a request before validating its final handle",
        Path("crates/astrid-capsule/src/engine/wasm/host/io/dispatch.rs"),
        lambda s: replace_once(s, "        let observed=lookup(table,handle);", "        if i + 1 == requested.len() { return Ok(()); }\n        let observed=lookup(table,handle);"),
    )
    yield (
        "poll may disclose an index equal to its request length",
        Path("crates/astrid-capsule/src/engine/wasm/host/io/dispatch.rs"),
        lambda s: replace_once(s, "if index>=count {return None;}", "if index>count {return None;}"),
    )
    yield (
        "stream dispatch bypasses typed lookup",
        Path("crates/astrid-capsule/src/engine/wasm/host/io/dispatch.rs"),
        lambda s: replace_once(s, "    lookup(table,&stream)?;\n", ""),
    )

    yield (
        "stream subscription takes ownership of its parent",
        Path("crates/astrid-capsule/src/engine/wasm/host/io/dispatch.rs"),
        lambda s: replace_once(s, "    create(table,parent,false)\n", "    create(table,parent,true)\n"),
    )
    yield (
        "retired pollable may disclose immediate readiness",
        Path("crates/astrid-capsule/src/engine/wasm/host/io/dispatch.rs"),
        lambda s: replace_once(s, "    ensures ready == (!retired && observed == Ok(true)),",
                               "    ensures true,"),
        Path("verification/hosted_io_splice.rs"),
    )

    yield (
        "retired poll may disclose successful readiness",
        Path("crates/astrid-capsule/src/engine/wasm/host/io/dispatch.rs"),
        lambda s: replace_once(s, "        Some(Ok(_)) if retired => Err(retire()),\n", ""),
    )

    for name, original, changed in [
        ("chunk loses effective limit", "limit as int == if", "limit as int <= if"),
        ("chunk forgets measured size", "=> measure.ensures((&bytes,), n) && 0", "=> 0"),
        ("chunk loses submitted bytes", "&& write.ensures((bytes,), r)", "&& true"),
        ("chunk loses size refusal", "&& n > limit,", "&& true,"),
        ("loses source or destination", "operation.args() == self && check.ensures", "operation.args().mode == self.mode && check.ensures"),
        ("loses retained admission", "check.ensures((self,), Ok(operation.authority()))", "true"),
        ("loses the refusal", "Err(error) => check.ensures((self,), Err(error))", "Err(error) => true"),
        ("loses selected transfer", "out matches Some(value) && sink.ensures((&self.authority(), table, r), value)", "out.is_some()"),
        ("allows a mode substitution", "} else { out.is_none() }", "} else { true }"),
    ]:
        yield (
            f"I/O splice {name}", splice,
            lambda s, a=original, b=changed: replace_once(s, a, b), splice_trace,
        )
    binding = Path("crates/astrid-storage/src/principal_directory/binding.rs")
    for name, original, changed in [
        ("loses allowed operands", "out matches Ok(value) && operation.ensures((input,),value)", "out.is_ok()"),
        ("loses refused operands", "\n    } else { out == Err(input) },", "\n    } else { out.is_err() },"),
    ]:
        yield (
            f"I/O splice {name}", binding,
            lambda s, a=original, b=changed: replace_once(s, a, b), splice_trace,
        )
    for name, original, changed in [
        ("dispatches after cancellation or retirement", "forward,reverse,cancelled,retired,t,r,()", "forward,reverse,false,false,t,r,()"),
        ("uses the observed UID as its own authority", "stream_access(guard.0,guard.1,forward", "stream_access(guard.0,forward.unwrap_or(guard.1),forward"),
        ("sends source in place of destination", "{ (table,target.destination,target.source,target.length) }", "{ (table,target.source,target.source,target.length) }"),
    ]:
        yield (
            f"rebound splice {name}", splice_trace,
            lambda s, a=original, b=changed: replace_once(s, a, b), splice_trace,
        )
    dispatch = Path("crates/astrid-capsule/src/engine/wasm/host/io/dispatch.rs")
    for name, original, changed in [
        ("loses refusal on cancellation", "if cancelled || retired { out.is_none() }", "if cancelled || retired { !cancelled ==> out.is_none() }"),
        ("loses refusal on retirement", "if cancelled || retired { out.is_none() }", "if cancelled || retired { !retired ==> out.is_none() }"),
        ("loses the selected operation or operands", "out matches Some(r) && input.2.ensures((table,input.0,input.1),r)", "out.is_some()"),
    ]:
        yield (
            f"immediate stream access {name}", dispatch,
            lambda s, a=original, b=changed: replace_once(s, a, b), splice_trace,
        )
    for name, original, changed in [
        ("loses the observed result", "ensures out == if cancelled || retired { None } else { Some(observed) }", "ensures out.is_some() == (!cancelled && !retired)"),
        ("loses the refusal", "ensures out == if cancelled || retired { None } else { Some(observed) }", "ensures !cancelled && !retired ==> out == Some(observed)"),
    ]:
        yield (
            f"blocking stream completion {name}", dispatch,
            lambda s, a=original, b=changed: replace_once(s, a, b), splice_trace,
        )
