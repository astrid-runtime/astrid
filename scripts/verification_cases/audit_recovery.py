"""Proof mutations for audit append replay and index binding."""

from pathlib import Path

from .common import replace_once


def audit_append_replay():
    replay = Path("crates/astrid-audit/src/storage/replay.rs")
    consumer = Path("verification/hosted_audit_replay.rs")
    for label, old, new in [
        ("may substitute the write result", "ensures cas.ensures((self.namespace, self.key, self.expected, self.next), out)", "ensures true"),
        ("may skip conflict readback", "out.is_none() == swapped", "swapped ==> out.is_none()"),
        ("may substitute the conflict read result", "out matches Some(value) ==> read.ensures((self.namespace, self.key), value)", "true"),
        ("may confirm different bytes", "matched == (current matches", "matched <== (current matches"),
        ("may reject installed bytes", "matched == (current matches", "matched ==> (current matches"),
    ]:
        yield f"audit append replay {label}", replay, lambda s, a=old, b=new: replace_once(s, a, b), consumer

    for label, old, new in [
        ("writes another key", "cas(self.namespace, self.key, self.expected, self.next)", "cas(self.namespace, self.namespace, self.expected, self.next)"),
        ("checks the replacement as prior state", "cas(self.namespace, self.key, self.expected, self.next)", "cas(self.namespace, self.key, Some(self.next), self.next)"),
        ("reads another namespace", "Some(read(self.namespace, self.key))", "Some(read(self.key, self.key))"),
    ]:
        yield f"audit append replay {label}", replay, lambda s, a=old, b=new: replace_once(s, a, b), replay


def audit_index_binding():
    binding = Path("crates/astrid-audit/src/storage/binding.rs")
    consumer = Path("verification/hosted_audit_index.rs")
    exact = "out == if self.matches(at) { Ok(row) } else { Err(()) }"
    for label, weakened in [
        ("may substitute an admitted row", "out.is_ok() == self.matches(at)"),
        ("may bypass the entry identity", f"(({exact}) || (self is Entry && out == Ok(row)))"),
        ("may bypass the session identity", f"(({exact}) || (self is Session && out == Ok(row)))"),
    ]:
        yield (
            f"audit index {label}", binding,
            lambda text, replacement=weakened: replace_once(text, exact, replacement), consumer,
        )
