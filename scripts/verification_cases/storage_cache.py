"""Resident cache proof mutations."""

from pathlib import Path

from .common import replace_once


def resident_cache_consumers():
    path = Path("crates/astrid-storage/src/engine/durable_cache/resident.rs")
    for label, clause, weaker in [
        ("installed record", "final(objects)@ == old(objects)@.insert(id,\n        CachedObject {record,weight,last_access:tick,principals:members})", "final(objects)@.contains_key(id)"),
        ("hit completeness", "out == if old(objects)@.contains_key(id)", "out.is_some() ==> out == if old(objects)@.contains_key(id)"),
        ("hit record", "Some(old(objects)@[id].record)\n        } else", "out\n        } else"),
        ("physical preservation", "==> final(objects)@[k].record == old(objects)@[k].record", "==> true"),
        ("access clock", "out.is_some() ==> *final(clock) == next(*old(clock))", "true"),
        ("principal charge", "&&& after.charged_bytes == before.charged_bytes", "&&& true"),
        ("projection custody", "&&& after.entries@ == before.entries@.insert(id,PrincipalEntry {last_access:t,..old})", "&&& true"),
        ("physical recency", "out.is_some() ==> final(objects)@[id].last_access == *final(clock)", "true"),
        ("global eviction index", "out.is_some() ==> final(global_lru)@ == old(global_lru)@.remove((old(objects)@[id].last_access,id)).insert((*final(clock),id))", "true"),
        ("owner eviction index", "&&& after.lru@ == before.lru@.remove((old.last_access,id)).insert((t,id))", "&&& true"),
        ("unrelated partitions", "if *peer != *owner { final(partitions)@[peer] == old(partitions)@[peer] }", "if *peer != *owner { true }"),
    ]:
        yield (
            f"resident cache loses {label}", path,
            lambda text, clause=clause, weaker=weaker: replace_once(text, clause, weaker),
            Path("verification/hosted_batch_slots.rs"),
        )
