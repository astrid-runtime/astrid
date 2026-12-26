"""Implementation mutations for mount WAL checkpoint and replay binding."""

from pathlib import Path

from .common import replace_once


def defects():
    return [
        (
            "Canonical recovery reopens before WAL retirement",
            Path("verification/hosted_recovery_barrier.rs"),
            lambda text: replace_once(
                text,
                "    let retired=retire_live_fold(initial,arena,representations,roots,volume,rewind).ok()?.ok()?;\n"
                "    let reopened=reopen(retired);",
                "    let retired=initial;\n    let reopened=reopen(retired);",
            ),
        ),
        (
            "WAL resume admits a different committed sequence",
            Path("crates/astrid-storage/src/engine/durable/wal/commit_wire.rs"),
            lambda text: replace_once(
                text,
                "self.offset.checked_add(self.length)==Some(offset)\n"
                "            && sequence==Some(self.marker.counts.sequence)",
                "self.offset.checked_add(self.length)==Some(offset)",
            ),
        ),
        (
            "WAL collector relocates the admitted commit descriptor",
            Path("crates/astrid-storage/src/engine/durable/wal/transaction.rs"),
            lambda text: replace_once(
                text,
                "Ok(Step::Committed(batch,descriptor))",
                "Ok(Step::Committed(batch,commit.descriptor(0,0)))",
            ),
        ),
        (
            "WAL recovery descriptor loses the admitted begin offset",
            Path("crates/astrid-storage/src/engine/durable/wal/commit_wire.rs"),
            lambda text: replace_once(
                text,
                "WalCommitDescriptor::appended(self.begin,offset,length,self.checked.0)",
                "WalCommitDescriptor::appended(offset,offset,length,self.checked.0)",
            ),
        ),
        (
            "WAL commit recording drops an existing descriptor",
            Path("crates/astrid-storage/src/engine/durable/wal/group_publication.rs"),
            lambda text: replace_once(
                text,
                "    commits.push(descriptor);",
                "    commits.clear();\n    commits.push(descriptor);",
            ),
        ),
        (
            "WAL publication always counts one transaction",
            Path("verification/hosted_wal_writer_trace.rs"),
            lambda text: replace_once(text, "let mut pending=count;", "let mut pending=1u64;"),
        ),
        (
            "WAL batch checkpoint reopens before publishing buffered bytes",
            Path("verification/hosted_wal_checkpoint_readbacks.rs"),
            lambda text: replace_once(
                text,
                "    let (media,_)=sync_and_read_status(\n"
                "        sink,count,submitted,base,reopen,Ghost(|m:M| m.target()),Ghost(before),\n"
                "    ).ok()?;",
                "    let media=reopen(&sink);",
            ),
        ),
        (
            "WAL batch acknowledgement reuses the first scanned descriptor",
            Path("verification/hosted_wal_checkpoint_readbacks.rs"),
            lambda text: replace_once(
                text,
                "descriptors.push(rows[i].0);",
                "descriptors.push(rows[0].0);",
            ),
        ),
        (
            "WAL batch readback accepts overlapping transaction ranges",
            Path("verification/hosted_wal_checkpoint_readbacks.rs"),
            lambda text: replace_once(
                text,
                "descriptor.begin<last_end",
                "descriptor.begin<0",
            ),
        ),
        (
            "WAL readback ignores the prepared checkpoint journal",
            Path("verification/hosted_wal_checkpoint_readbacks.rs"),
            lambda text: replace_once(
                text,
                "body.as_slice()!=prepared.journal().as_slice()",
                "body.as_slice()!=body.as_slice()",
            ),
        ),
        (
            "WAL readback reuses the first transaction descriptor",
            Path("verification/hosted_wal_checkpoint_readbacks.rs"),
            lambda text: replace_once(
                text,
                "out.push(rows[i].group.descriptor);",
                "out.push(rows[0].group.descriptor);",
            ),
        ),
        (
            "WAL checkpoint release discards its publication descriptors",
            Path("verification/hosted_wal_prepared_batch.rs"),
            lambda text: replace_once(
                text,
                "crate::group_receipt::Publications::<(),W>::Wal(synced).into_entries()",
                "crate::group_receipt::Publications::<(),W>::Wal(Vec::new()).into_entries()",
            ),
        ),
    ]
