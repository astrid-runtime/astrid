//! Compose native mount-table count admission with bounded restart observation.
use crate::restart_snapshot;
use vstd::prelude::*;

verus! {

fn require_mount_field(bytes: &[i8]) -> (end: Option<usize>)
    ensures match end {
        Some(i) => i < bytes.len() && bytes@[i as int] == 0
            && forall|j: int| 0 <= j < i ==> #[trigger] bytes@[j] != 0,
        None => forall|i: int| 0 <= i < bytes.len() ==> #[trigger] bytes@[i] != 0,
    },
{
    restart_snapshot::field_end(bytes)
}

fn require_exact_fskit_row(
    path: &[u8], source: &[u8], filesystem: &[u8],
) -> (out: Option<bool>)
    ensures out.is_some() <==> path@.len() > 0 && path@[0] == b'/',
        out == Some(true) ==> filesystem@ == seq![97u8,115u8,116u8,114u8,105u8,100u8,102u8,115u8]
            && source@.len() > 0 && source@[0] == b'/',
{
    restart_snapshot::classify_row(path, source, filesystem)
}

fn require_native_fuse_root(root: &[u8], filesystem: &[u8]) -> (out: bool)
    ensures out ==> root@ == seq![47u8],
        out ==> filesystem@ == seq![102u8,117u8,115u8,101u8]
            || filesystem@ == seq![102u8,117u8,115u8,101u8,46u8,97u8,115u8,116u8,114u8,105u8,100u8],
{
    restart_snapshot::linux_fuse_root(root, filesystem)
}

fn require_decoded_mount_path(encoded: &[u8]) -> (out: Option<Vec<u8>>)
    ensures match out {
        Some(path) => encoded@.len() > 0 && encoded@[0] == b'/'
            && crate::restart_mount_path::decode(encoded@) == Some(path@),
        None => encoded@.len() == 0 || encoded@[0] != b'/'
            || crate::restart_mount_path::decode(encoded@).is_none(),
    },
{
    crate::restart_mount_path::decode_path(encoded)
}

fn require_exact_mount_number(bytes: &[u8]) -> (out: Option<u64>)
    ensures match out {
        Some(value) => value > 0 && crate::restart_mount_number::decimal(bytes@) == Some(value as nat),
        None => match crate::restart_mount_number::decimal(bytes@) {
            Some(value) => value == 0 || value > u64::MAX,
            None => true,
        },
    },
{
    crate::restart_mount_number::parse_mount_number(bytes)
}

fn read_first_complete(
    counts: &[(usize, usize); 4],
) -> (out: Result<Option<u8>, u8>)
    ensures match out {
        Ok(None) => forall|i: int| 0 <= i < 4 ==>
            ((#[trigger] counts@[i]).0 == 0 || counts@[i].0 >= counts@[i].1),
        Ok(Some(i)) => i < 4 && 0 < counts@[i as int].0 && counts@[i as int].0 < counts@[i as int].1
            && forall|j: int| 0 <= j < i ==>
                ((#[trigger] counts@[j]).0 == 0 || counts@[j].0 >= counts@[j].1),
        Err(_) => false,
    },
{
    let read = |i: u8| -> (observed: Result<Option<u8>,u8>)
        requires i < 4,
        ensures observed == if 0 < counts@[i as int].0 && counts@[i as int].0 < counts@[i as int].1 {
            Ok(Some(i))
        } else {
            Ok(None)
        },
    {
        let (written, capacity) = counts[i as usize];
        if restart_snapshot::complete_count(written, capacity) {
            Ok(Some(i))
        } else {
            Ok(None)
        }
    };
    let out = restart_snapshot::observe_snapshot(read);
    proof {
        match out {
            Ok(None) => {
                assert forall|i: int| 0 <= i < 4 implies
                    (#[trigger] counts@[i]).0 == 0 || counts@[i].0 >= counts@[i].1 by {
                    assert(read.ensures((i as u8,), Ok(None)));
                }
            },
            _ => {
                let i = choose|i: u8| i < 4 && #[trigger] read.ensures((i,), out)
                    && forall|j: u8| j < i ==> #[trigger] read.ensures((j,), Ok(None));
                assert(out == Ok(Some(i)));
                assert forall|j: int| 0 <= j < i implies
                    (#[trigger] counts@[j]).0 == 0 || counts@[j].0 >= counts@[j].1 by {
                    assert(read.ensures((j as u8,), Ok(None)));
                }
            },
        }
    }
    out
}

}
