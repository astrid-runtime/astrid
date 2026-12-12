//! Bind detached-runtime cleanup to the admissions that keep it alive.

use vstd::prelude::*;

verus! {

pub(super) fn submit<R, W, D, H, Task, Spawn>(
    retired: R, work: W, device: D, task: Task, spawn: Spawn,
) -> (handle: H)
    where Spawn: FnOnce(R, W, D, Task) -> H,
    requires spawn.requires((retired, work, device, task)),
    ensures spawn.ensures((retired, work, device, task), handle),
{
    spawn(retired, work, device, task)
}

}
