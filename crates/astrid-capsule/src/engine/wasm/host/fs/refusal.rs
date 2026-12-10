//! Unsupported guest operations cannot reach a file backend.

use vstd::prelude::*;

verus! {

pub(super) enum Unsupported {
    FsOpen,
    FsStatSymlink,
    FsAppend,
    FsCopy,
    FsRename,
    FsRemoveDirAll,
    FsCanonicalize,
    FsReadLink,
    FsHardLink,
    HandleReadAt,
    HandleWriteAt,
    HandleSyncData,
    HandleSyncAll,
    HandleStat,
    HandleSetLen,
}

pub(super) fn refuse<R>(operation: Unsupported) -> (result: Result<R, &'static str>)
    ensures result.is_err(),
{
    Err(match operation {
        Unsupported::FsOpen => "fs-open: FileHandle resource port pending",
        Unsupported::FsStatSymlink => "fs-stat-symlink: lstat port pending",
        Unsupported::FsAppend => "fs-append: append-mode port pending",
        Unsupported::FsCopy => "fs-copy: VFS copy port pending",
        Unsupported::FsRename => "fs-rename: VFS rename port pending",
        Unsupported::FsRemoveDirAll => "fs-remove-dir-all: recursive remove port pending",
        Unsupported::FsCanonicalize => "fs-canonicalize: VFS-scheme canonicalization port pending",
        Unsupported::FsReadLink => "fs-read-link: readlink port pending",
        Unsupported::FsHardLink => "fs-hard-link: cross-scheme guard + hard-link port pending",
        Unsupported::HandleReadAt => "FileHandle.read-at: positional read port pending",
        Unsupported::HandleWriteAt => "FileHandle.write-at: positional write port pending",
        Unsupported::HandleSyncData => "FileHandle.sync-data: fdatasync port pending",
        Unsupported::HandleSyncAll => "FileHandle.sync-all: fsync port pending",
        Unsupported::HandleStat => "FileHandle.stat: fstat port pending",
        Unsupported::HandleSetLen => "FileHandle.set-len: ftruncate port pending",
    })
}

}
