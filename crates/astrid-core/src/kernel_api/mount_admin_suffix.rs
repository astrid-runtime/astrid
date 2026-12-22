//! Canonical suffixes shared by the admin route table and the restart proof.

macro_rules! mount_suffix {
    (issue) => {
        "storage.mount.issue"
    };
    (status) => {
        "storage.mount.status"
    };
    (sync) => {
        "storage.mount.sync"
    };
    (revoke) => {
        "storage.mount.revoke"
    };
}

pub(crate) use mount_suffix;
