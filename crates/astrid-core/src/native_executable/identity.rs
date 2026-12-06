//! Match both components of a pinned Unix file identity.

use vstd::prelude::*;

verus! {

/// Device and inode of a file held open by the launch owner.
#[derive(Clone, Copy)]
pub struct ExecutableIdentity {
    /// Device number returned by the kernel.
    pub device: u64,
    /// Inode number returned by the kernel.
    pub inode: u64,
}

impl ExecutableIdentity {
    /// Construct the identity obtained from a kernel file observation.
    #[must_use]
    pub fn new(device: u64, inode: u64) -> (identity: Self)
        ensures identity.device == device, identity.inode == inode,
    {
        Self { device, inode }
    }

    /// Device and inode in their launch protocol order.
    #[must_use]
    pub fn components(self) -> (parts: (u64, u64))
        ensures parts == (self.device, self.inode),
    {
        (self.device, self.inode)
    }

    /// Admit an observation only if both identity components match.
    #[must_use]
    pub fn same_file(self, observed: Self) -> (same: bool)
        ensures same == (self.device == observed.device && self.inode == observed.inode),
    {
        self.device == observed.device && self.inode == observed.inode
    }
    /// Use the supplied target only after matching its observation.
    pub fn admit<P, A, E, X: FnOnce(P, A) -> E>(
        self,
        observed: Result<(Self, P), E>,
        args: A,
        mismatch: E,
        exec: X,
    ) -> (out: E)
        requires
            forall|actual: Self, payload: P| observed == Ok((actual, payload))
                && self.device == actual.device && self.inode == actual.inode
                ==> exec.requires((payload, args)),
        ensures
            match observed {
                Ok((actual, payload)) if self.device == actual.device && self.inode == actual.inode
                    => exec.ensures((payload, args), out),
                Ok(_) => out == mismatch,
                Err(error) => out == error,
            },
    {
        match observed {
            Ok((actual, payload)) if self.same_file(actual) => exec(payload, args),
            Ok(_) => mismatch,
            Err(error) => error,
        }
    }
}

}
