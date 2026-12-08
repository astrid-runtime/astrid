//! Live mappings from mutable principal aliases to stable durable identities.

use std::collections::HashMap;
use std::sync::Arc;

use astrid_core::identity::PrincipalUid;
use astrid_core::principal::PrincipalId;
use parking_lot::{RwLock, RwLockReadGuard};

use crate::error::{StorageError, StorageResult};

/// Live, capability-bound mapping between mutable principal aliases and
/// stable durable UIDs.
///
/// The root journal never stores an alias. This directory is populated from
/// validated principal identity records before user-owned namespaces are
/// served. Renaming updates the two maps without changing any durable root.
#[derive(Clone, Debug, Default)]
pub struct PrincipalDirectory {
    inner: Arc<RwLock<PrincipalDirectoryState>>,
}

#[derive(Clone, Debug, Default)]
struct PrincipalDirectoryState {
    aliases: HashMap<PrincipalId, PrincipalUid>,
    principals: HashMap<PrincipalUid, PrincipalId>,
}

/// Borrowed live-membership view that fairly admits writers between lookups.
/// Keep the scope synchronous and limited to bounded in-memory checks.
pub(crate) struct AdmittedPrincipals<'a> {
    state: RwLockReadGuard<'a, PrincipalDirectoryState>,
}

impl AdmittedPrincipals<'_> {
    #[inline]
    pub(crate) fn contains_uid(&mut self, uid: PrincipalUid) -> bool {
        RwLockReadGuard::bump(&mut self.state);
        self.state.principals.contains_key(&uid)
    }
}

impl PrincipalDirectory {
    /// Register one validated alias-to-UID binding.
    ///
    /// Repeating the same binding is idempotent. Reusing either side for a
    /// different identity fails closed.
    ///
    /// # Errors
    ///
    /// Returns an error when either the alias or UID is already bound to a
    /// different identity.
    pub fn register(&self, alias: PrincipalId, uid: PrincipalUid) -> StorageResult<()> {
        let mut state = self.inner.write();
        if state
            .aliases
            .get(&alias)
            .is_some_and(|existing| *existing != uid)
        {
            return Err(StorageError::Internal(format!(
                "principal alias {alias} is already bound to a different uid"
            )));
        }
        if let Some(existing) = state
            .principals
            .get(&uid)
            .filter(|existing| *existing != &alias)
        {
            return Err(StorageError::Internal(format!(
                "principal uid {uid} is already bound to alias {existing}"
            )));
        }
        state.aliases.insert(alias.clone(), uid);
        state.principals.insert(uid, alias);
        Ok(())
    }

    pub(crate) fn unregister(&self, alias: &PrincipalId, uid: PrincipalUid) {
        let mut state = self.inner.write();
        if state.aliases.get(alias) == Some(&uid) && state.principals.get(&uid) == Some(alias) {
            state.aliases.remove(alias);
            state.principals.remove(&uid);
        }
    }

    pub(crate) fn replace_all(
        &self,
        bindings: impl IntoIterator<Item = (PrincipalId, PrincipalUid)>,
    ) -> StorageResult<()> {
        let replacement = Self::default();
        for (alias, uid) in bindings {
            replacement.register(alias, uid)?;
        }
        *self.inner.write() = replacement.inner.read().clone();
        Ok(())
    }

    /// Resolve a current alias to its stable durable UID.
    ///
    /// # Errors
    ///
    /// Returns an error when the alias has no admitted durable identity.
    pub fn uid_for(&self, alias: &PrincipalId) -> StorageResult<PrincipalUid> {
        self.inner
            .read()
            .aliases
            .get(alias)
            .copied()
            .ok_or_else(|| {
                StorageError::InvalidKey(format!(
                    "principal alias {alias} has no registered durable identity"
                ))
            })
    }

    /// Sample this alias and run `operation` before a rename or replacement
    /// can publish a different binding.
    ///
    /// `None` means the alias has no admitted durable identity. The callback
    /// must not re-enter this directory or wait for its write lock.
    pub fn with_alias_binding<T>(
        &self,
        alias: &PrincipalId,
        operation: impl FnOnce(Option<PrincipalUid>) -> T,
    ) -> T {
        let state = self.inner.read();
        let uid = state.aliases.get(alias).copied();
        let result = operation(uid);
        drop(state);
        result
    }

    /// Run a synchronous native operation while this UID remains registered.
    ///
    /// The current alias is borrowed under the directory read lock. Renames,
    /// unregister and replacement wait until the callback finishes. The UID,
    /// rather than an earlier alias spelling, remains the destination authority.
    /// Missing or inconsistent bindings return `None` without calling `operation`.
    ///
    /// The callback must not re-enter this directory or wait for work that needs
    /// its write lock. Runtime callers separately hold lifecycle admission through
    /// their complete operation; this guard covers the namespace binding only.
    ///
    /// # Errors
    ///
    /// Propagates the callback's IO error after releasing the binding guard.
    pub fn with_live_uid_binding<T>(
        &self,
        uid: PrincipalUid,
        operation: impl FnOnce(&PrincipalId) -> std::io::Result<T>,
    ) -> std::io::Result<Option<T>> {
        let state = self.inner.read();
        let Some(alias) = state.principals.get(&uid) else {
            return Ok(None);
        };
        if state.aliases.get(alias) != Some(&uid) {
            return Ok(None);
        }
        let result = operation(alias);
        drop(state);
        result.map(Some)
    }

    /// Resolve a durable UID to its current alias.
    ///
    /// # Errors
    ///
    /// Returns an error when the UID has no current live alias.
    pub fn alias_for(&self, uid: PrincipalUid) -> StorageResult<PrincipalId> {
        self.inner
            .read()
            .principals
            .get(&uid)
            .cloned()
            .ok_or_else(|| {
                StorageError::InvalidKey(format!(
                    "principal uid {uid} has no registered live alias"
                ))
            })
    }

    /// Replay durable retirement while one directory read guard stays held.
    ///
    /// The callback runs synchronously and must not re-enter this directory.
    /// For each deletion, it receives the retained alias and the distinct live
    /// alias. Equal names are delivered once. An empty retained alias yields
    /// only the live alias. A deletion with neither name fails closed and does
    /// not visit later deletions. Collecting the names and then dropping the
    /// guard would let a rename land between observation and the store updates.
    ///
    /// # Errors
    ///
    /// Returns [`RetirementReplayError::Unresolved`] when a deletion has no
    /// retained or live alias. Returns the first callback error and does not
    /// visit later aliases.
    pub fn replay_retirements<E, F>(
        &self,
        ownership: &crate::OwnershipSnapshot,
        mut restore: F,
    ) -> Result<(), RetirementReplayError<E>>
    where
        F: FnMut(PrincipalId) -> Result<(), E>,
    {
        let state = self.inner.read();
        for (uid, retained) in ownership.pending_retirement_targets() {
            let mut aliases = recovery_aliases(&state.principals, &uid, retained.cloned())
                .into_iter()
                .flatten();
            let Some(first) = aliases.next() else {
                return Err(RetirementReplayError::Unresolved(uid));
            };
            restore(first).map_err(RetirementReplayError::Callback)?;
            if let Some(second) = aliases.next() {
                restore(second).map_err(RetirementReplayError::Callback)?;
            }
        }
        Ok(())
    }

    /// Whether a durable UID currently names an admitted live principal.
    #[must_use]
    pub fn contains_uid(&self, uid: PrincipalUid) -> bool {
        self.inner.read().principals.contains_key(&uid)
    }

    /// Check a UID batch without allocating or repeatedly acquiring the lock.
    /// Only membership lookups run under the read guard; callers perform graph
    /// decoding and structural validation outside it. Pending writers can proceed
    /// between lookups, as with individual checks. Empty batches take no lock.
    pub(crate) fn first_missing_uid(
        &self,
        uids: impl IntoIterator<Item = PrincipalUid>,
    ) -> Option<PrincipalUid> {
        let mut uids = uids.into_iter();
        let first = uids.next()?;
        let mut admitted = self.admitted();
        std::iter::once(first)
            .chain(uids)
            .find(|uid| !admitted.contains_uid(*uid))
    }

    /// Borrow membership for synchronous checks without repeated lock acquisition.
    pub(crate) fn admitted(&self) -> AdmittedPrincipals<'_> {
        AdmittedPrincipals {
            state: self.inner.read(),
        }
    }

    /// Snapshot every admitted alias-to-UID binding in deterministic order.
    #[must_use]
    pub fn bindings(&self) -> Vec<(PrincipalId, PrincipalUid)> {
        let state = self.inner.read();
        let mut bindings = state
            .aliases
            .iter()
            .map(|(alias, uid)| (alias.clone(), *uid))
            .collect::<Vec<_>>();
        bindings.sort_by(|left, right| left.0.as_str().cmp(right.0.as_str()));
        bindings
    }

    /// Rebind one existing UID to a new validated alias.
    ///
    /// The old alias must currently name `uid`, and the replacement alias must
    /// be unused. No root-journal bytes change.
    ///
    /// # Errors
    ///
    /// Returns an error when the source binding is stale or the replacement
    /// alias is already in use.
    pub fn rename(
        &self,
        uid: PrincipalUid,
        old_alias: &PrincipalId,
        new_alias: PrincipalId,
    ) -> StorageResult<()> {
        let mut state = self.inner.write();
        if state.aliases.get(old_alias) != Some(&uid)
            || state.principals.get(&uid) != Some(old_alias)
        {
            return Err(StorageError::InvalidKey(format!(
                "principal rename source {old_alias} does not match uid {uid}"
            )));
        }
        if let Some(existing) = state.aliases.get(&new_alias) {
            return Err(StorageError::InvalidKey(format!(
                "principal rename target {new_alias} is already bound to uid {existing}"
            )));
        }
        state.aliases.remove(old_alias);
        state.aliases.insert(new_alias.clone(), uid);
        state.principals.insert(uid, new_alias);
        Ok(())
    }
}

/// Failure while replaying durable retirement under one directory read.
#[derive(Debug)]
#[must_use]
pub enum RetirementReplayError<E> {
    /// The deletion recorded no alias and the UID is absent from the live directory.
    Unresolved(PrincipalUid),
    /// A fence callback failed. Earlier deletions in this pass were already visited.
    Callback(E),
}

impl<E: std::fmt::Display> std::fmt::Display for RetirementReplayError<E> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unresolved(uid) => write!(
                formatter,
                "principal deletion {uid} has no retained or live alias"
            ),
            Self::Callback(error) => write!(formatter, "{error}"),
        }
    }
}

impl<E: std::fmt::Debug + std::fmt::Display> std::error::Error for RetirementReplayError<E> {}

/// Retained name, then a distinct live name. Matching names are returned once.
///
/// Both slots are empty only when the UID is absent and the reservation retained
/// no alias. Callers fail closed on that selection instead of skipping it.
fn recovery_aliases(
    directory: &HashMap<PrincipalUid, PrincipalId>,
    uid: &PrincipalUid,
    retained: Option<PrincipalId>,
) -> [Option<PrincipalId>; 2] {
    let Some(current) = directory.get(uid) else {
        return [retained, None];
    };
    if retained.as_ref().is_some_and(|prior| prior == current) {
        return [retained, None];
    }
    [retained, Some(current.clone())]
}

#[cfg(test)]
mod tests;
