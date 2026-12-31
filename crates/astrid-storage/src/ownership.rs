//! Atomic persistence for Astrid's human-to-fleet ownership graph.
//!
//! The complete graph is stored behind one compare-and-swap key. This keeps
//! cross-record invariants crash-safe: a fleet and its initial owner appear
//! together, and a principal can never be observed in two fleets. The format
//! can be sharded behind the same API if graph size later warrants it.

use std::collections::BTreeMap;
use std::sync::Arc;

use astrid_core::{
    FleetIdentity, FleetMembership, FleetRole, FleetUid, OwnershipIdentityError, PrincipalId,
    PrincipalOwnership, PrincipalUid, UserIdentity, UserUid,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use crate::{KvStore, PrincipalDirectory, ScopedKvStore, StorageError};

mod deletion;
mod derived;
mod graph_read;
mod pending;
mod recovery;
mod reservation_validation;
use crate::principal_directory::recovery_aliases;
pub use recovery::RetirementSink;
mod provision;
mod resources;
mod shared_snapshot;
pub use derived::DerivedPrincipalOwnership;
mod initialization;
pub use initialization::PrincipalInitialization;
/// Compatibility name for rollback authority returned by derived provisioning.
pub type DerivedPrincipalInitialization = PrincipalInitialization;
mod upgrade;
pub use upgrade::{UnownedPrincipalDeferral, UnownedPrincipalReconciliation};
mod user_bindings;
pub use user_bindings::CreationDelegation;

/// Namespace reserved for the authoritative ownership graph.
pub const OWNERSHIP_NAMESPACE: &str = "system:ownership";
const GRAPH_KEY: &str = "graph-v1";
const GRAPH_FORMAT_VERSION: u16 = 1;
const MAX_CAS_ATTEMPTS: usize = 64;

/// One fleet identity and all current human memberships.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetRecord {
    identity: FleetIdentity,
    memberships: BTreeMap<UserUid, FleetMembership>,
}

impl FleetRecord {
    /// Fleet's immutable identity.
    #[must_use]
    pub const fn identity(&self) -> &FleetIdentity {
        &self.identity
    }

    /// Look up one user's current membership.
    #[must_use]
    pub fn membership(&self, user_uid: UserUid) -> Option<&FleetMembership> {
        self.memberships.get(&user_uid)
    }

    /// Iterate over current memberships in stable UID order.
    pub fn memberships(&self) -> impl Iterator<Item = &FleetMembership> {
        self.memberships.values()
    }
}

/// Validated point-in-time view of all ownership state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnershipSnapshot {
    format_version: u16,
    users: BTreeMap<UserUid, UserIdentity>,
    fleets: BTreeMap<FleetUid, FleetRecord>,
    principal_ownership: BTreeMap<PrincipalUid, PrincipalOwnership>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    accountable_users: BTreeMap<PrincipalUid, UserUid>,
    #[serde(default)]
    principal_deletions: BTreeMap<PrincipalUid, PrincipalDeletionReservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    user_bindings: Vec<user_bindings::UserDeviceBinding>,
    #[serde(default, skip_serializing_if = "user_bindings::not_initialized")]
    local_user_binding_initialized: bool,
}

type PrincipalDeletionReservation = pending::Reservation<PrincipalId, FleetUid>;

impl Default for OwnershipSnapshot {
    fn default() -> Self {
        Self {
            format_version: GRAPH_FORMAT_VERSION,
            users: BTreeMap::new(),
            fleets: BTreeMap::new(),
            principal_ownership: BTreeMap::new(),
            accountable_users: BTreeMap::new(),
            principal_deletions: BTreeMap::new(),
            user_bindings: Vec::new(),
            local_user_binding_initialized: false,
        }
    }
}

impl OwnershipSnapshot {
    /// Look up one human identity.
    #[must_use]
    pub fn user(&self, uid: UserUid) -> Option<&UserIdentity> {
        self.users.get(&uid)
    }

    /// Look up one fleet.
    #[must_use]
    pub fn fleet(&self, uid: FleetUid) -> Option<&FleetRecord> {
        self.fleets.get(&uid)
    }

    /// Resolve the sole fleet owner of an executable principal.
    #[must_use]
    pub fn principal_owner(&self, uid: PrincipalUid) -> Option<&PrincipalOwnership> {
        self.principal_ownership.get(&uid)
    }

    /// Whether durable retirement currently reserves this principal generation.
    #[must_use]
    pub fn principal_is_retiring(&self, uid: PrincipalUid) -> bool {
        self.principal_deletions.contains_key(&uid)
    }

    pub(crate) fn replay_retirements<S: RetirementSink<PrincipalId>>(
        &self,
        directory: &std::collections::HashMap<PrincipalUid, PrincipalId>,
        sink: &mut S,
    ) -> Result<(), S::Error> {
        recovery::replay(&self.principal_deletions, directory, sink)
    }

    /// Iterate over users in stable UID order.
    pub fn users(&self) -> impl Iterator<Item = &UserIdentity> {
        self.users.values()
    }

    /// Iterate over fleets in stable UID order.
    pub fn fleets(&self) -> impl Iterator<Item = &FleetRecord> {
        self.fleets.values()
    }

    /// Iterate over principal assignments in stable UID order.
    pub fn principal_owners(&self) -> impl Iterator<Item = &PrincipalOwnership> {
        self.principal_ownership.values()
    }

    /// Iterate over active assignments in fleets containing this user.
    ///
    /// This is a point-in-time ownership query, not authentication or a grant
    /// to act as a principal. Callers must authenticate the user independently
    /// and check operation/device permissions at use time. Reload the snapshot
    /// after membership changes; never treat a cached picker row as authority.
    /// Unknown users and principals being deleted are excluded.
    pub fn principal_owners_for_user(
        &self,
        user: UserUid,
    ) -> impl Iterator<Item = &PrincipalOwnership> {
        self.principal_ownership.values().filter(move |ownership| {
            self.users.contains_key(&user)
                && !self
                    .principal_deletions
                    .contains_key(&ownership.principal_uid)
                && self
                    .fleets
                    .get(&ownership.fleet_uid)
                    .is_some_and(|fleet| fleet.membership(user).is_some())
        })
    }

    fn validate_principal_owners(
        &self,
        principals: &PrincipalDirectory,
    ) -> Result<(), OwnershipError> {
        if self.principal_ownership.is_empty() {
            return Ok(());
        }
        // Walk once, yielding to pending directory writers before each UID
        // lookup. The borrowed view spans only bounded in-memory checks.
        let mut admitted = principals.admitted();
        for (principal_uid, ownership) in &self.principal_ownership {
            if *principal_uid != ownership.principal_uid {
                drop(admitted);
                return Err(OwnershipError::CorruptGraph(format!(
                    "principal ownership key {principal_uid} disagrees with its record"
                )));
            }
            if !admitted.contains_uid(*principal_uid) {
                drop(admitted);
                return Err(OwnershipError::CorruptGraph(format!(
                    "principal {principal_uid} is absent from the admitted principal directory"
                )));
            }
            if !self.fleets.contains_key(&ownership.fleet_uid)
                || !self.users.contains_key(&ownership.assigned_by)
            {
                drop(admitted);
                return Err(OwnershipError::CorruptGraph(format!(
                    "principal {principal_uid} ownership references an absent identity"
                )));
            }
        }
        Ok(())
    }

    fn validate(&self, principals: &PrincipalDirectory) -> Result<(), OwnershipError> {
        use reservation_validation::Error;
        self.validate_accountable_users()?;
        self.validate_user_bindings(principals)?;
        if self.format_version != GRAPH_FORMAT_VERSION {
            return Err(OwnershipError::UnsupportedFormat(self.format_version));
        }
        for (uid, identity) in &self.users {
            identity.validate()?;
            if *uid != identity.uid {
                return Err(OwnershipError::CorruptGraph(format!(
                    "user map key {uid} does not match record {}",
                    identity.uid
                )));
            }
        }
        for (uid, fleet) in &self.fleets {
            fleet.identity.validate()?;
            if *uid != fleet.identity.uid {
                return Err(OwnershipError::CorruptGraph(format!(
                    "fleet map key {uid} does not match record {}",
                    fleet.identity.uid
                )));
            }
            if !self.users.contains_key(&fleet.identity.genesis.created_by) {
                return Err(OwnershipError::CorruptGraph(format!(
                    "fleet {uid} creator {} is absent",
                    fleet.identity.genesis.created_by
                )));
            }
            let mut owner_count = 0_usize;
            for (member_uid, membership) in &fleet.memberships {
                if *member_uid != membership.user_uid || membership.fleet_uid != *uid {
                    return Err(OwnershipError::CorruptGraph(format!(
                        "membership index disagrees inside fleet {uid}"
                    )));
                }
                if !self.users.contains_key(member_uid)
                    || !self.users.contains_key(&membership.granted_by)
                {
                    return Err(OwnershipError::CorruptGraph(format!(
                        "membership in fleet {uid} references an absent user"
                    )));
                }
                if membership.role == FleetRole::Owner {
                    owner_count = owner_count.checked_add(1).ok_or_else(|| {
                        OwnershipError::CorruptGraph(format!(
                            "fleet {uid} owner count exceeds platform limits"
                        ))
                    })?;
                }
            }
            if owner_count == 0 {
                return Err(OwnershipError::CorruptGraph(format!(
                    "fleet {uid} has no owner"
                )));
            }
        }
        self.validate_principal_owners(principals)?;
        reservation_validation::validate(
            &self.principal_deletions,
            &self.principal_ownership,
            &self.fleets,
            PrincipalId::as_str,
        )
        .map_err(|error| match error {
            Error::Fleet(fleet) => OwnershipError::FleetNotFound(fleet),
            Error::Owned(uid) => OwnershipError::CorruptGraph(format!(
                "principal {uid} is both owned and reserved for deletion"
            )),
            Error::Alias(alias, existing, uid) => OwnershipError::CorruptGraph(format!(
                "principal deletion alias {alias} is reserved by both {existing} and {uid}"
            )),
        })
    }
}

/// Persistent, optimistic-concurrency owner of the Astrid ownership graph.
#[derive(Clone, Debug)]
pub struct OwnershipStore {
    storage: ScopedKvStore,
    principals: PrincipalDirectory,
    mutation_lock: Arc<AsyncMutex<()>>,
    snapshots: Arc<shared_snapshot::SharedSnapshots>,
}

/// Exclusive barrier held while an authenticated principal generation is
/// removed from the durable identity directory.
///
/// Dropping this guard allows ownership mutations to resume. Callers must keep
/// it alive until identity removal has either completed or been abandoned.
#[derive(Debug)]
#[must_use = "dropping the guard permits concurrent ownership assignment"]
pub struct PrincipalDeletionGuard {
    store: OwnershipStore,
    principal_uid: PrincipalUid,
    fleet: Option<FleetUid>,
    _guard: OwnedMutexGuard<()>,
}

impl PrincipalDeletionGuard {
    /// Immutable principal generation protected by this reservation.
    #[must_use]
    pub const fn principal_uid(&self) -> PrincipalUid {
        self.principal_uid
    }

    /// Authenticated fleet retained by the deletion reservation, including retries.
    #[must_use]
    pub const fn fleet_uid(&self) -> Option<FleetUid> {
        self.fleet
    }

    /// Read the alias reserved for the generation held by this guard.
    ///
    /// # Errors
    /// Returns an error if the reservation cannot be read or has no alias.
    pub async fn reserved_alias(&self) -> Result<PrincipalId, OwnershipError> {
        self.store
            .load()
            .await?
            .principal_deletions
            .get(&self.principal_uid)
            .and_then(|pending| pending.alias.clone())
            .ok_or_else(|| {
                OwnershipError::CorruptGraph(format!(
                    "deletion reservation has no alias for {}",
                    self.principal_uid
                ))
            })
    }

    /// Remove the durable reservation after identity removal completes.
    ///
    /// # Errors
    ///
    /// Fails closed when the latest graph cannot be read, validated, or
    /// atomically updated. On failure the reservation remains durable.
    pub async fn finish(self) -> Result<(), OwnershipError> {
        let principal_uid = self.principal_uid;
        self.store
            .mutate_unlocked(|graph| {
                graph.principal_deletions.remove(&principal_uid);
                Ok(())
            })
            .await
    }
}

impl OwnershipStore {
    /// Construct an ownership store over a raw Astrid KV backend.
    ///
    /// # Errors
    ///
    /// Returns [`OwnershipError::Storage`] if the reserved namespace is invalid.
    pub fn new(
        storage: Arc<dyn KvStore>,
        principals: PrincipalDirectory,
    ) -> Result<Self, OwnershipError> {
        Ok(Self {
            storage: ScopedKvStore::new(storage, OWNERSHIP_NAMESPACE)?,
            principals,
            mutation_lock: Arc::new(AsyncMutex::new(())),
            snapshots: Arc::default(),
        })
    }

    /// Load and validate the latest ownership snapshot.
    ///
    /// # Errors
    ///
    /// Fails closed on storage errors, malformed bytes, or broken invariants.
    pub async fn load(&self) -> Result<OwnershipSnapshot, OwnershipError> {
        self.decode_read(
            self.storage
                .get(GRAPH_KEY)
                .await
                .map_err(OwnershipError::from),
        )
    }

    /// Register one durable human identity, idempotently.
    ///
    /// # Errors
    ///
    /// Rejects invalid identity material and persistence conflicts.
    pub async fn create_user(&self, identity: UserIdentity) -> Result<(), OwnershipError> {
        identity.validate()?;
        self.mutate(|graph| match graph.users.get(&identity.uid) {
            Some(existing) if existing == &identity => Ok(()),
            Some(_) => Err(OwnershipError::IdentityConflict(
                "user",
                identity.uid.to_string(),
            )),
            None => {
                graph.users.insert(identity.uid, identity.clone());
                Ok(())
            },
        })
        .await
    }

    /// Create a fleet and its initial owner in one atomic mutation.
    ///
    /// The fleet's genesis creator must already be a registered user.
    ///
    /// # Errors
    ///
    /// Rejects unknown creators, invalid identities, and UID conflicts.
    pub async fn create_fleet(&self, identity: FleetIdentity) -> Result<(), OwnershipError> {
        identity.validate()?;
        self.mutate(|graph| {
            let creator = identity.genesis.created_by;
            if !graph.users.contains_key(&creator) {
                return Err(OwnershipError::UserNotFound(creator));
            }
            if let Some(existing) = graph.fleets.get(&identity.uid) {
                return if existing.identity == identity {
                    Ok(())
                } else {
                    Err(OwnershipError::IdentityConflict(
                        "fleet",
                        identity.uid.to_string(),
                    ))
                };
            }
            let owner = FleetMembership {
                fleet_uid: identity.uid,
                user_uid: creator,
                role: FleetRole::Owner,
                granted_by: creator,
            };
            graph.fleets.insert(
                identity.uid,
                FleetRecord {
                    identity: identity.clone(),
                    memberships: BTreeMap::from([(creator, owner)]),
                },
            );
            Ok(())
        })
        .await
    }

    /// Add a user to a fleet or change their role.
    ///
    /// Owners and administrators may perform this operation. Demoting the
    /// fleet's last owner is rejected.
    ///
    /// # Errors
    ///
    /// Rejects unknown identities, insufficient authority, and last-owner loss.
    pub async fn set_membership(
        &self,
        fleet_uid: FleetUid,
        user_uid: UserUid,
        role: FleetRole,
        actor: UserUid,
    ) -> Result<(), OwnershipError> {
        self.mutate(|graph| {
            if !graph.users.contains_key(&user_uid) {
                return Err(OwnershipError::UserNotFound(user_uid));
            }
            let fleet = graph
                .fleets
                .get_mut(&fleet_uid)
                .ok_or(OwnershipError::FleetNotFound(fleet_uid))?;
            Self::require_manager(fleet, actor)?;
            let existing_role = fleet
                .memberships
                .get(&user_uid)
                .map(|membership| membership.role);
            if (role == FleetRole::Owner || existing_role == Some(FleetRole::Owner))
                && Self::role(fleet, actor) != Some(FleetRole::Owner)
            {
                return Err(OwnershipError::OwnerAuthorityRequired(fleet_uid));
            }
            if existing_role == Some(FleetRole::Owner)
                && role != FleetRole::Owner
                && Self::owner_count(fleet) == 1
            {
                return Err(OwnershipError::LastOwner(fleet_uid));
            }
            fleet.memberships.insert(
                user_uid,
                FleetMembership {
                    fleet_uid,
                    user_uid,
                    role,
                    granted_by: actor,
                },
            );
            Ok(())
        })
        .await
    }

    /// Remove one user from a fleet.
    ///
    /// # Errors
    ///
    /// Rejects insufficient authority and removal of the fleet's last owner.
    pub async fn remove_member(
        &self,
        fleet_uid: FleetUid,
        user_uid: UserUid,
        actor: UserUid,
    ) -> Result<bool, OwnershipError> {
        self.mutate(|graph| {
            let fleet = graph
                .fleets
                .get_mut(&fleet_uid)
                .ok_or(OwnershipError::FleetNotFound(fleet_uid))?;
            Self::require_manager(fleet, actor)?;
            let existing_role = fleet
                .memberships
                .get(&user_uid)
                .map(|membership| membership.role);
            if existing_role == Some(FleetRole::Owner)
                && Self::role(fleet, actor) != Some(FleetRole::Owner)
            {
                return Err(OwnershipError::OwnerAuthorityRequired(fleet_uid));
            }
            if existing_role == Some(FleetRole::Owner) && Self::owner_count(fleet) == 1 {
                return Err(OwnershipError::LastOwner(fleet_uid));
            }
            let removed = fleet.memberships.remove(&user_uid).is_some();
            graph
                .user_bindings
                .retain(|binding| !binding.belongs_to(user_uid, fleet_uid));
            Ok(removed)
        })
        .await
    }

    /// Assign a previously unowned executable principal to a fleet.
    ///
    /// Repeating the same assignment is idempotent. Moving a principal uses
    /// [`transfer_principal`](Self::transfer_principal), which checks both
    /// ownership boundaries explicitly.
    ///
    /// # Errors
    ///
    /// Rejects insufficient authority and any implicit reassignment.
    pub async fn assign_principal(
        &self,
        ownership: PrincipalOwnership,
    ) -> Result<(), OwnershipError> {
        self.mutate(|graph| {
            if graph
                .principal_deletions
                .contains_key(&ownership.principal_uid)
            {
                return Err(OwnershipError::PrincipalDeletionInProgress(
                    ownership.principal_uid,
                ));
            }
            if !self.principals.contains_uid(ownership.principal_uid) {
                return Err(OwnershipError::PrincipalNotFound(ownership.principal_uid));
            }
            let fleet = graph
                .fleets
                .get(&ownership.fleet_uid)
                .ok_or(OwnershipError::FleetNotFound(ownership.fleet_uid))?;
            Self::require_manager(fleet, ownership.assigned_by)?;
            match graph.principal_ownership.get(&ownership.principal_uid) {
                Some(existing) if existing.fleet_uid == ownership.fleet_uid => Ok(()),
                Some(existing) => Err(OwnershipError::PrincipalAlreadyOwned {
                    principal: ownership.principal_uid,
                    fleet: existing.fleet_uid,
                }),
                None => {
                    graph
                        .accountable_users
                        .insert(ownership.principal_uid, ownership.assigned_by);
                    graph
                        .principal_ownership
                        .insert(ownership.principal_uid, ownership.clone());
                    Ok(())
                },
            }
        })
        .await
    }

    /// Move a principal between fleets with authority in both boundaries.
    ///
    /// # Errors
    ///
    /// Rejects missing assignments, stale source fleets, or insufficient
    /// authority in either fleet.
    pub async fn transfer_principal(
        &self,
        principal_uid: PrincipalUid,
        source_fleet: FleetUid,
        destination_fleet: FleetUid,
        actor: UserUid,
    ) -> Result<(), OwnershipError> {
        self.mutate(|graph| {
            let current = graph
                .principal_ownership
                .get(&principal_uid)
                .ok_or(OwnershipError::PrincipalNotOwned(principal_uid))?;
            if current.fleet_uid != source_fleet {
                return Err(OwnershipError::PrincipalAlreadyOwned {
                    principal: principal_uid,
                    fleet: current.fleet_uid,
                });
            }
            let source = graph
                .fleets
                .get(&source_fleet)
                .ok_or(OwnershipError::FleetNotFound(source_fleet))?;
            Self::require_manager(source, actor)?;
            let destination = graph
                .fleets
                .get(&destination_fleet)
                .ok_or(OwnershipError::FleetNotFound(destination_fleet))?;
            Self::require_manager(destination, actor)?;
            graph.principal_ownership.insert(
                principal_uid,
                PrincipalOwnership {
                    principal_uid,
                    fleet_uid: destination_fleet,
                    assigned_by: actor,
                },
            );
            if source_fleet != destination_fleet {
                graph
                    .user_bindings
                    .retain(|binding| !binding.for_principal(principal_uid));
            }
            Ok(())
        })
        .await
    }

    async fn mutate<T, F>(&self, apply: F) -> Result<T, OwnershipError>
    where
        T: Clone,
        F: Fn(&mut OwnershipSnapshot) -> Result<T, OwnershipError>,
    {
        let _guard = self.mutation_lock.lock().await;
        self.mutate_unlocked(apply).await
    }

    async fn mutate_unlocked<T, F>(&self, apply: F) -> Result<T, OwnershipError>
    where
        T: Clone,
        F: Fn(&mut OwnershipSnapshot) -> Result<T, OwnershipError>,
    {
        for _ in 0..MAX_CAS_ATTEMPTS {
            let current = self.storage.get(GRAPH_KEY).await?;
            let (mut graph, cached) = self.decode_mutation_input(current.as_deref())?;
            let output = apply(&mut graph)?;
            graph.validate(&self.principals)?;
            let encoded = serde_json::to_vec(&graph)
                .map_err(|error| OwnershipError::Serialization(error.to_string()))?;
            let invalidation = cached.and_then(|entry| entry.invalidated_by(&encoded));
            if self
                .storage
                .compare_and_swap(GRAPH_KEY, current.as_deref(), encoded)
                .await?
            {
                if let Some(entry) = invalidation {
                    self.snapshots.discard(entry);
                }
                return Ok(output);
            }
        }
        Err(OwnershipError::ConcurrentModification)
    }

    fn decode(&self, raw: Option<&[u8]>) -> Result<OwnershipSnapshot, OwnershipError> {
        self.decode_read(Ok(raw))
    }

    fn decode_read<B: AsRef<[u8]>>(
        &self,
        read: Result<Option<B>, OwnershipError>,
    ) -> Result<OwnershipSnapshot, OwnershipError> {
        graph_read::admit(
            read,
            OwnershipSnapshot::default,
            |bytes| {
                serde_json::from_slice(bytes.as_ref())
                    .map_err(|error| OwnershipError::Serialization(error.to_string()))
            },
            |graph| graph.validate(&self.principals),
        )
    }

    fn require_manager(fleet: &FleetRecord, actor: UserUid) -> Result<(), OwnershipError> {
        let role = Self::role(fleet, actor);
        if role.is_some_and(FleetRole::can_manage) {
            Ok(())
        } else {
            Err(OwnershipError::NotFleetManager {
                user: actor,
                fleet: fleet.identity.uid,
            })
        }
    }

    fn role(fleet: &FleetRecord, user: UserUid) -> Option<FleetRole> {
        fleet
            .memberships
            .get(&user)
            .map(|membership| membership.role)
    }

    fn owner_count(fleet: &FleetRecord) -> usize {
        fleet
            .memberships
            .values()
            .filter(|membership| membership.role == FleetRole::Owner)
            .count()
    }
}

/// Rejection from ownership graph persistence or invariant enforcement.
#[derive(Debug, thiserror::Error)]
pub enum OwnershipError {
    /// Canonical identity material was invalid.
    #[error(transparent)]
    Identity(#[from] OwnershipIdentityError),
    /// Raw persistence failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// JSON encoding or decoding failed.
    #[error("ownership graph serialization failed: {0}")]
    Serialization(String),
    /// Stored graph uses an unknown format.
    #[error("unsupported ownership graph format version {0}")]
    UnsupportedFormat(u16),
    /// Persisted relationships failed invariant validation.
    #[error("corrupt ownership graph: {0}")]
    CorruptGraph(String),
    /// A UID was reused with different genesis identity.
    #[error("conflicting {0} identity for uid {1}")]
    IdentityConflict(&'static str, String),
    /// A referenced user does not exist.
    #[error("user not found: {0}")]
    UserNotFound(UserUid),
    /// No current user delegation exists for the authenticated creator device.
    #[error("authenticated device has no user delegation for principal {0}")]
    UserDeviceNotBound(PrincipalUid),
    /// A referenced fleet does not exist.
    #[error("fleet not found: {0}")]
    FleetNotFound(FleetUid),
    /// The target user does not currently belong to the fleet.
    #[error("user {user} is not a member of fleet {fleet}")]
    NotFleetMember {
        /// User missing current membership.
        user: UserUid,
        /// Fleet required by the operation.
        fleet: FleetUid,
    },
    /// The acting user cannot administer the fleet.
    #[error("user {user} is not a manager of fleet {fleet}")]
    NotFleetManager {
        /// User that attempted the mutation.
        user: UserUid,
        /// Fleet whose ownership boundary rejected it.
        fleet: FleetUid,
    },
    /// A mutation would leave a fleet without an owner.
    #[error("fleet {0} must retain at least one owner")]
    LastOwner(FleetUid),
    /// A fleet ownership transition was attempted by a non-owner manager.
    #[error("only a fleet owner may change owner membership in fleet {0}")]
    OwnerAuthorityRequired(FleetUid),
    /// A principal already belongs to a different fleet.
    #[error("principal {principal} is already owned by fleet {fleet}")]
    PrincipalAlreadyOwned {
        /// Principal whose exclusive assignment blocked the mutation.
        principal: PrincipalUid,
        /// Current owning fleet.
        fleet: FleetUid,
    },
    /// A principal has no current fleet assignment.
    #[error("principal has no fleet owner: {0}")]
    PrincipalNotOwned(PrincipalUid),
    /// A principal UID is not present in the admitted durable directory.
    #[error("principal not found: {0}")]
    PrincipalNotFound(PrincipalUid),
    /// A principal cannot be assigned while durable identity deletion is active.
    #[error("principal deletion is in progress: {0}")]
    PrincipalDeletionInProgress(PrincipalUid),
    /// Recovery cannot clear a reservation while its identity remains live.
    #[error("principal deletion identity is still live: {0}")]
    PrincipalDeletionStillLive(PrincipalUid),
    /// A retry attempted to bind one deletion reservation to another alias.
    #[error("principal deletion reservation for {principal} belongs to alias {alias}")]
    DeletionReservationConflict {
        /// Reserved durable principal UID.
        principal: PrincipalUid,
        /// Alias retained by the original deletion attempt.
        alias: PrincipalId,
    },
    /// An alias already identifies another interrupted deletion.
    #[error("principal deletion alias {alias} is already reserved for {principal}")]
    DeletionAliasReserved {
        /// Alias retained by the interrupted deletion.
        alias: PrincipalId,
        /// Durable UID owned by the existing reservation.
        principal: PrincipalUid,
    },
    /// An operator must explicitly resolve a legacy principal's resource owner.
    #[error(
        "principal {0} needs an explicit accountable user before spawning; assign resource ownership without recreating its home"
    )]
    AccountableUserRequired(PrincipalUid),
    /// Sustained concurrent writes prevented an atomic commit.
    #[error("ownership graph changed concurrently too many times")]
    ConcurrentModification,
}

#[cfg(test)]
#[path = "ownership_tests.rs"]
mod tests;

#[cfg(all(test, not(target_family = "wasm")))]
#[path = "ownership/chunked_value_tests.rs"]
mod chunked_value_tests;
