# Hosted principal retirement and native lease lifetime

This continues the [native security contract](hosted-native-security-contract.md).

Native lease issue registers a reservation before checking the requester's live
directory binding, profile and retirement fence. Registered requesters are
matched by durable UID. Profile-only management requesters are matched by
alias. Disable, deletion and failed initialization close matching reservations
and issued leases. Publication and retirement share a lock. Re-enable requires
a fresh lease. The disable handler captures the requester before saving the
alias-keyed profile. It runs the checked profile-save gate under the directory
read lock, so a mismatched binding prevents the write. The same checked
comparison selects the scope for retirement. A changed binding with a captured
UID retires that UID's mounts without including a replacement UID or an
alias-only management replacement. A matching binding includes the alias's
management mounts, as deletion does. A captured management-only identity
continues to match by alias. The proof composes profile-save refusal with
selection of the captured registered UID and rejection of both replacement
forms. The native handler test rebinds the alias before the profile commit and
confirms that the old leases close, the replacement lease survives and the
replacement profile stays enabled. The pre-drain sample and final directory
recheck are observations. Enumeration and signalling under the native mount
locks still need refinement against a concurrent directory change.

The production reservation transitions are checked. A matching retirement
closes a reservation; a publication claim consumes it. A closed reservation
cannot publish. The runtime checks that the issue belongs to the current
kernel and that the issued mount ID and requester match the reserved scope
before claiming publication. The checked claim releases the selected
lease only on success. Registry insertion and listener startup take that
same allocation while the issue lock is held. A rejected issue is dropped.
Requester retirement uses the checked selection to pass affected live leases
to sealing and retain those same allocations for drain. Disable acknowledges
only if cleanup completes, the captured and observed identities agree
before drain, and the post-drain observation still agrees. A cleanup
failure leaves the affected lease sealed and available for retry. These observations do not establish
continuous directory stability between samples.
Under the issue lock, the verified cleanup consumer selects the same
drained allocation, forwards it to native resource cleanup, and releases
its registry slot only after successful cleanup. On failure the sealed lease
remains registered for retry. Shutdown continues draining the remaining
leases and records cleanup errors in the same storage custody used for
finalization. The production adapter applies the same checked sequencing
step between endpoint, manifest and directory cleanup. Windows also retires
the manifest transaction lock through that checked sequence, before removing
the manifest. Each later stage receives the exact selected resource directory.
A failure returns the preceding error unchanged and skips the next adapter.
The checked retry step treats a path classified as missing as already cleaned.
The composed proof preserves the first other error. A Windows regression
checks that a pending transaction leaves the lock, recovery journal and
manifest available, and that cleanup can complete after the journal is removed. The cleanup and acknowledgement
use the same checked subject. A successful acknowledgement identifies the
drained lease, and the selected registry entry requires both native cleanup
and exact removal to succeed. The checked removal adapter forwards the mount
key and allocation to conditional removal. If the registry reports no
removal, it preserves the refusal and no receipt is issued. Registry
exclusion, filesystem cleanup and the platform's error classification remain
native adapter obligations.

The live table owns its DashMap privately. Its two production mutation
sites are LiveMountWriter::publish and LiveMounts::remove_selected. Both
require the matching reservation lock. Publication inserts at the reserved
whole key before starting the listener. Conditional removal changes the
map only if DashMap observes that whole key and the selected Arc under the
write guard. A refused removal contributes no state change. Management,
projection retirement and drained-lease selection retain a lease through
LiveMounts::observe, which copies the row while the shard read guard is
held. Projection and drained-lease selection also hold the reservation
lock while selecting. A test-only insertion entry point is excluded from
this source inventory.

The adapter argument uses the pinned DashMap 6.2.1 implementation.
Its insert and conditional remove take the selected shard's write lock,
and get takes that shard's read lock before inspecting the key. A
mutation contributes its event at the map change under that write guard.
A read contributes its observation at the key lookup under the read
guard, and cloning the Arc retains the observed allocation after release.
These are library semantics used by the model. The native contention
regression exercises one schedule, while a proof of the library
implementation and arbitrary native trace correspondence remains open.

The orderly shutdown proof consumer drains the issuance gate, then seals
the callback and connection gates of every lease in the snapshot before
draining any lease. It establishes that no new issuance can enter and
that both gates on every supplied lease are sealed and empty. The hosted
runtime makes the mount reservation own its lifecycle work permit through
publication or rollback. Shutdown requires drain evidence from the same
kernel gate before collecting the live lease snapshot. The native registry
uses the reservation lock for publication, removal and snapshot iteration.
The snapshot adapter requires a guard from that table's reservation lock.
Shutdown and requester retirement refuse a foreign guard before using
a snapshot. Under the owning guard, the native traversal passes the row's
key and its lease's issuing identity to the checked collector. That
collector rejects a mismatch or repeated identity before cloning the
allocation, preserves the exact retained row, and refuses a final count
mismatch.
DashMap computes its length by summing the lengths read from each shard.
The reservation guard excludes both registry mutation sites during those
reads and the subsequent iteration. The shutdown theorem projects the
modeled live map through one in-range shard selector and proves that those
key sets partition the map. The sum of their cardinalities is therefore
the modeled table count. The shutdown theorem now indexes the count and
rows at separate observation points and proves those points select the
same history prefix when no mutation commits during collection. Production
holds the table's reservation guard across both observations. The adapter
still needs to connect the measured lengths and exact Arc retention to
that prefix. The row proof consumes the shard and observation point of
each retained entry. Under the guard's no-commit condition, it derives
that the entry's key and allocation appear in the full map at the end
of collection.
A lease removed before the snapshot has already drained, and no new
reservation can enter after shutdown seals admission. Verus checks that
the selection callback receives the kernel carried by the drain consumer.
The native adapter checks gate identity before invoking it. Its checked snapshot
consumer passes every selected allocation to callback sealing and forwards
that same sequence to async retirement. The listener task owns the native
handle and the only completion sender. It drops the pending accept future,
seals admission, and joins all connection tasks before dropping the handle
and releasing the sender. Every accepted connection also carries a
permit on its own lease's connection gate. The checked admission adapter
forwards the original accepted stream only with the issuing kernel and the
permit returned by that gate. The checked start adapter passes those same
operands and the selected lease to task creation after matching the permit
against that lease's connection gate. The task owns the matched lease through
its dispatch loop. A refused stream is passed to the close adapter
before the listener exits its accept loop. A connection owns its socket ahead
of that permit in Rust drop order and calls the checked close sequence on
orderly exit. The checked seal sequence requires the callback gate and the
connection gate to seal on the same lease before signalling shutdown.
Revocation waits for drained
callbacks, listener completion and all connection permits before removing
the registry entry. The wait takes the receiver selected from the exact lease
and carries the same allocation into the closure witness. The cleanup transition consumes both drain observations
and checks their gate identities against the same lease allocation. The
checked close sequence passes the close adapter's completion value into
the permit release or listener exit adapter. Native lock coverage, OS handle
close semantics, Tokio task-join semantics and eventual completion of
admitted workers remain adapter obligations.
The corresponding main-side shutdown fix is #2627.
The lease trace model represents preparation, publication,
callback admission, explicit revoke, requester retirement and restart for one
mount identity. Revocation, matching retirement and restart permanently close
that identity in the model. A verified consumer takes a runtime phase equal to
the trace prefix and proves the composed dispatcher returns no effect after
closure, even for authenticated writable access. Establishing that phase
relation under concurrency is a production refinement obligation.
The callback refinement uses the production liveness
and operation admission functions and preserves the supplied lease and operation.
The callback executor consumes a checked destination choice from the issued
lease and derives the store from the backing returned with that choice.
The scope fixes the mount ID, requester identity and logical target at issuance. The backing captures the principal store,
runtime home and mutation lock at issue. Volume queries use that home.
Filesystem operations preserve the issued target, lease, operation and access
class. The checked backend selector routes only writes on the system owner root to
the admin projection. All other filesystem calls keep the exact issued owner,
workspace branch or subtree target. The production admin projection uses the
captured runtime home. The checked backend handoff retains the exact
backing supplied with that lease and pairs it with the selected operation.
The streaming range-write adapter checks the admitted extent and bounds
materialized zero fill by the callback byte budget. Each replacement read
selects a contiguous patch, original-file or zero-filled span. The Verus
consumer composes span selection with patch slicing to check the original
request bytes, and composes span selection with cursor advancement to
check progress and the final extent. The production reader uses those
checked functions. The original-span adapter forwards the selected source,
cursor and length to the read and returns bytes only if the returned length
matches exactly. Original-byte provenance and atomic publication against
the same immutable file still require refinement.
The system projection's live and recovery paths share a checked namespace
predicate. On the spelling supplied by the platform adapter it rejects
noncanonical paths, excluded paths, and ancestors or descendants of the
protected component names. Platform case folding, exclusion classification,
and directory-handle operations remain adapter obligations.
The production receipt publication checks the exact pending edit marker
when replacing it with the active receipt. The checked sequencing returns
success only after replacement and flush both succeed. Crash durability still
depends on the exact-match catalog operation, flush semantics and replay.
For non-rename recovery the checked receipt decision stops before host repair
or intent retirement if the observed catalog transition is unexpected. An
unchanged edit only clears its intent. A repaired edit publishes the active
receipt for that intent after the native repair completes.
Directory removal recovery uses a checked selector for the observed native
operand. A mismatch with the recorded directory identity withholds that
operand. Unix pathname stability until removal and Windows captured-handle
deletion semantics remain native obligations.
Recovery staging cleanup uses a checked decision that withholds any operand
still catalogued as durable content and preserves the exact uncatalogued
operand supplied by the native enumeration. Staging scope enforcement and
catalog stability across removal remain adapter obligations.
Rename recovery invokes the host move only after the checked catalog
classifier observes the committed source and destination identities. The
checked host handoff reports success only after the adapter succeeds for
the supplied operands. The native adapter's checked branch only selects a
move with the captured source handle and an unchanged destination. It
recognizes an already-completed move only when the source is absent and
the destination has its stamp. Identity observation, path stability during
the syscall, and the move itself remain adapter obligations.
On Unix, a checked sequence requires successful syncs of both captured
parent directories after a new move or recognition of an earlier move.
The filesystem's sync semantics remain a durability assumption.
Owner conversion, filesystem construction, confinement,
host filesystem operations and worker completion require further refinement.

The remaining proof must establish that publication, enumeration of affected
leases, profile transitions, callback observations and worker completion refine
those events under concurrency. Restart in this model discards process-local
authority; recovery must prove that no old listener, worker or credential can
admit an effect in the replacement daemon. The backing volume described by
`VolumeInfo` is a distinct target from the mounted subtree.

Status, sync and revoke use the same checked management lease selector.
The management dispatcher also uses a checked capability combination:
read-only grants permit cross-owner status and read-only issue, while sync,
revoke and writable issue need write or full mount authority for cross-owner use.
It preserves the observed lease and requires either cross-owner authority
or matching immutable requester identities. An unresolved requester
confers no owner-local authority. The directory lookup and the capability
observation still require production refinement.

The administrative sync worker projects the public mount ID, lease, target
and backing together from the destination it receives after admission.
The checked sync step uses that target and backing for the flush. Success
requires bookkeeping on the same projected lease and returns its mount
ID. A flush error is returned unchanged. Native projection and permit
ownership link this step to the exact registry allocation. The host
barrier and restart proof still have separate obligations.

For administrative sync, the checked audit contract preserves the captured
requester UID even if the subsequent directory observation no longer admits
lease selection. The production pre-dispatch durable append still resolves
the alias at emission. Closing the audit dependency requires integrating
the pinned attribution in that caller and tracing the stored row through
append and replay. The checked selector alone establishes no durable row.

Explicit revoke seals its
`RuntimeWork` gate. The gate counts admission under a mutex. The close
future registers for notification before observing the drained state.
Administrative sync and filesystem callback dispatch move their owned
callback permit into the same worker as the selected effect and its
serialization guard. The checked worker contract preserves that pair
through invocation of the sink. Volume queries carry the callback permit
with the issued backing and use no serialization guard. The checked worker
composition returns that exact backing to the volume reader only when the
retained callback permit and fresh effect permit match the selected lease.
Callback and backend entry sample expiry under the same work-gate mutex
that counts admission. The checked transition preserves the count when the
gate is sealed or the lease has expired. All three workers use checked
dispatch that invokes the selected target
only while holding a fresh effect permit from the same lease. The
blocking closure owns the lease allocation. Both the effect payload and
the admission call borrow that one allocation. At backend entry, the
worker checks that the permit belongs to the gate in the payload's lease.
The verified dispatch invokes the backend only when that comparison
succeeds. A mismatch produces the stale-lease response.
The composition with the checked state gate rejects a queued sink after
sealing. If sealing follows backend admission, the checked composition
allows the selected sink to finish while both admissions remain counted.
Neither sealing nor release of the effect permit alone produces drain
evidence. If other permits remain, releasing this worker leaves their
count unchanged and withholds the acknowledgement until they drain.
Dropping the async waiter leaves the guards with the worker. When the
scheduler discards the queued callback after sealing, its counted release
leaves peer permits in place and invokes the drain notifier if it is last.
Mutation accounting is released before its counted callback permit.
Revocation waits for the counted work before conditionally
removing the same lease instance from the registry. The checked gate
produces a drain observation only when it is sealed and empty. The
checked worker composition uses the runtime's release transition for both
permits. When no peer remains, the final callback permit release invokes
the drain notification. The runtime uses this checked transition under the
same mutex as admission and drain observation. Tokio's notification delivery
remains an assumption.
The runtime binds the drain observation to the specific gate, and removal
requires the observation for the lease being retired. The administrative
success response takes its mount ID from the completed revocation receipt.
Explicit revoke captures the requester's storage identity before management
admission. A signed request retains the transport UID. Under one directory
read guard, verified map selection requires the captured UID to match both
directory maps, or the captured profile-only alias to remain unregistered.
Lease selection uses that observation and retains the matching registry
allocation. The shared drain entry takes a sealed lease value produced by
calling the seal operation for that allocation. The blocking scheduler
receives the exact resources and counted callback permit in one queued
value. Its worker borrows the permit while it acts. The directory and
registry adapters, Tokio scheduling and Rust destruction semantics still
carry obligations beyond the checked control flow.
The receipt proof carries the selected listener's raw channel observation
through exit classification and both drain checks. On Windows the same
checked decision requires the endpoint absence witness to name the retired
lease before either drain can authorize cleanup. The native adapter supplies
the allocation comparison. A channel value cannot
authorize cleanup, even when both gates are drained. On orderly shutdown
the listener uses the checked operation that closes the endpoint before
releasing its exit sender. The native adapter supplies handle destruction,
the channel result and the gate identity comparisons.
Administrative sync takes its success ID from the selected lease only after
the backend reports success. The composed proof acquires fresh admission
through the production worker before calling the checked flush and receipt
helper with that lease's target and backing as separate operands.
The backing lock is checked independently. A backend error propagates
without an acknowledgement. The proof requires the completion callback
to run on the exact worker lease for a successful receipt. The native
callback clears that
lease's dirty flag and renews it while the worker still owns admission
and serialization. Native storage completion and atomic updates supply
those observations.
The worker composition checks that a missing permit or a refusal from
the gate identity comparison yields no sync result. A successful receipt
requires backend success and the completion callback on the same lease.
Resource cleanup checks that the entry still points to the drained
allocation while holding the issue lock. A delayed retirement skips both
path cleanup and registry removal when another allocation occupies the key.
The checked transition retains the lease and its mount ID through selection
and cleanup. It releases the registry slot only after cleanup succeeds.
The drain and restart proof carries the registry observation through that
same production function. An absent slot completes idempotently and a
replacement returns the original refusal. Only the selected allocation
can require either cleanup or removal, and removal is reached only after
cleanup succeeds.
The adapter relies on allocation identity and the issue lock covering both
path cleanup and registry removal.

| Lifecycle boundary | Production binding | Remaining proof obligation |
| --- | --- | --- |
| Publish | `Issue::install` holds the issue lock across registry insertion and listener startup. The production scope check requires matching mount, reservation registry and requester identities. The checked reservation transition transfers the exact selected allocation and its prepared listener together on a matching claim. The checked installation step calls the registry adapter before the listener startup adapter with the same allocation. | A refused reservation returns the exact prepared listener and the checked finish step rolls it back before returning the refusal. Checked preparation preserves bind errors and selects directory-only cleanup when no handle was returned. It returns the exact bound handle to rollback after failed endpoint validation or manifest creation. Relate issue lookup, native map and scheduler behavior, and filesystem adapters to the checked publication event. |
| Admit and finish | `execute_operation`, `execute_volume` and `sync_lease` pass the owned callback permit to the same checked handoff and acquire fresh effect admission inside the checked worker from the payload's selected lease. The checked call requires a matching permit before handing the held guard and destination to the sink. The handoff forwards the original payload to the scheduler adapter. Filesystem operations and administrative sync require the issued backing's mutex for serialized effects. Successful callback writes mark the lease dirty, and successful sync clears it. Reads and backend errors leave the flag unchanged. Administrative sync emits a receipt only after the flush succeeds. `Drop` releases both permit types. | The checked trace assumes that the scheduler adapter keeps the payload with the queued task when the caller drops the join handle. Relate Tokio's queueing, cancellation and Rust destructor behavior to the counted transitions. Relate the backend's completion result and atomic status update to the checked decision. |
| Acknowledge | `retire_lease` waits for the callback drain, native listener sender closure, and the connection drain. `remove_retired_lease` checks both native drain witnesses against the selected allocation. The listener closes its endpoint before dropping the sender. The checked listener observation rejects channel values and returns the selected lease only on sender closure. Cleanup requires that lease to match both native drain witnesses. The administrative reply takes the receipt's mount ID. A registry miss can acknowledge an already completed retirement, while a replacement allocation refuses acknowledgement and receives no cleanup. A selected registry entry must report successful conditional removal before the runtime can acknowledge it. | Relate Tokio channel and task behavior, endpoint destruction, and registry locking to the checked count and identity conditions through concurrent retirement. |
| Restart | `new_mount_authority` gives native boot fresh tables. A stale manifest cannot supply an entry, and the fresh listener uses the credential for its newly issued lease. | Relate production boot and the local transport to the model, including old process exit and the credential comparison assumption. |

Process-projection rollback uses the same checked snapshot sealing step as
shutdown. It captures the branch, owner and shared leases from the rollback
record, seals every captured lease before awaiting a drain, and attempts
retirement for each. A failed resource cleanup leaves its exact sealed lease
available for retry while peer leases are drained. The scheduler, registry
observations and filesystem operations remain native adapters.

The drain adapter registers its waiter before reading the count. The checked
release transition calls the supplied notification adapter when it releases
the last permit on a sealed gate. The Tokio regression observes the actual
wakes of two waiters after a third waiter cancels, before polling either
remaining waiter again. The checked drain loop covers any starting permit
count and invokes the notifier on the final release from a nonempty sealed
gate. Delivery for arbitrary scheduler interleavings remains a platform
refinement obligation.

For a successful mount reply, the checked composition passes the original
lease, request identity and payload to a transport poll only after the open
gate and current deadline observation permit it. It then forwards the
transport result unchanged or obtains the terminal refusal from the
denial adapter. The native caller maps that refusal to permission denied
and supplies the mapped gate, clock sample and socket poll. The proof
passes the supplied clock sample and bound reply poll to the same checked
observe-and-poll operation used by the native expiry adapter under its
mutex. A sealed gate leaves the deadline untouched. An expired observation on an open gate
clears the monotonic cutoff and withholds the reply.

Administrative Sync's native worker passes the lease's selected backing
to the checked store handoff. It refuses an absent store and forwards the
retained reference and target to the flush adapter. The receipt consumer
composes that handoff with the checked success decision. The native adapter
borrows the durable engine directly from the retained runtime store. Store
assembly and finalization construct the content and KV projections from
clones of that engine. Owner root, workspace branch, Fleet shared and
principal home all use this engine-wide barrier. The target still identifies
the lease, mutex and permit that authorize the request and selects the
workspace or filesystem error format. The durable engine runs its authority
flush and index checkpoint before the worker clears dirty state and renews
the same lease. The checked sequencing helper hands the exact mutable
engine state returned by the successful authority barrier to the index
checkpoint. An authority error propagates before checkpointing. Physical retention
through each crash cut remains a durability premise.

The checked admitted-sync trace runs the retained-store flush after the
gate seals, while both the effect and callback counts still prevent a drain.
The selected allocation receives bookkeeping only after the authority
barrier and index checkpoint succeed on the retained store. An absent
store or either storage error produces a refusal. Both permits release
before the sealed gate can report zero outstanding work.

Before handoff, the waiting future owns the callback permit. A checked
count trace keeps the gate occupied while the caller waits for the backing
lock and releases that count on cancellation. The native regression holds
the backing lock through both observations and checks that cancelling the
future lets the sealed gate drain.

After handoff, the queued task owns the same lock and destination and
borrows its callback permit while running. If retirement seals before
fresh admission, the checked acquire-and-run returns no effect result and
sync returns its stale error. The retained callback then releases before
drain can be observed. Native regressions cancel the waiter on either
side of effect admission. The checked traces rely on Tokio retaining the
queue payload, Rust dropping the permit at the specified lifetime boundary,
and the gate notifier waking a registered drain waiter.

The acknowledged-revocation restart regression
now obtains the management sync receipt through the native kernel router
before retirement and process exit. It checks recovered bytes, refusal of
the old mount ID before and after replacement, and a management sync
receipt for the fresh ID. This is process-restart evidence for principal
and system-owner mounts. Later retirement also runs before process exit,
so this fixture does not isolate the earlier sync barrier from retirement.
The separate management-only restart fixture exits after the sync
acknowledgement with the mount still published, without revocation or
orderly shutdown. The reopened kernel checks the recovered owner root
and bytes, refuses the old mount ID and credential, and accepts sync on
the replacement. This exercises abrupt process exit for principal and
system-owner mounts. The OS can retain cached writes across process exit,
so physical power-loss persistence still requires the storage proof and
platform qualification.

The checked receipt-to-reclaim composition requires a successful
authority barrier and checkpoint to certify the journal and arena of the
selected backing. Given the reclaim copy and namespace recovery contracts,
reopening after any modeled reclaim cut and any finite sequence of
interrupted recoveries preserves that certificate. Connecting the
production barriers and reopen observations to these premises remains open.
The named-volume composition takes separate namespace and byte-barrier
observations. A successful receipt requires both for the selected
backing, and the recovered certificate follows those bytes. The native
filesystem and device still supply the persistence observations.
The ext4 explicit-flush scenario stages a record without a root
commit and calls the same durable-engine flush used by management sync.
It captures block prefixes through the flush acknowledgement and checks
that the staged record is present after acknowledgement and both
preexisting owner roots remain intact. The second reopen repeats the
same checks and refuses any further footer repair during volume open.
This fixture isolates the storage flush from mount retirement and
orderly engine drop. The native process-restart test covers the management
request, permit, and response path separately.

The listener cancellation regression holds an admitted filesystem mutation
inside the native worker, drops the serving future and drains its accepted
connection while the worker is still held. It checks that the worker
retains the backing mutex and mutation count and that revocation waits
until the worker finishes. The Linux native containment job runs the full
storage mount suite. Both Windows filesystem matrix targets select the
cancellation regression explicitly.

The replacement kernel and the restart test fixture use the same
`new_mount_authority` constructor for empty lease and pending issue tables.
The constructor accepts no persisted mount data. The checked constructor
gate returns the original tables only after both
emptiness observations succeed. Boot fails if either observation fails.
The native map and its emptiness checks supply those observations.
The reclaim-restart theorem uses the checked native inspection handoff
before observing those tables. An inspection error is carried through
without a management lookup. A successful handoff forwards the exact
recovered store and singleton before the first lookup in the checked
empty tables. The native boot regression preserves a projection launch
and a role receipt and passes the receipt's mount ID to management sync
on the assembled kernel, where the ID is absent. This evidence covers
the first management lookup before a fresh publication. It leaves
native endpoint identity and later allocation to the generation and
provider-specific proofs.
For FSKit, the production durable encoder uses 26 ASCII digits and
lowercase letters. Equality of its complete output implies equality of
all 128 UUID bits. ASCII case folding leaves those outputs unchanged.
A retained legacy name has 22 bytes, preserving separation from a
durable name in the same directory under ASCII case folding. The native
adapter still has to bind the compared directory and name to the
filesystem entry at bind, lookup and retirement.
The FSKit provider's validation calls the checked gate with the path
resolved for the lease UUID and the offered callback path. The gate
requires a matching path and calls the native metadata adapter on the
offered path. Success requires the observation to identify a socket
owned by the current UID with mode 0600. The native adapter supplies
exact path comparison and a non-following leaf metadata observation.
These observations apply at validation. Persistent namespace identity
and custody between validation, connection and retirement remain
separate proof obligations.
The retirement composition uses a recovered watermark at or above the
retired sequence and a replacement sequence above that watermark.
It derives distinct durable names and passes the retired resource and
endpoint to the same cleanup path selector used by the kernel. This
establishes which endpoint cleanup requests under the same-directory
name model. Native binding and removal must still refine that model.
Mount preparation passes the exact callback path to the native
exclusive binder. The checked call preserves its listener or error,
and the failure continuation receives that exact error. On Unix the
native bind leaves an already occupied path in place. On Windows the
first pipe instance already claims an exclusive name. The failed-bind
continuation cleans only the attempted lease's resource directory.
The checked retirement operation invokes removal on the exact path
selected by the retiring allocation. It permits retry when the adapter
reports absence and forwards any other error before manifest cleanup or
acknowledgement. The native adapter's lookup and unlink must still refer
to the same filesystem entry throughout the operation.
The restart test checks the successful management revoke response before
exiting the old process.
Its management fixture injects a registered device stamp at the management
router boundary and checks the reply's request ID, request owner, principal,
and device registration. The signed-wire handshake remains outside this
fixture. The replacement
kernel starts through `Kernel::boot_configured_in_home`, the daemon's
kernel boot entry point. The test leaves an old manifest on disk and
checks that both tables
start empty, the old endpoint stays unavailable, and a fresh writable
lease rejects the old credential. Issuance creates a fresh random token, and callback
authentication compares its hash against the hash on the issued lease.
Before publishing a new mount, the restart regression sends status, sync
and revoke for the old ID through the management router. Each returns the
correlated missing-mount error, and both mount tables remain empty. The
same old-ID requests still fail after publication, while a status request
for the new ID succeeds. Both the production restart regression and the
composed Verus consumer carry the ID returned in the retirement acknowledgement
into the new kernel's management lookup. The Verus trace connects the
empty-table check to refusal before publication.
The native boot sequence acquires the home singleton, opens recovered
storage and inspects retained process launch records before binding the
local management endpoint. The checked recovery handoff returns the same
store and singleton handle after inspection. On a failed recovery the
handoff returns the error without invoking the scanner. The reclaim
composition carries the acknowledged journal certificate into this
handoff after any finite trace of supported interrupted recovery steps.
It assumes the native opener returned the store corresponding to the
selected recovered image. The certificate remains about the recovered
journal and reachable objects through inspection and into assembly. The OS can queue a connection before kernel
assembly finishes. The shipped daemon claims the listener and starts its
accept task only after the kernel has installed the fresh tables and returned.
An integration test starts that binary twice and uses signed management
ingress. It checks stale ID denial before the first mount issue and
observes the old endpoint absent or stale. The replacement callback denies
the retired credential and accepts its own. This exercises the Unix
process-exit path after acknowledgement. The platform transport ordering,
live retained providers and physical power-loss cuts require separate evidence.
The same regression sends all ten supported callback operations using
the old credential against the replacement listener over both wire
versions. Each request returns the fixed unauthorized response. A composed
proof carries the refused request's identity and the failure built by the
production wire outcome constructor through V2 conversion and lease binding,
conditional on distinct credential digests. The replacement credential permits sync even
on the same V1 connection, and the original stored bytes survive.
The production management lookup passes the exact requested mount ID to
the live registry adapter. A miss returns no lease before requester
authorization can run. If the adapter returns an entry, the checked
helper passes that exact entry to requester authorization. The proof
assumes that the native registry adapter reports a miss for an absent ID.
Status and synchronization then require liveness of that authorized
entry. The checked decision propagates authorization errors, reports a
missing entry, and refuses a stale entry. A successful result contains
the same entry whose liveness was checked. Synchronization still requires
effect admission at the worker boundary.
Status renews the lease and renders metadata only while the same lease's
effect permit is held. The checked renderer refuses a missing or
mismatched permit. JSON construction, native pointer identity and
transport delivery remain adapter responsibilities.
Explicit revocation passes the exact authorized registry entry into
retirement even when the lease is stale. A missing entry or an
authorization error prevents retirement. The checked selection is
separate from the subsequent drain and cleanup acknowledgement.
After retirement completes, explicit revocation uses the same checked
receipt validator as shutdown. A match preserves the entire receipt
for the management response. A receipt naming a different mount returns
an error.
The management reply adapter invokes its success renderer with that
confirmed receipt, or its error renderer with the original failure.
Verus composes both decisions. JSON projection and delivery to the
requester remain native adapter responsibilities.
The boot theorem composes that lookup with the emptiness gate. On a
successful boot, a lookup of a previous ID before the first mount
publication returns no lease, provided the native lookup agrees with
the emptiness observation.
The checked issuance function returns the original token paired with the
digest computed from that token. The composition proves successful
admission on a live writable lease when hashing the returned token again
produces the same digest and comparison accepts equal digests. Checked
publication passes the selected state and token together to the manifest
writer. Success preserves the writer's receipt alongside the exact bound
listener. A failed write returns its error and rolls back that listener. Native
validation, manifest creation and installation refusal use the same checked
close sequence before cleaning the selected resource directory and endpoint.
The checked installation step takes that prepared pair. It returns the
receipt only when installation reports success. The reservation separately
proves that retirement before the claim refuses installation and returns the
same listener. The checked publication step requires the installation
adapter to return that exact handle on refusal, and proves rollback
receives the selected listener.
Native code supplies token encoding, state construction, manifest
serialization and the filesystem operations.
The checked callback gate runs that comparison only on a live lease.
The callback admission function carries the decoded request ID alongside
its decision for that exact operation and lease. The native dispatcher
reuses that ID when constructing either wire-version reply. Framing and
transport delivery remain native adapter obligations.
Composing the gate with operation admission shows that a mismatch on a
fresh writable lease cannot admit any operation, including a write.
The restart argument depends on termination of the old process and its
in-process workers, and on the token generator and hash assumptions.
The checked restart composition joins the admitted effect, callback workers
and connection handlers. It drains callbacks before connections and binds
both drain observations to the exact retiring mount ID and lease. The
native adapter also waits for listener exit before observing the connection
drain. The composition requires cleanup and confirmed removal for that
lease and rejects the old credential at a replacement listener under
those assumptions. The production credential check hashes the supplied
token and compares that digest with the replacement's issued digest. The
proof obtains the installed digest from the checked issuance helper, then
follows the original V2 request ID, credential and operation through
decoding and admission. Distinct digest bytes yield an unauthorized result
on the live replacement before dispatch chooses an operation.
The interrupted-drain regression exits the test process after revocation
seals the mount while an aborted caller's worker is paused before backend
effect admission. On reopen, the old ID and credential are refused,
earlier synced data is present, and the interrupted worker's file is
absent. The replacement lease completes a new write. The test covers
principal and system mounts at this process-exit point. The fixture leaves
provider metadata behind. Power-loss qualification and all native
schedules remain separate proof obligations.

The Unix and Windows restart consumers carry the confirmed mount identifier from the corresponding
listener, callback and connection drain and exact registry cleanup
receipt into fresh-table admission. The Windows path also requires the
endpoint observation for that same lease. A failed receipt stops before
the boot lookup. If the receipt and boot gate succeed, a lookup that
agrees with the live-table emptiness check reports the confirmed
identifier absent. The status and sync liveness selector and the
explicit revoke selector each return their missing-lease error without
selecting a target. A companion proof shows that any finite sequence of
publications under other keys preserves the retired key's absence. It
uses the production install-before-listener-start helper and the two
management selectors for the lookup after the last publication. The
native registry adapter must still agree with the modeled insertion and
lookup. While holding the pending-reservation lock, the production allocator
uses the checked availability decision for the exact requested ID. A
pending entry rejects the ID before the live lookup. A live entry also
rejects it. These checks prevent simultaneous reuse of a pending or live
ID. The restart claim separately assumes the UUID generator does not
reissue an ID whose old registry entries disappeared when the daemon exited. The restart regression exercises the kernel router before and
after the first publication.

For the old credential on the replacement listener, the proof calls the
shared production reply builder for the selected V1 or V2 response. It
checks the protocol version, listener and
request ID, the `unauthorized` code and the exact diagnostic. The native
reader and proof use the same selector to map the decoded protocol number
to the request parser and reply version. Every other number is refused
before dispatch. JSON decoding and transport delivery remain native
adapter obligations. The checked admission of the decoded request
classifies an expired lease as stale, a live lease with a failed
credential observation as unauthorized, and a live authenticated
write-class operation through a read-only lease as read-only. The
admission retains the request ID. Native decoding, the credential
comparison adapter and reply delivery retain their own obligations.
The read-only path samples renewal under the deadline mutex while it
holds the selected permit. If the deadline expires before this sample,
or a replacement cutoff cannot be established, the sample leaves the
deadline closed and the callback selects the fixed stale notice. A
read-only reply requires both fresh admission and successful renewal.
A Unix callback regression observes a live V1 read-only refusal,
then injects expiry after the fresh permit is acquired and observes
the fixed stale V2 notice. A later V1 request on the same socket still
receives the stale notice. Every reply retains its request ID and
wire version. After revocation acknowledges the same mount ID, the
peer observes EOF without trailing reply bytes.
The production selection returns both failure fields and preserves the
fixed stale message supplied by the caller. A checked constructor
copies both fixed fields into the failure outcome. The composition
checks both wire versions, including the original request ID and the
live-deadline requirement on the resulting envelope. For a short body
write, the checked cursor moves past the accepted bytes. The next
modeled poll offers only that suffix to the issuing lease and
withdraws the poll after sealing, or after expiry for a result that
requires a live deadline. The modeled flush carries a full-frame
witness and checks authority for the selected lease again. The stale
notice composition rejects a count from any write observation with
a closed gate, including when the full frame would fit. The native
writer checks these fences before each transport poll. Ordinary
refusal traces use the live-deadline write and flush model. Only an
admitted completed flush returns the issuing lease. Pending polls add
no bytes, and a denied or interrupted flush returns no acknowledgement.
The ordinary read-only composition connects the selected V1 or V2
serializer, correlated request ID, original lease and the exact
length-prefixed output to that receipt. A transport error keeps the
already admitted byte count and emitted prefix in the modeled result.
An encoding failure occurs before any write observations are consumed.
Matching the modeled observations to native scheduling remains open.
The proof assumes native hash and token generation behavior and correctness
of the constant-time comparison.
After acknowledgement, the old gate remains sealed and empty for any
number of later attempts to admit a backend operation or poll a reply.
Before sealing, the checked reply classifier permits only the exact fixed
stale failure to bypass the idle deadline. Other failures, including those
with the same code and a different message, still require a live lease.
The production writer classifies both wire envelopes through the shared
checked method. The restart refusal requires a live replacement lease
and an open callback gate at each poll. The proof invokes the same
deadline transition as the native writer, using its sampled monotonic
and wall-clock observations. A closed callback gate leaves the deadline
unchanged. An invalid sample at an open gate expires the lease before
the transport callback can run. The native work guard spans the expiry
check and synchronous poll, and the expiry guard spans that poll.
Before writing, the connection actor compares its issuing allocation
with the lease carried by the bound reply through a checked selector.
A mismatch closes the actor before serialization or transport output.
A match returns the accepted stream borrow paired with the original
reply. The writer consumes that pair. A native test uses two distinct
lease allocations for the same owner and backing. It checks refusal
on the other allocation and preserves the selected stream, lease and
serialized reply on the issuing allocation. Native allocation identity
supplies the comparison, and the actor owns the accepted stream.
The proof relies on the native mutex and clock adapters. A successful
Unix write poll accounts for the bytes the socket accepted. Those bytes
can still be read from the peer's receive queue after revocation. The
backpressure regression leaves the peer undrained, observes a pending
body write after an admitted short write, revokes, and checks that the
peer reads exactly the admitted prefix followed by EOF. This exercises
one native scheduling boundary. For any supplied write transcript,
the model preserves the exact frame prefix and equates its length
with the sum of accepted counts in the consumed observations.
A pending poll contributes zero, and cancellation preserves the
counts already accepted. The refinement still needs to establish
that every production transport schedule supplies the corresponding
observations and that peer delivery respects this prefix.

The Unix callback actor owns the stream returned by the listener accept.
It does not split or duplicate the stream. The accepted socket carries
close-on-exec, checked by the local transport round-trip test. In the
pinned Mio stack, Linux sets that flag atomically in accept4. On macOS,
Mio sets it after accept and before returning the stream to Tokio. The
macOS test observes the returned descriptor. A process creation overlap
with the interval between accept and setting the flag remains an adapter
assumption. Across daemon exit and boot, the native regression keeps the
same old peer open, reads through EOF and exercises a separate connection
accepted by the replacement listener. Stream identities in the proof
denote socket instances independently of the OS descriptor numbers.

The pinned Windows named-pipe stack can report a write as accepted when
Mio queues an overlapped operation. Tokio's pipe flush does not wait for
its completion, and releasing the pipe wrapper can leave the submitted
write in flight. Application-level poll admission therefore establishes
the point of submission. Any future Windows delivery claim must also
account for completion of the submitted bytes and handle lifetime.
The public daemon currently refuses startup on Windows.
Prior filesystem effects and their recovery follow the storage durability
contract. The remaining refinement connects these runtime observations,
including worker permit lifetimes, to the verified lease trace.
