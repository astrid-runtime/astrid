# Hosted projection restart contract

Before admitting a new process projection, the broker observes the workspace,
owner and optional shared providers while holding the projection-cache lock.
The checked transition carries that observation result unchanged and sets the
cleanup fence exactly when the result is an error. Production installs a
fenced entry for rollback on error and releases the cache lock before awaiting
teardown. The checked reuse decision refuses a fenced entry both before
cleanup and after reacquiring the cache lock. A successful cleanup can
remove only the exact entry selected for teardown. The host process
observations establish liveness at the time of
each poll. Scheduler behavior and cache locking remain native obligations.

An undelivered projection retains its mount and the original shutdown
admission in one custody slot. Claim and abandonment both use the checked
take operation. It returns the exact pair and empties the slot, so a second
take cannot acquire either value. Abandonment passes that pair into the
teardown worker, which holds the admission until cleanup returns. A native
test drops the caller's runtime and observes that shutdown still waits for
the cleanup worker. The checked send decision returns the original mount,
kernel and admission to fallback if the channel refuses delivery. The
dedicated thread builds its Tokio runtime before signaling readiness.
A spawn error or a closed readiness channel bypasses the send and gives
fallback the original values directly. A required native test exercises
successful delivery, disconnection, and an unready worker through the
production adapter. It compares the identities of the delivered and
recovered values. A second required test injects runtime construction
failure in the worker and observes that shutdown waits for cleanup on a
live fallback executor. The readiness signal relies on the native thread and
channel semantics. The production guard wrapper passes the exact original
callback, guard, and completion function to the native closure builder.
The mount owns this callback while waiting for worker readiness. A native
regression polls the production close path with readiness withheld, cancels
it, then observes callback and guard completion through the drop fallback
with no delivery to the worker. The mount's drop fallback attempts a dedicated
thread first and transfers the original guarded callback with the checked
handoff. The checked executor decision gives that exact callback to the new
runtime when available, or to the fallback when construction fails. The
native fallback tries the captured caller runtime when available. The native regression drops an entered caller
runtime without polling it and observes cleanup and guard completion.
A second native regression forces worker runtime construction to fail and
observes cleanup running on the captured caller thread. Progress requires at
least one executor to be available. With no caller runtime and a failed
independent runtime build, the native regression observes the guard drop
without running cleanup or marking it finished. For kernel-owned cleanup,
that incomplete drop records interruption before releasing admission.
The composed proof follows the original
callback and guard from failed delivery through selection of the local fallback. The checked channel
decision returns that same guarded callback to inline cleanup if the worker is unready
or disconnects. The checked worker sequence
passes the exact received callback to execution and reports its exact
outcome. Both native worker paths catch callback panics before disposing of
their runtime. The detached worker logs failure and the waited worker returns
the panic payload. The composed proof follows that exact payload from
execution through worker reporting and the waiter's completion decision. The checked waiter accepts only an explicit success
report, returns the exact panic payload for the waiter to resume, and rejects
a missing report. After handoff, the callback owns the kernel and shutdown
admission through completion even when the waiter is cancelled. The async closure and scheduler behavior remain
native obligations.
Native mount teardown separately reports whether its work completed. For a
callback that returns an unsuccessful teardown, the checked guard decision
drops the original guard without marking it complete. A native kernel
regression drives the projection close adapter and observes that it retains the
failed cache entry. The retained shutdown finalizer reports the interruption.
The composed proof follows the unsuccessful outcome through the guard decision
and error classification to retained finalization with successful storage close.
The mount shutdown adapter checks the native lifecycle gate identity before
selecting and sealing a mount snapshot. The native adapter and the proof both
use the same checked snapshot operation, which seals exactly the leases that
the kernel registry returns before retirement. Native shutdown walks the sealed
snapshot through a checked cursor shared with the proof. The cursor advances
exactly once per selected allocation and stops at the end. A composed proof
visits every entry in the original order. The checked retirement recorder appends a failed
retirement or a receipt for the wrong lease, and a valid receipt leaves prior
failures intact. The composed proof checks that every rejected receipt becomes
an error in snapshot order. The checked selector refuses a drain
from another gate without running the selection callback. The native mount
regression observes the original lease and its resources remain live on
refusal, then retires them with the owning gate's receipt.

For explicit revoke, the captured-alias adapter keeps the principal directory
read guard held while the checked forward/reverse binding passes its requester
to live-registry selection. A native regression checks that the writer cannot
acquire the directory during the callback, and that a reused alias or missing
reverse row refuses the callback. Registry selection copies the requested
lease under the registry row read guard and checks its issued mount ID before
sealing.

The per-lease retirement adapter refuses a listener exit, callback drain, or connection
drain belonging to another lease. The native path uses the checked retirement
gate before registry access. The composed proof preserves the refusal for a
mismatched listener or a missing callback or connection drain. Listener exit
uses the receiver created for that mount. The listener owns its sender and
closes the transport before dropping the sender. In the pinned Tokio 1.53.1
watch implementation, the last sender marks the channel closed and wakes
receivers. The production observer supplies a predicate that rejects every
value, so only receiver closure can produce the exit observation. Linux and
Windows CI require the regression that delivers a value, checks that the
waiter stays pending, then closes the sender and checks the original lease.
These are the channel custody and closure premises for the checked listener
selector. Each work gate registers its Tokio Notify waiter before reading
the closing flag and active count under the gate mutex. A notification
only causes another observation; a drain receipt requires a sealed gate
with zero active permits. In the pinned Tokio implementation, each
Notified future captures the notify-waiters generation on construction.
The last release calls notify_waiters, which advances that generation and
wakes registered waiters. A release between the count observation and
the first await therefore either wakes the waiter or leaves a changed
generation for its next poll.
Native CI requires the regressions for an independently cancelled waiter,
the last release waking both remaining waiters, and a foreign callback or
connection gate being refused. A successful selected-slot receipt requires matching drain evidence, cleanup of the selected
lease, and confirmation of that lease's removal. The native regression checks
that each refusal preserves the registered allocation and manifest until all
three observations match. The native adapter runs one checked sequence:
remove or confirm absence of the selected endpoint, prepare the selected root,
unlink its manifest, and remove the directory. Each step must succeed before
the next can start. The sequence preserves the first failure and supplies the
same root to all three root operations. On Unix, endpoint removal unlinks the
socket path and accepts an already absent path. On Windows, endpoint removal
requires a successful absence probe and root preparation retires the private
transaction lock. The platform and filesystem operations are trusted adapters
at this boundary. After listener and connection drain, Windows waits for
a fresh observation that the named pipe is absent. The wait is bounded and
runs outside the reservation mutex. A checked gate forwards the exact
listener and connection drain evidence on success and preserves a failed
observation before registry access. A composed proof follows that gate
through the same lease's drain checks, registry selection and receipt.
The administrative response preserves the observation error for the
authorized request, and restart reasoning starts from a confirmed receipt.
Even after cancellation of the original waiter, a failed observation
withholds the receipt and leaves both admission gates sealed and drained.
Linux containment and both Windows filesystem jobs require discovery and
execution of the admitted-read cancellation regression.
Cleanup rechecks the endpoint before
retiring the private transaction lock. The composed receipt proof retains
a lock retirement error even when the endpoint is already absent. If the wait or cleanup reports a
failure, retirement withholds the receipt. The checked cleanup composition
proves the same outcome for a selected lease when the endpoint adapter
returns an error. Native pipe liveness and completion of cancelled I/O
remain platform obligations. The native revocation test retains
the same sealed registry allocation and manifest until a successful retry. The retry proof treats a missing endpoint as already removed,
then requires confirmed removal of the original registry allocation before
returning that lease's receipt. On Windows the retry proof also requires a fresh
successful endpoint observation before taking this path. If the slot instead holds a replacement allocation,
the checked retry refuses before either resource cleanup or registry removal. A successful Windows
endpoint observation does not replace this registry identity check.
The native test preserves the old manifest and the replacement's endpoint and
registry allocation. A worker finishing an already selected lease can acknowledge
an absent slot without further cleanup after a successful endpoint observation
on Windows. A fresh explicit request still uses its own registry lookup. For explicit revocation the checked
lookup and requester gate preserve the observed registry allocation through
selection. A missing row returns the not-found error. A present row requires
matching registered requester UIDs or admitted cross-owner authority. A
failed requester check returns its denial before selecting a retirement target.
A composed proof follows the initial request through the write-sensitive
cross-owner grant decision, requester lookup, and receipt rendering. It uses
the selected allocation for drain validation and cleanup even when the later
registry observation differs. A read grant alone cannot authorize retirement
of another requester's lease. The restart proof carries the acknowledged ID
from that same requester-checked path into the empty startup tables and the
old credential refusal. Native capability admission, registry and
principal directory lookups, and the timing of those observations remain
refinement boundaries.
A native test holds the callback open after cancelling its waiter and
checks that shutdown still waits. A separate native test drops the revocation
future after it has sealed the lease but before listener exit. It observes
the lease remain sealed until the listener resumes, retire without a second
request, and refuse a fresh revocation of the removed lease. A composed proof
uses the production work gates and permit-release operation to check that a
sealed gate with an admitted operation refuses a new operation and cannot
yield drain evidence. The proof accepts any initial count at both gates.
After the final callback and connection permits release,
the listener can use both drain observations and its own exit to retire the
same selected lease. The listener takes its retirement subject from the
checked close-and-release operation after dropping its socket and releasing
the exit sender. The cancellation proof now consumes that returned subject
and exit observation. On task cancellation the listener's drop handler
consumes the same socket and exit sender through the checked close sequence.
The verifier checks the guard's ownership transfer directly. Its first close
takes the original pair, and a repeated close has no transport to release.
The native regression observes connection and listener closure and checks
that an admitted worker still holds its permit until it finishes.
A composed restart proof carries the listener's actual retirement receipt
after waiter cancellation into the fresh boot's lookup of that same ID.
The same proof then checks that the replacement listener refuses the old
credential in either supported reply version, under the distinct-credential
digest premise. Unsupported protocol versions yield no reply from this path. The transport
composition requires the replacement work gate to remain open and its
idle and wall-clock deadlines to be live before handing the exact refusal
to the writer. This observation cannot renew the deadline. The reply framing
proof consumes the listener-bound refusal and the result of the selected
serializer. A
flush requires the complete bounded frame with the exact computed prefix
and body, and uses that same listener as its subject. The production writer
uses checked dispatch to send the exact envelope to its version's serializer
and take that serializer's result. The checked production frame constructor
keeps those same bytes and derives the prefix from their length, rejecting a
serializer error or an excessive length before any write. The model assumes
Serde's byte-level encoding and the reported native write counts. The checked
partial-write trace accepts any nonempty strict prefix of the length field
under a live deadline, preserves the exact unconsumed suffix, and refuses
the next poll after idle expiry even with the work gate still open. The
body trace checks the same boundary after the entire length field and any
nonempty strict prefix of the body have been accepted.
Native writer regressions park after either a one-byte prefix write or a
complete prefix and one-byte body write. Expiry then prevents further
transport writes and flushes.
A composed poll proof also checks both credential-refusal wire versions:
the original listener and envelope reach the transport only with an open
gate and live deadline, and the terminal denial is returned otherwise. A native regression observes
that the deadline mutex is held through the synchronous callback, released
afterward, and that the same operation neither polls on expiry nor changes
the wall-clock cutoff. A second native regression checks that the work
gate mutex spans the synchronous poll, releases afterward, and prevents
any subsequent poll after sealing. A separate native writer regression checks
that an expired lease can send only the fixed stale notice in either wire
version while its work gate is open. A different notice and a sealed gate
prevent the writer from emitting any bytes. The checked framing consumer
likewise allows a complete flush after expiry only for the exact fixed
notice and an open work gate.
Linux formal CI and both native Windows filesystem jobs require this test.
The Windows jobs also require retry after partial cleanup and retry of
manifest-lock retirement through the reconciled checked cleanup path.
A failed endpoint observation returns its original error before either step.
The native subprocess regression drops the revocation waiter with the
listener paused, lets the listener finish, exits the first process, and
boots a fresh kernel. It checks that the retired ID is unavailable and
that the replacement listener rejects the old credential over both wire
versions for every callback operation, for principal and system mounts.
On a persistent connection per version, each refusal echoes the unique
request ID and the fresh credential then succeeds on that same connection.
Native socket closure, channel semantics, scheduling
and eventual progress remain refinement obligations. If the cleanup itself is dropped or
panics before completion, the guard records interruption before release. The checked
release function records interruption while the kernel is still held,
drops cleanup's kernel reference, and then releases the original permit. Ordered
shutdown reads that observation after draining and preserves the error in
retained finalization. The verifier checks the production classification
and composes it with mount and MCP drain, pack, and close outcomes. A separate composition
keeps the exact mount error after a peer retires and distinguishes successful
storage finalization with an earlier failure from combined failures. The same
composition carries the complete ordered error list from an arbitrary sealed
snapshot, including mismatched receipts, into retained finalization. A native test drops an unpolled fallback executor
and exercises this error through the finalizer. Eventual native cleanup
after losing that executor remains a refinement obligation.

The Unix daemon holds the home singleton while inspecting retained projection
launch records. The checked boot handoff first requires successful store
recovery, then passes the bound run directory to inspection while retaining
that singleton. A whole-root inspection error is returned before kernel
assembly or listener binding. Successful inspection forwards the exact
recovered store and singleton. An absent root is admitted after checking for
redirects. An existing root requires a usable mount snapshot on Linux and
macOS, a private directory and successful enumeration. Individual retained
records may still be deferred or preserved. The boot handoff does not
establish stale-authority isolation for those records. The Windows recovery
adapter is exercised by native tests.
Production Windows daemon startup is outside the currently supported boot
paths. The checked identity decision requires version 3, the exact
UUID parsed from the canonical root name, a daemon PID above 1, a valid
start identity, and equality to the observed native directory identity. The
writer captures the prepared workspace, owner, and optional Fleet shared
directories before issuing leases. Checked construction preserves each
captured identity in its original role. The
adapter supplies the UUID parse, start-identity validation, and native
directory comparison. It obtains the directory identity and opens the
bounded record under the same directory handle or Windows path guard. The
Unix reader requires the full named parent to exist and checks that the
opened receipt belongs to that parent's mount before reading its bytes. If
the record matches, the checked confirmation passes that exact identity to
the native recheck and preserves its result. The recheck reopens the named
root and compares it to the identity from the held read. Unix identity and
inventory lookups require the full named directory to exist. The checked
inventory decision passes the recorded root identity and exact expected entry
names to the native adapter. Reclamation preparation requires a positive match
from that adapter. The checked boot decision classifies the host observation as
an exact start-identity match, a different identity, an observed absent PID,
an exited original process, or an unavailable lookup. An absent PID requires both a missing start
identity and a positive absence observation for that PID. On Unix the
adapter accepts only an explicit kernel no-process response to signal zero.
Windows supplies the creation identity and signaled state of the same
process handle. If that observation is unavailable, replay treats the PID as
absent only after a system-wide process snapshot reaches the end without
listing it. Snapshot acquisition or traversal failure preserves uncertainty.
The checked decision attributes handle-based exit to the original daemon
only when that identity matches. Both platforms supply point-in-time
observations. The checked mountpoint observation calls the native adapter with the recorded
root, relative name, and exact child identity. It distinguishes a positive
match, a mismatch, and an unavailable lookup. The Unix adapter opens the
child relative to the verified root and checks the mount boundary. The
Windows adapter opens the child relative to the guarded root, rejects reparse
points, validates its private ACL, and compares the native file ID. Missing
or failed observations supply no identity match. On Linux and macOS the boot scanner takes a
mount-table snapshot before opening the retained root or its record. The
checked read gate invokes the reader on the exact retained root only if
the snapshot reports both paths absent. The checked exact-path lookup reports absence, one mount, or a stack from the number of rows whose decoded path bytes equal the requested path. The subsequent checked probe
decision requires observed absence for workspace, owner home, and the
optional Fleet shared path when present. It also requires a successful
observation that no mount is rooted anywhere in the retained projection's
subtree. Mounted, stacked, and unavailable observations withhold the checked
callback that runs direct directory probes and prepares reclamation.
The callback receives the same retained launch record that supplied the
applicable role set.
macOS obtains the snapshot with the nonblocking kernel mount-table API.
The checked read passes the reservation and matching byte count to the same
native read callback. It gives the prefix adapter that callback's buffer and
exact returned count only when the count is positive and below capacity.
The native boundary supplies the kernel's initialized prefix and implements
the vector length change. The checked retry selects the first admitted
snapshot or preserves an observation error. Four incomplete reads withhold
the snapshot.
The checked projection sends every row of that first accepted snapshot,
in native order, to the Darwin decoder. One row error withholds the
entire snapshot. The checked observation preserves the first native read
error or a decoder error from the selected complete snapshot. Exhausting
all four attempts with incomplete reads yields a distinct error. The native
adapter supplies the initialized records. The
decoder copies the exact mount path, resource and filesystem bytes before
each field's first NUL and refuses unterminated fields. The checked row
decoder then binds the observed path and optional FSKit resource to those
same fields and only emits a resource for the recognized filesystem type. The
checked FSKit lookup attributes ownership only to the unique row at the
exact mount path whose source equals the recorded resource path. Linux
requests `/proc/self/mountinfo` through the checked snapshot reader and
frames those exact returned bytes with a checked newline scan. Read
errors are preserved. The kernel supplies the native bytes. A successful
read represents every complete row in order and withholds the whole table
if any row fails to parse. The checked table decoder connects the observed
rows used by recovery to those exact native byte ranges. The checked production row decoder binds the mount
and parent IDs, decoded mountpoint, sharing flag, and optional FUSE source
to the same row. It validates the six fixed fields, the decimal device
pair, the first standalone separator, and exactly three suffix fields.
Path decoding preserves ordinary bytes and decodes the four kernel escapes,
while refusing relative paths and malformed escapes. Mount, parent, and
shared-group IDs use checked nonzero decimal conversion. The optional-field
scan rejects empty fields, malformed shared groups, and duplicate shared
fields. The FUSE source is exposed only for an accepted filesystem type
and a decoded mount root of `/`. The checked Linux lookup returns a mount
ID only from the unique row at the requested path and with the requested
FUSE source. The separate attachment lookup requires one child row and
one distinct, nonshared parent row with its recorded ID. A checked scan
also visits every observed row for subtree ownership and rejects whenever
the native path predicates report an unowned descendant. An empty owner
set uses that same scan to establish subtree absence. The native adapters
supply observations that can change after a read and supply no detachment
authority. Each Unix reclaim mutation boundary check invokes the native
table reader again and passes the one returned snapshot and the same selected
projection to the parent, reclaim-path, and drained-checkpoint predicates. The
checked relocation dispatch forwards the selected parent path and identity,
source and destination names, and recorded root identity to the native
directory move. It acknowledges success only after the post-move boundary
check succeeds. The platform adapter checks identities through open
descriptors and validates the moved name after the native call. The checked
deletion dispatch passes the selected directory and recorded identity, leaf,
and expected child identity or contents together. Receipt deletion keeps
workspace, owner, optional shared, and launch record bytes paired with their
own names. The platform adapter checks the recorded identities or contents
at the native filesystem boundary. For terminal retirement the checked sequence
passes the same selected parent to intent removal, its durability sync,
checkpoint removal, and the final sync. On Unix, the native sync adapter validates
the recorded directory identity on the same open descriptor it flushes. The checked terminal
gate passes the selected target through the initial parent sync, the
root-absence observation, and record retirement. On Unix, both the
original and relocated names are checked under that selected parent.
Before the broker releases the provider
launch envelope, it persists the provider's process identity and lease UUID.
Boot runs the checked provider receipt decision on the decoded schema, requested
role, projection UUID, held directory binding, nonzero lease UUID, and process
identity shape. Only a validated receipt reaches the same checked process
classifier used for the daemon. For brokered Linux projections the provider
uses the lease UUID in the FUSE source. The checked match requires the expected
source bytes on a single exact mount row. The native decoder uses a checked
decision that supplies source evidence only for root mounts of the exact
`fuse` and `fuse.astrid` filesystem kinds.
On macOS the same checked comparison uses the exact private lease resource
path selected when the lease was issued. The snapshot decoder checks the first
NUL in each fixed-width mount field and rejects a missing terminator. A
checked row decision requires an absolute mount path and supplies FSKit
source evidence only for the exact `astridfs` kind and an absolute source. The native adapters supply the observed source
bytes and identify whether a second exact row exists. The source is a label
observed in a mount snapshot. It supplies no stable
handle or proof of custody for detachment. The checked process-set decision requires positive evidence that the original
daemon, workspace provider, owner provider and applicable Fleet provider are
gone. Missing, malformed or unreadable receipts cannot satisfy that decision.
The native process lookup supplies point-in-time
evidence. All retained resources remain in place. Verified provider custody,
physical detachment and restart-time removal remain open. On Unix, after observing process
exit and a mount-free subtree, the adapter checks emptiness through each opened
original child directory, relative to the recorded private root. Missing,
replaced, nonempty, or cross-mount directories supply no positive evidence.
On Windows the guarded relative directory open rejects reparse points. The
adapter checks private ACLs, compares the full file identity and reads the
directory through the same handle. The checked emptiness decision passes the
recorded root identity, child name, and child identity to that adapter. It
requires a positive observation for every applicable role on both platforms.
The root inventory comparison uses the same held directory for its native
identity and its name enumeration. It requires the launch record, the
workspace and owner mountpoints and their provider receipts, and includes
the Fleet mountpoint and receipt only for Fleet projections. The native
adapter compares raw names and checks each expected entry was observed once.
The checked preparation gate combines process exit, original empty mountpoints
and an exact root inventory. It passes the selected record to the last path
observation, which on Linux and macOS checks the intent path and both projection
subtrees against the mount snapshot. Only a positive response passes the same
record and selected parent to intent persistence under the home singleton.
The native persistence adapter returns the recorded projection only after the
intent write or matching-record fence succeeds. On Windows this receipt also
requires the ordered move to succeed. The checked replay handoff consumes the
projection supplied by that receipt. A persistence error is preserved and the
replay callback is skipped. The private projection writer fences the file
and parent on the selected backend. An exact
retry reuses the record and a divergent record is refused. The intent survives
changes to the projection's own namespace. When boot reopens the bounded
intent, the checked root selector passes the sole observed name to the
production launch-record reader. It refuses to select a path when both names
are present or both are absent. The checked byte comparison classifies that
validated root as prepared or moved only if the launch bytes match the intent.
On Windows the checked sequence forwards the same parent and record to the
move only after the intent writer succeeds. A write failure returns its
original error before the move. Windows moves the captured handle to a
deterministic sibling name without replacing an occupant and fences the parent
namespace. A replay reports a moved root only after the parent fence succeeds
and the native adapter re-observes the same projection and intent. A prepared
root returns without a fence. The checked move-replay sequence preserves the
first observation or fence error and reports the explicit refusal if the
second observation finds a changed root. Unix retains the observation path. Windows replay
uses the matched retired root to open each expected mountpoint relative to
its retained handle. The checked role selector preserves each
directory's recorded identity. A child with that identity can be removed
only by the native empty-directory operation. Already absent children allow
retry, and the root namespace is flushed around the batch. The launch, provider,
and reclaim records survive the operation. After the root fence, the adapter
lists the remaining names on the same captured root. It commits a private
mountpoints-removed record beside the root only if the retained inventory
contains exactly the applicable launch and provider records and the private
empty transaction lock. That checkpoint stores the exact receipt bytes after
rechecking process exit. Replay checks the original and retired names relative
to the recorded parent. The checked decision allows removing a present root
only with its matching reclaim intent. The native adapter matches the captured
root identity, compares each receipt on its deletion handle, flushes the empty
root, and removes it. The checked terminal sequence calls the parent fence
and requires a subsequent positive absence observation for both names before
entering the record cleanup. A failed fence or absence lookup returns its
original error. An occupied root returns the explicit refusal, and only a
positive absence observation passes through the result of record cleanup.
The checked record sequence removes the exact intent, flushes the parent,
then removes the exact checkpoint and flushes the parent again. The composed
proof checks the result from the parent fence before the absence observation
through the final flush. It preserves the first error, including a refused
intent flush before checkpoint removal. If interrupted
between record removals, checkpoint-only replay requires both
root names to be absent. Native Windows execution and crash durability of the
OS operations and mounted-provider detachment remain open. For an already
unmounted Unix projection, the checked relocation sequence requires a clear
mount observation before moving the recorded child and another after the
move. The checked sequence returns the first error from the pre-move
observation, the relocation, or the post-move observation. The adapter
uses a no-replace sibling rename beneath the held private
parent and checks the recorded identity before and after. It fences and
reopens the moved record on replay. Unix then passes each recorded role and
identity to the checked removal sequence only after a new clear mount
observation. The checked removal sequence returns a mount-check failure
before calling removal, or forwards the removal result for the exact
recorded child. The adapter checks the child under the matched root,
removes only empty directories, flushes the root, and accepts an absent
child when replaying. The final inventory must contain only the recorded receipt names.
The durable Unix checkpoint retains the exact authorized bytes after the
recorded processes have exited and the mountpoints have been removed.
Launch capture requires canonical intent agreement before querying the
recorded daemon's exit. Provider capture passes each receipt's PID and start
identity to the checked exit gate. Both retain the original bytes only after
a positive observation. Checked capture places the workspace and owner
receipts in their respective slots and reads the Fleet receipt only when the
selected launch declares a Fleet mountpoint. The checked checkpoint validation requires the selected launch identity, a
bounded launch record, the exact presence of a Fleet receipt, and a matching
intent when present. Unix and Windows checkpoint replay accept the intent
bytes only when the native readers report the same parent identity for both
records. Observed intent absence follows the separate checkpoint-only replay
rule. Unix replay checks vacancy at the original name under the captured
parent before inspecting the retired name under that same parent. It
preserves lookup errors and rejects an occupied original name.
Each provider receipt must fit its own byte limit before
the checked validation calls the decoder with the exact role and saved bytes. The
checked mutation passes the selected checkpoint name and serialized bytes to
persistence only after the final mount-boundary check succeeds. The checked
persistence decision fences an observed matching record, passes the exact
target and bytes to the writer on observed absence, or refuses a conflict.
The native read and writer enforce their own filesystem preconditions. The
checked handoff reopens receipt cleanup for the same projection only after a
successful drain. It returns the drain or reopen error, or an explicit error
if the checkpoint is missing. Unix terminal replay uses the shared checked root decision and takes a fresh mount
snapshot before each removal. The checked mutation decision consumes the
rows returned by that read and succeeds only when the parent, intent,
original tree, relocated tree, and checkpoint are clear in those rows.
A read error reaches the caller unchanged. The native mount observation
and Unix path-component comparison remain adapter premises. Replay then calls the shared checked parent fence, absence
observation, and ordered record retirement. Terminal intent and checkpoint
removal pass the captured parent identity, exact name, and exact bytes as one
target through the mount guard. The Unix adapter checks bytes and identity
before unlinking under the private parent. A native regression replaces the
parent and installs a byte-identical receipt. Removal under the stale parent
identity preserves both files. Removal under the retained parent succeeds.
A separate terminal replay regression replaces the parent after checkpoint
validation. The final absence check refuses the new parent and preserves the
intent and checkpoint in both directories.
Source-name stability within the private namespace during rename and removal,
native Linux execution, and OS crash durability remain refinement obligations.

Unix startup also compares the whole observed projection subtree to the
unstacked provider sources identified by the exited processes' receipts. The
checked row predicate accepts an in-tree row only for an exact owned path.
On Linux the checked capture opens the selected path and retains that exact
descriptor only when it reports the mount ID selected from the FUSE row.
A failed open or descriptor observation leaves the path unowned. The
Linux adapter holds that same descriptor through subtree classification and
checks its mount ID again when checking snapshot attachment evidence. The
checked confirmation requires the selected snapshot ID, a nonshared
attachment, and a matching observation. Production passes the retained
descriptor directly to this helper, and the checked observation takes that
same descriptor as its argument. A composed proof follows the descriptor
through both checked reads and ties both observations to the selected mount
ID. Traversal and native source evidence remain
adapter obligations. This classification is diagnostic pending a
mount-identity-bound detach operation.
The Linux mount table also identifies the attachment parent. A checked
predicate rejects unknown, duplicate, self-parented, or shared attachment
parents because a shared parent can propagate unmounts across peers.

## Native scanner regression

The startup scanner regression uses distinct child processes for the broker
and both providers. The production writer records each provider's identity.
The scanner retains the projection while the owner provider is live, even
after the broker and workspace provider exit. After the final child exits,
the scanner reclaims the recorded unmounted root and preserves an unrelated
entry. The fixture runs on macOS and Linux with stand-in child processes.
The Linux bind-mount variant runs the same scanner after all recorded
processes exit while the workspace is still mounted. It checks that the
launch record remains and that no reclaim intent is written. The verifier
checks the production predicate that requires a clear intent path and no
mount in either the original or moved tree before persisting an intent.
The checked predicate takes one snapshot and binds all three observations
to their supplied paths. It checks every snapshot row against both trees
using the native Unix path-component comparison.
The mutation check adds exact-path absence for the reclaim parent and
drained checkpoint from that same snapshot.
The checked startup handoff replays a newly prepared projection only
after its intent write succeeds. It propagates an intent-write error
without starting replay. Replaying an existing intent also requires a new
claim for the exact projection in the scanner's per-pass set, after those
same observations. The scanner passes the observation, claim and replay
callbacks into the same checked helper. All three receive the exact parsed
projection. The native adapter supplies the mount snapshot and set implementation. Removing the fixture
mount lets the next scan reclaim the root through the normal
startup path. The formal verification workflow runs this regression and the descriptor
identity regressions in a private Linux mount namespace. The aggregate
verification check requires that native job to pass.

A separate scanner regression occupies the selected intent path with a
conflicting private record after every recorded process has exited. The
failed preparation preserves the conflicting bytes, launch receipt, and
workspace directory. Removing the conflicting intent allows a later scan
to reclaim the original projection. This exercises error handling and
retry through the startup scanner on an unmounted projection.

A complete daemon boot with active filesystem providers and
mounted-provider detachment remain end-to-end validation work.

Cached projection reuse passes the selected row to the checked retain
function while holding the cache guard. A closing row is refused before
provider observation. A failed observation returns its exact error before
reference retention. A successful observation passes that same row to the
native reference increment. The atomic adapter uses the checked increment
and returns a capacity error without modifying a saturated count. The
checked publication step passes the same row to the mount handle
constructor only after reference retention succeeds. Failure returns
the original retain error without publishing a handle. The native adapter
checks the retained child
handles under the projection state lock. Provider exit after a successful
observation remains possible, and the proof relies on the native cache
guard and atomic reference accounting. Under that same cache guard,
the atomic release uses the checked decrement. A zero observation leaves
the count unchanged and never reaches the close gate. For a positive
count, the checked decrement consumes one reference, and only the last
reference to the selected cache row can start teardown. The checked close gate
passes that original row to the fence callback while the cache guard is
still held. A failed teardown passes the same row to the retry fence
and refuses eviction. A successful teardown passes that same observed
result into the checked eviction gate. Eviction also requires the installed
cache row to match the original allocation.

The Windows residual-junction cleanup passes one mountpoint to the
checked inspection and unlink sequence. An inactive observation skips
unlink. An inspection error is returned unchanged. A positive observation
passes the same path to the native unlink adapter and preserves its result.
The confirmation loop inspects that same mountpoint again before it can
report detachment. A still-active observation waits or times out, and an
inspection error is returned. The checked sequence assumes
the native path still identifies the observed directory entry when unlink
runs and relies on Windows to leave the junction target intact.

The production teardown loop records the result for the workspace, home
and any shared mount in one checked detachment state. Each successful
inspection preserves an earlier failure, and a failed inspection blocks
creation of the unmounted receipt. Lease retirement requires that receipt
after provider shutdown. The checked stop gate requires positive stop
observations from workspace and owner, plus the Fleet provider when issued.
The stop receipt captures the original root and the workspace, owner,
and optional Fleet lease IDs under the cleanup lock. Detachment passes
those exact IDs to lease retirement. On success the receipt also passes
the original root to native removal. The checked completion step uses the
actual removal result when recording cleanup completion. The detachment gate requires separate successful workspace and owner
observations. The stop receipt records whether the Fleet provider was
present, so the detachment gate refuses missing Fleet evidence for that
projection and refuses a mismatched extra observation. The
native code captures the role mountpoints in the stop receipt under the
cleanup lock. The OS adapters receive those exact paths for detachment.

The detachment receipt captures the projection root from the locked
cleanup state. The lease retirement gate carries that root into the
revocation receipt, and the removal operation consumes the receipt.
Native removal receives the captured root directly. Its filesystem
behavior and the mapping from the cleanup state to the observed native
mountpoints remain adapter obligations.

The final handle release and the failed-cleanup retry use the same
checked cache eviction operation. The remove callback receives the
selected row only after successful cleanup and a matching observation.
The cache mutex spans the native pointer comparison and keyed removal,
so a replacement row remains in the cache. Retry clears the selected
row's cleanup fence only within that removal callback.

Projection retirement resolves the workspace, home and optional shared
lease IDs in role order. The proof composes those lookups with the
production snapshot builder and sealing loop. A slot with no issued ID
contributes no lease, and every returned allocation is sealed before
the asynchronous retirement loop begins. The checked row adapter
compares the allocation's embedded lease ID with the requested registry
key and refuses a mismatch. Native code supplies the observed row and
extracts its immutable identity.

The production snapshot builder returns an error before handing any
row to the sealing loop if an issued slot cannot be resolved safely.
The verifier follows a valid workspace observation and a shared row
with a foreign lease ID through this builder. No usable partial
snapshot is returned.

The native retirement loop consumes a sealed snapshot. Its constructor
runs the production sealing loop over each selected allocation and then
hands off the same ordered set. Projection cleanup, requester retirement
and kernel shutdown all use that constructor.

## Native cleanup and revocation evidence

The process projection cache checks that the last released reference still
belongs to the cached projection before starting final cleanup. Final
release and retry pass the exact registry key and allocation to the same
lookup and eviction code under the cache mutex. A later replacement survives.
Launch rollback uses the retry path after inserting its fence and releasing
the cache lock. Cached reuse checks provider liveness before incrementing
the selected projection's references and constructing its handle.
Native mutex, pointer identity and atomic reference behavior supply the
adapter correspondence. A provider may exit after a successful observation.

The final-close worker arms its retry destination from the selected row
before awaiting provider teardown. It carries that selection through the
cache lock and checked eviction. The verified guard selects that same
destination once when dropped while armed and selects no destination
after disarm. Rust future destruction and the release store implementing
the retry flag remain native. A process crash can bypass destruction, so
cold restart still needs the durable reclaim path.

The checked provider-stop decision requires an observed reap of the owned
child before reporting shutdown, even when STOP was acknowledged. A reap
without an acknowledgement requires the native adapter to confirm the control
endpoint is absent or stale. The OS wait and endpoint classification remain
native observations.


Projection revocation supplies the exact workspace and any issued home and
shared IDs to the checked snapshot builder. A missing row represents no
remaining live allocation. A row with a different embedded lease ID
refuses the entire snapshot before sealing. The common native retirement
loop takes a sealed snapshot and checks each returned receipt. It reports
an earlier cleanup failure even after later retirements succeed. The native
registry supplies lookup and identity observations.

The teardown state requires stopped providers, then successful detachment
of every projection mountpoint before lease retirement. A subsequent
success cannot erase an earlier detachment failure. Windows junction cleanup
passes the same path to inspection, conditional unlink and the fresh
detachment check. An unmount error is preserved while the mount remains
visible. Successful unlink still requires a fresh absence observation.
Path identity across these operations, OS inspection and physical
WinFsp detachment remain native obligations.

The revocation receipt carries the root captured from the locked cleanup
state. Root removal consumes that receipt, and cleanup acknowledgement
requires successful removal at that root. Filesystem removal, path identity
across host renames and physical cleanup durability remain native obligations.

The native projection regressions exercise an invalid later registry row
with no preceding seal, and an earlier cleanup failure with continued
retirement and a successful retry. Linux containment and native Windows
CI require those tests to be present. Linux's native restart regressions
exercise both acknowledged revocation and cancellation before listener
exit. After retirement and fresh boot they test the old mount ID and
credential against the management and callback paths. Both wire versions
preserve each request ID and the exact refusal on a reused connection.

The checked reply writer binds the selected listener, versioned envelope,
serializer result and length-prefixed frame. Checked consumers require
complete progress before flush and refuse a write or flush when a fresh
deadline observation expires. Native tests exercise expiry during a partial
write or a pending flush. The native Windows inventory also requires partial
cleanup and manifest-lock retry, which keep the selected mount sealed.

The proof relies on specified native observations at its boundaries. The
adapter must still establish that locks span the real polls, clock samples
refer to the same lease, Serde produces the stated wire encoding, and native
transport operations have the observed effects. Whole-runtime effect
completeness and production adapter refinement remain open.
