# Hosted storage persistence and reclaim

This chapter is part of the [hosted storage contract](hosted-storage-contract.md).
It covers host persistence premises and the checked reclaim publication and
readback steps that use them.

### Hosted deployment persistence profile

The crash theorem takes a storage profile as input. Identify the OS and
kernel, filesystem and mount options, device and cache stack, and every
filesystem that carries authority. For the shipped native daemon, record
the hosted volume, its containing directory, and the sibling lifecycle
control directory returned by `AstridHome::lifecycle_lock_path`. The volume
and the native containment journal have distinct publication protocols.
Qualifying one file does not qualify the other, even on the same filesystem.

A profile must establish these host obligations before the theorem can
cover OS crash or power loss.

1. A successful file barrier preserves the stated bytes, extent and backing
   identity. Later interrupted writes can affect only the intervals allowed
   by the declared cut model. An acknowledged prefix survives tail repair.
2. A successful namespace barrier preserves the confirmed name and its
   binding to the synchronized object. An interrupted replacement exposes
   an allowed complete predecessor or successor that carries every earlier
   acknowledgement. Include the cut before the first publication and
   distinguish initial absence from loss of an acknowledged binding.
3. For a newly created authority directory, a barrier on a file within it
   and a barrier on that directory do not by themselves establish the
   directory's name in its own parent. Qualify creation and publication of
   the directory entry, or establish that the directory was already
   durably installed before authority was issued.
4. During recovery, inability to establish required authority withholds
   admission. A missing record can mean empty history only where the
   profile and publication proof establish that no acknowledged state
   could have disappeared. In particular, an absent native containment
   journal currently opens as empty under the lifecycle lock. Its
   first-publication proof must account for the outer control-directory
   binding as well as the journal's file and inner directory barriers.

The Unix daemon acquires its lifecycle lock before reconciling the
containment journal. While holding that lock, it synchronizes the
enclosing directories from the control directory's parent outward
while their device ID matches the control directory's. It repeats the
barriers on a subsequent acquisition even if the directories already
exist. A metadata or barrier error withholds custody. Publication then
synchronizes the staged journal file before renaming it within the
control directory and synchronizing that directory. The deployment
profile must establish the durability of the control filesystem mount
and its backing storage, and the correspondence between the walked
paths and the namespace recovered after a crash. The device ID check is
a traversal boundary. Mount and alias configuration are profile inputs.

Record results separately for controlled shutdown, abrupt process exit,
OS crash, and power interruption. Toolchain, filesystem and device
documentation establish the requested operations. Tests and retained
traces supply evidence about specific executions. The trace model needs
its own justification for which independently issued writes can persist,
which can tear, and which are ordered by each barrier. A successful reopen
on a running host observes neither loss of OS cache nor a new device image.

The Linux ext4 replay fixtures supply workload evidence for the recorded
loop and device-mapper configuration. The owner-overwrite scenario brackets
a real V2 callback with a flushed seed mark and a success mark immediately
after its reply. It cold-opens each recorded prefix twice. Intermediate cuts
must retain the exact predecessor or successor root and bytes, and the
success mark requires the successor on both opens. This checks the captured
block ordering for that filesystem and workload. The earlier native restart
fixture separately checks revocation and replacement lease admission. The
containment scenario checks every captured block-log prefix from initial absence through first
publication into a newly created directory chain, append, retirement and
startup reconciliation clearing the last quiescent record.
Two fresh acquisitions check the exact recovered record sequence and
exercise reconciliation with a live record. The acknowledged cuts require
the successor image, while intermediate cuts permit only the specified
predecessor and successor images. An empty image after a reset must still
contain the committed journal header. macOS APFS process-exit evidence
and successful file and directory flushes are evidence for their
respective boundaries. Qualification of the full crash-image laws for
these and other deployed stacks remains open. Filesystem names and
successful startup alone establish no profile. This contract also leaves
rollback of the installation to an earlier valid image, arbitrary media
corruption and dishonest barriers outside the declared fault model.

The [containment crash refinement](hosted_containment_crash.rs) connects
the successful production publication trace to its terminal barrier
and exact successor image under the qualified filesystem law. For any
replacement cut in that model, a previously committed name resolves
to the predecessor or successor. The adapter still establishes which
bytes were staged and which cut and image the native filesystem
supplies, including the ancestor barriers for a first publication.

### Native persistence assumptions for hosted reclaim

The installed volume adapter flushes the original container before acknowledging a journal update. Reclaim writes and flushes a separate rebuilt file before moving its name. On Unix it then syncs the parent directory. On Windows it uses same-volume write-through moves and flushes the retained file handle before deleting the predecessor. These operations impose distinct obligations on file contents and namespace recovery. The normal hosted commit now uses the checked footer-preparation and flush sequence. Success requires preparing the file and successfully flushing the same borrowed file handle before setting the confirmed state. A preparation or flush error preserves the previous confirmation state. The public volume sync also uses a checked sequence for namespace
confirmation and file durability. It transfers the same held state guard
from successful namespace confirmation to the file durability step.
Namespace failure stops before that step. A file flush failure is returned
even if namespace confirmation already succeeded. A checked consumer
composes the two observations into one journal acknowledgement. On success,
the active name and stable-byte certificate identify the same container,
and decoding those bytes gives the acknowledged journal and reachable
objects. The native callbacks must establish the name, identity, byte
persistence and decode premises. A second checked consumer uses that
acknowledgement as the starting certificate for the reclaim and restart
induction. Under the cut and exact-image readback contracts, the final
reopen recovers the acknowledged journal and objects after any finite
sequence of interrupted recovery attempts. The proof derives equality of the
journal and arena inputs from the successful reclaim traversal and reading
each visited region at its rebuilt extent. It matches the keys in the decoded
extent table to the source region names, so a present empty region remains
distinct from an absent one. The native writer and cold decoder must
establish the extent table, stable byte contents, and projection of the
journal and arena regions from that table.

| Platform | What the pinned implementation requests | What the power-loss theorem still needs |
| --- | --- | --- |
| Linux | Rust 1.101.0 calls `fsync` for `File::sync_all`. The adapter separately opens and syncs the parent directory after replacement. | The local filesystem and device must honor acknowledged file and directory barriers. A crash during an unconfirmed replacement must leave a valid old or new active name. The file-flush contract alone does not establish that last property. [Rust Unix implementation](https://github.com/rust-lang/rust/blob/1.101.0/library/std/src/sys/fs/unix.rs#L1268-L1279) and [Linux fsync](https://man7.org/linux/man-pages/man2/fsync.2.html) |
| macOS | The same pinned Rust method requests `F_FULLFSYNC` for Apple targets, for both the volume file and the directory handle. Apple describes the request to flush the device cache. | A successful call on the actual filesystem and device must preserve the asserted bytes and namespace bindings. The cited file-flush behavior does not specify the crash result of an interrupted replacement or establish parent directory persistence for every filesystem. [Rust Unix implementation](https://github.com/rust-lang/rust/blob/1.101.0/library/std/src/sys/fs/unix.rs#L1268-L1279) and [Apple fsync](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/fsync.2.html) |
| Windows | Rust calls `FlushFileBuffers` for `File::sync_all`. Reclaim separately calls `MoveFileExW` with `MOVEFILE_WRITE_THROUGH` and without copy fallback. | The completed detach must retain the previous binding before installation starts. Interrupted detach, install and restore must yield the specific surviving names allowed by the cut model. The API documentation describes buffered file data and completed moves, leaving those interrupted namespace outcomes to be justified. [Rust Windows implementation](https://github.com/rust-lang/rust/blob/1.101.0/library/std/src/sys/fs/windows.rs#L394-L401), [FlushFileBuffers](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers) and [MoveFileExW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw) |

The verified `publish_stable_rebuild` consumer applies the production publication helper to a synchronization contract for the exact staged handle and its bytes. Both successful publication and a publication-phase error carry that synchronization evidence. A preparation error supplies no such evidence to recovery. This distinction matters on Windows because a move may have changed the active name before reporting failure.

The native volume opener now sends the locked, current media handle into
the checked replay-and-repair sequence. Replay returns that handle alongside
its recovered state. Tail repair takes that pair and the volume installs the
returned file with the corresponding recovered state. The checked sequencing
proves that success follows replay and repair of its result. The native
adapters still supply handle identity, recovered bytes and replay semantics.
The durable engine opener passes that same volume into replay and then
moves it into engine assembly with the replayed state and checkpointed WAL.
The checked handoff preserves that pairing. Native decoding and the
correspondence between the recovered bytes and the restored store's logical
roots remain separate obligations. Given the existing retained-journal and
arena evidence, checked root installation and the first sample agree with
the exact recovered row for the requested owner. Each returned root has a
validated reachable object closure in the retained arena. An absent row
stays absent at this sample, before live slot updates. The native hosted
region reader now uses the checked read-window selector. That selector
preserves the exact requested offset and clamps the read to the logical
region end and available buffer before sparse layers are applied. The
checked adapter passes only the selected buffer prefix to the native
layer reader and preserves the caller's remaining bytes on success.
For a rebuilt legacy region with one recovered extent, the production
extent reader now composes with the copy certificate. Given the exact
positioned media read contract, a successful read yields the certified
logical bytes for any window within that extent. The durable recovery
adapter opens the arena and journal on the same selected volume. The
checked opener preserves each returned region handle in its designated
position before either can be consumed by replay. Sequential volume reads,
including the journal scan, now use the checked cursor handoff. It passes
the original cursor to the region read, advances by the actual read count,
and leaves the cursor unchanged on error. The read's backing region and
response bytes still come from the native adapter. For nonoverlapping
ordered overlay rows, the bounded predecessor scan followed by the
overlap filter selects the same ordered rows as filtering the entire
table. This result assumes the native map supplies that bounded range
and its exact predecessor. Composing that selection with the native
overlay fold yields the same byte as applying the full set of intersecting
extents. Paged base traversal also uses a checked overlap predicate. When
a validated page is disjoint from the requested range, containment of
its children proves none can intersect the request. The native traversal now uses
the checked page-opening sequence. An intersecting reference returns
a page only after reading and validating that page against the same
reference. A disjoint reference is pruned before its page is opened. The
leaf scan visits the exact ordered sequence of intersecting entries on
success, preserving each decoded descriptor through the copy callback.
A visitor error stops the scan.

For the modeled cuts to compose with journal recovery, a selected name must open the same retained file whose synchronized payload carries the journal and reachable-object certificate. The filesystem and device must preserve bytes reported as durable and must not arbitrarily roll back or substitute an earlier valid volume. For buffered journal
records inside equal retained prefixes, successful positioned reads with
independent checksum callbacks return byte-identical payloads from the
same physical interval. The composed buffered-record lemma derives that
interval separately from each positioned header and proves agreement on the
decoded record fields, region name and authenticated payload. For streamed
writes, the matching framed intervals give identical checksum input
sequences even when the readers split those intervals into different
chunks. With the same logical write offset and predecessor region length,
successful application on both views installs the same logical interval
and physical start and computes the same new length. Given the same prior map,
sorted complete selections of overlapping extents agree, and the verified
overlay fold produces the same final map on both views. The region-state
comparison lifts that agreement to the resulting length, paged root and
base limit using the decoded write's length update and preservation of the
prior base fields. Applying matching writes to the same named region
preserves agreement of the complete namespace. Every other region retains
its prior state, and the maps may use different allocations. Matching
removals agree on whether the name exists, remove exactly that name, and
preserve agreement on every surviving region. Matching creates agree on
duplicate rejection and otherwise install the same empty logical state
with no inherited paged data. Successful matching renames and replacements
install the source state at the destination in both views, preserving
agreement across the rest of the namespace. The ordered metadata batch
proof carries that agreement through every decoded move in a complete
successful batch when the descriptors return matching typed keys and
operation tags. The native key-copy contract must still supply that match. Matching
truncations also preserve region agreement when the scan supplies faithful
rows and covers all affected extents. The retained extents keep their
physical offsets, and the new logical length cannot increase the existing
paged base visibility. The truncate selection theorem derives scan
coverage and source fidelity from the inclusive native suffix projection
and the affected-row filter. The native scan and the verified fold now
share the same checked selection step. It includes the predecessor
when that extent crosses the new logical end. Native truncate and replay
use the same checked update to apply the selected extent changes, set the
logical length, and cap visibility without changing the paged root.
Given complete, faithful selections and the same decoded region key,
applying that update preserves agreement across the entire namespace. The committed-prefix trace theorem now carries a specified state relation
through consecutive replay steps. With matching record observations and
per-step preservation of that relation, both traces end at the same
cursor and sequence with related namespaces. The native selection
scan must still establish its correspondence to the ordered source view.
The bounded scan proof establishes that starting at an overlapping
predecessor, or at the write start otherwise, covers every overlapping row
when the range adapter supplies all keys within those bounds. The production
overwrite scan now uses the checked per-row overlap filter. Its proof
composition preserves order and retains exactly the overlapping rows
supplied by the range iterator. The proof derives complete overlap
membership by composing that exact filter with the inclusive lower and
exclusive upper range projection. It also shows that the resulting rows
stay strictly ordered and carry the exact logical bounds and physical
offsets of their source map entries. The pinned verifier's library model
leaves native range enumeration as an adapter premise. Filesystem and device fault testing can check a documented configuration and cut. The platform list alone does not establish those properties or supply independent rollback detection.

An authenticated tail commit with no snapshot advances to the exact
record end and sequence while retaining the private namespace. The
composition uses the production tail payload check and commit application.
A nonempty snapshot is refused in this tail path and follows checkpoint
selection and decoding. Under the modeled post-barrier retained images,
a successful empty commit recovers exactly the namespace at the end of
its preceding committed replay trace, with the marker at the next
sequence. The proof checks this outcome for either footer state. With
matching record observations and state transitions that preserve
namespace agreement, the two successful outcomes agree on their
published frontier and recovered namespace. The comparison extracts the
prefix witnesses from the positioned recovery outcomes themselves and
also checks that both return the same empty payload. Prefix observations
must agree on record length and sequence. The operation-specific relation
compares decoded record contents and may relate independently allocated
record values. The buffered and streamed read proofs both derive equality
of the same observation, including the physical record and payload spans,
decoded fields, name bytes, and bytes presented for authentication.
The checked positioned buffered reader now returns this observation
as a proof witness for the record it actually authenticated. The streamed
Write proof connects the same observation to the exact bytes appended to
the checksum input and the physical span passed to the extent installer. The native overwrite uses a checked state update that
applies the selected extent changes and the new length together while
preserving the paged root and base visibility. Given complete matching
extent selections, that update preserves agreement across the whole
namespace when stored at the decoded region key.
For a successful nonempty stream, the observation is built from the
positioned fixed header, its name and payload spans, and the bytes the
stream added to the checksum input. The checked stream-and-install
composition returns this witness only when authentication and installation
both succeed, using the same authenticated span for installation.
The native buffered and streamed append paths and native recovery share
the verified checksum-prefix encoder for sequence, operation, lengths,
logical offset and name. The proof identifies the prefix with bytes 16
through 42 of the fixed header followed by the stored name. Framing
checks the header magic and physical length separately. The BLAKE3
adapter remains a trusted boundary. Fallback scanning and committed-prefix
replay both use the checked load-and-apply helper. Its success contract
binds the selected header and exact returned payload to the applied state.
Native checkpoint-tail replay also checks that the authenticated span
matches the selected header in both offset and length before installation.
Both native replay paths require an authenticated Write token for the
installer. The token's constructor is private to the checksum module,
and the streaming helper returns it only after verification succeeds.
A checked admission step releases the token's physical span only when
it matches the header, is nonempty, and carries no buffered payload.
The native installer is called through that same checked step, with
the admitted span as its sole physical extent input. Composing that
contract with the checked logical bounds gives the exact physical offset,
logical start and end, and resulting region length supplied to the
extent installer.

The restart proof distinguishes the two native recovery-promotion operations. Unix adds the active hard link while retaining the predecessor. The operation can return an error after the link succeeds if the parent sync fails. Windows moves the predecessor to the active name within the same volume. A successful active-name identity check identifies the retained file at the time of the check. For a crash before confirmation, the Unix contract requires the predecessor to survive and permits the new link to survive. The Windows contract requires either the original predecessor name or the active name for that file to survive the move. Verus derives the restart invariant from these outcomes. The contracts need filesystem evidence for the interrupted operation, including failed calls that already changed the namespace. The API references above describe the calls Astrid makes and give the basis for these obligations.
