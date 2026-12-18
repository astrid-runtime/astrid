# Guest key-value storage and durable recovery

This chapter is part of the [security contract for hosted Astrid](hosted-security-contract.md).

The shipped native daemon opens `RuntimePrincipalStore` with `DurableEnginePolicy::default()`. That policy disables new transaction-WAL writes: acknowledged root transactions take the ordered arena-sync, root-journal and container-sync path in `DurableEngine::persist_group_legacy`. Recovery still replays an existing transaction WAL even when new WAL writes are disabled. The restart proof must therefore establish the default journal path first and also cover a previously enabled WAL that can remain on disk. The WAL writer/readback lemmas below do not by themselves discharge the default daemon's acknowledged-marker guarantee.

The retained-WAL startup composition uses the same checked retained
projection inspection as native boot. Replay and checkpoint errors
stop before a recovered store can reach kernel installation. A serving
candidate requires successful projection inspection under the original
boot custody and empty pending and live mount tables. The store state
and checkpointed writer supplied to installation remain those selected
by recovery. Physical persistence of the replayed and checkpointed
bytes is a separate premise.
The Linux formal workflow explicitly discovers and runs legacy-WAL
replay under the default writer policy, the process-exit recovery
matrix, and the synthetic retirement publication prefixes. The
ext4 block replay captures separate traces for the default journal and
retained WAL scenarios. The WAL scenario replays every logged prefix
from the seed through acknowledged WAL publication and retirement.
Before publication it allows either complete root. From the publication
marker forward it requires the successor and its referenced data,
preserves the unrelated owner's root, and checks WAL retirement on
two cold reopens. The second reopen rejects attempts by the volume opener to repair
the footer and inspects the WAL length before engine assembly. Each report names its scenario and hashes its
trace and executables. This supplies finite workload evidence for the
recorded ext4 deployment.


### Watermark continuity across logical journal replacement

The native metadata replay decoder applies the ordered moves from the
recovered compaction payload. Given a certified payload whose first two
moves install the staged arena and root journal, and whose remaining
moves leave those active names alone, the final namespace contains those
exact staged regions. The writer trace over the same payload now
determines that move list, including the operation tags, names and
order, through the decode trace of native replay. The buffered recovery
path reads the exact certified interval of the selected volume and
authenticates that buffer before passing it to the decoder. A read or
authentication error leaves the region map untouched. At a certified
cursor after the record barrier, the recovery header decoder derives
the metadata transaction payload interval from the retained fixed
header, even when footer publication was interrupted. Both production
recovery and the retained-record proof use the same envelope check for
the operation tag, canonical region name, and zero logical offset.
When the preceding interval ends at a committed boundary, its replay
now supplies both the predecessor namespace and the sequence used to
select that exact compaction record. The production prefix loop checks
the terminal Commit in this case. Compaction can also follow staging
records after the last Commit. The shared ordered tail loop can now
certify the namespace and sequence at the compaction cursor even when
the prior staging record is not a Commit. The production checkpoint
tail wrapper still requires its terminal Commit and expected sequence.
The staging composition now passes the exact replayed namespace and
selected interval into buffered metadata replay. Only successful
authentication and application return the replacement namespace.
This still depends on faithful native staging read and apply callbacks
and on the staged region bindings they establish. The recovery
opening sequence now has a consumer that binds both returned handles
to one container and to the exact arena and journal bytes in the
replayed namespace. Its native adapters must establish that readback
relation against the hosted extent table. Native reads now use the
checked exact-key region selector under the existing state lock. An
in-bounds read proof joins that selected entry with the checked
zero-fill, paged-base and overlay precedence. Given the selected ordered base and overlay entries, the production
extent copier now composes across the full window. It clips every
base copy to the recovered truncation boundary, starts holes at zero,
and applies the overlay last. At a decoded leaf, the checked range
visitor selects the intersecting entries in their original order,
and the byte proof consumes that exact selection. The remaining
iterator work links the native recursive page traversal and overlay
map enumeration to the selections used for the whole region. Native
branch traversal now uses a verified dispatcher that invokes each
entry in the decoded child slice once and in order. Its contract
concatenates each child's selected extent contribution in that order.
A read proof supplies that concatenation to the physical copy and
overlay fold. The visibility check now composes with a descendant
reader: a pruned reference contributes no extents when its bounds
enclose all descendants, and an accepted page yields that reader's
exact contribution. The production child-summary predicate now
composes over a complete decoded parent-to-child path to derive root
enclosure of the terminal page. The terminal leaf proof consumes
canonical page framing and exact slots and checks each returned
extent against those inherited bounds. A checked consumer now
validates the index-page envelope, reads the selected physical span
through the production buffered reader, and decodes the same buffer
that the checksum callback accepted. Each successful leaf extent is
bound to its fields in that retained container interval. A reference
consumer now reads the fixed header from the same media view. It checks
the record and sequence precede the parent, and matches the serialized
sequence and digest to the supplied reference before selecting the
canonical payload span. The checksum callback receives that reference
identity and the bytes later decoded. Native buffered recovery now uses
a checked checksum step. It adds the header sequence, operation, name
length, logical offset, payload length and exact name bytes in wire order,
followed by the exact payload. It finalizes that context once and accepts
only equality with the header's digest. BLAKE3 update and
finalization supply the hash observations. Production still needs to
bind the reference and path to the actual recursive traversal and relate
the native file and header-derived checksum inputs to that proof.
The checked composition
now sends that opened journal directly to the snapshot scanner and
derives the acknowledged watermark lower bound from the returned
owner table. The committed-prefix case also applies the authenticated
payload to the exact namespace produced by prefix replay. Both cases
require the native callbacks to establish the staged region bindings
and the readback relation before the journal scan can use them.

A successful recovery scan over a certified replacement snapshot and its
accepted suffix reconstructs the owner table from those bytes. If the
snapshot captures the prior roots and later transitions for the mount
authority owner preserve its namespace and sequence bound, the recovered
owner has that namespace and a sequence at least as high as the
acknowledged minimum. This statement uses the scan contract and the
snapshot history proof. It allows the replacement to reset physical
journal offsets. Connecting the selected hosted volume metadata
transaction to that exact snapshot, and the recovered root to its
authenticated watermark bytes, remains part of the production proof.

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

Record results separately for controlled shutdown, abrupt process exit,
OS crash, and power interruption. Toolchain, filesystem and device
documentation establish the requested operations. Tests and retained
traces supply evidence about specific executions. The trace model needs
its own justification for which independently issued writes can persist,
which can tear, and which are ordered by each barrier. A successful reopen
on a running host observes neither loss of OS cache nor a new device image.

The Linux ext4 replay fixtures supply workload evidence for the recorded
loop and device-mapper configuration. macOS APFS process-exit evidence
and successful file and directory flushes are evidence for their
respective boundaries. Qualification of the full crash-image laws for
these and other deployed stacks remains open. Filesystem names and
successful startup alone establish no profile. This contract also leaves
rollback of the installation to an earlier valid image, arbitrary media
corruption and dishonest barriers outside the declared fault model.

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
| Linux | Rust 1.95 calls `fsync` for `File::sync_all`. The adapter separately opens and syncs the parent directory after replacement. | The local filesystem and device must honor acknowledged file and directory barriers. A crash during an unconfirmed replacement must leave a valid old or new active name. The file-flush contract alone does not establish that last property. [Rust Unix implementation](https://github.com/rust-lang/rust/blob/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sys/fs/unix.rs#L1293) and [Linux fsync](https://man7.org/linux/man-pages/man2/fsync.2.html) |
| macOS | The same pinned Rust method requests `F_FULLFSYNC` for Apple targets, for both the volume file and the directory handle. Apple describes the request to flush the device cache. | A successful call on the actual filesystem and device must preserve the asserted bytes and namespace bindings. The cited file-flush behavior does not specify the crash result of an interrupted replacement or establish parent directory persistence for every filesystem. [Rust Unix implementation](https://github.com/rust-lang/rust/blob/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sys/fs/unix.rs#L1293) and [Apple fsync](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/fsync.2.html) |
| Windows | Rust calls `FlushFileBuffers` for `File::sync_all`. Reclaim separately calls `MoveFileExW` with `MOVEFILE_WRITE_THROUGH` and without copy fallback. | The completed detach must retain the previous binding before installation starts. Interrupted detach, install and restore must yield the specific surviving names allowed by the cut model. The API documentation describes buffered file data and completed moves, leaving those interrupted namespace outcomes to be justified. [Rust Windows implementation](https://github.com/rust-lang/rust/blob/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sys/fs/windows.rs#L377), [FlushFileBuffers](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers) and [MoveFileExW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw) |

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

### Backing identity at recovery

For in-process native directory-store recovery, `recover_store` opens the existing WAL and passes ownership of that handle to `bind_recovery_wal`. Success returns the same handle only after the native identity check reports a match. A missing or changed WAL, or an I/O error while identifying it, stops recovery before replay. The checked receipt replay uses the same selector. The relationship between the OS identity observation and the physical backing is an external assumption of this step.

Cold hosted startup opens the container under the admitted runtime home. The volume's current-binding check compares the handle held by that open with the current pathname. The cutover receipt lives inside the opened volume and records the migration boundary. The startup projection receipt also comes from the opened store and authenticates its logical inventory. These checks bind the current open and validate its contents. Each receipt is read from the recovered backing itself, so neither supplies an independently retained expectation of the last acknowledged container image. Physical inode equality across all boots would also reject legitimate container reclaim, which can replace the inode.

The default-path append-prefix regression constructs every byte prefix of one
production container append over the preceding acknowledged image, including
prefixes that leave part of the old footer. It opens each resulting image
twice through the native volume and durable engine. The selected root must
be the previous or new root, remain stable on the second open, and resolve
to the exact commit and child bytes. The fully retained append must publish
the new root. A second principal's acknowledged root and object bytes must
survive every prefix. This is evidence for the resulting file images.
Filesystem writeback, interrupted namespace changes, and physical power
loss require separate evidence.

For block-level qualification, the ignored
`hosted_default_journal_block_replay` fixture separates producing writes
from checking a recovered image. Build the storage unit-test binary once
with `cargo test --locked -p astrid-storage --lib --no-run`. Invoke the
binary using
`--ignored --exact engine::durable::wal::volume_crash_tests::hosted_default_journal_block_replay`.
Set `ASTRID_TEST_BLOCK_REPLAY_VOLUME` to the volume path on a scratch
filesystem and set `ASTRID_TEST_BLOCK_REPLAY_PHASE` for each call.

| Phase | Expected native behavior |
| --- | --- |
| `seed` | Create the volume and acknowledge one root for each of two principals. |
| `append` | Acknowledge a successor for the first principal and exit with status 86 before teardown can flush. |
| `reclaim` | Replace the physical backing with a rebuilt volume and exit with status 86 after confirmation. |
| `before` | Recover exactly the seeded roots and their reachable bytes. |
| `during` | Recover the seeded or successor root for the first principal, with the matching reachable bytes. The second principal remains unchanged. |
| `after` | Recover exactly the acknowledged successor and the unchanged second root, including both reachable objects. |

On Linux, run `scripts/verify_hosted_journal_block_replay.py` as root in a
scratch VM. Pass the storage test binary, the xfstests `replay-log` binary
and a new trace output path. The runner creates disposable ext4 loop
devices, traces formatting and journal activity through
[dm-log-writes](https://docs.kernel.org/admin-guide/device-mapper/log-writes.html),
then replays each recorded prefix from the seed through the completed reclaim,
creation of a torn footer on the replacement, and native footer repair.
The harness replays each prefix onto a fresh scratch image. Before mounting, the runner checks the replay
reported every requested entry and flushes the replay device. Every cut
after acknowledgement must retain the
exact successor, including cuts during staging and replacement. The runner
mounts each image twice. For post-acknowledgement cuts, the second open
must also succeed without attempting footer repair. Separate cases exit
before the repair footer write and after the write but before its final flush.
Canonical open uses a checked tail repair dispatcher. A retained footer
or an already exact physical length returns the existing backing. A
footerless length mismatch resizes to the selected end and flushes that
same backing before open proceeds. The composed recovery contract carries
that selected backing into the record barrier, footer preparation and
final flush. A failed step withholds successful recovery. Each pass opens the already-existing canonical
volume through the same native open used by daemon recovery, checks the
expected roots and object bytes, then invokes the artifact cleanup that
follows successful recovery. The fixture exercises the volume and engine
boundary. Daemon receipt and projection authentication require their own
tests. Keep the trace, the runner output,
and the exact tested commit and tool versions. The runner reports kernel,
mount options and replay entry numbers. Its coverage JSON records each
successful cut, its capture phase and required recovery outcome. The
report is written only after every planned cut passes both reopens.
It identifies the trace, test binary and replay tool by SHA-256. The
coverage check independently extracts the cut list from the retained
trace and rejects mismatched digests, skipped cuts, or inconsistent counts. The formal verification workflow
runs this on a Linux runner and retains the resulting trace and log for
the tested run. Replay checks cover the logged ordering and chosen cuts.
Fallback scan entry selection checks the marker and remaining physical
length before decoding. Given a positioned marker read from an intact
record and enough retained bytes for its fixed header, the production
classifier must enter header decoding. The record marker cannot select
the footer path or the short-tail stop. Given a decoded full span and
the next valid sequence, the checked progress step must then produce the
exact exclusive end and sequence, and cannot advance beyond physical EOF.
The proof takes faithful positioned I/O and successful header decoding as
premises. Fallback header decoding and the suffix probe use the same
checked function to derive the physical spans and decoded fields from one
fixed header. The retained-record readback proof uses that function after
reading the fixed bytes at the emitted record offset. The composed scan
step derives its next cursor from the length and sequence decoded from
those fixed bytes. Its premises include complete retained framing and
the expected sequence encoded at that cursor.

Fallback header recovery passes the scanned header and private namespace
to a checked load-and-apply step. It supplies the exact result of the
payload loader to the application callback and returns it with the
resulting namespace. The checked loader selects buffered reads for
bounded metadata and commits and returns only the bytes authenticated at
the selected physical interval. Write records are handled by the
streaming checksum path during checkpoint-tail recovery. Its checked
checksum step uses the typed payload interval from the header and calls
verification only after streaming the bytes of that interval in order.
On success, the checksum step returns the exact authenticated span.
The composed write proof passes that returned value into the checked
extent installer. It ties the streamed checksum input to the physical
offset used for installation and to the write length within the logical
range. Native checkpoint-tail replay also forwards the successful
verification result into its application callback. For a streamed
write, that callback installs the returned span. The checked dispatch
withholds write installation when checksum evidence is missing and
refuses unexpected write evidence on the metadata branch.
The native digest implementation and positioned I/O supply the media
and hashing contracts. The fallback writer check is being delivered
separately for the shared runtime branch. A payload-read failure keeps the original namespace
for tail classification. An application failure aborts recovery. Only
successful application advances the frontier.
The shared Commit boundary check admits the Commit tag, canonical
region name and zero logical offset. Native fallback application and
checkpoint selection use this same check. The retained record proof
applies it to the decoded identity from the positioned readback that
authenticated the payload. It calls the production snapshot application
with the recovered bytes, physical record start and sequence. An empty
Commit preserves the candidate namespace. A successful nonempty application
installs the decoder result for those exact inputs, and a decode error
preserves the candidate. The proof assumes the retained image contains the
emitted record and takes the snapshot decoder as a callback. When a torn suffix
forces a second pass, the committed-prefix replay also requires the final
record in a nonempty interval to be a Commit ending at the selected boundary.
The recovery witness ties that same terminal record to its successful
application starting from the private namespace immediately before it.
The successful application produces the namespace returned by replay.
The first scan updates checkpoint metadata only after successful application
of a Commit with a nonempty payload. Its checked transition derives the
format from that payload and preserves the selected record's physical start
and end. Empty commits and other records leave the prior checkpoint metadata
intact. Recovery dispatch and paged decoder admission use the same checked
eight-byte comparison against the paged format marker. A matching marker
selects the paged decoder, whose checked header reader validates the size bound and
decodes the little-endian catalogue count at bytes 8 through 11. It supplies
byte 12 as the first row position. The checked production row driver runs
the decoder for every declared row, passes its private state and cursor
to the next row, and releases the catalogue only at the exact payload end.
The checked row reader binds the name, logical length, optional root bytes
and next cursor to one contiguous wire row. The native decoder validates
name order and each decoded root reference. The production root admission
checks that the referenced page record ends at or before the Commit, its
sequence is strictly earlier, and its logical end fits in the declared
region length. The checked page-reference reader passes the exact
decoded offset, sequence, checksum and recorded extent summary to the
native typed constructor. Constructor rejection withholds the reference. Native page readback verifies the canonical operation and region, a zero
logical offset and the exact page payload size before body decoding.
The native decoder uses the physical start carried by checked record
framing when validating the page's reference. The checked read path first
admits that header, then reads and authenticates its payload, supplies
the exact payload to the decoder, and releases the resulting page only
after it matches the original reference. Recovery
checks the referenced trees before publishing a namespace. The verified
production traversal gate requires the count from the complete validated
walk to equal the extent count recorded in its root reference. The checked
region transition passes the same verified root and original length to the
namespace constructor. A failed tree walk aborts construction for that
region and prevents the private catalogue from being returned. The checked
composition passes the exact snapshot payload, physical Commit offset and
sequence to catalogue decode. The resulting catalogue then undergoes tree
validation at that same Commit boundary before recovery releases a namespace. The production
format dispatch preserves the authenticated payload and record address for
both decoders and the original Commit sequence for paged recovery. The retained
snapshot composition connects successful checksum validation of those bytes
to catalogue decoding and validation at that same physical Commit boundary.
It takes the retained-media and decoder callback contracts as premises. An empty committed prefix remains valid. A checked fallback Commit application keeps
the current namespace for an empty Commit. For a nonempty snapshot it
passes the exact bytes, record offset and sequence to the checkpoint
decoder and installs only a successful result. An applied Commit installs
its exact end and sequence. For a contiguous
successful trace ending in that Commit, the checked composition preserves
the exact payload and private-state transition at each step and identifies
the terminal committed boundary. Other operations preserve the previous
pair. The suffix proof shows that
once recovery applies the acknowledged Commit, any finite sequence of
further applied records whose ends stay at or beyond the frontier cannot
lower the eventual repair bound. Recovery still has to establish that it
reaches that Commit from the retained physical image. When the scan
discards a suffix and replays the committed interval, the checked replayer
returns both its terminal sequence and the matching namespace. Native
recovery requires that sequence to agree with the selected scan result
before releasing the namespace or proceeding to truncate. The selection
helper carries the namespace, committed end and sequence together into the
recovered state and passes those same coordinates into any required replay.

The repair-cut induction preserves the acknowledged record prefix through
any finite sequence of interrupted truncations and footer writes, assuming
each repair selects an end at or beyond that prefix and the retained image
honors the corresponding storage contract. A synchronized truncate yields
the exact prefix selected for repair. A synchronized footer adds the exact
footer to that prefix. The repair-cut proof leaves selection correctness
and the platform retention premises to the recovery and media contracts.

A separate control remounts the acknowledged image, truncates the last footer to a partial suffix, and interrupts
canonical open twice immediately before the replacement footer write.
Two subsequent opens must recover the exact acknowledged data. This
constructed control exercises repeatable recovery. Torn sectors at the
block layer, unlogged writeback orders, and other filesystems require
further qualification.

The remaining default-path theorem must connect the acknowledged arena and journal publication to the logical container history selected at cold boot. It must cover permitted reclaim and crash cuts, identify the OS and media persistence assumptions, and state the disposition of rollback to an earlier valid image. Recovery of a previously enabled WAL must then preserve that same history through replay and retirement.

The production reclaim path syncs and locks its staged file before the checked publication sequence passes that same handle to the platform swap. Preparation errors return before publication. On Windows a publication error can follow a namespace change, so the adapter checks whether the staged file became active and, if so, adopts that handle with publication still pending. After adoption, the checked completion step requires the platform sync to succeed before cleanup. On macOS, engine-level process-death regressions cover both sides of the Unix name swap and recover the exact acknowledged journal root and its referent. The post-swap test also checks that a fresh engine withholds recovery while the directory sync fails. The contracts rely on the OS observations supplied by the adapter. The regressions exercise process death with the filesystem still running. Persistence through physical power loss and equivalence of the recovered artifacts at every platform crash cut remain open.

The checked reclaim cut model calls the production artifact selector. Given the recovered namespace conditions in `hosted_reclaim_crash::recovered_names`, the selector returns either the complete original or the complete rebuilt image, including when an incomplete staging file survives. The conditions distinguish staging, Unix replacement, Windows detach or restore, Windows install, and the confirmed active name. A companion theorem carries the same logical root and object certificate through either selection. Given the original certificate and byte equality for the logical journal and arena regions, a second theorem derives the rebuilt certificate even if physical offsets changed. Authority-sensitive existing-canonical open may withhold service when a Windows cut leaves only the predecessor, even when the journal survives there. Establishing the namespace conditions from the supported filesystems and establishing the certificate for both physical images remain open.

The checked readback lemma links a reclaimed region's singleton extent at logical offset zero to every in-bounds read window of its copied stream. Given a recovered backing image that contains the copied bytes at the installed physical offset, the shared read overlay selects the corresponding original window, including an empty window. A checked consumer composes the production copy decision and extent installation with a full-region readback for one visited region. A zero-length source requires no streamed extent. When cold replay sees the
first write at offset zero for an empty region, it uses the same checked
extent installer as the reclaim writer. The reconstructed length and physical
offset therefore follow the admitted record. Other writes still use the
general extent overlay. The legacy checkpoint proof uses the production row
decoder's exact-name and extent contract. An encoded empty row decodes to an
empty extent map. An encoded rebuilt singleton decodes to the same offset-zero
extent and exact length and physical offset used by reclaim. The production region writer
proves the newly appended interval satisfies the same byte contract as the
decoder. It writes the exact name and logical length, and the encoded extent
count matches the rows emitted from the source map. Every row decodes to its
original logical start, logical end and physical offset, and every source
extent has a row. The production catalogue writer proves that the encoded
magic and region count precede one contiguous interval for each source entry,
with the last interval ending at the payload boundary. The proof assumes that
the supplied name callback is defined and that the source maps satisfy their
B-tree invariants. Concrete name projection across encode and decode, the
paged checkpoint path and persistence of the encoded bytes remain open. A nonempty source must read back exactly the source bytes from the extent at the returned physical offset, provided the stable image contains the copied stream there. Connecting stable readback across every visited region remains a production obligation.

Hosted volume publication now requires a successful flush of the record
prefix before the footer writer receives the file. It confirms durability
only when the footer write and final flush succeed on that same backing.
The checked sequence preserves the prior confirmation state on error.
On retry, the native pending boundary avoids a second commit append.
The checked footer writer preserves every byte in the selected record prefix
on success and on any truncate, seek, or append error under the output
contract. Induction preserves the same prefix across any finite sequence of
footer attempts at the retained boundary. The checked footer reader rejects
a short suffix at that boundary. If EOF offers a different complete candidate
while the new suffix is short, any accepted candidate must declare its own
earlier physical offset. This prevents a partial footer from publishing the
new record boundary. If the record prefix survives and the recovered extent
ends at most one footer width past it, even a full-width torn footer cannot
include any footer bytes in the record interval it publishes. An accepted EOF
candidate's checkpoint-to-end interval contains exactly the corresponding
bytes of the retained record image. The proof allows arbitrary bytes in that
suffix. It assumes the platform preserves the prefix and bounds the recovered
extent. The production footer decoder also accepts a complete footer at
its declared offset when the emitted bytes and checksum are retained and
the checksum function agrees for equal input bytes. The accepted checkpoint,
end and sequence equal the three encoded fields. Cold open now reads the selected footer interval through the checked
positioned reader. Its verified handoff loads the checkpoint at the decoded
offset, limits that read to the decoded durable end, and passes the returned
header and payload at that same offset to the decoder. The positioned-media
and checksum implementations still supply their native contracts. Cold
startup checks the checkpoint's physical extent before returning recovered
state. If its end equals the decoded durable boundary, the footer and
checkpoint sequences must match. If records follow the checkpoint, replay
starts at its exact exclusive end and uses the same decoded boundary and
expected sequence. The production footer-tail replay driver advances by
strictly increasing record ends within the durable limit. It cannot report
success without a successful application of a terminal commit at the
footer's exact end and sequence. For each successful run the checked loop
also constructs a proof-only trace from the decoded checkpoint cursor and
sequence to that terminal commit. Every adjacent pair records one successful
callback at the predecessor cursor and sequence with the same durable
limit. The trace accounts for the physical interval in order and threads the
owned namespace from the decoded checkpoint through each callback. The
namespace returned at the last commit is exactly the state in the final
trace row. The native callback still owns each record decode and state
transition. Two completed footer-tail traces from the same checkpoint and
initial namespace agree at every cursor, sequence, commit flag and namespace
when their successful callbacks agree for the same inputs. At the durable
limit neither trace can have an extra step because every step must advance
within that limit. Equal retained media and faithful, deterministic native
transitions must still supply callback agreement. Two successful committed-prefix replays produce the
same namespace when they begin from the same state, reach the same boundary,
observe identical records, and apply a deterministic state transition. The
proof compares every replay step. Native read and transition contracts must
still establish those premises from the retained physical bytes. The normal
header reader and the fallback scan now share checked decoding of the sequence,
operation tag, logical offset and checksum from the same fixed header used
for framing. The checked name-read handoff requests the name span from that
framing result. Both readers now use the checked positioned-read loop for
the fixed header. Given the retained media read contract, every successful
header read assembles the exact 75-byte interval from that same image, even
when the platform read returns only part of the requested buffer. The name
read uses the same positioned media contract at the interval derived from
the header. A checked comparison proves that two images with equal retained
prefixes return identical successful fixed-header and name reads wholly
inside that prefix. The header comparison also covers independently
derived record spans. Two successful reads of an equal retained prefix at
the same cursor yield identical physical extents, declared lengths, name
bytes, operation tag, sequence, logical offset and encoded checksum.
This uses the production span and fixed-field decoders. The native
operation decoder accepts exactly the nine defined on-disk tags and
returns the operation whose discriminant is the input byte. The native
record readers apply the same byte-preserving typed key conversion as the
legacy checkpoint reader. A successful record key projects to the exact
verified name bytes. Rename and replace also use that conversion for the
destination supplied by the authenticated payload. The same checked map
transition applies standalone rename and replace records and each metadata
transaction entry. It requires an absent destination for rename and an
existing one for replace. Success removes the old key and installs its
exact value at the destination, including a self-replace. A refused
individual transition preserves the map. The checked metadata loop
witnesses each entry in input order and its exact resulting map. Success
requires the full list. On failure the map corresponds to the successfully
applied prefix, and cold recovery discards that private replay state. Live
commit runs the same loop on a projection of the touched names before
append. The lifting theorem starts with matching occupancy at every touched
name. Given a successful preflight trace and coverage of every source and
destination, it constructs the same ordered moves over the full namespace.
It preserves the membership and value of every untouched entry. The native projection builder now uses the same move descriptor as
application. The checked builder records occupancy of both names for
every entry, assuming the descriptor yields consistent names, and includes
only keys present in the full map. The live path now uses the checked
handoff to carry the same immutable entries and the owned state guard
through preflight, append and application. A successful result witnesses
all three stages in order. The native append callback still supplies the
premise that journaling those bytes preserves the namespace, and the
typed descriptor must establish its exact relation to the wire payload.
The native metadata encoder and decoder now share machine-checked name
framing. The writer appends the two little-endian length bytes and the
entire name without altering earlier bytes. The reader takes the declared
interval and advances to its exact end. The checked production move
encoder now composes these fields within a single record. A successful
append emits the supplied tag, framed source and framed destination in
that order while preserving the preceding payload. The production reader
takes the exact tag and names from consecutive wire intervals, decodes each
name at its own position, and advances to the exclusive end of the move.
It retains the original source-before-destination validation order.
The production transaction reader now returns exactly the declared
positive count within the configured limit. Its proof tracks increasing
record boundaries, one constructed move at each wire tag, and complete
consumption of the payload. Trailing bytes cause refusal. The production
writer now proves that the emitted count and complete ordered sequence
account for the payload exactly, with each frame tied to the descriptor of
the corresponding input move. The reader trace
also retains, for each constructed move, the precise source and
destination slices supplied to its key decoder and their associated typed
values. A one-move comparison now proves that a successful reader
at the matching writer offset consumes the exact encoded frame and
recovers the original tag and name bytes. The corresponding transaction
theorem aligns every reader and writer cursor by induction from the shared
count boundary. Given matching successful traces of the same length and a
round trip through the key and move constructors for each original entry,
the recovered typed list equals the entire original list in order. The native
metadata mutation constructor and projection now have checked contracts
over the operation tag and typed keys. They preserve both keys and choose
rename for tag 1 and replace for tag 2. Native metadata names now use the same
checked byte-preserving key decoder as standalone records. A successful
parse must project back to its exact input bytes. A comparison theorem
derives key equality from successful byte-preserving decoding and an
injective key projection. The native projection now gives the UTF-8 bytes of the
stored logical region name. The verified UTF-8 inverse proves that equal
projected bytes identify the same name. The record, metadata, legacy snapshot,
and extent-index readers share a checked UTF-8 validator and portable region
name policy. The validator proves every byte forms part of a complete scalar
before borrowing the input as a string. The borrow relies on the existing
Verus standard-library contract for `str::from_utf8_unchecked`. The checked
key reader accepts exactly the portable UTF-8 names and retains the exact input
bytes. A composition of the production writer projection and reader recovers
the original logical name from every portable key. Acceptance of a complete
writer payload now follows from the writer's complete frame trace when the
typed callbacks accept the written names and operation tags. The native
writer and reader now use those checked callbacks directly. For a nonempty
transaction within both count bounds whose keys are portable, the checked
composition proves that writing and reading succeed and preserve the ordered
list of operation tags, source names and destination names. At the production
limit of 1,024 moves, two 512-byte names and five framing bytes per move, plus
the two-byte count, fit within the recovery reader's two MiB payload bound.
The proof checks the actual writer offsets and shares the production limits.
The native buffered append now calls a checked writer that emits the header,
name and payload on the same handle. Under the file adapter's cursor-write
contract, success records the exact payload interval and preserves the bytes
outside the record, including any older footer suffix pending cleanup. The
fixed-header encoder and recovery framing also compose directly. Given a
complete emitted record with a valid name length, recovery derives the same
physical payload interval and reads back the sequence, operation, logical
offset and checksum fields exactly. A checked composition runs the buffered
writer, the production record barrier and footer confirmation, then reopens
and uses the positioned header, name and payload readers. If the reopened
image retains the confirmed prefix and the reads
and checksum check succeed, the checksum callback received the exact emitted
payload. For an in-place append, the checked crash model distinguishes a cut
during record writes, a cut after the record barrier while writing the footer,
and a cut after footer sync. Under the respective platform retention contracts,
the old prefix survives all three, the new record survives either post-barrier
cut, and a completed footer sync retains the exact committed EOF. An admitted
footer after an interrupted footer write can only select checkpoint bytes
within the retained record prefix. At a synchronized EOF, the production
positioned reader and footer admission recover exactly the committed
checkpoint position, end and sequence, given successful I/O and the hash
contract. The production checkpoint loader and replay dispatcher carry those
coordinates to the checkpoint and tail callbacks. If the checkpoint already
ends at the footer's boundary, recovery keeps its decoded state and checks its
sequence against the footer. Otherwise it replays to the footer's exact end
and sequence. The per-record replay step first checks the physical interval
and sequence, then verifies and loads the selected payload, then applies that
same record and payload to the private namespace. On success the proof carries
the intermediate payload as an erased witness. An application error returns
without publishing a recovered namespace. Native recovery retains each
header's payload offset and length together as the selected span. The
production payload reader converts that span's length, reads the exact
interval, and hands those bytes to the selected record's checksum callback.
The retained-record proof uses the same span reader. Repeated interrupted appends preserve an
acknowledged prefix if each retry starts beyond it. The native file adapter
and crash evidence still have to establish those retention contracts.
For an authenticated metadata payload, the native replay helper now links the
complete wire decode to the ordered namespace transition trace. Its move
descriptor preserves both decoded names and the exact rename or replace policy,
and a decode error leaves the candidate namespace untouched.
Metadata payloads
also use the retained-media read
contract, and the reader hands those exact bytes to checksum validation
before returning them. Two successful payload reads inside equal retained
prefixes therefore agree byte for byte. The production checksum loop for
streamed write records adds the exact positioned payload interval to the
hash context in order, without allocating a buffer the size of the record.
This proof assumes the media and hash adapters implement their contracts.
This ordering relies on a successful host flush persisting the record prefix;
the filesystem and device refinement remains open.

The pinned Rust 1.95.0 implementation of `File::sync_all` calls
`F_FULLFSYNC` on macOS, `fsync` on Linux, and `FlushFileBuffers` on
Windows. On macOS the operation requests a drive-cache flush. On Linux
the file barrier includes file metadata, and directory publication has
its own barrier. On Windows the hosted swap path separately flushes the
published file handle. The file-flush API documentation by itself does
not establish persistence of that namespace change.
[Rust Unix implementation](https://github.com/rust-lang/rust/blob/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sys/fs/unix.rs#L1293-L1303)
[Rust Windows implementation](https://github.com/rust-lang/rust/blob/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sys/fs/windows.rs#L377-L384)
[Apple cache-flush semantics](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/fsync.2.html)
[Linux file and directory flush semantics](https://man7.org/linux/man-pages/man2/fsync.2.html)
[Windows file flush semantics](https://learn.microsoft.com/en-us/windows/win32/fileio/flushing-system-buffered-i-o-data-to-disk)

For the record-first publication proof, the host obligation is that after a
successful file barrier every subsequently recovered image for that same
backing keeps the selected record prefix and its file extent. Writes after
that barrier may alter the footer interval, including leaving a partial or
absent footer. After confirmation, the recovered image must also expose the
complete footer unless a later publication supersedes it. Under these
retention premises, an exact positioned record in the prior committed
prefix survives every append cut. The new record becomes available at its
exact append address after the record barrier, even if the footer is absent
or torn. The retained Commit proof now derives its positioned record
premise from that append cut and then calls authenticated readback and
snapshot application. It does not require a readable footer for this
specific record application. If fallback has reached that record's start,
the positioned fixed-header read drives its real record classification and
advances the scanner to the emitted record end and sequence. The proof
assumes successful I/O, an admissible frame and the scanner's arrival at
that cursor. A separate composition runs the production bounded prefix
replay to the new record's start. It threads the returned private namespace
and predecessor sequence into the barriered scan, conditional on the prefix
reader and record application contracts. The composed Commit step advances the committed frontier to
that checked end and sequence only after successful authentication and
application. The composed recovery witness runs prefix replay, the new
record scan, authenticated application and frontier selection in order.
It returns the recovered namespace and exact new frontier together. For
a nonempty snapshot, the returned namespace is the successful decoder
result for the authenticated bytes, original offset and original sequence.
The proof takes the earlier replay callbacks and host retention as premises.
A missing record or failed application preserves the prior
private namespace. For reclaim, the
separate obligation is preservation of one certified backing through the
platform namespace changes. These obligations apply to the filesystem,
mount configuration, backing device and cache in combination. Process-exit
and synthetic byte-image tests exercise the recovery implementation with
those inputs. Qualification of that storage configuration needs evidence
that the relevant reboot or power-loss outcomes satisfy the same premises.

The production paged checkpoint decoder uses verified reads for the declared
region count, exact length-prefixed name, logical length, and optional root
reference. The reference flag either denotes no reference or selects exactly
one full reference from that region's wire interval. Invalid flags and
truncated fields fail before reference decoding. The shared production
reference decoder checks the exact width and reserved bytes and binds each
field, including the checksum, to its original wire position. The checked
parent comparison requires both an earlier sequence and a complete record
ending at or before the parent offset. The production read handoff requests
the exact reference offset and passes that same header to page validation
only after the observed sequence and checksum match. Its contract assumes the
read callback reports the native header faithfully and the decode callback
validates the payload and summary. The checked production decode handoff
passes the payload returned for that exact header to the page decoder, and
releases the decoded page only after the reference validator accepts it.
The record offset is reconstructed from the payload offset and exact
framing widths with checked subtraction. Traversal also uses a checked handoff
that releases only the exact page read and validated with the same reference.
The shared child-summary check proves that a child lies within its parent
range, has fewer extents, and descends by exactly one level. The production
full-tree count recurses only at smaller levels, accumulates every child
subtotal with overflow checks, and compares the result to the root extent
count. The checked count assumes the native callback supplies the validated
page and its complete children or leaf count. The production page decoder
now uses a checked loop for leaf entries and branch references. On success
there is exactly one decoded entry for each declared fixed-width slot, in
wire order. The checked production frame derives that interval from the
page magic, level and count, and requires zero reserved bytes and trailing
padding. The production leaf decoder reads the exact logical start, logical
end, and physical offset from each slot. A checked calculation binds the
physical end to that offset plus the logical width and rejects overflow. This
calculation supplies the page boundary check. The checked production summary
uses the exact outer span of the supplied leaf or child ranges. It proves
that every accepted pair is ordered and disjoint. The production branch
summary also checks that each child is one level below the parent and sums
all child extent counts without overflow. The paged
catalogue publication loop
proves that it returns exactly the source keys and that every returned state
passed the region callback for its source value. The native callback verifies
the tree at the region root before building the replacement state and shares
the page ownership set across regions. The production page claim preserves
disjoint physical record intervals and rejects duplicate starts and arithmetic
overflow. The proof assumes the ordered-set adapter reports the immediate
predecessor and successor. A failed claim leaves the set unchanged. The loop assumes that cloning preserves
key identity and that the callback implements that validation. Wire-name
validation and ordering, whole-tree correctness, and durable page readback
remain open.

The native legacy checkpoint decoder now derives each extent from its three consecutive little-endian fields. The checked decoder accepts a complete row exactly when the logical interval follows the preceding extent, fits the region length, and maps inside the supplied physical image boundary. Success advances the cursor by 24 bytes and returns the decoded logical start, logical end and physical offset. The native extent loop proves that the returned map contains every declared row with all three fields preserved and contains no other entries. The production catalogue loop also proves that it returns exactly the entries supplied by the region decoder, rejects duplicate keys, and consumes the entire payload on success. The loop assumes the region decoder advances within the payload on success and the key ordering agrees with equality. The production header readers bind the declared region count, exact name bytes, logical length and extent count to their encoded fields. The production region reader composes these contracts. On success it returns the key produced from the exact name bytes, the decoded region length, every declared extent and the cursor at the end of the same interval. The production catalogue uses that same checked region reader at each cursor. Its successful result binds each unique key and value to consecutive wire intervals that fill the payload after the header. The checked catalogue builds the concrete recovered RegionState. Every entry retains its decoded logical length and extent map with an absent page root and zero paged base limit. The production key adapter validates the portable UTF-8 name and checks that projecting the key back to bytes matches the exact name field before installing it. The catalogue proof carries this byte equality into every recovered entry. The platform UTF-8 and portable-name validity rules remain in the native parser. Footer recovery passes the admitted checkpoint offset and durable end to the checked loader. A successful load hands the decoder that same offset and the header and payload returned by that read. The production record reader uses the checked payload loader to release exactly the bytes obtained at the requested payload offset and length only after the same bytes pass the checksum callback. Both the main header reader and the fallback candidate reader use the checked record span. It derives the name and payload addresses from the physical record start and exact encoded lengths, and admits a record only if its complete span fits the supplied durable boundary. The fallback header scan admits each record at the expected sequence and advances to the exact end of its span only after application succeeds. At a torn or uncommitted tail it withholds the scanned namespace and reconstructs exactly the last committed prefix. Production reconstruction of that prefix uses the checked replay loop. A successful result has a contiguous trace from the volume header to the exact committed end. Every step passes the record read at the current cursor to the native payload reader and state transition, preserving order and keeping intermediate state private. The trace assumes each record reader reports a positive length. Binding native positional reads and checksum observations to the stable backing image, authenticating the full fallback scan, and synchronized-byte persistence remain open.

The restart induction preserves a complete selectable image over any finite sequence of interruptions during recovery. Each interruption must preserve the previous binding until an active name is confirmed, and interruption during cleanup must preserve that active binding. Verus checks the induction and composes the invariant with the production artifact selector. A companion theorem starts from any modeled reclaim cut and carries the acknowledged root and object certificate through every permitted recovery interruption to the bytes decoded by the final successful reopen. The native cleanup now uses the checked retained-handle sequence before removing either sibling. A proof consumer of the production cleanup routine requires the active sync and identity recheck to identify the certified image. It discharges the removal callback’s precondition from the recoverability of the acknowledged journal and arena in that image, and carries the certificate through either successful cleanup or a removal error. The proof requires that the active-name check and synchronization callbacks observe the actual platform namespace. Establishing the platform crash outcomes for promotion, synchronization and cleanup remains open.

Startup adds a separate selection step before volume open. Ordinary runtime startup must recognize a detached predecessor as existing storage so it reaches the locked recovery selector. [PR #2742](https://github.com/astrid-runtime/astrid/pull/2742) addresses this main-branch dependency. Authority-sensitive startup still requires existing canonical media before it invokes the authorization callback. For that path, the proof must track the surviving predecessor separately from permission to promote it or open ingress.

`hosted_journal_scan::extend_recovered_image` now composes a previously recovered journal byte image with one more authenticated physical frame at its exact end and an accepted replay step. Its prefix lemma proves that the append preserves the earlier scan result, including transitions for other principals, rather than assuming the result again on the extended image. It does not establish that a successful `persist_group_legacy` acknowledgement leaves that entire image durable after a crash, that arena objects and the root frame survive together, or that the native restart opens and scans that same durable image. Those production and crash-boundary links remain required before using the recovered map to justify the acknowledged revocation and consume markers.

`hosted_journal_scan::extend_recovered_batch` repeats that physical-prefix argument for an arbitrary ordered group. Each measured intermediate image must preserve all earlier bytes, place the next authenticated frame at the previous end, and apply its decoded transition to the preceding map. The theorem then recovers the last map from the last image, including groups with repeated principals. It does not infer those measured images from `write_all`, `flush_region`, `sync_data`, container sync, or reopen; those are still production refinement obligations.

The source ordering that this refinement must match is concrete. `DurableEngine::process_commit_batch` holds the engine writer and a physical representation guard while `persist_group_legacy` appends object and commit frames and syncs the arena. `publish_group_roots` then appends and flushes the root journal. `publish_commit_frontier` advances the index frontier and, for a volume, syncs the retained container before `receipt::release` publishes roots and `receipt::deliver` wakes successful callers. On reopening, `recover_volume` replays any existing transaction WAL, scans the root journal with `recover_roots`, and validates reachable arena objects before returning the restored map. The proof still needs a byte- and target-preserving relation from each of those successful native operations through host crash and reopen to the measured images used by the scanner.

All seven operations in `astrid:kv/host@1.0.0` enter through `impl kv::Host for HostState` in `crates/astrid-capsule/src/engine/wasm/host/kv.rs`. Get, set, delete and compare-and-swap take a key. List, paginated list and clear take a prefix. Both list operations call the same backend prefix listing. The cursor and limit select a page after that listing returns.

The shared host adapter checks invocation authority and, where installed, acquires the effective principal's tracker guard before handing the selected scoped store to the operation. It holds admission through the semaphore wait and completion of the storage future. The scoped store supplies the namespace to the backend independently of the guest's key or prefix.

The production store selector takes the invocation store when present and
otherwise keeps the runtime's load-time store. The shared WIT adapter hands
that store and the unchanged operation to a synchronous sink which borrows the
owner guard until it returns. The sink waits for the backend future. The
tracked-call model composes this handoff with the production tracker and
durable owner selector. A retired tracker cannot admit a new call. For an
admitted call, an isolated neutral store remains neutral, and a pinned store
can address only its original owner, with both namespace and current UID
matching. A mismatch denies the modeled action. The active count returns to
its prior value on completion. The modeled sink receives a borrow of the same tracker after admission, with its active count one above entry. The model covers a tracked call; deployment paths without a tracker and namespace-only stores require separate treatment. This result assumes store construction matches
the modeled binding. Interleaved retirement, future cancellation, reply
delivery and backend persistence need separate refinement.

The hosted owner codec preserves the existing durable spelling. System is one zero byte. Principal and fleet use distinct tags followed by all 32 UID bytes. The checked decoder accepts exactly these forms. A consumer composes pinned guest selection with encoding and decoding and proves that a matching selection recovers a principal with exactly the admitted UID, even if a fleet uses identical UID bytes. A regression checks the typed runtime adapter against the durable byte format.

The native tree captures the resolved owner in its blocking mutation and takes the expected root from that owner’s header. Live durable preparation and root-journal recovery use the same checked comparison of generation and all 32 commit bytes. A missing root starts at generation zero. A matching existing root advances once unless its generation is exhausted. WAL replay skips an already published replacement, applies a transition at its expected root and rejects other histories. A verifier consumer checks first and repeated replay for every admitted generation, including equal commit bytes across generations. These contracts assume the adapter supplied the correct owner’s root and decoded transaction. Connecting the prepared principal, bytes made durable, acknowledged result, cancellation and complete journal history to the guest admission remains open.

During native transaction preparation, the engine now constructs an immutable record containing the target owner, expected root, replacement root and journal bytes returned by the encoder for that same transition. Both WAL staging and appending borrow this record. After the group durability frontier succeeds, the engine supplies its owner and replacement to root publication and returns that published root in the commit acknowledgement. The checked consumer composes pinned guest selection with encoding, WAL append and publication. A successful modeled result carries the encoder and append postconditions for the same bytes and the publication postcondition for the same owner and acknowledged root. The group loop, its actual commit frontier, store lookup and B-tree updates are still outside the proof. In particular, the consumer assumes it received the right transaction for the guest call.

The root journal and WAL use the same transition payload encoder. It writes the length and owner, tags the optional expected root, and writes each generation, identity scheme and 32-byte commit in order. The production journal and WAL transition readers share the checked tail parser. It checks field boundaries, advances after a complete field, validates scheme bytes, and requires the replacement to consume the remainder. The WAL also uses the checked owner-length reader. Snapshot entries use the same fixed-root parser. A round-trip consumer runs the production owner selector, owner codec, prepared-root constructor, payload encoder and WAL field readers. WAL generation validation also consumes the checked live successor decision. For every valid pinned guest selection, decoding returns that same principal and both roots, with exact generation and commit bytes. A hosted regression issues WIT set and compare-and-swap calls for two principals using the same key. The child exits after both acknowledgements without closing the store. The parent opens the same storage and reads each principal’s value through the WIT host. This establishes the payload relationship in the verifier and exercises one abrupt restart in the runtime. Frame selection, checksums, outer numeric conversion, validation against the live owner codec, snapshot restoration and the physical durability frontier have separate obligations.

The live WAL writer validates the prepared journal bytes against the transaction owner, expected root and replacement. It feeds those same bytes to framing and the transaction digest. The shared logical record codec appends and recovers the kind, flags, reserved bytes, sequence, ordinal and exact body. Before dispatching a record in an active transaction, the production scanner checks its sequence and ordinal against the active position. The round-trip theorem includes the encoded position and the guest's owner and roots. The scanner decodes each 72-byte commit marker and compares the transaction sequence, the three record counts, the logical byte length and all 32 digest bytes to the observed transaction. Only a successful check constructs the marker consumed by replay. The repair probe and canonical replay share a descriptor accumulator. It releases a batch only for the matching begin offset, sequence and object and root counts, and discards a torn tail. For an arbitrary commit body and arbitrary ordered object and root descriptors, the verifier checks that the released batch contains exactly those descriptors. A byte-cut regression runs the production scanner and accumulator at every truncation of a two-owner WAL and checks the visible owners. These results assume the scanner's observations reflect the correct physical stream. The stable-stream argument below handles physical frame bounds and interior candidates. Establishing which bytes the file adapter actually supplies and applying committed descriptors to the durable owner map remain proof obligations.

For Begin, Object and Root records the writer constructs one measured record with an immutable body, kind, flags, sequence and ordinal. Its verified write method seals the physical frame, returns the updated counters and passes the same record to the digest callback. The scanner constructs a measured record from the stored body it selected, including compressed object bytes. The round-trip theorem reads the emitted frame at its boundary between arbitrary neighboring bytes under a supplied physical payload limit with the physical and logical decoders, checks its features and position, and recomputes identical counters and digest input using the reader transition. The prefix theorem composes that result over any supplied list of representable records with supported flags, then checks the emitted Commit frame. The production marker constructs the Commit header sequence, ordinal, and body from the same counters. Given arbitrary neighbor bytes and independent scanner counts and digest, the framed-marker theorem checks the 92-byte payload limit, nonzero sequence, at least one root, count equality, and digest equality. The writer list theorem uses a separate frame for each supplied record.

A separate reader theorem starts at a supplied offset in one immutable byte stream. It follows each decoded extent to the next frame and stops at the first confirmed Commit. A successful result identifies the contiguous Begin, Object and Root intervals and the end of Commit. The verifier binds the kind, stored body, sequence, ordinal, physical checksum, logical counts and transaction digest to those bytes. It passes the marker recovered from this stream into the production replay accumulator and proves that the released batch contains precisely the Object and Root spans in their original order, bound to the Begin offset and sequence. It also proves acceptance whenever the stream contains a complete layout satisfying those framing and measurement rules. The executable loop receives no layout or event list. The production scanner and object rereader use the same logical header classifier. A writer-to-reader theorem constructs a Begin, Root and Commit with the production encoders for any nonzero sequence, representable bodies and shared deterministic hash functions. It supplies the resulting layout to the reader and recovers its exact ordered trace, Root span, counters and digest. These are stored bytes. Semantic validation of the bodies, torn-tail disposition and durable root-journal publication require further composition. The checksum is a shared deterministic function in the proof. Equivalence between incremental BLAKE3 updates and hashing the concatenated transcript is assumed. The runtime adapters still choose the initial input, do actual file I/O, feed BLAKE3 and publish the result. A fixed byte-vector regression exercises the production writer adapter against independently encoded frames and a domain-separated digest.

For a representable batch with one Begin, any number of already encoded Object bodies, one Root and one Commit, the writer proof now constructs all physical frames from the measured records. Each append uses its own frame boundaries. The proof discharges the pending acknowledgement, reopens the same WAL target, and drives the transaction scanner from the stable bytes. It recovers every supplied object in order with its stored encoding flag and absolute byte range, along with the root and the commit digest over the ordered logical transcript. Empty object sets and mixed plain and LZ4 flags are included. The caller supplies the Begin, stored object and Root bodies. The theorem assumes successful WAL I/O and faithful sync and reopen. The prepared-object consumer below supplies those bodies for the all-fresh case.

For a fresh publication, a second consumer starts with the graph selected by the owner’s root comparison. With empty pending, indexed and validated sets for the declared rows, it runs the owning walk against the supplied lookup table, collects every declared record, encodes it under its own identity and submits the batch with the selected root. The native prepared-frame identity check and strict object order check also run in this trace. Every recovered Object descriptor binds the canonical record’s bytes or its selected length-prefixed compressed bytes to an absolute range on the acknowledged WAL. The recovered root decodes to the same owner, predecessor and replacement. The graph may refer to existing dependencies outside the fresh set. Their availability is assumed through the supplied lookup table. The Begin body is supplied. Deduplicated or mixed fresh and reused batches, short or torn writes, subsequent checkpointing and cold admission still need end-to-end composition.

When the durable engine appends a WAL group, its first transaction merges staged arena records with that transaction’s prepared frames. Subsequent transactions use only their own prepared frames. The shared merge walks both ordered maps and passes one row at a time to the writer. Its success trace projects back to both full inputs, preserving each key and payload. Equal keys produce one row carrying both values. The resolver accepts the prepared frame only when its decoded record equals the staged record. Decode and collision errors stop the walk. The error trace identifies the successful prefix and the first failed callback. The native adapter supplies the decoder and the calls into the WAL writer. The theorem stops at that callback boundary. It does not yet connect the returned descriptor, root append, group flush and caller acknowledgement in one proof.

The WAL group writer prepares each accepted transaction’s frames from that transaction and retains the pair for overlay installation. It holds the WAL writer lock while running the checked group loop. For each accepted transaction in order, the loop begins a transaction, submits its object frames, submits its root, and finishes its commit. Only the first object submission includes staged arena records. A single flush follows all commits. Success returns the result of flushing the writer reached by the whole sequence. A separate checked handoff passes the same staged records, transaction group and successful flush result to the overlay installer. An error after the flush can still prevent overlay installation or caller acknowledgement. An error identifies the prefix of successful calls and the failing action. A failing action can itself have written bytes. The native adapter implements these calls using the WAL writer and its backing store. A proof that a particular marker survives a crash must also connect those writes, the sync result, overlay installation, and the receipt eventually released to the caller.

The fresh-table recovery theorem takes the Object descriptors emitted by that readback. It decodes each captured plain body or expands its length-prefixed LZ4 block, authenticates the canonical record with the storage reader, and inserts the decoded record under an identity computed from its fields. Success reconstructs exactly the freshly declared keys, with every field and labelled reference preserved. The producer graph and canonical row list are erased proof witnesses. The recovery loop takes its count and stored bodies from the released Object descriptors. The authenticated decoder returns each entry’s name from those bytes, so recovery can run after the producer’s memory has been discarded. The proof assumes the record identity function and successful decompression agree with their producer counterparts. A decompression error or reference allocation failure returns an error before exposing a table. The recovered canonical payloads are submitted together through the production arena batch appender on a distinct file target. Each returned index entry locates its corresponding header and payload beyond the old file prefix. If the subsequent closure walk fails, every freshly appended frame is still present in the arena image. The native replay path synchronizes the same arena before releasing the returned locations for indexing. Recovery carries the flush result with the index. The native backing calls the file sync and returns a stable-file result only on success. That result binds the frames to the stable image even if the later closure walk fails. A sync error prevents release. The volume backing returns an awaiting-container result. Persistence there requires a subsequent container sync. The operating system’s file synchronization guarantee remains trusted. The production materializer then walks from the replacement commit decoded from the WAL Root. A successful result establishes that the recovered keys form a closed, acyclic ownership graph including the selected state and component. A missing owning dependency or cycle returns an error. Joining retained objects from earlier publications and admitting a principal from the reconstructed state remain open.

After a stable-file flush, cold recovery opens sequential and positional readers on the same target and stable image. It starts with an empty index. The sequential scan reads physical frame headers, checks the bounded payload and checksum, authenticates each record and indexes its actual file offset. It stops at the measured end of the file. Verus proves that the newly appended frames cover the entire interval from the old file length to that end without gaps or overlapping frames. The writer’s index and row order are erased witnesses. Starting at zero reconstructs the entire fresh arena. Starting at a certified nonzero offset reconstructs only that suffix. On success, the production indexed reader rereads each record at its reconstructed location. Every field and labelled reference agrees with the publication. The journal validator uses the resulting table and the reconstructed root history to recover exactly the union of the admitted closures. A journal refusal identifies an affected history entry and offset. A pending-container receipt cannot enter this path. The production scanner can repair a damaged suffix. The cold reconstruction theorem applies to complete certified frames and proves the result under faithful open, length, cursor, read and sync operations, and agreement of the checksum and object identity callbacks. Merging retained prefix objects and container synchronization remain open.

For a complete journal of canonical transition frames, recovery opens a second reader on the distinct durable root-journal target. It starts at offset zero with an empty history. Each accepted physical frame supplies the bytes parsed by the production journal header and transition decoders. The principal codec and canonical replay check bind the owner, prior root, replacement and physical frame offset. A conflicting prior root or invalid generation refuses recovery at that frame. A successful scan reaches the measured end and reconstructs the last accepted root and journal offset for each owner. The closure validator consumes that map directly. The ghost frame sequence describes the durable bytes and checksum witnesses. The WAL transition writer now certifies its appended journal frame against every previously certified prefix. Its checkpoint proof carries the extension to the durable root image identified by the canonical handle. Given a consecutive prefix and a matching predecessor and generation, a scan from zero recovers the previous history with exactly that owner updated at the old journal length. An I/O error identifies a header or payload read on the same target. This composition requires an applicable WAL transition, successful synchronization and checkpoint, and a faithful reopen. The scan takes its bounds and owner values from the file and codec. The theorem assumes a faithful reopen and canonical transition frames, and leaves damaged tails and the connection from every acknowledged publication to these durable bytes open.

For compacted root journals, the native compactor and the checked writer now use the same snapshot encoder, payload limit, frame header and two physical writes. A successful append preserves all encoded names, roots and row boundaries. For an initially empty journal, a successful native sync and faithful reopen let the checked decoder and restore fold reconstruct exactly the supplied owners, roots and zero journal offsets, including the empty snapshot. The principal codec must round-trip the distinct owner keys. A pending container must reach its own persistence point. The same root payload dispatcher runs in native startup and the cold proofs. A separate composition starts at physical zero, restores the first snapshot, and continues from its returned cursor to the measured end on the same reader. Every following transition checks its predecessor and generation against that restored history. This result assumes complete, canonical, checksummed frames. Selection and sorting of live compaction roots, replacement-file promotion after a crash, and joining snapshot history with a rebuilt retained-object arena remain open.

The arbitrary-input journal proof in `hosted_journal_scan::recover` starts with a measured interval from zero and no assumed frame layout or owner list. Native startup passes its concrete root-history visitor directly to the same `frame_scan::scan_root` entry point as the proof. That entry point selects the root magic, frame version and physical start at zero. It uses the shared payload dispatcher and history fold. Success accounts for the entire interval in physical order. Each callback receives the exact authenticated bytes and file offset, and each accepted record advances the map from the preceding state. A framing failure identifies the failed cursor after replay of its complete authenticated prefix. A rejected record returns the authenticated payload and its physical offset for native diagnostics and preserves the preceding history. Header refusals identify the malformed header condition. For a decoded transition, replay refusal carries a byte-bound record and the canonical encoding, principal codec or predecessor/generation failure evidence for that record. Snapshot replay identifies position, order, principal, repeated owner or re-encoding refusal. Snapshot allocation failure is a separate outcome. The frame reader, checksum callback, metadata, native error reporting and seeks remain trust or integration boundaries. A checksum here identifies frame integrity under the configured checksum function. The principal codec, predecessor and generation checks govern which root changes are accepted.

For a measured root journal, `hosted_journal_scan::recover_live` consumes the physical scanner’s actual failure offset, decoded tail classification and accumulated principal map. The native adapter uses the same damage classifier and repair operation. Protected bytes and known interior damage are preserved. For a suspect tail whose location alone cannot decide repair, the production repair function searches from the next offset. The proof assumes the host supplies stable bytes from the measured file until repair, including across seeks and short reads. Truncation requires that no later offset contains a complete protective frame. The search covers every candidate start, including magic split across adjacent search windows. A protective frame has the expected magic, version, zero reserved bits and a complete declared extent. A bounded payload must match the domain checksum. A complete oversize frame conservatively prevents truncation without hashing its payload. A probe I/O or allocation error leaves the image intact. An incomplete declared payload takes the same search path. Successful truncation can bypass the search only for a short final header, when fewer than 52 bytes remain after the failed cursor. Consequently every successful repair excludes a later protective frame. A repaired result certifies the entire authenticated prefix on the same target and the order of resize and flush. Semantic rejection cannot enter repair. On probe, resize or flush failure no recovered map is released by this path.

A successful repair requires a durability fence on the owning backing. Native files use the file sync. Volume-backed recovery calls `Backing::persist_repair` with the selected region; the verified dispatcher returns the region only after its container sync succeeds. Ordinary file-level synchronization on a volume region can still defer persistence for grouped writes. The dedicated repair operation crosses the container fence before reporting success. A fence failure can leave the shortened length visible. The public volume reopen path syncs preceding mutations before scanning again. A regression injects failures both during repair and at that retry fence. The verified checksum loop feeds every candidate payload chunk in physical order to the hash state initialized for the frame magic and declared length. Native seek and read cursor behavior, exclusive or otherwise stable access to the measured file, and the correspondence of the specified digest to the BLAKE3 implementation remain trusted. This theorem does not establish resistance to concurrent writes through another handle. The host filesystem and volume implementation supply the sync and exclusive-access contracts.

For a file-backed journal, `recover_indexed` uses the scanned or repaired history to select the objects reachable from each recovered principal. Success binds each returned object to a validated physical frame on a distinct arena target. The returned object IDs are exactly the union of the validated root closures. `reopen_retained` also rebuilds the index from byte zero through the measured end of a canonical arena on that same target before it invokes `recover_indexed`. Its arena-layout premise is supplied by a replay receipt covering the whole image. The complementary arbitrary-input proof starts without an arena-layout receipt.

Native startup and `hosted_arena_scan::recover` run the same arena frame scanner and history visitor. The verifier starts with empty state and checks every accepted frame in physical order, including matching duplicates. Every indexed location has a corresponding authenticated frame and canonical object identity. On success the index covers the traversed prefix and the tail names the last accepted location. A semantic refusal or a failed repair releases no index. For file-backed recovery, `hosted_arena_scan::reopen` reopens a positional handle on the same arena target and uses its post-repair durable bytes to validate precisely the objects reachable from the restored principal roots. Stable host reads, handle reopening, digest implementations and file flushes remain trusted. For a volume with arbitrary arena and journal inputs, `hosted_arena_scan::reopen_volume` checks distinct region names within the same container, retains a successful container-sync receipt for each repaired region, and reads the objects after journal repair. For an unchanged region the returned medium retains its initially durable bytes. If the arena repair fence fails, the shortened prefix can remain visible on the medium but the caller receives no index. The native volume test also forces a fence failure immediately after root-journal truncation and checks refusal followed by a successful retry. The proof assumes the handle provider identifies the correct backing and preserves other regions while syncing. Whole startup orchestration, replacing the cache on a miss, representation-backed recovery, host crash behavior and inter-handle concurrency remain open.

For a nonempty checkpoint with contiguous indexed frames, `hosted_checkpoint_recovery::admit_physical_tail` checks the tail through the positional reader used by production. Both the header and its declared payload come from the same handle at the cached offset. Acceptance requires the header size and checksum to match the cached placement and the checksum of the physical payload to match the header. A contiguous walk through the corresponding arena bytes can only encounter entries present in the accepted index. This composition assumes the checkpoint entry reader observes that same stable image. For a cache hit that includes duplicate frames, `hosted_duplicate_recovery::reopen_cached` starts with an arbitrary candidate and the cache scan’s completion flag. Each gap must consist entirely of bounded, checksum-validated copies whose payloads match earlier indexed frames byte for byte. Each indexed entry must match the physical header and tagged object name. A present tail also requires a physical checksum match. The proof reads the root journal from a distinct region in the same container, retains its repair fence when needed and validates each restored owner’s reachable objects through the admitted index on the original arena handle. The entry reader and positional handle must observe the same stable arena. The witness starts from the raw checkpoint region. It runs the production frame scanner and history visitor from byte zero. The physical offset of each authenticated record is passed to its bounds validator. A complete scan retains the original durable bytes. A repaired scan accepts only the prefix preceding a repairable tail and retains the container-sync receipt for the checkpoint region. A later valid frame prevents truncation. A rejected record discards the candidate. The arena, checkpoint and root journal are distinct regions of one container, and the checkpoint and journal have separate repair receipts. The first record must consume a whole snapshot. Each following delta must name the preceding arena length, keep or increase that length and preserve every prior object location. Its resulting map contains exactly the previous and added keys. Both record kinds check the scheme, physical row order, encoded lengths and tail fields. The caller supplies the location-bounds validation result. This links the last decoded state to the index used for the owner’s reachable objects. Cache replacement on a miss, representation selection, host I/O behavior, isolation between regions during a container sync and the digest implementation remain outside this composition.

For a group containing Begin, one Object, one Root and Commit, the checked writer submits all four frames, drains the pending acknowledgement and reads back the stable extent on the same WAL target. The scanner releases both descriptors from that group. Their absolute offsets locate the exact stored payloads in the reopened image, including after a pre-existing WAL prefix. The Commit digest binds their order, encoding flag, counts and payload bytes. For token markers, the trace starts with the marker namespace and token UUID. It uses the production delta and object encoders, compression selection, length-prefix writer and reader, and arena batch writer. After replay, the distinct arena target contains the canonical marker object at the returned location. The companion Root record decodes to the supplied owner, predecessor and replacement.

The tree writer and the root-selection proof use the same two-step header staging function. After staging the component, the writer constructs its principal-state record, inserts it into the transaction context, and uses that insertion’s object ID as the owning state edge of the commit. It then inserts the commit using the context returned by the first insertion. On success the caller receives the second insertion’s commit ID. A prior root contributes its commit ID as a lineage edge. Both headers retain their supplied references. Native staging delegates identity and collision checks to the transaction-local record map. Selection binds the prepared commit to the supplied owner and expected generation. The native tree writer prunes its staged declarations by following owning references from the selected commit. The writer moves each selected entry into the declaration vector. Its rows are sorted by object ID and represent exactly the least subset of the input closed under owning edges to other staged records. An edge to an existing object outside the table does not require restaging that object. Cycles terminate. Lineage, evidence and derived references alone cannot retain a declaration. The shared declaration constructor attaches the supplied principal, prior root and selected commit to those rows. A captured engine session supplies its authority for sealing. A writer without a session produces an untrusted declaration. The publication proof admits the same-engine declaration and feeds its actual rows to root selection, preserving the staged commit, state and component. The native adapter supplies the captured authority and implements engine identity with pointer equality. Durable publication and its behavior across cancellation and restart remain separate obligations.

For the token marker, the journal replacement comes from the production root selector. The native KV header builders construct the state record with an owning `kv` edge to the marker and the commit record with an owning `state` edge to that state. They preserve the other supplied references and add the prior commit as lineage when one exists. The checked transaction declares all three records under their derived identities and compares the expected root against the pending or published root for the encoded owner. The root read back from the WAL contains that selected commit and generation. Given a preloaded recovery table containing these declarations, the production closure materializer walks from that selected commit. Every successful result includes the state and marker identities and returns their table contents. Other preserved owning references can require additional objects. Recovery still needs to establish the table contents from durable media. The four-frame trace writes only the marker object and root descriptor. The all-fresh batch consumer covers the companion header frames through WAL acknowledgement. Availability after an interrupted write remains open.

Live preparation selects each declared record against the incremental owning walk, pending WAL objects and arena index. For the three-record graph, an uncached path from commit through state to marker requires visiting all three. The commit itself is always visited. A pending object takes precedence over an arena entry. The production comparison reuses the address only for an equal record and reports the declared identity on collision. An indexed read receives that identity and the indexed location and preserves its error. A fresh record takes the commit or ordinary-object path according to its identity. The checked encoder gives its canonical bytes before the native frame-size check. This statement uses a supplied closure table and models one row at a time. Certified cache provenance, composing mixed fresh and reused records, and restoring the full dependency set at startup remain open.

The theorem assumes successful WAL I/O, faithful sync and reopen, the stated digest and object identity contracts, and successful LZ4 decompression recovering the compressor’s input. It accounts separately for envelope overflow, decoder error and arena-write failure. It operates at the measured-record boundary with a supplied Begin body, under representable storage sizes. It does not establish all scanner policy checks, publication of the owning commit, closure validation for the replacement root, or durable arena sync from the append alone. The input record set still needs to be linked to the capability store’s acknowledged update and to recovery across interruptions.

A typed recovery theorem encodes any supported System, Principal or Fleet owner and both root versions, reads the body from the released batch, and decodes the owner and root fields from those recovered bytes. It rejects invalid successor generations. For valid generations the production replay comparison returns already published, apply or conflict according to that recovered owner's history, including the full commit identity. The production fold queries a Rust BTreeMap and records the replacement and recovered source offset only after journal encoding succeeds. An idempotent replay, conflict, or encoding failure preserves the map. The writer-to-reader theorem uses that fold, recovers the offset following the Begin frame, checks the re-encoded journal bytes, and preserves every other owner's history. A separate consumer runs two writer-to-recovery traces with identical UID bytes under Principal and Fleet tags and checks both entries in the resulting map. Replaying an applied replacement again returns already published and preserves the original offset, even when the encoder would now return an error. It assumes an injective mapping from canonical owners to well-ordered keys and the Verus standard library's BTreeMap contract. The stored offset identifies the WAL root frame for a replayed entry. Entries initially loaded from the canonical root journal carry offsets in that file. Refinement of the hosted StateOwner codec and ordering, graph source, publication and crash durability remain open.

Live commit preparation, transaction restore (through `validate_pending_closure`) and WAL replay call `validate_incremental_closure`. Its production worklist checks the root is a Commit before consulting the validated cache. For a stable source graph and correctly ordered keys, an accepted set is the least set containing the root and every owning child of its uncached members. Every uncached member exists in the graph. Each uncached owning edge descends in a finite completion order, excluding reachable uncached cycles. A cycle error identifies an object on a reachable, nonempty loop of uncached owning edges. A source error comes from a required uncached record or the initial root check. The scheduler preserves the original reference order and visits only Owns targets. Verus checks all four reference-kind wire codes and the production target selector. An independent finite-map consumer establishes acceptance for complete acyclic inputs and exercises a self-reference with and without a trusted cache entry.

The cache certifies previously validated subgraphs. The walk intentionally stops expanding at their roots. On one stable graph the empty cache is certified, and unioning a successful result into a certified cache preserves object presence, closure and acyclicity. Reconstructing this certificate for a cache loaded across recovery, proving that incoming, pending and indexed records implement the same identity-bound graph, and connecting acceptance to on-disk root publication remain open. The concrete `ObjectReference` adapter now supplies its checked edge target. The live `ClosureObjects` adapter still needs to establish source validity, stable edges, root kind and read failures over the lifetime of a walk. The verified finite-map source supplies these definitions for the model. Cache provenance also depends on root-journal recovery in `roots.rs`, standalone object insertion in `engine.rs`, individual and batched staging in `staging.rs`, prepared group publication in `group/mod.rs`, restore in `restore.rs`, and the temporary and final sets in `wal/replay.rs`. Each writer must establish the certificate for the same object graph.

The coalesced arena reader, single-object reader and prepared WAL overlay decode the concrete `ObjectRecord` from its canonical frame. They accept the requested id only when it matches both the typed frame prefix and the identity implementation’s result for that decoded record. The decoder checks kind, nonzero format version, accounting class, logical size, canonical bytes, reference count, every variable-length label and target, and the final cursor. Construction requires strictly increasing labels in lexicographic byte order. Both closure materialization and worklist expansion select strong owning targets through the checked concrete reference type.

For coalesced arena reads, the production slice selector converts the requested absolute offset into a range within the supplied span. The envelope validator checks magic, version, reserved bytes, length, limit and checksum. The visitor receives the same payload slice as the typed decoder. The production positional fill loop advances by each short read’s actual count and reconstructs the requested interval. A theorem follows that loop through a successful decode and identifies the payload in the provider’s media image at the absolute index offset. It relates the decoded record to the supplied identity function. Single-object reads use the checked placement selector before decoding. A one-frame source witness admits a valid leaf exactly at the matching offset, size and checksum. The provider contract assumes each primitive read returns the indicated prefix of one stable media image or reports an I/O error. The concrete checksum and identity algorithms, construction of the index, and preservation of the selected media generation still require refinement. A separate executable witness instantiates the canonical record round trip with a name derived from the decoded logical size.

For any canonically ordered production record and supported identity scheme, the writer-to-reader theorem recovers the original fields and every labelled relation in order, assuming the identity implementation names a semantically equivalent record with the requested digest. Nonempty reference lists can report a failed allocation. A separate theorem starts from arbitrary complete frame bytes and relates the worklist to the encoded owning digest at each reference position. Prepared WAL publication retains the decoded object and the frame it confirmed. Merging a repeated key rejects differing frame bytes, preserves the existing record, and upgrades a missing arena location only with its paired direct metadata. The production overlay map installs the exact candidate at a fresh key and preserves all other keys on both insertion and merge. A consumer decodes a prepared frame, installs it under its recovered name, then stages a second declaration against that map. A collision preserves the prepared entry. Matching bytes retain the first decoded record and install the supplied staged placement and direct metadata. This uses the Verus standard library’s ordered-map contract and assumes consistent ordering and equality for object ids. Physical provenance of staged locations and direct metadata, host media selection, and the concrete hash remain open.

Staging, checkpoint folding, standalone writes, restore and group publication use the same checked update for the live arena index and its checkpoint delta. Batched staging pairs ids and append locations by position and installs each optional direct description at that position under the description’s own object name. Unequal input lengths leave the index, delta and direct catalogue unchanged. The staged-first theorem takes a described row whose name matches its id, with no later occurrence of that id and no pre-existing WAL entry. The publisher’s lookup selects that row’s location, blob and canonical length. A later prepared declaration can succeed exactly for equal bytes and always preserves the staged data. Another consumer follows a tagged frame’s complete canonical suffix through the supplied profile-specific blob function and this installation sequence. These theorems take the append results, ordered input rows and metadata clone as inputs. The next result connects append locations to submitted frame bytes. The concrete hash implementation and the recovery path that reloads the index and catalogue remain open.

The staging batch appender prepares each physical header with its magic, version, payload length and checksum. Starting at the end position supplied by the file, its layout pass assigns each frame the offset following all preceding headers and payloads. It returns the locations only after submitting every chunk. A checked consumer publishes those locations into the live index and checkpoint delta and identifies the exact submitted interval for a selected row. On layout overflow the sink is unchanged. A chunk failure can leave a prefix written without returning any locations. A buffer-backed writer and reader recover a valid named leaf in a later chunk at a nonzero base. The production vector builder supplies each header before its payload, and the short-write loop advances only by the accepted byte count. These results depend on the native adapters binding the resulting vectors to the initial cursor and on the seek, vectored write and slice-advance operations honoring their contracts. Submission does not establish synchronization, survival of a crash or selection of the same media generation after restart.

The snapshot and delta writers encode an arena location as two little-endian 64-bit fields followed by its 32-byte checksum. Recovery uses the same checked location decoder for the tail and for each object row. A consumer follows a selected published delta row through this byte encoding and into a second map. Given the recovered key and arena length, the row is accepted exactly when the complete frame fits and the prior mapping is absent or identical. Rejection preserves the prior map. The checkpoint key decoder checks the store’s identity scheme, the digest width and the actual digest. The production table decoder checks the declared count against available bytes and enforces strict bytewise order before inserting the decoded key and location. For any selected row of an accepted table, looking up its decoded name yields that row’s location. A two-row consumer starts at a nonzero cursor and checks that repeated or reversed names are rejected. The enclosing snapshot and delta records and the ordered sequence selected from persistent media remain open.

Recovery compares the checkpoint’s covered length with the measured arena length before allocating its read list. Sorting that list preserves every object and location in the candidate map. For each entry the reader seeks to the cached offset and checks the frame extent, magic, version, reserved bytes, declared length, header checksum and tagged object name. An undersized payload stops at the end of the header. A byte-backed proof checks that boundary with a following byte available. The tail goes through a separate full-frame read and placement check. Ordinary rows compare the checksum in the header and defer hashing the entire payload until an indexed object read.

A validated checkpoint returns its complete original state. On a cache miss, native and volume-backed recovery share a checked selection function that requires successful publication of the state returned by the arena scan. Scan and replacement failures propagate to the caller. The native adapter performs file replacement and the volume adapter also syncs the volume. The proof assumes a stable arena for the primitive reads and the contracts of the scan and publication callbacks. On a packed arena, the ordered rows partition the measured bytes and every frame visited from byte zero has its exact physical location in the admitted map. A gap can also contain repeated frames. The production reader bounds each duplicate read by the end of the gap and the retained read by the current offset. The driver checks the duplicate's tagged identity, obtains the earlier location from the candidate map, and compares the two complete payloads. The frame walk must finish exactly at the boundary.

For a stable table of checksum-validated frames, the reverse-coverage theorem follows a walk from byte zero. Each visited identity has either the visited location in the map or an earlier indexed frame with the same complete payload. A single retained row followed by a second equal-length frame admits exactly when the two payloads match, under the stated valid header and tail assumptions. The theorem assumes the native CandidateArena gap callback passes the actual arena, range and candidate index to duplicate_range, and that CopyReader returns bounded, checksum-validated frames from that arena. Verus checks the comparison and traversal using that interface. Indexed rows in the normal path still defer payload hashing until use. Crash persistence, a matching media generation, and the concrete sync and rename operations remain open.

The lookup used by `ClosureObjects::load` checks the incoming map first, the optional pending WAL map next, and the arena index last. On a disk lookup the result comes from the reader invoked with the original object id and its mapped location, including when that reader fails. When all layers miss, the error constructor receives the same id. The theorem assumes the ordered-map invariants and specifies the in-memory clone and media-reader callbacks at their interfaces. For transactions without a matching engine seal, the live preparation path checks every declared id against the identity computed over its corresponding record. A mismatch reports the first offending declaration and computed digest. Snapshot restore uses that same per-record check before inserting a record.

Both the durable and in-memory commit paths run the same checked admission decision. An unsealed transaction always takes the per-record check. With an engine seal, the production adapter calls `Arc::ptr_eq` on the retained and current authority. Only a match can skip that check and take a KV checkpoint for publication. A foreign seal takes the full identity check and retains no publication authority. A proof consumer checks all three cases for an exact authority comparison. The engine adapters still supply the identity and the allocation comparison.

During runtime finalization, the native store creates a fresh validation cache and attempts to rebind the system owner’s KV memo against the transferred engine. The ordinary KV projection publisher and the handoff seeder recheck the captured cache epoch and sample the selected owner’s current root under the destination projection lock. Verus checks that a successful sample agrees on presence, commit identity and generation. A failed read rejects publication. After a purge, a ticket issued before that purge cannot authorize publication even if the owner’s root is unchanged. Epoch exhaustion permanently disables this cache publication. The theorem assumes the production lock orders the purge and publication operations and that the engine’s root query observes the selected owner correctly. Projection validity and the preceding handoff certificate checks remain separate obligations.

KV staging and the content DAG builder compute the key from the same record they move into staging. Equal duplicate declarations keep the existing record. Conflicting duplicates leave the staging map unchanged. Durable preparation consumes the supplied vector into a checked map: every successful entry originates in the vector, every declaration is represented, and a collision identifies two distinct records supplied under the same key. A consumer composes this fold with unsealed identity checking and the production layered lookup. If the caller requested an id present in the supplied batch, the returned record equals its authenticated input row. Authenticity on a pending or indexed hit depends on the corresponding producer or reader establishing that relation. It assumes ordered keys and structural record equality. For the same-engine fast path, the remaining chain includes capture of the paired authority and identity implementation, filtering the builder map to reachable records, collecting those records into the sealed transaction, and the clone boundary that discards its seal. The live overlay map must establish provenance for newly staged arena objects and preserve it across checkpoint folding and recovery. Stable cache provenance across restart remains open.

The physical envelope codec checks the eight magic bytes, supported version, reserved bytes, little-endian payload length and complete checksum. A stable-stream theorem seals a logical record between arbitrary neighboring bytes and reads it back at its offset. Its success returns the end offset, the exact logical body and the version/feature decision. The checksum function is an explicit parameter shared by writer and reader. The production scanner and stable-stream theorem use the same buffer-filling loop, physical payload offset calculation, length-and-restore operation, and payload integrity check. Under the stable-source contract the loop accumulates exactly the next bytes through short reads, stops at a full destination or EOF, and propagates read errors. A successful length probe restores the requested payload position before the checksum is checked. The proof instantiates this contract with a byte reader for any positive maximum read size. Platform read and seek implementations, their consistency across handles, and BLAKE3 remain trusted at this layer.

At Commit, the native scanner and the stable-stream scanner submit the body, Begin offset and observed counters to the same checked admission function. It checks the root count, body length and sequence before comparing counters and calling the digest finalizer. A successful result carries the Begin offset and canonical marker together through the native Commit event. Replay submits that value directly to the accumulator, which releases its pending descriptors only when the transaction origin and counts agree. The same accumulator now measures Begin, Object and Root records in both scanners. Begin initializes the counts and the origin used by the pending batch. Each accepted data record preserves that Begin position and sequence, advances the counters for its actual kind, and submits its stored body and ordinal to the digest update. The native scanner takes its tail-resume offset, active record position and Commit inputs from that accumulator. The root descriptor carries the transition obtained by decoding that same body at the supplied record offset. The native cursor reads, object descriptor construction and BLAKE3 implementation remain outside this proof.

The live scanner adapters in `wal/scan.rs` remain outside Verus. These include `FrameInput`, `stream_len_at`, `read_probe`, the offset and error handling in `next_event`, and the calls into the digest accumulator. The main frame path uses the verified length-and-restore and payload integrity helpers. Interior probes perform their own seek and checksum steps.

On a damaged header or checksum, the production scanner searches subsequent byte offsets in order. The search propagates probe I/O errors and stops at its first finding or observed end. A complete candidate above the allocation limit counts as interior evidence before reading its payload. A bounded candidate requires a valid checksum. In the stable-byte model, truncation is permitted exactly when there is no such later candidate. With an active transaction the resume offset is its Begin. The Rust adapters `probe_candidate` and `bad_physical` are inspected and runtime-tested. Their actual seeks, reads and error observations, stability during recovery, application of the resulting descriptors and publication to the original caller remain obligations.

For a successful graph compare-and-swap that changes the value, the KV writer uses the staged composite key and replacement bytes for both the overlay insertion and the delta mutation. Values up to the inline limit retain their exact bytes. Above that limit, the checked encoder passes the original bytes and length to the spill callback and retains its returned object ID and length. A deletion emits a tombstone without calling the encoder. An encoding error leaves the starting overlay intact. Each delta row encodes the key length and bytes, operation tag and value. A spill contributes an owning reference under the value label for its four-byte big-endian row index. The production reader assembles each mutation through a checked decoder. It presents the physical key to composite-key validation before interpreting its operation. A refused key returns its validation error. For an accepted row, the returned key, value, spill edge and cursor position are tied to that row’s bytes. The round-trip proof recovers the key, inline bytes or spill length and object, and stops exactly at the following byte. It permits unrelated bytes before and after the row and preceding references with smaller labels. The production batch reader binds the declared count to contiguous rows and their ordinal spill labels. Success consumes the entire remaining byte sequence. A row error identifies the first failing ordinal after the successfully decoded prefix. The batch audit enforces strict key order, checks the logical charge against the declared byte budget and counts one edge per spill plus the optional predecessor. A two-row consumer checks inline and spilled values, trailing data, key rejection, budgeting and edge counts. The production writer and reader share a checked 36-byte header following the delta tag. The decoded depth, byte budget, entry and quota totals, count and first row offset round-trip with arbitrary following bytes. The two-row consumer uses the count and offset read from this header. After tag dispatch the production delta decoder binds the physical record to its returned rows, cumulative byte field, depth, totals and optional owning predecessor. A constructed tombstone record carries an arbitrary predecessor and totals through this decoder, including rejection by the supplied key validator. The local charge check is an upper bound. During replay, the production counter check requires the declared bytes to equal the predecessor’s cumulative bytes plus the checked charge of the current rows. It distinguishes row overflow from cumulative overflow and preserves the existing saturating depth comparison. Writing a mutation and replaying it use the same checked accounting for entries, logical value bytes and quota including key bytes. The production replay step looks up the mutation key in its actual overlay. A hit, including a tombstone, wins over any checkpoint result. On a miss, it requests the prior checkpoint value for that key. The resolver receives the same row’s value slot. Equal resolved contents are refused before charging, and resolver or accounting failure preserves the starting overlay and totals. A checked consumer compares this step with a writer replacement constructed from the same observed prior bytes, for both an overlay hit and a checkpoint fallback. Writer observation freshness across transactions and checkpoint rebasing still need end-to-end refinement. It applies the prepared key, value and totals together to the production overlay and preserves lookups at other keys. The production chain walk starts at the requested head and calls its reader with the same owner at every step. Every returned row identifies the address and decoded delta fields, including the predecessor used for the following read. A checkpoint terminates with its actual tree and totals. A missing predecessor terminates with an empty base. A repeated address refuses the chain before loading it again. For a loader error the theorem exhibits the owner, failing address and preceding nonrepeating path. The runtime propagates the loader’s original error. The visited set assumes that the ordering of object IDs agrees with equality. Replay consumes the returned rows in reverse order. The walk’s physical reader calls the owner-scoped loader with the requested address and decodes the returned record. Production dispatch checks kind, version, class and tag before selecting the delta or checkpoint grammar. A checkpoint with an owning tree edge carries its exact tree, entry count, logical bytes and quota into the walk; an empty tree carries no edge. A consumer starts at a physically encoded checkpoint and checks both owner-addressed success and source refusal. The tombstone consumer also passes through physical tag dispatch. The concrete engine lookup, checkpoint validation and publication of the recovered state still require composition. The concrete key validator and complete delta emission including final reference ordering still require refinement. For both ordinary and checkpoint-certified reads the production slot resolver passes the spilled object identity to its load callback. Opaque spill admission checks the record type, version, class, references and declared length before returning exactly the stored payload. A chunked spill wrapper encodes its length and one owning content-file edge. Its decoder checks this length and the profile threshold and returns the target of that edge. The slot resolver binds chunk retrieval to the submitted identity, length and loaded record. Binding the load callback to the selected media generation, verifying chunk traversal through reconstruction, and restoring the retirement graph from the acknowledged root remain open.

Production KV recovery applies the collected predecessor rows from oldest to newest. The checked replay loop starts with the selected checkpoint totals, zero depth and zero accumulated delta bytes. For every accepted row it checks the depth and byte increment, passes the current state, checkpoint tree, row address, mutations and prior totals to the application callback, and compares all three returned totals with the record. Its successful result contains the callback state and counters from the final row. Failure identifies a chronological prefix and the next row’s counter, application or accounting error. The two-row consumer distinguishes the mutations and their addresses, requires the state returned by the older row at the newer one, and checks priority when several faults coincide. Before opening the owner-scoped tree context or applying a row, the recovery gate checks the root named by the validator’s certificate and all three measured totals against the selected chain. The physical checkpoint consumer starts at the owner’s encoded record and checks both refusal cases and the unchanged initial state on an empty replay. The production mutation callback now resolves its checkpoint fallback using the selected tree and the addressed key. A hit in the overlay, including a tombstone, skips this lookup. A failed lookup propagates before replacement resolution. A mutation with no replacement performs no value read. When both reads are needed, the replacement resolver receives the context returned by the checkpoint lookup. A consumer checks these decisions against the production overlay update, its accounting, and its unchanged state on refusal. The inner replay loop consumes each mutation in its encoded order with the same checkpoint and containing object ID. It passes the state returned by one step to the next. A successful result accounts for the whole slice. The production batch driver now calls the addressed resolver and applies its result to the actual overlay and totals inside this loop. On an overlay miss the resolver checks the same checkpoint and key, and the value read receives the context returned by that lookup. Each success passes the returned context to the next mutation. A failure carries the actual zero-based position, containing object ID and cause. The trace contains exactly that many successful updates followed by a refusal on the indexed row. A refused accounting change preserves the preceding totals and overlay. Rust drops the unpublished candidate on failure. A two-key consumer checks both error positions, the recovered value, a deletion tombstone, totals and the no-op rejection. This theorem describes the observed run. A nondeterministic storage callback can produce a different outcome on a later run. The native KV and value-reader adapters and persistence of the acknowledged graph remain separate obligations. Checkpoint point reads use checked binary searches for both the child pointer and the leaf value. A canonical branch routes keys before its first fence to its first child and otherwise selects the last fence at or below the key. A leaf hit preserves the full inline or spilled slot at that key. Canonical ordering rules out false misses. The page-decoder consumer checks membership, and a three-fence example covers exact matches and intervening bytes. The production point walk starts at the supplied root. Each fetch receives the current tree context and the chosen address. The checked walk itself admits the returned handle against the full scheduled pointer before it uses the page’s contents. Every successful hop in the trace identifies a fetched handle that passed that comparison, including the root. The comparison uses ObjectId’s checked equality and all three accounting fields directly. The trace records the exact binary-search index even for a noncanonical branch; the interpretation of that index as an ordered key fence and the absence guarantee on a leaf miss depend on the page decoder’s ordering invariant. The physical decoder proves this invariant for both page variants. A consumer runs that decoder inside the point walk and proves that a miss on an accepted leaf excludes every stored row at the requested key. The transaction-local decoded-page cache now holds the principal borrowed at construction. New entries from either a staged write or a read pass through the physical decoder. The checked copy preserves the page address, keys, inline bytes, spilled object IDs and lengths, child bounds, levels and totals. A hit returns an ordered copy of the stored page. On a miss the loader receives the cache principal and requested address. A failed load or decode leaves the map unchanged. The production callers use the same format version and composite-key validator throughout the transaction. A hit relies on admission under that policy. A point-walk consumer warms the cache from a physical leaf, disables the backing loader, and proves that a miss rules out the query key among the decoded source rows. A separate consumer loads a supplied record into an empty cache and checks the format on success and the decoder’s refusal on error. The map proof uses the standard comparison laws for ObjectId. Each admitted branch reduces the remaining height. A root fetch must return the requested object ID. A child fetch must also match the advertised lower bound, level and accounting totals. The trace ties the result to the matching leaf slot or the error to the first refused step. Missing roots return absence without loading a page. The transaction’s record reader selects staged objects by the requested ID. A hit preserves the kind, format, payload, logical charge, class and every reference label, target and reachability kind. A miss passes the same principal and ID to the engine, preserving a missing ID or engine error. Owned and shared content reads use this selection. On a durable single-object cache miss, the engine samples the pending WAL map, arena index and generation under the same inner lock. A checked selector reads both maps at the requested ID and preserves all pending-record contents. The positional reader carries the opened file and its generation together. It retries on a generation mismatch and otherwise calls the decoder with that file, the requested ID and the sampled location. A consumer checks WAL precedence, arena placement, retries and the identity of the result passed to admission. Lock acquisition, publication of the file/generation pair and provenance of durable decoded-cache hits still require refinement. Staged-map provenance and restoring the retirement fence across restart remain open.

Under the commit-group mutex, enqueue appends the caller’s transaction, a clone of its receipt handle and the original observer. The submitting caller becomes leader exactly when no leader was active. The current leader moves the full FIFO into its batch and leaves the queue empty. While holding the same mutex, the lease compares its receipt allocation to the front request using native Arc pointer equality. Given that observation, the checked handoff removes exactly the departing leader’s front request if present, preserves every surviving entry in order, selects the oldest survivor’s receipt and clears leadership exactly when the queue becomes empty. Production notifies that receipt after unlocking and before dropping the removed transaction. The scheduler and condition variable supply wakeup progress. Preparation receives each entry’s transaction and observer. Its success carries that entry’s receipt, observer and prepared result. A rejected entry returns its receipt and the preparation error. These transitions rely on Rust’s Arc clone preserving allocation identity and native lock exclusion.

An engine-sealed declaration passes its own principal and commit to the checkpoint hint factory. Only the matching identity session can release that hint at admission. An untrusted declaration preserves any existing hint slot. After commit, the fallback publisher uses an owner and commit captured from the same declaration. It skips cache publication when the acknowledged commit differs. A matching commit carries the declared owner and the full acknowledged root into the native epoch and current-root checks. The native factory constructs the type-erased cache publication, and its cache and epoch checks remain outside this attachment proof.

The live WAL overlay retains the prepared owner, expected root, replacement and encoded journal together. The checkpoint fold borrows those journal payloads in retention order and appends them to the root journal. A consumer starts with an arbitrary retained prefix and one additional prepared root. On a successful append it checks each physical frame’s offset, length, header, checksum and payload against the corresponding retained journal, and the writer’s acknowledgement against the additional root. The consumer assumes a file length representable in 64 bits, the supplied hash and the file adapter’s seek and write semantics. A successful append establishes the file image before the later sync. Crash persistence and retirement of the WAL require the subsequent checkpoint steps.

The live checkpoint now passes its WAL lock handle through the arena sync, optional representation publication and flush, root-journal sync, and container sync. Each phase receives the preceding phase’s result. The engine acquires the returned WAL lock only after all four succeed and keeps it through index checkpointing. The failure regression stops at each phase in turn and checks the original error, attempted calls and handle received at each step.

The checkpoint consumer starts with the root journal frames produced above, using the production root magic and frame version. It requires the media adapter to expose the appended file’s identity and image as the pending root journal. On successful live stabilization and WAL retirement, the stable WAL is empty and the stable root journal still contains each retained frame at its returned offset. The selected arena and representation images must survive as well. The directory model relies on each file sync installing its selected image. The volume model relies on successful container sync installing the pending canonical images. The native file mapping, representation update, WAL-lock exclusion, and the underlying storage guarantees are assumptions here. For an arbitrary prefix of selected transitions, the production preparation method encodes each owner, prior root and replacement with the canonical journal encoder. Every returned frame matches that transition’s encoded bytes under the supplied principal codec. The proof preserves the previous file prefix and places the last frame’s end exactly at EOF. The cold reader opens the stable root journal at byte zero. For a journal of transitions, recovery begins with an empty table. For a compacted journal, the first frame restores the snapshot’s encoded owners and roots at offset zero. Its reserved eight-byte discriminator and record tag identify it in the physical file. The writer proof derives this starting certificate from the production snapshot append. A directory file can be reopened after successful sync. A volume append awaiting container sync establishes pending bytes only. The live checkpoint requires those bytes to belong to the selected root journal and requires successful container stabilization before cold replay.

The preserved snapshot prefix and the positions, payloads and canonical names of later transition frames form the certificate for the next checkpoint. Recovery checks each transition against the table established by the snapshot and all preceding transitions. Success reaches EOF with the complete table and the acknowledged replacement at its own final offset. A refused transition identifies its physical offset and the successfully applied prefix. An error reading the initial snapshot identifies a header or payload read on that journal, or allocation failure in snapshot restoration. The witness identifies an oversized new frame before invoking the scanner. Recovery from crashes during checkpoint publication, and reconstruction of admission for every acknowledged marker, remain open. [Live checkpoint and cold replay witness](hosted_live_checkpoint.rs)

For a persisted entry, the writer installs the replacement under the prepared owner and preserves every other root. On the normal return path the optional memo callback sees that updated map. Its returned value then accompanies the owner and replacement to the lock-free publication callback before the writer returns the acknowledged root. Callback implementation, ArcSwap visibility and behavior during unwinding remain native obligations.

Production keeps the group and the result of persisting it together until the frontier operation returns. The checked transition returns the original ordered group on either error. A successful transition requires the persistence and frontier operations to agree on the same persistence result. The WAL arena cursor rejects shorter lengths, retains the old tail at equal length and adopts the newest available tail when the arena grows. The WAL writer calls a checked transition with its real sync operation. Active or empty publication is refused. Sync failure poisons the writer and retains the pending count. Success returns the entire pending count and resets it to zero. If sync succeeds and a subsequent frontier operation fails, the caller receives an error and recovery can still apply the synced transaction. An error therefore leaves the final transaction outcome indeterminate. The group consumer assumes the filesystem and index operations implement their reported outcomes. After the frontier succeeds, the production release loop consumes the ordered group returned by that transition. The loop preserves earlier completions and appends one result per accepted entry in submission order. Each publisher receives the writer state returned by its predecessor and that entry’s prepared value. A consumer instantiates the callback with the production root-map transition for arbitrary group lengths and repeated owners. Each step installs the prepared replacement under its owner and pairs that same replacement with the submitting receipt. The consumer models receipt identifiers as integers and supplies empty memo and visibility callbacks. On a persistence or frontier error, the production rejection loop preserves earlier completions, sends the original error to the first accepted entry and sends RequiresRecovery to each remaining entry. This path performs no root installation in the consumer. The checked delivery loop passes each receipt its paired result in completion-vector order. Under the native receipt mutex, the first completion supersedes pending leadership and subsequent completions preserve the result. Polling returns that exact result once and leaves the receipt consumed, including when the group's panic fallback subsequently attempts to complete it. The proof relies on native mutex exclusion, the condition variable and allocation identity for newly created receipts. It does not yet establish the full concurrent queue history or which WAL transactions survived a crash.


The retirement regression exercises all seven WIT methods. A second regression starts the actual WIT set method, holds its backend write at a barrier, and observes retirement waiting for it. The hosted tree view keeps the original namespace encoding and pins the principal UID when the view is constructed. The production selector proves that a storage operation selects an owner exactly when both the namespace bytes and the current directory UID match the admitted values. The tree adapter uses the returned UID for storage access. A native storage regression rebinds an alias and checks that the former view loses access while the new view and the ordinary backend agree on the replacement's data.

A device-stamped KV invocation registers a pending profile lookup after acquiring host capacity, checks the captured registration against the caller’s current profile, and holds the bound device session through backend completion. A runtime regression parks the WIT set operation inside its backend, observes that device retirement cannot yet acknowledge, releases the write, then re-pairs the same key. All seven WIT imports deny the retired registration and the replacement can read the committed value. The registration selector and session phase transitions have machine-checked contracts. Their composition with the asynchronous backend and durable recovery remains a proof obligation.

Install and upgrade hooks pass the UID admitted for their secret and environment scopes into construction of the durable guest KV view and home mount. A changed alias denies startup, and an existing durable guest KV view can only select its admitted UID. Independently injected KV backends retain their original scope.

Ordinary KV reads and retirement handoff share the commit-to-component reader. Given an owner, its captured root and a stable table for that owner's record loads, canonical structural records with an owning `state` edge and an owning `kv` edge yield the exact KV component ID stored at that row. A state with no selected KV edge yields no component. A selected non-owning KV edge rejects the state at its own object ID. The production header reader passes that same owner and component ID to projection resolution. For canonical owning rows, a successful resolution supplies the projection paired with the captured graph. A resolution error reaches the header caller before the remaining components are decoded. The projection reader retains the entire cached projection for that owner if its head matches the component. The copy preserves the checkpoint ID, immutable overlay root, totals, counters and validation boundary. A matching pre-capture snapshot takes precedence over the later cache. Two misses invoke the decoder with the owner and component ID and propagate its certificate or error. Establishing that the cached or decoded projection represents the acknowledged crash history remains open.

The production KV delta writer emits the depth, cumulative byte charge, entry count, quota and mutation count followed by each mutation's key and operation bytes. Its owning references consist of the predecessor followed by spilled-value targets in mutation order. Big-endian spill ordinals make those labels strictly increasing, so the writer constructs the canonical record directly. A one-row presence write reopens with its exact address, marker value, predecessor, counters and totals. The two-record admission witness obtains its retained-write condition by running this writer and the production record decoder for the marker and a later unrelated write. It assumes successful projection and namespace reconstruction for its admission conclusion.

On a projection-cache miss, the production decoder walks predecessors under the captured owner, starting at the requested component ID. It validates the checkpoint named by that chain before replay. A successful result carries that exact component, checkpoint, validation result and boundary, along with the overlay, counters and totals from chronological replay starting with an empty overlay. A direct checkpoint with matching measurements reopens with zero delta depth and bytes. Disagreeing measurements reject it before replay. For every physical key, the rebuilt overlay distinguishes absence, deletion and presence. Within each delta the last write wins, and newer deltas override older ones. The production mutation applicator supplies this result even with spilled values, conditional on successful value reads and accounting checks. If a decoded delta installs the canonical marker and every newer delta on the predecessor path leaves its address untouched, reopening the returned projection alongside the other namespace forces revocation or single-use refusal on successful admission reconstruction. For a cold cache, the admission witness runs the captured graph lookup, header dispatch, projection decoder and both namespace scans together. Under the canonical graph and retained-write conditions, success yields a decision and preserves that refusal. Chain reads, tree measurement, checkpoint value lookup and slot decoding remain callback boundaries.

Given a journal history, arena index and immutable arena image, the recovery witness validates the owning closure, selects the journal root for the requested principal and reads the header graph from that recovered table. For a successful KV selection, it identifies the arena frames for the commit, state and selected component. Relating the supplied journal history to the last acknowledged write and establishing stability of subsequent live reads remain obligations.

The production range reader loads the object ID named by each scheduled page and decodes the returned record. On success the walker receives the contents parsed from that record at the requested format version. Each branch has positive height, and every child is exactly one level lower. A child page must also match its parent’s recorded lower bound, level and totals. The reader propagates a failed object lookup before traversal. A staged record at the scheduled ID is decoded in place. Otherwise the captured owner and the same ID are passed to the engine. A missing record and an engine error retain their separate error paths. The owner selects cache attribution on this lookup. Authorization to traverse the object comes from the captured root and its checked child pointers. Establishing which record and root survive an acknowledged write followed by a crash remains a separate obligation.

For a page reader whose successful reads of a given page agree, checkpoint membership follows from a finite path. The path starts at the captured root, follows only child pointers selected by the range scheduler, and ends at a decoded leaf containing the requested physical key. This construction supplies the membership relation to token recovery for branches of arbitrary depth. An overlay deletion masks the checkpoint row. Establishing stable page reads across process restart still requires linking the page source to durable history.

The checkpoint range walk uses a verified branch scheduler. It moves each selected child pointer, including its object ID, lower bound, level and totals, onto the existing stack in reverse sibling order. The next sibling supplies the exclusive upper fence. Any child whose interval contains a requested key is selected. The read uses the ID from that same stack entry. Before visiting a non-root page the walk compares its decoded object ID, lower-bound bytes, level and totals with the scheduled pointer. The checked comparison accepts exactly when all four agree, assuming the Rust equality implementations for object IDs and totals follow value equality. For key enumeration, the native walk passes the owned presence map and the production mark function directly to the checked leaf fold. The proof composes that function with the loop. Success sets exactly the selected physical keys to present, preserving all other addresses and requiring no callback error. Other visitors have a conditional contract in terms of their own success and failure relations. A rejecting trace consumer establishes exact order, the successful prefix and the failure entry for its specified relation. Native body reconstruction, deletion accounting and arbitrary visitor side effects remain caller obligations. The production depth-first loop now checks each leaf or branch step from the supplied root to an empty pending stack, or to the precise read or visitor error at a reached page. The stack rank decreases on every successful step, assuming authenticated branch levels agree with the pointer and every child is one level below the decoded parent. For any physical key, the key-enumeration consumer checks the final presence map across the entire traversal. This theorem assumes the page reader describes one consistent image for that key: membership at a leaf agrees with the selected entries, and membership at a branch agrees with its selected children. Under those hypotheses, a successful traversal adds the key exactly when it belongs to the requested root range. Other keys retain their prior presence. A failure comes from the reader at a reached page. The checked page reader now passes the scheduled object ID to the fetch operation, propagates a fetch error and authenticates the decoded child before handing its actual entries or children to the loop. For a decoded branch the wire parsing loop constructs exactly the declared number of pointers, in index order, using the original lower bound, referenced object, totals and one-less level. The page writer and decoder share a checked reference-label format. A branch child uses its child index for both the physical reference position and the encoded slot. A spilled value uses its position among spilled references and the logical leaf-entry index. Only an owning reference with the exact six-byte relation tag and two-byte big-endian slot returns its own target. The raw byte-field parser, object-record resolver, and link from a durable checkpoint to the consistent-image hypothesis remain open.

The production checkpoint writer and decoder agree on the 24 bytes of page and child totals. At any byte position the decoder accepts a complete field, advances 24 bytes, and reads the entry count, logical size and quota size from consecutive little-endian words. It rejects a short field. The round-trip proof allows arbitrary surrounding payload bytes. The production leaf and branch key codec recovers the exact key bytes and proves that the cursor advances over the four-byte little-endian length and its declared body. A branch-field consumer follows that position into the child totals in the presence of arbitrary surrounding bytes.

The production branch child reader composes both fields with the owning reference at the same branch index. Success binds the fence accepted by the validator, nonempty child totals, the precise cursor following those totals and the target named by that indexed edge. A malformed key preserves the underlying read error and stops after the last complete field. Rejection of a complete key by the validator stops at the end of that key. A short totals field leaves the cursor after its last complete eight-byte word and preserves the overflow or truncation error. Empty-child and reference errors occur after all 24 totals bytes. A writer-to-reader proof supplies an accepting validator and recovers the exact fence, totals and target for any preceding reference list whose length fits the encoded 16-bit index.

The production branch reader now derives the complete sequence of children from one byte slice and one reference list. On success, every child has the fence and nonempty totals at its byte offsets, the owning target at its ordinal, and the level immediately below the parent. Its end offset starts the next child. On error, the same relation holds for the completed prefix, and the failure belongs to the very next ordinal and its byte cursor. After the fixed header fields are read, the checked decoder requires a level from 1 through 16, between 2 and 64 children, and exactly one reference per child. It accepts only when the last child consumes the remaining bytes, adjacent fences increase strictly in unsigned byte order, and all three advertised totals equal the mathematical sums over the decoded children. The writer uses the same checked summation. Trailing bytes take precedence over order and totals checks, and disordered fences take precedence over sum overflow.

The production leaf and branch writers and readers share a checked header codec for the actual magic, branch level, child or entry count, and all three totals. The raw branch decoder composes that reader with branch admission on the same bytes and reference list. A successful branch therefore has the stored header, a complete ordered layout of its remaining bytes and the indexed owning targets. A two-child consumer writes a complete branch record payload and both owning edges, then proves that the production decoder accepts it and returns the original child IDs.

The leaf value writer and reader bind each inline value to its exact stored bytes. A spilled value consumes one physical reference and recovers the target of the owning edge labelled with its logical leaf slot. The codec checks the stored length, threshold and storage tag, and specifies where a failed read stops.

For a raw leaf payload and reference list, the checked decoder starts at the stored header, visits exactly its declared entries and accepts only when both cursors finish at the end of their inputs. It binds each key to the bytes accepted by the validator and each value to the body following that key. It rejects duplicate or disordered keys, mismatched counts or totals, and arithmetic overflow. The logical sum counts inline lengths and declared spilled lengths. The quota sum adds every stored physical key length. A mixed inline/spilled witness exercises rejection of the second key, surplus bytes and surplus references, and a complete serialized leaf is accepted exactly for the correct advertised quota. UTF-8 and logical key validation, binding a spilled length to the fetched data object, the enclosing record metadata and retained-size checks, and deriving the consistent root image across records remain separate obligations. The branch and leaf decoders also check the owning reference label against its logical slot. A spilled value can occupy a different physical reference position when an inline entry precedes it. The production page classifier checks the kind-specific version, metadata class and zero logical contribution before dispatch. After body validation, the page size check charges 29 fixed bytes, the exact payload, and 41 fixed bytes plus label length per reference. Overflow rejects any page. Above 4,096 bytes only leaves with at most one entry and branches with at most three children are admitted. Acceptance preserves the supplied object ID and decoded page. The verified reader composes classification, body decoding and size admission against the same record. Its accepted leaf or branch binds the parsed rows to that record’s payload and references. A body refusal requires evidence from that kind’s header or parser, and a size refusal requires a successfully parsed page and the corresponding charge violation. A serialized one-entry leaf is admitted exactly for its true quota, and a serialized two-child branch returns both supplied targets in order. Both witnesses use a key callback that accepts their fields. The composite-key policy callback and native error translation remain outside this theorem. For an indexed coalesced read on a stable media image, the verifier connects the physical frame slice, checksum callback, wire digest and independently derived record digest to the KV page reader. The resulting page retains the requested object ID and uses that same record’s payload and references.

The production root-journal transition reader decodes the principal and checks its canonical re-encoding. It looks up that principal’s current recovered root, compares the complete expected root, and requires generation zero for a new owner or the next representable generation for an existing owner. Success records the supplied replacement and the journal frame offset for that owner and preserves every other entry. A conflict, exhausted generation or incorrect replacement generation preserves the entire map. The journal round-trip witness starts with an encoded system, principal or fleet name and an expected/replacement pair, parses the serialized owner and root fields, and applies the transition to an arbitrary prior history. It assumes the ordered map’s key laws and a consistent mapping from the decoded owner to its runtime key. The full frame scan, validation of reachable commit objects and reconciliation with acknowledged WAL history remain separate obligations.

The production compaction snapshot seeds the recovered owner map only at frame offset zero and only when the map is empty. Recovery compares the complete payload against the snapshot encoder’s output, decodes every row, and rejects duplicate decoded owners. On success the map contains exactly those owners, each with its row’s complete root and offset zero. Every rejection preserves the incoming map, including when a later row fails after earlier rows decoded successfully. For every input row count, the production serializer emits the extension sentinel, record tag, and little-endian count followed by the rows in input order. Each row binds its length-prefixed owner bytes to its root generation, identity scheme, digest length, and commit digest. The production row reader accepts every complete canonical row at its input cursor, returns its exact owner bytes and root, and advances by precisely the row length. Every successful read matches the bytes consumed. The two-owner witness serializes both rows, reads both back to the end of the payload, and uses those parsed rows for the recovery comparison and subsequent transition. Production dispatch distinguishes transition owner lengths from the reserved snapshot sentinel, checks the record tag and process-addressable count, and places the cursor immediately after the selected header. The snapshot loop binds every successful row to a contiguous byte extent, returns exactly the declared count, and accepts every layout of that many canonical rows at the starting cursor. Both writer and reader check strict unsigned lexicographic owner order. The reader rejects trailing bytes and checks ordering first. The two-owner witness uses the decoded count, that production loop, and its final cursor check before restoring the history. Native buffer reservation, error translation, owner-codec wiring, the outer journal frame scan and its coordination with WAL recovery remain separate obligations.

The native root-journal and arena frame scanner, positioned reader, and candidate-header probe share the checked magic, version, reserved-field, length and checksum-field decoder. The scanner and positioned reader also share the payload length and checksum comparison. For an arbitrary header and body, the checker witness accepts precisely the canonical header for that frame domain, format version, actual body length and digest of those bytes. It assumes a deterministic checksum callback. This binds payload bytes to the checksum stored in the header. The native I/O adapter supplies the bytes. Streaming checksum calculation for tail probes, trust in the media, and crash ordering remain separate obligations.

Recovery protects the supplied live prefix and the entire captured committed range. The checked frame-extent calculation distinguishes a complete frame, an incomplete payload, 64-bit overflow, and an over-limit declaration whose full frame would fit before the observed end. The production repair path rejects offsets in the protected prefix or outside the scan window before probing or mutating media. A suspect frame with known interior evidence is rejected immediately. Otherwise a suspect frame is eligible for repair only if the native later-frame probe returns false. An incomplete header or payload takes the existing direct repair path. A successful repair issues a resize to the exact frame start, then a data flush on the same handle. A resize error stops before flush; a flush error is returned after the resize. Under the specified successful media operations and a stable input length, successful repair preserves and synchronizes precisely the prefix before that frame start. The ordinary root-journal scanner passes a protected length of zero. Proving that acknowledged authority survives this live repair requires its WAL and publication protocol. The probe’s media evidence, operating-system persistence and media behavior on failed mutations remain trusted or open.

After replay, recovery flushes the object arena, root journal and optional representation store in order. Each failure stops the handoff. Native-file flushes establish durable canonical bytes under the host sync contract. Volume-region flushes preserve the pending images. The buffered WAL drains to its containing volume before changing its length on resume or checkpoint. On volume media that drain syncs the container, including the canonical regions. The resize witness binds the WAL and canonical handles to the same recovery media and checks the canonical images at the actual resize attempt, including attempts that fail. A successful shrink retains exactly the requested WAL prefix. This protection assumes correct provider flush, region isolation, and stable handle identity through recovery. The checkpoint writer threads the same sink through truncate-to-zero, seek-to-zero and final sync. A successful checkpoint leaves an empty stable WAL and preserves the supplied canonical arena, root journal and optional representation images. This statement assumes a successful seek on the drained buffer preserves those images. The writer returns the failing I/O stage and poisons itself on failure. Connecting those supplied images to every acknowledged revocation and to the state admitted on a subsequent startup remains open.

Production iterates the recovered owner map and passes each root’s commit ID and journal offset to the loader, then passes those same values and the exact loaded records to the validator. Success adds exactly the object IDs in those records to the previously validated set. A loader or validator error preserves the set and propagates the reported error. The witness checks a root with a child and an arbitrary prior set, including duplicate IDs. The owner-map witness establishes both directions of coverage. Every owner in the input map has an accepted closure whose IDs belong to the returned set, and every ID in that set belongs to an accepted closure for an input owner. A failed scan identifies an input root and its loader or validator error. Recovery materializes each root with the checked worklist over the immutable table populated by the arena reader. Success returns exactly the least set containing the root and closed under owning references. A descending rank witnesses acyclicity. Rows borrow their records from that immutable table and follow ascending object-ID order. After the walk succeeds, recovery accepts exactly a root of kind Commit. A wrong-kind error carries the kind stored at that root. The commit-kind check operates on the same borrowed records admitted by the traversal. A missing-object error identifies an absent reachable ID. A cycle error identifies a reachable ID on a cycle. The layered loader and recovery share the same checked table lookup. With an empty index and no pending WAL overlay, both select the same record or report the same missing ID.

The previous recovery validator created a fresh World, imported the exact closure, then installed its root. Freshness excludes conflicts and generation overflow. Uniqueness, closure membership and acyclicity already follow from the walk. The remaining commit-kind check runs after traversal to preserve graph-error precedence. The production regression compares returned IDs and errors with the fresh World on valid, missing, cyclic and wrong-kind roots. For each coalesced preload wave, the checked production request builder selects exactly the unresolved frontier identities and pairs each with its recovered index location. An empty request proves that every frontier member is already resident. A missing-object error identifies an unresolved member absent from the index. For any ordered request table with representable frame ends, the production span selector advances through disjoint consecutive index ranges. Each span covers its selected frames contiguously and stops before a gap or before adding a frame would exceed the coalescing target. The first frame can occupy a span by itself regardless of that target. Within each supplied span the production delivery loop threads the visitor through every authenticated row in order. The consumer checks the supplied id, location, canonical record and borrowed payload on each successful call. Failure propagates the decode or visitor error after an accepted prefix. The checked outer dispatcher covers the entire ordered request table with consecutive ranges and threads one visitor state across their positional reads. A read or visitor error identifies its selected range after the completed prefix. The production sort copies complete index entries and orders them by physical offset. The dispatcher consumer proves that its successful trace preserves the multiplicity of each requested object and location pair, including equal offsets. On an injected positional visitor fault the observer returns the rows actually accepted by earlier spans and identifies a matching entry in the caller’s requests. Identical requests carry the same object and location. Their original slot numbers are outside the visitor interface. The visitor receives repeated entries. The collection API subsequently indexes records by object ID. It relies on the pinned vstd permutation and ordering contract for the Rust slice sort. The positional adapter reserves the requested extent, fills it through the checked short-read loop and gives the same borrowed bytes and absolute base to the delivery callback. For any selected row in that span, the consumer relates the decoded record and its declared ID to the corresponding stable-media interval. The production preload driver now proves termination and least owning closure across successive waves, conditional on the successful batch reader installing exactly its selected records and scheduling their unresolved owning edges. Each nonempty successful batch strictly grows the resident subset of the recovered index. Each frontier request has a distinct object ID. The downstream witness sorts the complete rows and proves their IDs remain distinct. It runs the production span dispatcher and row-delivery loop with the production single-record installer. Induction over the two callback traces establishes the resident map and pending owning targets after each accepted row and carries both across span boundaries. The proof permits arbitrary span-size targets and frame limits. The span visitor fills a buffer through the checked positional reader and decodes each selected frame with the production authenticator. For each successful batch and every original request, the installed record matches the record encoded at the indexed absolute offset in the provider’s stable image, and its stored digest matches the requested ID. Later rows and spans preserve the earlier installation. The witness maps read and decode failures to a batch read error. A missing-object error identifies an unresolved frontier member absent from the index. That member is a requested root or an owning target of a resident record in the partial closure. For every record returned after the last wave, the driver supplies a successful batch read containing that exact ID and index location whose result held that record. Together these checks bind every member of the returned owning closure to the provider’s stable image. The production root selector takes the commit from each recovered principal’s root state. Its result contains exactly those commit IDs, including when owners share a commit. On successful validation the set of admitted object IDs equals the domain of the table reconstructed from media. Every principal’s commit reaches an admitted acyclic owning closure within that set. After the admission check succeeds, the production projection drops the journal offsets. The returned map has exactly the recovered principal domain and maps each owner to its full root state, including its generation. After bulk construction the checked code compares both maps in principal order, including each full root state. A key-copy or collection discrepancy refuses recovery. The success theorem requires ordinary ordered-map invariants and places no condition on the key copier. Native and volume startup, and in-process recovery, build private per-principal slots from the certified root map. Before exposing those slots they run the same checked ordered comparison. The installation callback receives the exact candidate only after the domains match and every slot has yielded its owner’s expected generation and commit. A refused replacement leaves the installed map in place. A downstream reader of the installed snapshot observes that root if the slot has not since changed. For an ordinary durable commit, the checked dispatch passes the exact replacement root to the existing principal’s slot. When the principal is absent it supplies the captured map, new owner and replacement to the insertion callback. The guest publication witness ties this selection to the admitted principal after the append callback succeeds. Before publishing a new principal, the production writer checks that the copied owner compares equal, that the copied map contains exactly the previous owners, and that each previous owner retains its original slot allocation. The checked insertion preserves those slots and adds the supplied fresh slot under the requested owner. A rejected extension disables the fast root cache until a successful full replacement, so readers fall back to the authoritative engine even for an absent owner. The allocation identity comparison and fresh slot initialization rely on native Arc operations. ArcSwap store/load linearization, lifecycle ordering across restart, and native media refinement remain open. Live materialization for other callers still uses its own traversal.

During arena recovery the production scanner validates each record’s declared identity and exact canonical re-encoding before indexing it. A fresh name acquires the visited physical location. A duplicate with matching payload length and checksum preserves the first indexed location and returns the current frame as the new scan tail. A conflicting duplicate leaves the index intact and returns its name. This comparison trusts the checksum to distinguish equal-length bodies. The writer/reader witness covers arbitrary ordered references, subject to possible reference allocation failure. For a fresh index entry and stable media, the replay and indexed reread witnesses recover identical object fields at the recorded location and the page retains the scheduled ID. On a single-record cache miss, the checked snapshot step prefers a pending WAL record, consults the arena only for a located object, and retries when the reader generation changes or retention declines. At single-record cache admission the locked recheck requires both the observed arena generation and membership of the exact ID in the index or pending WAL, then passes the supplied principal, ID and loaded record to the cache. Post-publication cache warming checks the retained frame’s length, checksum, wire name and computed record identity. The prepared record borrows that publication across acquisition of the writer lock. Before insertion it requires the same arena generation, the complete current root for the supplied principal, and the exact indexed offset, length and checksum. A reference-free frame witness proves admission in both directions and binds the cache callback to the decoded record. Cache budget, lifecycle observations, lock acquisition and the hash implementation remain native. The checked resident lookup uses the requesting principal’s partition and the requested object ID in both the partition and physical maps. A hit returns the stored record and advances the two recency indexes. A miss preserves the access clock. Neither path changes any physical record, principal charge or cached projection, and peers’ partitions are preserved. A consumer installs a record and checks the result for arbitrary requesting principals and IDs, including a saturated clock. The native cache can attach a new principal to an already resident physical object before this lookup. That membership accounts for cache use. Guest read authority must follow from the calling operation and its authenticated root. Membership creation, eviction, lifecycle interleavings and selection of the acknowledged root through restart remain open.

On a durable single-object cache miss, the native capture reads the pending WAL entry, stable index location and arena generation under one engine guard. The checked handoff passes the resulting snapshot and recovery state together to the admission attempt. A capture failure returns before any indexed read. The native adapter still supplies the lock, files and recovery operations.

Source inspection of `principal_state/store_open.rs` and `principal_state/lifecycle/handoff.rs` shows that both hosted startup and store handoff enable the root-scoped KV point-read cache. In `kv/tree/adapter.rs`, a hit returns before the blocking storage read. The verified readiness helper brackets the selected owner’s published-root lookup with two lifecycle observations. A usable empty root can participate in a lookup. An unavailable observation forces fallback. The checked lookup selects an entry from the owner map it receives and the checked root comparison gates its key callback. The native cache supplies the owner map and snapshot. A stored negative result is a hit. A present entry materializes exactly the retained bytes, including an empty value. A one-entry witness composes these operations with the production composite-key encoder for arbitrary owners, roots, keys and both lifecycle observations. On a miss, the blocking adapter uses a checked point-read operation. It gives the read callback the selected owner and original composite key. Success couples that pair to the optional root and value returned by that read. Retention offers those four fields to the cache callback and returns the original value. This relies on cloning a principal preserving its identity. An error returns the read error without producing a cache candidate. The caller supplies the header and projected read, offers the result to cache insertion when enabled, and returns the value. The production snapshot table now uses checked insertion and lookup on its byte-vector keys. Replacing a row in any prior table changes only the exact byte key. A read of any other key retains its previous result. The one-entry witness installs and retrieves the actual cached value through these operations. The ordered-map argument assumes byte-vector comparison follows byte-sequence equality. When preparing a new owner snapshot the production writer reuses earlier rows only at the same optional root. It starts with an empty table, empty FIFO and zero charge on a different root. Reuse assumes the standard-library operation that takes or clones the old snapshot preserves its logical contents. The checked replacement updates the selected row and reports whether the native FIFO must remove an earlier position. FIFO eviction removes only the byte key at the head and subtracts its charge when present. Both per-owner and global budget passes use the checked trimming loop. Every surviving row keeps its previous contents and root, and a snapshot already within its limit is unchanged. Native budget observations, FIFO scheduling between replacement and trimming, removal of whole owners, ArcSwap acquisition and publication, and correctness of the storage observation remain separate obligations. The live reader now uses the checked principal lookup on the map supplied by its ArcSwap load. When both lifecycle observations are usable and the captured map is available, the result is empty exactly when the principal has no slot in that map. A present result comes from the value-load callback on that principal’s slot. Two usable observations alone do not establish that no recovery occurred between them. The restart proof must establish which published root the sample can observe during that interval.

The production point-address encoder in `kv/encoding.rs` proves its output is the complete namespace, a zero byte, and the complete key. For zero-free namespaces the checked injectivity theorem shows that equal physical addresses imply equal namespaces and keys. This applies to point addressing in the tree adapter. The production prefix upper-bound constructor proves that its half-open byte interval contains exactly the addresses starting with the complete lower bound. For validated namespaces, `logical_prefix_range` proves membership is equivalent to namespace equality and a matching logical key prefix, including the empty prefix. Checkpoint leaves apply a checked interval predicate to the stored entry key. The checked branch decision preserves any child whose declared fences contain a matching key. Overlay iteration calls the checked byte comparator at both fences. For an ordered overlay snapshot, the production lookup used to suppress a shadowed checkpoint entry returns the value or explicit tombstone of that exact key iff it occurs anywhere in the overlay. The production overlay update preserves this ordering across recursive insertion and rebalancing. Lookup on its new root returns the supplied value or tombstone for the written key and is unchanged for every other key. The remaining checkpoint obligations include deriving the reader’s consistent image from authenticated records, pagination, and durable application of deletion replacements.

These results still depend on correct invocation provenance, the directory lookup, and backend confinement of each operation to its selected owner and key or prefix. An operation which already obtained its owner may finish against that owner. Serialization with deletion and reclamation, lifecycle retirement tracking, and the neutral system fallback remain runtime refinement obligations.

### WAL resume after an incomplete transaction

The production scanner releases a resume offset only after a terminal
scan, with its original reader, identity and codec. The scanner selects
the active transaction's Begin offset for a torn tail, or its current
scan position if no transaction is active. The checked writer step
observes the backing length, refuses a shorter image, and uses that
same offset for buffered resize and repositioning. A failed length
read, resize or seek returns an error without releasing a usable writer.

The composition preserves the exact selected prefix on the original
WAL target under the backing length, resize and seek contracts. The
native process-cut regression exits immediately after resizing and
compares the committed bytes before reopening the engine. The ext4
torn-tail scenario independently retains and hashes those expected
bytes and checks the committed root across two opens after every
captured cut. Hosted execution is pending. Its result applies to the
captured stack and workload. The native scanner's actual read
observations, filesystem/device persistence laws and mount-authority readiness composition are separate
proof obligations.

The [acknowledged root and journal readback contract](hosted-storage-journal-readback.md) records publication, replay and the related audit recovery obligations.
