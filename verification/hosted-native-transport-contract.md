# Hosted native transport and refinements

This is the native transport continuation of [the hosted security contract](hosted-security-contract.md).

## Native local socket transport

Principal deletion closes signed session admission under the registry mutex before draining the selected alias's active sessions and unfinished challenges. The production selector verifies exact alias membership and no duplicate slots. The same mutex protects challenge registration and the retirement fence. The pending challenge owns its socket before its registered receiver in Rust drop order. Its nonce write, response read, and generic refusal stop when principal retirement is signalled. A failed signature binding returns the original challenge to the socket owner so a refusal cannot release the drain witness first. The regression parks the nonce write and holds the socket destructor while the principal drain waits. Cancellation leaves admission closed. The native listener holds the device session across its serving future, which includes ordinary frame writes and the shutdown drain. The retirement waiter requires those channels to close before deletion proceeds to unlink. Startup installs the device-session fence from the same durable pending retirement replay used by capability and allowance admission. The registry releases the alias only after reclamation and closure. This identifies live sessions in the closing registry by alias and exact key registration. The hosted native listener captures the principal UID from the current two-way directory before issuing the signing challenge and checks the same UID again before admitting the signed connection. It stamps the captured UID in host-only IPC metadata. The management router accepts that stamp only from the native or gateway ingress provenance and checks the original UID at admission. The named catalog response also retains the admitted UID. Before writing queued IPC on the native socket, the writer rechecks the connection's live UID and compares any supplied reply UID to the authenticated connection. The production comparison gate checks exact live connection UID and reply-recipient equality and rejects a missing binding when the hosted connection requires one. The comparison does not replace the immutable turn-owner decision recorded at queue selection. For signed hosted native connections, the daemon passes the captured principal UID and device stamp to the same live profile guard used for gateway responses. It resolves the profile and holds the current cache snapshot, principal retirement and directory binding for each synchronous socket write, flush and shutdown poll. The verifier checks that the signed poll's principal, captured fingerprint, and registration agree with the values retained by its device session. The native writer uses that same stamp for the host callback. The paired-device removal path holds the profile write lock across removal and invalidation, so a poll ordered after invalidation requires a current profile that still admits the captured registration. Inside those guards the writer borrows the retirement signal of the exact device session returned by the handshake through the same socket poll. The checked decision calls the operation once when that signal is live and supplies no operation result after retirement. Tokio's watch read guard orders a poll with publication of retirement. Cancellation of the serving future drops the borrowed transport before its device session can close. The signed success acknowledgement uses the same adapter on the handshake stream with its captured UID and device session. Its pending write can be cancelled by that session before the connection begins serving. The pending acknowledgement owns its stream and session in that drop order, so failure or cancellation releases the stream before the retirement waiter can observe channel closure. Ordinary frames and direct application replies use the adapter on the write half of the same connection. A signed hosted identity without its captured UID or device session fails closed. The legacy token-only handshake has no principal UID or signed device binding. Its anonymous socket output does not enter the principal write scope and remains outside this claim. A pending poll releases the guards, and the next poll must acquire them again. The checked one-shot poll selection preserves the original operation and prevents the scope from invoking it twice. A refusal terminates the frame. A native regression suspends a body after its length prefix, retires the device while keeping the principal current, and confirms that the writer refuses the next poll before reaching the socket. The profile guard also rejects a disabled profile. For native signed sessions, device revocation also publishes a fence for the exact owner UID, fingerprint, and registration while holding the live two-way directory binding. A missing or changed owner prevents removal. The same bound callback signals exact existing device sessions before the first storage await. The socket serving future observes that signal and closes its transport, including when the later compatibility write fails. A successful device-removal acknowledgement still awaits the matching sessions. Signed native input requires the exact session principal, fingerprint and registration before reserving capacity. The token-only path has no device stamp and retains its anonymous behavior. Input that waits for capacity reacquires the device-session read guard after acquiring the route generation guards and before stamping and enqueueing the IPC event. The hosted dispatcher installs the ordered inbox, so the bus transfers the reservation to the inbox under the guard. Synchronous observers and routed fanout run after the device guard is released. The regressions reject a missing or different device session and retire the exact session while capacity is blocked, verifying that no input is published and the reservation is returned. A previously enqueued event still requires refinement through the actual downstream effect. Private replies use the separate slot-consumption path described below. If persistence fails, the live fence stays in force and the error prevents removal. Restart restores committed rows, so an uncommitted live fence does not establish restart durability. It persists that address and marker before profile removal. The boot path restores and validates the native fence namespace before exposing the kernel to its listeners. A malformed row fails startup. The socket poll holds a read guard over the fence view through its previously admitted write and refuses an exact match. A replacement generation and a different owner remain distinct. A shipped-daemon regression first completes a signed handshake, seeds its exact valid marker in the on-disk store while the old profile remains registered, then starts a fresh daemon. It observes refusal at the signed acknowledgement and confirms that another fresh daemon admits the same public key under a new registration. This exercises production recovery and socket enforcement from an already persisted marker. A second shipped-daemon regression sends an authorized revoke through the native admin client. The existing bearer compatibility fence fails after the native marker is persisted, leaving the profile unchanged. The test kills the daemon without orderly shutdown, checks the exact committed marker, and starts a new daemon. The revoker still authenticates and the target registration remains in the profile, but the old device cannot complete its signed handshake. Verus checks address construction, marker recognition, and the refusal decision. Native namespace traversal, canonical UID and registration parsing, storage durability after a successful write, and lock correspondence remain refinement obligations. Nonce and refusal framing, bytes already accepted by the OS, and final HTTP delivery remain separate obligations.

Native queue admission compares the target registration with the registration captured by the receiving socket handshake. A device-addressed message requires the same fingerprint and generation, including the unversioned case. A generation without a target fingerprint is rejected. Principal-only destinations retain their principal, session and connection-owner constraints. The Verus contract on the production recipient selector states these conditions. A registry regression subscribes three sockets with one principal and one fingerprint and confirms that each of two versioned replies and a legacy reply appears only on its corresponding queue. A configured private elicitation resolves its responder in the active profile before publication and stamps that registration on the notification. Enqueue selection is one step in the transport proof. Final socket writes, retirement acknowledgement and durable recovery require their own refinement evidence.

The hosted ordinary writer distinguishes temporary contention when acquiring
the exact profile snapshot. If the scope left the poll untouched, the writer
waits once and checks live authority again before polling the socket. The
delay holds no authority guard and does not re-execute the request handler.
Denied authority, a retired device session, or contention on the repeat
check still fail closed. The production writer regression observes both
attempts and counts the raw socket polls. The timed scheduling step remains
outside the checked transport model.

The built-in local server in `astrid-uplink/src/native` accepts a socket,
authenticates it, and subscribes a per-connection queue. Its topic policy uses
a checked byte-slice search for exact topics and prefixes. A blocked ingress
prefix always denies a request, including one in an allowed control family.
The checked lookup assumes the allowlists defined in `routing.rs`.

At outbound publication, `egress::Registry::install` iterates the subscribed
clients. Its checked recipient predicate requires an allowed topic, matching
principal (or an explicitly allowed untargeted broadcast), matching device
when targeted, and a present matching session for chat. Ordinary messages
carrying an owner must match the connection owner or active turn owner.
Approval messages additionally require a kernel source, matching envelope
owner, and matching owner text in the typed approval payload.

The checked chat transition admits a matching host-stamped owner. Only an
owned nonterminal message with a nonzero producer and nonce can establish
the correlation for an unbound turn. A subsequent ownerless terminal frame
must match both captured values. An explicitly foreign owner cannot use that
exception. The registry and turn locks supply the active turn.

Before serving the accepted socket, the handler compares its authenticated
owner, principal, fingerprint and registration with the fields on the egress
queue itself. The checked binding function returns that exact queue handle
only for matching identities. A registration without a fingerprint is
rejected. The normal writer and shutdown drain use this handle. The checked
FIFO appends the actual event, returns the oldest retained event, and counts
the sum of the charges supplied with all retained events. Slot exhaustion,
byte overflow or a reply-record conflict closes and empties the queue.
Closure is permanent. These statements use the verifier library's contracts
for the Rust standard library deque. The byte charge is a runtime estimate.

A pending human reply carries its owner and claim phase in one map entry.
Its checked transition permits one live claim for the registered owner.
Cancellation restores availability, and successful completion spends the
claim before removal. Repeated delivery of an outstanding request keeps its
phase. The map operations, mutex, delivery reservation, and operating system
socket identity remain refinement obligations. The registry and transport
have separate closure conditions.

The established native reader classifies the buffered wire bytes before JSON
decoding. Its checked transition derives the big-endian length from the four
header bytes, rejects an oversized declaration as soon as the header is
available, and returns a borrowed slice of exactly the first complete body.
The consumed count ends at the same boundary. The production reader drains
that count after decoding. A back-to-back transport regression checks both
payloads and source IDs. The async read, dequeuing of bytes, and JSON parser
remain trusted by this transition.

The daemon and client now use the same `frame_writer::write_frame` for handshakes and established IPC. A native socket-pair regression reads the length and the complete tool-call message from the client and compares them with the serialized principal-stamped request.
The checked header constructor rejects lengths above the four-byte wire limit
and encodes every representable body length exactly in big-endian order.
For that header and serialized body, `FrameSegments::next` returns
a prefix of exactly the remaining bytes. It is empty exactly at completion.
An accepted short write drops precisely the count reported for that offered
slice. Zero or excessive counts leave the cursor unchanged. The async driver
passes each offered slice to Tokio, advances after a successful write, and
flushes once all bytes have been accepted. For a complete frame within the receiver limit, the peer parser recovers exactly the serialized body and consumes only that frame even when subsequent bytes are already buffered. These proofs cover selection and
advancement. Serialization, the driver's control flow,
Tokio's reported count, the OS peer binding and what the peer actually receives
are outside these theorems. Cancellation can leave a prefix at the peer.

### Private input and secret answers

For a device-bound private prompt, the Wasmtime host resolves the operator-selected responder, captures its registration in the pending slot and sends the same device stamp on the notification. The hosted registry also requires an immutable owner UID captured from the invocation or its runtime. The host rejects a conflict between that invocation UID and a supplied transport UID before registering the slot. The native adapter takes the UID from the signed handshake and enters the kernel's current directory, principal retirement, profile and durable native device fence scope. It requires the matching live session inside that scope and holds its read guard through slot removal and the synchronous oneshot send. The registry checks the request ID under its mutex. Verus verifies that its production responder predicate requires the captured alias, UID, fingerprint and registration for a hosted device-bound slot. A rejection before removal leaves the rightful slot available. Standalone slots can retain their existing principal-only or device-bound contracts. The request ID, capsule and secret key remain host-owned. The waiter is process-local and cannot be reopened by a reply after restart. The private notification takes its target UID from that same waiter and carries it as host-only metadata alongside the device stamp. A hosted native queue requires a private notification to have both a target UID and a device fingerprint, then matches the UID and the alias, fingerprint and registration before retaining the frame. A stamped frame cannot enter a queue for another owner or an unstamped connection. Queue opening binds the immutable UID as well as the existing connection owner, alias and device stamp. The final native writer checks the same target UID and holds the existing live principal, registration and session authority through each write poll. The host offers the notification only to native prompt observers. The common ordinary publication sink and reserved entry point both reject the private prompt topic. Verus checks exact topic classification. The dedicated handoff checks the host-produced request shape before calling native observers, bypassing the ordered capsule inbox, general broadcast, ordinary observers, and routed subscriptions. Regressions inspect those paths and read the resulting frame from an authenticated native socket. Each pending slot owns a permanently retiring native prompt gate. Its notification carries a read-only lease for the exact request ID. The dedicated handoff checks that ID before the native queue retains the lease with the frame. Verus checks the exact request match and the published gate's retirement decisions. The slot retires the gate before removal on a reply, cancellation, shutdown or waiter drop. An identity or answer mismatch leaves the rightful lease intact. In both serving and shutdown drain, the scoped writer acquires the live prompt gate after principal and device authority and holds it through one raw transport poll. The write releases every guard before waiting and wakes when its lease retires. If no bytes were accepted, an expired frame is discarded while the connection continues. After a partial frame, a refusal terminates the connection. The regressions exercise queued cancellation, a following live prompt and retirement after the prefix was accepted. Transport bytes previously accepted by the OS and lock correspondence remain separate obligations. After a reply arrives, the hosted result selector enters the exact captured owner's current directory, retirement, and profile scope. It checks the caller and responder registrations against the same profile and the same durable native fence view. Verus checks that the production fence decision releases selection only when neither device is fenced. The selector checks invocation cancellation while both admitted device sessions are live. It either selects the guest return or prepares an admitted secret write. The prepared command retains the exact store handle, slot key, and answer under the current authority scope. The hosted KV worker repeats the owner, device, and invocation-cancellation admission before handing the exact operation to storage. A denial at the worker leaves the store untouched. An admitted worker owns the two device lifetimes through backend completion without holding short-lived profile, fence, or session poll guards across an await. Regressions deny either fenced role even when the old profile still contains the registration, and show that a denied host scope releases no value and writes no secret. Wasmtime's delivery of the selected result, the storage worker's asynchronous backend publication, and restart recovery of the committed secret remain separate refinement obligations.

The host waits for input without holding a device session. After receipt it binds the request caller (if device-authenticated) and the selected responder again. The session registrations stay alive through the host call, including a blocking store write. They let retirement drain already admitted operations. The profile, directory, fence, and session poll guards cover selection, write preparation, and worker admission. The hosted KV worker retains the admitted sessions after releasing those short-lived guards. A WIT regression replaces the responder registration while a guest is waiting, delivers the old answer to the slot, and observes cancellation at the guest. A separate case rejects a replacement's cancellation and an unstamped reply without losing the rightful request. The predicate is machine-checked. Registry-lock implementation, waiter cancellation, choice of secret-store target, backend durability, and recovery still require refinement.

### Paired-device removal on the native daemon

The daemon passes its kernel's `DeviceSessions` to the native listener. The
listener registers a challenge before sending the nonce and binds the key that
verified the signature before sending success. Device removal saves the profile
and invalidates its cache before retiring sessions. Registration, binding and
selection of channels to drain use the same registry mutex. The checked
binding scan retains the registration generation with the selected fingerprint
and compares the challenge channel with each entry using Tokio's
channel-identity callback. It changes only the first matching entry and
preserves its owner and channel. A missing entry, an excluded key, or an
already-bound entry leaves the registry unchanged and denies admission.
Channel identity and mutex linearization are assumptions of this scan.

For the registry slice supplied to `retire_and_capture`, Verus checks that a
pending challenge owned by the affected principal excludes exactly its prior
fingerprints plus the removed fingerprint. A challenge for another principal
retains its exclusions. The challenge may not yet know the registration, so
this fence applies to the fingerprint. An established entry retains its
principal, fingerprint, registration and channel. Exact retirement captures
each established channel for the removed principal, fingerprint and
registration, once per entry. It preserves established sessions for different
registrations of the same key, including legacy sessions. A receipt requires
an affirmative closure observation on every captured handle. It retains the
batch's principal, fingerprint and registration. The kernel checks the
receipt against the published removal before using its key in the reply.

Profile removal checks the unique fingerprint and the captured generation.
An absent, ambiguous or different registration leaves all rows intact.
The adapter disables the keypair method when the set becomes empty and
preserves the removed registration as the subject of session retirement.
Kernel and registry regressions check that retirement waits for the removed
registration while leaving a different serving generation of the same key
untouched.

The shared signed-socket I/O poll passes the actual selected stream to a checked
dispatch. The dispatch obtains a principal binding for the selected identity and
UID and a live-session guard before invoking the read, write, flush, or shutdown
callback. Both guards remain held through one native poll, and the dispatch
preserves that poll's result in a distinct successful dispatch. A refusal records a missing binding or session guard and only then maps to connection-aborted.
Native guard and socket semantics remain adapter premises.

The signed I/O adapter acquires the selected stream mutex inside the same
session's retirement-aware future. A native regression holds that mutex,
queues an I/O operation, and starts retirement while the mutex is still held.
It checks that the waiting operation returns without entering its callback
and that retirement acknowledges after the external test holder drops the
selected socket. This covers cancellation before lock acquisition.
The production session poll checks the retirement observer before polling work. A terminal retirement observation suppresses the work poll. A pending observation passes the same task context to work and preserves its poll result. Native regressions cover an observable retirement before the first work poll and forwarding the executor waker through pending and ready work polls. The watch future, async lock, drop semantics and Tokio scheduling remain refinement premises.

The signed native socket's serving future and its session receiver have a
single owner. Its field order and the Tokio select scope release the work
before the receiver on completion, retirement or task cancellation. A runtime
regression observes destructor order on those paths and before the first poll.
The argument relies on Rust destruction semantics, Tokio channel identity and
closure, the profile fingerprint projection, filesystem behavior and the OS
transport. It does not yet prove the complete concurrent transition or the
response serialization. Previously accepted OS bytes may arrive after local
retirement. On Unix, profile replacement syncs the temporary file and renames it.
The cache derives the profile path once from its own home and principal. It uses that path for the required read and passes it with the updated profile to the writer. Only a successful write produces a value retaining the path, principal and removed registration. After cache invalidation, session retirement uses that principal and registration. The checked confirmation releases its supplied retirement receipt only after the barrier succeeds on the retained path. On Unix the barrier syncs the parent directory. A composition theorem ties the selected directory and the exact principal spelling plus `.toml` to both callbacks, the exact registration selected for session retirement and the key in the successful reply. This is a lexical path guarantee. The theorem quantifies over write and sync callbacks. Its success postcondition identifies a single directory and filename for which both callback contracts hold. The modeled profile is opaque. The correspondence between its value and the serialized registration rows, the native cache and asynchronous handler wiring, native path joining, filesystem name equivalence, directory identity and execution of the sync remain refinement obligations. A failed directory sync withholds success after
the live policy has changed. Persistence across power loss depends on the
filesystem, the identity of that directory, and the storage device honoring
those barriers. These assumptions and the recovery reader have yet to be
joined to the retirement proof. A Unix regression runs the management removal
in a child process and exits immediately after checking its acknowledgement.
A fresh kernel reopens the same home. Native private-input admission denies the removed fingerprint with its old generation, the sibling generation, or no generation. It accepts the surviving sibling only with its own captured generation. The same registration under another principal remains live.

The device-profile theorem composes production unique removal with generation-aware admission on reopened rows. A missing or ambiguous removal leaves the rows unchanged. For a unique removal, the reopen callback receives the supplied owner and the exact surviving rows in order. A reopen error yields no decision. Given those rows back, the removed fingerprint is refused for every generation. The result identifies the profile returned by the reopen callback. Any queried fingerprint is admitted exactly when that profile is enabled, its keypair method is active and a unique surviving row matches the captured generation. The proof permits either policy flag to change across restart. The callback contract assumes faithful publication and recovery of the surviving rows. Interpreting its flags as on-disk policy also relies on the native reader decoding the profile enable bit and keypair-method membership correctly. The process-exit test uses an intact filesystem. It then persists each combination of policy flags with the surviving registration intact and checks admission from a cold cache.
The native profile writer validates and serializes the supplied profile through a checked adapter. On successful encoding, the adapter passes the UTF-8 encoding of that exact TOML string to the atomic writer at the selected path and returns the writer's result. The strict reader passes the entire string returned for its path to the parser and returns the parser's result. The parser normalizes the legacy zero fuel quota before validating. A conditional round-trip theorem composes both adapters: if encoding represents the supplied profile, the read returns the written image, and decoding that image reconstructs the profile, success requires all four stages to succeed and returns that profile. This checks the handoff to and from the codecs. The TOML field mapping, private file read and underlying filesystem guarantees still need independent justification.

On Unix, the atomic writer opens the staging path, writes the encoded bytes to the returned file, consumes that same file in the sync operation, and renames the staging path over the selected target. The checked sequence returns the first operation error. A single composition checks encoding, open, write, sync, rename, strict read of the target and decode. It returns the first failed stage. Success identifies the handle opened for the staging path, the write of the encoder’s bytes to that handle, its sync, the rename to the target and the decoder result for the recovered text. Equal published and recovered bytes are a filesystem premise. The decoder may return a normalized profile. Equality with the original profile also requires a codec round-trip argument. A regression records the callback order and checks that a failure at each step stops subsequent operations. Physical file identity, the operating system's write, sync and rename semantics, and durability of the parent directory remain outside this sequence.

Whole-principal deletion, alias reuse and Wasmtime socket resources have separate obligations.

The Unix daemon claims the native listener before loading boot capsules.
Kernel capsule-context construction withholds this listener once claimed.
An embedded kernel may instead supply its listener to a capsule, so its
authenticated socket path is a separate production obligation.

Live device admission and profile revocation use the same checked search.
For the fingerprint projected from each record, a unique match selects the
entire original record, including its persisted registration ID and scope.
No match or multiple matches yield a denial for admission and leave the
registration vector untouched on removal. The profile file, UUID generator and
its atomic publication remain trusted for this step. Generation-aware binding
at ingress and subsequent consumer effects is still required.

Both Wasmtime socket accept methods read device registrations from the
profile home captured by the kernel cache when supplied. A signed socket test
exercises both methods with an explicit temporary home. Each method registers
a challenge with the kernel's device registry and captures the principal's
durable UID before issuing the nonce. After signature verification it refuses
a changed UID and retains the exact forward and reverse alias binding
while it binds the verified key to its device session, before reporting
success. A signed handshake without a durable principal
fails closed. The unsigned handshake retains its anonymous path. The signed
resource owns the captured principal, UID, key and request owner. Signed
framed and raw operations await the selected stream mutex under the retirement
lease. Before each individual read, write, flush or shutdown poll, the native
adapter rechecks the exact directory pair and holds it and the device signal
through the poll on that stream. Neither guard survives a pending poll. The
checked composition passes the original operand to one poll only when both
observations are live. A real socket regression replaces the alias while its
device session is still live and checks that the stale handle neither sends
nor receives bytes. Lock correspondence, bytes already accepted by Tokio or
the OS, and closing idle sockets after a namespace change remain separate
obligations. A captured frame retains forwarding authority across ordinary
socket release. Retirement closes the transport, emits its disconnect, cancels pending
forwards and prevents future operations on the old grant after re-pairing.

The checked publication selector returns the supplied lease only for an exact
principal, device and 128-bit request-owner match. A missing lease with a
device stamp is denied. The unguarded branch requires both the lease and
device stamp to be absent. The production caller dispatches the signed
operation through that lease around bus reservation and publication. Runtime
tests cover retirement on both WIT accept paths, sibling isolation, an active
read, a forward blocked on I/O admission, a frame held over socket release,
and the ordering of disconnect and acknowledgement. The concurrent argument
still relies on the semantics of Rust futures and field destruction, Tokio
watch and mutexes, bus publication, and OS socket close. Signed Wasmtime
publication stamps the UID from its captured socket lease. Ordinary guest IPC
fan-out carries the original transport UID only when the incoming envelope
names a principal and carries a local-socket or remote-gateway origin. The
publisher checks the UID before quota accounting. At reserved bus commit it
acquires the exact forward and reverse directory binding after waiting for
capacity. A signed socket forward also acquires the device session's live
signal at commit. The bus retains these read guards through enqueue and
releases them before observers run. The checked composition joins the
directory predicate at signed session binding and at commit with the live
session selector and the bus admission gate. The native lock correspondence
remains a refinement obligation. Native
regressions exercise a replacement during the signed challenge, stamps from
both Wasmtime listener imports, and stale fan-out. Management dispatch
checks the carried UID at admission. Checking already-published work across
all downstream sinks remains open.

| Native effect | Production path | Outstanding refinement |
| --- | --- | --- |
| Register a connection and emit lifecycle events | `ConnectionRuntime::handle`, `serve_connection`, `publish_lifecycle` | Peer identity, durable owner, subscription lifetime and disconnect accounting |
| Demand-load a capsule runtime and publish a client operation | `input::PendingInput`, `readiness::ensure`, `publish_trusted_ingress` | Caller generation, asynchronous readiness, publication reservation and commit |
| Deliver a private answer | `private_elicit` calls the configured responder directly | Registry owner, cancellation and handling of secret bytes |
| Queue a bus event and write a client frame | `Registry::install`, `forward_outbound`, `write_message` | Authenticated socket identity, mutex ordering, device revocation during buffering, wire serialization and partial writes |
| Return handshake, refusal and completion frames directly | `handshake`, `route_connection_message`, `write_ingress_refusal`, `input` | Binding each response to its accepted socket, including partial writes and canceled requests |

## Native transport, runtime and storage refinements

The [native security refinements](hosted-native-security-contract.md) continue
the contract with private native replies, outbound network selectors,
runtime and process lifecycle, durable storage, and the evidence and trust
boundaries for those paths.


### Native egress queue scheduling

Each subscription owns one queue, and its authenticated socket binds that exact
queue before serving. The connection loop has one asynchronous dequeue branch.
Shutdown drains the same queue synchronously after the serving loop stops.
Publication, byte accounting, queue closure on overflow, and dequeue all take
the per-queue state mutex. The publisher notifies after releasing the lock, for
both successful admission and overflow. The writer checks queue state before
waiting. With one writer, Tokio 1.53.1's documented single stored permit
covers notification after the empty check even when the notification future
has yet to be polled. If multiple notifications coalesce, the next dequeue
still reads the queue state under the lock. A cancelled wait has removed no
frame. Once dequeue returns an admitted frame, the same serving branch carries
it to the scoped writer, where the existing per-poll authority checks apply.

The queue proof checks the transitions serialized by the lock. The runtime
regression polls the native receiver to Pending, then separately admits a
frame or overflows an empty queue. It requires a wake, exact frame identity on
admission, and a lagged result with empty retained state on overflow. Another
regression drops a notified receive before its next poll and checks that its
replacement dequeues the same frame once, ahead of a later publication, with
the expected retained charge at each step. The Tokio wake contract and the adapter's mutex custody are source-level
correspondence arguments. Cancellation at socket and dispatcher boundaries,
native codec refinement, and live registry history remain separate obligations.
