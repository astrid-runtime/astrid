# Hosted Astrid native security refinements

This continues the [hosted security contract](hosted-security-contract.md) with
native transport, runtime, process and storage effects and the associated
trusted host boundaries.

## Selected cancelled overwrite staging and recovery

The selected V2 overwrite proof derives the recovered file identity and exact
bytes from the actual staged catalog/content records and the publisher-bound
journal root. The cold path scans the journal from zero, preloads its owning
closure, and reads the named file using the buffers left after preload. It does
not accept recovery by comparing its result with an independently computed
expected byte string.

`restart_after_cancelled_owner_overwrite` also proves success for explicit
supported inputs: a fresh single-chunk overwrite in the default file profile,
a leaf catalog, retained and ranked initial records, sufficient prepared read
and scratch buffers, stable media without read/write/flush failures, canonical
deterministic codecs, available journal generation and matching predecessor,
completed retirement, and permitted replacement with the retained System
watermark. The successful path preserves the published identity and complete
overwrite bytes, withholds the cancelled reply and post-drain reply, and admits
the replacement while refusing the old allocation.

The executable `complete_restart` witness constructs the initial System graph,
watermark, two-owner journal, read resources, overwrite, persistence and cold
open adapters, then invokes that same entry point with progress enabled. It
returns the recovered file, including the selected written bytes. Its concrete
byte-backed media and distinct selected identity tags inhabit the stated
boundaries; they do not prove the production digest implementation, host flush
reliability, every chunking/catalog configuration, general recovery liveness,
or coverage of other privileged effects. The hash callback remains explicit.
Native restart tests, mutation checks, hosted CI and independent review are
separate evidence gates.

## Hosted native private reply settlement

The configured native path consumes the reply under the pending request's
captured owner UID, responder fingerprint and registration. At settlement the
kernel samples the live owner, profile and durable device fences for both the
caller and responder. The capsule checks the invocation before selecting the
typed result. It returns the exact selected text, selection or array from the
current import. For a secret it carries the selected store, the request's key
and the value to the KV worker, which repeats settlement admission before
entering the tree mutation. The worker owns both device sessions and the
principal operation through root publication and retries, including if its
waiter is cancelled. A denial enters no write. The reopen regression observes
the original UID's prefixed key and an empty second owner's scope. It does not
simulate loss of power midway through publication.

For a value returned to the guest, the Store owns the principal operation and
both device sessions until Wasmtime returns from the same host import that
selected it. The production frame verifier checks that binding requires an
open frame, nested returns preserve the outer permit, and only the owning
return transfers it out. This refinement relies on the pinned Wasmtime
component trampoline surrounding canonical lowering in that frame and on
Wasmtime's isolation of each Store and its result memory. In a component
regression, a guest allocator grows memory twice before the guest reads the
reply. The lifetime remains held at both growths, including on the metered
path. In Wasmtime 48.0.10, Cranelift's `translate_memory_grow` enters the
Result-returning `memory_grow` host libcall. Its trampoline emits the nested
`ReturningFromHost` after the memory limiter runs in both metering modes.
The test checks that cancellation or retirement in the first limiter traps
at that nested return before the guest allocator can attempt a second growth.
The allocator failure case traps after both growths. Each path releases the
outstanding authority. The tests
exercise the normal Store hooks with a test component import calling production
settlement. The checked frame rules do not verify Wasmtime or the canonical
ABI implementation.

If retirement interrupts a metered epoch wait inside lowering, the wait wakes
the owner of that Store and stays pending. The owner discards the Wasmtime call
future before it can resume guest execution, then clears the held frame even
if Wasmtime skipped its return hook. The aborted Store stays poisoned. A pooled
Store can be reused only after a successful invocation with a root frame and
no interrupt. A run-loop worker drops its Store when its call ends. The
epoch regression parks a guest allocator in a metered wait, retires its exact
responder registration, and verifies that the call ends before the allocator
can return the reply.

Bytes already written to guest memory were released during the admitted
operation. Retirement acknowledgement drains the exact device sessions.
Wasmtime execution, epoch and scheduling behavior, and Rust destruction of
interrupted Stores are inside the trusted refinement boundary.

When the configured native private responder does not handle a hosted
principal, the fallback waiter captures the immutable invocation or runtime
owner before emitting its prompt. The checked selector requires the request
ID in the payload, the expected alias and the exact captured owner UID. Only
the gateway response endpoint or the authenticated native socket producer can
supply a hosted reply. The runtime classifies them by the combination of the
host's producer metadata, the nil host sender, and authenticated origin, with
a device stamp also required for native input. The prompt SSE streams check the
host sender, elicit topic, principal and exact owner UID before formatting the
prompt. The hosted HTTP reply endpoint refuses a bearer without a signed
owner UID. Standalone prompt and reply paths retain their no-directory mode.
The prompt carries the schema on the event bus. Hosted answers instead move
directly from the authenticated gateway or signed socket to a one-shot waiter
registered under the host's blocking-operation budget. The gateway holds its
current bearer admission across the send. Native delivery holds the signed
connection's exact device session across the send. The registry checks the
request, producer, owner UID, alias and answer shape before consuming the slot.
A mismatch leaves the slot pending. Cancellation removes only the registration
owned by that waiter. Hosted ordinary and reserved publication both reject
elicitation answers, so event subscribers and synchronous observers never
receive the answer through those paths. The regressions cover affirmative
gateway and native handoff, wrong owners and producers, cancellation, duplicate
answers and lack of ordinary publication. Standalone delivery retains its bus
reply lane.

The checked address predicate is called under the waiter map lock before
consumption. The delivered object carries the exact request and owner-bound
credential separately from its IPC envelope. The gateway retains its
original bearer context and re-enters the live gateway and kernel authority
scopes at settlement. Native input retains the signed socket's original
registered session, which participates in revocation drainage even after
the socket has closed. A credential cannot be substituted for another
request, UID, principal, or device stamp. The checked one-shot callback
takes the effect even if a host scope calls back more than once.

For secret settlement, the worker checks the owner, cancellation token,
caller and responder sessions, and credential immediately before admitting
the exact key write. It retains the available principal operation and
device lifetimes into the write. For a disclosed value, the owning Wasmtime
frame retains the permit and checks it at host and reallocator returns.
Metered waits also observe signed gateway expiry and native session
retirement. Tests deny a secret write after the original credential changes,
deny a guest result at frame exit after credential loss, and verify that a
retained native session participates in the registration drain.

Runtime lock exclusion, the live directory and gateway authority scopes,
the one-shot channel, and canonical ABI lowering remain trusted. Directory
and bearer checks are admission observations. Bearer or directory change
after a previously admitted storage operation does not abort that operation.
Principal-wide exclusion through lifecycle hooks without a runtime operation
guard, comprehensive coverage of issued bearer generations, and verification
of the full hosted privileged-effect inventory remain open.

## Native record and read-resource correspondence

The selected overwrite uses the native overwrite emitter and shared canonical
chunk, descriptor, catalog and metadata constructors. The same record encoder
publishes physical arena locations consumed by cold recovery. The successful
read derives identity/content equality from these staged records and retained
owning edges, rather than a recovered-output equality premise.

Prepared non-leaf decoding overwrites owned reference slots through the actual
decoder. Unprepared callers retain fallible allocation. The span reader likewise
reuses populated byte buffers and retains fallible growth. Closure preload threads
these owned resources between waves; the named read consumes the remaining
resources. Stale generation admission preserves the supplied resources.

The complete selected invocation and its boundaries are described above.
The witness's selected chunk boundary and default profile remain explicit;
general streaming partition/profile provenance, arbitrary catalog descent,
host failure behavior and other privileged-effect paths are not established
by this one witness. No cryptographic hardness property is claimed.

## Remembered local egress consent

A local egress consent reply must carry the expected principal bytes and full
128-bit request owner. The checked matcher rejects missing or different
stamps. The host captures the current profile before asking for consent.
A changed or missing profile cancels the decision. With a profile cache,
durable approval compares the captured profile again under the cache write
lock and loads the enabled profile before saving. Removing a non-default
profile prevents its recreation through consent. A durable approval has no
duplicate process-lifetime allowance. `hop::admit` pairs the consent decision
with one exact method and URL before the HTTP audit wait. A withdrawn grant
does not cancel that already admitted hop; a redirect starts a new admission.
Direct filesystem edits, alias ownership across profile replacement, and the
refinement from this admission through the reqwest builder, DNS resolution and
socket connection still require separate treatment.

## Outbound TCP destination selection

After host policy and capability checks, the TCP connector resolves the requested host and port once. Its checked selector rejects an empty answer list and rejects the whole list if any address fails the address policy or carries a different port. On success the dial callback receives the original slice in resolver order, including every candidate Tokio may try. The native adapter supplies the IP classifier and the observed socket port. This theorem covers the selection decision. DNS answer authenticity, the configured IP policy, Tokio and the OS connection, and ownership of the resulting stream across calls remain outside it.

### Inbound TCP listener targets and reservations

After the capability check on the requested spelling and port, the native adapter parses a numeric address. It translates the case-insensitive literal `localhost` directly to IPv4 loopback. The checked selector admits exactly IPv4 addresses in 127/8 and IPv6 ::1 and retains the requested port. Both the private bind and the shared worker bind pass a numeric socket address to Tokio. The shared registry uses its canonical IP spelling and port. Before publishing a listener handle, the selector checks the IP reported by the OS and the assigned port. A fixed port must match exactly. A request for port zero may publish any nonzero assigned port. The proof consumer composes admission, the OS operand and the reported-endpoint check. It characterizes the IPv4 range directly and returns the actual observed IP and assigned port on success. A native regression supplies a cached loopback listener at a different port and checks refusal, an empty guest table and restoration of the existing holder count. IP parsing and conversion, the OS bind, registry locking, table insertion and cleanup on publication failure remain native obligations.

The atomic update used by the two TCP listener bind paths, direct stream reservation and listener-readiness reservation calls the same checked increment. For any observed occupancy it proposes exactly one additional unit below capacity and refuses at or above capacity. A consumer checks two successive reservations including the last free slot. Under the pending-slot mutex, blocking and polling accept use the same checked admission function. It consumes the exact reserved connection, including at capacity. With an empty slot it permits fresh accept only below the observed limit. A consumer checks two successive admissions and rules out reuse of the reserved socket. The registration function claims a reserved socket or obtains a fresh quota unit before passing the exact socket to the table adapter. If insertion succeeds, it returns that handle. An insertion error triggers one release and propagates the table error. A quota refusal makes no insertion. A consumer composes the locked admission decision at capacity with registration and checks the exact call sequence. The native table and counter operations implement the proof callbacks. Atomic scheduling, Wasmtime table semantics, and balancing counters during cancellation or restart remain open.

### Runtime scope at initial load and live replacement

Both paths pass the manifest's uplink capability, presence of provided uplinks and MCP server declarations, and the operator's capsule allowlist observation to the same classifier. An unapproved uplink provider is refused. System residency requires operator approval and an uplink capability or provider. The hosted classifier refuses a system-resident manifest with any MCP server declaration. Otherwise the runtime is principal-scoped. On new instance allocation, the owner selector uses the caller and expected UID at the directory lookup. A lookup error refuses allocation and a successful principal lookup carries its exact UID. Only the system branch can return an absent owner. Registry allocation constructs the actual runtime key and ID in verified code. Production specializes those records with CapsuleId, WasmHash and RuntimeScope. The proof consumer reads the result through the same public capsule, artifact, scope and generation accessors used by registry clients. Initial load and replacement both convert the admitted optional UID through the verified RuntimeScope constructor. A composed theorem uses that enum and represents the opaque capsule ID, artifact and UID with model values. It checks those values through the issued key, exact generation advance on success and no advance on classification refusal, lookup error or exhaustion. A second theorem allows arbitrary keys, including identical keys, and proves that two successive successful allocations receive strictly increasing generations. That result assumes callers serialize updates to the same live counter. A fresh registry starts its counter at one. Cross-restart authority requires independent evidence that a handle from a former registry cannot be presented as a current one. The proof assumes the manifest extraction, allowlist snapshot and directory callback. Before reserving a live replacement, the kernel checks the installed owner scope against the running scope. The composed proof shows that a scope mismatch, including a different principal UID, consumes no generation. On success the reserved identity carries the running scope, package and candidate artifact. A further consumer takes the observed view and installed instance maps, captures the handle and identity, and feeds that identity’s scope into reservation. It checks the resulting package, candidate artifact, running scope and generation, as well as an unchanged counter on refusal. This composition assumes faithful scope equality, the supplied directory observation and the native orchestration of these calls across asynchronous preparation. Attachment to an existing instance and subsequent socket access have independent obligations.

The guarded stale-generation check reads the selected principal's package slot through the production nested hash map and compares the complete runtime identity with the captured one. A missing principal or package refuses the check. The registry’s package lookup resolves that same slot before cloning the installed capsule handle, returning no handle if its instance is absent. The consumer uses the production RuntimeId and RuntimeScope representations with modeled package, artifact and UID values, and allows an unsized capsule payload. It assumes the stated equality and hash laws and well-formed indexes. Before restart preparation the kernel captures the installed handle and its full identity in one checked lookup under the registry read lock. A missing view or instance fails before source-directory access. A different expected identity returns Superseded. A successful capture supplies both the capsule queried for its source directory and the generation checked again at publication. The identity clone must preserve its value. This is a point-in-time lookup; continuity through an asynchronous call is a separate obligation.

The instance swap operates on the production hash map under the registry write lock. The swap returns the capsule removed under the expected key. Under the same write guard, the replacement receipt resolves the installed handle using the complete reserved key. The kernel retires and cancels the previous capsule, then resumes and publishes the capsule resolved by the receipt. It obtains neither handle by resolving an alias again. The map proof assumes a well-formed map and a key whose equality and hashing follow the Verus key model. With distinct generations and a fresh reserved key, retrying the removed generation leaves every map entry unchanged. Each visited view slot is changed from the expected identity to the reserved identity exactly when it still equals the expected identity. The resume-list traversal checks every principal in the production nested map and includes each principal exactly once if and only if its view contains the installed runtime identity. Source UUID registration uses the same checked inner membership test. The proof assumes well-formed inner and outer maps, the key laws for their native keys, concrete runtime equality and faithful cloning of principal IDs. The full view and source-index transitions are specified below. Freshness of the reserved key at each caller and the behavior of the dynamically dispatched capsule methods remain obligations. Native principal and shared-system regressions compare handle allocation identity with the affected views.

### Registry publication and withdrawal

The production uplink index looks up a descriptor by its complete uplink ID. Withdrawing a capsule’s registrations removes every entry owned by that package and preserves the full descriptors of every other owner. A consumer withdraws one package, looks up its retired ID and a peer ID, and observes only the peer’s original descriptor. For system-owner departure, the composed check starts before detachment. Package registrations survive precisely when another slot for that package names a different generation. With no such slot, the index loses exactly the retired package’s descriptors. This checks package-level registration within one registry write. Previously captured descriptors, the source of replacement IDs, and in-flight uplink messages have separate obligations.

Reserved replacement checks that the generation is newer than its predecessor
and has no installed instance. The system path also checks that the reserved
identity and installed predecessor both have system scope and name the
candidate's package. The checked uplink preflight rejects duplicate IDs and
IDs owned by another package. The publication proof uses the same descriptor
batch and index state, as held by the native registry write guard. On refusal
the index is unchanged. On success it contains exactly the approved descriptors
for the replacing package and every other package's original rows. The
production lookup returns the exact new or retained descriptor by ID and misses
on a withdrawn or unknown ID. The native adapter supplies the candidate's
descriptors, preserves the preflight result through the instance swap, and
holds the write guard until publication finishes.

Fresh publication writes the installed handle and owner alias, principal/package view, scoped UUID route, reverse UUID and public package name in a single checked transition under the registry write lock. Its consumer calls the production package and UUID lookup functions and obtains the same installed handle through both, even in the presence of legacy aliases. A second consumer starts with a new principal row, unused generation and unused scoped source and public name. It publishes a principal runtime, dispatches by source, detaches the package, retires the instance and revokes its source routes. Principal-scoped departure removes the instance and leaves other principals’ package slots untouched. The captured and dispatched handles agree, only the registering principal is reported, and all five maps return to their exact prior contents. The native regression also seeds a legacy artifact alias under the new UUID. That alias lives in a separate map from the initially absent public package name. For two initially absent principals with distinct admitted UIDs and the same package, bytes and UUID, another consumer issues two generations and publishes them in reverse order. If all installed generations precede the counter, both scoped routes resolve to their respective handles. Publication writes the common UUID’s public package name even if that key already existed. Entries outside the specified insertions survive. Exhaustion while issuing the pair advances the counter only through available reservations and leaves every map unchanged. This establishes the specified serialized interleaving within one registry lifetime. The transition specifies insertion at the supplied keys. Reservation freshness, preflight and UUID derivation remain caller obligations.

Fresh runtime registration and attachment of a shared system runtime write the package slot using the selected generation’s own package ID. The checked update preserves all other principals and all other package slots in that row. Starting from views indexed by their generations’ package IDs, either write preserves that property, so the newly published generation cannot occur under another package in the principal’s row. Shared lookup selects an installed generation with exactly the requested package, artifact and system scope. It returns no generation precisely when none qualify. Multiple qualifying generations permit any match. The shared attachment updates the principal view and its scoped UUID route in one checked function. It obtains the UUID from the selected runtime’s reverse entry, preserves every other scoped route and leaves the route table intact if the reverse entry is absent. When the UUID exists, the composed consumer resolves it through the production source lookup and obtains the exact installed handle, including when legacy aliases are present. Caller validation and replacement retargeting are separate transitions.

During replacement, checked code scans principal views for the retired identity, captures only matching principals and package keys, and retargets their slots under the registry write lock. Every principal row and package key survives. Each original slot pointing to the retired generation now points to the replacement, and every other slot retains its identity. The scan uses temporary storage proportional to the affected principals and the matching packages in the current row. It removes scoped source routes to the retired identity, then enumerates the post-retarget views. It writes the replacement source route for each principal whose view contains that exact generation. Every other route retains its prior membership and value. Starting from the pre-replacement package slot, the composed check returns the retired and replacement handles, establishes the exact installed instance map and resolves the viewer to the new handle. A non-viewer loses a route only if it referred to the retired generation. A separate composition checks the reverse generation-to-source map and the public package-name map across replacement. Withdrawal removes the retired generation. Its old public name is removed only if no other generation retains that source. Publication records the new generation’s source and package, including when the replacement reuses the old UUID. The native wrapper now calls one checked replacement transition over six maps under its exclusive registry borrow. A stale expected generation returns the original owned candidate and preserves all six maps. The transition converts the candidate to a shared handle only after removing the expected instance. On success the installed handle is the result of that conversion. The native conversion from a boxed capsule to an Arc is outside Verus. Success returns the precise retired handle, installs the candidate and its owner alias, updates package views and scoped routes, replaces the reverse source and public name, and prunes aliases for the old artifact only if no installed generation still uses it. The dispatch consumer calls this production transition and resolves a pre-existing viewer to the installed replacement. The native wrapper supplies the expected and reserved identities, candidate, owner alias, and derived source UUID. For a principal replacement, the checked preflight binds the reserved package and scope to the admitted UID, refuses a candidate declaring uplinks, and checks the expected scope and current principal/package slot. The composed consumer runs this preflight before the six-map transition. A refusal or missing expected instance preserves all six maps. An admitted replacement resolves under the same principal and carries that principal’s owner alias.

The native directory reads the supplied alias in its forward map and the captured UID in its reverse map through a checked pair lookup while holding one read guard. A separate consumer over canonical byte keys composes these observations with the production binding comparison. An intact pair forwards the original candidate to its callback. Any missing or inconsistent side returns the original candidate. The concrete key-to-byte projections, acquisition and duration of the native guard, construction of the prepared candidate, and manifest provenance remain caller obligations. Cross-process persistence, previous-engine quiescence and delivery to an already captured handle remain separate obligations.

When the kernel unloads one view, the registry first detaches the authenticated principal and capsule slot under its write lock. The checked detachment returns the full runtime identity from that slot and the installed handle indexed by that identity. A missing slot preserves all views. Removing the last package prunes the owner row. Other packages and foreign owners retain their mappings at this step. A dangling slot has no installed handle and the native registry treats it as an invariant violation. Subsequent owner-departure processing can deliberately remove dependent views. The registry then uses checked code to decide whether to retain the runtime. A principal-scoped runtime is removed. Departure of a system runtime’s owner selects removal of that runtime and its dependent views. Other callers retain a system runtime exactly when at least one remaining view refers to its full runtime identity. The composed two-principal theorem allows the peer’s package slot to point to another generation. It binds the returned handle and teardown decision to the installed entry. On departure of the owner of a system-resident runtime, the checked transition sweeps every dependent view. It removes all package slots that point to the retired generation, preserves every other slot and value, and prunes empty principal rows. It appends each principal whose view actually lost a slot once to the existing report. An already-empty row generates no notification. The composed theorem allows the owner to hold other packages and starts before detachment. Provided the retiring identity occurs in only its own package slot in the owner’s row, the complete report contains the owner first and each affected peer exactly once. Every other owner slot retains its generation. The same checked function now reads the owner alias from the selected instance, reads the scope from the full runtime identity and updates the instance table. Teardown removes exactly that identity. Retention preserves the entire table, including the installed handle. Under the same write lock, teardown removes every scoped source UUID route whose value equals the full retired identity and preserves all other routes. For a retained runtime the reverse source map supplies the UUID. The transition removes only the pair of that UUID and the departing principal, or preserves the routing table if the reverse lookup is absent. The composed theorems use the teardown decision from the actual installed instance. Teardown removes the reverse lookup for exactly that runtime. Its public UUID-to-package mapping disappears only when no surviving reverse entry uses that UUID. A retained runtime keeps both indices intact. The legacy UUID map associates aliases with an artifact shared across generations. After removal the checked registry scans installed identities for that artifact. If any survive, every alias is preserved. Otherwise it removes all aliases of that artifact and preserves all other mappings. Population and consistency of the source maps, uplink cleanup, delivery of notifications, queue cancellation and the wait for quiescence remain separate obligations.

### Stable source UUIDs and registry reconstruction

The wire source UUID is derived from capsule name and artifact hash and can recur after daemon restart. Scoped lookup first reads the exact (UUID, principal) entry from the current registry and resolves its full runtime identity in the current instance map. A stale scoped entry refuses a handle even when a legacy alias also exists. Only a missing scoped entry permits lookup by legacy artifact. The checked iterator examines the selected principal’s view and accepts exactly one slot with that artifact and a live instance. Zero or multiple matching slots refuse. The proof assumes the documented Rust key laws, well-formed indexes and their supplied contents. The native reconstruction test starts each registry at generation one. A different owner UID rejects the old runtime identity. Reusing the same owner, package and artifact can reissue the entire identity. In that case restart selection accepts the captured identity and returns the newly installed handle. Runtime identity comparison alone cannot fence work across daemon lifetimes. Authenticating the principal at ingress, establishing the contents of rebuilt indexes, and fencing work already admitted by a previous daemon remain separate obligations.

### Durable workspace promotion and rollback

A workspace finish first samples the alias’s current principal UID and the principal’s storage owner. Under the binding-map mutex, the checked lookup selects the record at that UID only when it equals the full requested kernel lease. The selected lease carries the acting UID, storage owner and durable branch identifier. The service reads the durable attachment for that owner and branch. Its checked dispatcher admits only a live attachment with the selected principal UID and the exact configured content-name bytes. An admitted promotion or rollback makes one call with the selected owner and branch and propagates the corresponding storage result. A lease or attachment mismatch produces no storage call. The native fleet regression uses two different branches under the same storage owner, submits each operation against a mismatched lease, then checks a valid rollback and a durable promotion receipt.

The proof assumes the native equality and hashing of the typed IDs and lease, the directory and ownership samples, the decoding of durable binding metadata, and the native storage callbacks. Lookup, attachment read, branch mutation and cache removal are separate steps. Their concurrent ordering with ownership transfer, retirement or a fresh bind, durable commit recovery and the portal filesystem path remain open obligations.

In the storage backend, promotion and rollback both rewrite the concrete references in the candidate owner root. The checked byte decoder accepts the historic bare and prefixed branch identifiers, upper- or lowercase hexadecimal, and the corresponding promotion-receipt spellings. Both transitions remove exactly the records matched by the checked label predicate, preserving the full contents and order of records outside that predicate. Whether the predicate agrees with ownership in the application schema is a separate refinement obligation. Promotion appends one owning reference to the supplied receipt object with the canonical lowercase label. A composed theorem checks that receipt lookup recovers its exact workspace ID, live-branch lookup rejects the receipt, and subsequently dropping the same ID yields only the original survivors. These statements cover preparation of the candidate root. The retry control flow and its calls are covered below. Receipt hashing, catalog merging, and durable root selection after restart remain separate obligations.

During durable group commit, the checked staging function installs the accepted replacement under its prepared owner and preserves all other pending entries. The next preparation looks up its owner in that pending map first and falls back to the published root for that same owner. The composed admission theorem uses full commit identity and generation and checks stale rejection, exhaustion, and the successor generation. The group writer now invokes the checked admission function on its native root maps and expected RootState. The verifier follows RootGeneration and ObjectId into the comparison and checks that conflict is equivalent to inequality of the complete native roots. Its premises include native key ordering and cloning and the engine holding its writer lock across the batch. Two workspace regressions interpose a competing commit before the first CAS on the durable engine. They close and reopen the store after the retry. Promotion recovers the winning branch write and its completion receipt. Rollback preserves a peer created during its first attempt.

The content transaction encoder constructs a checked candidate from the owner, header root, preserved commit references and candidate state object. Before sorting, its references retain every preserved entry and append a parent lineage link exactly when the header names a previous root. The final link owns the supplied state object. On successful encoding the transaction constructor receives the original owner and full expected root together with the returned commit identity and record batch. An encoding failure propagates its error. The proof assumes the native encoder sorts and hashes the supplied records faithfully and the native constructor stores its arguments.

Promotion and rollback share a checked retry loop. Each mutation attempt uses the same owner and branch and the exact header returned by the immediately preceding read. Only a root conflict requests a new read. A failed read stops before another mutation, and the loop returns the terminal read or attempt result. Verus checks the order for arbitrarily many conflicts. Termination under sustained contention is outside this guarantee. The native adapter calls the store header reader and classifies the engine result.

The durable header reader uses a checked lookup in the published owner-root map under the native usable-engine lock. On a cache hit the checked selector requires the sampled owner, the commit key and the complete cached root (generation and commit). An absent root, absent entry, or mismatched root uses the decoder for the sampled owner and root and propagates its result. The composed theorem assumes the cache supplies the observed entry for that lookup and the native adapter reports the root field of the returned header. A durable regression republishes an identical commit at a later generation, retains the prior header, and verifies one new decode followed by reuse of the refreshed header.

Header decoding and live-catalog handoff use the same checked commit-to-state traversal. The first load uses the sampled owner's commit ID. Before the second load, the traversal checks the commit kind, format version, empty payload, zero logical bytes and metadata class. It searches the commit's references for the state label and requires an owning edge. The second load uses the same owner and the selected edge's object ID, and must return a structural principal-state record of the same format version. A loader error can originate only at the selected commit or at the owning state target. The error and success theorems identify the exact reference returned by binary search. For a record with strictly increasing adjacent labels, including labels of different lengths, a matching reference is returned at its unique index. The loader contract ties each result to its owner argument and object ID. The durable engine uses that owner for cache selection and resolves object IDs through shared WAL and arena indexes. The proof assumes the loader returns the record for the requested ID. Native object identity and durable acknowledgement still require end-to-end refinement.

For an arbitrary sequence of state references, the production header decoder checks each owning edge before dispatch. It passes the selected owner, target and sampled root to the catalog reader for a content reference and to the corresponding quota reader for a KV or workspace reference. On success, the header carries the last catalog returned, the exact sum of returned charges and the original non-content references in order. A non-owning edge, reader error or overflowing sum stops the fold at the failing reference. The proof covers dispatch and accounting. For the path-copy catalog, the production leaf charge equals the logical file size plus the byte length of its name. Joining child summaries adds their logical sizes, charges and entry counts separately. Both operations succeed exactly when their totals fit in 64 bits. The catalog leaf validator now loads the file ID named by the leaf and parses the record returned for that ID. On success, bytes 24 through 31 of its 40-byte descriptor encode the declared logical length in little-endian order. The shared file decoder requires a metadata file of the expected version with zero object-level accounting. An empty file has no content edge. A nonempty file returns the exact target of its single owning content edge, subject to the decoded chunk count and profile threshold. The writer and reader round-trip all six persisted fields. For a nonempty requested range in a decoded chunk tree, the production reader selects intersecting children in order, retaining their IDs, original indices, chunk counts, lengths and absolute file offsets. Overflow refuses the plan before the batch load. A chunk can supply bytes only when its kind, version, accounting class, references, payload length, expected count and depth agree. The output routine appends the selected payload slice to the existing buffer, or adds its length in counting mode. Refusal preserves the previous output. For a range crossing two adjacent leaf chunks, the composed theorem yields the left suffix followed by the right prefix under the assumption that the loader supplies the record for each selected ID. The reader requests the exact sequence of child IDs from the plan and pairs returned records with their original visits. It propagates source errors, rejects a wrong batch length, and identifies the first missing child. On the durable path each initial cache lookup uses the selected owner and object ID. The batch records every miss at its original index. Publishing a fetched object supplies that same owner, ID and record to the cache and fills exactly the missing positions for that ID, including duplicates. This proves the request-to-slot mapping. The object identity of records supplied by the cache, pending WAL and arena, generation revalidation under the locks, traversal of arbitrary tree depth, catalog and KV validation, and crash recovery remain obligations.

### Ephemeral process retirement

Registration ignores PID zero and associates a nonzero PID with its supplied principal and optional call identifier. Unregistration removes only that PID. For principal retirement the checked map traversal takes a snapshot under the process tracker mutex. On Unix the dispatcher calls the native group-kill adapter once per distinct PID in that snapshot whose recorded creator matches the retiring principal. An absent call identifier and duplicate identifiers across principals do not affect this choice. The composed proof covers an existing map, a registration that can replace an older record at the same PID, selection, callback dispatch and unregistration. It assumes the native principal encoding and excludes zero in the initial map, an invariant preserved by the checked registration and removal paths.

The snapshot is unlocked before the OS call. Connecting a selected PID to the same live OS process at signal delivery remains an obligation. Cooperative cancellation by call ID, delayed escalation, and non-Unix delivery are outside this theorem.

### Persistent child process selection and signalling

The production persistent-spawn adapter invokes a checked admission sequence before storage preparation. A successful trace checks the principal policy for the requested command, checks host-process authority for the same capsule and command, requires the exact persistence capability and an authenticated caller, rejects zero idle timeout, samples cancellation, and calls the write-ahead admission callback for that command. Only then does the trace permit one storage-preparation callback with that caller and command. Policy, caller, timeout, cancellation, and audit refusals reach no preparation callback. A preparation failure propagates its error. On success the caller and projection returned to the guest host adapter are the ones in the trace.

The native adapter reads caller context and live policy, selects the admitted storage UID, and calls the projection broker when pathless storage requires it. An absent audit sink can accept the admission callback without a durable write. The theorem covers these callback arguments and outcomes. It does not establish generation continuity through later waits, an atomic OS-spawn quota reservation, or recovery of a child after daemon failure.

Before returning a token, the registry tests its keyed digest under the registry mutex. The checked publication loop uses only a vacant slot. On success the only map change is the new entry at that token’s digest. If all nine digests collide, the map is unchanged and the pending monitor is returned for cancellation. The proof composes publication with lookup by another caller, allowing collisions among the candidate digests and foreign entries already in the map. Its assumptions include the token generator, digest function and native constructor that records the child and its owner. The native regression checks both exhaustion and a fresh final attempt.

Release checks the token, creator, capsule and observed liveness while holding the registry mutex. Verus checks that an absent, foreign or observed-live entry leaves the entire map unchanged. A successful removal returns the exact selected entry for reaping and preserves every other slot. The proof assumes the native liveness observation is accurate. Establishing that the OS child has actually exited requires a separate argument about the monitor and its synchronization. Actual OS cleanup after removal remains a separate obligation.

Each loaded Wasm engine creates one persistent-process registry in `WasmEngine::load` and shares it with that engine’s pooled stores. Principal retirement scans that registry under its mutex. The checked traversal selects every entry whose recorded creator matches the retiring principal, regardless of the capsule label on the entry. Extending that result to the daemon requires showing that retirement reaches every registry that can own a child of that principal, including registries in runtimes being replaced. Removing them preserves every foreign entry and produces one cleanup entry per distinct selected key, with the original value from that key. The registry releases its mutex before reaping those entries. A composed theorem starts before publication and follows the minted digest into the subsequent drain. Retiring the creator hands that exact child to cleanup. Retiring a different principal preserves the published entry. The proof covers the map at the instant of the drain. It assumes the native principal encoding and leaves later publication, OS termination and restart recovery as separate obligations.

After unlocking the registry, principal retirement invokes the cleanup callback on each returned entry exactly once, in batch order. When the capsule cancellation listener observes cancellation and calls registry shutdown, the registry swaps the entire map out under its mutex, then consumes it outside the lock. Scheduling the listener and ordering shutdown with later spawn attempts are separate obligations. The checked dispatcher accounts for every original token-entry pair, even when two entries have equal modeled values. The process reaper passes the detached entry’s sampled liveness, numeric PID and monitor handle into checked disposal. A live observation requests a kill for that PID before requesting abort of that monitor. An exited observation requests only the monitor abort. This counts requests even when the kill fails. Liveness sampling and extracting those two fields from the entry are native. A regression separately observes that shutdown removes two principals’ tokens and finishes both monitor tasks. OS signal delivery, monitor-to-child identity, and abrupt daemon death remain outside these guarantees.

During Wasm unload the process service and Store-owning workers are joined before finalization. The process sweep borrows the retained registry. The native drain then closes monitor registration under the registry mutex, sweeps any entries still present, and waits for the monitor tracker to empty. It includes monitors whose entries were removed earlier by principal or idle retirement. The engine keeps that registry until the await returns so a cancelled unload can repeat the drain. The native regression cancels an unload during a held child cleanup, confirms the same registry remains reachable, and completes a retry only after releasing that cleanup. The proof independently checks the join gate and preservation of the registry across consecutive finalization attempts. The tracker making progress and OS termination semantics remain native assumptions. Both unload and quiescence construct the waits from the exact retained ephemeral tracker and persistent registry. Cancellation during either wait leaves their slots available for a retry.

Persistent launch reserves tracker membership under the registry mutex before
native spawn. The checked reservation gate keeps that guard while it observes
the tracker and obtains a token from the same tracker only on an open
observation. Shutdown seals it under the same native mutex. The checked spawn
gate requires that reservation and fresh launch authority, dispatches the
prepared command, and returns the same reservation with the exact child.
The checked success handoff gives that reservation to the monitor with its
child, cleanup, and cancellation token before registry publication. The
monitor retains the original reservation while running and during cleanup.
After confirmed exit, or after an unobserved row is retired, the monitor uses
the same completion as rejected-launch retirement. It awaits closure of the
selected mount, disposes of that launch's injection guard, then releases the
original reservation. The checked finalizer binds the returned reservation
and injection disposal to the inputs.
The PID, pipe, and prelude checks use one checked pre-publication handoff.
Success returns the same reservation, child, and cleanup with the prepared
fields. A refusal passes that same custody to the retirement task and
returns the original error. The task passes
the reservation into retirement and awaits its return. Retirement waits for
confirmed exit or the platform custody-loss result and awaits mount closure.
The checked finalizer disposes of the injection guard and returns the exact
reservation. The task then releases it. The checked cleanup gate releases the original mount and injection custody
on a confirmed exit or classified custody loss. Other native errors return
that same custody and the exact error to the retry loop. The regression seals
the registry before publication and observes that shutdown waits through
child exit and cleanup. Tokio task and tracker lifetime, native wait semantics,
and progress when exit cannot be observed remain boundary assumptions.

A token lookup hashes the presented token under the registry key and checks the entry at that digest under the registry lock. The checked selector returns that exact entry only when both the creator principal and capsule spelling match. Status reads and handle resolution use this selector. Batched status omits missing and foreign entries. Release preserves its existing distinction between an absent token (idempotent success) and a foreign entry (refusal). List filters by the same owner comparison. Token generation, keyed hashing and extraction of the two native owner fields remain trusted inputs to this selection proof.

On Unix the signal adapter rejects zero and out-of-range PIDs. It submits the selected positive PID and signal to the process-group callback first. A failed group call permits a direct-process call with the same PID and signal. Native tests check callback order and operands. The composed consumer uses a modeled entry carrying its PID. The native mutex, phase observation, signal mapping, PID reuse, OS delivery and continuing owner rights during waits remain outside this proof. A numeric PID alone cannot establish child identity across exit and reuse. Linux's bubblewrap launcher requests parent-death cleanup. The opted-in macOS persistent child can survive a hard daemon crash inside its Seatbelt sandbox. Reconstructing the in-memory registry does not demonstrate that the old child lost its OS authority.

### Lifetime of a live TCP handle

Outbound connect and accepted connections install a `NetStream::Tcp` entry containing the socket and its timeout settings. That entry carries no creation-time principal UID or device generation. The resource table belongs to one Wasmtime Store. For a completed free checkout, the pool's checked return policy retires an instance if its table contains any resource. A successful persistent host-process checkout preserves the table. Run-loop Stores also live across events. On interceptor admission, a principal-scoped runtime requires the caller's observed UID to equal its reserved UID. A system-resident runtime has no reserved principal UID. Table locality alone therefore cannot establish which caller or device may reuse a live socket in every hosted configuration. Persistent checkouts, run-loop dispatch and listener readiness still need a proof connecting socket creation and later use to the authorized caller and generation.

## Native MCP network authority

See the [native MCP contract](hosted-native-mcp-contract.md) for native launch, containment, cleanup, and broker operations.

## Evidence and trust

The current verifier entry point imports production modules directly alongside an abstract model of grant and principal authority. Their contracts cover fuel arithmetic, per-principal operation tracking, static pattern matching and containment, token status transitions, the startup marker fold, guest owner selection, KV address encoding, overlay lookup and update, filesystem gate paths, native transport and device identity decisions, and native mount callback admission. The model's theorems state what every trace of the grant, tracker and fuel transitions preserves, conditional on the stated storage, settlement and lifecycle obligations: an acknowledged revocation keeps the grant revoked across recovery and an acknowledged consumption keeps it used, a revocation keeps the grant revoked until the next recovery whether or not its write completed, retirement keeps the principal closed until a resume, and committed fuel exceeds the budget only by the fuel charged beyond a promise. Its `apply_*` and `fuel_*` functions show that the production transitions compute the model's steps. The verifier also checks durable root encoding and parsing, logical WAL record position and body, physical envelope bounds and bytewise interior search, WAL measurement and digest framing, commit-marker confirmation, ordered replay descriptors, group identity through the publication frontier, and WAL sync accounting. The hosted guest KV regressions exercise abrupt exit and reopening with journal and WAL writes. The WAL case checks that the on-disk volume still contains a nonempty WAL before opening with new WAL writes disabled. Complete mediation of hosted effects and concurrent runtime refinement remain open.

The hosted security argument must state its assumptions about the OS, hardware, Wasmtime, cryptography, persistent storage, compiler and verifier. Release evidence must identify the source, build configuration, binary digest and proof result. Evidence about an installed instance must also identify the running binary and security-relevant configuration through a measurement mechanism whose trust assumptions are disclosed.


### Physical and logical filesystem authorization paths

For native workspace, home and temporary mounts, the resolver canonicalizes the root and the deepest existing ancestor. It collects missing child names from leaf to ancestor. The production reconstruction appends them in the reverse order and calls platform prefix removal on that exact result and the canonical root. Success retains the physical gate path and its relative VFS address together. Eight guest VFS operations pass their policy gate, relative address and selected mount through the checked admission function. Successful admission returns the policy guard with that mount and address. The eight guest path adapters retain the guard in their resolved VFS address through the synchronous, non-cancellable host bridge. The child-process path helpers return a path and release their local guard. Verus checks the admission and path reconstruction routines. The surrounding Rust resolver, guard lifetime and host adapters are linked by source inspection and native tests. A component-sequence consumer proves that binding succeeds exactly when the gate allows the reconstructed path, the selected mount exists and the root is a prefix. Rejoining the root and address recovers the path recorded in the guard. The native tests also check the relative address for an existing in-root link and for absent children. The resolver takes each missing name from `Path::file_name`; its native append relies on that name being one component, because an absolute argument would replace the prefix in `PathBuf::push`. The platform path push and strip operations, filesystem observations under concurrent rename, correspondence of native roots to registered handles, and conversion of OS paths to VFS strings remain assumptions or open obligations. This theorem starts after the ancestor has been identified.

In HostVfs, seven directory operations retain the registered directory under the handle-table read lock, normalize the requested path and submit that owned pair to the blocking worker. File reads and writes use the same checked table lookup to retain their file entry. The composed directory proof selects among mount tables that may use identical handle numbers. A denied policy check or missing handle yields no worker address. Success supplies the directory from the selected table and the output of normalization for the admitted relative path. The native HostVfs wrapper is outside Verus. Both native tables use the checked installation and removal transitions. Installation updates only the supplied key, and close reports whether it removed a live entry. A second proof closes the key, checks that a second close fails, and rebinds it before dispatch and distinguishes the previously captured directory from the replacement. The native regression reads different bytes from those two real directories after rebinding. The handle hash/equality laws, faithful platform normalization, the retained reference's association with an OS descriptor, and the actual cap-std and Tokio operations remain assumptions. A WIT write regression retires the principal during write-ahead admission. It checks the active count and file bytes at admission and at completion, then checks that a later write is refused. Removal of a handle prevents fresh lookup during the vacancy. It does not retract work that already owns a reference.

Guest file admission retains the access variant alongside its policy guard. The composed proof follows that variant through mount selection, directory lookup and native option construction. A read requests read access alone. A guest write requests read, write, create and truncate on the selected directory and path. Probe and delete cannot open a file through this dispatch. The builder proof also covers direct callers that request write without truncation. A native regression uses manifest permissions to check denied writes and creation, permitted creation, and replacement with shorter content. Native policy evaluation, the cap-std option setters and the operating system's interpretation of the path and flags remain trusted. The proof ends at the open callback.

Native `HostVfs` initialization and asynchronous directory registration use the same checked physical-open operation. Its pending result carries the supplied public handle and the directory returned for that physical path. Publication under the directory-table lock replaces only that handle. A failed open returns the opener's error. Discarding a completed worker result before publication leaves the table untouched. A checked two-worker case covers distinct and equal handles, including a later publication replacing an earlier one. Host path resolution and the OS identity of the opened directory remain trusted at the ambient-open call.

The storage-backed VFS has a different publication point. After stat accepts a regular file or reports a vacant path, `storage_file::open_at` constructs the production descriptor. For a preserving open it reads the classified path at the reported length, or propagates the read error. A read of a missing file and a read-only truncate retain distinct refusal cases. A write that creates or truncates starts with an empty dirty buffer. The guest replacement proof composes write admission, open dispatch, descriptor creation, overwrite and close-time publication selection. For arbitrary replacement bytes, including zero bytes, success offers exactly those bytes at the backend path supplied to open. For any valid table size, a lookup and retirement on the same snapshot agree on presence and slot identity. A second proof follows two simultaneously registered file handles through a refused duplicate registration, write lookup, close of the other handle, retirement and repeat close. It uses the production handle table and descriptor transitions, representing distinct mutexes with two slots. The callback receives the first descriptor’s path and exact written bytes, and the other buffer stays empty. Coupling those slots to the real Tokio mutexes and ordering their operations under the table lock remains a refinement obligation. The backend path join, native locks, publication callback and crash durability require separate evidence.

The owner and workspace filesystem writers both use the checked replacement constructor. It requires a successful parent lookup, a target that is not a directory and a valid content key. The constructor carries the selected owner or owner/branch pair, key and full byte slice into the store callback. The actual UTF-8 key constructor preserves every character and rejects empty or NUL-containing names. A composed proof starts at directory/suffix joining, performs a buffered replacement and follows its close callback through key validation and catalog submission. Another consumer checks refusal and backend-error propagation. The runtime regression reads the same Unicode key from the selected branch, a sibling branch, the owner catalog and a second owner after a replacement. The proof assumes the parent and target observations describe the intended snapshot. The production adapters supply the owner and branch, and the store callbacks still owe refinement for content construction, concurrent root publication and crash recovery.

Workspace writes, streaming writes, name removal and batch rename now use the same checked retry loop as promotion and rollback. Every completed attempt consumes the header sampled for the selected owner and receives the original branch ID. Only a root conflict requests another sample. Rename repeats its source and destination checks on that new sample. The native adapter maps storage outcomes to retry decisions. The attempt body, including catalog insertion, selection of quota inputs, removal of old references and root encoding, still needs refinement. The production branch-edge constructor appends one owning reference to the supplied record ID. Its checked encoder and recovery parsers agree on the branch UID and distinguish this live edge from a promotion receipt. The proof preserves the entire list supplied to the append, so correctness of the caller’s earlier filtering remains a separate obligation. A durable-engine regression interleaves two writes to the same key in sibling branches and reads both values and the owner catalog after reopening.

Content-DAG construction, catalog node interning and principal transaction assembly now stage records through the same checked identity and insertion function. An identical declaration is idempotent. A different record under the same computed ID leaves the staged map unchanged and returns that ID as a collision. Owner and workspace transaction encoding also use the checked metadata constructor for both the principal state and its commit. Given the reference list after native sorting, it rejects noncanonical labels or stages the supplied kind, format version, references, empty payload and zero metadata charge. A consumer follows the staged state ID into the owning link of the pending commit while preserving the owner and expected root for CAS. The content builder, catalog interner, transaction encoder and KV staging callers are outside the verifier. Their calls into the checked primitives were confirmed by source inspection. The identity callback, preservation of the input references by the native sort, and durable publication of this candidate remain refinement boundaries.

The public root transaction constructor places its principal, expected root, proposed commit and declared immutable records into an unsealed declaration. Both engines use the same checked admission method. On unsealed input it checks every row before returning the original update, or reports the first mismatched declaration. The durable writer selects the next generation against the pending root for that owner, falling back to the published root for that owner. A consumer follows an unsealed transaction through both decisions. It proves the observed and expected roots on conflict, exhaustion at the maximum generation, and the exact replacement commit and next generation on success. Source inspection confirms that the native durable writer retains that selection while it validates the closure and prepares object frames. The sealed-declaration consumer invokes the production checkpoint handoff used by both engines. The adapter supplies the engine’s pointer-identity comparison. Only the issuer may receive the private checkpoint. Foreign admission verifies the supplied rows, and an identity mismatch preserves the checkpoint and reports the first offending row. The journal encoder and WAL handoff consume the retained owner, expected root and replacement together with the bytes produced for that transition. The in-memory and durable adapters supply the engine identity function and the comparison of process-local seal authorities. Map-to-vector collection before transaction construction, the native writer lock and the correspondence between successful preparation and durable acknowledgement still require refinement.

For a configured owner limit, the production catalog quota decision compares the new owner-wide total with both the limit and the previous total. An over-limit owner can retain or reduce existing usage. Replacing a branch subtracts its sampled charge from the other-components total before adding its new charge. Promotion removes the consumed branch charge and replaces the previous owner catalog with the merged catalog. A proof checks the resulting total, including every other component, and the exact refusal when a promotion would grow an over-limit owner. All three paths reject an unrepresentable total, and a branch charge larger than its containing total is an accounting error. A consumer composes catalog leaf and join accounting with this decision, including the UTF-8 name length in the charge for a newly inserted leaf. The runtime still supplies the policy lookup, header fields and catalog summaries. Their correspondence to the committed objects, and enforcement for every publication path, remain separate obligations.

The live catalog and recorded-visit proofs use the same typed node dispatch to select the leaf or branch decoder. The scheduled leaf proof and live decoder both admit a name only when the UTF-8 text encodes to the exact persisted bytes and the name passes the nonempty and NUL checks. Rust’s UTF-8 parser supplies the text to this checked admission function. The live catalog decoder and lookup proof share the leaf field reader, which checks the exact name byte extent, owning file reference and declared length against the stored record. A successful scheduled-leaf witness reads the exact pending node and its declared owning file. The live validator and proof share the function that binds the pending summary and successful file check to the leaf range. The visit then inserts that range under the scheduled node ID. The live catalog validator and the branch-exit proof share the checked transition that consumes the completed child rows and records the parent. The live validator and proof share the scheduler that checks the split advances, puts the left and right child visits in order, and carries those same children and split into the parent exit. The live validator and proof decode the branch with the same function, which binds the split, owning children and both declared summaries to the loaded branch record and refuses a branch with a visible-byte charge or overflowing child totals. The validator and proof use the same branch admission function. It returns the exact decoded children and split only when the pending parent’s declared summary equals the overflow-checked sum of the child summaries. A successful exit consumes the exact completed child rows, checks their summaries, and verifies that their extreme UTF-8 keys are ordered, take their prescribed routes and first differ at the recorded split between children. It then records the summed charges and outer bounds under that parent. The checked completion function accepts the selected root only when the pending stack is empty and its exact summary is the sole remaining result. The live catalog entry point uses a checked driver that seeds the traversal with the exact selected root and connects the resulting completed map to the checked root acceptance gate. The native adapter keeps its seen set and completed rows in the checked catalog state. Its state operations bind each added leaf to the scheduled object and each branch replacement to its two completed children. The native entry callback and the scheduled leaf and branch proofs use one checked operation to select the typed decoder and build the leaf or branch result. Its leaf contract binds file validation to the record’s owning file and logical length. A checked entry transition invokes that callback for the selected fresh node and applies its result to the exact leaf slot or schedules both decoded children and their matching exit. A failed check leaves the completed rows and pending stack unchanged at the entry boundary. The live catalog and the traversal proof use the same driver implementation. It applies each selected visit through one checked transition covering entry and exit and retains the same callback across accepted visits. The transition binds branch exit to the pending parent and both completed children. The traversal driver records an ordered trace of accepted visits. It returns the first rejected visit unchanged and reports success only after the stack is empty. The live entry handler and both scheduled-visit proofs use one checked operation that loads the exact selected object, validates that record, and carries the returned loader state into any owning file check. The branch-entry proof also uses the owner-scoped required-record adapter called by the content store. If its provider refines the retained immutable record table, the proof binds the branch decoder to that owner’s requested record in the table. A cold-read proof composes that branch entry with the indexed read of the recovered arena and the production conversion from a shared record to an owned record. It assumes the checked recovery invariant and a cold reader. A second proof checks captured cache and pending WAL reads through the same owner and object selection, and uses an arena callback on a miss. It requires each captured row and successful arena result to agree with the same retained table. A stale captured WAL attempt refuses this witness. Connecting the live cache and WAL producers to that invariant, composing the concrete transitions over the trace, and connecting the resulting root to durable mount publication remain open.

Invocation setup can also affect the host filesystem before any guest file call. The kernel passes an overlay registry into the capsule context. After principal selection and fuel reservation, `WasmEngine` resolves a cache entry before pool checkout. A miss opens the workspace root, creates a temporary upper directory, registers both directory handles and races to install the result under the invoking principal. Eviction or a lost insertion race can release the last reference and trigger temporary-directory cleanup. The returned overlay is dropped at this call site. Guest workspace I/O uses the effective principal branch, registered git workspace or registered OS copy-on-write merged directory selected at load or invocation. These registry allocations and cleanup effects are outstanding obligations distinct from file-open mediation. The configured cache limit counts entries and does not bound concurrent builders or retained references.

For a storage-backed home or workspace, the filesystem host passes the validated
relative path to `LogicalRoot::bind_path`. Its checked result couples the gate
string, the relative path and the mount selector. The home case prepends
`home://` and selects the home mount. The workspace case prepends
`workspace://` and selects the workspace mount. Both preserve the entire
relative path, including an empty root path. The adapter converts the returned
suffix to a platform path. Native path resolution, platform path conversion,
profile matching and backend publication remain separate obligations.


For native child-process storage, the guest adapter supplies an admitted UID
to the kernel broker. Workspace binding checks this UID. It also identifies the
private home, the process projection cache key and the caller checked at lease
issuance. For a fleet view, authorization still depends on the ownership graph
and workspace branch descriptor. The proof of UID selection does not discharge
provider startup, cache lifetime, fleet ownership changes or callback teardown.

The process broker's `mount_for` creates a private root and mountpoints,
prepares owner or Fleet backing directories, issues two or three leases, and
launches a matching number of provider children before caching a projection.
Its close path stops and reaps each child, confirms unmount, revokes the leases
and removes the root; a failed step retains the resources for a later retry.
The providers poll the parent process identity and callback health. These
native effects need a checked transition from the admitted UID and selected
branch through each lease, launch and cache publication, including rollback
after partial launch. Parent death and a new daemon generation also require a
restart argument for old endpoints, mounted paths and private-root remnants.
The Linux FUSE, macOS FSKit and Windows WinFsp providers call the checked
parent decision at startup and during periodic health checks. A live PID alone
cannot authorize a provider to continue after the process start identity
changes or becomes unavailable. Health checks skip the callback if the
first parent observation refuses it. They require a healthy callback and a
fresh parent observation before continuing after the await. Provider startup
uses the checked startup gate to invoke control-endpoint binding after the
initial probe and to invoke mount startup after a separate fresh parent
observation. On refusal, the Unix services attempt to unlink the new socket
and WinFsp drops its named-pipe listener. For
FSKit the gate constructs the native mount future and production awaits it
immediately. These observations do not pin process liveness during native
operations. After mounting, all three providers sample the parent again and
use the same checked gate to write and flush readiness. Providers route
refused publication and write failures through the post-mount teardown path
without entering the service loop. OS telemetry,
physical provider exit and cleanup of surviving roots remain native
obligations.


The broker checks the decoded readiness schema, provider, mount UUID and
control-path comparison together before checking the challenge. The checked
function rejects any changed field, including a different mount UUID with an
otherwise valid response. The adapter supplies the native path comparison and
constant-time challenge comparison. Readiness identifies the responding launch
and does not establish continued child liveness at cache publication.

The [projection restart contract](hosted-projection-restart-contract.md)
records how boot validates retained projections and replays reclamation.

Native mount callbacks decode a V1 operation directly or translate a V2 request
to that operation. The request reader allocates a body buffer only after a
checked decoder and comparison accept the exact big-endian length at or below
the limit. The checked reply prefix constructor accepts a serialized body
length exactly when it fits the configured cap and the four-byte wire field.
The verifier composes the constructor and request decoder for every body
length and receiver limit. The native adapter
supplies the four bytes read from the socket and writes the framed response.
The writer's checked cursor offers the prefix before any body bytes. Each
successful advance retains the exact unsent suffix, and the cursor permits
the loop to finish only when both parts are empty. A zero count or a count
beyond the offered part stops the write. The transport remains responsible
for reporting how many bytes it actually accepted.
For V2, checked code carries the original request ID and
lease token through successful decoding and propagates decoder errors. The
checked callback gate consumes the decoded operation.
A revoked lease or an observation after expiry yields a stale response. A live
lease with a failed token comparison yields an unauthorized response. A write on a read-only lease yields a read-only response. On success, the gate
issues a single-use value. Its checked destination binding borrows the target
and backing from the issued lease. Both effect variants retain the lease.
The Unix restart regression exits after a real callback without shutdown,
reopens the same home, and checks old and fresh credentials against the
replacement callback. The test observes kernel and local transport behavior on
the tested platform. The clock adapter samples both monotonic idle time and wall time. The checked
gate requires both deadlines and a valid epoch reading. The native deadline
mutex calls the checked state transition to latch an observed expiry. The
same transition checks the previous deadline before renewal can install both
new cutoffs. The proof composes expiry with a later renewal that receives
otherwise valid clock observations and shows that the deadline stays closed.
Issuance and renewal share the checked cutoff constructor. If wall time is
unavailable, the epoch addition overflows, or the monotonic adapter cannot
represent the new cutoff, the constructor refuses the pair. A failed renewal
leaves the deadline closed and preserves its previous advertised cutoff.
Native clock sampling, monotonic arithmetic, lock behavior and the ordering
of the revocation read with those samples remain runtime obligations.
The proof still needs the correspondence to a coherent concurrent observation,
JSON and V2 payload decoding, token hashing, backend execution and durable
completion.


The native backend dispatcher exhaustively classifies all V1 operations.
Stat, directory enumeration, range reads and volume information are reads.
Write, set-length, create, remove and rename require a writable lease. Sync
is permitted on a read-only lease and takes the same serialization lock as
mutations. Verus imports the production V1 wire enum and checks the classification of
every variant. Admission computes that class from the decoded operation and
checks its write permission before issuing the executor value. It also proves
the class-specific serialization decision. The actual
OS lock, worker lifetime and stable-storage semantics remain obligations.


For serialized writes and sync, worker preparation checks for a guard and a
live lease after waiting. The production blocking worker owns that guard. The
checked synchronous handoff invokes its sink with the admitted work and a
borrow of the guard. The sink performs the filesystem operation and publishes
the dirty bit before returning. A checked completion passes the selected dirty
update to the native atomic store adapter and returns the exact backend
result. Failed operations and reads pass no update. The checked renderer passes
that result's exact payload to the corresponding success or error adapter.
The V2 response handoff preserves the request correlation value while passing
the original outcome to its converter. The production wire conversion
preserves the failure record and all non-byte success payloads exactly.
For a byte result it passes the original buffer to the encoder and returns
the encoder's string. Native error formatting, base64 correctness and
transport remain adapter obligations.
The trace consumer connects
the sink's result to the issued scope and operation under the observed phase,
liveness and credential conditions.

Each issued mount has a distinct lifecycle fence. The callback retains the
owned permit on that fence while waiting for serialization and transfers it
into the blocking worker. The filesystem worker, volume worker and
administrative sync check that the retained callback permit belongs to the
selected lease. The queued task owns one aggregate with its work resources
ahead of the callback permit in Rust drop order. The checked handoff moves
the same payload into the running call and lends it the exact callback permit.
The wrapper owns the permit through return or unwind. A native unwind test
observes a pending drain while the work resources are being dropped.
If cancelled before start, the aggregate
drops the serialization guard and mutation accounting before releasing the
callback permit. A native regression observes drain before joining the
cancelled task and checks that the serialization lock is available. A second
native regression drops the waiting handle while the job is queued, observes a
pending drain and a held lock, then lets the task start after the lease seals.
It observes refusal at backend admission and drain after the task releases its
resources.
The workers independently acquire a second permit at backend entry,
after serialization and before using the issued target. A denied worker does
not call the backend or update the dirty bit. Explicit revocation, requester
retirement and idle expiry seal the fence and drain without holding either the
mutation lock or the issuance lock. Cleanup removes only the matching lease
under the issuance lock that excludes reuse of its ID. The listener can finish
cleanup if the revocation request is dropped after it seals the fence. Verus
checks the production permit-minting transition. A live, open gate below
capacity returns the selected permit and increments its count by one. A
closed, expired, or saturated gate preserves its count and returns no permit.
The composition feeds the sampled monotonic and wall deadlines into the same
mint operation. The adapter supplies the native clock observations and holds
the gate mutex while evaluating them. A separate checked composition allows
an already-admitted operation to renew the deadline after sealing, then
confirms that a subsequent live observation still cannot mint a new permit
or change the sealed gate's count. Once a deadline observation expires a
lease, any finite sequence of later renewal attempts and clock observations
leaves that deadline expired and preserves its recorded wall-clock cutoff.
The proof also checks the fence transitions
for sealing both before and
after the second admission. The regressions exercise cancellation of a
blocking worker's waiter and cancellation of a revocation that is draining
an admitted read.

Administrative sync now takes the backing directly from the worker destination
whose serialization guard was checked. The checked flush handoff passes that
backing and the selected filesystem target to the native adapter. A failed
flush returns its error before dirty-state clearing or lease renewal.
The storage adapter's selection and durability remain native obligations.

The lifecycle fence is the single revocation state for backend and
transport admission. Dispatch carries the handling lease together with the
reply in a checked pair. The writer takes the pair and uses its lease for every
response write and flush poll. A synchronous fence observation holds the lease
admission mutex through one raw poll. Polls of a backend response also hold
the lease's deadline mutex. Both wire versions classify their actual outcome
through the checked expiry decision. Conversion preserves that decision.
After expiry only the fixed stale code and diagnostic, with the supplied
request identifier, can be written. That frame is also refused after sealing.
Explicit revocation and requester retirement signal the connection and cancel
a pending read or write. The idle listener tick does the same after it
observes expiration. Every subsequent non-stale output poll requires a live
deadline even before that tick.
The checked fence transition consumes a supplied poll only when open.
Its composition admits one prefix poll, seals the same fence, and
refuses the body poll. Native regressions exercise both V1 and V2 with a
partial or complete length prefix accepted before expiry or revocation.
Another regression lets the transport accept the complete frame, parks the
first flush, and verifies that revocation prevents a second flush poll.
The suite also observes revocation waking a connection parked on a read from
the local socket. Bytes accepted before sealing, response encoding, mutex and
timer correspondence, and durable backend execution remain outside these
transport checks.

A mount sync reaches the lease's issued content store. The physical flush
covers that store's shared durable engine together with its other pending
owners. In the WAL-backed engine, canonical arena, representations and
root journal stabilization and the volume barrier hand the same WAL
handle into reset. A checked continuation withholds index publication if
reset fails and passes the resulting guard to publication. If the enabled
WAL has no live writer, the native path fails and marks the engine for
recovery. The process-exit regression creates a file through the mounted
callback, checks its dirty state, waits for a successful sync reply and
then exits without cleanup. A fresh native kernel issues a new lease,
rejects the old credential and reads back the exact bytes. The module
contracts retain separate obligations for the concrete media handles,
physical durability on power loss, the system projection's host-side
edits and all supported mount targets.

For a native V2 callback overwrite of an existing principal-owned file,
`selected_owner_write_publication` checks the selected allocation, owner,
backing, path, offset and payload. The native reader and checked overwrite
both consume the same replacement chunk selector. The catalog expectation
refuses a different current file object. The native grouped commit and checked
consumer project the canonical journal offset from the same typed receipt.
The journal-specific proof requires that projection to return an offset. Owner replacement carries that offset through
catalog completion and the range writer to the acknowledgement renderer. The
checked consumer correlates the commit with the reply and reopens the journal
frame named by that receipt before selecting the recovered owner root. The
replacement decision requires matching drain and retirement observations, the
recovered System watermark, a confirmed allocation above that floor and
independent mount-write authority.

The native process-exit regression
`reopening_after_acknowledged_owner_overwrite_without_explicit_sync` captures
the journal offset at acknowledgement and checks the owner, predecessor and
successor. After cold boot it checks the frame, the retained catalog file and
bytes, and acquires a replacement through the admin router. Repeating the
overwrite retains the same root and file and produces no new frame. Separate
revocation regressions observe an admitted write and late refusal before
releasing the worker, including after cancellation of the waiter. The checked
cancelled-worker path runs the same catalog check and overwrite publisher
before releasing the held permits and constructing a revocation receipt.

`restart_after_cancelled_owner_overwrite` starts from the same decoded
request and permit selection as the acknowledged path. It consumes the
cancelled worker's publication result and successful retirement receipt.
The cancelled waiter observes no receipt, and the drained gate refuses even
an uninterrupted late reply poll. Cold recovery scans the journal from physical zero and checks the selected
owner row against the worker receipt, then checks the exact
published catalog file and bytes, and uses the retired allocation for the
old and replacement credential decisions. A replacement requires the
recovered System watermark and its own authorization. The existing native
`reopening_after_revocation_drained_a_cancelled_owner_overwrite` regression
exercises the corresponding path through the V2 callback and routed revoke.
The journal-backed Unix fixture and captured Linux ext4 cuts have the same
adapter and storage assumptions described below.

The ext4 source fixture verifies the receipt against the journal before
emitting the acknowledgement marker. Block replay inspects the original and
replacement state at captured cuts and requires the successor once
acknowledgement is observed. This evidence depends on the recorded block
ordering and the documented flush contract.

The cancelled-write consumer constructs its selected overwrite before journal
publication. It uses the checked overwrite emitter, partitions that source,
stages immutable chunks and ordered tree records, and constructs the file,
catalog route, principal state and commit. Chunk, file, tree, catalog leaf and
catalog branch records use the same constructors as the native builders. The production record encoder,
arena batch encoder and index publication primitive establish backing for the
actual staged map. A separate indexed-graph witness computes the exact sum of native framed record sizes, proves encoding succeeds when that total fits, and publishes the returned physical placements through the production index primitive. The actual staging-map continuation also has an explicit sufficient-capacity success condition: its canonical records fit an order-independent bound on total framed bytes. Grouped owner publication also proves a sufficient success condition: the captured predecessor matches, generation and name encoding fit, every prepared peer payload is within its limit, the batch fits, and the supported sink and index advance do not refuse. This does not discharge recovery resource allocation or full recovery success. The concrete publication witness invokes this same owner-publication function with a byte-backed sink and obtains its receipt through grouped persistence. Positioning carries an explicit adapter-state preservation relation; byte equality alone is not used to infer preservation of diagnostic call history. The stable-file receipt is tied to the final sink image, which the concrete cold reader reopens at physical zero. The intact journal fold consumes those exact bytes with the existing row/codec certificate; it does not take a supplied recovered owner table. For the live startup scanner, native checkpoint alignment proves that any successful scan of the same readable rows yields exactly their prefix-fold table. The intact live wrapper now calls that actual scanner and proves it reaches Complete: physical frame alignment excludes framing errors, canonical consecutive transitions exclude visitor refusal, and explicit in-range media success excludes I/O failure. The publisher witness opens its stable image at zero and runs this live continuation. This journal-level success result does not inhabit the complete cancelled overwrite restart: actual arena reads and non-leaf record decoding retain fallible allocations, and native staging-input correspondence remains open. Principal graph, catalog and content format versions are
separate inputs, matching the native format boundaries.
The root-only `root_transition::select_update` CAS and journal encoding then
bind this constructed commit and file to the grouped `persist_root_batch`,
durability barrier and submitter receipt. The physical journal position comes
from `group_receipt::journal_offset`. Identical retained files remain a separate
path that returns without a new journal receipt.

Cold recovery opens a reader at physical zero with the same journal identity
and retained synced prefix. `recover_published_owner` executes
`hosted_journal_scan::recover_live`, using the production frame scanner and
root-history visitor. Complete scans and permitted repaired tails provide
the history used by `hosted_recovered_roots::load_history`. The latter checks
the root projection and retained arena closure. The selected history row
must have both the publisher's successor and physical offset. The returned
owner table is constructed from this history. Replacement watermark lookup
uses this same table. The consumer takes no supplied recovered owner table
or adapter positioned at the receipt offset.

The cold file reader follows the recovered owner commit into its principal
state and owning content edge. Catalog lookup fetches retained arena records
and preserves the decoded branch decisions for the requested name. The file
descriptor selects its content tree, whose checked children are read in order
and whose terminal payloads supply the recovered bytes. The restart consumer
receives neither the recovered file identity nor its bytes as independent
inputs. The constructed graph and cold graph are backed by the same physical
arena/index. Closure under owning edges and canonical decoder uniqueness
preserve the selected catalog path and ordered content. File identity and
exact bytes follow from those records; the cancelled consumer no longer
filters success through a final expected-byte comparison.

The held-object read still supplies original bytes. The checked construction
currently takes contiguous chunk boundaries, profile fields, the prior
catalog descent and metadata components as inputs. Correspondence of these
inputs and the construction wrappers to native streaming, catalog accounting
and selected-header capture still requires validation. The staging wrappers also
prove successful chunk, file and leaf insertion on an empty map. Source partition
staging has a supported single-partition success case; this is an availability
witness condition and does not restrict the arbitrary-partition byte-equality
safety theorem. General staged maps retain native collision rejection. Chunk
staging refusal records an unequal existing record and the exact source slice
that produced the attempted record. The shared tree constructor generates its
canonical slot labels internally; its only returned construction refusal is
computed-total overflow, with staging collisions kept separate. Record identity remains
a declared primitive; no cryptographic strength claim is made. The persistence
adapter returns the stable medium containing the encoded arena prefix before
root publication. Cold recovery opens that returned medium and the index
populated by the encoder's actual returned locations. Staging and recovery
use the same record-identification callback; staging wraps its digest in an
ObjectId rather than taking an independent derivation callback. These remain
explicit media and identity contracts, not recovered-byte equality premises. Object admission preceding the root-only CAS
remains outside this boundary. Pending writer views, peer
submissions, sink behavior, physical region identity and media persistence
remain explicit assumptions. The generic sink contract now exposes write and
flush refusal conditions, defaulting to unrestricted host errors. Its executable
byte-backed witness has no such refusals and certifies a stable file; this is
not an assumption that production host I/O always succeeds. Grouped persistence
preserves the seek, encoding, write or flush cause of a refusal. For a sink
that certifies stable files, grouped completion carries those causes forward
with a possible index-advance refusal; it does not invent a deferred container
sync failure after a stable-file flush. The cold adapter supplies the physical reader,
repair medium and length, plus arena/index and record-identification views.
It supplies no journal history or matching table. Recovery can refuse an
invalid image, a changed owner row or an unreadable retained closure.
This consumer establishes properties of a successful recovery of the selected overwrite. Recovery success itself is not proved. Executable byte-backed media and journal fixtures separately demonstrate supported persistence, frame-read and intact transition-fold success. The stable-record handoff runs the production encoder, exact positional read and cold decoders for arbitrary canonical records; on intact bytes its remaining recoverable refusal is reference-row allocation. Reference-free chunks have an unconditional successful handoff under the explicit size and deterministic identity/checksum contracts. This does not discharge allocation availability for the full retained graph. A cold-read wave invokes the native preload insertion and owning-edge scheduler on the decoded record; its pending children are exactly the decoded owning targets not already loaded. Wire-equivalent references determine the same targets even when their allocated Rust representations differ. The composed staged wave preserves correspondence for every previously decoded record, adds the actual cold-decoded record, and keeps its next frontier inside the closed staged graph. A discovered root or owning child therefore remains in the staged index; this addresses missing-object refusal but does not yet prove the entire preload returns successfully. These fixtures do not establish host flush reliability or yet prove that this entire cancelled-write consumer returns a successful result.
A later valid write by the same owner requires its own trace argument.
The acknowledged sibling still takes its named publication input.
Native work gates and replacement authorization remain runtime observations.

Wrong scanned offsets, wrong owner selection, acceptance of a different
successor and substitution of the held file are mutation probes in
`scripts/verification_cases/mount_consumers.py`. Additional probes change staged
source bytes, encode a different object identity, or substitute the constructed
catalog file target. Native streaming tests cross-check canonical packing at
fanout boundaries and multiple levels; they do not formally prove streaming
builder correspondence. The supported small-file construction witness also
does not establish general recovery success.

The system-owner mutation path binds the native edit to the original decoded
operation before committing the logical change. The checked selector passes
the exact source and destination strings to separate directory binds for a
rename. The native adapter walks parent components without following links
and retains the resulting directory capabilities and leaf names. Host
publication uses these capabilities instead of resolving the logical paths
again. It requires the exact directory-enumerated spelling of an existing
parent or leaf, so a name that resolves through an alternate spelling alone
is refused. File replacement syncs the staging file before
rename. On Unix a
successful host mutation also syncs the affected parent directories before
the ACTIVE projection receipt is published. A checked continuation starts
the host edit only after logical success and releases the result only after
the host edit and receipt both succeed. A phase-error regression verifies
that later phases are skipped. A native regression rebinds the original
parent path and exercises the held directory. Physical directory identity,
leaf replacement and aliases, out-of-band mutation of the runtime home,
Windows directory durability and recovery between the three publication
phases remain separate obligations. The system-mount restart test exits
after acknowledgement and sync and checks the recovered file on both the
host projection and the fresh mount.

For system mount file replacement, empty directory creation and the removal
of a regular file or empty directory, the live adapter persists the exact catalogue name, prior
digest, operation kind and staging epoch before changing either view. It
retains one store-local projection lock through the logical edit, host
publication and ACTIVE receipt. Receipt publication and shutdown packing
use the same lock. A successful edit publishes the ACTIVE receipt and
deletes the exact retained intent in one conditional System catalog update.
The previous root retains the intent, so recovery may retry if interruption
occurs before publication. The receipt and marker remain separate entries;
the protected `run` marker never enters the host projection inventory.

Startup inspects the intent before importing the surviving host tree. The
checked selector can restore a changed file only from the retained current
handle at the recorded name, materialize a newly committed directory
marker, or remove the recorded regular file or empty directory after its
logical deletion. An empty-directory intent also retains its native
identity. Replay refuses a replacement or a non-empty directory. The live
adapter binds the removal kind from the admitted logical entry before the
edit. Unix removal samples the held parent and child identity before the
relative unlink, and syncs the parent after removal. Windows retains its
captured handle through empty-directory deletion.
An unchanged identity skips the host edit. Unexpected catalog transitions
fail closed. The rooted recovery writer removes only private temporaries
from the recorded epoch and parent, refuses a staged name that is also
durable content, and syncs before the conditional receipt update. The
subprocess regressions cut off logical file replacement, directory creation
and file or directory removal before host publication, then inspect the fresh native
mount and the host tree. An unrelated host edit survives and the recovered
catalog has no pending marker. OS durability and ambient namespace writes,
including the interval between Unix identity observation and unlink, remain
separate obligations.

The live and replay paths use the same namespace policy. It excludes
protected names, their descendants, and their ancestors since moving an
ancestor would move protected content. For a system mount rename the
durable intent records both catalogue scopes, both native parent identities,
the source object identity and any authorized prior destination identity.
Directory scope comparison sorts relative name suffixes in UTF-8 byte order.
Each digest entry contains the suffix byte length, the suffix and its file
object ID. This preserves the v1 transcript. The prior Patricia traversal
visits zero-bit branches before one-bit branches, compares the most
significant bit first and uses a zero terminator that sorts before any valid
continuation byte. Prefix filtering preserves that order. Regressions check
the catalog order for a strict prefix and multibyte names, and check the
digest against the v1 transcript under different input orders and directory
prefixes. The checked classifier distinguishes unchanged catalogue state from a committed
move with the source absent and the captured scope at the destination.
The native adapter verifies both held parents and either moves the captured
source over its admitted prior destination or accepts the already-moved
source at the destination. A missing host source before preparation and a
host-only destination replacement are refused. Unix orders the parent
barriers after the host move. Windows uses a captured rename handle. The
receipt and intent still settle in one conditional catalogue update.
Process-exit tests cover a replacing regular-file rename, a directory
subtree rename across parents, and a process exit after host move but
before the receipt. OS-level identity and digest semantics, concurrent
ambient writes between observation and a name-relative Unix rename, and
Windows metadata durability remain refinement obligations.


At lease issue, the native subtree selector accepts the exact spellings
`home` and `shared`. The checked binding function carries the original
principal UID into a home target and the original fleet UID into a shared
target. A mismatched owner kind or the system owner yields no binding.
The callback worker and administrative sync consume that typed destination.
Both filesystem adapters route relative paths through the checked join used
by `FilesystemPath`. Rename joins each of its two paths independently.
Owner lookup, workspace branch membership, physical storage key resolution
and crash durability remain separate refinement obligations.

See [principal retirement and native lease lifetime](hosted-native-lease-contract.md) for native lease issue, revocation, and restart.
