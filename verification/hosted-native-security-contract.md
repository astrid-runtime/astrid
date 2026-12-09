# Hosted Astrid native security refinements

This continues the [hosted security contract](hosted-security-contract.md) with
native transport, runtime, process and storage effects and the associated
trusted host boundaries.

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

Native boot holds the home singleton while inspecting retained projection
launch records. The checked identity decision requires version 3, the exact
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
the snapshot reports both paths absent. The subsequent checked probe
decision requires observed absence for workspace, owner home, and the
optional Fleet shared path when present. It also requires a successful
observation that no mount is rooted anywhere in the retained projection's
subtree. Mounted, stacked, and unavailable observations defer direct probes.
macOS obtains the snapshot with the nonblocking kernel mount-table API and
rejects empty and saturated results. Linux parses the process mount table. The snapshot can change after it is
read and supplies no detachment authority. Before the broker releases the provider
launch envelope, it persists the provider's process identity and lease UUID.
Boot runs the checked provider receipt decision on the decoded schema, requested
role, projection UUID, held directory binding, nonzero lease UUID, and process
identity shape. Only a validated receipt reaches the same checked process
classifier used for the daemon. For brokered Linux projections the provider
uses the lease UUID in the FUSE source. The checked match requires the expected
source bytes on a single exact mount row. The native decoder only supplies
source evidence for a FUSE root mount, excluding mounted subdirectories.
On macOS the same checked comparison uses the exact private lease resource
path selected when the lease was issued. The native snapshot only supplies
that path from an `astridfs` row. The native adapters supply the observed source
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
The checked handoff preserves the persistence result, including any error. The private
projection writer fences the file and parent on the selected backend. An exact
retry reuses the record and a divergent record is refused. The intent survives
changes to the projection's own namespace. Boot reopens the bounded intent and distinguishes a prepared root from a
moved root only if the exact recorded directory and launch bytes still match.
The checked selector passes the sole observed name to launch-record validation
and refuses to select a path when both names are present or both are absent.
On Windows the checked sequence forwards the same parent and record to the
move only after the intent writer succeeds. A write failure returns its
original error before the move. Windows moves the captured handle to a
deterministic sibling name without replacing an occupant and fences the parent
namespace. A replay reports a moved root only after the parent fence succeeds
and the native adapter re-observes the same projection and intent. A prepared
root returns without a fence, and a changed root or failed observation
preserves the error for retry. Unix retains the observation path. Windows replay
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
entering the record cleanup. The checked record sequence invokes exact intent
removal, requires the parent flush to succeed,
then invokes exact checkpoint removal and the final parent flush. A failed
removal or flush returns its error and stops the sequence. If interrupted
between record removals, checkpoint-only replay requires both
root names to be absent. Native Windows execution and crash durability of the
OS operations and mounted-provider detachment remain open. For an already
unmounted Unix projection, the checked relocation sequence requires a clear
mount observation before moving the recorded child and another after the
move. The adapter uses a no-replace sibling rename beneath the held private
parent and checks the recorded identity before and after. It fences and
reopens the moved record on replay. Unix then passes each recorded role and
identity to the checked removal sequence only after a new clear mount
observation. The adapter checks the child under the matched root, removes
only empty directories, flushes the root, and accepts an absent child when
replaying. The final inventory must contain only the recorded receipt names.
The durable Unix checkpoint retains the exact authorized bytes after the
recorded processes have exited and the mountpoints have been removed. Unix
terminal replay uses the shared checked root decision, checks the mount
boundary before each removal, then calls the shared checked parent fence,
absence observation, and ordered record retirement. The Unix provider adapter
checks bytes and identity before unlinking under the private parent.
Source-name stability within the private namespace during rename and removal,
native Linux execution, and OS crash durability remain refinement obligations.

Unix startup also compares the whole observed projection subtree to the
unstacked provider sources identified by the exited processes' receipts. The
checked row predicate accepts an in-tree row only for an exact owned path.
On Linux the checked descriptor confirmation requires the mount ID read from
the opened directory to equal the ID selected from the exact FUSE row.
An unavailable descriptor observation leaves the path unowned. The
Linux adapter holds that same descriptor through subtree classification and
checks its mount ID again when checking snapshot attachment evidence. The
traversal and native source evidence remain adapter obligations. This
classification is diagnostic pending a mount-identity-bound detach operation.
The Linux mount table also identifies the attachment parent. A checked
predicate rejects unknown, duplicate, self-parented, or shared attachment
parents because a shared parent can propagate unmounts across peers.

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
ahead of the callback permit in Rust drop order. The checked handoff preserves
both operands when the task starts. If cancelled before start, the aggregate
drops the serialization guard and mutation accounting before releasing the
callback permit. A native regression observes drain before joining the
cancelled task and checks that the serialization lock is available.
The workers independently acquire a second permit at backend entry,
after serialization and before using the issued target. A denied worker does
not call the backend or update the dirty bit. Explicit revocation, requester
retirement and idle expiry seal the fence and drain without holding either the
mutation lock or the issuance lock. Cleanup removes only the matching lease
under the issuance lock that excludes reuse of its ID. The listener can finish
cleanup if the revocation request is dropped after it seals the fence. Verus
checks the production fence state transitions for sealing both before and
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
refuses the body poll. The native regressions exercise both V1 and V2 with a partial or complete
length prefix accepted before either expiry or revocation. They also observe
revocation waking a connection parked on a read from the local socket.
Bytes accepted before sealing, response encoding, mutex and timer
correspondence, and durable backend execution remain outside these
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

### Principal retirement and native lease lifetime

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
step between endpoint, manifest and directory cleanup. Both later stages receive the exact selected resource directory. The step returns
the preceding error unchanged and does not call the next adapter after a
failure. The checked retry step treats a path classified as missing as
already cleaned. The composed proof preserves the first other error from
endpoint, manifest or directory removal. The cleanup and acknowledgement
use the same checked subject. A successful acknowledgement identifies the
drained lease, and the selected registry entry requires both native cleanup
and exact removal to succeed. Registry exclusion, filesystem cleanup and the platform's
error classification remain native adapter obligations.
The orderly shutdown proof consumer drains the issuance gate, then seals
the callback and connection gates of every lease in the snapshot before
draining any lease. It establishes that no new issuance can enter and
that both gates on every supplied lease are sealed and empty. The hosted
runtime makes the mount reservation own its lifecycle work permit through
publication or rollback. Shutdown requires drain evidence from the same
kernel gate before collecting the live lease snapshot. The native registry
uses the reservation lock for publication, removal and snapshot iteration.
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
observation still require production refinement. Explicit revoke seals its
`RuntimeWork` gate. The gate counts admission under a mutex. The close
future registers for notification before observing the drained state.
Administrative sync and filesystem callback dispatch move their owned
callback permit into the same worker as the selected effect and its
serialization guard. The checked worker contract preserves that pair
through invocation of the sink. Volume queries carry the same kind of
callback permit with the issued backing, without a serialization guard.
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
Dropping the async waiter leaves the guards with the worker.
Mutation accounting is released before its counted callback permit.
Revocation waits for the counted work before conditionally
removing the same lease instance from the registry. The checked gate
produces a drain observation only when it is sealed and empty. The
last permit release requests a wake only when the gate is sealed. The
runtime uses this checked transition under the same mutex as admission
and drain observation. Tokio's notification delivery remains an assumption.
The runtime binds the drain observation to the specific gate, and removal
requires the observation for the lease being retired. The administrative
success response takes its mount ID from the completed revocation receipt.
Administrative sync takes its success ID from the selected lease only after
the backend reports success. The checked receipt constructor propagates a
backend error without issuing an acknowledgement.
The checked completion step passes the exact worker lease to the update
callback only after successful sync. The native callback clears that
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
| Admit and finish | `execute_operation`, `execute_volume` and `sync_lease` pass the owned callback permit to the same checked handoff and take fresh effect admission from the payload's gate. The handoff forwards the original payload to the scheduler adapter. Filesystem operations and administrative sync require the issued backing's mutex for serialized effects. Successful callback writes mark the lease dirty, and successful sync clears it. Reads and backend errors leave the flag unchanged. Administrative sync emits a receipt only after the flush succeeds. `Drop` releases both permit types. | The checked trace assumes that the scheduler adapter keeps the payload with the queued task when the caller drops the join handle. Relate Tokio's queueing, cancellation and Rust destructor behavior to the counted transitions. Relate the backend's completion result and atomic status update to the checked decision. |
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
remaining waiter again. Delivery of notifications for arbitrary scheduler
interleavings remains a platform refinement obligation.

The replacement kernel and the restart test fixture use the same
`new_mount_authority` constructor for empty lease and pending issue tables.
The constructor accepts no persisted mount data. The checked constructor
gate returns the original tables only after both
emptiness observations succeed. Boot fails if either observation fails.
The native map and its emptiness checks supply those observations.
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
The same regression sends all ten supported callback operations using
the old credential against the replacement listener over both wire
versions. Each request returns the fixed unauthorized response. A composed
proof carries the refused request's identity and failure through V2 conversion
and lease binding, conditional on distinct credential digests and the refusal
adapter supplying that failure. The replacement credential permits sync even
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
on the live replacement before dispatch chooses an operation. The proof
assumes native hash and token generation behavior and correctness of the
constant-time comparison.
After acknowledgement, the old gate remains sealed and empty for any
number of later attempts to admit a backend operation or poll a reply.
Before sealing, the checked reply classifier permits only the exact fixed
stale failure to bypass the idle deadline. Other failures, including those
with the same code and a different message, still require a live lease.
Prior filesystem effects and their recovery follow the storage durability
contract. The remaining refinement connects these runtime observations,
including worker permit lifetimes, to the verified lease trace.
