# Security contract for hosted Astrid

## Claim to be established

For each supported hosted configuration, every privileged effect caused by an untrusted guest or external caller must correspond to an admission permitted by the authority policy. The admission identifies the effective principal, its generation, the operation and its target. A forwarded request must retain authenticated provenance. Redirects, aliases, transferred handles and deferred work must preserve the authorization for the actual effect.

The WIT clock and OS-random imports are public ambient guest utilities under
this policy. Their observations do not select a principal-owned target and may
remain available to a guest until execution stops after authority retirement.
The OS wall clock, monotonic clock and CSPRNG are trusted inputs, not proved
implementations. The production random-length selector is machine-checked to
permit at most 4,096 bytes per call. The checked handoff passes that exact length
to the native adapter and forwards its result. The checked fill helper allocates
a buffer of that length, supplies a mutable slice to the system entropy adapter
and returns the buffer only when the fill succeeds and its size matches. The OS
provides the entropy. Repeated-call host resource accounting remains open.

For native MCP confinement, the intended hosted configuration requires the OS
sandbox and, on Linux, the executable gate. The explicit Linux
`ASTRID_SANDBOX_POLICY=off` setting also reaches the kernel's `ServerManager`
and launches directly; that configuration and operator-trusted direct servers
are outside this untrusted confinement claim. This is a boundary on what the
proof may claim, not evidence that the required sandbox or final process
effects are already refined. The landed #2598 refusal now reaches the
refactored `StdioStart` before command construction on non-Linux hosts.
Its production wiring is tested, while its admission-to-native-effect
refinement remains open.

The specification must identify the admission point for each operation. Revocation prevents subsequent admissions under the revoked grant. A previously admitted operation may finish where the interface permits it. Acknowledged durable revocation survives every supported restart. A single-use grant permits at most one successful admission across retries and restarts. Reissuing an alias must never transfer the authority of its previous owner.

### Token revocation, consumption and restart

The persistent capability store starts with a private, empty recovery state. Its first request names `caps:revoked`. A successful decode of every returned key advances that state to `caps:used`. Only after the second list and its decoding succeed does the kernel receive the live token map. Both the production bootstrap and the checked checkpoint-page reader use those transitions. A page-read or key-decoding error prevents that path from returning live authority. On a recovered owner graph that satisfies the storage contract, a reachable revocation marker yields denial and a reachable consumed marker prevents single-use admission. The native asynchronous KV provider, the correspondence between its two lists and the recovered snapshots, and publication to every daemon ingress remain separate obligations.

A [physical reopen regression](../crates/astrid-capabilities/src/store/physical_reopen_tests.rs) writes a revoked marker, a consumed marker and a later unrelated system-owner row through the shipped durable tree, drops every store and engine handle, reopens the same directory and checks the stored bytes and admission denial. This tests clean reopen through the production owner codec and namespace resolver. It does not establish power-loss durability, every supported crash point or the general correspondence between an acknowledged update and the recovered owner graph.

An additional process-exit regression uses the same shipped tree in a separate
writer process. After both marker operations and a later unrelated root update
return success, the writer signals the parent while its store and runtime remain
live. The parent kills that process without dropping its store, opens the same
directory in a fresh runtime and checks both marker bytes and admission denial.
This covers one abrupt process termination after acknowledged writes. It does
not simulate loss of acknowledged bytes from the operating system's page cache,
prove fsync ordering, or cover every crash point and root-conflict interleaving.

On native daemon startup, the singleton owner opens the principal store before constructing the kernel. The process can already own a bound listener at this stage. The native uplink starts serving after kernel construction succeeds. A fresh-process test boots and stops the public daemon, writes an undecodable consumed-token key through the production principal store, and restarts the daemon. It checks the reported namespace error, unsuccessful process exit and absence of a readiness file. After deleting that key, it verifies a successful restart and an acknowledged shutdown over management IPC. This exercises the production bootstrap on the test platform. [Public daemon boot regression](../crates/astrid-daemon/tests/admitted_boot.rs)

The capability store takes its live authority write lock and fences a revoked token before awaiting the durable marker write. The verified transition returns the revocation namespace and the fenced token ID, preserves consumption and every peer entry, and closes both reusable and single-use admission for that token. The persistent path passes the fenced token through the UUID adapter and canonical encoder, then constructs the storage future with that namespace, the encoded key and the one-byte presence marker. Verus binds the returned callback result to those three arguments. The native adapter awaits the future under the write lock and propagates a backend error before token cleanup. A regression checks rejection before a write and cancellation after the backend applies it. Both keep the live fence. On reopening the same backend only the applied marker denies use. The proof assumes the token key’s hash, equality and clone laws, the native UUID projection and the async storage adapter.

For the hosted tree store, a point-write attempt reads the composite namespace and UUID key at its current root header. A read error propagates. An identical presence byte needs no publication. With an absent or different value, the verified decision produces one replacement at that address and records the previous length. The mutation completion function acknowledges a changed value only on publication success, returns a retry on root conflict, and propagates publication errors. The proof takes the header, projected reader and publisher as inputs. The native namespace resolver selects the system owner for the revocation namespace. The refinement from that selection through durable root publication remains open.

A single-use attempt compares the addressed consumed marker with absence. When the backend returns a boolean and live completion runs, the same token becomes used. Its revocation flag and every peer entry are preserved. Admission succeeds exactly when the attempt won the compare-and-swap and that token remained eligible. Cancellation or an error after storage commits can skip live completion, leaving the process-local used flag clear. If the retry reads the retained marker, the comparison loses, live completion marks the token used, and the caller receives a refusal. A regression drops the consuming future after an in-memory backend installs the marker and checks both a live retry and a reopened store.

Startup enumerates the revoked and consumed namespaces. For each captured namespace, the checked range traversal applies the ordered immutable overlay to the supplied checkpoint presence table. An overlay value marks its physical key present and a tombstone clears it. Keys outside the half-open range and keys absent from the overlay retain their checkpoint flags. The collector visits the resulting map by reference and emits each present key once in ascending physical-key order. The map stays allocated until projection finishes. For a table confined to its namespace, each returned suffix corresponds to its exact physical address. This relies on byte-vector ordering and the native UTF-8 adapter.

The canonical marker codec round-trips every 16-byte token ID through its lowercase hyphenated UUID key. The production grouping loop decodes rows in order. It returns the first decoding error before store publication. The per-token fold processes duplicate spellings with constant stack space and reconstructs both marker flags for exactly the recorded token domain. Given canonical keys, the resulting decision for any token follows from its two physical marker addresses, including absence in both namespaces and presence in both. With additional legacy rows, a visible canonical revocation still prevents admission, and a visible canonical consumption marker prevents single-use admission. A grouping error corresponds to a legacy-decoder error on a key visible in at least one supplied snapshot. The native UUID parser supplies the identity of a legacy-only spelling. [Restart and retry witnesses](hosted_token_recovery.rs)

The page-level restart witness starts with each captured checkpoint root ID and an empty map. It runs the production depth-first range walk and its leaf visitor, applies the overlay, and groups revoked markers before scanning consumed markers. A successful scan can add only keys from the requested namespace. A checkpoint membership model must agree with the decoded leaf rows and the children selected at each branch for the target address. Given that relation, a visible canonical checkpoint marker fences admission. A present overlay marker fences admission independently of checkpoint membership, and an overlay tombstone masks the checkpoint. A decoded-leaf witness exercises each namespace through that sequence and checks refusal of the corresponding single-use token. The async adapter still supplies root IDs, page reads and overlays. Deriving those inputs from the acknowledged durable history through a crash remains open. Native UUID byte access, UTF-8 conversion, lock acquisition, future cancellation and media persistence remain part of the refinement work.

For a checkpointed single-root WAL transaction, the storage proof now connects cold journal replay to the owner’s commit, state and KV component in the reopened arena. When that component contains the canonical single-row token marker, successful projection and namespace recovery derive the refusal from its stored bytes. For a fresh marker object, a separate checked path derives those bytes from the token UUID and production arena write, then reads the graph using the returned location. Its decision requires the supplied root history to select that object on the same arena image. For a single Object and Root WAL group the checked trace now follows a UUID marker through group sync, positional readback and an append at the recovered arena location. The root descriptor in that group preserves the owner and both root versions. Proving that every acknowledged capability-store update publishes the corresponding owning closure and survives each supported crash remains open. [Storage and restart contract](hosted-storage-contract.md)

## How to discharge the claim

A refinement proof must map each production execution to a permitted sequence of abstract events. Internal steps may leave the abstract state unchanged. Each externally visible effect requires a matching admission. Recovery must reconstruct a state consistent with the acknowledged durable history. The argument must include concurrent calls, canceled futures, errors after a durable write and recovery before admission reopens.

### Trusted boundary

The claim assumes the soundness of the Rust and Verus toolchains, the specified behavior of Wasmtime component dispatch and resource tables, the host OS kernel and hypervisor, the boot chain, firmware and hardware, and the cryptographic and entropy primitives called by Astrid. A durability claim must state its filesystem and media persistence assumptions. These are explicit assumptions about external machinery, not proofs of that machinery. Astrid's policy lookup, principal and generation binding, native adapter arguments, lock and cancellation order, resource ownership, storage publication and recovery, and final guest or transport disclosure are **not** admitted as trusted shortcuts: each must be related to the checked transition and actual effect. A source-included Verus selector proves its stated Rust-level contract only when its native callback and input observations satisfy that contract. Tests and the WIT inventory can expose a missing path, but cannot substitute for this refinement.

The production Wasmtime linker and the inventory test resolve the same checked-in world in `crates/astrid-capsule/wit-staging/kernel.wit`. Its 18 versioned interfaces declare 202 functions and 15 owned resource types with implicit drop operations. The [host import inventory](../crates/astrid-capsule/tests/fixtures/host-imports.txt) names each function and destructor, including resource methods in both HTTP and process versions. The guest lifecycle interface contributes types only. Run `cargo test --locked -p astrid-capsule --test host_import_inventory` to compare the list against the resolved world. The inventory records the resolved interface definitions without documentation, including parameter and result types, resource ownership, named type definitions and implicit destructors. Call-site mediation and the effects of implementation changes require separate evidence. Component loading and lifecycle hooks use the same linker configuration.

The transient `astrid-hooks` handler and the capsule install/upgrade hook are distinct one-shot configurations. Both construct a host state with no security gate and an empty resource table; the install/upgrade constructor also has no held process capability. The common linker still exposes process imports, but synchronous and background spawn refuse a missing security gate before native launch, while persistent spawn refuses it in its admission gate. The one-shot constructors begin with empty process registries, so they mint neither a process ID nor a process handle for later host methods. This source boundary excludes process creation by these two hooks, not their filesystem, KV, HTTP, secret or IPC effects. The constructor, all three process admission paths, registry identity and resource-table behavior still require a machine-checked production argument for the exclusion to become a proof.

Kernel management IPC, enrollment and redemption, MCP invocation, and native capsule execution also require coverage. Their authority may come from authenticated management policy, durable reservations or trusted runtime ownership. Each path needs a specification for its own authorization decision and a connection between that decision and the eventual effect.

## Guest host effect register

The [guest host effect register](hosted-guest-effect-register.md) maps every resolved WIT interface and destructor to its production adapter. It also records the filesystem and IO poll effects and their open refinement obligations. Keep this register synchronized with the production linker before claiming complete mediation.

## Hosted HTTP gateway inventory

The gateway registers 57 explicit method and path pairs. Of these, 50 require a bearer, two redeem a supplied token, and five serve public discovery or operational data. The [HTTP scenario manifest](../e2e/http-scenarios.toml) names the admission class, scenario and target obligation for every pair. The obligation includes the recipient when the effect is disclosure.

The gateway integration tests compare the route declarations in `astrid-gateway/src/routes/mod.rs` with OpenAPI and the scenario manifest, including chained HTTP methods on session resources. A dispatch test checks the methods advertised by the composed router for each registered path. A separate test checks refusal without credentials on every bearer route, including implicit HEAD requests to protected GET routes. With no bearer, the five public GET routes reach their public responses, and the two redemption routes reach JSON extraction. Successful redemption and token checks have separate obligations. The configured CORS layer can serve preflights. The endpoint count excludes those framework behaviors. Authentication at dispatch is one boundary. Authorizing the actual downstream effect still requires tracing kernel requests, local workspace reads and writes, token redemption, and each disclosure or publication across a long-lived stream.

The gateway's historical audit endpoint matches v2 self rows to both the
authenticated alias and the signed principal UID on the row. A signed row
for another UID, or a v2 entry lacking a UID, requires current firehose
authority even if the alias matches. After selecting any such row or a
firehose continuation, the response retains the firehose requirement at
HTTP header and body handoff. The checked selector establishes the UID
comparison for supplied entry fields. Signed-UID cursors bind the caller
UID and the effective self or firehose scope. A hidden v2 row cannot advance the cursor position, validate an
anchor or extend the page, including for a legacy bearer. UID-bound paging
also excludes hidden v1 rows from cursor accounting.
The request regression reuses an alias under a newly minted bearer and
checks old rows, stale and altered cursors, mixed-UID admin views and legacy
v1 visibility. Older cursors without a UID require a fresh page for a
UID-bound bearer. Old raw offsets also require a fresh page when the audit log is
configured to write v2 entries. Legacy v1 rows still use their historical alias policy.
The signed-entry decoder and v1 alias-reuse visibility retain separate obligations. Native hosted read replies for audit heads, export, health, statistics and anchor status capture the admitted principal UID before preparation. The checked reply selector supplies that UID and the exact pending value to the native reply publisher. At bus enqueue the publisher holds the same profile and group snapshots, current two-way directory binding, principal retirement fence, original capability and device fence when present. If admission changed, it sends a correlated error without the prepared result. The kernel test prepares a real export and invalidates its policy before enqueue, then checks that only the error is delivered. For native socket output, the kernel and socket writer use the same checked mapping from the exact reply topic to the required audit capability. Hosted egress requires kernel provenance, an admitted UID, and the request owner before queueing protected audit content. At delivery the socket rechecks the connection owner and the current UID, then rechecks the audit capability, active device registration and retirement before each write poll. The regression pauses a partially written export and revokes the capability before resuming the socket, which refuses further writes. The native export cursor now signs the retained index, exact storage anchor,
chain session and principal, and latest prune receipt hash with the kernel
runtime key. Resume verifies that signature and the retained anchor. A prune
invalidates the cursor even when its anchor remains, while appends can be read
on a later page. The production page reader consumes the Verus-checked window
bounded by the sampled chain count and rejects a short read or a terminal row
that disagrees with the sampled head hash. If a cursor resumes at the end
and returns no rows, the handler checks its retained anchor against that head. The regression rejects altered
in-range indices and a cursor retained across pruning, and continues after an
append. This establishes authenticated continuation at the native handler,
under the trusted runtime key and audit storage implementations. It does not
prove the audit backend's atomicity, full chain integrity, or cursor validity
across a runtime-key change on restart. Alternate reply consumers and those
storage and restart refinements remain open.

On the native hosted bus, the admin router attaches its captured caller UID to the live audit publication in host-only metadata and uses the bus-bound kernel publisher. The HTTP selector requires that bus provenance for every event. The self-only path also requires the projected alias and present UID to match the signed subscriber. Unresolved owners and legacy bearers without a signed UID need live firehose authority for a hosted record. The checked composition preserves the selected payload and its firehose requirement. On a standalone bus the compatibility selector still compares aliases. Hosted guest subscriptions capture the invocation storage UID or the runtime owner UID before the route is registered. The route checks the audit event's bus-local kernel provenance and requires the matching UID for a self-only subscription before matching, wakeup, or queue accounting. The machine-checked admission composes the ordinary routed alias check with the UID guard. A wildcard or system-resident guest without an explicit firehose grant is subject to the same audit check. A firehose route commits foreign audit records only inside a nonblocking authority callback. The callback holds the matching directory and profile read views and the kernel group-writer lock through byte accounting and eviction. Hosted audit enqueue also holds the exact route generation. The checked pending record can be consumed only once. A contended group writer refuses admission without a queue mutation or receiver wakeup. A missing or contended profile refuses cross-owner enqueue. Firehose authority leaves ordinary IPC on the normal alias route. The checked probe selector requires both authenticated audit provenance and either the exact owner or a successful live scope decision. A guest regression sends oversized foreign audit and ordinary IPC records after a firehose revocation and checks that the existing self-owned record survives. Native regressions cover queue capacity and guest polling when two owners share an alias. Receiving a hosted audit record clears the run loop's caller and scoped storage, secret, filesystem, environment and log authority. An interceptor keeps the context granted by its own dispatch. The checked decision authorizes neither mode to install the audit actor. The native guest poll test checks that the old caller and storage scope are cleared while the audit payload is delivered. At the guest release boundary, both poll and receive recheck that the captured subscription still belongs to the active runtime or invocation and hold the matching durable alias and UID. Cross-owner release additionally requires the initial firehose grant, an enabled current runtime owner profile, and the live group policy. The host holds the resolved profile and directory views while it selects the record, then rechecks the group snapshot, runtime publication gate and cancellation. Hosted interceptor subscriptions keep self-only audit scope. The guest regression revokes firehose permission after queued publication and observes refusal while a self-owned record remains readable. End-to-end proof of the cleared context at every downstream host effect, standalone revocation watcher provenance and durable audit publication retain separate obligations. JSON field projection, serialization, the bus subscription and transport delivery remain integration obligations. The co-located daemon evaluates firehose access against one resolved profile for the signed bearer principal. The gateway carries the fingerprint and registration together through audit pagination and the open SSE stream. A device must match the profile's unique active registration before its scope participates in capability evaluation. A legacy fingerprint-only evaluator grants broad audit access only to a bearer without device authority. A composition theorem ties a foreign SSE payload to that exact live registration and to the capability decision for the subscriber, selected row and `audit:read_all`. A matching subscriber record takes the own-principal path independently of firehose authority. Parsing the HTTP bearer, resolving the current profile, applying group and capability policy, and ordering the result against concurrent revocation remain integration obligations. Losing firehose access still permits matching-principal records at the selector. The HTTP middleware rechecks the original authenticated caller before returning the handler response, then wraps every protected response body in the checked poll driver. The native adapter passes the original HTTP frame through unchanged, including trailers, and preserves the source's size hint. The frame-release proof retains the supplied caller and returns the original frame only if observations before polling and after producing it both allow delivery. An admitted pending poll or a clean exhaustion retains its result. Denial terminates the adapter, with graceful termination for SSE and an error for other bodies so a partial fixed-length response cannot masquerade as a successful end. A self-device revocation may return only a newly constructed empty 204 after the correlated kernel reply confirms durable retirement of the calling device and the gateway has published the fence. The verified kernel comparison matches the confirmed principal, key and registration generation. The native gateway associates the completion with the same request and discards the handler's response before returning the empty acknowledgement. The proof consumer composes the checked driver with expiry and revocation decisions for supplied clock values and fence records. The native middleware supplies the authenticated fields, clock and fence observations and invokes the actual body poll. The final selection of headers or a ready body frame also holds both gateway fence-map read guards and, for UID-bound bearers, the two-way principal directory guard. The clock and both held fence views feed the verified lifetime decision. A contended guard refuses release. The producer and profile callback run outside these guards, so a pending body or a callback that updates authority cannot retain them. For the co-located daemon, a synchronous host callback also retains the kernel retirement read, exact two-way directory binding, and the current enabled profile cache snapshot through selection. A device must match the active registration in that snapshot. Legacy bearers lacking a signed UID use a freshly resolved UID for the duration of each handoff. Hosted pairing now signs both the principal UID returned by the kernel's consumed pairing record and the registration in the v5 device bearer. The production transcript proof establishes canonical claim and owner binding when the owner field contains no format separator. Refresh preserves both fields. Invite and device redemption route successful credential replies through the same guarded response adapter, using the identity authenticated by the issued bearer. Public route admission still relies on token consumption. Existing unbound bearer formats keep their original authority and compatibility path. The verified handoff take prevents repeated callback invocation from delivering more than once. The profile hold orders against cache invalidation and cache-serialized device removal. Ordering against profile writers that publish before invalidating, revocation wakeup for sleeping producers, and the HTTP transport's later socket write remain open. The checked audit SSE selector projects the actor once and returns the exact selected record paired with its firehose requirement. Its contract requires firehose for a foreign or missing actor, even when selection already observed a firehose grant. The native route serializes that record and attaches the paired requirement to the frame. Historical pages use the same checked actor classifier. A private request marker binds the frame stream to the authentication middleware that created the request. The middleware owns the stream before any audit bytes are exposed and rechecks the capability under the live response guards when selecting a foreign frame. A denied foreign frame is discarded, and self events can continue. Ready and keepalive outputs contain no audit entry. Native marker attachment, JSON-to-SSE framing and locking correspondence and final socket delivery remain refinement obligations.

The gateway writer uses a checked monotonic epoch decision. Both the writer and startup reader validate the length of each stored epoch and use the Verus standard library’s specified little-endian conversions. The principal writer constructs the fixed control-namespace record from the literal principal prefix and the validated alias. The startup reader extracts the suffix of an ASCII key with that prefix and passes it to the production principal grammar. The round-trip consumer checks exact alias recovery and successful grammar classification for each valid input alias. For that record address, the writer’s read and CAS retain the namespace, key, original byte expectation and encoded successor. If the previous epoch is already sufficient, the writer keeps the original bytes. If CAS succeeds, it acknowledges the requested epoch. Under either premise, if startup reads those resulting bytes at the same address, decoding yields the acknowledged maximum. On the distinct CAS-error path, the fallback request sets the maximum representable epoch at that address. If that write succeeds and its bytes survive, decoding yields that maximum. For a retained or CAS-updated record the proof consumer supplies the recovered alias and decoded epoch to the poll driver. A matching bearer issued through the stored epoch receives a closed stream. An unexpired newer bearer or one belonging to another alias retains its polled result in the absence of other fences. The fallback consumer checks closure given a matching principal observation. A separate table consumer inserts one decoded row into an arbitrary recovered table, merges recovery with the live table by pointwise maximum and feeds the lookup for the bearer’s principal into the production lifetime decision. The table theorem assumes the key type obeys the verifier’s hash and equality contracts. The native adapter holds the corresponding write lock for each principal or device merge. For every key, the checked merge preserves the larger epoch and retains a key present on either side. The admission consumer proves that a bearer already fenced by a live principal epoch stays refused. The native regression checks older recovered epochs, new recovered keys and live-only keys in both maps. The router regression checks that a near-matching principal remains authorized after reopening and that a malformed second key leaves the live fences intact. For supplied CAS and fallback results, the production classifiers return the successor on success, a retry decision on conflict, or a fallback decision carrying the CAS error. The fallback classifier returns MAX for a successful set and preserves a supplied set error. The proof consumer represents a conflict as an attempt without acknowledgement and pairs the original errors when both operations fail. The Rust adapter awaits CAS, implements the retry loop, submits the tombstone on its fallback arm, and formats both errors. Connecting those async branches and their observations to the checked decisions remains open, along with completeness of key enumeration, actual disk durability, migration, interleaved writers and ordering the entire hydrated state against listener activation. For configured HTTP, pre-bound HTTP and native HTTPS, startup captures both audit subscriptions on the same state before invoking revocation hydration. The checked handoff preserves that state and its captured subscriptions through successful hydration. It calls observer installation with both originals and returns the same state for router construction. Native listener setup retains the resulting watcher tasks through serving. Listener exit stops both observers at their next receive and joins them after any admitted storage and map-publication work. Dropping the serving future signals the same receive boundary without joining it. In the co-located daemon, revocation hydration and each selected principal or device observer effect acquire an owned permit from the kernel work gate before storage access. The hydration task retains its permit until it finishes even when the serving future is cancelled. A native regression blocks the snapshot read, cancels serving, and observes that the permit covers the eventual fence publication. It retains the permit through live fence publication. The daemon may abort listener serving, but the kernel closes admission and drains the counted observer work before closing storage. This uses the checked admission, close and release transitions for the same native counter used by kernel lifecycle work. The standalone listener retains its local observer drain behavior. Abrupt process death, event delivery and storage progress remain native obligations. A hydration error is preserved and produces no serving handle. A native regression supplies a malformed stored epoch to all three entry points and observes the hydration error before serving. The co-located daemon constructs the gateway with the kernel KV, event bus, audit log and kernel session ID in `astrid-daemon::spawn_gateway`. That session selects the historical log; authenticated principal filtering controls disclosure within it. A standalone gateway without a KV can pass hydration when no legacy file exists and provides no durable revocation guarantee. The proof does not establish the durability of the supplied kernel backend. Executor ordering, socket binding and actual listener activation remain integration obligations. The native HTTPS regression from #2516 checks live principal and device revocation over a real TLS listener. Buffered audit delivery remains subject to bus capacity. The checked handoff does not establish that a buffered event is processed before the first request or that live observers can recover missed events.

Standalone gateway audit handling uses the owner from the validated target or sanitized request when the available fields agree. Missing or conflicting owners retain the historical global device cutoff. The gateway ignores the audit caller when selecting the device owner. Startup accepts both the canonical scoped record `device-owner/{owner}/{fingerprint}` and the historical scoped record `device/{owner}/{key}`. The reader maps both onto the same owner and device lookup and retains the higher epoch through the checked table merge. Native audit projection and key parsing remain implementation boundaries.

For native tree KV prefix scans, `projection_range` computes the inclusive lower bound, exclusive upper bound and number of namespace bytes to strip. The checked checkpoint walk starts with an empty map and decodes pages from the supplied root into the requested interval. A page read failure propagates. With an ordered immutable overlay, every projected key retains the requested prefix. For any matching target, an overlay value includes the key and an overlay tombstone excludes it. In the absence of an overlay entry, membership agrees with a page-membership predicate consistent with the decoded leaves and scheduled children. The theorem assumes those decoder contracts and the branch layout. It does not authenticate the supplied root or construct a page-membership witness for an arbitrary backend. Gateway hydration requests the entire revocation namespace once. The native adapter visits keys and values through one captured header and delivers the rows to private staging maps. The verifier binds the request to the same namespace as the writers and checks that row decoding accepts only an eight-byte epoch in that namespace. The native regressions exercise a write committed during traversal and reopen a runtime volume with both principal and device fences and a malformed row in a neighboring namespace. This exercises orderly close and reopen. The theorem still assumes the supplied root, overlay and header correspond to the persisted system owner. The compatibility store path still enumerates and reads separately and rejects a row that disappears. Crash recovery, production refinement of the captured header and body reads, and proving delivery of revocation updates that race startup remain open. A live epoch published after capture and before hydration takes its write lock is retained by the merge.

The co-located gateway uses the kernel-owned principal and device fence maps. Its checked observer policy starts neither audit watcher for those maps. Kernel retirement operations publish directly, and startup hydration joins durable epochs with the same already-live state so a late snapshot cannot clear a newer fence. The production HTTP regression verifies denial after a direct principal fence publication with both observers absent. Standalone gateways retain their audit observers for fence domains without a native owner. Their best-effort audit publications and broadcast lag remain separate proof obligations. For principal deletion, the kernel now reads the exact reserved alias from the UID-bound ownership guard and persists its compatibility epoch before removing the alias reservation. It publishes that epoch into the same live table consumed by its co-located gateway. The shared storage writer uses the checked gateway namespace, principal address, monotonic update and fallback encoding. An error withholds the deletion acknowledgement and keeps the reservation for retry. Failed initialization rollback uses its separate cleanup path and does not add a principal fence. Native regressions exercise successful deletion and refusal to release an alias when its epoch cannot be read. The full ordering under crash, time and backend assumptions, or when a gateway uses a separate live view, remains open. For generation-bearing device tokens, the co-located daemon now supplies a direct lookup of the kernel profile. Once the token passes the epoch fences, the checked gateway adapter passes the signed principal, fingerprint and registration to that lookup. The kernel reads the current resolved profile and checks its active registration. The same lifetime check runs on initial authentication and on subsequent event-stream polls. A replaced registration fails even when its fingerprint remains active. Standalone gateway fixtures can omit the lookup. New co-located invite redemption returns the exact durable UID consumed by the kernel transaction. The UID is signed alongside the alias in the no-device form, and refresh carries the same UID. The co-located gateway uses the shared principal directory to reject a missing alias or a different UID, including when an alias is reused. The verifier checks the signed-owner callback argument and its result. A runtime test exercises the real directory and the refresh route across an alias change. Older unbound bearer formats still rely on epoch fences. End-to-end proof of identity capture, signature parsing, and the entire request from admission through the eventual effect remains open. Complete production refinement still needs the profile cache observation and retirement boundary, in-flight admission ordering, and restoration of authoritative identity after restart.

For gateway-originated management requests, the in-process admin and kernel clients carry the signed principal UID as host-only IPC metadata. Serializing the message discards this field, and management ingress accepts it only from authenticated gateway or native socket provenance. Dispatch carries the UID across the task queue and checks the alias binding before policy resolution and again after the retirement check. The verified consumer binds the callback to the same alias and UID. Capsule-install resume receipts also carry that UID into the durable store lookup while holding the existing administration lock. A kernel regression changes the alias owner while a receipt request is parked on the lock and verifies refusal before any replacement owner's receipt is written. Other effect handlers still need to preserve the admitted owner through their final effect, including handlers that resolve a principal again after an async wait. Ordinary gateway publications also stamp the UID, but their consumers have separate proof obligations.

For admin environment and secret operations, authorization captures the requested alias and its durable UID before the audit await. An operation on the caller's alias keeps the UID from the signed caller. Writers recheck the caller and target after acquiring the administration lock, and use the same target UID for conditional reads and the storage mutation. Listings use one selected UID for the principal scopes and recheck ownership before returning keys. Shared scope uses its system namespace. Refresh tickets are scoped to the selected UID and capsule. Deferred refresh passes that UID to the owner-aware runtime reload path after releasing the administration and install guards. The verifier checks that a different requested alias cannot select the captured UID. The native regression queues a write, changes the target owner, and confirms refusal with both namespaces untouched. The owner-aware reload distinguishes successful activation, absence observed under the view lock, and failure. A runtime published while a refresh waits can therefore prevent acknowledgement if its reload fails. Both setters and deletion use the checked settlement transition. On failure it returns the original error. On success it passes the same UID/capsule key and ticket to the clear callback, which removes only the still-current ticket. The registry, pointer identity and native async storage and activation adapters still need refinement.

Wasm and native MCP activation use the principal UID in the reserved runtime scope for all principal environment and secret lookups. The checked owner transition admits that UID through the directory observation, carries it unchanged to the reads, and releases the prepared configuration only through a second observation of the same UID. The native adapter checks both directory directions and matches the observed alias to the context. A regression replaces the alias during a storage read, checks that the selected namespace remains the original one, and confirms that activation withholds the prepared configuration and onboarding. System and compatibility scope retain the existing principal-to-shared fallback. Native KV observations, the async directory adapter, and the handoff from configuration to runtime activation or external side effects remain refinement boundaries.

Principal runtime replacement holds the load mutex, registry write guard and directory read guard while it swaps the current generation and hands off its routes. System replacement holds the registry write guard and load mutex and uses the registry's current-generation check. Under the registry write guard, both native paths pass the drained predecessor and exact reserved replacement together into the registry writer. The consumer checks that an outstanding viewer, a different current generation or missing candidate readiness leaves the original candidate and its permit in custody. The checked handoff calls retirement, cancellation, viewer resumption, and publication in that order with the respective old and new handles. The owner-binding consumer models the result of each callback and checks that publication follows the preceding stages for those same generations. Native regressions observe the callback order and exact resumed views for principal and system replacement. The principal regression also attempts a concurrent rename before publication finishes. The production callbacks operate on the existing registry borrow, route gates, cancellation tokens, invocation trackers and MCP teardown scheduling. The proof relies on native lock acquisition and callback behavior, including that the callbacks do not reenter the registry or directory. Preparation, process effects before publication, and asynchronous teardown require separate refinement.

Before replacement publishes, the native restart path selects the captured
generation and its installed handle from one registry snapshot. The checked
consumer ties that handle and exact viewer set to the same generation.
Restart retires it under its current authority. The checked retirement step
cancels the selected runtime and each viewer from its snapshot, and carries
that exact runtime, installed generation and viewer list into drain. Restart
then waits for attached principal work, the whole instance and process-monitor
teardown. The locked instance fence
refuses new invocation permits even for principals without a registered view.
Pending candidate cleanup retains its work permit across cancellation. The
same drain deadline bounds the final registry read, even when another task
holds its write guard. A timeout leaves the old generation fenced and the
candidate unpublished. The final
viewer observation returns a checked receipt holding the lifecycle lock and
the drained generation. Producing that receipt requires the same generation's
whole-runtime quiescence evidence. The native read guard enumerates
viewers using the generation carried by that evidence. A timed-out runtime
wait supplies no such evidence. The viewer drain records the selected viewer only
after the timed native wait succeeds. A timeout preserves the earlier
completion list and returns the same error. The checked receipt method invokes the registry
writer only if the current view still matches, passing the exact drained
generation to that write. The checked consumer composes the registry's exact viewer enumeration, the
selection of viewers with no completed drain, and the receipt gate. The same
checked decision computes the pending viewer list from the final registry
snapshot and the completed list. It returns either the publication receipt
or the same lifecycle guard with the exact pending viewers for retry. The checked retry cancels exactly
those pending viewers on the same runtime and copies the identical ordered
list into the next timed drain pass. A missing
or replaced generation cannot use the receipt. An install checks the receipt
against the current view before preparing durable environment release. The
checked preparation passes the exact install route and drained generation
to the native future constructor only on a matching observation. Successful
release carries that exact route into publication. A release error returns
before publication. The same receipt checks the view again under the registry
write guard before publishing. A checked environment-release gate sends
the same install route into the native owner and durable package guards.
A required release that is absent returns an error without invoking those
guards or the publication callback. The install proof composes the release
check with device admission, the owner binding, exact package entries and
a current guarded root. A native
regression replaces the view while the old instance is draining and confirms
that restart leaves the competing generation registered and live. Native joins,
authority observations, and the complete async sequencing remain production
refinement obligations.

Pair-token issuance rechecks the current issuer profile under the administration lock. The durable owner lookup uses the signed gateway UID when present. After storage preparation, the handler checks the same owner again and writes the captured UID into the token record. A queued request whose alias was rebound produces a denial audit row and leaves the token store empty. The verified caller binds the owner lookup to the expected UID and composes with the directory's checked owner selector. Native storage execution and issuance after all asynchronous boundaries still require end-to-end refinement.

The pair-token store uses a machine-checked transfer plan for reserve and release. The plan binds both addresses to the same token hash, keeps the source and destination states distinct, and carries the exact encoded record. Native storage projects that plan into one batch conditioned on exact source bytes and an empty destination. Consumption uses a checked plan for the exact reserved key and bytes, and a conditional delete of that same key. The runtime storage reopen test checks that the reserved row stays unavailable for redemption, another owner cannot consume or release it, and a committed row cannot be restored after a second reopen. Hosted redemption prepares the profile in memory and atomically replaces the exact reservation with a durable activation journal entry for the same token hash. The verified plan preserves the encoded reserved value and the activation payload and selects distinct addresses. Native profile publication acquires the cache’s pairing publication gate before checking the committed journal bytes, holds the current two-way UID binding and retirement guard, and saves only if the current profile matches the previous value. The exact already-published profile is accepted on replay. Unix directory sync and cache invalidation precede removal of the journal entry. Startup runs recovery after loading identities and restoring retirement fences, before serving. An activation with a missing, retired or changed owner or profile stays pending without writing the profile. The reopen regression covers interruption before and after the profile write. Registered-device revocation retires a committed activation for the same owner UID and key only when the exact journal device is already present in the live profile. This admission runs under the administration lock and the same pairing publication gate used by startup recovery and redemption. It performs no profile publication. If the activation cannot be settled, revocation refuses before changing the profile. This orders completed revocation after journal retirement. An authorized request for an unpublished device instead captures the exact matching journal row and rechecks that the device is absent under the current principal profile. A checked retirement plan derives the activation address from the decoded token hash and retains the exact observed bytes. The native batch uses that address for both the byte comparison and the delete. A stale cancellation refuses a replacement record at the same address. A native regression exercises this through two admitted revocations. The publication gate remains held from the absence check through the conditional delete. A journal commit takes that gate, so cancellation can reselect the unique owner and device row before deleting. If a sibling activation appeared since admission, cancellation refuses before removing either row. The separate reply and audit method leave registered-device revocation fences untouched. A regression starts with an already-published profile and unfinished journal, revokes that device, and runs recovery again. Filesystem durability, competing profile writers outside the cache lock, and the disposition of conflicting recovery records remain refinement obligations.

For historical audit pages, the production filter and append operations are checked. At each examined candidate, a positive firehose decision honors the principal filter passed to pagination, including an unrestricted query. The handler retains the initial post-read principal scope for the request, following #2506. If initially self-only, the verified binder returns the caller's principal without consulting the requested filter. With initial firehose access, the binder preserves the parsed principal, unrestricted selection or parse error. A checked consumer composes that binding with a later firehose decision: a grant cannot widen a self-only request already in progress. Initial firehose authority can still narrow during pagination. The resulting page carries a firehose requirement into HTTP response handoff if any rendered actor differs from the subscriber or if an emitted cursor represents a foreign or unrestricted scope. The checked predicate classifies an individual output actor or cursor scope. The native adapter attaches the requirement if any output needs it. At the synchronous response or frame handoff, the co-located adapter holds the group administration, owner and profile guards and checks the required capability. It applies device scope when a device authenticates. A standalone adapter samples its capability probe at handoff. Self-only output and an empty page without a cursor have no additional capability requirement. The page theorem proves the exact ordered sequence of admitted rendered records under any sequence of observed decisions. It compares the record's actor with the principal filter and preserves the record's target and payload. A later narrowing can suppress subsequent records while earlier admitted records remain buffered. The production query predicate and the page theorem enforce inclusive timestamp bounds and exact method matching on the rendered record. The checked size parser rejects requests above 1,000 and assigns 100 to zero or omission. The page theorem retains the first matching records up to that limit. For a sequence of stable-filtered rows, the checked production cursor transitions resume strictly after the first matching identity and reject a missing anchor. Legacy cursors count every row in the contiguous timestamp run, including hidden rows, and resume after the requested offset or at an older timestamp. The composed scan accepts each snapshot position with its optional rendered record and observed scope. The production query filter preserves the complete matching record. Non-renderable and out-of-query records leave cursor position, scope, capacity and continuation unchanged. For each remaining candidate the production buffer checks scope narrowing before cursor or capacity decisions. A widening or a missing identity anchor refuses the entire result. The composed scan proves the exact bounded row sequence and optional continuation tuple, including the last admitted identity, timestamp, raw offset, and scope. The buffer counts each stable-filtered candidate in its contiguous timestamp run before cursor or visibility filtering. The handler obtains the page through the checked finish operation, which returns no page for a still-missing anchor. The production traversal pops the session snapshot from last to first, including records with identical timestamps. Its ghost trace pairs every continuing step with the corresponding input and permits a terminal result only at exhaustion or the first stop or refusal. The scan theorem now uses that traversal. The theorem starts at the vector returned by storage. The current backend reads legacy IDs first, then unseen IDs from sorted session-index keys containing a fixed-width reserved sequence. Ordering across concurrent writers, recovery of that index, and consistency throughout the asynchronous read are storage obligations. Each scan uses one fixed method and time window. Continuation tokens do not bind those filters. Changing them between requests can skip or repeat records with a legacy offset cursor. On an unchanged snapshot, a visible identity anchor resumes strictly after itself, so newly matching records before that anchor are skipped. An excluded anchor makes the request fail. Scope widening is observed only at the next eligible record. Cross-request query continuity and unsampled changes are outside this theorem. The HTTP adapter supplies candidate identities, optional rendered records, timestamp and method projections, and policy observations. Cursor text parsing and encoding, the caller-to-session binding, JSON projection, refinement of the native requirement attachment and release guards, and authorization at final socket transmission remain open.

At the session-index read boundary, `KvAuditStorage::get` checks the decoded entry ID against the requested primary ID. `session_entry` then checks the returned record's session against the requested session. Both use `Index::bind` with the native coordinate projection. The composed lookup theorem preserves absence, returns the original record on a double match, and refuses either mismatch. Its inputs are the requested IDs and an optional decoded row. Authenticating the stored bytes, completeness of the session index, snapshot consistency, and the mapping from the caller's authority to the requested session remain separate obligations. This theorem does not establish disk integrity.

The replay theorem covers the callback arguments and result classification in `Projection::install`, `read_after_conflict` and `confirms`. The asynchronous `install_projection` adapter calls these three operations. The table lists its native callers.

| Execution path | Fields sent through `install_projection` |
| --- | --- |
| Replaying an append intent | Session sequence, chain head, chain metadata, global metadata |
| First attempt to commit an append intent | Session sequence |

For these table entries, the write callback receives the supplied namespace, key, expected bytes (including absence) and replacement bytes. A failed compare-and-swap requests a read at the same namespace and key. A successful swap or an exact byte-for-byte match on readback permits continuation. That match establishes the observed value only. Writer identity depends on serialization and recovery. Forward chain-head and metadata writes perform their own compare-and-swap and can fail on conflict without reading back. Entry and commit-marker writes, intent decoding, the selection of projection fields, asynchronous backend behavior and persistence ordering remain separate obligations. Issue #2511 tracks mixed-writer session sequence allocation.

Device revocation also crosses the HTTP boundary. The kernel rechecks the captured registration and removes it through the same pairing publication guard while holding the admin write lock. The checked retirement sequence carries the original owner, UID and registration from live publication through the result of native marker persistence. Only native persistence success starts the compatibility write for the same subject and requested epoch. Only compatibility write success and publication of its returned epoch release the subject for removal. The native adapter supplies the storage results and retains the pairing publication guard through removal. For an authorized removal, a checked comparison requires the authorization's alias and UID to match the fenced subject before the native directory and caller-policy guards are re-entered. A native call without captured authorization instead rebinds the fenced UID directly under the directory guard. Regressions change the binding after both writes, exercise each removal path, and confirm that the profile remains unchanged even if the replacement owner has fresh authorization. A failed write withholds acknowledgement and leaves the profile registration available for retry while keeping the scoped live fence in place. The co-located gateway reads the kernel’s same live table and hydrates its scoped rows before serving, so that path needs no device audit subscriber to authorize fence writes. The legacy compatibility address pairs the validated alias with the fingerprint because an older bearer cannot name the UID or registration. Verus checks the address encoding and proves distinct separator-free aliases produce distinct addresses. The production bearer check passes the held map to the checked lookup. Its theorem assumes the supplied map satisfies the standard hash-map and hasher contracts. The checked lifetime decision combines the supplied clock, caller, principal map and device map. It obtains the alias from the original caller and checks expiration and both applicable fences before allowing admission or response selection. The device writer proves that publishing an epoch preserves any higher fence at the same address and leaves every other address unchanged. A checked consumer composes publication at the owner's address with denial of a device bearer issued at or before that epoch. The native adapter still supplies the principal spelling, clock, conforming maps and their lock guards. The proof that daemon wiring supplies these views over the kernel's actual shared maps remains open. Under those premises, the lookup refuses an issuance epoch at or below the entry at the exact owner and fingerprint address. It also checks the historical global entry for fingerprints without a slash, so a scoped storage address cannot be read through the legacy path. A gateway regression uses the real compatibility writer, publishes its returned epoch, loads the stored rows into a fresh verifier using the same signer, and checks that the affected bearer is refused and a peer with the same fingerprint remains live. Publishing a historical global row then refuses the peer as well. Modern hosted bearers remain bound to the durable UID and exact registration by their separate admission checks. Previously persisted fingerprint-only rows still deny older bearers globally because their owner is unrecoverable. On the separate gateway acknowledgement path, a failed CAS attempts a scoped durable maximum tombstone and withholds HTTP success. If the fallback also fails, only the live fence is available. Standalone audit observation and complete crash and clock refinement remain open. Before building a successful revocation reply, the production removal handoff checks that the session-drain receipt names the exact owner, fingerprint and registration generation. The checked handoff requires permission to call the directory barrier only when that match succeeds, then confirms the exact path retained by the published removal and returns the original receipt. A regression supplies real drain receipts for another owner and another generation and checks that neither can invoke the barrier. On Unix the profile adapter retains a directory descriptor through the read, staging-file preparation, relative rename and final directory sync. The Unix writer also retains the synced staging-file descriptor through the rename and checks that the final name denotes that same file. Confirmation checks the named directory and published file against their retained device and inode before and after syncing the same directory descriptor. A regression replaces the profile with a new inode containing identical bytes and checks that confirmation refuses it. The checked staging sequence carries the original file handle through data sync, rename and final-name verification. Its error contract distinguishes a failed post-rename verification from earlier failures. The new bytes may already be present after a post-rename verification error. The kernel withholds the removal receipt and invalidates the cached profile on that path. A regression replaces the named directory after the write and checks that confirmation refuses it. The checked barrier proves the argument and result sequence. Native directory resolution, the final name-relative rename, OS durability after power loss, session-lock correspondence and wire transmission remain obligations. Windows retains the existing private-file replacement contract. The self-revocation exception releases only a fresh empty HTTP 204. The middleware consumes the response's private completion marker and calls the checked selector with the original request marker and the native pointer-identity comparison. The checked consumer refuses absent or foreign markers and returns exactly the empty acknowledgement value on a match. The gateway now constructs its private marker only from the original HTTP request retained by a checked retirement selection. The selector requires the echoed key to match the requested key and requires both the caller's alias and fingerprint to match that target before honoring the kernel's self-retirement flag. After the correlated reply, the standalone gateway must publish the target's fence successfully. Both gateway modes then check that the exact owner-scoped live fence covers the original bearer's issuance epoch. An absent, stale, or different owner's fence withholds the special acknowledgement. The checked consumer composes the original request and target selection with the exact scoped lookup and refusal on a failed publication. The kernel attaches the confirmed alias, durable owner UID and exact retired generation to the same correlated admin envelope as the fingerprint. The extra evidence is present only after the checked drain and durability handoff. The gateway compares the evidence with the original caller, including matching the UID when carried by the bearer and matching an explicitly generationless retirement for a legacy bearer. A reply with only the historical self-retirement flag cannot activate the exception. The checked standalone cutoff decision uses the original bearer's issuance as a minimum only when this exact retirement subject matches. A consumer checks that composition, and the runtime uses the selected cutoff for the standalone publication. An invalid pre-epoch clock requests the maximum fence and returns a failure even after publication. Native receipt construction, serialization and decoding, gateway map and lock wiring, and final socket transmission remain refinement boundaries.

Both bus-direct gateway clients require native reply publication authority before selecting any response. At boot the kernel retains a private publisher for its event bus. The bus adds its own stamp only after matching that publisher to the configured authority and strips inherited stamps on every ordinary, guarded, or reserved publication. The stamp is absent from serialized events. A checked selector preserves the original bus identity on a matching publisher. The gateway's administrative IPC client also checks the expected kernel session ID, exact response topic and original request ID. The kernel-operation client carries its request correlation in the exact response topic and checks it with the expected live session ID. The checked selector requires all three to match before decoding the same immutable payload that supplied the echoed ID. Its checked consumer establishes that a selected result comes from that payload and rejects missing or mismatched IDs. The native adapter obtains the ID and decoded body from the same raw JSON value. The native UUID generator, request-to-topic mapping, process-local pointer equality, boot custody of the publisher, and JSON decoding are outside the theorem. Native socket uplinks have their own reply path.


## Capsule grant-on-use ownership

The dispatcher samples a grant offer before resolving the capsule match. Its
ordinary and reserved paths carry the same typed principal UID and request
owner through audit and delivery. For signed local socket and remote gateway
requests, the UID must equal the earlier host-attested transport UID. An
internal unstamped request may sample the live directory when it has an
authenticated request owner. The grant handler binds the host-only UID to the
pending offer. Under the administrative writer lock, the profile mutation
holds the live directory binding and requires its alias to equal the one on
the original offer. A rename or rebinding requires a fresh approval. The
checked composition passes the original capsule operand to the writer only
after the UID and alias checks. The verified writer passes one selected profile
path to the strict reader and, when the exact capsule changes the grant set,
passes that same path and the changed profile to the save adapter. The
reserved-dispatch and queued-writer regressions check the native boundaries.
The approval response must match the offered transport, device fingerprint and
registration, and an external response must carry the same authenticated UID.
The gateway request stream uses the same checked authority predicate before
showing the offer to the bearer. A gateway regression checks the stamp on a
reply that the same bearer produces and refuses a changed registration.
Under the writer lock the kernel holds the principal retirement and directory
views. For a keyed response it also holds the durable device fence view and
checks the exact registration in the loaded profile before the mutation.
Verus composes responder correlation and the live device-fence selector. A
native regression publishes the retirement fence while a grant awaits the
writer and refuses the effect even though the profile still lists the device.
External replies also require a host-only receipt bound to the exact topic,
request, decision, reason, transport origin, source, principal UID, owner and
device registration. Native ingress and signed Wasmtime attach a weak receipt
for the original connection. The gateway uses one authenticated bearer to stamp
the envelope and capture the expiry and revocation scope. The event adapter
requires equality to that stamped envelope at attachment and at use. A signed
bearer regression substitutes the principal, UID, owner, fingerprint and
registration at both points and checks device revocation after attachment.
The profile writer takes either scope
after waiting for the administrative lock. It holds both close and retirement
guards on the original native connection, or bearer fences, during the
synchronous write. The gateway fence read guards
are acquired without waiting, and the guarded callback does not enter gateway
revocation or session management. Disconnect or expiry before admission
denies the grant. A synchronous write that has already entered its live scope
can finish. The checked composition rejects changed envelopes,
closed or retired sessions, and expired or fenced bearers given faithful
observations. The proofs assume correct path resolution, profile decoding,
native lock correspondence and atomic persistence. The terminal result
carries the offer's request owner, device stamp and external transport UID.
Native queue admission requires the exact result topic and payload request,
kernel source, stamped and payload owner, and envelope and payload principal.
The existing recipient selector checks the captured UID and device generation.
A composition checks both selectors and the queue-to-writer UID lookup. It
covers missing UIDs, keys and generations with the same explicit rules as the
production adapters. The native handoff checks the frame UID against the
captured connection and the live directory lookup before framing. Each
socket poll then uses the configured daemon's live UID and device scope for
that same connection. A native queue regression changes the source, correlation,
owner, principal UID, device fingerprint and registration independently.
The kernel regression inspects the delivered failure event after the original
connection closes while waiting for the writer. It confirms that the
replacement connection did not change the result's address.

Grant results use a dedicated native handoff. The ordinary publisher, guarded
publisher and reservation path reject both a typed result and the reserved
topic family. Dedicated native observers receive an intact kernel envelope
for a signed native origin with a UID and device key or for the existing
system-origin socket path without a transport UID. A gateway approval reply
keeps its existing HTTP acceptance response. The runtime no longer broadcasts
the terminal grant result for that caller. The checked handoff permits only
the native transport and an exact envelope. A bus regression tests native
and system handoff alongside empty ordinary broadcast, exact and wildcard
guest routes, synchronous observers and the ordered inbox. The native queue
regression exercises the dedicated observer, and a system-origin result
still serializes for the standalone socket client. Native observer
registration and the guarded socket poll remain production integrations.
The synchronous approval decision and applied-change audit append both use
the original pending grant's captured UID in format v2. The signing request
carries that UID across chain-head acquisition and all signing retries. The
checked selector preserves the captured UID without consulting the current
alias. The native regression reassigns the alias after terminal result
handoff and before the applied-change append, then exercises a refused
write for the old UID. All three signed entries retain the original UID and
verify in the log under the historical alias. Format v1 retains its
alias-only signing format. Buffered denials and timeouts keep the pending
request's captured UID through the host-audit queue and all batch retries.
When one bounded loss slot combines calls with different attribution, its
entry deliberately has no UID and cannot acquire the alias's current UID
at signing. Each lost call with a captured UID commits to that UID in its
ordered digest. Calls without a captured UID keep their original digest.
The checked selector keeps mixed attribution unresolved. Native regressions
cover denial and timeout after alias reassignment, mixed loss without a new
queue slot, and signing a deliberately unresolved batch entry. Audit
visibility across alias reuse, joint crash recovery of the profile and
audit log, and a gateway delivery channel for terminal results remain open.
A pending approval is process-local.

## Hosted management IPC inventory

For a tagged administrative request, the kernel checks that the exact inbound topic names the operation decoded from its body before invoking caller authorization or dispatch. When runtime work admission is available, the kernel awaits the normal audit append for a mismatch denial before sending the correlated rejection. The denial includes the received and expected topics. Audit storage failure does not permit dispatch. Gateway and native admin clients and the kernel audit method share an exhaustive operation mapping with compile-time rejection of duplicate suffixes. Verus checks that the ingress selector returns the original request, including all target data, only after exact topic equality. Topic construction, Serde decoding, native authorization and individual effect handoffs have separate refinement obligations.

The request bus has two management subscribers. The kernel subscriber decodes
20 variants of `KernelRequest` and the separately decoded projection diagnostic. The admin subscriber decodes 48 variants
of `AdminRequestKind` and the separately routed derived-principal request. The table lists the methods to account for at the
effect boundary. A read also has an effect when data leaves its owner's
domain. The authority for a response must cover its recipient.

| Subscriber | Effect family | Request variants | Target or state the proof must bind |
| --- | --- | --- | --- |
| Kernel | Package publication and recovery | `BeginCapsuleInstallBatch`, `InstallCapsule`, `FinishCapsuleInstallBatch`, `GetInstalledCapsuleIdentity`, `GetCapsuleInstallResumeReceipt`, `PutCapsuleInstallResumeReceipt` | Owner UID, archive digest, installed generation, batch member and durable receipt |
| Kernel | Runtime lifecycle | `ReloadCapsules`, `ReloadCapsule`, `UnloadCapsule`, `RemoveCapsule` | Captured runtime generation and owner, including optional state purge |
| Kernel | Workspace changes | `PromoteWorkspace`, `RollbackWorkspace` | Workspace owner, source generation and resulting directory state |
| Kernel | Runtime visibility | `ListCapsules`, `GetCommands`, `GetCapsuleMetadata`, `GetCapsuleMetadataForPrincipal`, `GetAgentReadiness` | Caller-visible runtime set and recipient of the response |
| Kernel | Daemon operations | `Shutdown`, `GetStatus`, `ApproveCapability` | Daemon shutdown, status recipient or exact pending approval |
| Kernel | Projection diagnostics | `ProjectionNameDiagnosticV1` | Caller UID, requested native projection policy and private diagnostic output recipient |
| Admin | Restricted principal derivation | `agent.derive` | New target principal, bound source UID, selected capsules and state, and delegated egress |
| Admin | Principal management | `AgentCreate`, `AgentDelete`, `AgentEnable`, `AgentDisable`, `AgentList`, `AgentModify`, `UserPrincipalList`, `UserPrincipalClaim` | Principal alias and UID, source and target of inheritance, ownership and retirement |
| Admin | Quota and usage | `QuotaUserList`, `QuotaAssignUser`, `QuotaSet`, `QuotaGet`, `UsageGet` | Resource ledger owner and assigned user |
| Admin | Environment and secrets | `EnvSet`, `EnvSetIfAbsent`, `EnvList`, `EnvDelete` | Owner, capsule, key, kind and visibility of returned data |
| Admin | Distribution policy | `DistroLockGet`, `DistroLockSet`, `DistroSelfGrant` | Lock owner, desired distribution and policy revision |
| Admin | Groups and capability profiles | `GroupCreate`, `GroupDelete`, `GroupModify`, `GroupList`, `CapsGrant`, `CapsRevoke` | Group definition, affected principal and capability pattern |
| Admin | Capability tokens | `CapsTokenMint`, `CapsTokenRevoke`, `CapsTokenList` | Token owner, audience, scope and durable grant state |
| Admin | Enrollment | `InviteIssue`, `InviteRedeem`, `InviteList`, `InviteRevoke` | Invitation owner, redemption input and durable consumption |
| Admin | Device pairing | `PairDeviceIssue`, `PairDeviceRedeem`, `PairDeviceList`, `PairDeviceRevoke` | Issuing principal and registration, requested child scope, redeemed credential or revoked registration |
| Admin | Audit | `AuditStats`, `AuditPrune`, `AuditHealth`, `AuditHeads`, `AuditExport`, `AuditAnchorMark`, `AuditAnchorStatus` | Selected chains, exported entries, prune boundary and anchor |
| Admin | Storage mounts | `StorageMountIssue`, `StorageMountStatus`, `StorageMountSync`, `StorageMountRevoke` | Mount owner, mount identity, sync target and revocation state |

Guest process execution has a separate native storage-projection effect path;
it is not an `AdminRequestKind` variant and therefore is not counted by this
management wire inventory. After process admission, the host passes the
invocation's admitted storage UID to `ProcessStorageMountBroker::mount_for`.
For a pathless workspace or home, the kernel binds that UID to the selected
workspace branch, prepares the acting principal's private home (and Fleet
shared root when applicable), creates a private process mount root, and issues
workspace, owner-home and optional Fleet-shared leases. It then launches one
native provider per lease with a parent lifetime identity, control token,
mountpoint and callback endpoint, and caches the resulting projection by UID,
owner, branch and access mode. These are filesystem, credential, listener and
child-process effects reachable from a guest process call even when the
requested child has not yet started. The checked UID selector alone does not
authorize or refine this effect fan-out.

The required production refinement must bind the admitted UID, selected
branch and owner to every prepared directory, issued lease and provider launch;
show that a partially launched projection cannot be handed to a guest; and
account for cancellation or failure after each lease and child-process effect.
On last close or retirement, it must establish the ordered stop/reap,
confirmed unmount, lease revocation and private-root cleanup for the exact
projection. For abrupt daemon exit and restart, it must show that old provider
credentials and callback endpoints cannot regain authority and that any
remaining native mounts or private roots cannot be reused as a new projection.
The source audit has not yet established complete startup reclamation of
process-projection resources. The native provider parent-liveness checks and
the callback restart regression are evidence for narrower boundaries, not
this whole lifecycle claim.

The native mount callback keeps each reply bound to the lease that
dispatched it. The reply cursor advances by the accepted byte count and
offers the frame length before the body. A checked consumer proves each
accepted count extends a prefix of the original frame and that flush
requires a complete frame and an open work gate. The expiry consumer
shows that even a completely written credential refusal cannot flush
after a failed live-deadline observation. The native regression pauses
the first flush, expires the deadline while the gate remains open, and
checks that the pending flush is denied without polling the writer again.
The native clock, lock and transport behavior remain refinement assumptions.

The `hosted_management_inventory` integration test reads the supported method
names from both production Serde decoders, adds the explicitly declared diagnostic method and derivation topic, and compares each subscriber with the table. Each method occurs once and has a target obligation. This checks
wire coverage; the handler and sink refinement obligations are tracked separately.

For `AgentEnable` and `AgentDisable`, admission captures the caller binding, target alias and UID, and requested enabled bit. An unregistered alias is allowed only for the reserved bootstrap principal. The native handler holds the administration lock and the directory read guard while checking the caller binding, rechecking admitted and current policy including device registration, and loading and saving the exact target profile. The checked write gate requires the policy callback to have succeeded and the captured and current target UID bytes to match. It supplies the admitted alias and enabled bit directly to the write callback. A missing caller binding or failed policy check cannot authorize a write or a mount drain. A consistently rebound target cannot receive a profile write; after a successful policy check, a disable can still drain leases for the captured requester. An inconsistent directory observation fails closed before either effect. The native directory locks and private profile I/O remain refinement boundaries.

For `AgentModify`, the same checked write gate carries the admitted group and capsule delta. Admission captures the whole delta and execution refuses an altered delta. The guarded preparation reads the profile with the admitted caller and target still bound. Package inheritance and projection use the admitted target UID, the inherited package publication rechecks the alias under the directory guard, and the final guarded save refuses a changed profile or a changed caller or target binding. Deferred warmup uses that UID, and inventory publication rechecks it at emission. The admin router owns admitted work independently of the HTTP waiter. Before inherited package work begins, the handler records the owner UID, capsule IDs, attempt and exact before and after profiles. Each inserted environment field and its undo row share an atomic owner-scoped KV batch. Package publication retains attempt custody in the same owner-root update. The profile replacement is confirmed before normal journal cleanup. Startup reads the live UID’s durable profile and uses the checked recovery selector. It keeps the package and environment for the exact after image, rolls back the attempt for the before image, and refuses an ambiguous image. Recovery passes the observed bytes and exact undo row into one conditional cleanup batch and never applies a profile from the journal. The native identity directory, KV durability, Unix and Windows profile persistence, and rollback of native cache projections remain refinement boundaries. Async guest effects and complete hosted sink refinement remain open.

The `InstallCapsule` route has effects before durable package publication. `kernel_router/install.rs::stage_env_values` validates the proposed values against the selected manifest, binds the target alias to its admitted UID, and writes the selected Agent and Shared environment scopes. Its explicit error paths can attempt compensating writes. The scoped install task now owns compensation through waiter cancellation. The package and environment journal covers their conditional recovery after process loss under the native durability assumptions below. The installer stages the target directory and may call `astrid-install` or `astrid-upgrade` on the selected WASM component before publishing the package. That one-shot engine uses the common kernel linker with a separate host state, an admitted logical home and KV view, and a native target directory for the hook workspace. Its available imports and host-owned resources require refinement for that configuration as well as for a live capsule.

The install router captures the durable caller and target UIDs before awaiting policy or audit. For the caller it checks the signed UID when present. Self-targeting reuses that UID. Lease creation, reservation, completion and finish compare both aliases and both UIDs using the production Verus matcher. A consumer rejects either same-alias, different-UID replacement. Durable completed-member verification uses the recorded target UID, and the router rechecks the live bindings before acknowledging the result. The installer passes its captured target UID through environment access and package work. These checks observe the live directory at admission and acknowledgement. Atomic exclusion against caller retirement and authenticated-device revocation through the whole install remains open.

The hosted installer retains the original authorized caller profile, group allocation, exact device stamp and both principal UIDs. It observes those inputs again at environment staging, on the native package worker before staging, before the hook, and before materialization and catalog commit. The worker refuses an invalidated profile, a different group allocation, retirement or a matching native registration fence. The package commit passes the same target UID into the production checked gate and the durable registry callback. For device-stamped requests the check registers the exact authenticated key generation in the device-session retirement registry. The blocking worker retains its receipt independently of the async waiter. The hook and combined materialization and package commit also obtain boundary-specific receipts. The checked gate retains the issued receipt through the callback and passes the checked owner. Compensation uses the original conditional snapshots even after authority is lost. For the native tree backend, environment staging acquires admission inside the detached worker that applies the atomic KV batch. The checked write gate retains the receipt through the same owner and batch even when the async waiter drops. The in-memory backend acquires admission on the calling task and applies the complete batch in that poll. Other KV implementations refuse this operation unless they implement admitted batches. Signed native-socket installs bind the admitted connection to the exact management envelope before public bus delivery. The authority is skipped on serialization, and the kernel compares the topic, payload, origin, source, principal UID, device stamp and request owner at consumption. A queued authority holds a weak connection reference. The production checked decision refuses the receipt when its connection is closed or its retirement signal is set. On success the adapter clones the original retirement receiver under the connection close lock and the watch read guard. Dropping the connection closes its own authority under the same lock without giving a retained effect the ability to admit more work on that connection. The registry waits for admitted receipts, including work that survives cancellation of its async caller. The kernel refuses signed native install requests whose original authority is missing and uses the original connection's receipt at the native package and environment boundaries. This transition trusts native allocation identity, mutex exclusion and watch-channel behavior, and host construction and consumption of the envelope. Profile, group and directory checks remain observations. Complete batch coordination and recovery of individual hook effects remain open.


For a durable directory publication, the installer authenticates the complete
canonical archive, metadata and authority tuple before replacing the projected
package and writing its registry batch. The commit returns a receipt decoded
from its own batch's four named entries. The checked decoder requires exact
names and preserves their file IDs in the archive, metadata, authority and
installation roles. It does not reread a later catalog generation to invent an
install receipt. An idempotent byte-identical retry returns the original
observed receipt. The hosted install route prepares only the package named in the receipt. It
reads the verified package for the captured UID and capsule ID and uses its
authenticated projection as the input to initial load or replacement.
Preparation and readiness obtain fresh permits. For first registration,
shared-view attachment and replacement, the kernel holds the runtime registry
write lock, admits the original install authority again, pins the target alias
to its UID and guards the four package entries at the observed durable root.
The checked consumer composes effect admission with the four receipt entries
and rechecks the root in the writer critical section. A changed installation
marker refuses publication even when the same bytes were reinstalled. Native
tests interpose changed authority or package state after a candidate has been
prepared and check that it neither opens its route nor displaces the prior
runtime on replacement. First activation also refuses a competing runtime
that appears in the initially vacant view. Rejected candidates are cancelled
and unloaded.
A new durable shared-system view selects a concrete live runtime by capsule
ID, artifact key, system scope and the package provenance captured when the
runtime was built. Its archive, metadata and authority objects must equal the
viewer's. Each owner's installation marker must match its own verified
receipt. In the native path, the registry write guard keeps the selected
instance live, the directory read guard retains both alias-to-UID bindings,
and a single durable writer guard retains both roots through the view update.
Verus checks the filtered runtime selection, fixed-entry comparison and
root-pair condition separately. The consumer checks that the selected runtime
generation reaches the guarded callback unchanged. The lock composition and
synchronous host resumption remain native refinement obligations. The hosted
loader uses the composite capsule, whose Wasm resume path only updates
in-memory invocation and cancellation state.
An unbound workspace package can reuse an unbound runtime under
the workspace compatibility rules. A durable package with different metadata
or authority files is refused even if its executable hash matches. Existing
dependent views during system runtime replacement, inventory refresh hooks,
readiness host effects before publication, native progress after an admitted
gateway source poll, and durable environment reconciliation after failed
activation remain open.

An unpublished initial or replacement candidate now owns its runtime, a
kernel work permit and the admitted install device permit from before runtime
construction and engine load. The candidate records readiness only after its own
activation and readiness wait succeed. The Wasm shared wait clones only receivers
that match the requested generation. Its checked progress state selects the next
outstanding receiver and advances by one after a successful observation. A failed
observation preserves the observed prefix and the adapter reports a crash. The
adapter returns ready when the prefix reaches the full receiver count. Tokio
watch delivery and shared timeout arbitration remain native assumptions. The
checked candidate publication gate starts pending, enters the activated
state only after the candidate’s activation succeeds, and advances to ready
only after its readiness observation succeeds. An activation error, failed
readiness, or cancelled wait leaves publication unavailable. The checked
ownership transition retains the runtime and permits on refusal.
For a ready candidate it transfers the exact runtime to the synchronous registry
operation. On normal rejection the slot retains the
returned runtime and its original permit. The native registry's rejection
contract supplies that runtime. Trusted synchronous registry and lifecycle
callbacks must return normally for this ownership argument. An abandoned candidate
retires its delivery routes and requests cancellation before transferring
unload to a task on the captured kernel executor that retains both drain
permits. Dropping the activation
future or the explicit cleanup waiter leaves that task owned by the runtime
work fence. A regression holds unload open and independently observes that
kernel close and originating device retirement both wait. The Wasm unload
uses a checked selection and release step on its run-loop and process-service
join handles. The step retains the full stack on Pending and removes exactly
the selected last handle on completion. A cancelled waiter leaves the pending
handle with the engine. The native adapter relies on Tokio's join completion
to witness that the selected task and its owned Store have exited. The
checked completion gate requires both queues to be empty before the engine
runs the final persistent-process sweep and clears the readiness and activation
channels. Finalization takes the exact owned registry at most once, dispatches
that registry to the native sweep and then resets the engine's channels. The
registry sweep detaches its entire map before dispatching the owned entries.
Replacement quiescence checks completion of every captured Store-owning run
worker before pool retirement and process drain. The verified scan returns
success only after every indexed handle reports completion. Native Tokio
task observations supply the completion evidence.
The Store pool slot supplies a borrow to retirement and remains available
if its waiter is dropped. The checked release clears the slot after the
native waiter observes retirement completion. A native regression cancels
unload at this boundary and retries against the same pool and eviction task.
Pool retirement samples the same eviction handle before permitting any idle
Store release. An incomplete observation retains the queue and yields before
trying again. The checked queue transfer then replaces the pool's idle queue
with an empty queue and gives cleanup the exact former queue to drop outside
the mutex. Native Tokio completion and Store drops remain assumptions.
Native signal delivery and child exit remain separate obligations. The verified transfer covers the
candidate slot and permit; the existing verified work fence covers close and
drain counting. Tokio scheduling, engine teardown including process
descendants, and joining everything after a crash remain native obligations.

After a replacement publishes, a tracked task takes the exact retired handle
before audit or any other await. Its checked submission passes the retired
handle, kernel work permit, device admission and exclusive-acquisition callback
to the same native task adapter. If exclusive access is delayed, the restart
reports cleanup still running after the existing observation window. That
window does not bound the cleanup task or release its kernel work and, for
install activation, device admission. The task holds the retired generation
until its outstanding references leave and unload returns. The checked result
classifier reports clean only for a successful cleanup join with successful
unload. It preserves engine errors and passes a task join error to the native
decoder. An elapsed observation window reports lingering. Native tests
exercise each outcome and cancellation of a replacement caller. If the
caller reaches the optional restart hook, the checked handoff passes the
exact installed handle returned by route publication to the hook constructor.
The native invocation applies its own runtime admission. Its checked
principal selector uses the loaded owner for this callerless hook and
defaults only when there is no reserved owner. The same selected principal
flows into invocation tracking and the profile checks. The checked tracker
handoff binds the original tracker and principal. A tracked refusal stops
the invocation, while an absent tracker permits the existing untracked path.

For explicit removal, the verified scope selector applies the full-runtime
fence to the exact removed handle only when the registry selected teardown.
The shared-view case retains the same runtime and quiesces the departing
principal. A tracked task holds the keyed view fence through quiescence,
applicable exclusive unload and affected-view inventory refresh, including
when the initiating waiter is cancelled. The native application of the
fence, task liveness, release of native references and successful exit of
descendant processes remain obligations. Durable removal and purge are
separate effects and still require proof through errors and restart.

The HTTP gateway binds the verified bearer to the exact in-process
InstallCapsule envelope. The receipt captures the signed subjects and their
lifetime without retaining token bytes. Serialization discards this receipt.
Hosted HTTP installation requires a bearer bound to the immutable principal
UID and, when a device is present, to its exact registration. The kernel
refuses a gateway install if the original receipt is absent or stale. At each
existing install-effect admission it holds both caller and target directory
bindings, the original caller profile and the applicable native device
fence while re-observing the original bearer expiry and gateway fences.
Device-scoped effects use the exact registered session drain and unkeyed
effects hold a principal drain receipt. These receipts let retirement wait
for admitted work. A later effect needs new admission, including a new
bearer check. The verified envelope predicate compares the projected route,
payload, subject and request owner. A consumer composes the envelope match,
distinct caller and target binding checks, bearer clock and fence checks,
and the retirement decision with the exact target passed to the existing
install admission. Native provenance and projection, wall-clock and lock
correspondence, effects within an already admitted hook and the native
durability of recovery still require separate evidence.

A GitHub capsule install takes its initial metadata destination from the
requested repository and selects one asset from that response. The gateway
checks the concrete parsed HTTPS URL before each request, keeps metadata and
asset redirects in their own endpoint sets, and bounds the redirect chain.
The production predicate admits the release CDN only after a redirect. The
HTTP client has automatic redirects, retries and environment proxies
disabled. Every request or body poll runs under the current install
capability, exact principal binding, and original signed bearer lifetime.
A device-bound bearer also requires its exact live registration and holds
the matching durable native fence view. An unkeyed bearer has no device
registration and still holds the principal retirement and bearer fences. A staging worker rechecks the same authority and the waiter's
presence before accepting the exact name and bytes. Once admitted it owns
the temporary directory through file creation. The host-only authority
closure attached to the install envelope owns a reference to that
directory. Receiving the event before aborting its HTTP waiter preserves
the staged bytes until the last receipt reference is dropped. The verified
consumers compose the metadata and asset destination checks, applicable
device retirement, bearer handoff, and worker cancellation decisions.
The native directory lifetime is exercised by the deferred handoff test. GitHub's metadata and redirect provenance, DNS/TLS and transport
progress after an admitted poll, native filesystem behavior and scratch
cleanup after process failure remain trusted or open native obligations.

A fresh kernel-side source worker receives the captured owner, source path,
and optional batch declaration before it touches the filesystem. It
rechecks the selected install authority and retains the permit throughout
the native read and manifest decode. A cancelled queued reader performs no
source operation once cancellation is observed. For any accepted archive,
the worker reads the same regular file descriptor it measures, caps the
compressed bytes at 64 MiB, and rejects an incomplete or oversized copy.
Provenance validation, environment validation, authority inspection, and
unpacking use that one private immutable snapshot. Batch reservation itself
performs no filesystem operation. A completed-member replay consumes one
recovery attempt, checks the bound source digest under a fresh worker
permit, and rechecks live authority before observing its durable package.
Verus checks that the admission, queued-read, and measured-copy decisions
yield exactly the selected archive snapshot.

Directory installs now also prepare a private snapshot under the admitted
source worker. The worker walks the opened source directory capability,
opens subdirectories without following a final link, and reads file
descriptors relative to that tree. Contained file links become regular
files. It refuses special entries, copies whose byte count differs from the
descriptor measurement, and trees over the depth, entry, or byte limits.
The limits are 64 nested levels, 65,536 entries, and 512 MiB of file content.
The verified budget transitions preserve unused capacity and admit only a
measured copy. The staged manifest is decoded from the owned private tree.
A checked selector returns the same guard and the manifest produced by
that guard. A consumer composes that binding with install admission and
queued cancellation. Environment staging uses the selected manifest.
Authority inspection and installation receive the same retained private
tree under a fresh worker permit. The original directory is not reopened
after staging.

Native obligations remain for resolving the initial ambient source path,
the descriptor-backed directory walk, concurrent edits during the source
copy, private host filesystem isolation and cleanup after a process crash.
The source copy need not be an atomic view of a changing directory. The
installer validates and uses the one private tree that resulted from the
copy. Native staging and the transition from extracted files to individual
hook effects still require refinement.

Before the first environment observation or write, the handler transfers the
selected owner, source, expected package generation, and a counted kernel
permit to an owned transaction task. Dropping the request's join handle
leaves staging, install, activation, and compensation with that task. The
environment snapshot reads retain a fresh admission receipt across the
reads. Each writer retains its separate fresh receipt. The production
handoff keeps the exact request and permit together. A verifier consumer
composes that handoff with close, denial of new work, and release after
compensation. A native regression detaches the install observer after
staging, checks that shutdown and concurrent configuration remain fenced,
and observes rollback of the installed environment value after denial at
the native install worker. Tokio task retention and ordered runtime
shutdown are native boundaries.

Hosted install now persists one environment intent before staging either
owner’s values. Each owner writes its undo row atomically with its own
environment edits. The system intent holds the attempt identifier, immutable
principal UID, capsule identifier, and expected scopes. The undo values stay
in the namespace of their original durable owner. The install task records
the exact package publication receipt before preparing activation. An
interruption after that write leaves a prepare-only record. For a newly
prepared runtime, the install route records a distinct release decision
after readiness. A shared attachment records it only after observing a
ready matching runtime. The initial, replacement, and shared route sinks
require that decision and recheck their original authority and package
guards at publication. The durable write runs outside registry and
catalogue custody. Late rejection closes the live gate and attempts durable
withdrawal before waiting for candidate cleanup. A missed shared attachment
withdraws the decision before retrying preparation. Failed withdrawal and
cleanup are both surfaced. Retries consult the journal even after the gate
has closed. The installer resets the journal before compensation.
A decision write that reports an error is reconciled against only its
exact previous and attempted bytes.

Native startup resolves the intent before opening ingress. With an exact
prepare-only receipt, it records compensation before restoring each value
that still equals the staged value. An exact release receipt keeps the
values and clears the undo records. An absent or replaced package, or an
older receipt that has no release field, blocks recovery without editing
the values. The checked production decision distinguishes refusal,
compensation, and cleanup. The boot adapter's native catalogue lookup and
durability remain refinement boundaries.

Both hosted source routes carry the durable attempt to catalogue publication,
including requests that leave the environment unchanged. In the same
owner-root CAS that writes a new package and its attempt marker, the store
retains exact prior file identities
under reserved names. The same commit records the new file identities and
the retained file identities. Recovery selects the exact owner, capsule
and attempt from the journal and compares both sets of file identities
before any catalogue update. It removes a first publication or reinstates
all prior catalogue entries in an exact conditional mutation, then compensates the
environment. A released attempt drops its retained custody. A superseding
package blocks recovery without being overwritten. Because these names keep
the prior generation reachable until settlement, upgrades reserve quota for
that retained state. A byte-identical install reuses an existing marked
publication. An older markerless publication acquires its first marker while
retaining the exact prior entries.

The checked selector determines when matching custody can be restored, retired,
or left untouched. The recovery proof relies on native atomic batch durability,
catalogue name resolution, UUID uniqueness and exact value comparison.
Lifecycle hook effects before readiness still need crash refinement.
Recovery can also block startup if the recorded principal was reclaimed
before its undo row could be inspected.

The directory installer selects install or upgrade from the same verified package observation it uses to bind the later catalog change. A mismatched wire generation stops before the installer stores the WASM or invokes a hook. The catalog check refuses publication if the selected package has since been replaced. Effects that occur between those points, including the hook, still need a proof of their own admission and target at the moment they act. Remaining coverage includes the selected source and phase, the target principal and installation at the point each effect is admitted, the staged and restored environment values, the hook’s actual capabilities and effect destinations, and the behavior when the install task is cancelled or the daemon restarts. The final activation and any rollback must preserve ownership of their exact artifacts.

Install environment staging and compensation build conditional KV writes from the same snapshot structure. The production Verus selector sends the previous value as the comparison and the staged value as the replacement. Compensation reverses those operands, keeping absence as an ordinary value in either position. The snapshot retains the validated logical key used to read the previous value. Stage and restore use that key for both the condition and mutation, without rebuilding it from an alias, UID or capsule name at compensation time. The consumer proves that a single captured key passes unchanged through both directions. A verified destination selector retains the exact principal, capsule, and field for text and chooses the exact system scope for a site secret. Its composed consumer preserves the resulting address through stage and restore. Store atomicity and native logical-to-durable key resolution remain refinement boundaries. The durable recovery path reconstructs the same UID- or system-owned namespace from the intent and the field from the undo row. That reconstruction and the ordering of writes across owners remain native refinement obligations.

Principal reclamation follows a separate administrative route. It first reserves the alias for deletion, then takes the capsule loader lock to publish retirement. Install activation also takes a loader lock. Earlier installer effects run on blocking workers, including filesystem staging and the lifecycle hook; the loader lock alone gives no ordering between those workers and reclamation. Each batch archive, local archive and local directory worker calls `worker_admission` before its native effects and retains the resulting device session or unkeyed principal effect independently of its async waiter. The unkeyed local transport now acquires the same principal drain receipt as the unkeyed gateway transport. A regression checks that its receipt prevents principal retirement from completing until released. The hook also acquires a fresh install permit for its duration, although its host state has no principal invocation tracker. Relating the native receipt construction and retention to each actual hook effect, cancellation and restart remains open. The retirement reservation must exclude new work for that alias, including after recovery, before any route can reclaim it.

The management router holds a kernel work permit while handling an admitted request, including the install future. It awaits one request at a time, so disconnecting a client leaves the install owned by the router. Ordered shutdown closes this admission and waits before final storage shutdown. The production scalar transition under the work-fence mutex verifies that closing leaves the count intact, later attempts are refused, and each successful release removes one permit and reports whether it was last. The drain check requires both closed admission and a zero count. A consumer composes close, refusal of another admission, release and the drain observation. At count saturation admission refuses. Counting actual native permit lifetimes, wakeup scheduling, runtime termination and durable install recovery remain separate obligations.

The named projection diagnostic acquires a runtime work permit before processing a recognized request and keeps it through the response. A closed runtime rejects new diagnostics and echoes their request owner. The router and its blocking worker share a single admitted work permit. Dropping the router future leaves the worker holding the permit through the catalog read and projection planning. The theorem models a router owner and a worker owner of one scalar work count. In either release order, the first owner leaves the count unchanged and the last owner calls the production scalar release. The native regression parks the catalog worker before its read, drops its waiter, and checks that the runtime work drain waits until release. The storage regression checks guard retention independently. Arc reference counting, Tokio blocking scheduling and drain notification are native assumptions. Full shutdown and restart are outside these focused regressions. The diagnostic captures its gateway-bound or locally resolved UID before waiting on authorization and audit. It keeps the admitted profile and group snapshots for the catalog check and retains the exact device registration for final admission. The native blocking worker acquires the same nonblocking policy guards used for enqueue. It consumes a one-shot catalog read for the captured alias, UID and projection policy. That read checks both directory mappings and retains the directory guard through the actual name lookup. Because the blocking worker owns all the guards, cancelling the awaiter cannot release them halfway through the lookup. A verifier consumer composes the production directory binding with the exact catalog operands. The report is planned after releasing the policy and directory guards. The reply carries the original correlation, the originating request owner and the same device stamp used in the final admission check. Before enqueuing a report or catalog-derived error, the bus acquires the administration lock and retains nonblocking guards for the capability retirement fence, the exact alias and UID, and the previously admitted principal profile. It compares the original group policy and profile allocation identities while the relevant locks are held. A revoked registration invalidates the profile under the same cache lock. A fenced principal, replaced policy or unavailable guard prevents that enqueue. The guards cover the synchronous bus queues and are released before observers and routed fanout. The native lock and snapshot adapters and final delivery on each transport remain refinement obligations.

Two wire paths branch before enum decoding. On the request subscriber,
`projection_names::try_handle` recognizes `ProjectionNameDiagnosticV1`
and reads the authenticated caller's catalog. On the admin subscriber,
`agent_derive::try_dispatch` recognizes `astrid.v1.admin.agent.derive`
and spawns work that can create a principal. Both require independent
provenance and reply-delivery arguments. Within the admin enum,
`handle_redeem_admin_request` dispatches invitation and pairing redemption
using token possession. The ordinary capability preamble cannot establish
authorization for those two paths.

The enumerations are in `crates/astrid-core/src/kernel_api/mod.rs`.
Dispatch and policy selection live in `crates/astrid-kernel/src/kernel_router`,
including `request_policy.rs`, `admin/request_authorization.rs` and
`admin/handlers`. Each handler may have several effects, including audit
writes, profile changes, publication and replies. These rows enumerate entry
points. The contracts below identify the effects already covered.

### Capsule install resume receipts

The two receipt methods acquire the administration write lock before checking
the caller's policy and hold it through lookup of the caller's UID, access
to its control namespace, and publication of the response. An integration
test exercises both request methods while a writer reassigns the alias.
The checked receipt validator requires the decoded capsule ID to equal the
requested key and each of the four digest fields to contain exactly 64
lowercase hexadecimal bytes. The checked transition after compare-and-swap
returns the same store, key and encoded bytes only on reported success.
The read-back acknowledgement requires a present value equal at every byte.
These contracts rely on the store implementing compare-and-swap and reading
the addressed key, and on serialization, principal lifecycle locking and
recovery. Digest syntax alone establishes no relationship with installed
archive contents.

## Guest filesystem mount selection

For each of the workspace, home and temporary mounts, the checked selector
returns the invocation's mount when present, otherwise the runtime's mount.
The checked VFS binding returns the selected bundle and the supplied relative
path together. A missing selected mount fails even if a sibling is present.
The production adapter takes the VFS instance and directory handle from that
one bundle. A WIT host regression reads distinct file contents from six real
mounts using the same relative filename across invocation and runtime scopes.

For a device caller, path resolution holds its registration guard. Each of the
eight guest filesystem operations reacquires the guard after obtaining I/O
capacity and holds it while awaiting the VFS. A real WIT regression replaces
the registration for the same key while a write waits for capacity. All eight
operations reject the old registration, and the original file bytes survive.

This covers the handoff from a resolved target to its VFS operation. Physical
canonicalization, symlink changes, the relationship between the path checked
by the manifest gate and the file opened by the VFS, installation of a mount
under the correct owner, and refinement of backend completion and cancellation remain open.

For scratch mounts the opened runtime store retains its principal scratch root,
including during finalization handoff. The mount builder appends the resolved
UID and `tmp` below that root. A receive-loop regression writes bytes and checks
their location under an explicit runtime home, then switches principals and
checks isolation. The production UID text encoder and decoder are checked:
each of the 32 input bytes supplies its high and low nibble to the corresponding
two lowercase hex digits, and decoding accepts exactly 64 lowercase hex digits.
A uniqueness theorem rules out two different UIDs with the same spelling.
Filesystem directory creation, canonicalization, and identity-to-UID resolution
remain trust or refinement obligations at this boundary.

### Storage-backed file publication

For the owner-backed home and workspace-branch adapters, the checked
`OpenFile` constructor keeps the resolved destination, initial bytes and
open mode. Write admission rejects read-only handles and offset overflow.
A successful write copies exactly the supplied bytes at the cursor, preserves
the other existing bytes, advances the cursor by the input length and marks
the handle dirty. Both error paths preserve the complete state. A read from
an in-bounds cursor returns exactly the unread suffix and advances to EOF.
Construction starts the cursor at zero and successful reads and writes leave
it in bounds. The adapter locks the handle around each transition.
On close, the checked publication decision yields the original path and
the complete current buffer exactly when the handle is writable and dirty.
The production handle table is checked against a map. It starts empty,
rejects duplicate handle text without changing any binding, returns only
the entry bound to the requested text and removes exactly that entry on
retirement. A uniqueness lemma proves that two bindings of the same handle
text in a valid table have equal values. Each storage VFS owns its table.
Its read and write methods borrow the entry under a table read lock. Close
acquires the write lock, removes the entry and owns its buffer. There is no
await between removal and synchronous publication to the bound backend.

Adapter tests cover owner isolation, a foreign handle, independent
open handles and cancellation of a waiting close while a write holds admission.
The synchronization argument relies on Tokio lock semantics and the inspected
production call sites. Machine-checked refinement still needs
to establish ownership at mount installation and durable backend publication.

The directory table belongs to the same VFS instance as its backend. At mount
construction it contains exactly the supplied root handle and prefix. The guest
path adapter snapshots that handle's current directory and joins the validated
relative suffix below it. The host VFS method `open_dir` can bind a supplied
directory handle again. Its verified table update affects only the supplied handle.
Closing a directory removes its binding. A storage regression writes through a
subdirectory handle, rebinds it, closes it, and reads the original bytes by
their full name from the root. Directory close does not revoke earlier file
handles or undo a directory snapshot already taken by a concurrent operation.

For logical storage paths, the production validator checks all UTF-8 bytes. A
nonempty name has no NUL, leading, trailing or doubled separator, or complete
`.` or `..` component. The directory join preserves the complete base and
suffix, inserting one slash when both are nonempty. A checked composition
lemma establishes that joining two canonical nonempty byte names this way
preserves canonicality. The root is the empty spelling. The byte-level lemma
and string-level executable contract rely on Rust UTF-8 string semantics.

### Principal retirement under the engine tracker lock

Admission returns the principal key that the invocation guard stores alongside the owning tracker. A checked update of the production hash map refines each begin, finish, retire and resume to the one-principal transition, preserving every other key. A consumer acquires a guard, retires its owner, finishes using the returned key and samples the same count used by the quiescence waiter. The count returns to its original value, including zero, and the retired entry stays closed. This applies to arbitrary initial counts below saturation. At saturation, begin refuses without changing the count. The proof assumes the standard hash, equality and clone laws for the principal key. Mutex exclusion, guard lifetime, waiter notification and restoration of fences at startup still need a concurrent runtime refinement.

### Native guest log writes during retirement

For a managed log, the checked directory operation looks up the immutable destination UID in the reverse map and confirms that the resulting alias maps forward to the same UID. A missing or inconsistent binding returns the original uncalled callback. The production adapter discards that callback after releasing its directory read guard. On success it preserves the alias callback’s result, including any I/O error. The checked admission operation reuses an existing operation only when its tracker and bound alias both match. Otherwise it requests a fresh operation from the destination tracker for that alias. A matching outstanding guard can finish after retirement closes new admissions. If a new operation is refused, that binding supplies no file. The theorem covers one binding resolution. The outer resolver’s choice among invocation files, invocation bindings and owner destinations remains a separate obligation. The result retains the borrowed or newly owned guard, and the host borrows the file mutex from that result through the write. The caller’s own operation remains live through fallback handling.

The verifier composes the comparison and guard selection with the production tracker-map acquisition. A fresh guard requires the selected alias to be open with an active count below saturation. Reuse still requires a matching operation even when new admissions are closed. Native tracker pointer identity and the association of the mutex-protected map with that tracker remain assumptions. The Rust lifetime binds the reused guard to the resolved file view. The composed proof follows both directory maps into guard selection. It assumes the supplied maps constitute the live locked directory, and the UID and alias keys obey the standard hash and equality laws. Path construction for the UID-bound file, the native open and write, explicit embedder file injection, and the tracing fallback still need separate refinement.

For deferred first-open on Unix, the leaf acquisition used by `PrivateAppendRoot` now has a checked call history. It probes the captured directory descriptor and leaf name. An absent entry permits one exclusive create. An existing entry, or an already-exists result from that create, requires observing a regular file, opening the same parent/name pair, and confirming the opened handle against the observed identity. The returned handle is exactly the one created or confirmed. A different create error stops the acquisition. The lower-level filesystem calls, parent walk, mode repair, sync and final boundary revalidation remain native assumptions. Eager rotation, its directory scan and deletion, and Windows append acquisition follow separate paths.

On Windows, the production post-open check returns the acquired leaf handle only after reading matching volume serial numbers from that handle and the retained root handle, checking the parent and root directory guards in order, and recapturing the original path against the retained root handle. A differing serial number stops the operation after the two reads. Each native error ends the operation at the failing check. This proof assumes the native identity and private-directory checks implement their contracts. Initial root capture, descendant selection, native leaf open and ACL repair, and the eventual write remain outside this post-open theorem.

The guest log host call dispatches a single record containing the capsule, level, timestamp and message. Its resolved destination is either a file paired with a lifecycle operation, an explicitly injected file, or absent. A managed file attempt borrows that exact file and guard. An explicit file attempt carries no owner guard. Absence sends the record directly to daemon tracing. A failed file attempt also sends the same record to daemon tracing. A successful file attempt does so only under the always-emit policy, which the native host selects for error-level records. The Rust caller holds the invocation operation, the caller's exact device-session guard when present, and the resolved destination through both callbacks. A native regression holds the file mutex across device retirement, then checks that the acknowledged retirement rejects a later log write. The scheduling, actual file write and tracing callback remain native refinement obligations.

For a single managed candidate, the verifier composes tracker admission with this dispatch. The file callback carries either the matching held operation or a fresh operation for the same tracker and owner. If neither is available, the composed path has no file attempt. The production resolver passes the invocation and owner file slots to a checked selector. A warm invocation consumes the request even when admission refuses its file. A successful deferred invocation updates its own slot with the file supplied by the open callback. In both cases the owner slot retains its original value. An invocation cache miss followed by an unsuccessful deferred lookup permits the same warm or deferred choice for the owner. The verifier checks the selected callback result and both cache values. The native adapter supplies the matching binding, classifies deferred sources and clones the returned file handle. Matching that handle to the physical file across restart, enforcing the file mutex, formatting and writing bytes, and subscriber delivery remain native obligations. The trace counts logical file attempts and guest-record tracing calls. A failed attempt can write a partial line or emit a host diagnostic.

For an already-populated file slot, the production resolver compares the selected file with the cached file of its corresponding binding. A matching identity requires exactly one admission attempt on that binding. Success pairs the selected file with the returned operation. Refusal supplies no file. A missing cached identity or a mismatch preserves the explicitly supplied file and performs no owner admission. The checked composition follows each result through dispatch, including guest-record tracing on refusal. This uses the host's Arc allocation identity for an embedding slot. The native observation of the eager file or initialized deferred cache, and the provenance of explicitly injected files, are trusted here. The slot selector and warm write dispatch have separate consumers. Their composition through the concrete deferred-open and file-handle adapters remains open.

### Restoring retirement fences before serving

The checked reservation update runs on the ownership graph candidate for a principal deletion. It changes only the selected UID. A new row requires successful fresh admission and stores the requested alias and fleet. A retry preserves the original fleet and any retained alias, can fill an absent alias, and rejects a conflicting alias without changing the map. If startup receives that candidate map, the replay proof closes both fences for the retained alias and the live directory alias and removes their grant buckets. The native caller still supplies fresh admission, validates and serializes the entire graph, and waits for its KV compare-and-swap. The persistent tree adapter now runs a checked comparison on its attempt’s header and composite address. A read error propagates. Different prior bytes reject the comparison. Matching prior bytes already equal to the candidate return success with no mutation. Otherwise the adapter selects exactly one replacement at that address carrying the candidate bytes and the observed prior length. The proof distinguishes an absent row from present empty bytes. The native writer still decides when to retry or acknowledge publication of the selected mutation. Persistence of the acknowledged candidate through startup decoding remains open.

For each pending deletion in the loaded ownership snapshot, kernel startup selects the retained alias and any distinct current alias of the reserved UID. It holds one reverse-directory read guard across all reservations and both store updates. A legacy reservation with no retained alias therefore fences the current name when one exists. Capability and allowance stores use the same checked set insertion and membership functions. A composition proof shows that applying the selected names in both sets preserves all previous fences and closes precisely those additional names. Native tests exercise an older reservation, a changed alias, an unrelated principal, and storage reopened after abrupt exit. The production replay loop starts from the complete immutable reservation map. Verus checks termination and proves a single successful traversal restores both fences and removes the grant bucket for every retained or live name while preserving all three observations for every other name. The proof tracks attempted aliases and store outcomes without adding runtime state. Every attempt belongs to a loaded reservation. On error, the call history ends with exactly the returned error and every earlier call in this traversal succeeded. A checked sink that always refuses a named reservation receives exactly one attempted alias. The failing store can have partially updated private state. The kernel holds the directory read guard throughout and owns both stores until success. Each capability-set update produces an owned receipt consumed by allowance recovery for the same alias. A checked consumer instantiates the sink contract with the production map transitions. The two Rust store accessors, their lock semantics and their wiring to the actual kernel fields remain refinement assumptions. Native tests fail on the retained or live alias of the first reservation, observe the exact attempted prefix, and check that the directory lock is released. For each recovered alias, the checked adapter routes the capability fence receipt to allowance recovery, then requires signed device admission to close for the same alias. An adapter error stops replay. Startup returns the same recovered device registry alongside the two shared stores only after the replay succeeds. The secure MCP client is created after that handoff. The replay theorem includes signed-device admission in the per-alias state, so every alias named by a retained reservation or the live directory receives all three fences, and other aliases keep their existing device admission. A separate consumer checks that releasing one name preserves every other fence. These results assume the ordering, equality, hash and clone laws for the concrete UID and alias keys. For a retained alias that differs from the live one, startup fences both, while the current deletion completion releases only its requested alias. Automatic reconciliation of those two names is unproved. A legacy reservation with neither name closes no alias; excluding stale alias-based grants in that state also remains open. Graph validation now scans the complete decoded retirement map. It accepts only reserved generations without a current ownership row, with an existing fleet for each recorded fleet ID, and with distinct retained alias strings. A legacy row can omit its alias. A refusal identifies an absent referenced fleet, an owned generation, or two distinct reserved generations naming the same alias. The checker borrows the projected alias strings for the duration of the scan. The proof assumes stable alias projection and standard map-key comparison laws. A consumer composes this validation with fence restoration on the same rows, including a legacy row and changed directory aliases. The ownership reader propagates KV errors and selects the empty-graph constructor only for an absent value. Present bytes go to the JSON decoder, including a present zero-length value. The admission step validates the exact selected graph and propagates decode or validation failures. A consumer composes this step, the reservation validator and the production fence transitions on the same map. A failed read, decode or validation leaves the initial fence stores unchanged. The JSON parser, durability of the acknowledged bytes, the other graph validation stages, native store adapters, and the ordering of all admission paths still require refinement.

Kernel startup passes the ownership read result and both private stores to the checked publication function. A read or replay error returns that error without shared store handles. Success creates both handles from the pair returned by replay for that exact graph and initial state. The consumer exercises the production replay driver and fence transitions, including an allowance failure after the private capability fence closes. The allowance store passes the two exclusive lock-access results to the checked restore function. Both must succeed before it changes either allowance table. Failure preserves the accessible table and reports the fence-table error first when both fail. Native tests poison the actual locks independently and together. The lock implementation and subsequent kernel service wiring remain outside this theorem.

The persistent KV writer passes the exact replacement vector and comparison result to the checked mutation acknowledgement function. A mismatch returns false immediately. An identical replacement returns true immediately. For a changed value the consumer proves that publication receives the addressed key, candidate bytes and observed prior length. Successful publication releases the comparison result, a root conflict discards it for a fresh comparison, and an error propagates. The native callback builds and submits the root transaction and classifies its engine response. On the legacy journal path the group writer selects each prepared root's journal in submission order. For an arbitrary batch prefix, base address and encoded root transition, the coalesced frame writer produces an offset and a checksum bound to the appended payload. The frame helper rejects an unaddressable start or a buffer whose header and payload would exceed the Rust vector byte limit, preserving the original prefix. Reading the returned extent recovers the same principal bytes, expected root and replacement root through the physical header and root decoders. When replaying a transition, startup re-encodes the decoded fields and compares them with the scanned payload. It decodes and re-encodes the principal before updating history. The checked update requires the expected prior root and next generation, records the physical offset for that principal, and preserves the complete prior history on failure. After replay, startup checks every recovered root against the same preloaded object table. Each root must name a commit and its owning references must form an acyclic closure of present records. The validated IDs are exactly the union of the least such closures for the recovered roots. A missing object, cycle or incorrect root kind rejects the batch with the responsible journal offset. For each entry in a coalesced arena read, the preloader checks its indexed offset, length, physical header and checksum, then decodes the selected payload and checks its declared and computed object ID. It installs that record under the requested ID and schedules precisely its owning references absent from the previously loaded table. Completeness of successive preload batches, the positional I/O and installation of the returned roots still require composition. Proving that a successful engine response makes those exact bytes recoverable after restart remains open.


## Guest identity policy

All five identity host methods acquire principal and applicable device
admission before waiting for capacity. Each builds an `IdentityEffect` with
the request operands. The checked dispatcher selects the manifest operation
from this effect and gives the original effect, store and guards to the
backend future only after authorization. Resolve grants permit resolution.
Link grants also permit creating or removing links and listing a user's
links. Admin grants permit all five operations. The gate checks every grant
needed to decide the operation, independent of its position in the list.

A guest creation regression aborts the caller during a paused storage write
and observes both principal and device retirement wait for the original
operation to finish. A separate regression exercises all five imports and
checks that a denied call leaves records intact. Native named frontend
creation commits the user and display-name index as one KV batch. The
compatibility backend uses separate writes, so a failed name-index write on
that backend can leave a user record. Process-exit regressions exercise
acknowledged named creation, linking and unlinking on native storage.

Native resolution uses one captured storage projection. The checked
composition connects the decoded link address and user key to the exact
UUID and optional display name handed to the guest response. The native
tree reader samples one root and uses its decoded header for both the context
constructor and the related reads. The checked handoff ties the context and
both reads to that header. A cold projection decode must return the captured
component head before its projection or checkpoint certificate can be used.
Physical root and content acquisition, JSON decoding,
scheduler behavior and recovery still require refinement to those contracts. See the
[guest identity register](hosted-guest-effect-register.md#guest-identity-effect-register)
for the operation-level evidence and open obligations.

## Guest key-value storage

The storage chapter follows guest admission through owner selection, durable writes, journal recovery, and WAL handoff. It identifies the native I/O and restart obligations that remain. [Guest key-value storage and durable recovery](hosted-storage-contract.md)

## Management request targets

The management wire API defines 20 `KernelRequest` variants and 48
`AdminRequestKind` variants in `astrid-core/src/kernel_api/mod.rs`.
The admin listener also dispatches agent derivation before deserializing the
admin enum. The two variant counts therefore do not exhaust management ingress.

Ordinary requests, typed admin requests subject to capability admission, agent derivation, and the projection-name diagnostic pass the device fingerprint and registration from the IPC envelope into the common management admission check. The scope and public key used for authorization come from the same selected profile record. Production calls the checked registration selector on that record. A generation without a fingerprint denies admission. Token redemption has its own authorization path. Management errors, keepalives and terminal responses retain the device fingerprint and registration stamp. A bus regression replaces a registration for the same key and checks both the authorization outcome and the response stamp. This establishes the decision at admission. The proof branch now captures the request owner and trusted transport UID before dispatch, carries them through generic kernel and admin replies, denials, projection diagnostics, agent derivation, and kernel keepalives, and stamps direct gateway bus requests with the verified bearer owner or a fresh bootstrap owner. Native egress refuses ownerless management replies and checks the captured owner, so two connections sharing a device key do not receive each other's replies. A live dispatcher regression and two-socket egress regressions exercise these paths. Issue #2576 and fix PR #2577 track the corresponding main-derived defect; #2577 is now on main and integrated into this branch. The checked native owner predicate proves equality with the captured owner, but construction of the complete response envelope, cancellation and queue delivery, ordering individual management effects with acknowledged retirement, and binding each final transport delivery to the recipient owner and registration remain production refinement obligations. For guest-produced replies, the host-stamped capsule producer and its manifest publish authority must also be bound to the accepted response family and live broker route. Main #2584 now issues a host-only ticket for the selected one-segment broker reply, binds it to topic, principal, request owner, source UUID and runtime generation, and rechecks it before native dequeue. The integrated guest IPC path keeps its principal, device and transport binding while refusing one-segment replies without that live ticket; publish-as cannot carry one. Tests reject forged and retired tickets. The verifier has not yet proved the ticket mint, generation lifetime, queue dequeue and final socket composition, so producer authenticity remains a production refinement obligation for the whole-host claim.

Pairing-token issuance preserves restrictions from the policy snapshot admitted by the router, then checks the issuer again while holding the administration write lock through durable token creation. On the device-authenticated route the second lookup uses the registration recorded in the admitted snapshot. Kernel regressions queue issuance behind a writer and exercise both removal and replacement by the same key. Both deny issuance and leave the token store empty. A policy-only change on the same registration retains restrictions from both snapshots. The production deny-list fold proves exact union membership, retention of the original ordered prefix, and that each newly appended pattern was absent from all earlier entries. This binds the inherited pattern strings. Their interpretation depends on the capability matcher. The lock interval and durable store operation are runtime-tested refinement obligations.

Device listing and revocation capture the target's durable UID at management
admission. Under the administration lock, the effect boundary checks the
request against the captured alias. One directory read guard covers both
directions of the target binding and, when supplied by signed gateway
admission, both directions of the caller binding. It stays held through the
synchronous profile read or removal. The checked composition runs the
profile operation only when every supplied binding matches and supplies
the exact requested alias. Kernel regressions replace the caller or target
alias owner separately and check that listing and revocation fail and the
target registration remains on disk. A directory test checks rejection
for an inconsistent reverse caller mapping and verifies that the callback
holds the read guard. Inside that guard the profile operation requires both
the admission capability and a current capability from the durable caller
profile, current group policy and the exact authenticating registration.
The checked transition permits the target operation only through both
decisions and supplies that same target to each callback. A kernel regression
replaces the authenticating registration after admission and confirms both
operations deny access, preserve the target, and publish denied outcomes.
Admission-time revocation selection uses the same policy gate under the
administration lock before reading the target profile. Native policy readers
and the lifecycle and transport adapters remain refinement boundaries.
Revocation captures the unique
fingerprint and its registration ID. Under the profile update lock the core
removal transition checks the same identifier and generation before mutating
the profile. Verus checks that success removes precisely that record and
failure leaves the original rows intact. A same-key re-pairing regression
checks that the previous request cannot remove its replacement and that a
fresh request can. Legacy registrations match only while the record still
has no registration ID. The native lock and publication adapters, ordering
of the policy callbacks with lifecycle retirement, crash recovery and
terminal delivery remain refinement obligations.

The production insertion transition releases the supplied pairing token only
when the durable store reports a successful new insertion. A collision and
a store error have distinct outcomes. The checked audit classifier maps
issuance to success, a policy refusal to denied authorization, and bad input
or storage failure to a failed operation. Failure rows preserve the original
error. A router regression disables a queued issuer and checks for exactly
one denied row and an empty durable token store. Atomicity between the token
store and the audit log across a crash is a separate obligation.

The ordinary kernel router matches every `KernelRequest` variant in
`request_policy::request_principal`. Install, install-batch and targeted
metadata dispatch reuse the explicit principal selected for admission.
The checked `AuthorityScope::for_target` function returns self scope exactly
when the supplied caller and target bytes match and the shared-state flag is
clear. Selected administrative requests use the same decision, including
shared environment writes and deletes. Capability selection for each operation
remains in `request_policy::required_capability` and
`admin::required_capability_for_admin_request`. An explicit metadata read
checks global list authority on the pinned profile, groups and device scope
before constructing a cross-principal view.

The install handler captures a durable target UID. Under the environment write
lock, staging checks the current directory binding against that UID. Rollback
uses the staged UID. Storage-backed installation uses the captured UID for
package conflict checks, generation-cache selection, prior metadata, lifecycle
hooks, durable publication and import validation. The production owner selector
returns an owner exactly when the observed UID matches the supplied pin, or
when the caller supplies no pin for initial resolution. A regression reassigns
the alias before install and checks both package registries for absence.

Durable activation captures the owner UID together with the package snapshot.
The cache path check compares all three normalized components (UID, capsule ID,
and archive digest) against the expected bytes. Repair checks the owner’s
published package against the supplied snapshot under the repair lock before
removing or creating a projection. The repair lock and registry read use the
same UID. Principal runtime construction checks the binding against the
captured UID. A replacement retains the UID from its validated runtime scope.

Install activation uses the validated capsule ID returned by the installer. The
install audit takes that same ID and the hash of the receipt-checked manifest
bytes from the install result.

Install reload rechecks the admitted UID after acquiring the capsule view lock.
For an existing principal runtime it compares that UID to the runtime scope,
passes the observed generation into restart, and reports a superseded generation
as a failed reload. Verus checks the production generation allocator: a successful
reservation returns the previous counter and advances it by one. At exhaustion
the counter remains unchanged and reservation fails. This covers a single
registry lifetime. Initial principal runtime registration and replacement both
hold a directory read lock through the registry mutation. The verified
predicate requires the current UID for the alias and the current alias for the
UID to match. Rejection returns the candidate for cancellation and unloading.
Fresh install reload passes the admitted UID through dependency discovery,
durable package lookup, cache repair selection, fallback loading and the final
registry lookup. A reused principal runtime must match the admitted viewer UID.
For a shared runtime the scope check delegates authority to the explicit system
classification and view attachment. When discovery supplies a viewer UID,
attachment and resumption of an existing singleton hold the viewer binding
through the synchronous registry operation. Initial publication also holds the
owner binding through route opening when a UID is available. Route opening
after replacement, continuity of package generation and the full
singleton replacement path still require end-to-end proof. Ordering with
retirement, authenticated request admission and durable commit still needs a
proof across the full operation.

This proves scope classification for the supplied identities. The authenticated
origin of the caller, alias-to-UID continuity through handlers, capability-table
correctness and sink coverage still require production refinement. Invite and
device redemption have separate admission paths.

## Routed IPC delivery

The routed IPC delivery inventory and evidence continue in [the hosted routed IPC contract](hosted-routed-ipc-contract.md).

## Native transport and refinement inventory

The native socket, private input, paired-device removal, and runtime/storage refinement inventory continues in [the hosted native transport contract](hosted-native-transport-contract.md).


The process projection cache checks that the last released reference still
belongs to the cached projection before starting final cleanup. Final
release and retry pass the exact registry key and allocation to the same
lookup and eviction code under the cache mutex. A later replacement survives.
Launch rollback uses the retry path after inserting its fence and releasing
the cache lock. Cached reuse checks provider liveness before incrementing
the selected projection's references and constructing its handle.
Native mutex, pointer identity and atomic reference behavior supply the
adapter correspondence. A provider may exit after a successful observation.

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
completeness and production adapter refinement remain open. See the
[projection restart contract](hosted-projection-restart-contract.md) for
the detailed transitions, restart evidence, and persistence assumptions.
