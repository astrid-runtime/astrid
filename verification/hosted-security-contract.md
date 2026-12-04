# Security contract for hosted Astrid

## Claim to be established

For each supported hosted configuration, every privileged effect caused by an untrusted guest or external caller must correspond to an admission permitted by the authority policy. The admission identifies the effective principal, its generation, the operation and its target. A forwarded request must retain authenticated provenance. Redirects, aliases, transferred handles and deferred work must preserve the authorization for the actual effect.

The specification must identify the admission point for each operation. Revocation prevents subsequent admissions under the revoked grant. A previously admitted operation may finish where the interface permits it. Acknowledged durable revocation survives every supported restart. A single-use grant permits at most one successful admission across retries and restarts. Reissuing an alias must never transfer the authority of its previous owner.

### Token revocation, consumption and restart

The persistent capability store starts with a private, empty recovery state. Its first request names `caps:revoked`. A successful decode of every returned key advances that state to `caps:used`. Only after the second list and its decoding succeed does the kernel receive the live token map. Both the production bootstrap and the checked checkpoint-page reader use those transitions. A page-read or key-decoding error prevents that path from returning live authority. On a recovered owner graph that satisfies the storage contract, a reachable revocation marker yields denial and a reachable consumed marker prevents single-use admission. The native asynchronous KV provider, the correspondence between its two lists and the recovered snapshots, and publication to every daemon ingress remain separate obligations.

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

The production Wasmtime linker and the inventory test resolve the same checked-in world in `crates/astrid-capsule/wit-staging/kernel.wit`. Its 18 versioned interfaces declare 202 functions and 15 owned resource types with implicit drop operations. The [host import inventory](../crates/astrid-capsule/tests/fixtures/host-imports.txt) names each function and destructor, including resource methods in both HTTP and process versions. The guest lifecycle interface contributes types only. Run `cargo test --locked -p astrid-capsule --test host_import_inventory` to compare the list against the resolved world. The inventory records the resolved interface definitions without documentation, including parameter and result types, resource ownership, named type definitions and implicit destructors. Call-site mediation and the effects of implementation changes require separate evidence. Component loading and lifecycle hooks use the same linker configuration.

Kernel management IPC, enrollment and redemption, MCP invocation, and native capsule execution also require coverage. Their authority may come from authenticated management policy, durable reservations or trusted runtime ownership. Each path needs a specification for its own authorization decision and a connection between that decision and the eventual effect.

## Guest host implementation inventory

The function and implicit destructor counts below come from the resolved kernel world. Each adapter path is relative to `crates/astrid-capsule/src/engine/wasm/host`. The table identifies where to start tracing each family. A trace must also account for callbacks, shared backends and errors that publish state before returning.

| Interface | Functions | Drops | Adapter | Effect obligation |
| --- | ---: | ---: | --- | --- |
| `astrid:approval/host@1.0.0` | 1 | 0 | `approval.rs` | Bind the action, target, requester and responder through approval, allowance lookup and persistence. |
| `astrid:elicit/host@1.0.0` | 2 | 0 | `elicit.rs` | Bind requested input or secret presence to the principal and responder. Account for release of the reply. |
| `astrid:fs/host@1.0.0` | 23 | 1 | `fs/mod.rs` | Trace implemented path operations through the selected mount or filesystem. The guest file-handle constructor and positional methods return errors. Its destructor returns success without performing I/O. |
| `astrid:guest/lifecycle@1.0.0` | 0 | 0 | `mod.rs` | This imported interface declares types only. Guest lifecycle invocation uses the configured linker. |
| `astrid:http/host@1.0.0` | 8 | 1 | `http/mod.rs` | Bind the V1 request, redirects, credentials and response stream to their admitted destinations. |
| `astrid:http/host@1.1.0` | 15 | 2 | `http/mod.rs` | Also account for request options, streamed uploads, trailers and ownership of the upload and response resources. |
| `astrid:identity/host@1.0.0` | 5 | 0 | `identity.rs` | Bind resolve, link, unlink, user creation and link disclosure to their exact store arguments after capacity and policy waits. |
| `astrid:io/error@1.0.0` | 1 | 1 | `io.rs` | Account for error description disclosure and release of the selected error resource. |
| `astrid:io/poll@1.0.0` | 3 | 1 | `io.rs` | Preserve resource identity, cancellation and accounting through readiness observation and blocking. |
| `astrid:io/streams@1.0.0` | 15 | 2 | `io.rs` | Bind reads, writes, flushes and splices to the actual resource table entries, including both ends of a splice. |
| `astrid:ipc/host@1.0.0` | 7 | 1 | `ipc.rs` | Preserve producer, recipient, topic and subscription authority through publication, receive and destruction. |
| `astrid:kv/host@1.0.0` | 7 | 0 | `kv.rs` | Bind each lookup, scan, write, prefix clear and compare-and-swap to the admitted principal and namespace. |
| `astrid:net/host@1.0.0` | 47 | 4 | `net/mod.rs` | Account for socket creation, accept, peer identity, connected I/O, socket options and close on each transport. |
| `astrid:process/host@1.0.0` | 27 | 1 | `process/compat.rs` | Trace legacy request translation, launch and child-handle operations into the shared process implementation. |
| `astrid:process/host@1.1.0` | 27 | 1 | `process/mod.rs` | Bind executable, environment, roots, descriptors and process generation across launch, signals, wait and cleanup. |
| `astrid:request-context/host@1.0.0` | 2 | 0 | `request_context.rs` | Bind returned caller and owner observations to the borrowed connection and its current registration. |
| `astrid:sys/host@1.0.0` | 10 | 0 | `sys.rs` | Account for config and capability disclosure, log writes, readiness, sleep, clock and randomness. |
| `astrid:uplink/host@1.0.0` | 2 | 0 | `uplink.rs` | Bind registration and queued inbound delivery to the capsule, selected uplink and platform identity. |

The five identity imports now acquire the caller's device session as well as
the principal invocation guard before entering the blocking policy and store
path. A storage-blocked user creation keeps device retirement pending; after
retirement, the old registration cannot create another user. The production
store still receives caller-supplied identity targets under the manifest's
operation-wide grant. A machine-checked selector for each exact target, plus
storage publication and restart refinement, remains open.

Both request-context imports resolve the borrowed representation as a typed stream. The shared resolver preserves a typed lookup error. For Unix and TCP streams it consults the same Store's registration at that representation. For a signed stream it holds the acquired socket, the exact captured alias and UID binding, and the live device signal while constructing the returned string. These are the same scope checks used around signed transport polls. A missing, rebound or retired signed socket yields no identity even when the Store has a conflicting registration. The checked selector composes both projections, both sources and the directory and device predicates. Native regressions drive both imports after alias replacement and after retirement and re-pairing. The string marshalling and return into Wasmtime, native lock correspondence, and the use of a previously copied identity remain refinement obligations.

For the registry snapshot used by device retirement, the receipt theorem composes production channel selection with final closure certification. Given faithful channel identities and closure observations, a receipt for the requested principal and key exists exactly when every matching serving slot has closed. An open receiver for another device does not prevent certification. A Unix regression stops an admitted identity read inside its projection and lets the serving task release its socket. With only the projection retaining the socket, the test observes refusal of a new read and a pending retirement. Releasing the projection permits the receipt for that principal and key. The theorem assumes the native watch and reference-count semantics exercised by this test. Delivery of the completed string to guest memory remains outside the ordering claim.

All three hosted process launch methods use the same checked constructor in `process/command.rs`. Its output trace starts with the requested program spelling, complete argument slice and prepared directory. It clears the environment, then applies each prepared key and value in order, followed by each host injection in order. The Unix regression runs a fixed environment-printing binary to inspect the resulting child environment, including duplicate keys. The native adapter relies on Rust’s `Command` methods for each operation. Linux and macOS then construct a second command for their sandbox helper. Copying argv, explicit environment changes and cwd into that command, and passing the separate clear-environment flag through both wrappers, are native adapter obligations. Resolution of the actual executable in that sandbox, sandbox policy, descriptor inheritance and child lifetime remain open.

Fourteen HTTP, network, IPC and process adapter call sites currently allocate placeholder resources. Their successful allocation returns an always-ready pollable, a closed input stream or a closed output stream. These methods do not attach the returned resource to the underlying transport or process. The constructors propagate allocation errors through trappable host imports. A failed pollable subscription releases its partially allocated parent. Resource identity, accounting and guest-visible trap refinement remain proof obligations. The file-handle destructor above is distinct from the internal storage-backed file publication described below.

The immediate and blocking I/O splice adapters admit one request containing the output representation, input representation, byte limit and mode. Native admission checks current invocation and device authority, resolves the expected principal UID, and checks both types in the calling Store's table. The checked start function accepts only the admitted mode and supplies the retained admission, both representations, byte limit and table to the transfer callback. The directory helper now checks both the forward alias-to-UID and reverse UID-to-alias bindings before passing the original operand tuple to native WASI. Refusal returns the original input for cleanup. The composed splice theorem checks the fresh directory observations against the alias and UID retained at admission and carries the selected table, destination, source and count through the successful lookup. Immediate splice runs under the directory read lock. Blocking splice rechecks the binding after acquiring I/O capacity and holds the invocation and device admission through the transfer. Each synchronous backend poll runs under a fresh directory binding and liveness check. A pending poll releases the directory lock. The checked byte limit equals the smaller of the request and the first output permit. The handoff requires a nonempty observed chunk within that limit and passes the original payload to the writer. A source read may remain pending over many polls. When it returns bytes, the native adapter measures that buffer, calls the writer synchronously before yielding, and can subsequently wait for flush completion. The verifier checks the measured-buffer handoff and byte count under the measurement and writer contracts. Native byte measurement, WASI permit validity, actual write and flush outcomes remain trusted. A backend write error may follow a successful source read. Device retirement and invocation cancellation can stop that wait. A native regression supplies distinct in-memory streams through the generated host traits to check the selected bytes and destinations in both modes, including refusal for a mismatched invocation UID. A separate queued-transfer test renames the principal before permit release and checks refusal, intact source bytes and an empty destination. In the current hosted world the HTTP and TCP stream constructors expose closed sentinels. The regression pipes exercise the adapter only. The verifier does not model Wasmtime's handle resolution, byte movement, blocking waits or the creation-time principal of an arbitrary stream. Blocking splice rechecks the opening UID, current directory binding and liveness before returning its transferred byte count, using the same checked completion as the single-stream methods. An admitted asynchronous transfer may have consumed input or written part of its output before cancellation. Atomic transfer, native stream provenance and OS delivery remain open.

Six immediate stream operations (read, skip, check-write, write, write-zeroes and flush) retain the principal and device admission and execute under the current directory read lock. The checked dispatch consumes the typed handle, operands and operation returned by that binding. It refuses a sampled cancellation or retired device. Its composed theorem preserves the callback result for the selected table and operands, including the original write payload. The native adapter selects the WASI method, samples liveness and supplies the actual table. Wasmtime handle resolution, the stream implementation, the provenance of the stream at allocation and cancellation after the liveness sample remain outside this theorem.

The native adapter composes the verified directory and dispatch routines. The proof consumer checks their contracts together. Lock acquisition, token sampling and WASI effects remain trusted.

The five blocking single-stream operations (read, skip, write-and-flush, flush and write-zeroes-and-flush) use the same dispatch after acquiring I/O capacity and check the owner under the directory lock on every synchronous poll of their WASI futures. The lock is released between polls. Their completion rechecks the directory, cancellation and device retirement before returning the observed result. The completion theorem composes selection of an expected or freshly observed UID, both directory observations and release of that exact result. Native guard capture, reading the token and device signal, WASI method selection, and execution of the future remain outside the theorem. The checks cannot undo bytes already consumed or written. Input and output subscriptions use the immediate dispatch to publish a child of the selected borrowed stream. Independent ownership of derived pollables across invocations remains open.

The input-stream, output-stream, pollable and I/O error destructors use the owned handle delivered by component lowering. Under an exclusive table borrow they inspect the resource type and whether it has children, then pass that same table and handle to the destructor. The removal callback requires an owned, childless entry with a successful typed lookup. Verus checks each invocation against that precondition. The selector proves the three refusals and the exact handoff on success. Cleanup can run after caller cancellation. The native stream destructors await WASI cancellation; a pollable created with an owned private parent delegates parent removal to WASI. Native regressions check direct refusal of a borrowed handle, that a subscribed stream survives child disposal, that an owned private parent drains with its pollable, and that unrelated resources survive each step. Component ownership lowering, identity across table resets, child edges in Wasmtime, and the effects of native cancellation are trusted at this boundary.

### Guest command approvals

A guest prompt subscribes to its UUID-specific reply topic before publication. Command approval and local-egress consent use the same checked comparison of the responder's stamped principal and authenticated request owner. Both classify the reply bytes using the exact three wire spellings for one-shot, session and persistent consent. Every other byte string yields denial.

The host acquires the caller's principal and device admissions before consulting saved grants, consuming a session allowance or publishing the prompt. It releases these hostcall admissions before waiting for a human. On receipt it reacquires the principal and binds the caller and responder device stamps separately. A missing device stamp on a trusted unstamped path has no registration to acquire. A generation without a fingerprint, an unknown key, or a replaced generation fails admission. The checked reply selector requires both admission results and borrows their guards during persistence. The host retains the guards through a session grant and return. A native host regression completes retirement while a prompt waits, independently replaces the caller or responder generation, and checks the saved profile. This demonstrates rejection at profile selection. A separate regression keeps the matching profile record unchanged and retires the challenge during the production lookup. The subsequent registry bind returns Retired and the approval selector refuses admission. The production profile lookup uses a checked selector. It returns the unique matching fingerprint only if the profile is enabled, keypair authentication is active and the recorded generation equals the captured generation. A downstream theorem for arbitrary registration tables proves both acceptance and rejection, including legacy generation equality and ambiguous fingerprints. A second theorem composes two independently observed signed-envelope lookups with responder identity, wire decision, destination and the writer history. A stale caller or responder produces zero profile-write attempts. When both pass and persistence is selected, the trace records the exact attempted write and its outcome. The registry proof appends a fresh challenge after an arbitrary consistent prefix with distinct channel identity for that challenge. It executes the production retirement and binding transitions and proves that a retirement during lookup fences the bind exactly when its owner and fingerprint match. The signed approval trace uses that result independently on each side and also requires successful principal admission. The model assumes that channel identity and profile field projections are faithful, that the mutex orders the snapshots, and that the cache returns the current profile for the principal. The registry lock, signal delivery and cache invalidation remain integration obligations.

Device removal publishes the profile before it signals and drains the registry. For a durable command grant the writer acquires the same cache write lock as paired-device removal, loads the enabled profile from disk and rechecks the caller and responder against that snapshot before acknowledging an existing grant or saving a new one. A signed stamp requires its issuing principal, unique active fingerprint and captured generation. An unstamped party carries neither fingerprint nor generation. The checked transaction selects its update callback only if both checks succeed, and passes it that same profile. A theorem uses the production registration lookup for both signed parties. A native regression admits both devices, removes either one using the cache transaction while the guards are held, and checks the result and the profile on disk; a control keeps both devices live. This covers ordering against paired-device removal through this cache. For a session reply carrying device evidence, the host takes the read side of that same lock, checks both stamps against the current enabled profile and retains the lock through the in-memory allowance insertion. It reports a stale device before recording a granted audit decision. The wire-to-route consumer requires even a responder generation with no fingerprint to take the checked path. Two unstamped parties retain the existing principal-only route. The native regression also queries the in-memory store for reuse after each removal. Cross-process writers, other profile writers using a different lock, the allowance store’s insertion outcome and crash durability have separate obligations.

The local-egress reply selector takes a principal, capsule, host and port together. Denial and one-shot approval leave grant history unchanged. Session approval calls the in-memory writer once. Persistent approval calls the profile writer once when a profile cache is configured and propagates its failure; the existing cache-free configuration calls the in-memory writer instead. The theorem checks the selected store and all four target fields against an arbitrary previous history. A native regression invalidates the admitted profile immediately before publication and checks refusal, an empty session store and the on-disk entries using a fresh cache. Its positive control checks the selected principal, capsule and port. The in-memory adapter currently logs insertion errors and returns to the caller. These proofs count attempts. The buffered and streaming HTTP backends carry the same parsed URL through scheme checks, per-hop policy, egress consent and request construction. Verus proves that the generic hop passes the admitted method and target to its construction callback and propagates refusal. In native Rust that callback calls reqwest with the supplied method and URL. The native callback and the policy checks preceding admission are outside this theorem. A loopback regression compares the prompted endpoint to the receiving socket and the Host header, and inspects the POST path and query on both backends. The egress host releases its prompt guards after publishing, retains the matched reply event and acquires principal, caller-device and responder-device guards before interpreting the decision. The verified selector requires a borrowed reply authority. Native code checks the pinned profile and both device stamps against disk under the profile-cache lock for one-shot approval, session insertion and durable persistence when a profile cache is configured. Both HTTP backends carry the acquired guards into the request send. While waiting for the semaphore or response headers, the native adapter observes invocation cancellation and retirement of either device. The buffered path carries those same guards through the body read. A successful read may finish integrity checking and audit publication while retirement waits for its guards to drain. Verus checks the buffered publication selector: either cancellation discards the accumulated bytes, transport failure preserves its error, and successful completion releases the exact accumulated bytes. Native code supplies the nested device, invocation and transport outcomes and hashes the bytes received before a failure for audit. A loopback test retires each device before headers, while queued for body I/O, and during an incomplete response body. For streaming responses a native task holds the response and the opening guards while the handle is idle. It wakes on either opening-device retirement, opening invocation or principal cancellation, or resource disposal. A read retains these guards and its reader admission through the pending I/O. Metadata and returned chunks check the opening alias/UID binding under the directory read lock. The verified disclosure selector returns no value on any denied input. Success returns a value satisfying the callback postcondition for the exact supplied resource. Verus checks the production comparison of the reader alias with the opening alias and compares all 32 bytes of a supplied owner UID. The native metadata callbacks read status and headers from the response object supplied by the selector. A chunk callback captures the bytes returned by the pending native transport read. Binding those bytes to the read in the formal semantics remains open. Opening a stream requires a directory binding for the effective principal and agreement with any supplied invocation or runtime-owner UID. A host with an empty directory refuses streaming before sending a request. Directory, task and transport scheduling and the correspondence from these native observations to the formal decisions remain refinement obligations. Transport activity after cancellation remains outside the disclosure proof. The loopback regression denies a read through a renamed alias with the original UID and a valid reader device. Retiring a distinct reader device stops its pending read while the opening device can still obtain status. The regression also replaces the alias binding and checks that the old resource denies access, restores the opening UID and receives an initial chunk, then retires each opening device or the principal while the resource is idle or reading. The operator can complete retirement before the guest closes its handle or the peer sends EOF. In both HTTP interface versions, subscribe-readable allocates an always-ready pollable and body-stream allocates a closed input stream. HTTP 1.1 trailers returns no trailers and its upload constructor returns an error before allocating an upload handle. These adapters still contribute resource-table effects where they allocate a sentinel. Relating a URL to an arbitrary remote peer across DNS, proxy selection, TLS and OS socket execution also remains open.

The two HTTP interfaces share one stream slot lifecycle. The component table reserves the representation until the owned destructor. Borrowed close releases the response and its quota slot while leaving the representation reserved. A verified transition over the live Rust hash map admits a new response only under the configured limit and at an unused key. It returns the allocated representation and stores the supplied response at that key. Release returns exactly the removed value. The destructor theorem passes the representation to a Boolean callback and removes its map entry exactly when that callback reports success. The native callback checks the Wasmtime marker type and deletes the slot. Correctness of that callback and preservation of a reserved slot until owned drop are assumptions at the Wasmtime boundary. The close/reopen consumer assumes distinct representations and checks that repeated close preserves the replacement. It also checks refused publication and destructor refusal. A native loopback test closes an HTTP 1.0 resource twice, drops it, and reads a separate HTTP 1.1 response. These results depend on Wasmtime preserving Store-local owned and borrowed handle identity and on the native marker callbacks. Reclamation authority across invocations, pool reset and native transport teardown remain open.

After a native response read finishes, timeout, transport error, data and EOF pass through the stream identity and liveness check. The checked result selector returns the supplied timeout without a completion record, passes the transport error to its failure callback, and passes the received data or EOF to its success callback. A chunk returns the bytes produced by the digest callback. EOF returns an empty vector with the completion selected under the directory lock. The read carries its source response and its native outcome together through the directory and reader checks. The release helper tests the original source against the selected response and returns the captured outcome only on a match. Native code uses `Arc::ptr_eq` on the response holding the reqwest transport. A regression attempts to exchange observations from two distinct responses with identical bodies. A composed EOF theorem checks forward and reverse directory observations, reader alias and expected UID, opening and reader liveness, source identity and the selected receipt. The comparison of native pointer identity to the model identifier and the native observations supplied to those checks remain trusted. Admission is decided under the directory lock. Retirement can occur before the subsequent audit write completes. A loopback regression holds a chunked response open, renames its principal while the read holds the I/O permit, then supplies EOF. The host returns `Closed` and emits one failed, incomplete completion. Separate coverage checks the native invocation UID mismatch against status, headers and reads. The proof trusts the native mapping of reqwest and timer outcomes, the sink's durability and native mutex handling. A poisoned audit mutex or previously consumed exchange yields no receipt. Dropping the pending commit future can lose the selected completion before it is written. The legacy semaphore-cancellation path separately records failure and returns an empty list.


For interceptor pools the production return decision checks the checkout health flag, the configured resource-reset policy, the live HTTP response map and a native Wasmtime table occupancy observation. An interrupted checkout selects retirement. Free checkout selects warm reuse only when the map is empty and the table reports empty. A healthy persistent-process checkout retains resources on return. The verified cleanup handoff passes the leased value and the selected reset flag to the cleanup callback. The production resource-reset helper installs the exact table returned by its factory and empties the actual HTTP response map on reset. It clears the same Store’s connection bindings on that reset. The preservation path retains the table and both maps. The composed theorem follows an arbitrary prior registration through return and an unsigned request-context lookup before any new registration. A discarded Store supplies no subsequent lookup. On warm reuse, the next typed stream at the same numeric slot sees no former binding after reset. A preserved Store returns the requested owner or principal field from its prior binding if one exists. The model represents each field by an opaque value and takes the unsigned stream classification as input. This assumes the native registry clear empties the DashMap and the next checkout supplies the observed typed lookup. A Unix regression drives real checkouts through preservation and free reuse. It leaves a binding in an otherwise empty Store and checks both guest identity projections on a different socket occupying the same numeric slot after reset. Only a warm decision can return its result in the variant enqueued by the native pool. A native regression also checks that a nonempty HTTP map prevents free reuse even when the table is empty. The proof depends on the native code marking guest entry and completion correctly, Wasmtime reporting occupancy, the factory supplying an empty Wasmtime table, the native cleanup callback threading the reset flag into the helper, and the pool enqueuing only warm results. Native destructors, shared quota atomics, cancellation during teardown, and reuse of guest memory across calls remain outside this theorem.


Before publishing a command prompt, the host captures its persistence destination or the error that makes that destination unusable. A persistent reply with a usable destination incurs exactly one profile-write attempt for the prompt's principal, sanitized action and captured destination. It returns persistent approval only on success. The selector preserves the host error returned by the writer. The native writer maps profile persistence failures to StoreUnavailable. The writer's history is unchanged for a nonpersistent reply, a mismatched responder or an unusable destination. An unusable destination affects only persistent approval. The persistence selector sends a hosted grant to the profile writer with the selected pristine workspace path and sends an Astrid-workspace grant to the path-free writer for that principal. A theorem composes the responder check, wire classification and both persistence destinations. The consumer records actual calls in a vector and distinguishes the two workspace kinds, a different path, a different command family or principal, and a storage error. The proof counts a call to the selected primitive writer. In production a usable captured destination requires a profile cache. The adapter holds an immutable host-state reference and calls the selected cache method once on that path. Concrete cache writes, atomic publication and crash recovery require separate refinement.

The native adapter supplies the event fields, workspace selection and actual profile writer. The theorem assumes the request topic and sampled stamps are authentic. The admitted action is a command family. Concrete allowance matching and consumption, session-grant insertion, correspondence between principal tracker state and reply admission, Tokio channel identity and closure, and durable profile publication remain separate obligations.

### Guest uplink registration and enqueue

Each pooled Wasmtime store owns a descriptor vector and takes its uplink capability bit from the manifest. Stores in one pool share the optional channel sender created at load when the manifest declares uplinks. Registration normalizes the platform, checks the configured gate, constructs a descriptor for the capsule and appends it through the verified registry routine. The routine preserves the vector on rejection and appends exactly the supplied descriptor on success. Its comparison uses both name and platform. At capacity it refuses even a fresh pair.

Send supplies the verified selector with the store's registry, the parsed uplink ID, the operation guard and the guest's two message fields. The selector calls the enqueue closure on the first descriptor with that ID. The closure passes the selected descriptor's ID and platform to the message builder, which normalizes the platform, and reports the result of the channel's nonblocking send. The composition in `verification/hosted_uplink_model.rs` checks refusal for a retired or saturated tracker, absence of a matching descriptor, and the exact fields and active count observed at the modeled sink.

The registry belongs to the capsule instance. Returning a pooled store clears invocation state but retains its registered descriptors. A later caller on that store with the uplink capability and matching ID can send using a retained descriptor. The verified selector takes a generic guard and sink. Its tracked-call theorem uses a single principal's transition state and a tuple-valued sink. The concrete guard destructor, message builder and channel operation are exercised by runtime tests and still require implementation refinement. The tracked-call theorem assumes a tracker. The pooled constructor installs one. Constructors with optional or absent trackers require separate reachability analysis. The proof still needs to establish the authority of each store configuration, the binding between a runtime guard and its principal generation, and channel creation and lifetime. The tracked tree exposes the receiver to embedders through `take_inbound_rx`. Successful enqueue alone establishes no claim about processing by a downstream recipient.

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

Principal runtime replacement holds the load mutex, registry write guard and directory read guard while it swaps the current generation and hands off its routes. System replacement holds the registry write guard and load mutex and uses the registry's current-generation check. The checked handoff calls retirement, cancellation, viewer resumption, and publication in that order with the respective old and new handles. The owner-binding consumer models the result of each callback and checks that publication follows the preceding stages for those same generations. Native regressions observe the callback order and exact resumed views for principal and system replacement. The principal regression also attempts a concurrent rename before publication finishes. The production callbacks operate on the existing registry borrow, route gates, cancellation tokens, invocation trackers and MCP teardown scheduling. The proof relies on native lock acquisition and callback behavior, including that the callbacks do not reenter the registry or directory. Preparation, process effects before publication, and asynchronous teardown require separate refinement.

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
construction and engine load. The production ownership transition transfers the exact runtime to
the synchronous registry operation. On normal rejection the slot retains the
returned runtime and its original permit. The native registry's rejection
contract supplies that runtime. Trusted synchronous registry and lifecycle
callbacks must return normally for this ownership argument. An abandoned candidate
retires its delivery routes and requests cancellation before transferring
unload to a task on the captured kernel executor that retains both drain
permits. Dropping the activation
future or the explicit cleanup waiter leaves that task owned by the runtime
work fence. A regression holds unload open and independently observes that
kernel close and originating device retirement both wait. The Wasm unload
keeps run-loop and process-service join handles until each task returns, even
if an earlier unload attempt is cancelled. The verified transfer covers the
candidate slot and permit; the existing verified work fence covers close and
drain counting. Tokio scheduling, engine teardown including process
descendants, and joining everything after a crash remain native obligations.

After a replacement publishes, a tracked task takes the exact retired handle
before audit or any other await. If exclusive access is delayed, the restart
reports cleanup still running after the existing observation window. That
window does not bound the cleanup task or release its kernel work and, for
install activation, device admission. The task holds the retired generation
until its outstanding references leave and unload returns. Native tests
exercise both the observation timeout and cancellation of a replacement caller.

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

Principal reclamation follows a separate administrative route. It first reserves the alias for deletion, then takes the capsule loader lock to publish retirement. Install activation also takes a loader lock. Earlier installer effects already run on a blocking worker, including filesystem staging and the lifecycle hook. The hook receives an admitted UID when durable storage is configured, but its host state has no principal invocation tracker. The loader lock therefore gives no ordering between this worker and reclamation. The batch archive, local archive and local directory workers each need an install lifetime retained by the worker independently of the async waiter. The retirement reservation must exclude new work for that alias, including after recovery, before any route can reclaim it. This is an open production refinement obligation.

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

The guest log host call dispatches a single record containing the capsule, level, timestamp and message. Its resolved destination is either a file paired with a lifecycle operation, an explicitly injected file, or absent. A managed file attempt borrows that exact file and guard. An explicit file attempt carries no owner guard. Absence sends the record directly to daemon tracing. A failed file attempt also sends the same record to daemon tracing. A successful file attempt does so only under the always-emit policy, which the native host selects for error-level records. The Rust caller holds the invocation operation and the resolved destination through both callbacks.

For a single managed candidate, the verifier composes tracker admission with this dispatch. The file callback carries either the matching held operation or a fresh operation for the same tracker and owner. If neither is available, the composed path has no file attempt. The production resolver passes the invocation and owner file slots to a checked selector. A warm invocation consumes the request even when admission refuses its file. A successful deferred invocation updates its own slot with the file supplied by the open callback. In both cases the owner slot retains its original value. An invocation cache miss followed by an unsuccessful deferred lookup permits the same warm or deferred choice for the owner. The verifier checks the selected callback result and both cache values. The native adapter supplies the matching binding, classifies deferred sources and clones the returned file handle. Matching that handle to the physical file across restart, enforcing the file mutex, formatting and writing bytes, and subscriber delivery remain native obligations. The trace counts logical file attempts and guest-record tracing calls. A failed attempt can write a partial line or emit a host diagnostic.

For an already-populated file slot, the production resolver compares the selected file with the cached file of its corresponding binding. A matching identity requires exactly one admission attempt on that binding. Success pairs the selected file with the returned operation. Refusal supplies no file. A missing cached identity or a mismatch preserves the explicitly supplied file and performs no owner admission. The checked composition follows each result through dispatch, including guest-record tracing on refusal. This uses the host's Arc allocation identity for an embedding slot. The native observation of the eager file or initialized deferred cache, and the provenance of explicitly injected files, are trusted here. The slot selector and warm write dispatch have separate consumers. Their composition through the concrete deferred-open and file-handle adapters remains open.

### Restoring retirement fences before serving

The checked reservation update runs on the ownership graph candidate for a principal deletion. It changes only the selected UID. A new row requires successful fresh admission and stores the requested alias and fleet. A retry preserves the original fleet and any retained alias, can fill an absent alias, and rejects a conflicting alias without changing the map. If startup receives that candidate map, the replay proof closes both fences for the retained alias and the live directory alias and removes their grant buckets. The native caller still supplies fresh admission, validates and serializes the entire graph, and waits for its KV compare-and-swap. The persistent tree adapter now runs a checked comparison on its attempt’s header and composite address. A read error propagates. Different prior bytes reject the comparison. Matching prior bytes already equal to the candidate return success with no mutation. Otherwise the adapter selects exactly one replacement at that address carrying the candidate bytes and the observed prior length. The proof distinguishes an absent row from present empty bytes. The native writer still decides when to retry or acknowledge publication of the selected mutation. Persistence of the acknowledged candidate through startup decoding remains open.

For each pending deletion in the loaded ownership snapshot, kernel startup selects the retained alias and any distinct current alias of the reserved UID. It holds one reverse-directory read guard across all reservations and both store updates. A legacy reservation with no retained alias therefore fences the current name when one exists. Capability and allowance stores use the same checked set insertion and membership functions. A composition proof shows that applying the selected names in both sets preserves all previous fences and closes precisely those additional names. Native tests exercise an older reservation, a changed alias, an unrelated principal, and storage reopened after abrupt exit. The production replay loop starts from the complete immutable reservation map. Verus checks termination and proves a single successful traversal restores both fences and removes the grant bucket for every retained or live name while preserving all three observations for every other name. The proof tracks attempted aliases and store outcomes without adding runtime state. Every attempt belongs to a loaded reservation. On error, the call history ends with exactly the returned error and every earlier call in this traversal succeeded. A checked sink that always refuses a named reservation receives exactly one attempted alias. The failing store can have partially updated private state. The kernel holds the directory read guard throughout and owns both stores until success. Each capability-set update produces an owned receipt consumed by allowance recovery for the same alias. A checked consumer instantiates the sink contract with the production map transitions. The two Rust store accessors, their lock semantics and their wiring to the actual kernel fields remain refinement assumptions. Native tests fail on the retained or live alias of the first reservation, observe the exact attempted prefix, and check that the directory lock is released. Shared handles and the secure MCP client are created only after success. A separate consumer checks that releasing one name preserves every other fence. These results assume the ordering, equality, hash and clone laws for the concrete UID and alias keys. For a retained alias that differs from the live one, startup fences both, while the current deletion completion releases only its requested alias. Automatic reconciliation of those two names is unproved. A legacy reservation with neither name closes no alias; excluding stale alias-based grants in that state also remains open. Graph validation now scans the complete decoded retirement map. It accepts only reserved generations without a current ownership row, with an existing fleet for each recorded fleet ID, and with distinct retained alias strings. A legacy row can omit its alias. A refusal identifies an absent referenced fleet, an owned generation, or two distinct reserved generations naming the same alias. The checker borrows the projected alias strings for the duration of the scan. The proof assumes stable alias projection and standard map-key comparison laws. A consumer composes this validation with fence restoration on the same rows, including a legacy row and changed directory aliases. The ownership reader propagates KV errors and selects the empty-graph constructor only for an absent value. Present bytes go to the JSON decoder, including a present zero-length value. The admission step validates the exact selected graph and propagates decode or validation failures. A consumer composes this step, the reservation validator and the production fence transitions on the same map. A failed read, decode or validation leaves the initial fence stores unchanged. The JSON parser, durability of the acknowledged bytes, the other graph validation stages, native store adapters, and the ordering of all admission paths still require refinement.

Kernel startup passes the ownership read result and both private stores to the checked publication function. A read or replay error returns that error without shared store handles. Success creates both handles from the pair returned by replay for that exact graph and initial state. The consumer exercises the production replay driver and fence transitions, including an allowance failure after the private capability fence closes. The allowance store passes the two exclusive lock-access results to the checked restore function. Both must succeed before it changes either allowance table. Failure preserves the accessible table and reports the fence-table error first when both fail. Native tests poison the actual locks independently and together. The lock implementation and subsequent kernel service wiring remain outside this theorem.

The persistent KV writer passes the exact replacement vector and comparison result to the checked mutation acknowledgement function. A mismatch returns false immediately. An identical replacement returns true immediately. For a changed value the consumer proves that publication receives the addressed key, candidate bytes and observed prior length. Successful publication releases the comparison result, a root conflict discards it for a fresh comparison, and an error propagates. The native callback builds and submits the root transaction and classifies its engine response. On the legacy journal path the group writer selects each prepared root's journal in submission order. For an arbitrary batch prefix, base address and encoded root transition, the coalesced frame writer produces an offset and a checksum bound to the appended payload. The frame helper rejects an unaddressable start or a buffer whose header and payload would exceed the Rust vector byte limit, preserving the original prefix. Reading the returned extent recovers the same principal bytes, expected root and replacement root through the physical header and root decoders. When replaying a transition, startup re-encodes the decoded fields and compares them with the scanned payload. It decodes and re-encodes the principal before updating history. The checked update requires the expected prior root and next generation, records the physical offset for that principal, and preserves the complete prior history on failure. After replay, startup checks every recovered root against the same preloaded object table. Each root must name a commit and its owning references must form an acyclic closure of present records. The validated IDs are exactly the union of the least such closures for the recovered roots. A missing object, cycle or incorrect root kind rejects the batch with the responsible journal offset. For each entry in a coalesced arena read, the preloader checks its indexed offset, length, physical header and checksum, then decodes the selected payload and checks its declared and computed object ID. It installs that record under the requested ID and schedules precisely its owning references absent from the previously loaded table. Completeness of successive preload batches, the positional I/O and installation of the returned roots still require composition. Proving that a successful engine response makes those exact bytes recoverable after restart remains open.


## Guest identity policy

All five identity host methods call the security gate before using the
injected identity store. The production manifest gate checks the actual
declared strings. A resolve grant permits resolution only. A link grant
also permits creating or removing links and listing a user's links. An admin
grant permits all five operations, including user creation. The checked
decision requires at least one sufficient grant, independent of its position
in the list. All five host methods acquire the effective principal’s operation guard where its tracker is installed, before waiting for capacity. A WIT user-creation regression holds the backend write, observes principal retirement waiting, then releases the write and checks the stored user and denial at all five imports. A machine-checked connection from the lifecycle guard, caller and device registration to the actual store arguments and reply remains open.

## Guest key-value storage

The storage chapter follows guest admission through owner selection, durable writes, journal recovery, and WAL handoff. It identifies the native I/O and restart obligations that remain. [Guest key-value storage and durable recovery](hosted-storage-contract.md)

## Management request targets

The management wire API defines 20 `KernelRequest` variants and 48
`AdminRequestKind` variants in `astrid-core/src/kernel_api/mod.rs`.
The admin listener also dispatches agent derivation before deserializing the
admin enum. The two variant counts therefore do not exhaust management ingress.

Ordinary requests, typed admin requests subject to capability admission, agent derivation, and the projection-name diagnostic pass the device fingerprint and registration from the IPC envelope into the common management admission check. The scope and public key used for authorization come from the same selected profile record. Production calls the checked registration selector on that record. A generation without a fingerprint denies admission. Token redemption has its own authorization path. Management errors, keepalives and terminal responses retain the request stamp. A bus regression replaces a registration for the same key and checks both the authorization outcome and the response stamp. This establishes the decision at admission. The remaining obligations include ordering individual management effects with acknowledged retirement and binding each final transport delivery to the recipient registration.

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

Hosted capsule construction stages the composite delivery gate. A successful
load and internal activation leave it staged until runtime publication. Each
subsequent load retires the old gate before installing a fresh one.
The production gate uses a sequentially consistent atomic byte. Verus checks
its compare-and-exchange from staged to published, its retirement store and
its load against an invariant at each atomic operation. Retirement issues a proof-only witness bound to this gate’s atomic invariant.
A caller can retain that witness through later publications and repeated retirement.
A load accompanied by that witness must observe the retired byte. Ordinary
runtime reads use the same atomic load with no witness. Once retired, the same gate cannot
reopen, including when publication races retirement. The checked release
function returns the exact pending payload or held commit guard only for the
published byte. Gate identity across registry replacement, association with
the correct route, the native commit mutex and wakeup scheduling remain
integration obligations. Single receive,
blocking receive and batch drain apply it after private queue extraction.
Retirement wakes a waiting receiver and prevents delivery of buffered events
on the next admission check.

Matching and enqueue use a checked principal predicate over the unrestricted,
system-only, exact-principal and principal-or-system cases. A principal match
requires equality of the publisher and owner bytes. The predicate takes the
publisher identity stamped on the same IPC message that is enqueued. The
fan-out bucket is keyed by that stamp. The checked request-owner predicate
requires equality of the full 128-bit ID for an owner-scoped subscription.
An absent stamp fails that comparison. Ordinary guest publication validates
a present caller principal before accounting or delivery. The checked principal
parser accepts exactly 1–64 ASCII letters, digits, hyphens or underscores and
identifies the first invalid byte within that length range. Both the throughput
charge and the outgoing stamp use the resulting typed principal. Interceptor
admission rejects a malformed caller stamp before acquiring its invocation
guard. The receive path installs restricted authority for a malformed stamp on
both private and shared runtimes. The upstream
authentication of these stamps, receipt visibility, mutex and atomic ordering,
delivery after an
already admitted handoff and confinement of subsequent handler effects remain
separate obligations.

At reserved bus commit, the Verus-checked decision returns the exact delivery
reservation and ordered handoff supplied by the publisher. A missing reservation
requires an observation that the corresponding lane is absent. A captured
handoff requires an observation that its own sender is open. The bus makes
these observations under its publication-order lock, then acquires route guards
from the returned delivery reservation. The proof treats the observed slot occupancy and sender closure as inputs.

The ordered receiver and its shutdown drain consume each dequeued item through
the same checked dispatch. An ordinary item returns its exact event for
matching. A reserved item applies the supplied delivery callback to its original
reservation and event and returns its result. The production callback invokes
the reservation’s delivery method. Queue scheduling, callback effects and
source-device grant continuity after commit remain open.

For host-local framed ingress, each Wasmtime Store owns the connection
identities indexed by its own resource table. The framed read clears any
previous stamp before resolving the handle. Its checked selector returns
the supplied identity exactly when the capsule holds the uplink capability
and the read produced data. A byte read, read-stream request, lease reset
or successful drop of the stamped connection also clears the stamp.
For a bound frame the host extracts its topic and JSON payload. An
authenticated publish-as attempt consumes that operation before awaiting
delivery. The checked comparison requires equality of the topic bytes and
normalized payload bytes. The host forwards the captured topic and body.
A second attempt under the same stamp is denied. Object key order and JSON
whitespace do not affect the comparison. An unbound publication retains
the anonymous principal and system origin. The selector theorem assumes its
binding input. Handshake authenticity, Wasmtime handle allocation, the JSON
parser and serializer, and downstream interpretation remain proof obligations.

Both socket handshake implementations select candidate signing keys from the
validated principal profile. The checked selector returns the supplied keys
only if the profile is enabled and permits keypair authentication. Both capsule
dispatch and the kernel's device-scoped capability and native private-input
checks use that same selector on the resolved profile. A supplied device stamp
must match exactly one registered fingerprint byte for byte. Profile validation
rejects duplicate fingerprints.

Both native and Wasmtime socket authentication construct the signed UTF-8
message with the same checked function. For a fixed protocol prefix and
colon-free principal names, equal transcripts imply equal principals and
nonces, even if the nonce contains a colon. The shared registration scan
passes the actual signature, message bytes and each candidate's canonical
public key to the verifier. It returns the complete first accepting record, including its persisted registration ID,
and skips records without a canonical key. Both socket adapters copy the fingerprint
and registration ID from that record into handshake admission. The resulting session
retains the registration ID, including its absence on a legacy key. The scan proof
assumes the production key projection and signature verification callback. Hex decoding, Ed25519 verification, nonce generation,
profile freshness at effect admission and the lifetime of the socket owner's
generation remain outside these theorems.

Gateway pair redemption puts the kernel-returned registration into the signed device
bearer. On refresh the gateway signs the same registration as the verified input.
Legacy bearers keep their existing format and have no registration ID. The v4
transcript proof binds the exact first five encoded fields and the canonical UUID.
Equal transcripts with dot-free registration strings require both inputs to be equal.
Base64, UUID parsing and Ed25519 remain trusted adapters.

Gateway publications, native socket ingress, signed Wasmtime forwards and guest
IPC fan-out carry the original registration in host-derived bus metadata.
Ordinary and reserved dispatcher matching select a unique, enabled fingerprint
and check its generation. The checked comparison returns the same selected record
exactly when the captured and live generations agree. A legacy record matches an
absent generation. Missing profile resolution denies device-stamped matches.
Tests remove a key, re-pair it and compare the old, absent and new generations.

FIFO consumers repeat registration resolution after dequeue. Each ordered-chain
handler repeats it after taking its execution lock. A reserved-publication test
replaces the registration between selection and commit, observes a terminal failure
for the original registration and observes execution for the replacement. Native
and guest failure receipts carry the registration of the request. These checks
establish admission observations. In-flight effects require their own lifetime
fences. Kernel management and reply routing remain separate obligations.

## Native local socket transport

Principal deletion closes signed session admission under the registry mutex before draining the selected alias's active sessions and unfinished challenges. The production selector verifies exact alias membership and no duplicate slots. The same mutex protects challenge registration and the retirement fence. The pending challenge owns its socket before its registered receiver in Rust drop order. Its nonce write, response read, and generic refusal stop when principal retirement is signalled. A failed signature binding returns the original challenge to the socket owner so a refusal cannot release the drain witness first. The regression parks the nonce write and holds the socket destructor while the principal drain waits. Cancellation leaves admission closed. The native listener holds the device session across its serving future, which includes ordinary frame writes and the shutdown drain. The retirement waiter requires those channels to close before deletion proceeds to unlink. Startup installs the device-session fence from the same durable pending retirement replay used by capability and allowance admission. The registry releases the alias only after reclamation and closure. This identifies live sessions in the closing registry by alias and exact key registration. The hosted native listener captures the principal UID from the current two-way directory before issuing the signing challenge and checks the same UID again before admitting the signed connection. It stamps the captured UID in host-only IPC metadata. The management router accepts that stamp only from the native or gateway ingress provenance and checks the original UID at admission. The named catalog response also retains the admitted UID. Before writing queued IPC on the native socket, the writer rechecks the connection's live UID and compares any supplied reply UID to the authenticated connection. The production comparison gate checks exact live connection UID and reply-recipient equality and rejects a missing binding when the hosted connection requires one. The comparison does not replace the immutable turn-owner decision recorded at queue selection. For signed hosted native connections, the daemon passes the captured principal UID and device stamp to the same live profile guard used for gateway responses. It resolves the profile and holds the current cache snapshot, principal retirement and directory binding for each synchronous socket write, flush and shutdown poll. The verifier checks that the signed poll's principal, captured fingerprint, and registration agree with the values retained by its device session. The native writer uses that same stamp for the host callback. The paired-device removal path holds the profile write lock across removal and invalidation, so a poll ordered after invalidation requires a current profile that still admits the captured registration. Inside those guards the writer borrows the retirement signal of the exact device session returned by the handshake through the same socket poll. The checked decision calls the operation once when that signal is live and supplies no operation result after retirement. Tokio's watch read guard orders a poll with publication of retirement. Cancellation of the serving future drops the borrowed transport before its device session can close. The signed success acknowledgement uses the same adapter on the handshake stream with its captured UID and device session. Its pending write can be cancelled by that session before the connection begins serving. The pending acknowledgement owns its stream and session in that drop order, so failure or cancellation releases the stream before the retirement waiter can observe channel closure. Ordinary frames and direct application replies use the adapter on the write half of the same connection. A signed hosted identity without its captured UID or device session fails closed. The legacy token-only handshake has no principal UID or signed device binding. Its anonymous socket output does not enter the principal write scope and remains outside this claim. A pending poll releases the guards, and the next poll must acquire them again. The checked one-shot poll selection preserves the original operation and prevents the scope from invoking it twice. A refusal terminates the frame. A native regression suspends a body after its length prefix, retires the device while keeping the principal current, and confirms that the writer refuses the next poll before reaching the socket. The profile guard also rejects a disabled profile. For native signed sessions, device revocation also publishes a fence for the exact owner UID, fingerprint, and registration while holding the live two-way directory binding. A missing or changed owner prevents removal. The same bound callback signals exact existing device sessions before the first storage await. The socket serving future observes that signal and closes its transport, including when the later compatibility write fails. A successful device-removal acknowledgement still awaits the matching sessions. Signed native input requires the exact session principal, fingerprint and registration before reserving capacity. The token-only path has no device stamp and retains its anonymous behavior. Input that waits for capacity reacquires the device-session read guard after acquiring the route generation guards and before stamping and enqueueing the IPC event. The hosted dispatcher installs the ordered inbox, so the bus transfers the reservation to the inbox under the guard. Synchronous observers and routed fanout run after the device guard is released. The regressions reject a missing or different device session and retire the exact session while capacity is blocked, verifying that no input is published and the reservation is returned. A previously enqueued event still requires refinement through the actual downstream effect. Private replies use the separate slot-consumption path described below. If persistence fails, the live fence stays in force and the error prevents removal. Restart restores committed rows, so an uncommitted live fence does not establish restart durability. It persists that address and marker before profile removal. The boot path restores and validates the native fence namespace before exposing the kernel to its listeners. A malformed row fails startup. The socket poll holds a read guard over the fence view through its previously admitted write and refuses an exact match. A replacement generation and a different owner remain distinct. A shipped-daemon regression first completes a signed handshake, seeds its exact valid marker in the on-disk store while the old profile remains registered, then starts a fresh daemon. It observes refusal at the signed acknowledgement and confirms that another fresh daemon admits the same public key under a new registration. This exercises production recovery and socket enforcement from an already persisted marker. A second shipped-daemon regression sends an authorized revoke through the native admin client. The existing bearer compatibility fence fails after the native marker is persisted, leaving the profile unchanged. The test kills the daemon without orderly shutdown, checks the exact committed marker, and starts a new daemon. The revoker still authenticates and the target registration remains in the profile, but the old device cannot complete its signed handshake. Verus checks address construction, marker recognition, and the refusal decision. Native namespace traversal, canonical UID and registration parsing, storage durability after a successful write, and lock correspondence remain refinement obligations. Nonce and refusal framing, bytes already accepted by the OS, and final HTTP delivery remain separate obligations.

Native queue admission compares the target registration with the registration captured by the receiving socket handshake. A device-addressed message requires the same fingerprint and generation, including the unversioned case. A generation without a target fingerprint is rejected. Principal-only destinations retain their principal, session and connection-owner constraints. The Verus contract on the production recipient selector states these conditions. A registry regression subscribes three sockets with one principal and one fingerprint and confirms that each of two versioned replies and a legacy reply appears only on its corresponding queue. A configured private elicitation resolves its responder in the active profile before publication and stamps that registration on the notification. Enqueue selection is one step in the transport proof. Final socket writes, retirement acknowledgement and durable recovery require their own refinement evidence.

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
