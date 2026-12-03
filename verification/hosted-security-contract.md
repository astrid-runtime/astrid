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

Both request-context imports resolve the borrowed representation as a typed stream. The shared resolver preserves a typed lookup error. For Unix and TCP streams it consults the same Store's registration at that representation. For a signed stream it checks retirement and constructs the returned string while holding the same acquired socket. For an unsigned stream it constructs the string while borrowing the selected registry entry. A missing or retired socket yields no identity, including when the registry has a conflicting entry. The stable-observation theorem covers both identity projections and both sources. Wasmtime slot ownership, the native string projections, concurrent retirement acknowledgement and restart reconstruction remain outside this theorem. A native regression calls both imports again on the old handle after retirement and re-pairing with the same principal and key.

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

For each audit SSE record, the production disclosure selector accepts the record when the capability probe grants firehose access. Otherwise it requires the projected entry principal to equal the subscriber. The downstream theorem checks visibility in both directions and preservation of the selected payload. JSON field projection, serialization, the bus subscription and transport delivery remain integration obligations. The co-located daemon evaluates firehose access against one resolved profile for the signed bearer principal. The gateway carries the fingerprint and registration together through audit pagination and the open SSE stream. A device must match the profile's unique active registration before its scope participates in capability evaluation. A legacy fingerprint-only evaluator grants broad audit access only to a bearer without device authority. A composition theorem ties a foreign SSE payload to that exact live registration and to the capability decision for the subscriber, selected row and `audit:read_all`. A matching subscriber record takes the own-principal path independently of firehose authority. Parsing the HTTP bearer, resolving the current profile, applying group and capability policy, and ordering the result against concurrent revocation remain integration obligations. Losing firehose access still permits matching-principal records at the selector. The HTTP middleware rechecks the original authenticated caller before returning the handler response, then wraps every protected response body in the checked poll driver. The native adapter passes the original HTTP frame through unchanged, including trailers, and preserves the source's size hint. The frame-release proof retains the supplied caller and returns the original frame only if observations before polling and after producing it both allow delivery. An admitted pending poll or a clean exhaustion retains its result. Denial terminates the adapter, with graceful termination for SSE and an error for other bodies so a partial fixed-length response cannot masquerade as a successful end. A self-device revocation may return only a newly constructed empty 204 after the correlated kernel reply confirms durable retirement of the calling device and the gateway has published the fence. The verified kernel comparison matches the confirmed principal, key and registration generation. The native gateway associates the completion with the same request and discards the handler's response before returning the empty acknowledgement. The proof consumer composes the checked driver with expiry and revocation decisions for supplied clock values and fence records. The native middleware supplies the authenticated fields, clock and fence observations and invokes the actual body poll. The final selection of headers or a ready body frame also holds both gateway fence-map read guards and, for UID-bound bearers, the two-way principal directory guard. The clock and both held fence views feed the verified lifetime decision. A contended guard refuses release. The producer and profile callback run outside these guards, so a pending body or a callback that updates authority cannot retain them. For the co-located daemon, a synchronous host callback also retains the kernel retirement read, exact two-way directory binding, and the current enabled profile cache snapshot through selection. A device must match the active registration in that snapshot. Legacy bearers lacking a signed UID use a freshly resolved UID for the duration of each handoff. Hosted pairing now signs both the principal UID returned by the kernel's consumed pairing record and the registration in the v5 device bearer. The production transcript proof establishes canonical claim and owner binding when the owner field contains no format separator. Refresh preserves both fields. Invite and device redemption route successful credential replies through the same guarded response adapter, using the identity authenticated by the issued bearer. Public route admission still relies on token consumption. Existing unbound bearer formats keep their original authority and compatibility path. The verified handoff take prevents repeated callback invocation from delivering more than once. The profile hold orders against cache invalidation and cache-serialized device removal. Ordering against profile writers that publish before invalidating, revocation wakeup for sleeping producers, and the HTTP transport's later socket write remain open. The checked audit SSE selector projects the actor once and returns the exact selected record paired with its firehose requirement. Its contract requires firehose for a foreign or missing actor, even when selection already observed a firehose grant. The native route serializes that record and attaches the paired requirement to the frame. Historical pages use the same checked actor classifier. A private request marker binds the frame stream to the authentication middleware that created the request. The middleware owns the stream before any audit bytes are exposed and rechecks the capability under the live response guards when selecting a foreign frame. A denied foreign frame is discarded, and self events can continue. Ready and keepalive outputs contain no audit entry. Native marker attachment, JSON-to-SSE framing and locking correspondence and final socket delivery remain refinement obligations.

The gateway writer uses a checked monotonic epoch decision. Both the writer and startup reader validate the length of each stored epoch and use the Verus standard library’s specified little-endian conversions. The principal writer constructs the fixed control-namespace record from the literal principal prefix and the validated alias. The startup reader extracts the suffix of an ASCII key with that prefix and passes it to the production principal grammar. The round-trip consumer checks exact alias recovery and successful grammar classification for each valid input alias. For that record address, the writer’s read and CAS retain the namespace, key, original byte expectation and encoded successor. If the previous epoch is already sufficient, the writer keeps the original bytes. If CAS succeeds, it acknowledges the requested epoch. Under either premise, if startup reads those resulting bytes at the same address, decoding yields the acknowledged maximum. On the distinct CAS-error path, the fallback request sets the maximum representable epoch at that address. If that write succeeds and its bytes survive, decoding yields that maximum. For a retained or CAS-updated record the proof consumer supplies the recovered alias and decoded epoch to the poll driver. A matching bearer issued through the stored epoch receives a closed stream. An unexpired newer bearer or one belonging to another alias retains its polled result in the absence of other fences. The fallback consumer checks closure given a matching principal observation. A separate table consumer inserts one decoded row into an arbitrary recovered table, merges recovery with the live table by pointwise maximum and feeds the lookup for the bearer’s principal into the production lifetime decision. The table theorem assumes the key type obeys the verifier’s hash and equality contracts. The native adapter holds the corresponding write lock for each principal or device merge. For every key, the checked merge preserves the larger epoch and retains a key present on either side. The admission consumer proves that a bearer already fenced by a live principal epoch stays refused. The native regression checks older recovered epochs, new recovered keys and live-only keys in both maps. The router regression checks that a near-matching principal remains authorized after reopening and that a malformed second key leaves the live fences intact. For supplied CAS and fallback results, the production classifiers return the successor on success, a retry decision on conflict, or a fallback decision carrying the CAS error. The fallback classifier returns MAX for a successful set and preserves a supplied set error. The proof consumer represents a conflict as an attempt without acknowledgement and pairs the original errors when both operations fail. The Rust adapter awaits CAS, implements the retry loop, submits the tombstone on its fallback arm, and formats both errors. Connecting those async branches and their observations to the checked decisions remains open, along with completeness of key enumeration, actual disk durability, migration, interleaved writers and ordering the entire hydrated state against listener activation. For configured HTTP, pre-bound HTTP and native HTTPS, startup captures both audit subscriptions on the same state before invoking revocation hydration. The checked handoff preserves that state and its captured subscriptions through successful hydration. It calls observer installation with both originals and returns the same state for router construction. Native listener setup retains the resulting watcher tasks through serving. Listener exit stops both observers at their next receive and joins them after any admitted storage and map-publication work. Dropping the serving future signals the same receive boundary without joining it. In the co-located daemon, revocation hydration and each selected principal or device observer effect acquire an owned permit from the kernel work gate before storage access. The hydration task retains its permit until it finishes even when the serving future is cancelled. A native regression blocks the snapshot read, cancels serving, and observes that the permit covers the eventual fence publication. It retains the permit through live fence publication. The daemon may abort listener serving, but the kernel closes admission and drains the counted observer work before closing storage. This uses the checked admission, close and release transitions for the same native counter used by kernel lifecycle work. The standalone listener retains its local observer drain behavior. Abrupt process death, event delivery and storage progress remain native obligations. A hydration error is preserved and produces no serving handle. A native regression supplies a malformed stored epoch to all three entry points and observes the hydration error before serving. The co-located daemon constructs the gateway with the kernel KV, event bus, audit log and kernel session ID in `astrid-daemon::spawn_gateway`. That session selects the historical log; authenticated principal filtering controls disclosure within it. A standalone gateway without a KV can pass hydration when no legacy file exists and provides no durable revocation guarantee. The proof does not establish the durability of the supplied kernel backend. Executor ordering, socket binding and actual listener activation remain integration obligations. The native HTTPS regression from #2516 checks live principal and device revocation over a real TLS listener. Buffered audit delivery remains subject to bus capacity. The checked handoff does not establish that a buffered event is processed before the first request or that live observers can recover missed events.

For native tree KV prefix scans, `projection_range` computes the inclusive lower bound, exclusive upper bound and number of namespace bytes to strip. The checked checkpoint walk starts with an empty map and decodes pages from the supplied root into the requested interval. A page read failure propagates. With an ordered immutable overlay, every projected key retains the requested prefix. For any matching target, an overlay value includes the key and an overlay tombstone excludes it. In the absence of an overlay entry, membership agrees with a page-membership predicate consistent with the decoded leaves and scheduled children. The theorem assumes those decoder contracts and the branch layout. It does not authenticate the supplied root or construct a page-membership witness for an arbitrary backend. Gateway hydration requests the entire revocation namespace once. The native adapter visits keys and values through one captured header and delivers the rows to private staging maps. The verifier binds the request to the same namespace as the writers and checks that row decoding accepts only an eight-byte epoch in that namespace. The native regressions exercise a write committed during traversal and reopen a runtime volume with both principal and device fences and a malformed row in a neighboring namespace. This exercises orderly close and reopen. The theorem still assumes the supplied root, overlay and header correspond to the persisted system owner. The compatibility store path still enumerates and reads separately and rejects a row that disappears. Crash recovery, production refinement of the captured header and body reads, and proving delivery of revocation updates that race startup remain open. A live epoch published after capture and before hydration takes its write lock is retained by the merge.

Gateway revocation notification currently depends on best-effort audit delivery. The kernel's `record_admin_audit` logs and continues after an audit append error, then publishes without requiring a receiver acknowledgement. `EventReceiver::recv` records broadcast lag and continues receiving. The gateway revocation watchers do not consume the lag counter. Subscribing before hydration covers publication into a buffer that retains the event. For principal deletion, the kernel now reads the exact reserved alias from the UID-bound ownership guard and persists its compatibility epoch before removing the alias reservation. It publishes that epoch into the same live table consumed by its co-located gateway. The shared storage writer uses the checked gateway namespace, principal address, monotonic update and fallback encoding. An error withholds the deletion acknowledgement and keeps the reservation for retry. Failed initialization rollback uses its separate cleanup path and does not add a principal fence. Native regressions exercise successful deletion and refusal to release an alias when its epoch cannot be read. The full ordering under crash, time and backend assumptions, or when a gateway uses a separate live view, remains open. For generation-bearing device tokens, the co-located daemon now supplies a direct lookup of the kernel profile. Once the token passes the epoch fences, the checked gateway adapter passes the signed principal, fingerprint and registration to that lookup. The kernel reads the current resolved profile and checks its active registration. The same lifetime check runs on initial authentication and on subsequent event-stream polls. A replaced registration fails even when its fingerprint remains active. Standalone gateway fixtures can omit the lookup. New co-located invite redemption returns the exact durable UID consumed by the kernel transaction. The UID is signed alongside the alias in the no-device form, and refresh carries the same UID. The co-located gateway uses the shared principal directory to reject a missing alias or a different UID, including when an alias is reused. The verifier checks the signed-owner callback argument and its result. A runtime test exercises the real directory and the refresh route across an alias change. Older unbound bearer formats still rely on epoch fences. End-to-end proof of identity capture, signature parsing, and the entire request from admission through the eventual effect remains open. Complete production refinement still needs the profile cache observation and retirement boundary, in-flight admission ordering, and restoration of authoritative identity after restart.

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

Device revocation also crosses the HTTP boundary. The kernel rechecks the captured registration and removes it through the same pairing publication guard while holding the admin write lock. It installs the owner’s live compatibility fence before awaiting the durable epoch write, then removes only the confirmed registration. A failed write withholds acknowledgement and leaves the profile registration available for retry while keeping the scoped live fence in place. The co-located gateway reads the kernel’s same live table and hydrates its scoped rows before serving, so that path needs no device audit subscriber to authorize fence writes. The legacy compatibility address pairs the validated alias with the fingerprint because an older bearer cannot name the UID or registration. Verus checks the address encoding and proves distinct separator-free aliases produce distinct addresses. Modern hosted bearers remain bound to the durable UID and exact registration by their separate admission checks. Previously persisted fingerprint-only rows still deny older bearers globally because their owner is unrecoverable. On the separate gateway acknowledgement path, a failed CAS attempts a scoped durable maximum tombstone and withholds HTTP success. If the fallback also fails, only the live fence is available. Standalone audit observation and complete crash and clock refinement remain open. The self-revocation exception releases only a fresh empty HTTP 204. The middleware consumes the response's private completion marker and calls the checked selector with the original request marker and the native pointer-identity comparison. The checked consumer refuses absent or foreign markers and returns exactly the empty acknowledgement value on a match. Native marker provenance, construction of the empty response, and final socket transmission remain refinement boundaries.

## Hosted management IPC inventory

The request bus has two management subscribers. The kernel subscriber decodes
20 variants of `KernelRequest`, and the admin subscriber decodes 48 variants
of `AdminRequestKind`. The table lists the methods to account for at the
effect boundary. A read also has an effect when data leaves its owner's
domain. The authority for a response must cover its recipient.

| Subscriber | Effect family | Request variants | Target or state the proof must bind |
| --- | --- | --- | --- |
| Kernel | Package publication and recovery | `BeginCapsuleInstallBatch`, `InstallCapsule`, `FinishCapsuleInstallBatch`, `GetInstalledCapsuleIdentity`, `GetCapsuleInstallResumeReceipt`, `PutCapsuleInstallResumeReceipt` | Owner UID, archive digest, installed generation, batch member and durable receipt |
| Kernel | Runtime lifecycle | `ReloadCapsules`, `ReloadCapsule`, `UnloadCapsule`, `RemoveCapsule` | Captured runtime generation and owner, including optional state purge |
| Kernel | Workspace changes | `PromoteWorkspace`, `RollbackWorkspace` | Workspace owner, source generation and resulting directory state |
| Kernel | Runtime visibility | `ListCapsules`, `GetCommands`, `GetCapsuleMetadata`, `GetCapsuleMetadataForPrincipal`, `GetAgentReadiness` | Caller-visible runtime set and recipient of the response |
| Kernel | Daemon operations | `Shutdown`, `GetStatus`, `ApproveCapability` | Daemon shutdown, status recipient or exact pending approval |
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
names from both production Serde decoders and compares each subscriber with
the table. Each method occurs once and has a target obligation. This checks
wire coverage; the handler and sink refinement obligations are tracked separately.

The `InstallCapsule` route has effects before durable package publication. `kernel_router/install.rs::stage_env_values` validates the proposed values against the selected manifest, binds the target alias to its admitted UID, and writes the selected Agent and Shared environment scopes. Its explicit error paths can attempt compensating writes. The asynchronous rollback call needs its own cancellation and restart argument. The installer stages the target directory and may call `astrid-install` or `astrid-upgrade` on the selected WASM component before publishing the package. That one-shot engine uses the common kernel linker with a separate host state, an admitted logical home and KV view, and a native target directory for the hook workspace. Its available imports and host-owned resources require refinement for that configuration as well as for a live capsule.

The install router captures the durable caller and target UIDs before awaiting policy or audit. For the caller it checks the signed UID when present. Self-targeting reuses that UID. Lease creation, reservation, completion and finish compare both aliases and both UIDs using the production Verus matcher. A consumer rejects either same-alias, different-UID replacement. Durable completed-member verification uses the recorded target UID, and the router rechecks the live bindings before acknowledging the result. The installer passes its captured target UID through environment access and package work. These checks observe the live directory at admission and acknowledgement. Atomic exclusion against caller retirement and authenticated-device revocation through the whole install remains open.

The hosted installer retains the original authorized caller profile, group allocation, exact device stamp and both principal UIDs. It observes those inputs again at environment staging, on the native package worker before staging, before the hook, and before materialization and catalog commit. The worker refuses an invalidated profile, a different group allocation, retirement or a matching native registration fence. The package commit passes the same target UID into the production checked gate and the durable registry callback. For device-stamped requests the check registers the exact authenticated key generation in the device-session retirement registry. The blocking worker retains its receipt independently of the async waiter. The hook and combined materialization and package commit also obtain boundary-specific receipts. The checked gate retains the issued receipt through the callback and passes the checked owner. Compensation uses the original conditional snapshots even after authority is lost. For the native tree backend, environment staging acquires admission inside the detached worker that applies the atomic KV batch. The checked write gate retains the receipt through the same owner and batch even when the async waiter drops. The in-memory backend acquires admission on the calling task and applies the complete batch in that poll. Other KV implementations refuse this operation unless they implement admitted batches. Signed native-socket installs bind the admitted connection to the exact management envelope before public bus delivery. The authority is skipped on serialization, and the kernel compares the topic, payload, origin, source, principal UID, device stamp and request owner at consumption. A queued authority holds a weak connection reference. The production checked decision refuses the receipt when its connection is closed or its retirement signal is set. On success the adapter clones the original retirement receiver under the connection close lock and the watch read guard. Dropping the connection closes its own authority under the same lock without giving a retained effect the ability to admit more work on that connection. The registry waits for admitted receipts, including work that survives cancellation of its async caller. The kernel refuses signed native install requests whose original authority is missing and uses the original connection's receipt at the native package and environment boundaries. This transition trusts native allocation identity, mutex exclusion and watch-channel behavior, and host construction and consumption of the envelope. Profile, group and directory checks remain observations. Complete batch coordination and durable install recovery remain open.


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
correspondence, effects within an already admitted hook and durable install
recovery still require separate evidence.

A GitHub capsule install takes its initial metadata destination from the
requested repository and selects one asset from that response. The gateway
checks the concrete parsed HTTPS URL before each request, keeps metadata and
asset redirects in their own endpoint sets, and bounds the redirect chain.
The production predicate admits the release CDN only after a redirect. The
HTTP client has automatic redirects, retries and environment proxies
disabled. Every request or body poll runs under the current install
capability, the exact principal binding and applicable registration,
including its durable native fence, and the original signed bearer
lifetime. A staging worker rechecks the same authority and the waiter's
presence before accepting the exact name and bytes. Once admitted it owns
the temporary directory through file creation. The deferred install
envelope retains the directory until its consumers drop the receipt, even
if the HTTP waiter disconnects. The verified consumer composes destination
selection, durable device retirement, bearer handoff and worker cancellation
decisions. GitHub's metadata and redirect provenance, DNS/TLS and transport
progress after an admitted poll, native filesystem behavior and scratch
cleanup after process failure remain trusted or open native obligations.

The directory installer selects install or upgrade from the same verified package observation it uses to bind the later catalog change. A mismatched wire generation stops before the installer stores the WASM or invokes a hook. The catalog check refuses publication if the selected package has since been replaced. Effects that occur between those points, including the hook, still need a proof of their own admission and target at the moment they act. Remaining coverage includes the selected source and phase, the target principal and installation at the point each effect is admitted, the staged and restored environment values, the hook’s actual capabilities and effect destinations, and the behavior when the install task is cancelled or the daemon restarts. The final activation and any rollback must preserve ownership of their exact artifacts.

Install environment staging and compensation build conditional KV writes from the same snapshot structure. The production Verus selector sends the previous value as the comparison and the staged value as the replacement. Compensation reverses those operands, keeping absence as an ordinary value in either position. The snapshot retains the validated logical key used to read the previous value. Stage and restore use that key for both the condition and mutation, without rebuilding it from an alias, UID or capsule name at compensation time. The consumer proves that a single captured key passes unchanged through both directions. Store atomicity, native logical-to-durable key resolution, and cancellation or restart between individual batches remain open at this boundary.

Principal reclamation follows a separate administrative route. It first reserves the alias for deletion, then takes the capsule loader lock to publish retirement. Install activation also takes a loader lock. Earlier installer effects already run on a blocking worker, including filesystem staging and the lifecycle hook. The hook receives an admitted UID when durable storage is configured, but its host state has no principal invocation tracker. The loader lock therefore gives no ordering between this worker and reclamation. The batch archive, local archive and local directory workers each need an install lifetime retained by the worker independently of the async waiter. The retirement reservation must exclude new work for that alias, including after recovery, before any route can reclaim it. This is an open production refinement obligation.

The management router holds a kernel work permit while handling an admitted request, including the install future. It awaits one request at a time, so disconnecting a client leaves the install owned by the router. Ordered shutdown closes this admission and waits before final storage shutdown. The production scalar transition under the work-fence mutex verifies that closing leaves the count intact, later attempts are refused, and each successful release removes one permit and reports whether it was last. The drain check requires both closed admission and a zero count. A consumer composes close, refusal of another admission, release and the drain observation. At count saturation admission refuses. Counting actual native permit lifetimes, wakeup scheduling, runtime termination and durable install recovery remain separate obligations.

The named projection diagnostic captures its gateway-bound or locally resolved UID before waiting on authorization and audit. It keeps the admitted profile and group snapshots for the catalog check and retains the exact device registration for final admission. The native blocking worker acquires the same nonblocking policy guards used for enqueue. It consumes a one-shot catalog read for the captured alias, UID and projection policy. That read checks both directory mappings and retains the directory guard through the actual name lookup. Because the blocking worker owns all the guards, cancelling the awaiter cannot release them halfway through the lookup. A verifier consumer composes the production directory binding with the exact catalog operands. The report is planned after releasing the policy and directory guards. The reply carries the original correlation, the originating request owner and the same device stamp used in the final admission check. Before enqueuing a report or catalog-derived error, the bus acquires the administration lock and retains nonblocking guards for the capability retirement fence, the exact alias and UID, and the previously admitted principal profile. It compares the original group policy and profile allocation identities while the relevant locks are held. A revoked registration invalidates the profile under the same cache lock. A fenced principal, replaced policy or unavailable guard prevents that enqueue. The guards cover the synchronous bus queues and are released before observers and routed fanout. The native lock and snapshot adapters and final delivery on each transport remain refinement obligations.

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
a challenge with the kernel's device registry before issuing the nonce and bind the verified key before handshake
success. The signed resource owns the resulting principal, key and request
owner. Each raw or framed I/O operation holds the session while touching the
socket. A captured frame retains forwarding authority across ordinary socket
release. Retirement closes the transport, emits its disconnect, cancels pending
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
watch and mutexes, bus publication, and OS socket close. Downstream consumption
of work already published before retirement needs its own generation fence.

| Native effect | Production path | Outstanding refinement |
| --- | --- | --- |
| Register a connection and emit lifecycle events | `ConnectionRuntime::handle`, `serve_connection`, `publish_lifecycle` | Peer identity, durable owner, subscription lifetime and disconnect accounting |
| Demand-load a capsule runtime and publish a client operation | `input::PendingInput`, `readiness::ensure`, `publish_trusted_ingress` | Caller generation, asynchronous readiness, publication reservation and commit |
| Deliver a private answer | `private_elicit` calls the configured responder directly | Registry owner, cancellation and handling of secret bytes |
| Queue a bus event and write a client frame | `Registry::install`, `forward_outbound`, `write_message` | Authenticated socket identity, mutex ordering, device revocation during buffering, wire serialization and partial writes |
| Return handshake, refusal and completion frames directly | `handshake`, `route_connection_message`, `write_ingress_refusal`, `input` | Binding each response to its accepted socket, including partial writes and canceled requests |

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
duplicate process-lifetime allowance. Direct filesystem edits, alias ownership
across profile replacement, and the interval between consent and socket
connection still require separate treatment.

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


Native mount callbacks decode a V1 operation directly or translate a V2 request
to that operation. The checked callback gate consumes the decoded operation.
A revoked lease or an observation after expiry yields a stale response. A live
lease with a failed token comparison yields an unauthorized response. A write on a read-only lease yields a read-only response. On success, the gate
issues a single-use value. Its checked destination binding borrows the target
and backing from the issued lease. Both effect variants retain the lease.
The Unix restart regression exits after a real callback without shutdown,
reopens the same home, and checks old and fresh credentials against the
replacement callback. The test observes kernel and local transport behavior on
the tested platform. The clock adapter samples both monotonic idle time and wall time. The checked
gate requires both deadlines and a valid epoch reading. The deadline mutex
latches an observed expiry. Sampling clocks, binding the deadline to issuance
and ordering the revocation read with those samples are runtime obligations.
The proof still needs the correspondence to a coherent concurrent observation,
the V2 decoder, token hashing, backend execution and durable completion.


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
the dirty bit before returning. The trace consumer connects the sink's result
to the issued scope and operation under the observed phase, liveness and
credential conditions. The concrete sink implementation, Tokio mutex semantics
and the order of revocation acknowledgement remain refinement obligations. The worker-drain integration test cancels the async waiter while the worker
is active and exercises revocation before and after release. This is execution
evidence. Concurrent refinement still requires proving the correspondence
between the lock, lifecycle transitions, worker effects and durable storage.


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
cannot publish. The lease trace model represents preparation, publication,
callback admission, explicit revoke, requester retirement and restart for one
mount identity. Revocation, matching retirement and restart permanently close
that identity in the model. A verified consumer takes a runtime phase equal to
the trace prefix and proves the composed dispatcher returns no effect after
closure, even for authenticated writable access. Establishing that phase
relation under concurrency is a production refinement obligation.
The callback refinement uses the production liveness
and operation admission functions and preserves the supplied lease and operation.
The callback executor consumes a checked destination choice from the issued
lease. The scope fixes the mount ID, requester identity and logical target at
issuance. The backing captures the principal store,
runtime home and mutation lock at issue. Volume queries use that home.
Filesystem operations preserve the issued target, lease, operation and access
class. The checked backend selector routes only writes on the system owner root to
the admin projection. All other filesystem calls keep the exact issued owner,
workspace branch or subtree target. The production admin projection uses the
captured runtime home. Owner conversion, filesystem construction, confinement,
host filesystem operations and worker completion require further refinement.

The remaining proof must establish that publication, enumeration of affected
leases, profile transitions, callback observations and worker completion refine
those events under concurrency. Restart in this model discards process-local
authority; recovery must prove that no old listener, worker or credential can
admit an effect in the replacement daemon. The backing volume described by
`VolumeInfo` is a distinct target from the mounted subtree.
