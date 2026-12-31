# Hosted Astrid verification

The [hosted security contract](hosted-security-contract.md) defines the full authority claim, identifies production entry points and records the outstanding refinement obligations.

## Hosted assurance status

The whole-host claim remains open. The guest inventory enumerates 202 functions and 15 implicit destructors, and the management inventory enumerates 20 kernel and 48 admin request variants. These counts measure entry points. A single entry can cause multiple effects, including a response disclosing data, a queued action, or a write performed after its caller cancels. Native socket and MCP ingress also reach effects outside the guest linker. The gateway HTTP inventory maps 57 explicit methods to admission classes and effect targets in the [scenario manifest](../e2e/http-scenarios.toml).

| Operation | What the checker establishes | What the full hosted claim still needs |
| --- | --- | --- |
| Revoke or consume a capability, then admit after restart | The live token fence binds the token ID. The startup loader publishes a token map after both namespace scans. Recovery can derive denial from an owning path to the durable marker. | Every acknowledged marker must survive the supported crash windows, and startup must publish the reconstructed authority before admitting requests. |
| Replay guest storage after an interrupted checkpoint | A root selected from the stable-stream scanner’s committed batch binds the journal bytes and history offset to its physical frame. The preparation loop validates the owning closure for every resolved descriptor, then derives the queue, cache and emitted journal frames. | Relate the native scanner’s descriptors to that committed batch and bind their overlap observations, establish the initial cache from arena bytes, then connect recovery across transactions to startup publication. |
| Revoke a native storage mount while a worker is active | Checked production functions bind publication, permit matching, target selection and drain acknowledgement. The composed proof joins admitted work, refuses later effects and reply polls, and rejects an old credential given a replacement comparison that cannot match it. | Connect Rust permit destruction, Tokio scheduling, registry updates and the daemon boot path to the composed proof. Native boot regressions exercise old ID and credential refusal after acknowledged and cancelled revocation. The checked reply path carries the bound refusal through version selection and framing. Process exit, distinct credential digests, clock observations, native transport and serialization correspondence remain explicit. |
| Reconcile unanswered HTTP audit requests after restart | Checked functions bind each receipt to its recovered response, enforce the atomic batch budget, require every append acknowledgement before advancing the cursor, and release the selected audit log to native producers after an empty authenticated page. The checked composition requires a matching published root receipt and successful group durability gates before deriving the restart cursor. Native regressions exercise repeated abrupt process exits, multiple pages and startup refusal on an unsupported index version. Linux CI also checks recorded single and grouped root-journal crash images and WAL recovery on the hosted volume. | Derive complete enumeration of retained receipts from the persisted projection and connect the checked durability observations to recovered storage state across the supported crash windows. |
| Connect a guest socket after local egress consent | The consent matcher checks the principal and request owner. The checked hop constructor binds consent to the exact method and URL. The live request builder receives that pair and the selected audit exchange only after the configured precommit succeeds. The raw TCP dial selector checks all candidates and preserves their order. The live HTTP resolver retains each non-exempt address according to the policy result, preserves the filtered list in order, and distinguishes empty from all-blocked. IPv4 octet and IPv6 segment consumers connect the shared block policy to exact candidate retention. The resolver grants the hostname exemption only after a checked ASCII case-insensitive full-name comparison. The checked handoff passes the same queried name to the exemption check and the native DNS lookup. After lookup, the native DNS answers and their selected exemption reach the filter together, and the connector receives the exact filtered list. With the airlock active, a blocked IPv4 or IPv6 candidate can pass the retention step only with a matching name exemption. | Establish audit durability, connect native socket address extraction and DNS observations to the proof, and compose the resolver handoff with the actual socket connection. A previously admitted hop may finish after grant withdrawal; each redirect must obtain a new admission. |
| Start a native stdio MCP capsule | The checked selectors carry the observed manager insertion and reserved UID into native start. The hosted Linux release decision requires successful journal publication of the selected reaper scope before any payload release. | The live Linux fixture exercises journal publication failure and both live and quiescent reapers at restart. Relate host process observations, journal durability, native locks and completion receipts to abrupt launcher loss, concurrent cancellation and revocation. |
| Clean up a failed MCP startup | The checked handoff transfers one exact child and completion writer to cleanup. | The native adapter records before pipe setup and awaits that receipt on startup failure and capsule retirement. Relate the receipt to platform process-tree guarantees and full daemon shutdown. |
| Seal native MCP admission at daemon shutdown | The checked seal installs the terminal completion observer, transfers the complete registry, and observes the complete retained-receipt slice. The checked supervisor preserves the appended native receipt and refuses insertion after sealing. | The daemon requests termination directly for an exact child whose registration was detached and the manager-owned task waits on the retained receipt independent of any shutdown waiter. The lifecycle journal checks the decision to clear prior containment evidence after recovery scans. Native startup reconciles it before opening services and refuses unresolved observations. Relate the platform acknowledgment and unconfirmed results to OS crash and restart behavior. |
| Apply an MCP tool-list notice | The checked update replaces the installed catalog only for the notice origin and preserves the prior list on refusal. | Relate the native connection identity, peer delivery and open observation to revocation and asynchronous teardown. |
| Forward an external MCP tool call | Consent encoding and the selected peer, tool and arguments are checked at their respective interfaces. | Bind the authenticated caller and peer generation through reconnect, cancellation and the transport send. |

### HTTP connector dependency boundary

The capsule resolves reqwest 0.12.28, hyper-util 0.1.20 and hyper-rustls
0.27.9 from `Cargo.lock`. For one admitted hop, Astrid constructs a fresh client with
`SafeDnsResolver`, system proxies and retries disabled, and manual redirects.
The pinned reqwest builder feeds the configured resolver to
`HttpConnector::new_with_resolver`. Its direct HTTP and Rustls paths pass the
request URI to that connector without rewriting its authority.

In hyper-util's `client/legacy/connect/http.rs`,
`HttpConnector::call_async` parses the URI host and port. Literal addresses
skip DNS and rely on Astrid's per-hop literal admission. For hostnames the
connector consumes the custom resolver's iterator. `set_port` changes only
the port: an explicit URI port wins, and Astrid requests DNS answers with
port zero so an implicit URI port uses the scheme default. Family
preferences may partition or skip addresses. `ConnectingTcpRemote::connect`
passes an address from its partition to the native socket connect future.
The connector may attempt several approved addresses for a single hop.

This is a source audit of pinned dependencies. OS lookup observations, the
socket and TLS adapters, and eventual transport behavior remain premises of
the machine-checked claim. The localhost connector regression observes a
successful peer address and the admitted explicit port through the production
client, with a separate ambient proxy listener.

The detailed contract records additional guest, management and native operations, including filesystem, process, identity, package lifecycle, IPC and response delivery. Each end-to-end claim needs the production admission and actual sink, the affected principal and generation, its concurrency and restart behavior, and the trusted components for the claimed configuration. The verifier's obligation count does not measure the fraction of those claims established. [Hosted security contract](hosted-security-contract.md) · [Storage recovery contract](hosted-storage-contract.md)

For hosted guest KV, Verus checks owner selection, root transition bytes, the WAL record position and body, and publication bookkeeping. The production scanner, positional object rereader and verified stream scanner share logical header dispatch. It binds the kind, flags, sequence and ordinal to the header bytes and rejects features incompatible with the physical version. Production then checks the active transaction sequence and ordinal. The native and verified scanners call the same Commit admission function. It requires at least one observed root, decodes the canonical marker, rejects sequence zero, compares each observed counter in order and checks the digest before issuing Commit evidence. That evidence retains the scanner’s Begin offset together with the checked marker until the batch accumulator compares it with its pending transaction. A matching marker releases exactly the collected descriptors, while a torn tail releases none. On a stable byte image the verification loop follows frame boundaries through Commit and derives its counts and digest input from those bytes. The live dispatch loop in `wal/scan.rs` remains outside the verifier. Its agreement with the verified loop is a refinement obligation. The production buffer loop assembles short reads, checks the filled payload and restores the payload cursor after measuring file length. The host read and seek primitives must implement the stated stable-image contracts. A writer-to-reader theorem produces a Begin, Root and Commit and recovers its Root span when scanning from offset zero with an unrestricted payload limit. The checked map fold encodes the journal before recording the replacement root. Live commit and WAL replay use a checked traversal of the root's owning references. Its result covers new objects and the boundaries of previously validated subgraphs. Indexed arena reads check that the embedded digest and the computed identity of the returned record both match the requested name. The concrete object-frame writer and reader round-trip every field and labelled relation of a canonical record. The prepared WAL overlay retains the confirmed record and frame together and rejects conflicting bytes on repeat insertion. Unsealed and foreign transactions must check every supplied identity. Only a matching engine seal can carry a KV checkpoint into publication. Duplicate declarations in the incoming map must agree. The checked lookup prefers incoming records over the pending WAL overlay and the arena index. The worklist consumes the concrete reference target decoded from the wire. Proving live map provenance and cache validity remains open, alongside physical reads, crash recovery and caller receipts.

CI checks the Rust arithmetic called by `FuelRateLimiter::try_reserve` and
`FuelRateLimiter::settle_reserved`. The verifier entry point imports the
production source file directly. Cargo builds that same file on Astrid's normal
toolchain.

For bounded budgets, admission succeeds exactly when spent fuel, outstanding
reservations and the requested amount sum to at most the limit over mathematical
integers. An overflowing machine sum cannot admit a request. Settlement uses
saturating arithmetic. When the reservation exists and actual fuel is at most
the amount released, settlement cannot increase the sum of spent and reserved
fuel. Dropping an unsettled reservation passes its full amount as actual fuel.

The proof covers the two arithmetic functions. The caller is responsible for
serializing each principal's updates, maintaining reservation ownership, rolling
the window and obtaining the actual fuel count. The zero-budget exemption is
handled in the caller. IPC publication, cancellation ordering and restart are
outside these contracts.

Use [Verus 0.2026.11.22.1ce6a59](https://github.com/verus-lang/verus/releases/tag/release%2F0.2026.11.22.1ce6a59)
and its bundled Z3 and standard library. From the repository root:

```sh
rustup toolchain install 1.100.0 --profile minimal
verus --edition=2024 --crate-type=lib --no-cheating verification/hosted_authority.rs
cargo test --locked -p astrid-capsule-types --lib fuel_ledger
```

The proof trusts Verus, its integer primitive specifications and Z3. The
production executable also depends on the normal Rust compilation toolchain.

## Principal lifecycle and IPC

The verifier also checks the per-principal tracker transitions used under the
existing tracker mutex. A retired entry rejects a new operation without changing
its outstanding count. Successful admission increments without overflow. Finish
preserves the retirement state and decrements the count. Resume is explicit,
and the tracker can discard only an open entry with no active operations.

The shared guest publish path acquires the effective invocation principal's
operation guard after the bus capacity wait and keeps it across publication.
The tracker mutex orders admission against principal retirement. A previously
admitted operation can finish while quiescence waits for it. A regression test
exercises the point where retirement has closed the tracker but cancellation
has yet to reach the invocation.

The transition proofs do not certify the tracker adapters, token replacement,
authenticated ingress for forwarded requests, bus implementation, or global
coverage of privileged effects. The cancellation check and adapter tests remain
part of the assurance argument for this path.

## Guest filesystem

The physical-path, VFS-address and file-open proofs follow a guest path through admission, mount selection and native open options. For storage-backed files they also cover buffer construction, handle selection and the close-time publication callback. The [filesystem contract](hosted-native-security-contract.md#physical-and-logical-filesystem-authorization-paths) identifies the native locks, path operations and durable store behaviour that the proofs assume.

## Durable guest KV addresses

The verifier checks two stages of durable point addressing. The namespace selector
returns the admitted UID exactly when the requested namespace and observed UID
match the binding. The production entry encoder appends a zero byte and the
complete key to the namespace bytes. Its injectivity theorem shows two distinct
namespace/key pairs cannot share an entry address when both namespaces exclude
zero bytes, as required by the tree adapter. The proof applies equally to
non-ASCII UTF-8 and keys of different lengths.

For listing and deletion, the tree adapter uses that same encoder for the
inclusive lower bound. The verified upper-bound constructor increments the
last byte with a successor and discards trailing maximal bytes. The separator
always has a successor, including for an empty prefix. The interval theorem
uses unsigned lexicographic byte order and proves membership in both directions
for every encoded entry in a validated namespace. Checkpoint leaf selection, branch pruning and the two overlay iterator
comparisons now use a production comparator verified against that byte order.
A child containing any requested key between its declared fences must pass
the checked pruning decision, including the final child with no upper fence.
The point lookup used to suppress superseded checkpoint entries is checked on
the actual immutable overlay nodes. For a strictly ordered overlay, it returns
the stored value or explicit deletion marker for the requested key exactly
when that entry occurs anywhere in the tree. A missing key returns no entry.
The default overlay has an empty root. Its production insertion function now
proves that an ordered root stays ordered, including both rebalancing rotations.
For every query key, lookup on the new root returns the supplied value or
explicit tombstone for the written key and preserves the old result for every
other key. The proof concerns logical contents and ordering. Checkpoint decoding,
the declared child fences and full range traversal remain open. Applying the resulting deletion
replacements and publishing their new root remain open obligations.

The synchronous Wasmtime KV host call holds its operation guard across semaphore
acquisition and the backend future. On the native tree write path that future
waits for the blocking worker. The address theorem covers the bytes passed to
storage. Establishing when a mutation becomes visible relative to retirement,
cancellation or restart still requires a proof of the surrounding execution.

## Static capability patterns

Verus checks the production static capability matcher against a segment
specification. A middle wildcard consumes one segment and a trailing wildcard
consumes one or more. Exact segments compare byte for byte. This covers the
shared matcher used for principal and device policy decisions. URI-based
runtime capability tokens use a different matcher.

Scoped device issuance also checks every requested allow pattern for semantic
containment in an issuer allow pattern. Verus proves that a positive containment
decision implies every concrete capability accepted by the child pattern is
accepted by the covering issuer pattern. The pairing adapter still checks the
principal decision and inherits explicit issuer denies. This proof covers the
pattern relation, with the policy adapter, persistence, and use-time checks
remaining separate obligations.

## Durable token authority and restart

Verus checks the token status functions used by the capability store. Any
revocation marker denies admission. A consumption marker denies single-use
admission. A consume attempt succeeds only for a live unused token and a
winning persistence result. Recovery folds the durable markers for the same
token ID through monotone transitions. The replay lemma proves that an
arbitrary order or duplication of records preserves each observed marker.

The adapter orders final admission and revocation using one authority lock.
The live revocation fence closes before persistence. If persistence fails or
the task is canceled, the live fence stays closed. An acknowledged durable
revocation survives restart, even if physical token cleanup is incomplete.
Previously admitted operations can finish. Single-use consumption uses a
durable insert-if-absent, so retry after an ambiguous or canceled write cannot
win a second CAS.

Before sharing either authority store, hosted startup replays the loaded deletion reservations under one principal-directory read guard. Verus checks this production loop. For every alias, successful recovery preserves unrelated authority and fences the retained and live names of each reservation in both stores while clearing their allowance grants. The proof starts with the decoded ownership map and a sink whose store updates have the specified effects. The two native store adapters and the provenance of the decoded state remain assumptions. See the [hosted security contract](hosted-security-contract.md#restoring-retirement-fences-before-serving).

Startup loads both marker namespaces before exposing the store. Verus checks the two-element recovery schedule, the exact namespace used for each marker kind, and preservation of the supplied token key when constructing the write address. UUID formatting and parsing and complete enumeration by the backend remain assumptions. It also uses
the authoritative ownership snapshot to restore capability and allowance
fences for pending principal deletions. The authenticated kernel and admin
IPC preambles check those fences. Principal derivation checks under the
same management write lock as deletion. Invite and device redemption use
their own durable reservation paths. A kernel regression exits a subprocess
without calling shutdown, reopens the hosted backend, and checks revocation,
single use, incomplete principal retirement, and a live control token.

The token proof assumes one active capability-store authority per hosted
instance, correctly keyed complete storage reads, and the hosted backend's
atomic and durable CAS contract. Operation binding is checked on the actual
signed token admitted by the MCP adapter. The proof covers the token state
transitions and marker fold. It does not establish the cryptographic verifier,
storage engine crash model, distributed revocation, or complete mediation of
every hosted effect.

## Authority model

`hosted_authority_model.rs` is the specification side of the security contract.
A trace follows one grant through the transitions that change who may act
under it, the operations of one principal's tracker, or the fuel charged to
one principal under a fixed budget. Verus checks a theorem about every trace
of each kind:

- Once a revocation's durable write completed, the grant stays revoked for the
  rest of the trace, across retries and restarts, which closes every admission
  under it.
- A single-use grant admits at most one consumption in a trace.
- Once a consumption's durable write completed, the grant stays consumed for
  the rest of the trace, which closes single-use admission under it.
- A revocation keeps the grant revoked until the next recovery, whether or
  not its durable write completed, which closes every admission under it
  until then. A checked witness shows that a recovery which reads no marker
  for the grant reopens one whose write did not complete. That is the
  boundary of the restart guarantee.
- After retirement, a principal admits no operation until a resume that
  follows the retirement. Each engine instance has its own tracker.
- Charged and promised fuel never exceed the budget by more than the fuel that
  settlements charged beyond what they released. When no settlement charges
  beyond what it released, committed fuel stays within the budget.

The theorems are conditional on obligations the model cannot observe:

- Recovery reads every marker whose write completed earlier. Durable markers
  are only ever added, so the storage adapter must report them completely.
- The caller resumes a retired principal only once the kernel's retirement of
  that principal has ended.
- A settlement releases no more fuel than was promised. Production does not
  bound the fuel it charges: a metered call can consume more than it was
  promised before the meter traps at its next hook, and the settlement charges
  all of it. The fuel theorem bounds that overshoot by the excess charged.
  The within-budget statement holds only when no settlement charges beyond
  its promise.
- Rolling the window drops charged fuel and keeps promises, which the model's
  roll transition expresses.
- The budget is fixed along a trace. Production resolves it per call, so a
  decrease while promises are outstanding is outside the model.
- A zero budget means unlimited. Admission is exempt and settlement still
  charges the observed fuel to the window. Both are outside the model.
- The trace applies transitions one at a time. Production serializes each
  principal's fuel transitions with its window lock: `try_reserve` holds it
  from the admission check through the reservation, and settlement holds it
  across its load, arithmetic and store.
- `FuelRateLimiter::record` charges the window with no reservation. The
  hosted invocation path settles a reservation instead. `record` has no
  production caller there and is outside the model.

Production calls the transitions directly. Each carries the verified
postcondition that the `apply_*` and `fuel_*` functions restate in the model's
terms. Those functions record the grant and tracker transitions, decide
admission and compute settlement, and do not update the limiter's counters.
Startup rebuilds the live map with `recover_authority`, which invokes
`TokenStatus::recover_markers` for each grouped token ID. The verified loop
returns exactly the grouped keys with their own replayed status. The production grouping loop tags each successfully decoded row with the enumerated namespace and returns a decode error at the first failing row. For canonical input the admission theorem starts with the two lists of UUID keys returned by enumeration. Under the live authority write lock,
`revoke` calls the checked `fence_revocation` map update. The returned marker
namespace and token ID identify the fenced entry. Subsequent lookups of that
entry deny both token lifetimes and every other entry is preserved. Verus checks that the canonical lowercase hyphenated key written for all 16 UUID bytes decodes to exactly those bytes on startup. Native UUID byte access, UTF-8 conversion, the compatibility parser for legacy spellings, asynchronous KV writes and startup enumeration remain trusted at this boundary. The surrounding `revoke` adapter, `consume`,
`is_available` and `use_checked` adapters, and the limiter's window and
reservation counters, remain the unverified callers of these transitions.

The **Formal verification** workflow verifies the complete unmodified Verus entry
point and runs native containment, restart, and ext4 journal replay. To run its
proof step locally, use `python3 scripts/verification_defect_checks.py --baseline-only`
with the pinned verifier on the path.

The separate **Proof mutation testing** workflow runs the entire mutation suite
on demand for the selected ref. Its results qualify the proof's ability to
reject the listed defects.

Run `python3 scripts/verification_defect_checks.py` with the pinned verifier on
the path. It applies deliberate defects to a scratch copy and fails unless the
verifier exits unsuccessfully and identifies a failed proof obligation at the
expected source path. A solver limit or a compiler diagnostic alone leaves
the mutation inconclusive and fails the job. Each CI shard checks its
untouched scratch baseline under `--no-cheating` before running its assigned
mutations with the same verifier options. An invocation that exceeds ten
minutes terminates the verifier and its child processes, reports the case
and fails the shard. Weakening a callback
binding must fail in its trace consumer. Ordinary implementation mutations
must fail in the edited file. One defect puts a false
assertion at the start of every listed theorem, consumer and witness, which
shows that body is checked. The others edit the production transitions, every
bridge and the conditions of the proofs. Consumers derive reusable denial from
the two revocation theorems and the consumed component over its whole range
from the consumption theorem, so narrowing any of the three back to
single-use denial fails a check. CI runs it after the main check.

A defect check cannot detect a statement that is weakened but still true
unless a listed proof derives its conclusion from the stronger statement.
`retirement_closes_after_an_earlier_resume` derives its conclusion from the
retirement theorem on an abstract trace, so restoring the earlier vacuous
condition of that theorem fails a check. The two revocation consumers are the
same guard for the revocation theorems, and the two consumption consumers
are that guard for the consumption theorem's component and its first index.
