# Hosted guest effect register

## Guest host implementation inventory

The function and implicit destructor counts below come from the resolved kernel world. Each adapter path is relative to `crates/astrid-capsule/src/engine/wasm/host`. The table identifies where to start tracing each family. A trace must also account for callbacks, shared backends and errors that publish state before returning.

The linker inventory test builds a component from this same resolved world,
checks that the component imports every listed function and resource at its
declared interface version, and pre-instantiates it with the production
registration function. The test checks registration and type compatibility.
Effect mediation still depends on the individual adapter proofs below.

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

### Filesystem effect register

The following rows exhaust `astrid:fs/host@1.0.0` in the resolved kernel world.
The fifteen `refuses` rows call the checked filesystem refusal routine
directly. It returns an error without access to a backend or resource table.
A native regression invokes those host methods with a mounted workspace and
checks that the file, destination and resource table stay unchanged. The
remaining rows describe source-observed adapter behavior. The live
operations use `resolve_guest_path`, `admit_vfs` and `with_vfs_operation` in
`fs/mod.rs`. After acquiring execution capacity, the shared effect adapter
uses a checked gate that only constructs the backend future on successful device
admission, supplies the exact admitted path to backend dispatch, returns the
same device guard, and awaits while the guard is held.
The selected mount, path, native callback and final bytes remain
refinement obligations. The live adapters also admit or publish audit events;
their audit sink effects and error paths need the same correspondence. Read, write, unlink and both mkdir variants
release the exact mount and path through the checked write-ahead audit gate.
The write also carries the exact payload associated with its digest. A native
regression checks that refusal by the admission sink prevents the guest read,
write, unlink and both mkdir variants from returning data or changing the
mounted filesystem. The kernel admission ticket uses checked state transitions under
its mutex. A timeout that abandons a pending ticket prevents a later writer result
from granting admission. A settled ticket cannot be changed by a timeout. The
writer uses a checked batch decision before releasing tickets: the append must
return exactly one successful result per submitted slot. The audit log also uses a
checked decision that requires every storage acknowledgement before returning signed
IDs and preserves each signed entry ID in submission order. Batch preparation
derives the record key and encoded value from the same signed row and reuses
the key for its commit marker. The single-entry append and intent replay use
the same checked encoding, passing the written row key to marker publication.
Intent replay uses a checked gate to obtain the write future only when the
recorded head ID and hash match the signed row. Principal-page readback checks the recovered row
against its entry, session and principal identifiers before returning the original
row. Binding the acknowledgements to those exact recovered records remains open. The
implicit destructor releases a guest resource but does not perform native file
I/O in its adapter.

| WIT function or destructor | Source-observed effect or target | Adapter | Open proof obligation |
| --- | --- | --- | --- |
| `file-handle.read-at` | Refuses; no positional read | `fs/file_handle.rs` | The production helper supplies only a refusal to the guest error mapper, with no backend callback. The host import regression exercises this refusal. Guest ABI handling remains open. |
| `file-handle.write-at` | Refuses; no positional write | `fs/file_handle.rs` | The production helper supplies only a refusal to the guest error mapper, with no backend callback. The host import regression exercises this refusal. Guest ABI handling remains open. |
| `file-handle.sync-data` | Refuses; no file sync | `fs/file_handle.rs` | The production helper supplies only a refusal to the guest error mapper, with no backend callback. The host import regression exercises this refusal. Guest ABI handling remains open. |
| `file-handle.sync-all` | Refuses; no file sync | `fs/file_handle.rs` | The production helper supplies only a refusal to the guest error mapper, with no backend callback. The host import regression exercises this refusal. Guest ABI handling remains open. |
| `file-handle.stat` | Refuses; no metadata read | `fs/file_handle.rs` | The production helper supplies only a refusal to the guest error mapper, with no backend callback. The host import regression exercises this refusal. Guest ABI handling remains open. |
| `file-handle.set-len` | Refuses; no truncate | `fs/file_handle.rs` | The production helper supplies only a refusal to the guest error mapper, with no backend callback. The host import regression exercises this refusal. Guest ABI handling remains open. |
| `fs-open` | Refuses; no file handle allocated | `fs/mod.rs` | The production helper supplies only a refusal to the guest error mapper, with no backend callback. The host import regression exercises this refusal. Guest ABI handling remains open. |
| `fs-exists` | Probes existence at the resolved VFS path | `fs/mod.rs` | Checked dispatch passes the admitted mount handle and relative path into the probe and returns true only for an affirmative backend result. The existence proof composes principal policy and device admission through exact mount selection. Native path conversion and VFS/OS effects remain open. |
| `fs-mkdir` | Probes parent then creates at the resolved VFS path | `fs/mod.rs` | Checked write dispatch uses the admitted directory handle and path. The checked preflight withholds the admitted target when the parent probe returns false or an I/O error. Parent lookup and native create correspondence under races remain open. |
| `fs-mkdir-all` | Creates directories at the resolved VFS path | `fs/mod.rs` | Checked write dispatch uses the admitted directory handle and path. Native recursive creation still needs per-component correspondence. |
| `fs-readdir` | Discloses names at the resolved VFS directory | `fs/mod.rs` | The checked probe binds the input to the admitted mount and path. The checked projection preserves the backend entry count and name at each position. The composition retains the exact device guard through that projection and preserves native errors. Native enumeration and generation lifetime remain open. |
| `fs-stat` | Discloses metadata at the resolved VFS path | `fs/mod.rs` | The checked composition uses the admitted mount and path, retains the device guard and preserves either the backend error or the projected metadata before WIT conversion. The checked composition sends the error from the selected native observation through the guest classifier, keeping missing, denied, boundary escape and invalid-handle results distinct and carrying other error messages through unchanged. Device refusal returns before dispatch. The checked field mapping preserves size, derives kind from the same flags and converts the backend timestamp to signed WIT seconds with zero nanoseconds. The checked record also supplies zero mode bits and absent creation and access times. The synchronous host bridge has a regression showing that device retirement waits for a started metadata operation after caller abort. The native-mount integration test checks the generated Rust return record against distinct file sizes and modification seconds on six mount instances, plus directory kind and typed missing-file errors. The integrated proof checks native root-versus-entry dispatch on the captured directory and path through device admission and guest metadata projection, preserving the observed kind, size, modification seconds or backend error. Missing or pre-epoch modification time becomes zero. A Wasmtime component guest calls the production link and decodes every successful metadata field and the typed missing-file tag from canonical ABI memory. Native system calls, timestamp extraction, a proof of the complete canonical ABI layout and the async guard lifetime remain open. |
| `fs-stat-symlink` | Refuses; no symlink metadata read | `fs/mod.rs` | The production helper supplies only a refusal to the guest error mapper, with no backend callback. The host import regression exercises this refusal. A Wasmtime guest also checks the lowered unknown-error tag and operation-specific message prefix for this refusal. |
| `fs-unlink` | Deletes at the resolved VFS path | `fs/mod.rs` | Checked delete dispatch uses the admitted directory handle and path. A composed proof follows audit and device admission into the delete-only dispatch and preserves its native result. Native object identity under races remains open. |
| `read-file` | Stats, opens, reads and closes the resolved VFS file | `fs/mod.rs` | The admitted path owns the invocation guard and retains the mount through stat, open, read and close. Both the stat size and returned byte count must pass the checked guest limit. The checked disclosure returns the exact backend bytes on success and preserves a backend error. Native object identity and worker lifetime under races remain open. |
| `write-file` | Opens, writes and closes the resolved VFS file | `fs/mod.rs` | The admitted path owns the invocation guard and retains the mount through open, write and close. The checked dispatch forwards the same bytes used for the audit digest to the admitted mount. The checked outcome reports success only if write and close succeed, with write errors taking precedence. A checked payload pairs the unchanged input bytes with the digest callback result. The adapter uses the pair for the audit event and backend write. Native worker lifetime, audit persistence and correspondence to final stored bytes remain open. |
| `fs-append` | Refuses; no append | `fs/mod.rs` | The production helper supplies only a refusal to the guest error mapper, with no backend callback. The host import regression exercises this refusal. Guest ABI handling remains open. |
| `fs-copy` | Refuses; no copy | `fs/mod.rs` | The production helper supplies only a refusal to the guest error mapper, with no backend callback. The host import regression exercises this refusal. Guest ABI handling remains open. |
| `fs-rename` | Refuses; no rename | `fs/mod.rs` | The production helper supplies only a refusal to the guest error mapper, with no backend callback. The host import regression exercises this refusal. Guest ABI handling remains open. |
| `fs-remove-dir-all` | Refuses; no recursive deletion | `fs/mod.rs` | The production helper supplies only a refusal to the guest error mapper, with no backend callback. The host import regression exercises this refusal. Guest ABI handling remains open. |
| `fs-canonicalize` | Refuses; no canonical path disclosure | `fs/mod.rs` | The production helper supplies only a refusal to the guest error mapper, with no backend callback. The host import regression exercises this refusal. Guest ABI handling remains open. |
| `fs-read-link` | Refuses; no link-target disclosure | `fs/mod.rs` | The production helper supplies only a refusal to the guest error mapper, with no backend callback. The host import regression exercises this refusal. Guest ABI handling remains open. |
| `fs-hard-link` | Refuses; no hard link | `fs/mod.rs` | The production helper supplies only a refusal to the guest error mapper, with no backend callback. The host import regression exercises this refusal. Guest ABI handling remains open. |
| `[drop]file-handle` | Consumes the stub representation without native I/O | `fs/file_handle.rs` | The checked production leaf takes only the stub handle and has no backend or host table access. The regression confirms a host table entry at the same representation survives. Wasmtime disposal remains an adapter assumption. |

### IO poll effect register

These rows exhaust `astrid:io/poll@1.0.0` in the resolved kernel world. The
pollable's resource-table index is the immediate target, but the underlying
readiness future may observe or mutate an IPC, network, HTTP or process object.
In particular, TCP-listener readiness can accept a connection, reserve a stream
slot, store that connection and emit an audit event before the `poll` import
returns. Its readiness guard takes one locked observation of the Store's
published principal, runtime generation, and device state. The checked
publication preserves all three together and keeps denied device admission
distinct from a caller without a device. The checked admission requires
both to match the watcher before consulting the device session, and the
watcher checks owner retirement before admission. The Store releases its
published session on poll return. While the poll is live, the checked
retirement transition drops only a session whose own retirement is signalled. The subscription path
resolves the requested listener, holds its device admission through watcher
publication, and passes that listener's weak handles and binding into the
watcher constructor. The native adapter passes the exact inserted watcher
representation in owned mode to Wasmtime. On successful publication the
pollable owns that private parent. On allocation failure the registration
path requests cleanup of that same watcher. The watcher resolves both weak resources before proceeding,
then decides whether to start a fresh accept from its current admission and
the locked pending slot. The proof connects both selectors and excludes
another accept while a reserved connection remains in that slot. PR #2607's cancellable poll
and block bridge is on main and is integrated here. Both paths use the checked result selector. A cancelled
wait returns a cancellation error, an existing native error is preserved,
and a successful result is withheld when listener retirement was observed.
The final selection preserves a nonempty ready list only when all indices
refer to positions in the original guest request. A native regression checks
that a repeated ready handle yields both guest positions. Wasmtime still
supplies the mapping from typed handles to the actual ready parents.
The immediate `ready` path uses checked disclosure as well. Only an
affirmative native result can return true, and an observed retirement
forces false.
Before the native readiness adapter runs, the checked gate resolves every
requested handle in the same Store's typed table. It refuses the first
lookup failure before entering any readiness callback. The proof composes
the scan with the supplied table membership contract. Resource creation-time
principal and generation, the exact underlying object, and the native typed
lookup itself remain refinement obligations. The WIT also promises a possible
per-principal cap below 256; the current adapter only applies the hard cap.

| WIT function or destructor | Source-observed effect or target | Adapter | Open proof obligation |
| --- | --- | --- | --- |
| `poll` | Polls the supplied representations and reveals ready indices; a TCP-listener future may accept and reserve a connection | `io.rs` | Bind every representation to its creating principal, generation and underlying object; prove callback effects, returned indices and cancellation under retirement. |
| `pollable.ready` | Checks one resource-table entry; an immediately ready TCP listener may accept and reserve a connection | `io.rs` | Bind the callback target and caller before its effect; reject retired authority before disclosure. |
| `pollable.block` | Waits on one entry; a TCP-listener future may accept and reserve a connection | `io.rs` | Bind its creating principal and generation; prove callback effects, cancellation and no late readiness after retirement. |
| `[drop]pollable` | Deletes the pollable and possibly its owned parent resource | `io.rs` | The TCP readiness regression uses guest disposal to remove both pollable and owned watcher after the listener and its quota have been released. Native table disposal and remaining resource kinds still require refinement. |

### IO stream effect register

These rows exhaust `astrid:io/streams@1.0.0`. The hosted linker
registers only Astrid interfaces. Its generated bindings use WASI's Rust
dynamic stream types internally. The guest-reachable producers for these types
are HTTP and TCP placeholders that insert closed sentinels. The sentinels
have no byte source or native destination. A component-linker regression
checks that WASI stream-producing interfaces cannot be linked.
Immediate methods use a typed table lookup and current principal-directory
binding. Blocking methods also acquire I/O capacity and retain invocation and
device admission while polling the WASI future. The rows below record the
adapter obligations for dynamic streams, including typed resource custody,
cancellation, and disposal. Native-source and destination claims for live
streams would require binding each producer to its creator and endpoint when
such streams are enabled.

| WIT function or destructor | Source-observed effect or target | Adapter | Open proof obligation |
| --- | --- | --- | --- |
| `input-stream.read` | Reads and discloses up to the requested length from a dynamic input stream | `io.rs` | Bind selected stream, native source, actual bytes and caller generation. |
| `input-stream.blocking-read` | Waits for input, then reads and discloses bytes | `io.rs` | Bind source and bytes through each wait, cancellation and final disclosure. |
| `input-stream.skip` | Consumes bytes without returning their contents | `io.rs` | Bind consumed count and actual native source to admission. |
| `input-stream.blocking-skip` | Waits, then consumes input bytes | `io.rs` | Bind the source and consumed count across waits and retirement. |
| `input-stream.subscribe` | Creates a child readiness pollable for the input stream | `io.rs` | Bind the child to its parent, creator and future callback effects. |
| `output-stream.check-write` | Discloses the current write permit for a dynamic output stream | `io.rs` | Bind the permit to the selected destination and current owner. |
| `output-stream.write` | Writes guest bytes to the selected output stream | `io.rs` | Bind the original payload, permit and actual native destination. |
| `output-stream.blocking-write-and-flush` | Segments guest bytes, writes and flushes the output stream | `io.rs` | Bind every segment and flush through cancellation and partial completion. |
| `output-stream.flush` | Requests a flush on the selected output stream | `io.rs` | Bind the dirty output and actual flush target to admission. |
| `output-stream.blocking-flush` | Waits for flush completion | `io.rs` | Bind completed bytes and destination across wait and retirement. |
| `output-stream.subscribe` | Creates a child readiness pollable for the output stream | `io.rs` | Bind the child to its parent, creator and future callback effects. |
| `output-stream.write-zeroes` | Writes the requested number of zero bytes | `io.rs` | Bind actual count, permit and native destination. |
| `output-stream.blocking-write-zeroes-and-flush` | Segments zero-fill writes and flushes | `io.rs` | Bind each count and flush across cancellation and partial completion. |
| `output-stream.splice` | Reads from one stream and writes to another in one host call | `io.rs` | Bind both resource identities, read bytes, permit and output target. |
| `output-stream.blocking-splice` | Waits for both ends and transfers bytes | `io.rs` | Bind both identities and each transferred chunk across waits and retirement. |
| `[drop]input-stream` | Disposes the input stream and any native resource it owns | `io.rs` | Prove the selected table entry and child-edge refusal match backend disposal. |
| `[drop]output-stream` | Disposes the output stream and may flush or close its backend | `io.rs` | Prove exact destination cleanup, child-edge refusal and cancellation behavior. |

### IO error effect register

The error resource carries backend failure details. Its debug string is a
disclosure even when the original stream operation returned an error.

| WIT function or destructor | Source-observed effect or target | Adapter | Open proof obligation |
| --- | --- | --- | --- |
| `error.to-debug-string` | Discloses the selected backend error's debug representation | `io.rs` | Bind the error resource and its origin to the current caller before disclosure. |
| `[drop]error` | Deletes the selected error resource | `io.rs` | Bind table disposal to the exact entry; prove no unrelated resource is removed. |

### Network effect register

These rows exhaust `astrid:net/host@1.0.0` in the resolved kernel world.
The live TCP and Unix adapters use resource-table representations that may
survive a pooled invocation. A table lookup alone does not bind a resource to
the current principal and generation. DNS resolution and TCP connection also
have native targets selected after the manifest gate. The rows describe the
current adapter, including UDP refusal and the stream sentinels; they do not
assert production refinement or safety under resource reuse. TCP listener
readiness can accept and reserve a connection through the IO poll imports.

| WIT function or destructor | Source-observed effect or target | Adapter | Open proof obligation |
| --- | --- | --- | --- |
| `unix-listener.accept` | Attempts admission from the control socket and publishes a stream | `net/unix_listener.rs` | Bind accepted peer, handshake and stream to the invoking principal and generation. |
| `unix-listener.poll-accept` | Waits for a control-socket peer and may publish a stream | `net/unix_listener.rs` | Bind peer and publication across wait, cancellation and retirement. |
| `unix-listener.subscribe-readiness` | Publishes an always-ready pollable | `net/unix_listener.rs` | Only the inert parent enters the checked registration. The host regression exercises readiness and disposal without resolving the source. Native table and guest ABI refinement remain open. |
| `tcp-listener.accept` | Accepts or claims a reserved TCP connection and publishes a stream | `net/tcp_listener.rs` | Bind listener, actual peer, quota and published stream to admission. |
| `tcp-listener.poll-accept` | Waits, accepts or claims a reserved TCP connection | `net/tcp_listener.rs` | Bind listener and peer through wait, cancellation and publication. |
| `tcp-listener.local-addr` | Discloses the selected listener's local address | `net/tcp_listener.rs` | Bind address and listener to the current caller. |
| `tcp-listener.subscribe-readiness` | Publishes a pollable whose callback may accept and reserve a connection | `net/tcp_listener.rs` | The checked registration passes the inserted watcher to child subscription and requests its removal if subscription fails. Each readiness admission samples the caller identity, generation and device decision under one stamp lock. The checked guard refuses a mismatched caller, denied device, or retired principal. After accept the checked outcome keeps the exact socket and peer together. Cancellation or refused admission calls close on that socket and retains its peer for the denial. The terminal atomic quota result feeds the checked audit and reservation decision for the same accepted value. The composed transition increments the observed count only below the configured cap, including refusal at saturation. A refused quota does not yield a reservation, and an allowed quota charges local accounting before audit. Dropping an unclaimed reservation takes the exact pending socket, clears its slot and invokes the checked decrement for both quota counters. When a socket has been claimed, the checked delivery recheck forwards the original value with its admission, or forwards the original denial and sends the socket to cleanup before stream registration. For admitted delivery, the proof carries the socket and admission through registration. It checks that a reserved connection uses its existing charge, a fresh connection needs capacity, and publication failure releases the charge. Native socket closure, atomic quota updates and the audit sink remain refinement boundaries. |
| `tcp-stream.read` | Reads a framed message; may stamp ingress identity | `net/tcp_stream.rs` | Bind source socket, returned frame and identity stamp to current authority. |
| `tcp-stream.write` | Writes a framed message to the selected socket | `net/tcp_stream.rs` | Bind payload and actual peer across timeout and cancellation. |
| `tcp-stream.read-bytes` | Reads and discloses bytes from the selected socket | `net/tcp_stream.rs` | Bind returned bytes and source to current authority. |
| `tcp-stream.write-bytes` | Writes guest bytes to the selected socket | `net/tcp_stream.rs` | Bind payload, actual count and destination under partial writes. |
| `tcp-stream.peek` | Discloses available TCP bytes without consuming them | `net/tcp_stream.rs` | Bind disclosed bytes and native TCP socket to admission. |
| `tcp-stream.shutdown` | Shuts down directions of the selected TCP socket | `net/tcp_stream.rs` | Bind shutdown direction and actual socket to admission. |
| `tcp-stream.peer-addr` | Discloses the selected TCP peer address | `net/tcp_stream.rs` | Bind address and socket to current caller. |
| `tcp-stream.local-addr` | Discloses the selected TCP local address | `net/tcp_stream.rs` | Bind address and socket to current caller. |
| `tcp-stream.set-nodelay` | Changes TCP_NODELAY on the selected socket | `net/tcp_stream.rs` | Bind option value and actual socket to admission. |
| `tcp-stream.nodelay` | Discloses TCP_NODELAY on the selected socket | `net/tcp_stream.rs` | Bind observed value and socket to current caller. |
| `tcp-stream.set-read-timeout` | Changes the selected stream slot's read deadline | `net/tcp_stream.rs` | Bind mutable slot and later reads to the same owner. |
| `tcp-stream.read-timeout` | Discloses the selected stream slot's read deadline | `net/tcp_stream.rs` | Bind returned value and slot to current caller. |
| `tcp-stream.set-write-timeout` | Changes the selected stream slot's write deadline | `net/tcp_stream.rs` | Bind mutable slot and later writes to the same owner. |
| `tcp-stream.write-timeout` | Discloses the selected stream slot's write deadline | `net/tcp_stream.rs` | Bind returned value and slot to current caller. |
| `tcp-stream.set-hop-limit` | Changes the selected TCP socket's hop limit | `net/tcp_stream.rs` | Bind value and actual socket to admission. |
| `tcp-stream.hop-limit` | Discloses the selected TCP socket's hop limit | `net/tcp_stream.rs` | Bind value and socket to current caller. |
| `tcp-stream.set-keepalive` | Changes keepalive on the selected TCP socket | `net/tcp_stream.rs` | Bind value and actual socket to admission. |
| `tcp-stream.keepalive` | Discloses keepalive state of the selected TCP socket | `net/tcp_stream.rs` | Bind returned state and socket to current caller. |
| `tcp-stream.set-linger` | Changes linger on the selected TCP socket | `net/tcp_stream.rs` | Bind value and actual socket to admission. |
| `tcp-stream.linger` | Discloses linger on the selected TCP socket | `net/tcp_stream.rs` | Bind returned value and socket to current caller. |
| `tcp-stream.set-reuseaddr` | Changes address reuse on the selected TCP socket | `net/tcp_stream.rs` | Bind value and actual socket to admission. |
| `tcp-stream.reuseaddr` | Discloses address reuse on the selected TCP socket | `net/tcp_stream.rs` | Bind returned value and socket to current caller. |
| `tcp-stream.subscribe-readable` | Publishes an always-ready pollable | `net/tcp_stream.rs` | Only the inert parent enters the checked registration. The host regression exercises readiness and disposal without resolving the source. Native table and guest ABI refinement remain open. |
| `tcp-stream.read-stream` | Publishes a closed input-stream sentinel | `net/tcp_stream.rs` | The host constructs a closed input sentinel without passing a socket. The checked publication retains the exact insertion result and the sentinel always returns Closed. Native table and child disposal correspondence remain trusted. |
| `tcp-stream.write-stream` | Publishes a closed output-stream sentinel | `net/tcp_stream.rs` | The host constructs a closed output sentinel without passing a socket. The checked publication retains the exact insertion result and the sentinel always returns Closed. Native table and child disposal correspondence remain trusted. |
| `udp-socket.send-to` | Refuses; no UDP send | `net/udp_socket.rs` | The host import returns the checked denial without passing a resource or calling a native UDP operation. |
| `udp-socket.recv-from` | Refuses; no UDP receive | `net/udp_socket.rs` | The host import returns the checked denial without passing a resource or calling a native UDP operation. |
| `udp-socket.connect` | Refuses; no UDP connect | `net/udp_socket.rs` | The host import returns the checked denial without passing a resource or calling a native UDP operation. |
| `udp-socket.disconnect` | Refuses; no UDP disconnect | `net/udp_socket.rs` | The host import returns the checked denial without passing a resource or calling a native UDP operation. |
| `udp-socket.send` | Refuses; no UDP send | `net/udp_socket.rs` | The host import returns the checked denial without passing a resource or calling a native UDP operation. |
| `udp-socket.recv` | Refuses; no UDP receive | `net/udp_socket.rs` | The host import returns the checked denial without passing a resource or calling a native UDP operation. |
| `udp-socket.peer-addr` | Refuses; no UDP peer disclosure | `net/udp_socket.rs` | The host import returns the checked denial without passing a resource or calling a native UDP operation. |
| `udp-socket.set-read-timeout` | Refuses; no UDP option change | `net/udp_socket.rs` | The host import returns the checked denial without passing a resource or calling a native UDP operation. |
| `udp-socket.local-addr` | Refuses; no UDP address disclosure | `net/udp_socket.rs` | The host import returns the checked denial without passing a resource or calling a native UDP operation. |
| `udp-socket.subscribe-readable` | Publishes an always-ready pollable | `net/udp_socket.rs` | Only the inert sentinel enters the checked registration sequence. Subscription uses the exact inserted parent and rolls it back on failure. Native table and Wasmtime child-drop semantics remain trusted. |
| `bind-unix` | Publishes a descriptor for the pre-provisioned control socket | `net/mod.rs` | Bind gate, selected socket identity, audit and table insertion to caller. |
| `bind-tcp` | Binds a loopback TCP listener and publishes its handle | `net/mod.rs` | Bind checked host and port to actual bound address, listener and quota. |
| `connect-tcp` | Resolves host, connects to a selected TCP address and publishes a stream | `net/mod.rs` | The checked write-ahead gate passes the same host and port into resolution or returns the original denial. The proof checks the DNS observation for that endpoint and passes the same nonempty, admitted address slice to the connector. Before guest delivery, the native path observes the socket peer and drops the socket on observation failure or a peer outside the same admitted list. The checked publication sequence requires that confirmed socket, takes a fresh quota unit, returns the exact table handle and rolls back the charge on insertion failure. The checked completion rejects an absent result or cancellation observed after successful confirmation and preserves a reported timeout or other error without touching the table. A single monotonic deadline starts after capacity acquisition and bounds DNS, dialing and peer confirmation. A completion observed at or after that deadline cannot reserve quota or publish. Native DNS, dial, peer observation, timer scheduling, cancellation linearization and atomic quota/resource-table correspondence remain open. |
| `udp-bind` | Refuses; no UDP bind | `net/mod.rs` | The host import returns the checked denial without passing a resource or calling a native UDP operation. |
| `lookup-host` | Resolves a hostname and discloses filtered addresses | `net/dns.rs`, `net/stream.rs` | The native adapter requests write-ahead audit admission for the same hostname after the manifest gate and before entering the guarded resolver. The checked manifest decision rejects a denial or cancelled observation before audit admission and resolution. It records denied authorization and the outcome of admitted resolution. The checked admission step passes that exact hostname to the resolver only after write-ahead admission succeeds. The checked completion passes the exact hostname and resolver outcome to the audit adapter before returning that outcome to the guest. A composed consumer checks caller policy, the acquired guard, manifest decision, write-ahead result, native worker start decision, final binding and cancellation selection, and completion audit together. It checks that a worker refusal or lost binding can produce only Closed, and that a completion audit records precisely the result selected for the guest. Native sink persistence correspondence remains open. The host copies the admitted hostname into the blocking task, and the checked worker passes that exact input to the native resolver adapter. The host uses the checked ordered projection for the completed answers. The production formatter receives the exact successful answer list only if the post-resolution cancellation sample permits it. A final cancellation sample remains at guest publication. It emits only display values selected by the production address policy, in resolver order with duplicates preserved. The checked per-answer handoff formats the exact socket address whose IP passed that policy, preserving the supplied endpoint as the formatter input. For native IPv4, the runtime and CLI use the same checked octet classifier, and a composed consumer forbids disclosure of the blocked prefix when the airlock bypass is off. The corresponding IPv6 consumer covers native prefixes, mapped and compatible IPv4, and the embedded address fields for NAT64, 6to4 and Teredo. Both consumers exercise the actual runtime airlock decision with the supplied operator setting, and use the shared classifier on the same address when the airlock is enabled. The checked caller admission requires the exact hostname to pass restricted principal policy and retains the exact acquired operation guard. The guard spans the manifest check and resolver. Both waits respect the captured cancellation token, and a final checked completion refuses successful disclosure if cancellation is observed. Before native resolution starts, the resolver captures caller UID and device registration. Each resolver poll and the final disclosure require the same directory binding and a live device. The checked poll handoff delivers the exact task context to the adapter. Its composed consumer invokes the resolver poll only when the device and binding observations allow it and cancellation is absent. The checked completion releases the exact result through that binding or returns Closed, and successful output is refused if cancellation is observed. The directory and device read guards are released when a poll returns. The native resolver worker owns its blocking slot and shares the principal operation guard and device session until exit, including if guest cancellation drops the observer. The checked worker step borrows the same owned admission for the start check and returns it with the resolver outcome or refusal. The native blocking closure holds that returned value until it exits. Principal quiescence and device retirement still wait for that worker. The observer aborts queued work on drop. A running OS resolver can finish without a guest result. A queued worker rechecks cancellation, device, directory and principal retirement when it starts and refuses if any observed condition denies it. The checked native start selector denies a missing device or directory observation and any false inner decision. Its consumer composes those observations with cancellation and the checked principal retirement decision. The successful admission sample precedes native resolution, which may already be admitted when retirement begins. Cancellation is sampled at the native start and at disclosure. The exact linearization against asynchronous cancellation, native policy/formatting correspondence, and OS resolver liveness remain open. |
| `[drop]unix-listener` | Releases the selected control-socket marker | `net/unix_listener.rs` | Only an owned guest handle is retagged. The checked destructor sees the same representation in the same exclusively borrowed table, validates type and child edges, and calls deletion only for that slot. The host regression checks that borrowing and a mismatched table entry leave the table intact. Wasmtime lowering and index reuse across Store reset remain refinement obligations. |
| `[drop]tcp-listener` | Removes and closes the selected TCP listener | `net/tcp_listener.rs` | The checked owned-slot selection and typed disposal use the exact listener marker. The host regression checks that unrelated rows and listener quota survive refusal. Native closure and reservations remain refinement obligations. |
| `[drop]tcp-stream` | Removes the selected stream and releases its quota or identity | `net/tcp_stream.rs` | The checked transition releases the same stream representation for its quota and identity cleanup only after successful typed deletion. The host regression checks all three stream counts, borrowed refusal, and preservation of unrelated rows. Native closure, identity map updates and event delivery remain refinement obligations. |
| `[drop]udp-socket` | Removes a UDP socket slot, if one exists | `net/udp_socket.rs` | The checked dispatch selects the exact owned representation. The shared deletion adapter requires a typed slot with no live children and removes that same entry. The regression checks borrowed handles, dependent children and unrelated rows. No supported import creates a UDP socket slot. Wasmtime table semantics remain part of the trusted boundary. |

The `sys.get-config` adapter retains the principal operation and the caller's
exact device session through the synchronous SecretStore read. A paused read
regression checks that device retirement waits for that read, then denies a
late read after the profile removes the registration. The native SecretStore,
session registry, source key selection and returned secret still need a
machine-checked production refinement. Other `sys` effects remain separate
inventory obligations.

The ten `sys` imports in `host/sys.rs` have distinct effects. This source trace
records the current admission boundary; it is not a proof that their native
adapters refine the policy. `begin_host_operation` retains the invocation's
principal operation, and `begin_device_operation` retains its caller device.

| Import | Observable effect or target | Current production boundary | Open obligation |
| --- | --- | --- | --- |
| `get-config` | Discloses the requested secret, operator overlay or manifest value | Principal and device operations before lookup | Bind the selected key, source scope and returned bytes through the store and device lifetime. |
| `get-caller` | Discloses the copied caller principal, source ID and timestamp | Principal and caller-device operations held through the copied snapshot | Bind the copied fields to the authenticated dispatch and admitted registration in a machine-checked production refinement. |
| `log` | Writes the selected native log file or tracing subscriber | Principal and device operations before file resolution and write dispatch | Bind selected file, generation and exact record through deferred open, partial writes and retirement. |
| `signal-ready` | Publishes capsule readiness on the retained watch sender | The worker channel binds both endpoints to the Store generation. Startup and the checked send refuse mismatches. The signed device retirement guard stays live through publication. | Worker activation checks the channel and locked Store generation and rejects observable cancellation. The run adapter checks its cancellation observation at every guest poll and preserves the selected future and poll context. Relate concurrent cancellation and teardown to runtime publication. |
| `clock-ms` | Discloses wall-clock time | Public ambient observation from trusted `SystemTime`; no live operation guard | The checked conversion preserves the sample through saturation or returns zero before the epoch. Repeated-call resource accounting remains open. |
| `clock-monotonic-ns` | Discloses elapsed time from a process anchor | Public ambient observation from trusted `Instant`; no live operation guard | The checked conversion preserves native sample order through saturation. The shared process anchor and repeated-call resource accounting remain native obligations. |
| `sleep-ns` | Uses a blocking slot and timer for at most 60 seconds | Principal and caller-device admission; bounded slot and timer are cancelled by invocation or device retirement, even while queued | Prove the slot, timer and cancellation observations correspond to the admitted generation and signed registration. |
| `random-bytes` | Draws up to 4,096 bytes from the OS CSPRNG | Public ambient primitive; source-included selector proves the per-call allocation bound before the fallible trusted `SysRng` read | Bind the selected length to the native fill and returned bytes; account for repeated-call resource use and the OS CSPRNG trust boundary. |
| `check-capsule-capability` | Discloses one named capability of a selected installed capsule | Principal and caller-device operations held across UUID parse, registry read and principal-scoped instance lookup | The source-included scoped lookup checks alias precedence and unique legacy selection. Prove that the selected instance, requested capability, returned decision and caller registration match the admitted native operation, including the async registry wait. |
| `enumerate-capabilities` | Discloses the held-capability snapshot captured at load | Principal and caller-device operations held through the clone of `capability_names` | Prove the snapshot belongs to the admitted generation and specify its behavior after grant withdrawal. |

The public ambient clock and random imports have no live device guard.
`get-caller` and both capability-introspection imports now retain the
caller-device operation through disclosure. `sleep-ns` retains it while waiting
for a host slot and timer, and cancels promptly when the signed device retires.
A regression holds every host slot, retires the signed device and confirms the
pending sleep cancels without acquiring a slot or reporting progress. Another
regression retires the exact registration after the timer resolves and before
the guest result is selected. The completion must return cancelled and retain
the old progress flag. For a signed caller, native result selection holds the
admitted session's retirement read guard while sampling invocation cancellation
and recording progress. A separate regression denies the copied caller context
after signed-device retirement. A capability-introspection regression blocks a
`check-capsule-capability` registry read, confirms device retirement waits for
that admitted lookup, then confirms late lookups are denied. These native
guards and regressions do not yet prove the correspondence between the admitted
registration, selected target and returned decision in the machine-checked model.

The five identity imports acquire the caller's device session as well as the
principal invocation guard before entering the blocking policy and store path.
A storage-blocked user creation keeps device retirement pending; after
retirement, the old registration cannot create another user. Each import now
constructs one owned `IdentityEffect`. Its checked `operation` selector supplies
the manifest check, and the same value supplies the operands to exactly one
storage call. The production store receives those caller-supplied targets under
the manifest's operation-wide grant; this does not create target-specific
policy. The exact operand transfer is source-inspected and covered by a
real-store regression, but principal UID, runtime generation, store publication,
partial user-creation writes, restart and guest reply still lack one
machine-checked production refinement.

Both request-context imports resolve the borrowed representation as a typed stream. The shared resolver preserves a typed lookup error. For Unix and TCP streams it consults the same Store's registration at that representation. For a signed stream it holds the acquired socket, the exact captured alias and UID binding, and the live device signal while constructing the returned string. These are the same scope checks used around signed transport polls. A missing, rebound or retired signed socket yields no identity even when the Store has a conflicting registration. The checked selector composes both projections, both sources and the directory and device predicates. Native regressions drive both imports after alias replacement and after retirement and re-pairing. The string marshalling and return into Wasmtime, native lock correspondence, and the use of a previously copied identity remain refinement obligations.

For the registry snapshot used by device retirement, the receipt theorem composes production channel selection with final closure certification. Given faithful channel identities and closure observations, a receipt for the requested principal and key exists exactly when every matching serving slot has closed. An open receiver for another device does not prevent certification. A Unix regression stops an admitted identity read inside its projection and lets the serving task release its socket. With only the projection retaining the socket, the test observes refusal of a new read and a pending retirement. Releasing the projection permits the receipt for that principal and key. The theorem assumes the native watch and reference-count semantics exercised by this test. Delivery of the completed string to guest memory remains outside the ordering claim.

All three hosted process launch methods use the same checked constructor in `process/command.rs`. Its output trace starts with the requested program spelling, complete argument slice and prepared directory. It clears the environment, then applies each prepared key and value in order, followed by each host injection in order. The Unix regression runs a fixed environment-printing binary to inspect the resulting child environment, including duplicate keys. Explicit workspace directories and directories within private home and shared projections use a checked resolver. A successful result comes from resolving the exact relative request against the selected root and observing containment of that exact result. The live spawn context uses the checked dispatch to select the workspace, home or shared resolver. The shared route refuses a missing projection and issues the exact shared grant root only after successful resolution. Native path parsing, canonicalization, and containment predicates supply the observations. The native adapter relies on Rust’s `Command` methods for each operation. Linux and macOS then construct a second command for their sandbox helper. The shared checked payload transfer preserves the sandbox argument prefix, appends the exact program and argument sequence, applies each explicit environment setting or removal, and carries the selected working directory. When the caller requests a clean environment, the same checked transfer clears inherited and prior explicit variables before replaying the child settings. Native Rust command observations and updates remain adapter obligations. Before either platform assembles the sandbox, the checked mask decision rejects overlap in either lexical or resolved path observations. The built-in home exception requires that the mask identify the configured container and that both observations stay within their respective home roots. The checked traversal builds one lexical/resolved pair for every successful observation and requires each grant to pass every copy-on-write and built-in mask check. The checked walk starts at the exact requested path and follows only parent steps reported by the native resolver for missing paths. It accepts the first resolved observation and reconstructs the suffix in target order. Both wrappers use the checked resolver pairing for built-in and copy-on-write masks and injection destinations. Seatbelt uses it for its path grants as well. Bubblewrap acquires each exact requested grant through the same checked traversal, retaining the original request, resolved destination and opened descriptor together. The native mask checks and bind assembly read the same acquired rows. Native canonicalization, parent and component observations, and platform enforcement remain adapter obligations. On Linux the checked grant requests carry read-only or writable mode from their original batch through acquisition, mask checks, and bind assembly. The encoder consumes the same opened rows in order with their attached modes and checks the argument order for the option, descriptor and destination. Runtime-media read-only descriptors reuse the same encoder. The direct Bubblewrap wrapper shares the checked final option sequence and inserts the explicit option terminator immediately before appending the child payload. Before assembly the checked bind source validator requires the opened descriptor and its observed absolute pathname to report the same device and inode. It returns the same descriptor alongside the destination resolved from that pathname. The Linux pre-exec closure owns the descriptor list. Its checked traversal succeeds only after marking every exact descriptor inheritable, and aborts on the first native failure. Native metadata observations, pathname resolution, native descriptor and path conversion to operating-system strings, the descriptor flag syscall and actual exec behavior remain adapter obligations. Resolution of the actual executable in that sandbox, sandbox policy, descriptor inheritance and child lifetime remain open.

Fourteen HTTP, network, IPC and process adapter call sites currently allocate placeholder resources. None passes the source handle to its placeholder constructor. Closed streams use checked publication and return the owned handle from the table insertion directly. Their backend operations return the checked Closed result. Pollables use checked registration to derive the child from the exact inserted inert parent and request removal of that parent if subscription fails. Both constructors preserve allocation errors. Host regressions exercise all 14 placeholder imports and dispose of the returned resources with an unrelated live table entry. Separate regressions exercise allocation failure and parent rollback. Wasmtime table allocation, child cleanup, accounting and guest-visible trap refinement remain open. The file-handle destructor above is distinct from the internal storage-backed file publication described below.

The immediate and blocking I/O splice adapters admit one request containing the output representation, input representation, byte limit and mode. Native admission checks current invocation and device authority, resolves the expected principal UID, and checks both types in the calling Store's table. The checked start function accepts only the admitted mode and supplies the retained admission, both representations, byte limit and table to the transfer callback. The directory helper now checks both the forward alias-to-UID and reverse UID-to-alias bindings before passing the original operand tuple to native WASI. Refusal returns the original input for cleanup. The composed splice theorem checks the fresh directory observations against the alias and UID retained at admission and carries the selected table, destination, source and count through the successful lookup. Immediate splice runs under the directory read lock. Blocking splice rechecks the binding after acquiring I/O capacity and holds the invocation and device admission through the transfer. Each synchronous backend poll runs under a fresh directory binding and liveness check. A pending poll releases the directory lock. The checked byte limit equals the smaller of the request and the first output permit. The handoff requires a nonempty observed chunk within that limit and passes the original payload to the writer. A source read may remain pending over many polls. When it returns bytes, the native adapter measures that buffer, calls the writer synchronously before yielding, and can subsequently wait for flush completion. The verifier checks the measured-buffer handoff and byte count under the measurement and writer contracts. Native byte measurement, WASI permit validity, actual write and flush outcomes remain trusted. A backend write error may follow a successful source read. Device retirement and invocation cancellation can stop that wait. A native regression supplies distinct in-memory streams through the generated host traits to check the selected bytes and destinations in both modes, including refusal for a mismatched invocation UID. A separate queued-transfer test renames the principal before permit release and checks refusal, intact source bytes and an empty destination. In the current hosted world the HTTP and TCP stream constructors expose closed sentinels. The regression pipes exercise the adapter only. The verifier does not model Wasmtime's handle resolution, byte movement, blocking waits or the creation-time principal of an arbitrary stream. Blocking splice rechecks the opening UID, current directory binding and liveness before returning its transferred byte count, using the same checked completion as the single-stream methods. An admitted asynchronous transfer may have consumed input or written part of its output before cancellation. Atomic transfer, native stream provenance and OS delivery remain open.

Six immediate stream operations (read, skip, check-write, write, write-zeroes and flush) retain the principal and device admission and execute under the current directory read lock. The checked dispatch consumes the typed handle, operands and operation returned by that binding. It refuses a sampled cancellation or retired device. Its composed theorem preserves the callback result for the selected table and operands, including the original write payload. The native adapter selects the WASI method, samples liveness and supplies the actual table. Wasmtime handle resolution, the stream implementation, the provenance of the stream at allocation and cancellation after the liveness sample remain outside this theorem.

The immediate and blocking entry points use a checked lookup gate inside
the live directory binding. The gate passes the original handle to the
selected operation only after the typed lookup succeeds in that Store's
table. The blocking entry takes this step after acquiring capacity. The proof
composes that gate with cancellation and the two directory observations.
Wasmtime's typed lookup and the creator invariant for the table remain native
refinement obligations.

The native adapter composes the verified directory and dispatch routines. The proof consumer checks their contracts together. Lock acquisition, token sampling and WASI effects remain trusted.

The five blocking single-stream operations (read, skip, write-and-flush, flush and write-zeroes-and-flush) use the same dispatch after acquiring I/O capacity and check the owner under the directory lock on every synchronous poll of their WASI futures. The lock is released between polls. Their completion rechecks the directory, cancellation and device retirement before returning the observed result. The completion theorem composes selection of an expected or freshly observed UID, both directory observations and release of that exact result. Native guard capture, reading the token and device signal, WASI method selection, and execution of the future remain outside the theorem. The checks cannot undo bytes already consumed or written. Input and output subscriptions compose the immediate typed lookup with a checked handoff of the exact table and parent in borrowed mode. The Wasmtime adapter links the produced child to that stream. An output regression checks that the child is attached to the selected stream, leaves a sibling stream untouched, and can be disposed while both streams remain live. Independent ownership of derived pollables across invocations remains open.

The input-stream, output-stream, pollable and I/O error destructors use the owned handle delivered by component lowering. Under an exclusive table borrow they inspect the resource type and whether it has children, then pass that same table and handle to the destructor. The removal callback requires an owned, childless entry with a successful typed lookup. Verus checks each invocation against that precondition. The selector proves the three refusals and the exact handoff on success. Cleanup can run after caller cancellation. The native stream destructors await WASI cancellation; a pollable created with an owned private parent delegates parent removal to WASI. Native regressions check direct refusal of a borrowed handle, that a subscribed stream survives child disposal, that an owned private parent drains with its pollable, and that unrelated resources survive each step. Component ownership lowering, identity across table resets, child edges in Wasmtime, and the effects of native cancellation are trusted at this boundary.

### System effect register

These rows exhaust `astrid:sys/host@1.0.0` in the resolved kernel world.
Clocks and entropy are host nondeterminism available to the guest; they do not
address a principal-owned object. The other calls disclose host state or
publish a host effect. This is an inventory of source behavior, not a proof of
native correspondence.

| WIT function or destructor | Source-observed effect or target | Adapter | Open proof obligation |
| --- | --- | --- | --- |
| `get-config` | Discloses a configured or principal-overlay value, including a declared secret; records a revealed secret for HTTP audit redaction | `sys.rs` | The checked source selection passes the exact key to the declared secret adapter and uses invocation overlay before defaults for ordinary keys. The checked redaction handoff submits the exact disclosed secret to the HTTP audit adapter. The checked secret scope selector gives priority to the principal response and supplies the same key to the system store if the principal adapter reports no value. The current native adapter maps read errors to absence. Registry scope construction, redaction implementation, and guard lifetime remain refinement obligations. |
| `get-caller` | Discloses the captured caller principal, source and timestamp | `sys.rs` | The checked disclosure requires successful invocation and device admission and renders the exact captured context, including the absent-context case. The native device adapter receives the same captured message that is rendered. The checked caller slot clears on pool return and replaces the prior value on interceptor entry and receive-side capture. The composed proof starts from an arbitrary prior caller and discloses only the next one, including an absent context. A receive-side consumer composes the production decisions for preserving the outer interceptor, restricting hosted audit records, and checking publisher authority against the runtime principal and owner UID. The checked UID handoff queries the exact parsed publisher and preserves the directory response. Authentication, the contents of the native directory and guard lifetime remain refinement boundaries. |
| `log` | Publishes a guest log to configured native outputs | `sys.rs` | The checked entry forwards the exact level and payload with both acquired guards before resolving and dispatching. Native capsule identity capture, device correspondence and output formatting remain refinement obligations. |
| `signal-ready` | Publishes readiness only through the selected sender for the active Store generation | `sys.rs` | The checked native handoff supplies the exact signal and active generation to the live-device adapter. The proof composes device refusal with the generation match and selects the exact sender. The checked receive handoff supplies the exact generation-bound receiver to warm observation and to cloning for the shared wait. An old latched generation cannot satisfy a distinct replacement. The native worker also uses a checked activation sample classifier: an unpublished live worker waits, a cancelled worker stops, and a published sample reaches the later generation and cancellation admission check. Native watch delivery, timeout behavior and guard correspondence to activation, retirement and restart remain open. |
| `clock-ms` | Discloses wall-clock time from the host clock | `sys.rs` | The checked conversion returns zero before the epoch and saturates large readings. SystemTime supplies the trusted wall-clock sample. |
| `clock-monotonic-ns` | Discloses elapsed host time since a process anchor | `sys.rs` | The checked conversion saturates large durations and preserves the order of native samples. Instant supplies the trusted monotonic samples from the process anchor. |
| `sleep-ns` | Checked duration admission preserves requests through 60 seconds. Checked completion requires a finished timer, a live invocation and a live device observation. It preserves earlier progress on refusal or zero duration. | `sys.rs` | The entry point delegates to `sys/sleep.rs` and `sys/sleep_admission.rs`. The checked handoff supplies the exact bounded duration to the native wait. The checked admission returns the exact operation and device guards in order, or the original denial. The refusal selector preserves the distinction between sampled cancellation and capability denial. The checked timer constructor takes the exact acquired slot and duration. The native timer future owns that slot through the wait. The checked completion retains the supplied device retirement guard through progress and result selection. A signed device without a live guard cannot complete. Poll scheduling, drop behavior, cancellation sampling and correspondence of the guard to the exact registration remain open. |
| `random-bytes` | Returns bounded bytes from the OS CSPRNG | `sys.rs` | Verus checks the exact bounded allocation and that guest success returns the bytes produced by the successful fill callback. An entropy error discards the buffer and propagates unchanged. The OS CSPRNG is trusted for entropy quality and successful filling. |
| `check-capsule-capability` | Looks up a source instance in the effective principal's registry and discloses a capability decision | `sys.rs` | The checked lookup hands the exact principal and source UUID to the registry adapter and checks the requested name on the resulting capsule. A missing capsule returns false. Parsing, registry snapshot correspondence, and retirement guards remain native obligations. |
| `enumerate-capabilities` | Discloses the held capability names captured at load | `sys.rs` | The production snapshot handoff requires principal and device admission, and gives the renderer the exact captured snapshot. Refusal maps to an empty list. The manifest capability snapshot and named checks share a verified classifier for flags, allowlists and unsupported values. Serialization, enumeration traversal and native guard correspondence to the Store generation remain open. |

### Guest KV effect register

These rows exhaust `astrid:kv/host@1.0.0` in the resolved kernel world.
Every call passes through `with_kv_operation`, which selects the invocation's
`ScopedKvStore`, holds a host operation guard, and acquires a device guard
inside the blocking callback. The storage operation and its backing namespace
still require production refinement, including cancellation and restart.

| WIT function or destructor | Source-observed effect or target | Adapter | Open proof obligation |
| --- | --- | --- | --- |
| `kv-get` | Reads and discloses the selected key's value | `kv.rs` | Bind the returned bytes, key and selected principal/capsule namespace through the backend read. |
| `kv-set` | Writes the supplied bytes at the selected key | `kv.rs` | Bind the actual durable key, value and namespace to admission, including commit after cancellation. |
| `kv-delete` | Deletes the selected key | `kv.rs` | Bind the removed key and namespace to admission and account for a missing key. |
| `kv-list-keys` | Discloses matching key names, refusing a result over 1,024 keys | `kv.rs` | Bind each disclosed name to the admitted prefix and namespace at the backend snapshot. |
| `kv-list-keys-page` | Reads matching keys, sorts and slices them using the supplied cursor and bounded limit | `kv.rs` | Bind page contents and next cursor to one backend result and the admitted namespace. |
| `kv-clear-prefix` | Deletes keys matching the supplied prefix and returns a count | `kv.rs` | Bind every deleted key and count to the admitted prefix and namespace across a partial failure. |
| `kv-cas` | Compares expected bytes and conditionally writes new bytes at the selected key | `kv.rs` | Prove atomic comparison and actual commit in the selected namespace under concurrent writers. |

### Guest IPC effect register

These rows exhaust `astrid:ipc/host@1.0.0` in the resolved kernel world.
Publication can enqueue work and receive installs a new invocation context;
both are authority effects beyond returning bytes. The current subscription
readiness import allocates an always-ready sentinel rather than wiring the
receiver notification channel.

| WIT function or destructor | Source-observed effect or target | Adapter | Open proof obligation |
| --- | --- | --- | --- |
| `subscription.poll` | Dequeues at most one routed event, filters audit disclosure and installs its invocation context | `ipc/subscription.rs` | Bind the selected receiver, event principal, installed context and returned envelope to one live subscription. |
| `subscription.recv` | Waits for and dequeues at most one event, filters audit disclosure and installs its invocation context | `ipc/subscription.rs` | Bind cancellation, receiver, event owner and installed context through the asynchronous wait and retirement. |
| `subscription.subscribe-readiness` | Allocates an always-ready pollable sentinel without reading the supplied subscription | `ipc/subscription.rs` | Only the inert parent enters the checked registration. The host regression exercises readiness and disposal without resolving the source. Native table and guest ABI refinement remain open. |
| `publish` | Attempts to enqueue the supplied topic and payload as the caller, then records an IPC audit outcome | `ipc.rs` | Bind producer, effective principal, topic, payload, selected queue and committed audit under cancellation and revocation. |
| `publish-as` | Ignores the guest principal argument; derives principal and device from ingress and attempts publication through the selected socket | `ipc.rs` | Bind authenticated ingress, live socket UID, request owner, actual queue frame and audit to the admitted call. |
| `subscribe` | Creates a routed receiver for a topic pattern and principal scope, inserts it into the resource table and increments the count | `ipc.rs` | Bind ACL decision, route scope, capsule generation, table entry and audit firehose policy across later reads and drop. |
| `get-interceptor-bindings` | Discloses the Store's captured interceptor handle, action and topic metadata | `ipc.rs` | Bind the snapshot to this capsule generation and prevent stale or foreign metadata disclosure. |
| `[drop]subscription` | Deletes the selected resource-table entry and decrements the subscription count after success | `ipc/subscription.rs` | Checked disposal validates ownership, type and child edges under the same exclusive table borrow. The composed quota transition releases one charge only after successful removal of the selected receiver. Host regression exercises the selected and peer routes and preserves unrelated rows and charges across refusals. Receiver deregistration and Wasmtime identity across Store reset remain refinement obligations. |

### Guest identity effect register

These rows exhaust `astrid:identity/host@1.0.0`. Each method holds invocation
and device guards across the identity store call. The checked dispatch
retains the selected store and owned request through the permission check.
The same request selects the capability and carries every operand to backend
dispatch. A refusal never constructs the backend future. The native import
regression exercises all five operations and verifies that denied operations
leave the links and users intact. The checked dispatch transfers the original
invocation and device guards with the checked request. The production storage
future owns both guards through the backend call. A native regression pauses a write after dispatch,
aborts the caller and checks that both principal and device retirement wait
until the admitted write completes. Named frontend creation submits the
user record and display-name index in one native KV batch. The checked
planning helper supplies the same generated user to both row constructors.
A process-exit regression reopens the native durable engine and compares the
lookup by name with the lookup by the stored UUID. The non-atomic compatibility
backend keeps its existing behavior. Point reads and link scans also compare each decoded record with the exact
storage address before disclosing it. A regression checks refusal for both a
misaddressed link and a misaddressed user. A native process-exit regression
recovers an acknowledged link through direct lookup and reverse scan, then
recovers its acknowledged unlink while preserving a user and a link on a
different platform. Resolve, link, unlink and stored-link binding share the
checked durable address encoder. For normalized platforms without a slash,
the proof shows that equal addresses imply identical platform and user
components. The reverse scan uses a checked filter that retains only rows
bound to their storage address and matching the original queried UUID.
Direct resolution uses a checked handoff from the address-validated link
to the exact UUID supplied to the user lookup. The native snapshot's
first-row selector also proves that the decoder receives the fetched link
bytes, the decoded link passes the requested address check, and the second
lookup comes from that bound link's UUID. The checked target encoder pairs
the logical key with its composite address in the original namespace. Native direct resolution
reads both rows through one captured projection. The checked capture passes
only the requested owner's sampled root and pinned memo to the decoder. An
absent root produces that owner's empty header, and a sampling error is
returned unchanged. The production durable engine reads the selected owner's
root while holding the original writer guard. The composed proof derives the
snapshot root from that owner's entry in the admitted map and carries a failed
guard acquisition through without decoding. The checked guard decisions run under the native writer lock before and after
recovery coordination. A closed observation cannot proceed, a poisoned or
recovery-required observation routes to recovery, and the final guard must
be unpoisoned with live files. The checked in-process recovery handoff
propagates media and publication errors, and returns the exact recovered
state whose root map reached publication. The identity consumer samples that
map by the requested owner. The checked activation handoff calls installation
with that recovered state before publishing the usable lifecycle. The native
installation restores roots, indexes, files, WAL and the arena reader under
the writer guard. The checked arena reader constructor pairs that recovered
file with the successor generation, which differs from the prior generation
even on wraparound. The writer takes its generation from this reader. A
composed check rejects the prior generation before native file decoding.
Lock acquisition, worker coordination, physical recovery,
field-level installation and atomic visibility remain refinement obligations. A test updates the target
row between the two reads and checks that the result still comes from the
original root. The production dependent-read helper also checks that any
returned value came from the selected key at that same header, and that a
missing result corresponds to an absent row. The checked dependent read
preserves the first load, link selection, or target lookup error unchanged. The checked production row
constructor preserves the namespace, selected logical key and exact value
returned by this dependent read. The checked point-read decision uses an
overlay value or deletion before consulting the durable checkpoint. A deletion
returns absence without reopening an older value. The checked point-read
selector accepts a checkpoint certificate only for the exact tree named by
the captured header. A missing or foreign certificate uses ordinary validation. The checked slot-read
gate also requires a nonempty tree and agreement between the context's owner
and the header's owner before taking the certified path. For chunked values,
the checked opened-descriptor gate compares the exact spill-record file
identity, declared length and configured profile before reconstructing bytes. The
content bridge also proves it returns the same opened descriptor only when
its file matches the file named by the membership token. The shared
traversal's checked final gate releases its result only when the output
length equals the requested extent. The production KV content batch reader
preserves request order and pairs each visit with the exact result of that
visit's object lookup. Read errors pass through unchanged. On a durable
single-object arena read, the checked reader validates the indexed length and
checksum, then decodes the exact returned payload and checks that the
canonical record identifies as the requested object. The shared production
positional reader proves header interpretation, declared payload length and
checksum validation for those exact media intervals, given the media and
hash provider contracts. The production indexed reader composes these checks
into one proof from the indexed media interval to the returned decoded
record, tied to the requested object ID and the index's checksum. The native
single-object lookup checks the sampled arena generation against the opened
reader before performing I/O. A mismatch retries without returning a record.
Before publishing the returned body to the cache, the production single-object
lookup rechecks the generation and exact object membership in the guarded
arena index or pending WAL map. The cache receives the original owner, object
ID and loaded body only after both conditions hold. The production miss
handler passes the captured WAL/index snapshot directly to checked read
admission. A pending WAL body takes precedence over the indexed location.
The same snapshot supplies the object ID and generation to both the read
and the retention step. The shared-object cache probe runs only after the
production lifecycle gate observes a usable engine or guarded recovery
succeeds. A closed engine refuses the probe, and a recovery error is
returned unchanged. The checked cache probe carries the exact requesting
owner and object ID through lifecycle admission.
Snapshot and point reads share
the same decoded user UUID binding. The production snapshot address check
proves that the exact returned key is a canonical `user/` address in the
requested namespace, before JSON decoding can begin. The checked production
handoff feeds that row's exact value bytes to the JSON decoder and the
resulting record and key-derived UUID to the binding step. The production
UUID binding compares all 16 bytes and returns the original decoded row only
on equality. This is conditional on the JSON decoder supplying the decoded
record for the selected bytes. If the address, decoder or UUID binding
refuses the snapshot row, the checked dispatch returns the error from that
stage. A decoder error can come only from decoding the selected row.
Production composes the address check, row decoding and UUID comparison
before projecting the accepted row into the guest user result. The frontend
link lookup and link scan both use checked exact equality between the
requested link key and the key derived from the decoded link. An address
mismatch cannot contribute a user lookup target. The production user-key
builder writes the canonical spelling of that UUID. The verifier checks
that the snapshot address parser returns the original UUID from this key.
The production related-read selector composes link decoding, link address
binding and UUID extraction with that encoder. The returned key spells the
UUID from the exact link admitted by those steps. Before decoding the
related backend reply, the identity adapter requires its returned key to
match the key recorded by that same selector. A found reply without a
selection or carrying another key is refused. The native KV adapter
publishes the related row through the checked read-and-row composition. A
returned row retains the requested namespace, the selected logical key and
the exact value returned by the second read at the original captured header.
That read uses the physical address built from the same requested namespace
and the selected logical key, with the canonical zero-byte separator. The
checked path derives both UTF-8 byte sequences directly from their respective
strings. The caller supplies no separate byte representation.
The checked composition also derives the first physical lookup directly
from the caller's namespace and link key. The first read supplies the row
that selects the second lookup, and both use the same captured header.
The blocking tree reader runs the lookup at the exact header produced by
capture for the requested owner. A capture error reaches the caller
without entering the lookup. For each physical key, the checked
overlay lookup copies the exact value if present, honors a tombstone,
and consults the checkpoint at the same key only on an overlay miss.
Checkpoint dispatch forwards that key through the certified route only
for a matching checkpoint root, and through the ordinary route otherwise.
The certified slot still requires the carrying header's owner and nonempty
root before using the certificate to admit file content. The checked
slot dispatch carries the same slot into either reader, and carries
the matching certificate into the certified reader. The content reader
receives the exact admitted descriptor derived from the opened file.
An admission failure ends the read. Before either chunked reader can use
an opened file, the checked descriptor gate binds the exact released value
to the wrapper file, declared length and required chunking profile. The
open and descriptor checks are composed in production, so the descriptor
comes from the open of that exact wrapper file and open errors are preserved.
The persisted wrapper parser dispatches only its sole owning content
reference and the admitted length. Invalid shape and invalid references
end the read before it reaches the opener. A Verus consumer composes
lookup of the spilled slot, dispatch of the persisted owning reference,
and validation of the opened descriptor. A chunk result requires
agreement between the slot length, stored wrapper length and opened
descriptor. Physical object loading and verified content bytes enter
that proof through their callback contracts.
The durable adapter returns an owned copy of the exact shared record
selected by its principal-accounted read. The checked conversion preserves
canonical contents and owning references as well as absence and errors.
A composed cache consumer checks the same owned conversion after
lifecycle admission and owner-and-object lookup. Closed state and
recovery errors are preserved, and a hit retains the exact selected
record. The attached-cache consumer composes that proof with the actual
resident partition lookup and recency update. Both global and
principal capacity checks for a new attachment use checked addition.
The proof binds these checks to the respective post-eviction charges.
The forward attachment publishes the requested object and charge in
the selected principal partition. The checked attachment sends that
same principal key to the owning record's reverse membership update.
The global update uses checked accounting for the association's weight
and increments its count with the existing saturation rule. The consumer
composes the finite global budget check with this exact charge.
The compact set checks all inline slots for a duplicate before inserting
into a vacancy or promoting to its shared representation. Promotion preserves every occupied slot and adds precisely the new
principal to the shared set. Shared membership removal deletes only
the requested principal. Inline removal uses a checked search for the
first matching slot, skipping vacancies and unrelated principals.
The checked update clears only that slot and preserves all others. Returning
from shared to inline storage preserves its sole remaining principal,
preserves emptiness, and leaves larger sets shared.
The indexed-read consumer composes generation admission, frame
authentication and decoding, and conversion of the same record to
owned form. A stale reader retries. A successful arena read retains
the contents decoded from the indexed media span and binds the record
digest to the requested object ID. A second consumer composes that
arena result with the tree's record source. It returns the staged
record at the exact address when present, or preserves the same
authenticated frame provenance through the durable fallback.
A pending write-ahead log record selected at the requested ID takes
precedence over the arena. The composed consumer checks that its owned
contents survive retention only while the generation still matches
and the object remains indexed or pending. The production completion
step preserves the returned record, reports absence only on a missing
attempt, and requests a fresh snapshot on retry.
Both readers pass only the slot returned by leaf lookup to value
resolution. A lookup error or missing slot returns directly, and a
resolution error is preserved.
The checked publication reports absence only if one of those exact reads
returned no row. An error from the first read, key selector or second
read reaches the caller unchanged. The native adapter maps the exact
returned row to `Found` and absence to `Missing`, and passes storage errors
through. This mapping cannot select the compatibility fallback.
The checked identity adapter permits compatibility point reads only when the
backend explicitly returns Unsupported. It forwards snapshot errors and
returns absence for Missing. A Found row reaches the decoder only after the
selector key matches the returned key. The composed production adapter
also checks the returned namespace and canonical UUID key and invokes the
decoder on the exact value vector from that row. The returned record has
the UUID bound by the same key. The production projection returns the user
field of that admitted record and preserves the compatibility and absence
decisions. JSON parser semantics remain an input.
The UTF-8 adapter converts the generated ASCII bytes to a storage string. A native regression
confirms that a mismatched user row is refused. Compatibility backends keep
their separate point reads. The checked guest response projection passes
through the selected user's optional display name and uses the shared
verified UUID encoder for that same user's canonical wire identifier.
A missing user yields LinkNotFound before response construction. A composed
consumer takes the decoded snapshot rows and checks that a guest reply
identifies the exact linked user, preserves the display name and refuses
either address mismatch. Snapshot acquisition and decoding remain separate
refinement obligations.
The machine-checked refinement from identity requests
to physical recovery, and from retirement to backend completion, remains open.

| WIT function or destructor | Source-observed effect or target | Adapter | Open proof obligation |
| --- | --- | --- | --- |
| `identity-resolve` | Reads the platform/user link and discloses the linked Astrid user | `identity.rs` | Refine the checked lookup target and UUID-bound row to the native snapshot and guest response. |
| `identity-link` | Writes a platform/user link to the parsed Astrid user UUID | `identity.rs` | Bind both identities, method and durable store write to the checked effect. |
| `identity-unlink` | Removes the platform/user link or reports it missing | `identity.rs` | Bind the removed link and result to the checked target under races. |
| `identity-create-user` | Creates a user with optional display name and returns its UUID | `identity.rs` | Bind the created identity and durable commit to this admitted invocation. |
| `identity-list-links` | Lists and discloses links for the parsed Astrid user UUID | `identity.rs` | Refine the checked row selection to the backend snapshot traversal. |

### Request-context effect register

Both rows exhaust `astrid:request-context/host@1.0.0`. They borrow the supplied
TCP-stream representation and project host-bound identity; a signed stream
uses its live socket binding while Unix/TCP streams use Store registration.

| WIT function or destructor | Source-observed effect or target | Adapter | Open proof obligation |
| --- | --- | --- | --- |
| `connection-owner` | Discloses the selected stream's host-bound request owner, if present | `request_context.rs` | The checked adapter selects the exact resource slot and renders only its owner field. A signed socket whose authority is gone yields no identity and does not consult the ordinary registration table. The signed projection requires both a binding for the selected identity and UID and a live-session guard, held through rendering. Native lock and registration semantics and serialization remain adapter premises. |
| `connection-principal` | Discloses the selected stream's host-bound principal, if present | `request_context.rs` | The same checked flow renders only the principal field. Ordinary streams consult the same Store slot; signed streams use their live authority observation. Native table and socket correspondence remain adapter premises. |

### Guest uplink effect register

These rows exhaust `astrid:uplink/host@1.0.0`. Registration creates a
receive-only descriptor. Send selects an existing descriptor and attempts a
nonblocking enqueue of an inbound message; a full channel returns `false`.

| WIT function or destructor | Source-observed effect or target | Adapter | Open proof obligation |
| --- | --- | --- | --- |
| `uplink-register` | Registers a receive-only uplink descriptor for this capsule and returns its ID | `uplink.rs` | The checked publication forwards the exact prepared descriptor under fresh device admission and the held principal operation guard. Success returns the ID projected from the descriptor accepted by the registry. When a policy gate is configured, checked descriptor preparation requires its approval for the exact capsule and endpoint supplied to the descriptor builder. The build receives the exact profile. The checked endpoint selector retains the original nonblank name and the exact nonempty platform normalization result. Checked field construction carries that endpoint, capsule-derived source, and profile into the receive-only descriptor. Native string normalization, source validation, generated metadata, policy and registry implementations remain adapter obligations. |
| `uplink-send` | Enqueues an inbound message through the selected registered uplink, returning whether it was queued | `uplink.rs` | The checked send selector binds the exact registered descriptor and unchanged platform user and content to the enqueue callback with both acquired guards. The checked enqueue handoff passes the message built from those inputs to the selected channel, preserves its enqueue result, and returns the quota error if the channel is absent. Checked field construction preserves the exact user and content and projects the ID and platform from the same selected descriptor. The native adapter adds the default metadata and timestamp. Platform normalization, clock and Tokio channel behavior remain adapter obligations. |

### Guest approval effect register

This row exhausts `astrid:approval/host@1.0.0`. The call can reuse an
allowance or publish a prompt, wait for a response, and establish a new
session or persisted allowance. Those are distinct effects of one import.

| WIT function or destructor | Source-observed effect or target | Adapter | Open proof obligation |
| --- | --- | --- | --- |
| `request-approval` | Reads existing allowances, publishes an approval request, waits for an owner-matched response, and may persist or create an allowance with audit records | `approval.rs` | The checked wait decision accepts the same event whose host principal, request owner and response payload request ID match the prompt. The live subscription uses the response topic derived from the same request ID. The live wait retains that event through responder re-admission. Full composition of the sanitized action, target, wire payload, grant destination and persisted effect through cancellation and restart remains open. |

### Guest elicitation effect register

These rows exhaust `astrid:elicit/host@1.0.0`. Hosted elicitation uses the
principal/UID rendezvous; a secret response stores its value host-side rather
than returning it to the guest. The non-hosted path uses an IPC reply topic.

The native prompt publication path now acquires the caller's current device
session after obtaining host wait capacity and holds it through publication,
then releases it before the human-response wait. The legacy reply path
re-admits that caller before disclosure or a secret write; the private and
hosted settlement paths already re-admit their caller and responder at their
effect edges. A retired signed caller cannot publish a new prompt, and a
caller retired during an outstanding prompt cannot receive its late reply in
the legacy path. A separate `has-secret` guard holds device admission through
the backing presence lookup. These are production fences exercised by focused
regressions, not yet a machine-checked correspondence from the WIT call and
selected native secret store to the actual publication, disclosure or write.
The source-included admission wrapper is checked by Verus: if admission fails,
the callback does not run; on success, it receives the exact retained guard.
The production prompt paths use that wrapper. The native session binding,
event-bus publication and eventual guest result remain refinement boundaries.

| WIT function or destructor | Source-observed effect or target | Adapter | Open proof obligation |
| --- | --- | --- | --- |
| `elicit` | Publishes or routes a prompt, waits for a matching reply, and may store a secret under the selected key | `elicit.rs` | Bind prompt, responder principal/owner UID, exact key, reply and secret-store mutation through cancellation and retirement. |
| `has-secret` | Discloses whether the selected key exists in the effective secret store | `elicit.rs` | Bind the key and secret-store scope to the invoking principal and device generation before disclosure. |

### HTTP 1.0 effect register

Both HTTP ABIs share the per-hop transport adapter. When the kernel supplies an
audit sink, every hop requires the entry ID returned by its request precommit
before the adapter polls transport. The checked receipt selector preserves the
exact entry ID and returns a refusal for an empty receipt. A loopback regression
checks that an empty receipt opens no connection. The sink's durable-write
contract and the native transport remain open. Native boot reconciles the pending HTTP index before the audit writer and
capsules start. The index is populated once from retained history on upgrade,
then updated in the same atomic append batch or recovered append intent as the
signed request and response. Boot pages only pending requests and verifies each
selected signed entry against the audit verification policy before appending
its unknown outcome. The checked matcher requires the original request ID,
run, sequence, principal UID and capsule actor within the selected chain.
Reopening again finds no pending row for a committed reconciliation response.
The kernel takes custody of an awaited HTTP completion before returning a
waiter for the audit writer. Dropping the waiter leaves the exact completion
with the writer. The request receipt carries the principal UID captured for
its signed append, including an explicitly unresolved UID. The completion
preserves that same attribution if the alias is later reassigned. It also
takes the run and capsule code identity from the original receipt, even when
a different writer handle processes the response. The writer reports overflow with signed loss evidence and can
retry a failed append independently of the caller.
Recovery never retries transport. A native test kills a kernel after observing
its durable receipt and checks the linked signed record on boot. The audit
store also checks the selected prune prefix under the append lock and refuses
deletion if it contains a request with no matching response.


These rows exhaust `astrid:http/host@1.0.0`. The 1.0 adapter translates
requests and handles to the shared 1.1 backend. The live response stream can
hold transport and audit state across guest calls.

| WIT function or destructor | Source-observed effect or target | Adapter | Open proof obligation |
| --- | --- | --- | --- |
| `http-request` | Sends a buffered HTTP request and returns status, headers and body | `http/mod.rs` | Bind URL, resolved peer, redirects, credentials, body, response and audit to admission. |
| `http-stream-start` | Starts a request and inserts a live response-stream handle | `http/mod.rs` | Bind request and actual transport to the allocated handle and opening generation. |
| `http-stream.status` | Discloses status from the selected live stream | `http/mod.rs` | Bind representation, opening authority and returned status. |
| `http-stream.headers` | Discloses headers from the selected live stream | `http/mod.rs` | Bind representation, opening authority and returned headers. |
| `http-stream.read-chunk` | Reads and discloses bytes from the selected response stream | `http/mod.rs` | Bind each native read, returned chunk and audit update across cancellation and retirement. |
| `http-stream.close` | Closes the selected response stream and completes its exchange | `http/mod.rs` | Bind exact resource disposal, transport cleanup and audit completion. |
| `http-stream.subscribe-readable` | Allocates an always-ready pollable sentinel | `http/mod.rs` | Only the inert parent enters the checked registration. Exact native table effects and guest ABI correspondence remain open. |
| `http-stream.body-stream` | Allocates a closed input-stream sentinel | `http/mod.rs` | The closed input sentinel is published directly and its backend returns the checked Closed result. Guest ABI refinement remains open. |
| `[drop]http-stream` | Drops the selected stream and completes its exchange | `http/mod.rs` | Both ABI adapters supply only an owned slot to checked response removal. The proof preserves the response map on a borrow or refused deletion and selects the exact removed response for completion. The checked exchange take empties the same pending state and the early-close selector marks it incomplete with the retirement cause when liveness fails. The kernel synchronously admits detached completion work. Inside a runtime it transfers the exact response to an individual slot owned by the dedicated audit writer before releasing its permit. The caller runtime cannot cancel the writer. At lane capacity the writer instead accounts for the response in signed loss evidence. Outside a runtime the kernel waits for the append on the calling thread and reports a missing receipt in audit health. If runtime construction fails, it hands custody to the writer. A matching empty, sealed gate selects the exact writer for shutdown, which drains its accepted slots before closing. Regressions observe the handoff before runtime drop, signed loss accounting at full lane capacity, and the linked response after orderly shutdown and reopening the audit store. Native writer, audit storage and abrupt process restart correspondence remain open. |

### HTTP 1.1 effect register

These rows exhaust `astrid:http/host@1.1.0`. Optional request settings
change redirect and response handling. Upload-start currently refuses before
creating an upload resource; the upload methods are trait implementations for
a handle the guest cannot obtain through this interface.

| WIT function or destructor | Source-observed effect or target | Adapter | Open proof obligation |
| --- | --- | --- | --- |
| `http-request` | Sends a buffered request with default options and returns the response | `http/mod.rs` | Bind URL, peer, redirects, credentials, response and audit to admission. |
| `http-request-opts` | Sends a buffered request with resolved caller options | `http/mod.rs` | Bind option resolution and each actual hop, response and audit to admission. |
| `http-stream-start` | Starts a default-options request and allocates a response handle | `http/mod.rs` | Bind transport, opening identity and allocated handle. |
| `http-stream-start-opts` | Starts a caller-options request and allocates a response handle | `http/mod.rs` | Bind options, transport, opening identity and allocated handle. |
| `http-upload-start` | Refuses before creating an upload handle | `http/mod.rs` | Prove no request, output sink or native upload starts. |
| `http-stream.status` | Discloses the selected stream's response status | `http/mod.rs` | Bind representation, opening authority and status. |
| `http-stream.headers` | Discloses the selected stream's response headers | `http/mod.rs` | Bind representation, opening authority and headers. |
| `http-stream.read-chunk` | Reads and discloses a response chunk | `http/mod.rs` | Bind native read, returned bytes and audit across cancellation and retirement. |
| `http-stream.close` | Closes the selected stream and completes its exchange | `http/mod.rs` | Bind exact cleanup and audit completion. |
| `http-stream.subscribe-readable` | Allocates an always-ready pollable sentinel | `http/mod.rs` | Only the inert object enters the checked constructor. The response handle is unused and checked registration or closed-stream publication is exercised by the native regression. Guest ABI refinement remains open. |
| `http-stream.body-stream` | Allocates a closed input-stream sentinel | `http/mod.rs` | Only the inert object enters the checked constructor. The response handle is unused and checked registration or closed-stream publication is exercised by the native regression. Guest ABI refinement remains open. |
| `http-stream.trailers` | Returns no trailers | `http/mod.rs` | Prove no backend trailer disclosure. |
| `http-upload.body-sink` | Allocates a closed output-stream sentinel for an unreachable upload handle | `http/mod.rs` | The closed output sentinel is published directly and its backend returns the checked Closed result. Upload-handle reachability in the guest ABI remains open. |
| `http-upload.subscribe-writable` | Allocates an always-ready sentinel for an unreachable upload handle | `http/mod.rs` | Only the inert parent enters the checked registration. Upload-handle reachability and native table effects remain open. |
| `http-upload.finish` | Refuses an unreachable upload handle | `http/mod.rs` | Prove no native request or response handle is created. |
| `[drop]http-stream` | Drops the selected response stream and completes its exchange | `http/mod.rs` | Both ABI adapters supply only an owned slot to checked response removal. The proof preserves the response map on a borrow or refused deletion and selects the exact removed response for completion. The checked exchange take empties the same pending state and the early-close selector marks it incomplete with the retirement cause when liveness fails. The kernel synchronously admits detached completion work. Inside a runtime it transfers the exact response to an individual slot owned by the dedicated audit writer before releasing its permit. The caller runtime cannot cancel the writer. At lane capacity the writer instead accounts for the response in signed loss evidence. Outside a runtime the kernel waits for the append on the calling thread and reports a missing receipt in audit health. If runtime construction fails, it hands custody to the writer. A matching empty, sealed gate selects the exact writer for shutdown, which drains its accepted slots before closing. Regressions observe the handoff before runtime drop, signed loss accounting at full lane capacity, and the linked response after orderly shutdown and reopening the audit store. Native writer, audit storage and abrupt process restart correspondence remain open. |
| `[drop]http-upload` | Returns success without native upload cleanup | `http/mod.rs` | Prove no upload handle was issued through the guest ABI. |

### Process effect register

The following WIT names exhaust both `astrid:process/host@1.0.0` and
`astrid:process/host@1.1.0`; each version resolves 27 functions and one
implicit destructor. The 1.0 adapter in `process/compat.rs` translates to the
1.1 implementation in `process/mod.rs`, including its resource handle. The
table names the shared effect, but each compatibility conversion and returned
resource tag remains an independent production-refinement obligation.
Every process launch variant calls `prepare_sandboxed_command`, whose
`SandboxCommand::wrap_with_process_paths` returns an error before native spawn
on platforms other than Linux and macOS. The process imports remain linked on
those platforms, but this source boundary excludes child creation there under
the current implementation. The Unix-only retirement signal paths therefore
cover the currently reachable native child launch platforms; a future Windows
sandbox implementation would reopen this obligation. Proving the production
call-path exclusion and registry/resource-table emptiness remains open.

| WIT function or destructor | Source-observed effect or target | Adapter | Open proof obligation |
| --- | --- | --- | --- |
| `process-handle.read-logs` | Drains stdout/stderr buffers and may reap a completed child and close its storage mount | `process/handle.rs` | Bind handle, creator, returned bytes, reap and mount closure to admission. The checked selector refuses a missing or foreign row and passes the exact typed row to this method. Wasmtime supplies the typed lookup, and the adapter supplies the creator observation. The checked completion preserves the live child and mount while a nonblocking observation reports pending. Observed exit or an already-empty child slot allows cleanup of the retained mount. The locked drain returns the complete deque in order and leaves it empty before native UTF-8 conversion. |
| `process-handle.write-stdin` | Refuses; no child stdin write | `process/handle.rs` | Prove no native write or unrelated process effect. |
| `process-handle.close-stdin` | Refuses; no child stdin close | `process/handle.rs` | Prove no native close. |
| `process-handle.signal` | On Unix, signals the selected child PID; other platforms refuse | `process/handle.rs` | Bind current child identity, signal and OS target under PID reuse and retirement. The checked selector refuses a missing or foreign row and passes the exact typed row to this method. Wasmtime supplies the typed lookup, and the adapter supplies the creator observation. The checked handoff observes the PID from this row's child. The native adapter supplies the child identity and live PID observation. |
| `process-handle.kill` | Kills and reaps the selected child, drains logs and closes its mount | `process/handle.rs` | Bind exact child, creator, signal outcome, logs and cleanup. The checked selector refuses a missing or foreign row and passes the exact typed row to this method. Wasmtime supplies the typed lookup, and the adapter supplies the creator observation. On a native wait error the adapter returns before transferring cleanup. Observed exit or an already-empty child slot enters the checked completion shared with wait and log reads. |
| `process-handle.wait` | Waits for the selected child; successful completion reaps it and closes its mount | `process/handle.rs` | Bind child, timeout, cancellation, exit status and cleanup. The checked selector refuses a missing or foreign row and passes the exact typed row to this method. Wasmtime supplies the typed lookup, and the adapter supplies the creator observation. The checked completion retains the child and mount on an error or cancellation. An observed exit clears the child slot and passes that mount and PID to cleanup. |
| `process-handle.wait-with-output` | Refuses; no wait or output drain | `process/handle.rs` | Prove no native wait or disclosure. |
| `process-handle.os-pid` | Discloses the selected live child's OS PID | `process/handle.rs` | Bind PID to the checked child and creator; account for PID reuse. The checked selector refuses a missing or foreign row and passes the exact typed row to this method. Wasmtime supplies the typed lookup, and the adapter supplies the creator observation. The checked handoff observes the PID from this row's child. The native adapter supplies the child identity and live PID observation. |
| `process-handle.subscribe-exit` | Allocates an always-ready pollable sentinel | `process/handle.rs` | Only the inert parent enters the checked registration. The host regression exercises readiness and disposal without resolving the source. Native table and guest ABI refinement remain open. |
| `process-handle.subscribe-logs` | Allocates an always-ready pollable sentinel | `process/handle.rs` | Only the inert parent enters the checked registration. The host regression exercises readiness and disposal without resolving the source. Native table and guest ABI refinement remain open. |
| `spawn` | Launches a bounded child, supplies argv/environment/roots and returns its output | `process/mod.rs` | The checked final launch gate dispatches the exact prepared command only after fresh authority and preserves the native spawn observation. The checked command constructor and wrapper handoff preserve the selected executable, arguments, working directory, environment and host-injection assignments, with the supplied root, injection and path policy. Native sandbox enforcement, root selection, child identity and output through cancellation remain refinement obligations. |
| `spawn-background` | Launches a child and allocates an owned process handle | `process/mod.rs` | The checked final authority gate dispatches the exact prepared command to native spawn. Checked publication passes the managed child to the resource-table adapter and returns its exact result. The success path charges the same creator and the failure path preserves the insertion error. The checked quota gate queries persistent liveness for the same creator and applies both the combined principal limit and background registry limit. Native child and handle allocation, quota observations, and failure cleanup remain adapter obligations. |
| `spawn-persistent` | Launches a child retained in the persistent process registry | `process/mod.rs` | Registry admission checks the shutdown seal and total, per-owner retained, and per-owner live limits under the registry lock before publishing the child. The checked scan visits every registry row once, charging retained and live usage only to the spawning principal. On refusal the live adapter passes the exact rejected candidate into cleanup and returns the original refusal. Before publication, the launch reads the exact new child's PID through the checked selector and rejects absent or zero observations. The checked monitor handoff gives the monitor the exact child, cleanup state and existing shutdown reservation before its termination token can be used for registry publication or cancellation of failed publication. On pre-publication refusal, a checked dispatch transfers that same custody to retirement, which keeps the reservation through child observation and cleanup. The checked monitor wait classification preserves the exact confirmed status or loss error, retries interruption, and routes other failures to retirement. The checked retirement probe preserves the exact native result and invokes signaling only for the selected child when the probe reports it running. After a failed blocking wait, the checked recovery decision preserves a fresh exit status or loss error. A running child or any other probe error keeps the monitor waiting. Native PID and exit observations, identity across PID reuse, live registry observations, monitor scheduling, file injections, and cleanup custody through confirmed exit and restart remain separate obligations. |
| `attach` | Refuses handle materialization even for an admitted ID | `process/host_ops_methods.rs` | The checked refusal has no process or resource-table input. It returns the authority denial or the deferred-materialization error. The adapter audits only the admitted refusal. |
| `list-processes` | Discloses matching persistent process metadata | `process/host_ops_methods.rs` | The live scan projects exactly the rows that pass the principal, capsule and label predicate under the registry lock, once per matching key. Native field snapshots and the standard-library substring result remain adapter obligations. |
| `status` | Discloses one persistent process's status | `process/host_ops_methods.rs` | The live status path projects the exact selected row while holding the registry lock, after matching both principal and capsule. Foreign and absent entries return the same refusal. The row's locked lifecycle snapshot discloses its PID only while running and a monitor exit record only after confirmed exit. The reply copies the selected row’s ID, label, and command exactly. Age and idle time use the same clock sample and the selected row’s distinct spawn and last-touch times. The native clock and monitor observations remain adapter obligations. |
| `status-many` | Discloses statuses for the supplied persistent process IDs | `process/host_ops_methods.rs` | The live batch applies the checked single-ID disclosure under one registry lock. It returns all and only the owned rows in request order and preserves repeated successful IDs. The same checked lifecycle snapshot supplies the PID and exit fields. The same projection preserves the selected row’s ID, label, and command. Age and idle time project from one clock sample with that row’s timestamps. Native clock and monitor correspondence remain open. |
| `read-logs` | Discloses buffered logs for an ID-keyed persistent process | `process/host_ops_methods.rs` | After resolving the caller-owned row, the live adapter drains both rings under the same core lock. The checked operation returns the original stdout and stderr bytes in order, clears both rings, and advances each cursor independently. Native pipe provenance and lossy UTF-8 conversion remain adapter obligations. |
| `read-since` | Discloses a bounded log chunk from a selected stream and cursor | `process/host_ops_methods.rs` | The live reader selects the requested stream from the resolved row and returns the exact retained interval, bounded by the cursor and byte limit, with the checked next offset and dropped-byte count. The live pipe-reader handoff preserves the reported byte prefix and stream direction across buffer backpressure. Backpressure leaves the original ring intact until the entire reported prefix fits. Drop-oldest keeps the newest bytes and advances the cursor by the exact evicted count. The checked handoff requires both typed output descriptors and gives each reader its original descriptor and the same process state. Clean EOF requires a successful end-of-stream observation on the selected pipe, a confirmed child exit, and the cursor at the retained end. Native child extraction and pipe observations remain adapter obligations. |
| `write-stdin` | Writes supplied bytes to an ID-keyed persistent child | `process/host_ops_methods.rs` | Launch can provision stdin for a prelude, and only explicit retention publishes that pipe to the registry. The checked admission supplies the exact process ID, principal and capsule to the live resolver after enforcing the payload bound. It returns that row with the original bytes. The row gives its exact idle pipe to one writer under the core lock. Checked completion returns the original payload length on a successful native write and restores that pipe only while the slot still belongs to that writer. The checked host dispatch returns admission errors before invoking the bridge and holds the exact invocation guard through the bridge and subsequent audit call. It passes the original request to the bridge and maps a cancelled wait to the cancellation error. On cancellation the writer’s drop guard uses the checked cleanup dispatch to close the selected row under its core lock and dispose of the same checked-out pipe. An empty guard does not close the row. Native byte delivery and executor and semaphore behavior remain adapter obligations. |
| `close-stdin` | Closes stdin for an ID-keyed persistent child | `process/host_ops_methods.rs` | Explicit close and monitor exit use the checked closed transition on the selected row. A concurrent in-flight write retains its pipe until it completes or is cancelled and cannot restore it after close. |
| `signal` | Signals an ID-keyed persistent child | `process/host_ops_methods.rs` | Under the entry’s core lock, the verified gate only calls delivery for a running row, with that row’s selected PID and the original signal. The checked Unix delivery preserves the PID and signal on group delivery and direct fallback. The native process identity across kernel reaping and monitor publication remains open. |
| `wait` | Waits on an ID-keyed persistent child | `process/host_ops_methods.rs` | The live wait path preserves a monitor exit record and distinguishes a closed exit channel from a timeout. The checked host bridge retains the admitted invocation guard and passes the original ID and timeout to the wait adapter. Native monitor ownership and executor cancellation remain adapter obligations. |
| `stop` | Requests stop for an ID-keyed persistent child with optional grace | `process/host_ops_methods.rs` | Registry removal requires a confirmed monitor record. The checked retirement handoff invokes removal with the selected registry key. Under the removal lock the adapter compares the current row with the retained process core. The checked decision preserves a replacement row and dispatches only the matching removed entry to retirement. The handoff also preserves the confirmed exit record and selected cleanup receiver. The adapter waits on that receiver until closure or its cleanup deadline. The checked host bridge retains the admitted invocation guard and passes the original ID and grace to the stop adapter. Native core identity comparison, signal targeting, escalation, and cancellation remain adapter obligations. |
| `release-process` | Releases an ID-keyed persistent registry entry | `process/host_ops_methods.rs` | The checked selection keeps absent, foreign, and live rows unchanged. For an owned row observed non-live, it removes only the selected key and retirement receives that exact entry after the lock is released. Native ownership and liveness sampling and monitor completion remain adapter obligations. |
| `watch` | Refuses; no lifecycle event subscription is armed | `process/host_ops_methods.rs` | The checked refusal accepts only the deferred-operation error. The adapter audits the reply without a route or subscription handle. |
| `unwatch` | Returns success without changing a route while watch is deferred | `process/host_ops_methods.rs` | The checked leaf returns success without a backend input. The adapter audits that reply without touching a route or subscription. |
| `[drop]process-handle` | Removes the selected handle, unregisters its PID, kills/reaps a live child and closes its mount | `process/handle.rs` | An owned handle is checked against the current caller and the typed table entry. The legacy adapter retains the incoming ownership decision when converting to the current handle type. The proof composes that conversion and creator check with disposal of the same slot on the same table. The native regression preserves the PID and quotas on borrowed refusal and drains them on owned cleanup after retirement. PID identity, child reaping and mount closure under cancellation and reuse remain open. The checked disposal and accounting operations release a charge only after the typed row is removed. Cleanup uses the PID observed on that removed row. |

### Guest command approvals

A guest prompt subscribes to its UUID-specific reply topic before publication. Command approval and local-egress consent use the same checked comparison of the responder's stamped principal and authenticated request owner. Both classify the reply bytes using the exact three wire spellings for one-shot, session and persistent consent. Every other byte string yields denial.

The host acquires the caller's principal and device admissions before consulting saved grants, consuming a session allowance or publishing the prompt. It releases these hostcall admissions before waiting for a human. On receipt it reacquires the principal and binds the caller and responder device stamps separately. A missing device stamp on a trusted unstamped path has no registration to acquire. A generation without a fingerprint, an unknown key, or a replaced generation fails admission. The checked reply selector requires both admission results and borrows their guards during persistence. The host retains the guards through a session grant and return. A native host regression completes retirement while a prompt waits, independently replaces the caller or responder generation, and checks the saved profile. This demonstrates rejection at profile selection. A separate regression keeps the matching profile record unchanged and retires the challenge during the production lookup. The subsequent registry bind returns Retired and the approval selector refuses admission. The production profile lookup uses a checked selector. It returns the unique matching fingerprint only if the profile is enabled, keypair authentication is active and the recorded generation equals the captured generation. A downstream theorem for arbitrary registration tables proves both acceptance and rejection, including legacy generation equality and ambiguous fingerprints. A second theorem composes two independently observed signed-envelope lookups with responder identity, wire decision, destination and the writer history. A stale caller or responder produces zero profile-write attempts. When both pass and persistence is selected, the trace records the exact attempted write and its outcome. The registry proof appends a fresh challenge after an arbitrary consistent prefix with distinct channel identity for that challenge. It executes the production retirement and binding transitions and proves that a retirement during lookup fences the bind exactly when its owner and fingerprint match. The signed approval trace uses that result independently on each side and also requires successful principal admission. The model assumes that channel identity and profile field projections are faithful, that the mutex orders the snapshots, and that the cache returns the current profile for the principal. The registry lock, signal delivery and cache invalidation remain integration obligations.

Device removal publishes the profile before it signals and drains the registry. For a durable command grant the writer acquires the same cache write lock as paired-device removal, loads the enabled profile from disk and rechecks the caller and responder against that snapshot before acknowledging an existing grant or saving a new one. A signed stamp requires its issuing principal, unique active fingerprint and captured generation. An unstamped party carries neither fingerprint nor generation. The checked transaction selects its update callback only if both checks succeed, and passes it that same profile. A theorem uses the production registration lookup for both signed parties. A native regression admits both devices, removes either one using the cache transaction while the guards are held, and checks the result and the profile on disk; a control keeps both devices live. This covers ordering against paired-device removal through this cache. For a session reply carrying device evidence, the host takes the read side of that same lock, checks both stamps against the current enabled profile and retains the lock through the in-memory allowance insertion. It reports a stale device before recording a granted audit decision. The wire-to-route consumer requires even a responder generation with no fingerprint to take the checked path. Two unstamped parties retain the existing principal-only route. The native regression also queries the in-memory store for reuse after each removal. Cross-process writers, other profile writers using a different lock, the allowance store’s insertion outcome and crash durability have separate obligations.

The checked command-session dispatcher uses the reply's selected route. It
skips installation for non-session replies and preserves the selected writer's
result for both unstamped and profile-checked sessions. The native adapter
reports a session approval only after insertion. A missing store, rejected
write, or failed device check returns before the approval audit. The audit
regression checks a single committed denial linked to the original prompt
when the store is absent or fenced. Native store access, device observations,
and audit persistence remain adapter obligations.

The local-egress reply selector takes a principal, capsule, host and port together. Denial and one-shot approval leave grant history unchanged. Session approval calls the in-memory writer once. The repeat-request path constructs the exact capsule, host and port action and passes it with the requested principal to the checked session lookup. The network allowance pattern itself now checks the selected capsule and literal host before allowing an unrestricted port or the port present in its list. The production use counter checks finite availability and consumes one use without underflow, preserving unlimited allowances. The locked store path retains the matched map entry and updates that same entry while returning its pre-consumption observation. The shared production eligibility decision refuses expired or exhausted entries before testing workspace scope and the requested action. The composed witness preserves the counter on a refused or expired lookup. The live consuming lookup holds its retirement read guard while taking the map write lock, selecting the principal's entry and decrementing that entry's count. The same checked guard decision and decrement appear in the session-dispatch proof. For serialized requests against one finite allowance, admitted requests plus remaining uses equal the initial budget. The runtime concurrency test starts two requests for one use and observes exactly one admission. Native map selection, lock serialization, clock sampling, comparison and port-list membership remain premises.

The kernel's checked last-close decision forwards the closing principal to the allowance and capability cleanup calls. The allowance proof composes that decision with later session dispatch. The last connection's close removes that owner's session-only entries, and a peer's close preserves them. The native connection counter, entry lock and map traversal remain premises. The abrupt-exit regression verifies that a matched session allowance in the earlier process is absent after reopening storage and restoring retirement fences with a fresh allowance store. The startup proof follows that empty store through retirement replay, shared-handle publication and the guarded session lookup. The lookup refuses before any new grants are added. Ownership-read or replay failure withholds the shared stores. The proof assumes boot supplies the fresh allowance store and the native recovery adapters implement the checked replay operations.

Persistent approval calls the profile writer once when a profile cache is configured and propagates its failure; the existing cache-free configuration calls the in-memory writer instead. The theorem checks the selected store and all four target fields against an arbitrary previous history. The remembered-grant path checks only the bucket selected for the requested capsule and forwards the exact host and port to the native endpoint matcher. The shared endpoint matcher now uses a checked decision that requires the same literal host before accepting a wildcard port or the exact parsed port. Native pattern splitting, ASCII host comparison and decimal parsing remain premises. A composed witness checks restored capsule selection and endpoint admission together, including a wildcard port that still requires the literal host. The durable egress writer uses the same checked loaded-profile admission as command grants. If consent pins a profile, the checked snapshot gate requires equality with the freshly loaded value before it checks registrations. The native cache also checks Arc identity under the writer lock. Both registration callbacks must admit the exact disk-loaded snapshot before it reaches the update callback under the profile-cache write lock. The checked update uses the same capsule and endpoint for duplicate lookup and for the save callback. The combined trace suppresses reuse and save when the pinned identity or either device registration fails. It carries the admitted registration rows, capsule, endpoint and save result on the fresh branch. The Unix recovery composition now carries that capsule and endpoint pair through staged publication and reopen. It assumes the native codec round-trips and the filesystem reads back the published bytes. The live Unix writer now requires directory confirmation before acknowledging a new or duplicate grant. After publishing a new image it invalidates the cached profile before confirming durability, so a confirmation error propagates even when the rename is already visible. The proof uses the same checked confirmation decisions. Native parent lookup, filesystem sync semantics and codec correctness remain premises. Native code supplies the case-insensitive endpoint comparison within that capsule and serializes the amended profile. A native regression invalidates the admitted profile immediately before publication and checks refusal, an empty session store and the on-disk entries using a fresh cache. Its positive control checks the selected principal, capsule and port. The live writer propagates an allowance insertion error through the profile and device gate when it is present, and directly when the host has no profile cache. The consent reply records an allowance denial on either path. The shared insertion decision tests retirement for the incoming allowance's principal and passes the exact allowance and held guard to the insertion callback. The composed receipt proof checks the failure or success for the exact selected target, and counts write attempts separately from success. The Rust locks, field construction, and map mutation remain native refinement obligations. The buffered and streaming HTTP backends carry the same parsed URL through scheme checks, per-hop policy, egress consent and request construction. Verus proves that the generic hop passes the admitted method and target to its construction callback and propagates refusal. In native Rust that callback calls reqwest with the supplied method and URL. The shared guest client now disables ambient proxies and reqwest retries, keeping the selected direct hop and requiring a new admission for redirects. A loopback regression reaches the origin socket with a proxy configured. The native socket, DNS resolver and policy checks preceding admission are outside this theorem. A loopback regression compares the prompted endpoint to the receiving socket and the Host header, and inspects the POST path and query on both backends. The egress host releases its prompt guards after publishing, retains the matched reply event and acquires principal, caller-device and responder-device guards before interpreting the decision. The verified selector requires a borrowed reply authority. Native code checks the pinned profile and both device stamps against disk under the profile-cache lock for one-shot approval, session insertion and durable persistence when a profile cache is configured. Both HTTP backends carry the acquired guards into the request send. While waiting for the semaphore or response headers, the native adapter observes invocation cancellation and retirement of either device. The buffered path carries those same guards through the body read. A successful read may finish integrity checking and audit publication while retirement waits for its guards to drain. Verus checks the buffered publication selector: either cancellation discards the accumulated bytes, transport failure preserves its error, and successful completion releases the exact accumulated bytes. Native code supplies the nested device, invocation and transport outcomes and hashes the bytes received before a failure for audit. A loopback test retires each device before headers, while queued for body I/O, and during an incomplete response body. For streaming responses a native task holds the response and the opening guards while the handle is idle. It wakes on either opening-device retirement, opening invocation or principal cancellation, or resource disposal. A read retains these guards and its reader admission through the pending I/O. Metadata and returned chunks check the opening alias/UID binding under the directory read lock. The verified disclosure selector returns no value on any denied input. Success returns a value satisfying the callback postcondition for the exact supplied resource. Verus checks the production comparison of the reader alias with the opening alias and compares all 32 bytes of a supplied owner UID. The native metadata callbacks read status and headers from the response object supplied by the selector. A chunk callback captures the bytes returned by the pending native transport read. Binding those bytes to the read in the formal semantics remains open. Opening a stream requires a directory binding for the effective principal and agreement with any supplied invocation or runtime-owner UID. A host with an empty directory refuses streaming before sending a request. Directory, task and transport scheduling and the correspondence from these native observations to the formal decisions remain refinement obligations. Transport activity after cancellation remains outside the disclosure proof. The loopback regression denies a read through a renamed alias with the original UID and a valid reader device. Retiring a distinct reader device stops its pending read while the opening device can still obtain status. The regression also replaces the alias binding and checks that the old resource denies access, restores the opening UID and receives an initial chunk, then retires each opening device or the principal while the resource is idle or reading. The operator can complete retirement before the guest closes its handle or the peer sends EOF. In both HTTP interface versions, subscribe-readable allocates an always-ready pollable and body-stream allocates a closed input stream. HTTP 1.1 trailers returns no trailers and its upload constructor returns an error before allocating an upload handle. These adapters still contribute resource-table effects where they allocate a sentinel. Relating a URL to an arbitrary remote peer across DNS, proxy selection, TLS and OS socket execution also remains open.

For each guest HTTP hop, `hop::admit` calls the local-egress decision on the exact method and URL, then pairs its result with that pair. The request builder is constructed from the pair before the audit precommit wait. A withdrawn grant or replaced profile does not cancel this already admitted operation under the contract's in-flight rule. Each redirect enters a new hop and repeats admission. The checked hop constructor binds the supplied operands, but composing them through the reqwest builder, DNS selection and the actual socket still requires production refinement.

The two HTTP interfaces share one stream slot lifecycle. The component table reserves the representation until the owned destructor. Borrowed close releases the response and its quota slot while leaving the representation reserved. A verified transition over the live Rust hash map admits a new response only under the configured limit and at an unused key. It returns the allocated representation and stores the supplied response at that key. Release returns exactly the removed value. The destructor theorem passes the representation to a Boolean callback and removes its map entry exactly when that callback reports success. The native callback checks the Wasmtime marker type and deletes the slot. Correctness of that callback and preservation of a reserved slot until owned drop are assumptions at the Wasmtime boundary. The close/reopen consumer assumes distinct representations and checks that repeated close preserves the replacement. It also checks refused publication and destructor refusal. A native loopback test closes an HTTP 1.0 resource twice, drops it, and reads a separate HTTP 1.1 response. These results depend on Wasmtime preserving Store-local owned and borrowed handle identity and on the native marker callbacks. Reclamation authority across invocations, pool reset and native transport teardown remain open.

After a native response read finishes, timeout, transport error, data and EOF pass through the stream identity and liveness check. The checked result selector returns the supplied timeout without a completion record, passes the transport error to its failure callback, and passes the received data or EOF to its success callback. A chunk returns the bytes produced by the digest callback. EOF returns an empty vector with the completion selected under the directory lock. The read carries its source response and its native outcome together through the directory and reader checks. The release helper tests the original source against the selected response and returns the captured outcome only on a match. Native code uses `Arc::ptr_eq` on the response holding the reqwest transport. A regression attempts to exchange observations from two distinct responses with identical bodies. A composed EOF theorem checks forward and reverse directory observations, reader alias and expected UID, opening and reader liveness, source identity and the selected receipt. The comparison of native pointer identity to the model identifier and the native observations supplied to those checks remain trusted. Admission is decided under the directory lock. Retirement can occur before the subsequent audit write completes. A loopback regression holds a chunked response open, renames its principal while the read holds the I/O permit, then supplies EOF. The host returns `Closed` and emits one failed, incomplete completion. Separate coverage checks the native invocation UID mismatch against status, headers and reads. The proof trusts the native mapping of reqwest and timer outcomes, the sink's durability and native mutex handling. A poisoned audit mutex or previously consumed exchange yields no receipt. Dropping the pending commit future can lose the selected completion before it is written. The legacy semaphore-cancellation path separately records failure and returns an empty list.


For interceptor pools the checked production checkout state marks entry before the guest call. Only a successful return restores eligibility for reuse. Cancellation or failure after entry retires either kind of checkout. The production return decision checks the checkout state and Store health, the configured resource-reset policy, the live HTTP response map and a native Wasmtime table occupancy observation. An interrupted checkout selects retirement. Free checkout selects warm reuse only when the map is empty and the table reports empty. A healthy persistent-process checkout retains resources on return. The verified cleanup handoff passes the leased value and the selected reset flag to the cleanup callback. The production resource-reset helper installs the exact table returned by its factory and empties the actual HTTP response map on reset. It clears the same Store’s connection bindings on that reset. The preservation path retains the table and both maps. The composed theorem follows an arbitrary prior registration through return and an unsigned request-context lookup before any new registration. A discarded Store supplies no subsequent lookup. On warm reuse, the next typed stream at the same numeric slot sees no former binding after reset. A preserved Store returns the requested owner or principal field from its prior binding if one exists. The model represents each field by an opaque value and takes the unsigned stream classification as input. This assumes the native registry clear empties the DashMap and the next checkout supplies the observed typed lookup. A Unix regression drives real checkouts through preservation and free reuse. It leaves a binding in an otherwise empty Store and checks both guest identity projections on a different socket occupying the same numeric slot after reset. The production queue helper enqueues only the exact cleaned warm result. Checkout removes the same queue’s newest warm return. A composed theorem preserves the older idle entries when a cleaned return is immediately checked out, and permits only a previously queued entry when that return was discarded. A native regression also checks that a nonempty HTTP map prevents free reuse even when the table is empty. The proof depends on the native code marking guest entry and completion correctly, Wasmtime reporting occupancy, the factory supplying an empty Wasmtime table, the native cleanup callback threading the reset flag into the helper, and the pool enqueuing only warm results. Native destructors, shared quota atomics, cancellation during teardown, and reuse of guest memory across calls remain outside this theorem.


Before publishing a command prompt, the host captures its persistence destination or the error that makes that destination unusable. A persistent reply with a usable destination incurs exactly one profile-write attempt for the prompt's principal, sanitized action and captured destination. It returns persistent approval only on success. The selector preserves the host error returned by the writer. The native writer maps profile persistence failures to StoreUnavailable. The writer's history is unchanged for a nonpersistent reply, a mismatched responder or an unusable destination. An unusable destination affects only persistent approval. The persistence selector sends a hosted grant to the profile writer with the selected pristine workspace path and sends an Astrid-workspace grant to the path-free writer for that principal. A theorem composes the production request and responder checks, wire classification and both persistence destinations. A missing or different payload request ID leaves the profile writer history unchanged, even when the responder stamps match. The checked application passes the selected responder message into the decision projection and derives the write trace from the projected decision. The native adapter still supplies the payload field projection. The consumer records actual calls in a vector and distinguishes the two workspace kinds, a different path, a different command family or principal, and a storage error. The proof counts a call to the selected primitive writer. In production a usable captured destination requires a profile cache. The adapter holds an immutable host-state reference and calls the selected cache method once on that path. Under the profile-cache write lock, each caller and responder stamp is checked against the same loaded profile. The checked command publication dispatch reuses that profile on an exact command, location and workspace match, or forwards that exact profile and candidate to the save callback. The composed trace suppresses both branches if either registration is stale and preserves the same registration rows when either branch runs. Native code performs the duplicate comparison and file save. Successful new saves invalidate the cached profile; duplicate success refreshes it from disk. A composed proof follows a new grant into the Unix staged profile replacement and reopens the exact updated image when the codec round-trips and the filesystem reads back the published bytes. The composed Unix trace now models parent-directory confirmation before success on fresh or duplicate grants. The fresh branch sends the selected parent identity to the sync callback and later reopens the distinct profile target. Resolution of that parent from the native filesystem remains a premise. Production confirmation is pending in #2720. Live codec fidelity, first-time ancestor creation and platform-specific power-loss behavior remain refinement obligations.

The native adapter supplies the event fields, workspace selection and actual profile writer. The theorem assumes the request topic and sampled stamps are authentic. The admitted action is a command family. Concrete allowance matching and consumption, session-grant insertion, correspondence between principal tracker state and reply admission, Tokio channel identity and closure, and durable profile publication remain separate obligations.

### Guest uplink registration and enqueue

Each pooled Wasmtime store owns a descriptor vector and takes its uplink capability bit from the manifest. Stores in one pool share the optional channel sender created at load when the manifest declares uplinks. Registration normalizes the platform, checks the configured gate, constructs a descriptor for the capsule and appends it through the verified registry routine. The routine preserves the vector on rejection and appends exactly the supplied descriptor on success. Its comparison uses both name and platform. At capacity it refuses even a fresh pair.

Send supplies the verified selector with the store's registry, the parsed uplink ID, a pair of principal and caller-device operation guards, and the guest's two message fields. The selector calls the enqueue closure on the first descriptor with that ID. The closure passes the selected descriptor's ID and platform to the message builder, which normalizes the platform, and reports the result of the channel's nonblocking send. The composition in `verification/hosted_uplink_model.rs` checks refusal for a retired or saturated tracker, absence of a matching descriptor, and the exact fields and active count observed at the modeled sink.

Native registration now acquires the stamped caller-device session after the
possibly blocking policy check and holds it through descriptor insertion.
Native send acquires that session after parsing the requested ID and holds it
through the selected channel enqueue. A device-retirement regression denies
both effects while leaving the previously registered descriptor intact. The
checked selector models the principal operation; composing its call and sink
with this exact device-generation session is still an open refinement.

The registry belongs to the capsule instance. Returning a pooled store clears invocation state but retains its registered descriptors. A later caller on that store with the uplink capability and matching ID can send using a retained descriptor. The verified selector takes a generic guard and sink. Its tracked-call theorem uses a single principal's transition state and a tuple-valued sink. The concrete guard destructor, message builder and channel operation are exercised by runtime tests and still require implementation refinement. The tracked-call theorem assumes a tracker. The pooled constructor installs one. Constructors with optional or absent trackers require separate reachability analysis. The proof still needs to establish the authority of each store configuration, the binding between a runtime guard and its principal generation, and channel creation and lifetime. The tracked tree exposes the receiver to embedders through `take_inbound_rx`. Successful enqueue alone establishes no claim about processing by a downstream recipient.
