//! Component Model bindings for the kernel's host ABI.
//!
//! Generated from the per-domain WIT files in `wit/host/` (the
//! `unicity-astrid/wit` submodule). `build.rs` stages those files into
//! `wit-staging/deps/astrid-<pkg>/`; a single `bindgen!` invocation then
//! emits one Rust module per package under a synthetic kernel world that
//! imports every host package.
//!
//! This gives the kernel a deduplicated set of generated types plus one
//! `Kernel::add_to_linker` family of functions to wire every host trait
//! impl on `HostState` into the wasmtime linker.
//!
//! The host ABI is fully Astrid-owned — there is no `wasi:*` import.
//! Readiness multiplexing is provided by `astrid:io/poll@1.0.0`, whose
//! `Host` and `HostPollable` impls live in `engine/wasm/host/io.rs`.
//! Every readiness operation is audited, principal-scoped, races against
//! the capsule's cancellation token, and is bounded by the per-principal
//! quota profile. No carve-outs for "foundation types."
//!
//! Guest exports (`astrid-hook-trigger`, `run`, `astrid-install`,
//! `astrid-upgrade`) are looked up by name via `instance.get_typed_func`
//! at invocation time, so a capsule only sees the kernel-side bindings
//! for the host packages it imports — no toolchain-stubbed exports show
//! up at runtime.
//!
//! Multi-version coexistence: most packages are pinned at `@1.0.0`, but a
//! frozen package can ship a successor version that lives alongside the old
//! one (e.g. `astrid:http@1.0.0` and `astrid:http@1.1.0`). To register both,
//! add ONE `import astrid:<pkg>/host@<ver>;` line to the `world kernel` below
//! for each version. The single `bindings::Kernel::add_to_linker` call in
//! `engine/wasm/mod.rs` then auto-wires every version in the world — there is
//! NO second `add_to_linker` call to add. `build.rs` stages each version into
//! its own `deps/astrid-<pkg>@<ver>/` dir so the WIT resolver sees them as
//! distinct packages. The wasmtime Component Model linker enforces exact
//! `(package, version)` matches, so an old capsule binds `@1.0.0` and a new
//! one binds `@1.1.0` off the same linker. The host trait impls for both
//! versions live on `HostState` (see `engine/wasm/host/http/mod.rs`).

wasmtime::component::bindgen!({
    inline: "
        package kernel:host;

        /// Synthetic world that imports every frozen host package plus
        /// the `astrid:guest/lifecycle` interface (for the
        /// `capsule-result` type used by `astrid-hook-trigger`). One
        /// world keeps the generated module deduplicated.
        ///
        /// `astrid:io/poll` is the Astrid-owned readiness primitive
        /// (replaces the historical wasi:io/poll dependency). Every
        /// readiness operation goes through Astrid host code so it is
        /// audited, principal-scoped, cancellable, and quota-bounded.
        world kernel {
            import astrid:io/error@1.0.0;
            import astrid:io/poll@1.0.0;
            import astrid:io/streams@1.0.0;
            import astrid:fs/host@1.0.0;
            import astrid:ipc/host@1.0.0;
            import astrid:kv/host@1.0.0;
            import astrid:net/host@1.0.0;
            import astrid:request-context/host@1.0.0;
            import astrid:http/host@1.0.0;
            import astrid:http/host@1.1.0;
            import astrid:sys/host@1.0.0;
            import astrid:process/host@1.0.0;
            import astrid:process/host@1.1.0;
            import astrid:uplink/host@1.0.0;
            import astrid:elicit/host@1.0.0;
            import astrid:approval/host@1.0.0;
            import astrid:identity/host@1.0.0;
            import astrid:guest/lifecycle@1.0.0;
        }
    ",
    path: "wit-staging",
    // The `pollable` resource is stored in the wasmtime resource table
    // as a `DynPollable` (Future-based) — that is the same internal
    // representation wasmtime-wasi already uses, so we re-use the
    // *storage type* for free. What we do NOT re-use is wasmtime-
    // wasi's `Host` trait impl: `astrid::io::poll::Host` and
    // `HostPollable` are implemented by Astrid in
    // `engine/wasm/host/io.rs` with audit + cancel-token + per-
    // principal accounting on every `poll` / `block` call.
    with: {
        // Key format is `<interface-versioned>.<resource>` — see the
        // `lookup_keys` walk in wasmtime-internal-wit-bindgen. Forgetting
        // the dot or substituting a slash makes the key "unused" and the
        // build fails before bindings codegen completes.
        //
        // The wasmtime-wasi-io types are reused for *storage only* — they
        // are Future/Box<dyn ...> wrappers, not syscalls. Our Host trait
        // impls live in `engine/wasm/host/io.rs` and add audit + cancel +
        // per-principal accounting around every operation.
        "astrid:io/poll@1.0.0.pollable": wasmtime_wasi::p2::DynPollable,
        "astrid:io/error@1.0.0.error": wasmtime_wasi::p2::IoError,
        "astrid:io/streams@1.0.0.input-stream": wasmtime_wasi::p2::DynInputStream,
        "astrid:io/streams@1.0.0.output-stream": wasmtime_wasi::p2::DynOutputStream,
    },
    // Lower the `stream-error` variant to wasmtime-wasi-io's runtime
    // `StreamError` enum (Closed / LastOperationFailed(wasmtime::Error)
    // / Trap(wasmtime::Error)) instead of the bindgen-generated enum.
    // This matches what wasi-sync does for its own streams interface
    // and lets the Astrid Host impl delegate to wasi-sync without a
    // structural shuffle on every call. The kernel's audit + cancel
    // envelope wraps the runtime errors transparently.
    //
    // `imports: { default: trappable }` is what makes bindgen actually
    // rewrite the trait signatures to return the trappable type
    // directly (rather than just generating a `convert_stream_error`
    // hook). Without it, host impls still return the bindgen-emitted
    // enum and a separate convert pass runs on each return.
    trappable_error_type: {
        "astrid:io/streams.stream-error" => wasmtime_wasi::p2::StreamError,
    },
    imports: {
        "astrid:io/streams.[method]output-stream.blocking-splice": async | trappable,
        "astrid:io/streams": trappable,
        // Resource exhaustion must reach the guest as a trap before a handle is returned.
        "astrid:http/host.[method]http-stream.subscribe-readable": trappable,
        "astrid:http/host.[method]http-stream.body-stream": trappable,
        "astrid:http/host.[method]http-upload.body-sink": trappable,
        "astrid:http/host.[method]http-upload.subscribe-writable": trappable,
        "astrid:net/host.[method]tcp-stream.subscribe-readable": trappable,
        "astrid:net/host.[method]tcp-stream.read-stream": trappable,
        "astrid:net/host.[method]tcp-stream.write-stream": trappable,
        "astrid:net/host.[method]udp-socket.subscribe-readable": trappable,
        "astrid:net/host.[method]unix-listener.subscribe-readiness": trappable,
        "astrid:net/host.[method]tcp-listener.subscribe-readiness": trappable,
        "astrid:ipc/host.[method]subscription.subscribe-readiness": trappable,
        "astrid:process/host.[method]process-handle.subscribe-exit": trappable,
        "astrid:process/host.[method]process-handle.subscribe-logs": trappable,
        // `subscription.recv` is the only host import on the orchestration
        // hot path that *blocks* — every chained capsule (react ->
        // prompt-builder -> registry -> openai-compat) waits here for the
        // next stage's response. Making just this one function `async`
        // lets the host impl `.await` the broadcast receiver instead of
        // pinning a tokio worker via `block_in_place`/`block_on`, which is
        // the actual fix for the worker-pool exhaustion in issue #816.
        // Selector is function-level (per wasmtime-wasi-45's own bindgen):
        // `<iface>.[method]<resource>.<func>`, no version, dot-separated.
        // Non-blocking imports (subscribe/kv/sys/...) stay synchronous.
        // Publication and network waits use the async selectors below.
        "astrid:ipc/host.[method]subscription.recv": async,
        // Publication may wait for bounded interceptor capacity. This changes
        // host scheduling only; the guest WIT signatures remain unchanged.
        "astrid:ipc/host.publish": async,
        "astrid:ipc/host.publish-as": async,
        // The HTTP host fns that *wait on the network* are the second
        // worker-pin on the orchestration hot path: openai-compat opens an
        // LLM stream (`http-stream-start`), then loops `read-chunk` over the
        // SSE body — each blocking the worker for the whole LLM round-trip.
        // `http-request` is the non-streaming sibling (describe/health).
        // Making just these three async lets the host impls `.await` reqwest
        // directly instead of pinning a worker via `block_in_place`, which is
        // what kept response throughput at zero under concurrency once the
        // recv-pin was removed (issue #816). The remaining sync net/elicit
        // host fns are off the orchestration hot path (tracked follow-up).
        "astrid:http/host.http-request": async,
        "astrid:http/host.http-stream-start": async,
        "astrid:http/host.[method]http-stream.read-chunk": async,
        // `astrid:http@1.1.0` mirrors the @1.0.0 async set: the buffered/
        // streaming entrypoints and the per-chunk read all wait on the
        // network, so they `.await` reqwest directly rather than pinning a
        // worker (issue #816). Selectors are package-qualified, so the
        // @1.0.0 and @1.1.0 forms are distinct keys. `http-upload-start`'s
        // body comes from a guest-written sink and the actual send happens
        // in `http-upload.finish`, so that method is the async one for the
        // upload path. The bindgen macro resolves these against whichever
        // version declares the function.
        "astrid:http/host@1.1.0.http-request-opts": async,
        "astrid:http/host@1.1.0.http-stream-start-opts": async,
        "astrid:http/host@1.1.0.[method]http-stream.read-chunk": async,
        "astrid:http/host@1.1.0.[method]http-upload.finish": async,
    },
});
