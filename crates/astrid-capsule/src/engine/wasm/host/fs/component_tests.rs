use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use wasmtime::component::{Component, Linker};
use wasmtime::{Config, Engine, Store};

use super::fs;
use crate::engine::wasm::host_state::{PrincipalMount, PrincipalMountLocation};
use crate::engine::wasm::test_fixtures::minimal_host_state;

// The core guest inspects the canonical ABI return area. The aligned
// file-stat payload starts at byte 8. Each optional datetime starts with
// a presence tag and aligns its signed seconds on an eight-byte boundary.
const COMPONENT: &str = r#"
(component
  (type $fs (instance
    (type $file-type (enum "type-unknown" "regular" "directory" "symlink"
      "block-device" "character-device" "fifo" "socket"))
    (export "file-type" (type $kind (eq $file-type)))
    (type $datetime (record (field "seconds" s64) (field "nanoseconds" u32)))
    (export "datetime" (type $time (eq $datetime)))
    (type $stat (record (field "size" u64) (field "kind" $kind) (field "mode" u32)
      (field "modified" (option $time)) (field "created" (option $time))
      (field "accessed" (option $time))))
    (export "file-stat" (type $record (eq $stat)))
    (type $error-code (variant (case "not-found") (case "access")
      (case "capability-denied") (case "boundary-escape") (case "invalid-path")
      (case "would-block") (case "is-directory") (case "not-directory") (case "not-empty")
      (case "too-large") (case "quota") (case "cross-vfs") (case "already-exists")
      (case "closed") (case "unknown" string)))
    (export "error-code" (type $error (eq $error-code)))
    (export "fs-stat" (func (param "path" string) (result (result $record (error $error)))))
    (export "fs-stat-symlink"
      (func (param "path" string) (result (result $record (error $error)))))))
  (import "astrid:fs/host@1.0.0" (instance $host (type $fs)))
  (alias export $host "fs-stat" (func $stat))
  (alias export $host "fs-stat-symlink" (func $stat-symlink))
  (core module $data
    (memory (export "memory") 1)
    (data (i32.const 256) "itemmissing")
    (func (export "realloc") (param i32 i32 i32 i32) (result i32) i32.const 512))
  (core instance $d (instantiate $data))
  (alias core export $d "memory" (core memory $mem))
  (alias core export $d "realloc" (core func $alloc))
  (core func $stat-abi (canon lower (func $stat) (memory $mem) (realloc $alloc)))
  (core func $symlink-abi (canon lower (func $stat-symlink) (memory $mem) (realloc $alloc)))
  (core module $guest
    (import "env" "memory" (memory 1))
    (import "env" "stat" (func $stat (param i32 i32 i32)))
    (import "env" "stat-symlink" (func $stat-symlink (param i32 i32 i32)))
    (func $require (param $matches i32)
      local.get $matches i32.eqz if unreachable end)
    (func $read-metadata (result i64)
      ;; File kind and mode.
      i32.const 16 i32.load8_u i32.const 1 i32.eq call $require
      i32.const 20 i32.load i32.eqz call $require
      ;; Modified is present, with signed seconds and zero nanoseconds.
      i32.const 24 i32.load8_u i32.const 1 i32.eq call $require
      i32.const 32 i64.load i64.const 1700000123 i64.eq call $require
      i32.const 40 i32.load i32.eqz call $require
      ;; Created and accessed are absent.
      i32.const 48 i32.load8_u i32.eqz call $require
      i32.const 72 i32.load8_u i32.eqz call $require
      i32.const 8 i64.load)
    (func (export "read") (param $missing i32) (result i64)
      local.get $missing
      if
        i32.const 260 i32.const 7 i32.const 0 call $stat
      else
        i32.const 256 i32.const 4 i32.const 0 call $stat
      end
      i32.const 0 i32.load8_u
      if (result i64)
        i64.const -1
        i32.const 8 i64.load8_u
        i64.sub
      else
        call $read-metadata
      end)
    (func (export "unsupported")
      i32.const 256 i32.const 4 i32.const 0 call $stat-symlink
      i32.const 0 i32.load8_u i32.const 1 i32.eq call $require
      ;; unknown(string) is variant 14, with its string payload aligned at byte 12.
      i32.const 8 i32.load8_u i32.const 14 i32.eq call $require
      i32.const 12 i32.load i32.const 512 i32.eq call $require
      i32.const 16 i32.load i32.const 35 i32.eq call $require
      ;; Check the operation name at the start of the lowered refusal string.
      i32.const 512 i64.load i64.const 0x2d746174732d7366
      i64.eq call $require))
  (core instance $g (instantiate $guest (with "env" (instance
    (export "memory" (memory $mem)) (export "stat" (func $stat-abi))
    (export "stat-symlink" (func $symlink-abi))))))
  (alias core export $g "read" (core func $read))
  (func (export "read") (param "missing" u32) (result s64)
    (canon lift (core func $read)))
  (alias core export $g "unsupported" (core func $unsupported))
  (func (export "unsupported") (canon lift (core func $unsupported))))
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guest_decodes_native_file_stat_and_typed_missing_error() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap();
    let item = path.join("item");
    {
        use std::io::Write;

        let mut file = std::fs::File::create(item).unwrap();
        file.write_all(b"guest metadata").unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(1_700_000_123))
            .unwrap();
    }
    let handle = astrid_capabilities::DirHandle::new();
    let mut state = minimal_host_state(tokio::runtime::Handle::current());
    state.workspace_root = path.clone();
    state.workspace = Some(PrincipalMount {
        vfs: Arc::new(astrid_vfs::HostVfs::with_registered_dir(handle.clone(), &path).unwrap()),
        location: PrincipalMountLocation::Native(path),
        handle,
    });

    // Wasmtime installs one process-wide trap handler. Match the host
    // engine's macOS handler even though this fixture drives the guest synchronously.
    let config = Config::new();
    #[cfg(target_os = "macos")]
    let config = {
        let mut config = config;
        config.macos_use_mach_ports(false);
        config
    };
    let engine = Engine::new(&config).unwrap();
    let component = Component::new(&engine, COMPONENT).unwrap();
    let mut linker = Linker::new(&engine);
    fs::add_to_linker::<_, wasmtime::component::HasSelf<_>>(&mut linker, |state| state).unwrap();
    let mut store = Store::new(&engine, state);
    let instance = linker.instantiate(&mut store, &component).unwrap();
    let read = instance
        .get_typed_func::<(u32,), (i64,)>(&mut store, "read")
        .unwrap();
    assert_eq!(read.call(&mut store, (0,)).unwrap(), (14,));
    assert_eq!(read.call(&mut store, (1,)).unwrap(), (-1,));
    let unsupported = instance
        .get_typed_func::<(), ()>(&mut store, "unsupported")
        .unwrap();
    unsupported.call(&mut store, ()).unwrap();
}
