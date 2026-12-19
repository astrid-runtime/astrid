use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use wasmtime::component::{Component, Linker};
use wasmtime::{Store, StoreContextMut};

use super::*;
use crate::engine::wasm::{accounted_store::AccountedStore, build_wasmtime_engine};

const COMPONENT: &str = r#"
(component
  (import "reply" (func $reply (result string)))
  (core module $memory
    (memory (export "memory") 1 3)
    (global $trap (mut i32) (i32.const 0))
    (func (export "configure") (param i32) local.get 0 global.set $trap)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      i32.const 1 memory.grow drop
      i32.const 1 memory.grow drop
      global.get $trap i32.const 2 i32.eq
      if loop $wait br $wait end end
      global.get $trap if unreachable end
      i32.const 32))
  (core instance $m (instantiate $memory))
  (alias core export $m "memory" (core memory $linear))
  (alias core export $m "realloc" (core func $realloc))
  (alias core export $m "configure" (core func $configure))
  (core func $lower (canon lower (func $reply) (memory $linear) (realloc $realloc)))
  (core module $guest
    (import "env" "memory" (memory 1 3))
    (import "env" "configure" (func $configure (param i32)))
    (import "env" "reply" (func $reply (param i32)))
    (func (export "read") (param i32) (result i32)
      local.get 0 call $configure
      i32.const 0 call $reply
      i32.const 0 i32.load i32.load8_u))
  (core instance $g (instantiate $guest (with "env" (instance
    (export "memory" (memory $linear))
    (export "configure" (func $configure))
    (export "reply" (func $lower))))))
  (alias core export $g "read" (core func $read))
  (func (export "read") (param "mode" u32) (result u32)
    (canon lift (core func $read))))
"#;

#[derive(Clone, Copy)]
enum Outcome {
    Read,
    AllocatorTrap,
    Cancelled,
    DeviceRetired,
    RetiredDuringEpochWait,
}

#[tokio::test]
async fn private_reply_survives_nested_lowering_and_releases_on_exit() {
    let engine = build_wasmtime_engine().unwrap();
    let component = Component::new(&engine, COMPONENT).unwrap();
    for metered in [false, true] {
        for outcome in [
            Outcome::Read,
            Outcome::AllocatorTrap,
            Outcome::Cancelled,
            Outcome::DeviceRetired,
        ] {
            check_lowering(&engine, &component, metered, outcome).await;
        }
    }
    check_lowering(&engine, &component, true, Outcome::RetiredDuringEpochWait).await;
}

async fn check_lowering(
    engine: &wasmtime::Engine,
    component: &Component,
    metered: bool,
    outcome: Outcome,
) {
    let (_dir, mut state, standalone, _) = setup();
    let tracker = Arc::new(crate::engine::wasm::PrincipalInvocationTracker::default());
    state.principal_invocations = Some(Arc::clone(&tracker));
    let principal = state.effective_principal();
    let responder = standalone.bound_device(&principal).unwrap().clone();
    let profile = state
        .profile_cache
        .as_ref()
        .unwrap()
        .resolve(&principal)
        .unwrap();
    let registration = profile
        .active_device(&responder)
        .unwrap()
        .registration_id
        .map(Into::into);
    let registry = Arc::new(
        PendingSecretElicits::for_hosted_bindings(
            NonZeroUsize::MIN,
            [(principal.clone(), responder.clone())].into(),
        )
        .with_hosted_result_scope(|_, _, _, _, release| release()),
    );
    let published = Arc::new(AtomicBool::new(false));
    let growing = Arc::new(AtomicUsize::new(0));
    let device = profile.auth.revocation_target(responder.clone()).unwrap();
    let sessions = state.device_sessions.clone();
    let owner = principal.clone();

    let linker = reply_linker(
        engine,
        principal,
        responder,
        registration,
        registry,
        Arc::clone(&published),
    );

    let mut raw = Store::new(engine, state);
    raw.set_epoch_deadline(u64::MAX / 2);
    raw.set_fuel(u64::MAX).unwrap();
    install_growth_probe(
        &mut raw,
        published,
        Arc::clone(&growing),
        Arc::clone(&tracker),
        (owner.clone(), device.clone(), sessions.clone()),
        outcome,
    );

    let throttle = if metered {
        let accounting = crate::user_cpu::tests::accounting().await;
        let account = PrincipalId::new("user-1-agent-1").unwrap();
        Some(accounting.execution_throttle(&account, 0).await.unwrap())
    } else {
        None
    };
    let mut store = AccountedStore::new(raw, throttle.clone()).unwrap();
    let guest = linker
        .instantiate_async(&mut store, component)
        .await
        .unwrap();
    let run = guest
        .get_typed_func::<(u32,), (u32,)>(&mut store, "read")
        .unwrap();
    let result = if matches!(outcome, Outcome::RetiredDuringEpochWait) {
        let (reached, _ticker) =
            enable_epoch_wait(engine, &mut store, throttle.unwrap(), Arc::clone(&growing));
        let retire = async {
            reached.notified().await;
            sessions
                .begin_registration_retirement(&owner, &device)
                .unwrap();
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(store.call_component(&run, (2,)), retire).0
        })
        .await
        .unwrap()
    } else {
        let mode = u32::from(matches!(outcome, Outcome::AllocatorTrap));
        tokio::time::timeout(Duration::from_secs(5), store.call_component(&run, (mode,)))
            .await
            .unwrap()
    };
    assert_eq!(
        growing.load(Ordering::SeqCst),
        expected_growths(outcome, result)
    );
    assert!(store.data().private_reply.at_root());
    assert_eq!(tracker.active(&owner), 0);
    if matches!(outcome, Outcome::RetiredDuringEpochWait) {
        assert!(!store.can_reuse());
    }
    if matches!(
        outcome,
        Outcome::DeviceRetired | Outcome::RetiredDuringEpochWait
    ) {
        tokio::time::timeout(
            Duration::from_secs(1),
            sessions.retire_registration(&owner, &device),
        )
        .await
        .unwrap()
        .unwrap();
    }
}

fn install_growth_probe(
    raw: &mut Store<HostState>,
    published: Arc<AtomicBool>,
    grows: Arc<AtomicUsize>,
    running: Arc<crate::engine::wasm::PrincipalInvocationTracker>,
    responder: (
        PrincipalId,
        astrid_core::profile::DeviceRevocationTarget,
        astrid_core::profile::device_sessions::DeviceSessions,
    ),
    outcome: Outcome,
) {
    let (effect_principal, effect_device, effect_sessions) = responder;
    raw.limiter(move |state| {
        if published.load(Ordering::SeqCst) {
            assert!(state.private_reply.permit().is_some());
            assert_eq!(running.active(&effect_principal), 1);
            grows.fetch_add(1, Ordering::SeqCst);
            match outcome {
                Outcome::Cancelled => state.effective_cancel_token().cancel(),
                Outcome::DeviceRetired => effect_sessions
                    .begin_registration_retirement(&effect_principal, &effect_device)
                    .unwrap(),
                _ => {},
            }
        }
        &mut state.store_meter
    });
}

fn enable_epoch_wait(
    engine: &wasmtime::Engine,
    store: &mut AccountedStore<HostState>,
    debt: crate::user_cpu::throttle::ExecutionThrottle,
    growths: Arc<AtomicUsize>,
) -> (
    Arc<tokio::sync::Notify>,
    crate::engine::wasm::EpochTickerGuard,
) {
    let reached = Arc::new(tokio::sync::Notify::new());
    let epoch_reached = Arc::clone(&reached);
    assert!(store.configure_metered_epochs(1, move |state| {
        if growths.load(Ordering::SeqCst) == 2 && state.private_reply.permit().is_some() {
            debt.charge(100_000_000);
            epoch_reached.notify_one();
        }
        false
    }));
    (reached, crate::engine::wasm::spawn_epoch_ticker(engine))
}

fn expected_growths(outcome: Outcome, result: wasmtime::Result<(u32,)>) -> usize {
    // The pinned engine enters a Result-returning libcall for each memory.grow.
    // The first limiter can retire the permit before that libcall's return hook.
    match outcome {
        Outcome::Read => {
            assert_eq!(result.unwrap(), (u32::from(b'g'),));
            2
        },
        Outcome::AllocatorTrap => {
            assert!(result.is_err());
            2
        },
        Outcome::Cancelled | Outcome::DeviceRetired => {
            assert!(
                result
                    .unwrap_err()
                    .root_cause()
                    .to_string()
                    .contains("private reply authority retired")
            );
            1
        },
        Outcome::RetiredDuringEpochWait => {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("private reply authority retired")
            );
            2
        },
    }
}

fn reply_linker(
    engine: &wasmtime::Engine,
    principal: PrincipalId,
    responder: DeviceKeyId,
    registration: Option<Uuid>,
    registry: Arc<PendingSecretElicits>,
    publish: Arc<AtomicBool>,
) -> Linker<HostState> {
    let mut linker = Linker::new(engine);
    linker
        .root()
        .func_wrap(
            "reply",
            move |mut store: StoreContextMut<'_, HostState>, (): ()| {
                let state = store.data_mut();
                let request = text_request();
                let field = super::super::super::map_to_onboarding_field(&request).unwrap();
                let operation = state.begin_host_operation().unwrap();
                let result = finish_reply(
                    state,
                    &registry,
                    ResultTarget {
                        principal: principal.clone(),
                        uid: Some(PrincipalUid::from_bytes([7; 32])),
                        responder: DeviceStamp {
                            fingerprint: Some(responder.as_str()),
                            registration,
                        },
                        secret_key: SecretElicitKey::new(&request.key).unwrap(),
                    },
                    &field,
                    SecretElicitReply::Value("guest reply".into()),
                    operation,
                );
                let Ok(ElicitResponse::Value(text)) = result else {
                    panic!("the hosted reply must be authorized");
                };
                publish.store(true, Ordering::SeqCst);
                Ok((text,))
            },
        )
        .unwrap();

    linker
}
