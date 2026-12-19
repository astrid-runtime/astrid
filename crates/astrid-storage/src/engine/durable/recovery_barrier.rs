//! Stabilize canonical recovery files before resuming or checkpointing the WAL.
use vstd::prelude::*;

verus! {
#[derive(Clone,Copy)]
pub(super) enum Target { Arena, Roots, Representations }

pub(super) trait Files {
    type Error;
    spec fn calls(&self) -> Seq<Target>;
    spec fn pending(&self) -> Map<Target,Seq<u8>>;
    spec fn durable(&self) -> Map<Target,Seq<u8>>;
    spec fn arena_target(&self) -> (int,Seq<u8>);
    spec fn roots_target(&self) -> (int,Seq<u8>);
    spec fn volume_id(&self) -> Option<int>;
    spec fn has_representations(&self) -> bool;
    fn representations_present(&self) -> (yes:bool)
        ensures yes == self.has_representations();
    fn sync(&mut self,target:Target) -> (out:Result<(),Self::Error>)
        requires target == Target::Representations ==> old(self).has_representations(),
        ensures final(self).roots_target()==old(self).roots_target() && final(self).arena_target()==old(self).arena_target(),
            final(self).volume_id()==old(self).volume_id(),
            final(self).calls() == old(self).calls().push(target),
            final(self).pending() == old(self).pending(), final(self).has_representations() == old(self).has_representations(),
            out.is_ok() && old(self).volume_id().is_none() ==> final(self).durable() == old(self).durable().insert(target,old(self).pending()[target]);
}

#[must_use]
pub(super) struct Prepared<W> { wal:W }

impl<W> Prepared<W> {
    pub(super) closed spec fn wal(self) -> W {self.wal}
    pub(super) fn finish<T,F:FnOnce(W)->T>(self,finish:F) -> (value:T)
        requires finish.requires((self.wal(),)), ensures finish.ensures((self.wal(),),value),
    { finish(self.wal) }

    /// Reset the bound WAL only after the canonical fold, and keep its
    /// guard alive through publication of the corresponding index.
    pub(super) fn checkpoint<G,T,E,R,I>(self,reset:R,publish:I) -> (out:Result<T,E>)
        where R:FnOnce(W)->Result<G,E>,I:FnOnce(&G)->Result<T,E>,
        requires reset.requires((self.wal(),)),forall|guard:&G| #[trigger] publish.requires((guard,)),
        ensures match out {
            Ok(value) => exists|guard:G| #[trigger] reset.ensures((self.wal(),),Ok(guard)) &&
                publish.ensures((&guard,),Ok(value)),
            Err(error) => reset.ensures((self.wal(),),Err(error)) ||
                exists|guard:G| #[trigger] reset.ensures((self.wal(),),Ok(guard)) &&
                    publish.ensures((&guard,),Err(error)),
        },
    {
        let guard=reset(self.wal)?;
        publish(&guard)
    }

}

/// Publish the recovered state before handing that same state to the writer.
pub(super) fn publish_recovered<S, E, Publish: FnOnce(&S) -> Result<(), E>>(
    recovered: Result<S, E>, publish: Publish,
) -> (out: Result<S, E>)
    requires recovered matches Ok(state) ==> publish.requires((&state,)),
    ensures match recovered {
        Err(error) => out == Err(error),
        Ok(state) => match out {
            Ok(installed) => installed == state && publish.ensures((&state,), Ok(())),
            Err(error) => publish.ensures((&state,), Err(error)),
        },
    },
{
    let state = recovered?;
    publish(&state)?;
    Ok(state)
}

/// Release the recovered engine state only after checkpointing its WAL, if any.
pub(super) fn retire_recovered_wal<S, W, E, Checkpoint>(
    state: S, wal: Option<W>, checkpoint: Checkpoint,
) -> (out: Result<(S, Option<W>), E>)
    where Checkpoint: FnOnce(W) -> Result<W, E>,
    requires
        wal matches Some(writer) ==> checkpoint.requires((writer,)),
    ensures match wal {
        None => out == Ok((state, None)),
        Some(writer) => match out {
            Ok((retained, Some(updated))) => retained == state
                && checkpoint.ensures((writer,), Ok(updated)),
            Err(error) => checkpoint.ensures((writer,), Err(error)),
            _ => false,
        },
    },
{
    match wal {
        Some(writer) => Ok((state, Some(checkpoint(writer)?))),
        None => Ok((state, None)),
    }
}

/// Check the bound writer before any retirement effects can run.
pub(super) fn checkpoint_matching_wal<W,E,Checkpoint>(
    writer:W,matches:bool,mismatch:E,checkpoint:Checkpoint,
) -> (out:Result<W,E>)
    where Checkpoint:FnOnce(W)->Result<W,E>,
    requires matches ==> checkpoint.requires((writer,)),
    ensures if matches { checkpoint.ensures((writer,),out) } else { out==Err(mismatch) },
{
    if !matches {
        return Err(mismatch);
    }
    checkpoint(writer)
}

/// Open the two durable recovery inputs on the same selected volume.
pub(super) fn open_recovery_regions<V,F,E,A,J>(
    volume:&V,open_arena:A,open_journal:J,
) -> (out:Result<(F,F),E>)
    where A:FnOnce(&V)->Result<F,E>, J:FnOnce(&V)->Result<F,E>,
    requires open_arena.requires((volume,)), open_journal.requires((volume,)),
    ensures out matches Ok((arena,journal)) ==>
        open_arena.ensures((volume,),Ok(arena))
            && open_journal.ensures((volume,),Ok(journal)),
{
    let arena=open_arena(volume)?;
    let journal=open_journal(volume)?;
    Ok((arena,journal))
}

/// Open the recovery inputs and retained WAL from one selected volume.
pub(super) fn open_recovery_regions_with_wal<V,F,W,E,A,J,L>(
    volume:&V,open_arena:A,open_journal:J,open_wal:L,
) -> (out:Result<(F,F,W),E>)
    where A:FnOnce(&V)->Result<F,E>, J:FnOnce(&V)->Result<F,E>, L:FnOnce(&V)->Result<W,E>,
    requires open_arena.requires((volume,)), open_journal.requires((volume,)), open_wal.requires((volume,)),
    ensures match out {
        Ok((arena,journal,wal)) => open_arena.ensures((volume,),Ok(arena))
            && open_journal.ensures((volume,),Ok(journal))
            && open_wal.ensures((volume,),Ok(wal)),
        Err(_) => true,
    },
{
    let (arena,journal)=open_recovery_regions(volume,open_arena,open_journal)?;
    let wal=open_wal(volume)?;
    Ok((arena,journal,wal))
}

/// Recover on the selected volume, then checkpoint that recovery before publication.
pub(super) fn recover_and_checkpoint<V,S,E,Recover,Checkpoint>(
    volume:&V,recover:Recover,checkpoint:Checkpoint,
) -> (out:Result<S,E>)
    where Recover:FnOnce(&V)->Result<S,E>, Checkpoint:FnOnce(S)->Result<S,E>,
    requires recover.requires((volume,)),
        forall|state:S| #[trigger] recover.ensures((volume,),Ok(state)) ==> checkpoint.requires((state,)),
    ensures match out {
        Ok(_) => exists|state:S| #[trigger] recover.ensures((volume,),Ok(state))
            && checkpoint.ensures((state,),out),
        Err(error) => recover.ensures((volume,),Err(error))
            || exists|state:S| #[trigger] recover.ensures((volume,),Ok(state))
                && checkpoint.ensures((state,),Err(error)),
    },
{
    let recovered=recover(volume)?;
    checkpoint(recovered)
}

/// Assemble the engine from the recovery result and the volume it came from.
pub(super) fn assemble_recovered_volume<V,S,T,E,Replay,Assemble>(
    volume:V,replay:Replay,assemble:Assemble,
) -> (out:Result<T,E>)
    where Replay:FnOnce(&V)->Result<S,E>, Assemble:FnOnce(V,S)->Result<T,E>,
    requires replay.requires((&volume,)),
        forall|state:S| replay.ensures((&volume,),Ok(state))
            ==> #[trigger] assemble.requires((volume,state)),
    ensures match out {
        Ok(_) => exists|state:S| replay.ensures((&volume,),Ok(state))
            && #[trigger] assemble.ensures((volume,state),out),
        Err(error) => replay.ensures((&volume,),Err(error))
            || exists|state:S| replay.ensures((&volume,),Ok(state))
                && #[trigger] assemble.ensures((volume,state),out),
    },
{
    let state=replay(&volume)?;
    assemble(volume,state)
}

/// Enable readers only after installing the durably prepared state.
pub(super) fn install_before_ready<S, T, E, Install, Ready>(
    recovered: Result<S, E>, install: Install, ready: Ready,
) -> (out: Result<T, E>)
    where Install: FnOnce(S) -> T, Ready: FnOnce(&T),
    requires recovered matches Ok(state) ==> install.requires((state,)),
        forall|state: S, installed: T| recovered == Ok(state)
            && #[trigger] install.ensures((state,), installed) ==> ready.requires((&installed,)),
    ensures match recovered {
        Err(error) => out == Err(error),
        Ok(state) => out matches Ok(installed)
            && install.ensures((state,), installed) && ready.ensures((&installed,), ()),
    },
{
    let state = recovered?;
    let installed = install(state);
    ready(&installed);
    Ok(installed)
}

/// The live checkpoint publishes any new representation before syncing the root journal.
/// Each completed phase supplies the handle for the next phase; the final handle permits retirement.
pub(super) fn stabilize_fold<S,E,A,R,J,V>(initial:S,arena:A,representations:R,roots:J,volume:V)
    -> (out:Result<Prepared<S>,E>)
    where A:FnOnce(S)->Result<S,E>,R:FnOnce(S)->Result<S,E>,J:FnOnce(S)->Result<S,E>,V:FnOnce(S)->Result<S,E>,
    requires arena.requires((initial,)),forall|s:S| #[trigger] representations.requires((s,)),
        forall|s:S| #[trigger] roots.requires((s,)),forall|s:S| #[trigger] volume.requires((s,)),
    ensures match out {
        Ok(stable)=>exists|a:S,r:S,j:S| #[trigger] arena.ensures((initial,),Ok(a)) &&
            #[trigger] representations.ensures((a,),Ok(r)) && #[trigger] roots.ensures((r,),Ok(j)) &&
            volume.ensures((j,),Ok(stable.wal())),
        Err(e)=>arena.ensures((initial,),Err(e)) ||
            exists|a:S| #[trigger] arena.ensures((initial,),Ok(a)) && (representations.ensures((a,),Err(e)) ||
            exists|r:S| #[trigger] representations.ensures((a,),Ok(r)) && (roots.ensures((r,),Err(e)) ||
            exists|j:S| #[trigger] roots.ensures((r,),Ok(j)) && volume.ensures((j,),Err(e)))),
    },
{
    let a=arena(initial)?;
    let r=representations(a)?;
    let j=roots(r)?;
    let wal=volume(j)?;
    Ok(Prepared {wal})
}

pub(super) enum Error<E> { Arena(E), Roots(E), Representations(E) }
pub(super) fn stabilize<M:Files,W>(files:&mut M,wal:W) -> (out:Result<Prepared<W>,Error<M::Error>>)
    requires old(files).pending().contains_key(Target::Arena),old(files).pending().contains_key(Target::Roots),
        old(files).has_representations() ==> old(files).pending().contains_key(Target::Representations),
    ensures ({
        let a = Target::Arena; let r = Target::Roots; let x = Target::Representations;
        let arena = old(files).calls().push(a); let roots = arena.push(r); let all = roots.push(x);
        let both = old(files).durable().insert(a,old(files).pending()[a]).insert(r,old(files).pending()[r]);
        &&& out matches Ok(stable) ==> stable.wal() == wal
        &&& final(files).roots_target()==old(files).roots_target() && final(files).arena_target()==old(files).arena_target()
        &&& final(files).volume_id()==old(files).volume_id()
        &&& final(files).pending() == old(files).pending()
        &&& match out {
            Ok(_) => if old(files).has_representations() {
                final(files).calls() == all && (old(files).volume_id().is_none() ==> final(files).durable() == both.insert(x,old(files).pending()[x]))
            } else {final(files).calls() == roots && (old(files).volume_id().is_none() ==> final(files).durable() == both)},
            Err(Error::Arena(_)) => final(files).calls() == arena,
            Err(Error::Roots(_)) => final(files).calls() == roots,
            Err(Error::Representations(_)) => old(files).has_representations() && final(files).calls() == all,
        }
    }),
{
    if let Err(e) = files.sync(Target::Arena) {return Err(Error::Arena(e));}
    if let Err(e) = files.sync(Target::Roots) {return Err(Error::Roots(e));}
    if !files.representations_present() {return Ok(Prepared {wal});}
    if let Err(e) = files.sync(Target::Representations) {return Err(Error::Representations(e));}
    Ok(Prepared {wal})
}
/// Drain committed records before handing the final scanner and fold
/// to the next phase. The callbacks provide the native scan and apply semantics.
pub(super) fn replay_committed<S,F,T,E>(
    initial:S,fold:F,
    next:impl Fn(S)->Result<(S,Option<T>),E>,
    apply:impl Fn(S,F,T)->Result<(S,F),E>,
    Ghost(budget):Ghost<spec_fn(S)->nat>,
    Ghost(valid):Ghost<spec_fn(S,F)->bool>,
) -> (out:Result<(S,F,Ghost<S>),E>)
    requires
        valid(initial,fold),
        forall|s:S,f:F| #[trigger] valid(s,f) ==> next.requires((s,)),
        forall|s:S,f:F,n:S,t:T| #![trigger valid(s,f), next.ensures((s,),Ok((n,Some(t))))]
            valid(s,f) && next.ensures((s,),Ok((n,Some(t))))
            ==> apply.requires((n,f,t)),
        forall|s:S,f:F,n:S,t:T,a:S,g:F|
            #![trigger next.ensures((s,),Ok((n,Some(t)))), apply.ensures((n,f,t),Ok((a,g)))]
            valid(s,f) && next.ensures((s,),Ok((n,Some(t))))
            && apply.ensures((n,f,t),Ok((a,g)))
            ==> valid(a,g) && budget(a)<budget(s),
        forall|s:S,f:F,n:S| #![trigger valid(s,f), next.ensures((s,),Ok((n,None)))]
            valid(s,f) && next.ensures((s,),Ok((n,None)))
            ==> valid(n,f),
    ensures out matches Ok((s,f,terminal)) ==> valid(s,f)
        && next.ensures((terminal@,),Ok((s,None))),
{
    let mut scanner=initial;
    let mut state=fold;
    loop
        invariant valid(scanner,state),
            forall|s:S,f:F| #[trigger] valid(s,f) ==> next.requires((s,)),
            forall|s:S,f:F,n:S,t:T| #![trigger valid(s,f), next.ensures((s,),Ok((n,Some(t))))]
                valid(s,f) && next.ensures((s,),Ok((n,Some(t))))
                ==> apply.requires((n,f,t)),
            forall|s:S,f:F,n:S,t:T,a:S,g:F|
                #![trigger next.ensures((s,),Ok((n,Some(t)))), apply.ensures((n,f,t),Ok((a,g)))]
                valid(s,f) && next.ensures((s,),Ok((n,Some(t))))
                && apply.ensures((n,f,t),Ok((a,g)))
                ==> valid(a,g) && budget(a)<budget(s),
            forall|s:S,f:F,n:S| #![trigger valid(s,f), next.ensures((s,),Ok((n,None)))]
                valid(s,f) && next.ensures((s,),Ok((n,None)))
                ==> valid(n,f),
        decreases budget(scanner),
    {
        let ghost before=scanner;
        let (next_scanner,transaction)=next(scanner)?;
        let Some(transaction)=transaction else {
            return Ok((next_scanner,state,Ghost(before)));
        };
        let (advanced,updated)=apply(next_scanner,state,transaction)?;
        scanner=advanced;
        state=updated;
    }
}

/// Compose the standalone file barriers with retirement of the same WAL.
/// Volume-backed files have a distinct container durability contract.
#[cfg(verus_keep_ghost)]
fn retire_stable_standalone<M:Files,S,W,Checkpoint>(
    files:&mut M,state:S,wal:W,checkpoint:Checkpoint,
) -> (out:Result<(S,Option<W>),Error<M::Error>>)
    where Checkpoint:FnOnce(W)->Result<W,Error<M::Error>>,
    requires
        old(files).volume_id().is_none(),
        old(files).pending().contains_key(Target::Arena),
        old(files).pending().contains_key(Target::Roots),
        old(files).has_representations() ==> old(files).pending().contains_key(Target::Representations),
        checkpoint.requires((wal,)),
    ensures out matches Ok((installed,Some(writer))) &&
        installed==state && checkpoint.ensures((wal,),Ok(writer))
        || out.is_err(),
        out.is_ok() ==> {
            &&& final(files).durable()[Target::Arena]==old(files).pending()[Target::Arena]
            &&& final(files).durable()[Target::Roots]==old(files).pending()[Target::Roots]
            &&& old(files).has_representations() ==>
                final(files).durable()[Target::Representations]==old(files).pending()[Target::Representations]
        },
{
    let prepared=stabilize(files,wal)?;
    prepared.finish(|bound:W| -> (result:Result<(S,Option<W>),Error<M::Error>>)
        requires bound==wal,
        ensures result matches Ok((installed,Some(writer))) &&
            installed==state && checkpoint.ensures((wal,),Ok(writer))
            || result.is_err(),
    {
        retire_recovered_wal(state,Some(bound),checkpoint)
    })
}

}

#[cfg(test)]
mod tests {
    use super::stabilize_fold;
    use std::cell::RefCell;

    #[test]
    fn checkpoint_publishes_only_after_reset_and_keeps_its_guard() {
        struct CheckpointGuard<'a>(&'a RefCell<Vec<&'static str>>);
        impl Drop for CheckpointGuard<'_> {
            fn drop(&mut self) {
                self.0.borrow_mut().push("unlock");
            }
        }
        for reset_fails in [false, true] {
            let calls = RefCell::new(Vec::new());
            let prepared = stabilize_fold(17, Ok::<_, ()>, Ok, Ok, Ok).unwrap();
            let result = prepared.checkpoint(
                |wal| {
                    assert_eq!(wal, 17);
                    calls.borrow_mut().push("reset");
                    if reset_fails {
                        Err("reset failed")
                    } else {
                        Ok(CheckpointGuard(&calls))
                    }
                },
                |guard| {
                    assert!(std::ptr::eq(guard.0, &raw const calls));
                    calls.borrow_mut().push("publish");
                    Ok(())
                },
            );
            if reset_fails {
                assert_eq!(result, Err("reset failed"));
                assert_eq!(*calls.borrow(), ["reset"]);
            } else {
                result.unwrap();
                assert_eq!(*calls.borrow(), ["reset", "publish", "unlock"]);
            }
        }
    }

    #[test]
    fn live_fold_stops_at_each_failed_sync_before_releasing_the_wal() {
        for failure in [Some(0), Some(1), Some(2), Some(3), None] {
            let calls = RefCell::new(Vec::new());
            let sync = |phase: usize| {
                let calls = &calls;
                move |handle| {
                    calls.borrow_mut().push(phase);
                    assert_eq!(handle, (47, phase));
                    if failure == Some(phase) {
                        Err(phase)
                    } else {
                        Ok((47, phase + 1))
                    }
                }
            };
            let result = stabilize_fold((47, 0), sync(0), sync(1), sync(2), sync(3))
                .map(|stable| stable.finish(|handle| handle));
            assert_eq!(result, failure.map_or(Ok((47, 4)), Err));
            let count = failure.map_or(4, |phase| phase + 1);
            assert_eq!(calls.into_inner(), (0..count).collect::<Vec<_>>());
        }
    }
}
