//! Select the first arena and journal pair that validates together.
use vstd::prelude::*;

verus! {
/// The native rename sequence following publication of a durable intent.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PromotionStep {
    BackupArena,
    PromoteArena,
    BackupJournal,
    PromoteJournal,
}

pub(super) fn promotion_step(index:usize) -> (step:Option<PromotionStep>)
    ensures
        index==0 ==> step==Some(PromotionStep::BackupArena),
        index==1 ==> step==Some(PromotionStep::PromoteArena),
        index==2 ==> step==Some(PromotionStep::BackupJournal),
        index==3 ==> step==Some(PromotionStep::PromoteJournal),
        index>=4 ==> step.is_none(),
        step matches Some(action) ==>
            move_replacement(action,replacement_locations(index as nat),false)
                == replacement_locations(index as nat)
            && move_replacement(action,replacement_locations(index as nat),true)
                == replacement_locations((index as int+1) as nat),
{
    match index {
        0=>Some(PromotionStep::BackupArena),
        1=>Some(PromotionStep::PromoteArena),
        2=>Some(PromotionStep::BackupJournal),
        3=>Some(PromotionStep::PromoteJournal),
        _=>None,
    }
}

pub(crate) open spec fn replacement_locations(cut:nat) -> (bool,bool) {
    // True is the active name. False is the compacting name.
    (cut>=2,cut>=4)
}

/// Apply the namespace effect of one step to the replacement filenames.
pub(crate) open spec fn move_replacement(
    step:PromotionStep, locations:(bool,bool), applied:bool,
) -> (bool,bool) {
    match step {
        PromotionStep::PromoteArena if applied => (true,locations.1),
        PromotionStep::PromoteJournal if applied => (locations.0,true),
        _ => locations,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum InstallAction<N> {
    Remove(N),
    Rename(N,N),
}

pub(super) fn install_move<N:Copy>(
    candidate:N,active:N,equal:impl Fn(N,N)->bool,
) -> (action:Option<InstallAction<N>>)
    requires equal.requires((candidate,active)),
        equal.ensures((candidate,active),true) ==> candidate==active,
        equal.ensures((candidate,active),false) ==> candidate!=active,
    ensures
        candidate==active ==> action.is_none(),
        candidate!=active ==> action==Some(InstallAction::Rename(candidate,active)),
{
    if equal(candidate,active) {
        None
    } else {
        Some(InstallAction::Rename(candidate,active))
    }
}

/// Clear the old active name without moving or deleting the selected
/// file. A selected previous file is left in place until installation.
pub(super) fn clear_active<N:Copy>(
    active:N,previous:N,active_exists:bool,previous_exists:bool,
) -> (action:Option<InstallAction<N>>)
    ensures
        !active_exists ==> action.is_none(),
        active_exists && previous_exists ==> action==Some(InstallAction::Remove(active)),
        active_exists && !previous_exists ==> action==Some(InstallAction::Rename(active,previous)),
        action matches Some(InstallAction::Remove(name)) ==> name==active,
        action matches Some(InstallAction::Rename(source,target)) ==>
            source==active && target==previous && !previous_exists,
{
    if !active_exists {
        None
    } else if previous_exists {
        Some(InstallAction::Remove(active))
    } else {
        Some(InstallAction::Rename(active,previous))
    }
}

/// A pre-installation cut cannot affect the selected binding. The final
/// atomic move leaves that same file at its original name or at active.
pub(crate) proof fn recover_installation_cut<N>(
    selected:N,active:N,previous:N,action:Option<InstallAction<N>>,
    installation:bool,applied:bool,
) -> (survivor:N)
    requires selected!=active, active!=previous,
        installation ==> action==Some(InstallAction::Rename(selected,active)),
        !installation ==> action.is_none() || action==Some(InstallAction::Remove(active))
            || (selected!=previous && action==Some(InstallAction::Rename(active,previous))),
    ensures
        survivor==if installation && applied {active} else {selected},
        !installation ==> match action {
            None=>true,
            Some(InstallAction::Remove(name))=>name!=survivor,
            Some(InstallAction::Rename(source,target))=>source!=survivor && target!=survivor,
        },
{
    if installation && applied { active } else { selected }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CleanupBarrier {
    BeforeIntentRemoval,
    AfterIntentRemoval,
}

/// Retire the intent only after cleanup and its directory barrier succeed.
pub(super) fn finish_publication<D,N:Copy,E>(
    directory:&D,names:&[N],intent:N,
    remove:impl Fn(&D,N)->Result<(),E>,
    sync:impl Fn(&D,CleanupBarrier)->Result<(),E>,
    before_retire:impl Fn()->Result<(),E>,
) -> (out:Result<(),E>)
    requires
        !names@.contains(intent),
        forall|n:N| names@.contains(n) ==> #[trigger] remove.requires((directory,n)),
        sync.requires((directory,CleanupBarrier::BeforeIntentRemoval)),
        (forall|i:int| 0<=i<names.len() ==> #[trigger] remove.ensures((directory,names@[i]),Ok(())))
            && sync.ensures((directory,CleanupBarrier::BeforeIntentRemoval),Ok(()))
            ==> before_retire.requires(()),
        before_retire.ensures((),Ok(()))
            && sync.ensures((directory,CleanupBarrier::BeforeIntentRemoval),Ok(()))
            ==> remove.requires((directory,intent)),
        remove.ensures((directory,intent),Ok(()))
            ==> sync.requires((directory,CleanupBarrier::AfterIntentRemoval)),
    ensures out.is_ok() ==>
        (forall|i:int| 0<=i<names.len() ==> #[trigger] remove.ensures((directory,names@[i]),Ok(())))
        && sync.ensures((directory,CleanupBarrier::BeforeIntentRemoval),Ok(()))
        && sync.ensures((directory,CleanupBarrier::AfterIntentRemoval),Ok(()))
        && before_retire.ensures((),Ok(()))
        && remove.ensures((directory,intent),Ok(())),
{
    let mut index=0usize;
    while index<names.len()
        invariant index<=names.len(),
            !names@.contains(intent),
            forall|n:N| names@.contains(n) ==> #[trigger] remove.requires((directory,n)),
            forall|i:int| 0<=i<index ==> #[trigger] remove.ensures((directory,names@[i]),Ok(())),
        decreases names.len()-index,
    {
        let name=names[index];
        assert(names@.contains(name));
        remove(directory,name)?;
        index=index.saturating_add(1);
    }
    sync(directory,CleanupBarrier::BeforeIntentRemoval)?;
    before_retire()?;
    remove(directory,intent)?;
    sync(directory,CleanupBarrier::AfterIntentRemoval)?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RecoveryMember<N> {
    Arena(N),
    Journal(N),
}

/// Install both members of the pair selected by recovery, then confirm
/// the active placement before running the final metadata work.
pub(super) fn complete_recovery<N:Copy,E>(
    pair:(N,N),
    install:impl Fn(RecoveryMember<N>)->Result<(),E>,
    confirm:impl Fn()->Result<(),E>,
    finish:impl Fn()->Result<(),E>,
) -> (out:Result<(),E>)
    requires
        install.requires((RecoveryMember::Arena(pair.0),)),
        install.ensures((RecoveryMember::Arena(pair.0),),Ok(()))
            ==> install.requires((RecoveryMember::Journal(pair.1),)),
        install.ensures((RecoveryMember::Arena(pair.0),),Ok(()))
            && install.ensures((RecoveryMember::Journal(pair.1),),Ok(()))
            ==> confirm.requires(()),
        confirm.ensures((),Ok(())) ==> finish.requires(()),
    ensures out.is_ok() ==>
        install.ensures((RecoveryMember::Arena(pair.0),),Ok(()))
        && install.ensures((RecoveryMember::Journal(pair.1),),Ok(()))
        && confirm.ensures((),Ok(()))
        && finish.ensures((),Ok(())),
{
    install(RecoveryMember::Arena(pair.0))?;
    install(RecoveryMember::Journal(pair.1))?;
    confirm()?;
    finish()?;
    Ok(())
}

/// Select startup recovery from the observed durable intent name.
pub(super) fn recover_by_intent<E>(
    inspect:impl Fn()->Result<bool,E>,
    recover:impl Fn()->Result<(),E>,
    clean:impl Fn()->Result<(),E>,
) -> (out:Result<(),E>)
    requires inspect.requires(()),
        inspect.ensures((),Ok(true)) ==> recover.requires(()),
        inspect.ensures((),Ok(false)) ==> clean.requires(()),
    ensures out.is_ok() ==>
        (inspect.ensures((),Ok(true)) && recover.ensures((),Ok(())))
        || (inspect.ensures((),Ok(false)) && clean.ensures((),Ok(()))),
{
    if inspect()? {
        recover()?;
    } else {
        clean()?;
    }
    Ok(())
}

/// When no intent is present, discard stale names or restore the
/// previous binding if the active name is missing.
pub(super) fn clean_remnants<N:Copy,E>(
    active:N,compacting:N,previous:N,
    inspect:impl Fn(N)->Result<bool,E>,
    apply:impl Fn(InstallAction<N>)->Result<(),E>,
) -> (out:Result<(),E>)
    requires
        active!=compacting,active!=previous,compacting!=previous,
        inspect.requires((active,)),
        inspect.ensures((active,),Ok(false)) ==> inspect.requires((previous,)),
        inspect.ensures((active,),Ok(false)) && inspect.ensures((previous,),Ok(true))
            ==> apply.requires((InstallAction::Rename(previous,active),)),
        inspect.ensures((active,),Ok(true)) || inspect.ensures((previous,),Ok(false))
            ==> apply.requires((InstallAction::Remove(previous),)),
        apply.requires((InstallAction::Remove(compacting),)),
    ensures out.is_ok() ==>
        apply.ensures((InstallAction::Remove(compacting),),Ok(()))
        && (!inspect.ensures((active,),Ok(false))
            ==> apply.ensures((InstallAction::Remove(previous),),Ok(())))
        && (!inspect.ensures((active,),Ok(true)) && !inspect.ensures((previous,),Ok(false))
            ==> apply.ensures((InstallAction::Rename(previous,active),),Ok(()))),
{
    let remnant=if !inspect(active)? && inspect(previous)? {
        InstallAction::Rename(previous,active)
    } else {
        InstallAction::Remove(previous)
    };
    apply(remnant)?;
    apply(InstallAction::Remove(compacting))?;
    Ok(())
}

/// Each interrupted retry can complete neither, one, or both moves.
pub(crate) open spec fn retry_locations(initial:(bool,bool),retries:Seq<(bool,bool)>) -> (bool,bool)
    decreases retries.len(),
{
    if retries.len()==0 {
        initial
    } else {
        let prior=retry_locations(initial,retries.drop_last());
        (prior.0 || retries.last().0,prior.1 || retries.last().1)
    }
}

/// Translate the surviving bindings into the same probe order used at startup.
pub(crate) proof fn recovery_witness<N>(
    arena_names:Seq<N>,journal_names:Seq<N>,cut:nat,retries:Seq<(bool,bool)>,
) -> (witness:(int,int))
    requires arena_names.len()==3, journal_names.len()==3, cut<=4,
    ensures
        0<=witness.0<arena_names.len(), 0<=witness.1<journal_names.len(),
        arena_names[witness.0]==arena_names[if retry_locations(replacement_locations(cut),retries).0 {1int} else {0int}],
        journal_names[witness.1]==journal_names[if retry_locations(replacement_locations(cut),retries).1 {1int} else {0int}],
{
    let surviving=retry_locations(replacement_locations(cut),retries);
    (if surviving.0 {1int} else {0int},if surviving.1 {1int} else {0int})
}

pub(super) type JournalDigest<F,H,E> = Result<(F,H,Ghost<(u64,F,F,F)>),E>;

/// Hash a journal from byte zero and restore the original cursor.
pub(super) fn digest_journal<F,E,H>(
    file:F,
    position:impl Fn(F)->Result<(F,u64),E>,
    seek:impl Fn(F,u64)->Result<F,E>,
    hash:impl Fn(F)->Result<(F,H),E>,
) -> (out:JournalDigest<F,H,E>)
    requires
        position.requires((file,)),
        forall|f:F,p:u64| #[trigger] position.ensures((file,),Ok((f,p))) ==> seek.requires((f,0u64)),
        forall|f:F,z:F| #[trigger] seek.ensures((f,0u64),Ok(z)) ==> hash.requires((z,)),
        forall|z:F,h:F,d:H,p:u64,f:F| #![trigger hash.ensures((z,),Ok((h,d))), position.ensures((file,),Ok((f,p)))]
            hash.ensures((z,),Ok((h,d))) && position.ensures((file,),Ok((f,p)))
            ==> seek.requires((h,p)),
    ensures out matches Ok((restored,digest,trace)) ==>
        position.ensures((file,),Ok((trace@.1,trace@.0)))
        && seek.ensures((trace@.1,0u64),Ok(trace@.2))
        && hash.ensures((trace@.2,),Ok((trace@.3,digest)))
        && seek.ensures((trace@.3,trace@.0),Ok(restored)),
{
    let ghost original=file;
    let (file,saved)=position(file)?;
    let ghost captured=file;
    let file=seek(file,0)?;
    let ghost start=file;
    let (file,digest)=hash(file)?;
    let ghost end=file;
    let restored=seek(file,saved)?;
    proof {
        assert(position.ensures((original,),Ok((captured,saved))));
        assert(seek.ensures((captured,0u64),Ok(start)));
        assert(hash.ensures((start,),Ok((end,digest))));
        assert(seek.ensures((end,saved),Ok(restored)));
    }
    Ok((restored,digest,Ghost((saved,captured,start,end))))
}

pub(super) type ObservedPlacement<A,J,I,R,P,E> = Result<(P,Ghost<(A,I,A,J,R)>),E>;

/// Build a placement only after the journal has been recovered against
/// the index from the selected arena. Both returned handles are retained.
pub(super) fn observe_placement<A,J,I,R,P,E>(
    arena:A,journal:J,
    index:impl Fn(A)->Result<(A,I),E>,
    roots:impl Fn(A,J,&I)->Result<(A,J,R),E>,
    measure:impl Fn(A,J,I,R)->Result<P,E>,
) -> (out:ObservedPlacement<A,J,I,R,P,E>)
    requires index.requires((arena,)),
        forall|a:A,i:I| #[trigger] index.ensures((arena,),Ok((a,i)))
            ==> roots.requires((a,journal,&i)),
        forall|a:A,i:I,ra:A,rj:J,r:R|
            #[trigger] roots.ensures((a,journal,&i),Ok((ra,rj,r)))
            ==> measure.requires((ra,rj,i,r)),
    ensures out matches Ok((placement,trace)) ==>
        index.ensures((arena,),Ok((trace@.0,trace@.1)))
        && roots.ensures((trace@.0,journal,&trace@.1),Ok((trace@.2,trace@.3,trace@.4)))
        && measure.ensures((trace@.2,trace@.3,trace@.1,trace@.4),Ok(placement)),
{
    let (arena,indexed)=index(arena)?;
    let ghost indexed_arena=arena;
    let ghost measured_index=indexed;
    let ghost original_journal=journal;
    let (arena,journal,recovered)=roots(arena,journal,&indexed)?;
    let ghost recovered_arena=arena;
    let ghost recovered_journal=journal;
    let ghost measured_roots=recovered;
    proof {
        assert(roots.ensures((indexed_arena,original_journal,&indexed),Ok((recovered_arena,recovered_journal,measured_roots))));
    }
    let placement=measure(arena,journal,indexed,recovered)?;
    Ok((placement,Ghost((indexed_arena,measured_index,recovered_arena,recovered_journal,measured_roots))))
}

/// Enumerate the surviving names in recovery's probe order.
pub(super) fn collect_candidates<N:Copy,E,Probe:Fn(N)->Result<bool,E>>(
    names:&[N],probe:Probe,
) -> (out:Result<Vec<N>,E>)
    requires forall|n:N| names@.contains(n) ==> #[trigger] probe.requires((n,)),
    ensures out matches Ok(found) ==>
        (forall|i:int| 0<=i<names.len() && !#[trigger] probe.ensures((names@[i],),Ok(false))
            ==> found@.contains(names@[i]))
        && (forall|i:int| 0<=i<found.len() ==>
            names@.contains(#[trigger] found@[i]) && probe.ensures((found@[i],),Ok(true))),
{
    let mut found=Vec::new();
    let mut i=0usize;
    while i<names.len()
        invariant i<=names.len(),
            forall|n:N| names@.contains(n) ==> #[trigger] probe.requires((n,)),
            forall|j:int| 0<=j<i && !#[trigger] probe.ensures((names@[j],),Ok(false))
                ==> found@.contains(names@[j]),
            forall|j:int| 0<=j<found.len() ==>
                names@.contains(#[trigger] found@[j]) && probe.ensures((found@[j],),Ok(true)),
        decreases names.len()-i,
    {
        let name=names[i];
        assert(names@.contains(name));
        let ghost prior=found@;
        let present=probe(name)?;
        if present {
            found.push(name);
        }
        proof {
            assert forall|j:int| 0<=j<=i && !#[trigger] probe.ensures((names@[j],),Ok(false))
                implies found@.contains(names@[j]) by {
                if j==i {
                    assert(names@[j]==name);
                    if present {
                        assert(found@[prior.len() as int]==name);
                    } else {
                        assert(probe.ensures((name,),Ok(false)));
                    }
                } else {
                    assert(prior.contains(names@[j]));
                    let k=choose|k:int| 0<=k<prior.len() && prior[k]==names@[j];
                    assert(found@[k]==names@[j]);
                }
            }
        }
        i=i.saturating_add(1);
    }
    Ok(found)
}

pub(super) fn find_pair<A:Copy,J:Copy,Check:Fn(A,J)->bool>(
    arenas:&[A],journals:&[J],check:Check,
) -> (out:Option<(A,J)>)
    requires forall|a:A,j:J|
        arenas@.contains(a) && journals@.contains(j) ==> #[trigger] check.requires((a,j)),
    ensures
        out matches Some((arena,journal)) ==>
            arenas@.contains(arena) && journals@.contains(journal) && check.ensures((arena,journal),true),
        out.is_none() ==> forall|a:int,j:int| 0<=a<arenas.len() && 0<=j<journals.len()
            ==> #[trigger] check.ensures((arenas@[a],journals@[j]),false),
{
    let mut i=0usize;
    while i<arenas.len()
        invariant i<=arenas.len(),
            forall|a:A,j:J| arenas@.contains(a) && journals@.contains(j) ==> #[trigger] check.requires((a,j)),
            forall|a:int,j:int| 0<=a<i && 0<=j<journals.len()
                ==> #[trigger] check.ensures((arenas@[a],journals@[j]),false),
        decreases arenas.len()-i,
    {
        let arena=arenas[i];
        assert(arenas@.contains(arena));
        let mut j=0usize;
        while j<journals.len()
            invariant i<arenas.len(),arena==arenas@[i as int],arenas@.contains(arena),j<=journals.len(),
                forall|a:A,k:J| arenas@.contains(a) && journals@.contains(k) ==> #[trigger] check.requires((a,k)),
                forall|a:int,k:int| 0<=a<i && 0<=k<journals.len()
                    ==> #[trigger] check.ensures((arenas@[a],journals@[k]),false),
                forall|k:int| 0<=k<j ==> #[trigger] check.ensures((arena,journals@[k]),false),
            decreases journals.len()-j,
        {
            let journal=journals[j];
            assert(journals@.contains(journal));
            if check(arena,journal) {
                return Some((arena,journal));
            }
            j=j.saturating_add(1);
        }
        assert forall|a:int,k:int| 0<=a<=i && 0<=k<journals.len()
            implies #[trigger] check.ensures((arenas@[a],journals@[k]),false) by {
            if a==i {
                assert(check.ensures((arena,journals@[k]),false));
            }
        }
        i=i.saturating_add(1);
    }
    None
}
}
