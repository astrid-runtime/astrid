//! The state protected by the native audit admission ticket mutex.
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::iter::IteratorSpec;

verus! {

#[derive(Clone)]
pub(super) enum AdmitState {
    Pending,
    Durable,
    Failed(String),
    Abandoned,
}

impl AdmitState {
    /// Only the first settlement may replace the pending state.
    pub(super) fn settle(&self, result: Result<(), String>) -> (next: Option<Self>)
        ensures next == if self is Pending {
            Some(match result { Ok(()) => Self::Durable, Err(error) => Self::Failed(error) })
        } else { None },
    {
        match self {
            Self::Pending => Some(match result {
                Ok(()) => Self::Durable,
                Err(error) => Self::Failed(error),
            }),
            _ => None,
        }
    }

    /// A timeout races the writer under the same mutex.
    pub(super) fn abandon(&self) -> (next: Option<Self>)
        ensures next == if self is Pending { Some(Self::Abandoned) } else { None },
    {
        match self {
            Self::Pending => Some(Self::Abandoned),
            _ => None,
        }
    }
}

pub(super) enum HttpCompletionAdmission<C,S> {
    Waited(C,S),
    Fallback(C),
}

/// Only an open lane with room may reserve an individually observed append.
pub(super) fn http_completion_admission<C,S>(
    closed:bool, queued:usize, capacity:usize, call:C, observer:S,
) -> (out:HttpCompletionAdmission<C,S>)
    ensures out == if closed || queued >= capacity {
        HttpCompletionAdmission::Fallback(call)
    } else {
        HttpCompletionAdmission::Waited(call,observer)
    },
{
    if closed || queued >= capacity {
        HttpCompletionAdmission::Fallback(call)
    } else {
        HttpCompletionAdmission::Waited(call,observer)
    }
}

pub(super) enum BatchOutcome<E> {
    Complete,
    WrongCount,
    Failed(E),
}

/// Require exactly one successful append result per submitted slot.
pub(super) fn batch_outcome<T, E>(results: Vec<Result<T, E>>, expected: usize)
    -> (outcome: BatchOutcome<E>)
    ensures
        (outcome is WrongCount) == (results@.len() != expected),
        (outcome is Complete) == (results@.len() == expected
            && forall|i: int| 0 <= i < results@.len() ==> (#[trigger] results@[i]).is_ok()),
{
    if results.len() != expected {
        return BatchOutcome::WrongCount;
    }
    let ghost original = results@;
    for result in iter: results
        invariant iter.seq() == original, original.len() == expected,
            forall|i: int| 0 <= i < iter.index() ==> (#[trigger] original[i]).is_ok(),
    {
        if let Err(error) = result {
            assert(original[iter.index()].is_err());
            return BatchOutcome::Failed(error);
        }
    }
    BatchOutcome::Complete
}

/// Preserve every submitted slot across the append outcome decision.
pub(super) fn audit_batch_settlement<S,T,E>(slots:Vec<S>, results:Vec<Result<T,E>>)
    -> (out:(Vec<S>,BatchOutcome<E>))
    ensures out.0@ == slots@,
        (out.1 is WrongCount) == (results@.len() != slots@.len()),
        (out.1 is Complete) == (results@.len() == slots@.len()
            && forall|i:int| 0 <= i < results@.len() ==> (#[trigger] results@[i]).is_ok()),
{
    let expected = slots.len();
    (slots,batch_outcome(results,expected))
}

/// Select the last authenticated receipt as the candidate cursor.
pub(super) fn recovery_page_cursor<R,C,Select:FnOnce(&R)->C>(
    page:&[R],select:Select,
) -> (out:Option<C>)
    requires page.len() > 0 ==> select.requires((&page@[page.len() - 1],)),
    ensures match out {
        None => page.len() == 0,
        Some(cursor) => page.len() > 0 && select.ensures((&page@[page.len() - 1],),cursor),
    },
{
    let index = page.len().checked_sub(1)?;
    Some(select(&page[index]))
}

/// Keep the page's last receipt and its prepared responses together until append.
pub(super) struct RecoveryBatch<R,C> {
    responses: Vec<R>,
    cursor: C,
}

/// The submitted response count stays with its cursor while append runs.
pub(super) struct RecoveryAppend<C> {
    count:usize,
    cursor:C,
}

impl<C> RecoveryAppend<C> {
    pub(super) closed spec fn count(&self) -> usize { self.count }
    pub(super) closed spec fn cursor(&self) -> C { self.cursor }

    pub(super) fn acknowledge<T,E,Wrong:FnOnce()->E>(
        self,results:Vec<Result<T,E>>,wrong:Wrong,
    ) -> (out:Result<Option<C>,E>)
        requires results.len() != self.count() ==> wrong.requires(()),
        ensures out.is_ok() == (results.len() == self.count()
            && forall|i:int| 0 <= i < results@.len() ==> (#[trigger] results@[i]).is_ok()),
            out matches Ok(next) ==> next == Some(self.cursor()),
            results.len() != self.count() ==> (out matches Err(error) && wrong.ensures((),error)),
    {
        reconcile_page(results,self.count,self.cursor,wrong)
    }
}

impl<R,C> RecoveryBatch<R,C> {
    pub(super) closed spec fn responses(&self) -> Seq<R> { self.responses@ }

    pub(super) closed spec fn cursor(&self) -> C { self.cursor }

    pub(super) fn start_append(self) -> (out:(Vec<R>,RecoveryAppend<C>))
        ensures out.0@ == self.responses(),
            out.1.count() == self.responses().len(),
            out.1.cursor() == self.cursor(),
    {
        let (responses,cursor) = self.into_parts();
        let count = responses.len();
        (responses,RecoveryAppend { count,cursor })
    }

    pub(super) fn into_parts(self) -> (out:(Vec<R>,C))
        ensures out.0@ == self.responses(), out.1 == self.cursor(),
    {
        (self.responses,self.cursor)
    }
}

pub(super) open spec fn recovery_prepare_failed<R,O,E,F: Fn(R)->Result<O,E>>(
    page:Seq<R>,prepare:F,error:E,
) -> bool {
    exists|i:int| 0 <= i < page.len() && #[trigger] prepare.ensures((page[i],),Err(error))
}

/// Issue the page read with the exact acknowledged cursor and batch bound.
pub(super) fn read_recovery_page<C,W,Read:FnOnce(Option<C>,usize)->W>(
    after:Option<C>,limit:usize,read:Read,
) -> (out:W)
    requires read.requires((after,limit)),
    ensures read.ensures((after,limit),out),
{
    read(after,limit)
}

/// Preserve an entire recovery page only when it fits the atomic append bound.
pub(super) fn bound_recovery_page<R,E,Oversize:FnOnce()->E>(
    page:Vec<R>,limit:usize,oversize:Oversize,
) -> (out:Result<Vec<R>,E>)
    requires page.len() > limit ==> oversize.requires(()),
    ensures match out {
        Ok(accepted) => accepted == page && page.len() <= limit,
        Err(error) => page.len() > limit && oversize.ensures((),error),
    },
{
    if page.len() > limit { Err(oversize()) } else { Ok(page) }
}

/// Prepare exactly one response per authenticated receipt in page order.
pub(super) fn prepare_recovery_batch<R,O,C,E,Select,Prepare>(
    page:Vec<R>,select:Select,prepare:Prepare,
) -> (out:Result<Option<RecoveryBatch<O,C>>,E>)
    where Select:FnOnce(&R)->C,Prepare:Fn(R)->Result<O,E>,
    requires
        page@.len() > 0 ==> select.requires((&page@[page@.len()-1],)),
        forall|i:int| 0 <= i < page@.len() ==> #[trigger] prepare.requires((page@[i],)),
    ensures
        out matches Ok(None) ==> page@.len() == 0,
        out matches Ok(Some(batch)) ==> page@.len() > 0 && batch.responses().len() == page@.len()
            && select.ensures((&page@[page@.len()-1],),batch.cursor())
            && (forall|i:int| 0 <= i < page@.len() ==> #[trigger] prepare.ensures((page@[i],),Ok(batch.responses()[i]))),
        out matches Err(error) ==> recovery_prepare_failed(page@,prepare,error),
{
    let Some(cursor) = recovery_page_cursor(page.as_slice(),select) else { return Ok(None); };
    let ghost original = page@;
    let mut responses = Vec::with_capacity(page.len());
    let mut receipts = page.into_iter();
    let ghost mut index = 0int;
    loop
        invariant 0 <= index <= original.len(), receipts.remaining() == original.skip(index),
            responses.len() == index, original == page@, original.len() > 0,
            select.ensures((&page@[page@.len()-1],),cursor),
            forall|i:int| 0 <= i < original.len() ==> #[trigger] prepare.requires((original[i],)),
            forall|i:int| 0 <= i < index ==> #[trigger] prepare.ensures((original[i],),Ok(responses@[i])),
        decreases original.len() - index,
    {
        let Some(receipt) = receipts.next() else {
            assert(index == original.len());
            return Ok(Some(RecoveryBatch { responses,cursor }));
        };
        assert(receipt == original[index]);
        match prepare(receipt) {
            Ok(response) => responses.push(response),
            Err(error) => {
                assert(prepare.ensures((page@[index],),Err(error)));
                assert(recovery_prepare_failed(page@,prepare,error));
                return Err(error);
            },
        }
        proof { index = index + 1; };
    }
}

/// Advance the HTTP recovery page only after every expected append succeeds.
pub(super) fn reconcile_page<T,E,C,Wrong:FnOnce()->E>(
    results:Vec<Result<T,E>>,expected:usize,cursor:C,wrong:Wrong,
) -> (out:Result<Option<C>,E>)
    requires results@.len() != expected ==> wrong.requires(()),
    ensures
        out.is_ok() == (results@.len() == expected
            && forall|i:int| 0 <= i < results@.len() ==> (#[trigger] results@[i]).is_ok()),
        out matches Ok(next) ==> next == Some(cursor),
        results@.len() != expected ==> (out matches Err(error) && wrong.ensures((),error)),
{
    match batch_outcome(results,expected) {
        BatchOutcome::Complete => Ok(Some(cursor)),
        BatchOutcome::WrongCount => Err(wrong()),
        BatchOutcome::Failed(error) => Err(error),
    }
}

/// Keep the link to the receipt together with the original request metadata.
pub(super) struct RecoveryRequest<Id,Run,Actor> {
    pub(super) id:Id,
    pub(super) run:Run,
    pub(super) sequence:u64,
    pub(super) actor:Option<Actor>,
}

impl<Id,Run,Actor> RecoveryRequest<Id,Run,Actor> {
    pub(super) fn linked_response(self) -> (out:RecoveryRequest<Option<Id>,Run,Actor>)
        ensures out.id == Some(self.id), out.run == self.run,
            out.sequence == self.sequence, out.actor == self.actor,
    {
        RecoveryRequest {
            id:Some(self.id),
            run:self.run,
            sequence:self.sequence,
            actor:self.actor,
        }
    }
}

/// Require the original principal and a format that preserves its recorded UID.
pub(super) fn admit_recovery_principal<P,U,E,FormatError,Missing>(
    principal:Option<P>,uid:Option<U>,format_preserves_uid:bool,
    format_error:FormatError,missing:Missing,
) -> (out:Result<(P,Option<U>),E>)
    where FormatError:FnOnce()->E,Missing:FnOnce()->E,
    requires !format_preserves_uid && uid.is_some() ==> format_error.requires(()),
        (format_preserves_uid || uid.is_none()) && principal.is_none() ==> missing.requires(()),
    ensures if !format_preserves_uid && uid.is_some() {
        out matches Err(error) && format_error.ensures((),error)
    } else { match principal {
        Some(value) => out == Ok((value,uid)),
        None => out matches Err(error) && missing.ensures((),error),
    } },
{
    if !format_preserves_uid && uid.is_some() { return Err(format_error()); }
    match principal {
        Some(value) => Ok((value,uid)),
        None => Err(missing()),
    }
}

/// Carry the selected log from native reconciliation to producer construction.
#[cfg(not(target_family = "wasm"))]
pub(crate) struct PreparedAudit<L>(L);

#[cfg(not(target_family = "wasm"))]
impl<L> PreparedAudit<L> {
    pub(crate) closed spec fn log(&self) -> L { self.0 }

    pub(crate) fn after_reconcile<E>(log:L,reconciled:Result<(),E>) -> (out:Result<Self,E>)
        ensures match reconciled {
            Err(error) => out == Err(error),
            Ok(()) => out matches Ok(ready) && ready.log() == log,
        },
    {
        reconciled?;
        Ok(Self(log))
    }

    /// An empty authenticated page ends recovery for this producer log.
    pub(super) fn after_exhaustion<E>(
        log:L,remaining:usize,pending:E,
    ) -> (out:Result<Self,E>)
        ensures if remaining == 0 {
            out matches Ok(ready) && ready.log() == log
        } else { out == Err(pending) },
    {
        if remaining == 0 { Ok(Self(log)) } else { Err(pending) }
    }

    pub(crate) fn into_log(self) -> (log:L)
        ensures log == self.log(),
    { self.0 }
}

/// Release observer custody without consuming the queued record.
pub(super) fn take_completion_observer<T>(observer:&mut Option<T>) -> (taken:Option<T>)
    ensures taken == *old(observer), final(observer).is_none(),
{
    observer.take()
}

/// Only a durable append can acknowledge a completion. A retry can keep the
/// record while releasing its original waiter.
pub(super) fn completion_ack<T, Notify: FnOnce(T)>(
    observer: Option<T>, durable: bool, notify: Notify,
) -> (selected: bool)
    requires
        forall|waiter: T| durable && observer == Some(waiter) ==> notify.requires((waiter,)),
    ensures
        selected == (durable && observer.is_some()),
        forall|waiter: T| selected && observer == Some(waiter) ==> notify.ensures((waiter,), ()),
{
    if !durable { return false; }
    let Some(waiter) = observer else { return false; };
    notify(waiter);
    true
}

}
