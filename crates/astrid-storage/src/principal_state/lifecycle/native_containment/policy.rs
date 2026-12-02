//! Retire launch evidence only after successful quiescence checks.

use vstd::prelude::*;

verus! {

#[cfg(verus_keep_ghost)]
pub(super) enum RecordRead<E> {
    First(Result<Option<u8>, E>),
    Remainder(Result<[u8; 47], E>),
}

pub(super) open spec fn ended_with_read_error<E>(reads: Seq<RecordRead<E>>, error: E) -> bool {
    reads.len() > 0 && match reads.last() {
        RecordRead::First(Err(observed)) => observed == error,
        RecordRead::Remainder(Err(observed)) => observed == error,
        _ => false,
    }
}

pub(super) trait RecordReader<E> {
    spec fn observations(&self) -> Seq<RecordRead<E>>;
    spec fn remaining(&self) -> Seq<u8>;

    fn first(&mut self) -> (out: Result<Option<u8>, E>)
        ensures
            final(self).observations() == old(self).observations().push(RecordRead::First(out)),
            match out {
                Ok(None) => old(self).remaining().len() == 0 && final(self).remaining().len() == 0,
                Ok(Some(first)) => old(self).remaining().len() > 0
                    && first == old(self).remaining()[0]
                    && final(self).remaining() == old(self).remaining().skip(1),
                Err(_) => true,
            };

    fn remainder(&mut self) -> (out: Result<[u8; 47], E>)
        ensures
            final(self).observations() == old(self).observations().push(RecordRead::Remainder(out)),
            out matches Ok(tail) ==> old(self).remaining().len() >= 47
                && tail@ == old(self).remaining().take(47)
                && final(self).remaining() == old(self).remaining().skip(47);
}

/// EOF terminates a scan only at a record boundary.
fn read_record<E, R: RecordReader<E>>(source: &mut R) -> (out: Result<Option<[u8; 48]>, E>)
    ensures
        out == Ok(None) ==> old(source).remaining().len() == 0 && final(source).remaining().len() == 0,
        out matches Err(error) ==> ended_with_read_error(final(source).observations(), error),
        out matches Ok(Some(record)) ==> old(source).remaining().len() >= 48
            && record@ == old(source).remaining().take(48)
            && final(source).remaining() == old(source).remaining().skip(48),
        ({
            let start = old(source).observations();
            let end = final(source).observations();
            exists|first: Result<Option<u8>, E>| {
                let read_first = #[trigger] start.push(RecordRead::First(first));
                match first {
                    Err(error) => end == read_first && out == Err(error),
                    Ok(None) => end == read_first && out == Ok(None),
                    Ok(Some(head)) => exists|rest: Result<[u8; 47], E>|
                        end == #[trigger] read_first.push(RecordRead::Remainder(rest))
                        && match rest {
                            Err(error) => out == Err(error),
                            Ok(tail) => out matches Ok(Some(record))
                                && record@[0] == head && record@.subrange(1, 48) == tail@,
                        },
                }
            }
        }),
{
    let ghost before = source.remaining();
    let Some(head) = source.first()? else {
        return Ok(None);
    };
    let tail = source.remainder()?;
    let mut record = [0; 48];
    record[0] = head;
    record[1..].copy_from_slice(&tail);
    assert(record@.subrange(1, 48) =~= tail@);
    assert(record@ =~= before.take(48));
    assert(source.remaining() =~= before.skip(48));
    Ok(Some(record))
}

pub(super) trait RecordVisitor<E> {
    spec fn visits(&self) -> Seq<([u8; 48], Result<(), E>)>;

    fn visit(&mut self, record: [u8; 48]) -> (out: Result<(), E>)
        ensures final(self).visits() == old(self).visits().push((record, out));
}

pub(super) open spec fn visits_exact<E>(
    data: Seq<u8>,
    prior: Seq<([u8; 48], Result<(), E>)>,
    visits: Seq<([u8; 48], Result<(), E>)>,
) -> bool {
    &&& prior.len() <= visits.len()
    &&& prior == visits.take(prior.len() as int)
    &&& (visits.len() - prior.len()) * 48 <= data.len()
    &&& forall|i: int| prior.len() <= i < visits.len() ==>
        (#[trigger] visits[i]).0@ == data.subrange((i - prior.len()) * 48, (i - prior.len() + 1) * 48)
    &&& forall|i: int| prior.len() <= i < visits.len() - 1 ==> (#[trigger] visits[i]).1 == Ok(())
}

pub(super) open spec fn scan_matches<E>(
    data: Seq<u8>,
    prior: Seq<([u8; 48], Result<(), E>)>,
    after: Seq<([u8; 48], Result<(), E>)>,
    remaining: Seq<u8>,
    reads: Seq<RecordRead<E>>,
    result: Result<bool, E>,
) -> bool {
    visits_exact(data, prior, after)
    && match result {
        Ok(found) => (after.len() - prior.len()) * 48 == data.len()
            && remaining.len() == 0
            && found == (after.len() > prior.len())
            && (after.len() == prior.len() || after.last().1 == Ok(())),
        Err(error) => if after.len() == prior.len() || after.last().1 == Ok(()) {
            ended_with_read_error(reads, error)
        } else {
            after.last().1 == Err(error)
        },
    }
}

/// Stream the exact committed records. Normal completion requires a
/// boundary EOF after the successful visit of every record.
pub(super) fn scan_records<E, R: RecordReader<E>, V: RecordVisitor<E>>(
    reader: &mut R,
    visitor: &mut V,
) -> (out: Result<bool, E>)
    ensures scan_matches(old(reader).remaining(), old(visitor).visits(), final(visitor).visits(),
        final(reader).remaining(), final(reader).observations(), out),
{
    let ghost data = reader.remaining();
    let ghost prior = visitor.visits();
    let mut found = false;
    assert(prior.take(prior.len() as int) =~= prior);
    loop
        invariant
            data == old(reader).remaining(),
            prior == old(visitor).visits(),
            visits_exact(data, prior, visitor.visits()),
            found == (visitor.visits().len() > prior.len()),
            visitor.visits().len() == prior.len() || visitor.visits().last().1 == Ok(()),
            reader.remaining() == data.skip((visitor.visits().len() - prior.len()) * 48),
        decreases reader.remaining().len(),
    {
        let ghost before = visitor.visits();
        let ghost offset = (before.len() - prior.len()) * 48;
        let Some(record) = read_record(reader)? else {
            assert(offset == data.len());
            return Ok(found);
        };
        let result = visitor.visit(record);
        proof {
            let after = visitor.visits();
            assert(after.take(prior.len() as int) =~= prior);
            assert(record@ =~= data.subrange(offset, offset + 48));
            assert(reader.remaining() =~= data.skip(offset + 48));
            assert(offset + 48 <= data.len());
            assert forall|i: int| prior.len() <= i < after.len() implies
                (#[trigger] after[i]).0@ == data.subrange((i - prior.len()) * 48, (i - prior.len() + 1) * 48) by {
                if i < before.len() {
                    assert(after[i] == before[i]);
                }
            }
            assert forall|i: int| prior.len() <= i < after.len() - 1 implies
                (#[trigger] after[i]).1 == Ok(()) by {
                assert(after[i] == before[i]);
            }
            assert(visits_exact(data, prior, after));
        }
        result?;
        found = true;
    }
}

pub(super) enum RecoveryObservation<E> {
    Quiescent,
    Live(E),
    Uncertain(E),
}

impl<E> RecoveryObservation<E> {
    pub(super) fn classify<F: FnOnce() -> E>(
        observed: Result<bool, E>,
        live_error: F,
    ) -> (status: Self)
        requires observed == Ok(false) ==> live_error.requires(()),
        ensures match observed {
            Ok(true) => status is Quiescent,
            Ok(false) => status matches Self::Live(error) && live_error.ensures((), error),
            Err(error) => status == Self::Uncertain(error),
        },
    {
        match observed {
            Ok(true) => Self::Quiescent,
            Ok(false) => Self::Live(live_error()),
            Err(error) => Self::Uncertain(error),
        }
    }

    pub(super) open spec fn decision(&self) -> Result<(), E> {
        match self {
            Self::Quiescent => Ok(()),
            Self::Live(error) | Self::Uncertain(error) => Err(*error),
        }
    }

    fn admit(self) -> (out: Result<(), E>)
        ensures out == self.decision(),
    {
        match self {
            Self::Quiescent => Ok(()),
            Self::Live(error) | Self::Uncertain(error) => Err(error),
        }
    }
}

pub(super) trait RecoveryObserver<E> {
    spec fn observations(&self) -> Seq<([u8; 48], RecoveryObservation<E>)>;

    fn observe(&mut self, record: [u8; 48]) -> (out: RecoveryObservation<E>)
        ensures final(self).observations() == old(self).observations().push((record, out));
}

pub(super) struct RecoveryVisitor<O>(pub(super) O);

impl<E, O: RecoveryObserver<E>> RecordVisitor<E> for RecoveryVisitor<O> {
    open spec fn visits(&self) -> Seq<([u8; 48], Result<(), E>)> {
        self.0.observations().map_values(|entry: ([u8; 48], RecoveryObservation<E>)|
            (entry.0, entry.1.decision()))
    }

    fn visit(&mut self, record: [u8; 48]) -> (out: Result<(), E>) {
        let ghost before = self.visits();
        let status = self.0.observe(record);
        let result = status.admit();
        assert(self.visits() =~= before.push((record, result)));
        result
    }
}

pub(super) trait JournalReset<E> {
    spec fn resets(&self) -> Seq<Result<(), E>>;

    fn reset(&mut self) -> (out: Result<(), E>)
        ensures final(self).resets() == old(self).resets().push(out);
}

/// Clear committed evidence only after a complete nonempty quiescence scan.
pub(super) fn reconcile_records<E, R: RecordReader<E>, O: RecoveryObserver<E>, C: JournalReset<E>>(
    reader: &mut R,
    observer: &mut RecoveryVisitor<O>,
    committed: &mut C,
) -> (out: Result<(), E>)
    ensures exists|scanned: Result<bool, E>|
        #[trigger] scan_matches(old(reader).remaining(), old(observer).visits(), final(observer).visits(),
            final(reader).remaining(), final(reader).observations(), scanned)
        && match scanned {
            Err(error) => out == Err(error) && final(committed).resets() == old(committed).resets(),
            Ok(false) => out == Ok(()) && final(committed).resets() == old(committed).resets(),
            Ok(true) => final(committed).resets() == old(committed).resets().push(out),
        },
{
    if scan_records(reader, observer)? {
        committed.reset()
    } else {
        Ok(())
    }
}

pub(super) fn after_observation<E, F: FnOnce() -> Result<(), E>>(
    scanned: Result<bool, E>,
    clear: F,
) -> (out: Result<(), E>)
    requires scanned == Ok(true) ==> clear.requires(()),
    ensures match scanned {
        Err(error) => out == Err(error),
        Ok(false) => out == Ok(()),
        Ok(true) => clear.ensures((), out),
    },
{
    if scanned? {
        clear()
    } else {
        Ok(())
    }
}

pub(super) fn keep_after_retirement(prior: &[u8; 48], retired: &[u8; 48]) -> (keep: bool)
    ensures keep == (prior@ != retired@),
{
    let mut i = 0usize;
    while i < 48
        invariant
            i <= 48,
            forall|j: int| 0 <= j < i ==> #[trigger] prior@[j] == retired@[j],
        decreases 48 - i,
    {
        if prior[i] != retired[i] {
            return true;
        }
        i = i.saturating_add(1);
    }
    assert(prior@ =~= retired@);
    false
}

#[cfg(verus_keep_ghost)]
pub(super) enum Publication<E> {
    Flushed(Result<(), E>),
    FileSynced(Result<(), E>),
    Renamed(Seq<char>, Seq<char>, Result<(), E>),
    DirectorySynced(Result<(), E>),
}

pub(super) trait JournalPublication<E> {
    spec fn observations(&self) -> Seq<Publication<E>>;

    fn flush(&mut self) -> (out: Result<(), E>)
        ensures final(self).observations() == old(self).observations().push(Publication::Flushed(out));

    fn sync_file(&mut self) -> (out: Result<(), E>)
        ensures final(self).observations() == old(self).observations().push(Publication::FileSynced(out));

    fn rename(&mut self, staged: &str, live: &str) -> (out: Result<(), E>)
        ensures final(self).observations() == old(self).observations().push(Publication::Renamed(staged@, live@, out));

    fn sync_directory(&mut self) -> (out: Result<(), E>)
        ensures final(self).observations() == old(self).observations().push(Publication::DirectorySynced(out));
}

pub(super) fn publish_staging<E, P: JournalPublication<E>>(
    publication: &mut P,
    staged: &str,
    live: &str,
) -> (out: Result<(), E>)
    ensures ({
        let before = old(publication).observations();
        let flushed = before.push(Publication::Flushed(Ok(())));
        let synced = flushed.push(Publication::FileSynced(Ok(())));
        let renamed = synced.push(Publication::Renamed(staged@, live@, Ok(())));
        let after = final(publication).observations();
        match out {
            Ok(()) => after == renamed.push(Publication::DirectorySynced(out)),
            Err(_) => after == before.push(Publication::Flushed(out))
                || after == flushed.push(Publication::FileSynced(out))
                || after == synced.push(Publication::Renamed(staged@, live@, out))
                || after == renamed.push(Publication::DirectorySynced(out)),
        }
    }),
{
    publication.flush()?;
    publication.sync_file()?;
    publication.rename(staged, live)?;
    publication.sync_directory()
}

}
