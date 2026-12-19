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

    open spec fn valid(&self) -> bool { true }

    open spec fn record_binding(&self) -> Option<([u8; 48], int)> { None }

    fn visit(&mut self, record: [u8; 48]) -> (out: Result<(), E>)
        requires old(self).valid(),
        ensures
            final(self).visits() == old(self).visits().push((record, out)),
            final(self).valid(),
            final(self).record_binding() == old(self).record_binding();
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
    requires old(visitor).valid(),
    ensures
        scan_matches(old(reader).remaining(), old(visitor).visits(), final(visitor).visits(),
            final(reader).remaining(), final(reader).observations(), out),
        final(visitor).valid(),
        final(visitor).record_binding() == old(visitor).record_binding(),
{
    let ghost data = reader.remaining();
    let ghost prior = visitor.visits();
    let mut found = false;
    assert(prior.take(prior.len() as int) =~= prior);
    loop
        invariant
            data == old(reader).remaining(),
            prior == old(visitor).visits(),
            visitor.valid(),
            visitor.record_binding() == old(visitor).record_binding(),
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

pub(super) trait RecordWriter<E> {
    spec fn writes(&self) -> Seq<([u8; 48], Result<(), E>)>;

    fn write(&mut self, record: [u8; 48]) -> (out: Result<(), E>)
        ensures final(self).writes() == old(self).writes().push((record, out));
}

pub(super) struct AppendRecords<W> {
    pub(super) writer: W,
    pub(super) requested: [u8; 48],
    pub(super) found: bool,
    #[cfg(verus_keep_ghost)]
    pub(super) initial: Ghost<int>,
}

pub(super) open spec fn contains_record<E>(
    writes: Seq<([u8; 48], Result<(), E>)>,
    start: int,
    record: [u8; 48],
) -> bool {
    exists|i: int| start <= i < writes.len() && (#[trigger] writes[i]).0 == record
}

proof fn contains_after_write<E>(
    writes: Seq<([u8; 48], Result<(), E>)>,
    start: int,
    wanted: [u8; 48],
    entry: ([u8; 48], Result<(), E>),
)
    requires 0 <= start <= writes.len(),
    ensures contains_record(writes.push(entry), start, wanted)
        == (contains_record(writes, start, wanted) || entry.0 == wanted),
{
    let after = writes.push(entry);
    if contains_record(writes, start, wanted) {
        let i = choose|i: int| start <= i < writes.len() && (#[trigger] writes[i]).0 == wanted;
        assert(after[i] == writes[i]);
        assert(contains_record(after, start, wanted));
    } else if entry.0 == wanted {
        assert(after[writes.len() as int] == entry);
        assert(contains_record(after, start, wanted));
    } else {
        assert forall|i: int| start <= i < after.len() implies (#[trigger] after[i]).0 != wanted by {
            if i < writes.len() {
                assert(after[i] == writes[i]);
            }
        }
    }
}

impl<W> AppendRecords<W> {
    pub(super) fn new<E>(writer: W, requested: [u8; 48]) -> (out: Self)
        where W: RecordWriter<E>
        ensures out.valid(), out.visits() == writer.writes(), out.initial@ == writer.writes().len(),
            out.requested == requested,
    {
        Self {
            #[cfg(verus_keep_ghost)]
            initial: Ghost(writer.writes().len() as int),
            writer,
            requested,
            found: false,
        }
    }
}

impl<E, W: RecordWriter<E>> RecordVisitor<E> for AppendRecords<W> {
    open spec fn visits(&self) -> Seq<([u8; 48], Result<(), E>)> {
        self.writer.writes()
    }

    open spec fn valid(&self) -> bool {
        0 <= self.initial@ <= self.visits().len()
        && self.found == contains_record(self.visits(), self.initial@, self.requested)
    }

    open spec fn record_binding(&self) -> Option<([u8; 48], int)> {
        Some((self.requested, self.initial@))
    }

    fn visit(&mut self, record: [u8; 48]) -> (out: Result<(), E>) {
        let ghost before = self.visits();
        let different = keep_after_retirement(&record, &self.requested);
        if !different {
            assert(record =~= self.requested);
            self.found = true;
        }
        assert(different == (record != self.requested));
        let result = self.writer.write(record);
        proof { contains_after_write(before, self.initial@, self.requested, (record, result)); }
        result
    }
}

/// Stage all committed records in order and append the exact request if absent.
pub(super) fn append_record<E, R: RecordReader<E>, W: RecordWriter<E>>(
    reader: &mut R,
    staging: &mut AppendRecords<W>,
) -> (out: Result<(), E>)
    requires old(staging).valid(), old(staging).visits().len() == old(staging).initial@,
    ensures exists|scanned: Result<bool, E>, copied: Seq<([u8; 48], Result<(), E>)>|
        #[trigger] scan_matches(old(reader).remaining(), old(staging).visits(), copied,
            final(reader).remaining(), final(reader).observations(), scanned)
        && match scanned {
            Err(error) => out == Err(error) && final(staging).visits() == copied,
            Ok(_) if contains_record(copied, old(staging).visits().len() as int, old(staging).requested)
                => out == Ok(()) && final(staging).visits() == copied,
            Ok(_) => final(staging).visits() == copied.push((old(staging).requested, out)),
        },
{
    scan_records(reader, staging)?;
    if staging.found {
        return Ok(());
    }
    let wanted = staging.requested;
    staging.writer.write(wanted)
}

pub(super) struct RetirementSelection {
    pub(super) requested: [u8; 48],
    pub(super) found: bool,
    #[cfg(verus_keep_ghost)]
    pub(super) observed: Ghost<Seq<[u8; 48]>>,
}

impl<E> RecordVisitor<E> for RetirementSelection {
    open spec fn visits(&self) -> Seq<([u8; 48], Result<(), E>)> {
        self.observed@.map_values(|record: [u8; 48]| (record, Ok(())))
    }

    open spec fn valid(&self) -> bool {
        self.found == contains_record::<E>(self.visits(), 0, self.requested)
    }

    open spec fn record_binding(&self) -> Option<([u8; 48], int)> {
        Some((self.requested, 0))
    }

    fn visit(&mut self, record: [u8; 48]) -> (out: Result<(), E>) {
        let ghost before: Seq<([u8; 48], Result<(), E>)> = self.visits();
        let different = keep_after_retirement(&record, &self.requested);
        if !different {
            assert(record =~= self.requested);
            self.found = true;
        }
        assert(different == (record != self.requested));
        proof {
            self.observed = Ghost(self.observed@.push(record));
            assert(self.visits() =~= before.push((record, Ok(()))));
            contains_after_write(before, 0, self.requested, (record, Ok(())));
        }
        Ok(())
    }
}

/// Select the exact requested scope only after scanning the complete journal.
pub(super) fn select_retirement<E, R: RecordReader<E>>(
    reader: &mut R,
    requested: [u8; 48],
) -> (out: Result<Option<[u8; 48]>, E>)
    ensures exists|scanned: Result<bool, E>, visited: Seq<([u8; 48], Result<(), E>)>|
        #[trigger] scan_matches(old(reader).remaining(), Seq::empty(), visited, final(reader).remaining(),
            final(reader).observations(), scanned)
        && match scanned {
            Err(error) => out == Err(error),
            Ok(_) if contains_record(visited, 0, requested) => out == Ok(Some(requested)),
            Ok(_) => out == Ok(None),
        },
{
    let ghost data = reader.remaining();
    let mut selected = RetirementSelection {
        requested,
        found: false,
        #[cfg(verus_keep_ghost)]
        observed: Ghost(Seq::empty()),
    };
    let ghost initial: Seq<([u8; 48], Result<(), E>)> = selected.visits();
    assert(initial =~= Seq::empty());
    let scanned = scan_records(reader, &mut selected);
    let ghost visited: Seq<([u8; 48], Result<(), E>)> = selected.visits();
    assert(scan_matches(data, Seq::empty(), visited, reader.remaining(), reader.observations(), scanned));
    assert(selected.requested == requested);
    scanned?;
    if selected.found {
        Ok(Some(requested))
    } else {
        Ok(None)
    }
}

pub(super) trait RetirementWriter<E>: RecordWriter<E> {
    spec fn examined(&self) -> Seq<([u8; 48], Result<(), E>)>;

    fn retain(&mut self, record: [u8; 48]) -> (out: Result<(), E>)
        ensures
            final(self).examined() == old(self).examined().push((record, out)),
            final(self).writes() == old(self).writes().push((record, out));

    fn omit(&mut self, record: [u8; 48])
        ensures final(self).examined() == old(self).examined().push((record, Ok(()))),
            final(self).writes() == old(self).writes();
}

pub(super) open spec fn excluding_record<E>(
    records: Seq<([u8; 48], Result<(), E>)>,
    retired: [u8; 48],
) -> Seq<([u8; 48], Result<(), E>)> {
    records.filter(|entry: ([u8; 48], Result<(), E>)| entry.0 != retired)
}

proof fn excluding_after_visit<E>(
    records: Seq<([u8; 48], Result<(), E>)>,
    retired: [u8; 48],
    entry: ([u8; 48], Result<(), E>),
)
    ensures excluding_record(records.push(entry), retired) == if entry.0 == retired {
        excluding_record(records, retired)
    } else {
        excluding_record(records, retired).push(entry)
    },
{
    reveal(Seq::filter);
    assert(records.push(entry).drop_last() =~= records);
    assert(records.push(entry).last() == entry);
}

pub(super) struct RetireRecords<W> {
    pub(super) writer: W,
    pub(super) retired: [u8; 48],
}

impl<W> RetireRecords<W> {
    pub(super) fn new<E>(writer: W, retired: [u8; 48]) -> (out: Self)
        where W: RetirementWriter<E>
        requires writer.examined().len() == 0, writer.writes().len() == 0,
        ensures out.valid(), out.retired == retired, out.writer == writer,
    {
        proof {
            reveal(Seq::filter);
            assert(excluding_record(writer.examined(), retired).len() == 0);
            assert(excluding_record(writer.examined(), retired) =~= writer.writes());
        }
        Self { writer, retired }
    }
}

impl<E, W: RetirementWriter<E>> RecordVisitor<E> for RetireRecords<W> {
    open spec fn visits(&self) -> Seq<([u8; 48], Result<(), E>)> {
        self.writer.examined()
    }

    open spec fn valid(&self) -> bool {
        self.writer.writes() == excluding_record(self.visits(), self.retired)
    }

    open spec fn record_binding(&self) -> Option<([u8; 48], int)> {
        Some((self.retired, 0))
    }

    fn visit(&mut self, record: [u8; 48]) -> (out: Result<(), E>) {
        let ghost before = self.visits();
        let out = if keep_after_retirement(&record, &self.retired) {
            assert(record != self.retired);
            self.writer.retain(record)
        } else {
            assert(record =~= self.retired);
            self.writer.omit(record);
            Ok(())
        };
        proof { excluding_after_visit(before, self.retired, (record, out)); }
        out
    }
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

pub(super) open spec fn publication_acknowledged<E>(
    prior: Seq<Publication<E>>,
    staged: Seq<char>,
    live: Seq<char>,
    after: Seq<Publication<E>>,
) -> bool {
    after == prior
        .push(Publication::Flushed(Ok(())))
        .push(Publication::FileSynced(Ok(())))
        .push(Publication::Renamed(staged, live, Ok(())))
        .push(Publication::DirectorySynced(Ok(())))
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
