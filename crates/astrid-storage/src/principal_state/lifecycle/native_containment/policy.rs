//! Retire launch evidence only after successful quiescence checks.

use vstd::prelude::*;

verus! {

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
