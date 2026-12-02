//! Only a complete successful scan can clear prior launch evidence.

use vstd::prelude::*;

verus! {

pub(super) fn after_scan<E, F: FnOnce() -> Result<(), E>>(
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
