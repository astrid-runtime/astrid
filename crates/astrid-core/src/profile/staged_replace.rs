//! Order the Unix staging operations and retain their actual file and path arguments.
use vstd::prelude::*;

verus! {

pub(super) fn replace<P: ?Sized, F, E, O, W, S, R>(
    stage: &P, target: &P, data: &[u8], open: O, write: W, sync: S, rename: R,
) -> (out: Result<(), E>)
    where O: FnOnce(&P) -> Result<F, E>, W: FnOnce(&F, &[u8]) -> Result<(), E>,
          S: FnOnce(F) -> Result<(), E>, R: FnOnce(&P, &P) -> Result<(), E>,
    requires open.requires((stage,)),
        forall|f: F| #[trigger] open.ensures((stage,), Ok(f)) ==> write.requires((&f, data)),
        forall|f: F| #[trigger] open.ensures((stage,), Ok(f)) && write.ensures((&f, data), Ok(()))
            ==> sync.requires((f,)),
        rename.requires((stage, target)),
    ensures
        (out matches Err(e) && open.ensures((stage,), Err(e)))
        || (exists|f: F| #[trigger] open.ensures((stage,), Ok(f)) && (
            (out matches Err(e) && write.ensures((&f, data), Err(e)))
            || (write.ensures((&f, data), Ok(())) && (
                (out matches Err(e) && sync.ensures((f,), Err(e)))
                || (sync.ensures((f,), Ok(())) && rename.ensures((stage, target), out)))))),
{
    let file = open(stage)?;
    write(&file, data)?;
    sync(file)?;
    rename(stage, target)
}

}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Operation {
        Open,
        Write,
        Sync,
        Rename,
    }

    #[test]
    fn failure_stops_publication_at_the_failed_operation() {
        use Operation::{Open, Rename, Sync, Write};

        let operations = [Open, Write, Sync, Rename];
        for completed in 0..=operations.len() {
            let failure = operations.get(completed).copied();
            let seen = RefCell::new(Vec::new());
            let record = |op| {
                seen.borrow_mut().push(op);
                if Some(op) == failure { Err(op) } else { Ok(()) }
            };
            let result = super::replace(
                "staging",
                "profile",
                b"policy",
                |stage| {
                    assert_eq!(stage, "staging");
                    record(Open)?;
                    Ok(17)
                },
                |file, bytes| {
                    assert_eq!((*file, bytes), (17, b"policy".as_slice()));
                    record(Write)
                },
                |file| {
                    assert_eq!(file, 17);
                    record(Sync)
                },
                |stage, target| {
                    assert_eq!((stage, target), ("staging", "profile"));
                    record(Rename)
                },
            );
            assert_eq!(result, failure.map_or(Ok(()), Err));
            assert_eq!(
                seen.into_inner(),
                operations[..(completed + 1).min(operations.len())]
            );
        }
    }
}
