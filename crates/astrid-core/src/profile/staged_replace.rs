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

/// Keep the staged handle through the name change and return that same handle
/// after the published name has been checked.
pub(super) fn replace_retaining<P: ?Sized,F,E,O,W,S,R,V>(
    paths: (&P,&P), data: &[u8], open: O, write: W, sync: S, rename: R, verify: V,
) -> (out: Result<F,E>)
    where O: FnOnce(&P)->Result<F,E>, W: FnOnce(&F,&[u8])->Result<(),E>,
        S: FnOnce(&F)->Result<(),E>, R: FnOnce(&F,&P,&P)->Result<(),E>,
        V: FnOnce(&F,&P)->Result<(),E>,
    requires open.requires((paths.0,)),
        forall|f: F| #[trigger] open.ensures((paths.0,),Ok(f)) ==> write.requires((&f,data)),
        forall|f: F| #[trigger] open.ensures((paths.0,),Ok(f)) && write.ensures((&f,data),Ok(()))
            ==> sync.requires((&f,)),
        forall|f: F| #[trigger] open.ensures((paths.0,),Ok(f)) && write.ensures((&f,data),Ok(()))
            && sync.ensures((&f,),Ok(())) ==> rename.requires((&f,paths.0,paths.1)),
        forall|f: F| #[trigger] rename.ensures((&f,paths.0,paths.1),Ok(()))
            ==> verify.requires((&f,paths.1)),
    ensures match out {
        Ok(file) => open.ensures((paths.0,),Ok(file))
            && write.ensures((&file,data),Ok(()))
            && sync.ensures((&file,),Ok(()))
            && rename.ensures((&file,paths.0,paths.1),Ok(()))
            && verify.ensures((&file,paths.1),Ok(())),
        Err(error) => open.ensures((paths.0,),Err(error))
            || exists|file: F| #[trigger] open.ensures((paths.0,),Ok(file)) && (
                write.ensures((&file,data),Err(error))
                || (write.ensures((&file,data),Ok(())) && (
                    sync.ensures((&file,),Err(error))
                    || (sync.ensures((&file,),Ok(())) && (
                        rename.ensures((&file,paths.0,paths.1),Err(error))
                        || (rename.ensures((&file,paths.0,paths.1),Ok(()))
                            && verify.ensures((&file,paths.1),Err(error)))
                    ))
                ))
            ),
    },
{
    let file = open(paths.0)?;
    assert(open.ensures((paths.0,),Ok(file)));
    write(&file,data)?;
    assert(write.ensures((&file,data),Ok(())));
    sync(&file)?;
    assert(sync.ensures((&file,),Ok(())));
    rename(&file,paths.0,paths.1)?;
    assert(rename.ensures((&file,paths.0,paths.1),Ok(())));
    verify(&file,paths.1)?;
    Ok(file)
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
        Verify,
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
    #[test]
    fn retaining_replacement_stops_at_the_first_failed_operation() {
        use Operation::{Open, Rename, Sync, Verify, Write};

        let operations = [Open, Write, Sync, Rename, Verify];
        for completed in 0..=operations.len() {
            let failure = operations.get(completed).copied();
            let seen = RefCell::new(Vec::new());
            let record = |op| {
                seen.borrow_mut().push(op);
                if Some(op) == failure { Err(op) } else { Ok(()) }
            };
            let result = super::replace_retaining(
                ("stage", "target"),
                b"profile",
                |stage| {
                    assert_eq!(stage, "stage");
                    record(Open)?;
                    Ok(71)
                },
                |file, bytes| {
                    assert_eq!((*file, bytes), (71, b"profile".as_slice()));
                    record(Write)
                },
                |file| {
                    assert_eq!(*file, 71);
                    record(Sync)
                },
                |file, stage, target| {
                    assert_eq!((*file, stage, target), (71, "stage", "target"));
                    record(Rename)
                },
                |file, target| {
                    assert_eq!((*file, target), (71, "target"));
                    record(Verify)
                },
            );
            assert_eq!(result, failure.map_or(Ok(71), Err));
            assert_eq!(
                seen.into_inner(),
                operations[..(completed + 1).min(operations.len())],
            );
        }
    }
}
