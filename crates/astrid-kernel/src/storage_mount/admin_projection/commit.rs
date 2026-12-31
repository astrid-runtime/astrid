//! Order the logical mutation, host projection and durable receipt.
use astrid_core::storage_filesystem::{
    StorageFilesystemEntryKindV1 as Kind, StorageFilesystemOperationV1 as Operation,
};
use vstd::prelude::*;

verus! {

pub(super) enum Edit<T> {
    Replace(T),
    CreateDirectory(T),
    Remove(T),
    Rename { from:T, to:T },
}

pub(super) fn bind<T,E,F:Fn(&String)->Result<T,E>>(operation:&Operation,open:F)
    -> (selection:Option<Result<Edit<T>,E>>)
    requires forall|path:&String| #[trigger] open.requires((path,)),
    ensures selection matches Some(Ok(edit)) ==> (match (operation,edit) {
        (Operation::Write { path,.. }, Edit::Replace(target)) |
        (Operation::SetLength { path,.. }, Edit::Replace(target)) |
        (Operation::Create { path,kind:Kind::File }, Edit::Replace(target)) =>
            open.ensures((path,),Ok(target)),
        (Operation::Create { path,kind:Kind::Directory }, Edit::CreateDirectory(target)) |
        (Operation::Remove { path }, Edit::Remove(target)) =>
            open.ensures((path,),Ok(target)),
        (Operation::Rename { from,to,.. }, Edit::Rename { from:source,to:destination }) =>
            open.ensures((from,),Ok(source)) && open.ensures((to,),Ok(destination)),
        _ => false,
    }),
{
    Some(match operation {
        Operation::Write { path,.. } | Operation::SetLength { path,.. } |
        Operation::Create { path,kind:Kind::File } => match open(path) {
            Ok(target) => Ok(Edit::Replace(target)), Err(error) => Err(error),
        },
        Operation::Create { path,kind:Kind::Directory } => match open(path) {
            Ok(target) => Ok(Edit::CreateDirectory(target)), Err(error) => Err(error),
        },
        Operation::Remove { path } => match open(path) {
            Ok(target) => Ok(Edit::Remove(target)), Err(error) => Err(error),
        },
        Operation::Rename { from,to,.. } => match open(from) {
            Ok(source) => match open(to) {
                Ok(destination) => Ok(Edit::Rename { from:source,to:destination }),
                Err(error) => Err(error),
            },
            Err(error) => Err(error),
        },
        _ => return None,
    })
}

pub(super) fn apply<P,H,R,T,E,L,X,A>(prepared:P,logical:L,host:X,receipt:A)
    -> (result:Result<T,E>)
    where L:FnOnce(P)->Result<H,E>,X:FnOnce(H)->Result<R,E>,A:FnOnce(R)->Result<T,E>,
    requires logical.requires((prepared,)),
        forall|edit:H| #[trigger] host.requires((edit,)),
        forall|applied:R| #[trigger] receipt.requires((applied,)),
    ensures match result {
        Ok(value) => exists|edit:H,applied:R| #[trigger] logical.ensures((prepared,),Ok(edit)) &&
            #[trigger] host.ensures((edit,),Ok(applied)) && receipt.ensures((applied,),Ok(value)),
        Err(error) => logical.ensures((prepared,),Err(error)) ||
            exists|edit:H| #[trigger] logical.ensures((prepared,),Ok(edit)) &&
                (host.ensures((edit,),Err(error)) ||
                    exists|applied:R| #[trigger] host.ensures((edit,),Ok(applied)) &&
                        receipt.ensures((applied,),Err(error))),
    },
{
    let edit=logical(prepared)?;
    let applied=host(edit)?;
    receipt(applied)
}

}

#[cfg(test)]
mod tests {
    use super::apply;
    use std::cell::RefCell;

    #[test]
    fn failed_host_barrier_withholds_receipt_and_success() {
        for failure in [Some(0), Some(1), Some(2), None] {
            let calls = RefCell::new(Vec::new());
            let phase = |number| {
                let calls = &calls;
                move |input| {
                    calls.borrow_mut().push((number, input));
                    if failure == Some(number) {
                        Err(number)
                    } else {
                        Ok(input + 10)
                    }
                }
            };
            assert_eq!(
                apply(3, phase(0), phase(1), phase(2)),
                failure.map_or(Ok(33), Err)
            );
            let attempted = failure.map_or(3, |number| number + 1);
            assert_eq!(
                *calls.borrow(),
                (0..attempted)
                    .map(|phase| (phase, 3 + 10 * phase))
                    .collect::<Vec<_>>()
            );
        }
    }
}
