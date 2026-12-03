//! Select exactly the recorded file and its retained current generation.
use vstd::prelude::*;

verus! {

pub(super) enum Recovery<P,F> {
    Unchanged,
    Restore(P,F),
    Missing,
}

pub(super) fn select<P,F>(target:P,previous:Option<[u8;32]>,current:Option<([u8;32],F)>)
    -> (result:Recovery<P,F>)
    ensures match result {
        Recovery::Unchanged => match current {
            None => previous.is_none(),
            Some((id,_)) => previous == Some(id),
        },
        Recovery::Restore(path,file) => path == target &&
            (current matches Some((id,value)) && previous != Some(id) && file == value),
        Recovery::Missing => previous.is_some() && current.is_none(),
    },
{
    match current {
        None => if previous.is_none() { Recovery::Unchanged } else { Recovery::Missing },
        Some((id,file)) => {
            if let Some(old)=previous {
                if old.as_slice() == id.as_slice() {
                    assert(old =~= id);
                    return Recovery::Unchanged;
                }
                assert(old != id);
            }
            Recovery::Restore(target,file)
        },
    }
}

}
