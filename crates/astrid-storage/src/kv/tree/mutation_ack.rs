//! Release a mutation result only after its changed replacements are published.
use vstd::prelude::*;

verus! {
pub(super) fn finish<T,M,E,F:FnOnce(M)->Result<bool,E>>(
    output:T, mutations:M, changed:bool, publish:F,
) -> (out:Result<Option<T>,E>)
    requires changed ==> publish.requires((mutations,)),
    ensures !changed ==> out == Ok(Some(output)),
        changed ==> match out {
            Ok(Some(value)) => value == output && publish.ensures((mutations,),Ok(true)),
            Ok(None) => publish.ensures((mutations,),Ok(false)),
            Err(e) => publish.ensures((mutations,),Err(e)),
        },
{
    if !changed || publish(mutations)? { Ok(Some(output)) } else { Ok(None) }
}
/// A batch with staged changes must publish that exact vector before returning its result.
pub(super) fn finish_batch<T,M,E,F:FnOnce(Vec<M>)->Result<bool,E>>(
    result:T, mutations:Vec<M>, commit:F,
) -> (out:Result<Option<T>,E>)
    requires mutations.len() > 0 ==> commit.requires((mutations,)),
    ensures
        mutations.len() == 0 ==> out == Ok(Some(result)),
        mutations.len() > 0 ==> match out {
            Ok(Some(value)) => value == result && commit.ensures((mutations,),Ok(true)),
            Ok(None) => commit.ensures((mutations,),Ok(false)),
            Err(error) => commit.ensures((mutations,),Err(error)),
        },
{
    let changed = !mutations.is_empty();
    finish(result,mutations,changed,commit)
}

}
