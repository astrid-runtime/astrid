//! Order retained-launch inspection after successful recovery.
use vstd::prelude::*;

verus! {

/// Inspect the retained launches under the same boot custody and forward the
/// exact recovered store into kernel assembly.
pub(super) fn inspect_after_recovery<S, C, P, E, Inspect>(
    recovered: Result<S, E>, custody: C, run: &P, inspect: Inspect,
) -> (out: Result<(S, C), E>)
    where Inspect: FnOnce(&C, &P),
    requires recovered.is_ok() ==> inspect.requires((&custody, run)),
    ensures match recovered {
        Err(error) => out == Err(error),
        Ok(store) => out == Ok((store, custody)) && inspect.ensures((&custody, run), ()),
    },
{
    let store = recovered?;
    inspect(&custody, run);
    Ok((store, custody))
}

}

#[cfg(test)]
mod tests {
    use super::inspect_after_recovery;

    #[test]
    fn recovery_failure_does_not_inspect_retained_launches() {
        let result =
            inspect_after_recovery(Err::<(), _>("recovery failed"), (), &(), |&(), &()| {
                panic!("failed recovery must not inspect retained launches");
            });
        assert_eq!(result, Err("recovery failed"));
    }
}
