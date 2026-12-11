//! Caller disclosure uses the captured context only after both admissions.
use vstd::prelude::*;

verus! {

pub(super) fn disclose_caller<C, T, E, O, D, Begin, Device, Render>(
    context: Option<C>, begin: Begin, device: Device, render: Render,
) -> (out: Result<T, E>)
    where Begin: FnOnce() -> Result<O, E>,
          Device: FnOnce() -> Result<D, E>,
          Render: FnOnce(Option<C>) -> T,
    requires begin.requires(()), device.requires(()), render.requires((context,)),
    ensures match out {
        Ok(value) => exists|operation: O, session: D|
            #[trigger] begin.ensures((), Ok(operation)) && #[trigger] device.ensures((), Ok(session))
                && render.ensures((context,), value),
        Err(error) => begin.ensures((), Err(error)) ||
            (exists|operation: O| #[trigger] begin.ensures((), Ok(operation))
                && device.ensures((), Err(error))),
    },
{
    let _operation = begin()?;
    let _device = device()?;
    Ok(render(context))
}

}
