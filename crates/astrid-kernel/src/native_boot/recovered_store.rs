//! Order retained-launch inspection after successful recovery.
use vstd::prelude::*;

verus! {

/// Recovered native state with a successful retained-root inspection.
pub(super) struct InspectedRecovery<S, C, H> {
    store: S,
    custody: C,
    home: H,
}

impl<S, C, H> InspectedRecovery<S, C, H> {
    pub(super) closed spec fn parts(self) -> (S, C, H) {
        (self.store, self.custody, self.home)
    }

    pub(super) fn store(&self) -> (store: &S)
        ensures *store == self.parts().0,
    {
        &self.store
    }

    /// Keep the startup observation with the inspected store until binding.
    pub(super) fn with_observation<O,E>(self, observation: Result<O,E>)
        -> (out: Result<ObservedRecovery<S,C,H,O>,E>)
        ensures match observation {
            Err(error) => out == Err(error),
            Ok(value) => out matches Ok(observed) && observed.parts() == (self.parts(), value),
        },
    {
        let observation = observation?;
        Ok(ObservedRecovery { recovered: self, observation })
    }

    /// Bind using the inspected home while the same custody is still held.
    pub(super) fn bind<L, E, Bind: FnOnce(&H) -> Result<L, E>>(
        self, bind: Bind,
    ) -> (out: Result<(S, C, L), E>)
        requires bind.requires((&self.parts().2,)),
        ensures match out {
            Ok((store, custody, listener)) => store == self.parts().0
                && custody == self.parts().1
                && bind.ensures((&self.parts().2,), Ok(listener)),
            Err(error) => bind.ensures((&self.parts().2,), Err(error)),
        },
    {
        let listener = bind(&self.home)?;
        Ok((self.store, self.custody, listener))
    }
}

pub(super) struct ObservedRecovery<S,C,H,O> {
    recovered: InspectedRecovery<S,C,H>,
    observation: O,
}

impl<S,C,H,O> ObservedRecovery<S,C,H,O> {
    pub(super) closed spec fn parts(self) -> ((S,C,H),O) {
        (self.recovered.parts(),self.observation)
    }

    pub(super) fn store(&self) -> (store: &S)
        ensures *store == self.parts().0.0,
    {
        self.recovered.store()
    }

    /// Release the recovered store and the same observation under one bind.
    pub(super) fn bind<L,E,Bind:FnOnce(&H)->Result<L,E>>(self, bind:Bind)
        -> (out:Result<(S,C,L,O),E>)
        requires bind.requires((&self.parts().0.2,)),
        ensures match out {
            Ok((store,custody,listener,observation)) =>
                store==self.parts().0.0 && custody==self.parts().0.1 && observation==self.parts().1
                && bind.ensures((&self.parts().0.2,),Ok(listener)),
            Err(error) => bind.ensures((&self.parts().0.2,),Err(error)),
        },
    {
        let (store,custody,listener)=self.recovered.bind(bind)?;
        Ok((store,custody,listener,self.observation))
    }
}

pub(super) fn recover_for_listener<S, C, H, E, Inspect>(
    recovered: Result<S, E>, custody: C, home: H, inspect: Inspect,
) -> (out: Result<InspectedRecovery<S, C, H>, E>)
    where Inspect: FnOnce(&C, &H) -> Result<(), E>,
    requires recovered.is_ok() ==> inspect.requires((&custody, &home)),
    ensures match recovered {
        Err(error) => out == Err(error),
        Ok(store) => match out {
            Err(error) => inspect.ensures((&custody, &home), Err(error)),
            Ok(boot) => boot.parts() == (store, custody, home)
                && inspect.ensures((&custody, &home), Ok(())),
        },
    },
{
    let (store, custody) = require_inspection_after_recovery(
        recovered, custody, &home, inspect,
    )?;
    Ok(InspectedRecovery { store, custody, home })
}

/// Hand off the exact recovered store only after retained-root inspection succeeds.
pub(super) fn require_inspection_after_recovery<S, C, P, E, Inspect>(
    recovered: Result<S, E>, custody: C, run: &P, inspect: Inspect,
) -> (out: Result<(S, C), E>)
    where Inspect: FnOnce(&C, &P) -> Result<(), E>,
    requires recovered.is_ok() ==> inspect.requires((&custody, run)),
    ensures match recovered {
        Err(error) => out == Err(error),
        Ok(store) => match out {
            Err(error) => inspect.ensures((&custody, run), Err(error)),
            Ok(pair) => pair == (store, custody) && inspect.ensures((&custody, run), Ok(())),
        },
    },
{
    let store = recovered?;
    inspect(&custody, run)?;
    Ok((store, custody))
}

#[cfg(verus_keep_ghost)]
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
    use super::require_inspection_after_recovery;

    #[test]
    fn recovery_failure_does_not_inspect_retained_launches() {
        let result = require_inspection_after_recovery(
            Err::<(), _>("recovery failed"),
            (),
            &(),
            |&(), &()| {
                panic!("failed recovery must not inspect retained launches");
            },
        );
        assert_eq!(result, Err("recovery failed"));
    }
}
