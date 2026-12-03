//! Select the exact expected and replacement operands for an install KV edit.
use vstd::prelude::*;

verus! {

// Install-time text belongs to the selected principal. A site secret has
// no principal namespace and cannot inherit an installation target's UID.
pub(super) enum Destination<Owner, Capsule, Field> {
    PrincipalText { owner: Owner, capsule: Capsule, field: Field },
    SharedSecret { capsule: Capsule, field: Field },
}

pub(super) fn destination<Owner, Capsule, Field>(
    is_secret: bool,
    owner: Owner,
    capsule: Capsule,
    field: Field,
) -> (out: Destination<Owner, Capsule, Field>)
    ensures
        out == if is_secret {
            Destination::<Owner, Capsule, Field>::SharedSecret { capsule, field }
        } else {
            Destination::<Owner, Capsule, Field>::PrincipalText { owner, capsule, field }
        },
{
    if is_secret {
        Destination::SharedSecret { capsule, field }
    } else {
        Destination::PrincipalText { owner, capsule, field }
    }
}

#[derive(Clone, Copy)]
pub(super) enum EnvEdit {
    Stage,
    Restore,
}

impl EnvEdit {
    pub(super) fn operands<K, T>(self, key: K, previous: T, staged: T) -> (values: (K, T, T))
        ensures
            self is Stage ==> values == (key, previous, staged),
            self is Restore ==> values == (key, staged, previous),
    {
        match self {
            Self::Stage => (key, previous, staged),
            Self::Restore => (key, staged, previous),
        }
    }
}

}
