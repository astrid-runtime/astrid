//! Choose which executable source the launcher can use.

pub(super) enum Choice<P, E> {
    Package(P),
    SearchPath,
    Missing,
    Refused(E),
}

pub(super) fn select<P, E>(observed: Result<Option<P>, E>, bare: bool) -> Choice<P, E> {
    match observed {
        Ok(Some(path)) => Choice::Package(path),
        Ok(None) if bare => Choice::SearchPath,
        Ok(None) => Choice::Missing,
        Err(error) => Choice::Refused(error),
    }
}
