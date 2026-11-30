//! Session-index lookup binds both the primary identifier and the session to the returned payload.
use crate::audit_binding::{Coordinates, Index};
use vstd::prelude::*;

verus! {
struct Record<'a> {
    entry: u128,
    session: u128,
    owner: Option<&'a str>,
    payload: &'a [u8],
}

fn coordinates(row: &Record) -> (at: Coordinates)
    ensures at.entry == row.entry, at.session == row.session,
{
    Coordinates { entry: row.entry, session: row.session }
}

fn lookup<'a>(session: u128, entry: u128, decoded: Option<Record<'a>>) -> (out: Result<Option<Record<'a>>, ()>)
    ensures out == match decoded {
        None => Ok(None),
        Some(row) if row.entry == entry && row.session == session => Ok(Some(row)),
        Some(_) => Err(()),
    },
{
    let Some(row) = decoded else { return Ok(None); };
    let stored = Index::Entry(entry).bind(row, coordinates)?;
    let selected = Index::Session(session).bind(stored, coordinates)?;
    Ok(Some(selected))
}
}
