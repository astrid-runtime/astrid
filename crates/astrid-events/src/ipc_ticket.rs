//! Checked identity decision for one host-minted broker reply ticket.

use vstd::prelude::*;

verus! {

pub(super) struct Ticket<'a> {
    pub topic: &'a [u8],
    pub principal: &'a [u8],
    pub owner: u128,
    pub source: u128,
    pub generation: u64,
    pub live: bool,
}

pub(super) struct Frame<'a> {
    pub topic: &'a [u8],
    pub principal: &'a [u8],
    pub owner: Option<u128>,
    pub source: u128,
}

fn same(left: &[u8], right: &[u8]) -> (equal: bool)
    ensures equal == (left@ == right@),
{
    if left == right {
        assert(left@ =~= right@);
        true
    } else {
        false
    }
}

pub(super) fn matches_frame(ticket: &Ticket<'_>, frame: &Frame<'_>) -> (allowed: bool)
    ensures allowed == (ticket.live
        && ticket.topic@ == frame.topic@
        && ticket.principal@ == frame.principal@
        && frame.owner == Some(ticket.owner)
        && ticket.source == frame.source),
{
    ticket.live
        && same(ticket.topic, frame.topic)
        && same(ticket.principal, frame.principal)
        && frame.owner == Some(ticket.owner)
        && ticket.source == frame.source
}

pub(super) fn authorizes(
    ticket: &Ticket<'_>, frame: &Frame<'_>, generation: Option<u64>,
) -> (allowed: bool)
    ensures allowed == (ticket.live
        && ticket.topic@ == frame.topic@
        && ticket.principal@ == frame.principal@
        && frame.owner == Some(ticket.owner)
        && ticket.source == frame.source
        && generation == Some(ticket.generation)),
{
    matches_frame(ticket, frame) && generation == Some(ticket.generation)
}

}
