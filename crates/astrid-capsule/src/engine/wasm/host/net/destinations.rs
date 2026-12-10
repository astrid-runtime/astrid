//! Check every resolved TCP destination before handing this same slice to the connector.
use vstd::prelude::*;

verus! {
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Refusal { Empty, Denied }

/// Preserve the authorized DNS operands through write-ahead admission.
pub(super) fn audited_endpoint<H,E>(host: H, port:u16, audit:Result<(),E>)
    -> (out:Result<(H,u16),E>)
    ensures out == match audit { Ok(()) => Ok((host,port)), Err(error) => Err(error) },
{
    audit?;
    Ok((host,port))
}

pub(super) fn connect<'a,A,R,C,F>(answers: &'a [A], port:u16, check:C, dial:F)
    -> (out:Result<R,Refusal>)
    where C:Fn(&A,u16)->bool, F:FnOnce(&'a [A])->R,
    requires forall|a:&A| #[trigger] check.requires((a,port)), dial.requires((answers,)),
    ensures
        (out matches Err(Refusal::Empty)) == (answers.len() == 0),
        out matches Err(Refusal::Denied) ==> exists|i:int| 0 <= i < answers.len()
            && #[trigger] check.ensures((&answers@[i],port),false),
        out matches Ok(r) ==> dial.ensures((answers,),r)
            && forall|i:int| 0 <= i < answers.len() ==> #[trigger] check.ensures((&answers@[i],port),true),
{
    if answers.is_empty() { return Err(Refusal::Empty); }
    let mut i = 0;
    while i < answers.len()
        invariant i <= answers.len(), answers.len() > 0,
            forall|a:&A| #[trigger] check.requires((a,port)), dial.requires((answers,)),
            forall|j:int| 0 <= j < i ==> #[trigger] check.ensures((&answers@[j],port),true),
        decreases answers.len() - i,
    {
        if !check(&answers[i],port) { return Err(Refusal::Denied); }
        i += 1;
    }
    Ok(dial(answers))
}

/// Retain the connected socket only if its observed peer was offered to the dial.
pub(super) fn confirm_peer<A,S,Matches>(answers:&[A], peer:&A, socket:S, matches:Matches,
    Ghost(same): Ghost<spec_fn(&A,&A)->bool>)
    -> (out:Option<S>)
    where Matches:Fn(&A,&A)->bool,
    requires forall|answer:&A| #[trigger] matches.requires((answer,peer)),
        forall|answer:&A, output:bool| #[trigger] matches.ensures((answer,peer),output)
            ==> output == same(answer,peer),
    ensures out == if exists|i:int| 0 <= i < answers.len() && #[trigger] same(&answers@[i],peer) {
        Some(socket)
    } else { None },
{
    let mut i = 0;
    while i < answers.len()
        invariant i <= answers.len(),
            forall|answer:&A| #[trigger] matches.requires((answer,peer)),
            forall|answer:&A, output:bool| #[trigger] matches.ensures((answer,peer),output)
                ==> output == same(answer,peer),
            forall|j:int| 0 <= j < i ==> !(#[trigger] same(&answers@[j],peer)),
        decreases answers.len() - i,
    {
        if matches(&answers[i],peer) {
            assert(same(&answers@[i as int],peer));
            return Some(socket);
        }
        assert(!same(&answers@[i as int],peer));
        i += 1;
    }
    None
}

/// Preserve a dial error, or accept its socket only while cancellation is absent.
pub(super) fn complete<S,E>(observed:Option<Result<S,E>>, cancelled:bool, closed:E)
    -> (out:Result<S,E>)
    ensures out == match observed {
        Some(Err(error)) => Err(error),
        Some(Ok(socket)) if !cancelled => Ok(socket),
        _ => Err(closed),
    },
{
    match observed {
        Some(Err(error)) => Err(error),
        Some(Ok(socket)) if !cancelled => Ok(socket),
        _ => Err(closed),
    }
}

/// A completion observed at or after the deadline cannot be delivered.
pub(super) fn timed_completion<T>(observed:T, expired:bool) -> (out:Option<T>)
    ensures out == if expired { None } else { Some(observed) },
{
    if expired { None } else { Some(observed) }
}
}
