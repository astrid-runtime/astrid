//! Check every resolved TCP destination before handing this same slice to the connector.
use vstd::prelude::*;

verus! {
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Refusal { Empty, Denied }

/// Format only the exact DNS answer that passed the disclosure policy.
pub(super) fn disclose_answer<A,R,Check,Format>(
    address:&A, check:Check, format:Format,
) -> (out:Option<R>)
    where Check:FnOnce(&A)->bool, Format:FnOnce(&A)->R,
    requires check.requires((address,)),
        check.ensures((address,),true) ==> format.requires((address,)),
    ensures match out {
        None => check.ensures((address,),false),
        Some(display) => check.ensures((address,),true) && format.ensures((address,),display),
    },
{
    if check(address) { Some(format(address)) } else { None }
}

/// Acquire the caller operation only for the hostname admitted by principal policy.
pub(super) fn admit_lookup<'a,G,E,Policy,Begin>(
    host:&'a str, policy:Policy, begin:Begin,
) -> (out:Result<G,Option<E>>)
    where Policy:FnOnce(&'a str)->bool, Begin:FnOnce()->Result<G,E>,
    requires policy.requires((host,)),
        policy.ensures((host,),true) ==> begin.requires(()),
    ensures match out {
        Err(None) => policy.ensures((host,),false),
        Err(Some(error)) => policy.ensures((host,),true) && begin.ensures((),Err(error)),
        Ok(guard) => policy.ensures((host,),true) && begin.ensures((),Ok(guard)),
    },
{
    if !policy(host) { return Err(None); }
    match begin() { Ok(guard) => Ok(guard), Err(error) => Err(Some(error)) }
}

/// Interpret the observed manifest check before entering write-ahead admission.
pub(super) fn manifest_lookup<R>(observed:Option<Result<(),R>>) -> (out:Result<(),Option<R>>)
    ensures out == match observed {
        Some(Ok(())) => Ok(()),
        Some(Err(reason)) => Err(Some(reason)),
        None => Err(None),
    },
{
    match observed {
        Some(Ok(())) => Ok(()),
        Some(Err(reason)) => Err(Some(reason)),
        None => Err(None),
    }
}

/// Run write-ahead admission for the same name passed to the resolver.
pub(super) fn audited_lookup<'a,R,E,Audit,Resolve>(host:&'a str,audit:Audit,resolve:Resolve)
    -> (out:Result<R,E>)
    where Audit:FnOnce(&'a str)->Result<(),E>, Resolve:FnOnce(&'a str)->Result<R,E>,
    requires audit.requires((host,)),
        audit.ensures((host,),Ok(())) ==> resolve.requires((host,)),
    ensures (out matches Err(error) && audit.ensures((host,),Err(error))) ||
        (audit.ensures((host,),Ok(())) && resolve.ensures((host,),out)),
{
    audit(host)?;
    resolve(host)
}

/// Report the admitted lookup's exact hostname and outcome before returning it.
pub(super) fn report_lookup<R,E,Receipt,Report>(host:&str,result:Result<R,E>,report:Report)
    -> (out:(Result<R,E>,Receipt))
    where Report:FnOnce(&str,&Result<R,E>)->Receipt,
    requires report.requires((host,&result)),
    ensures out.0 == result, report.ensures((host,&result),out.1),
{
    let receipt = report(host,&result);
    (result,receipt)
}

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

/// Release a completed DNS result only through the current caller binding.
pub(super) fn complete_bound_lookup<S,E,Bound>(
    observed:Option<Result<S,E>>, closed:E, bound:Bound,
) -> (out:Result<S,E>)
    where Bound:FnOnce(Option<Result<S,E>>)->Option<Result<S,E>>,
    requires bound.requires((observed,)),
    ensures (bound.ensures((observed,),None) && out == Err(closed)) ||
        bound.ensures((observed,),Some(out)),
{
    bound(observed).unwrap_or(Err(closed))
}

/// Format only a successful resolver observation that passed the cancellation sample.
pub(super) fn format_dns_observation<A,T,E,Format>(
    observed:Result<A,E>, cancelled:bool, closed:E, format:Format,
) -> (out:Result<T,E>)
    where Format:FnOnce(A)->T,
    requires forall|answers:A| observed == Ok(answers) && !cancelled
        ==> format.requires((answers,)),
    ensures match observed {
        Err(error) => out == Err(error),
        Ok(_) if cancelled => out == Err(closed),
        Ok(answers) => out matches Ok(value) && format.ensures((answers,),value),
    },
{
    let answers = complete(Some(observed), cancelled, closed)?;
    Ok(format(answers))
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

pub(super) open spec fn disclosure<A,T>(answers:Seq<A>, display:spec_fn(&A)->Option<T>) -> Seq<T>
    decreases answers.len(),
{
    if answers.len() == 0 { Seq::empty() } else {
        let prefix = disclosure(answers.drop_last(),display);
        match display(&answers.last()) {
            Some(text) => prefix.push(text),
            None => prefix,
        }
    }
}

/// Map only admitted DNS answers, preserving resolver order and duplicates.
pub(super) fn disclose<A,T,Display>(answers:&[A], display:Display,
    Ghost(project):Ghost<spec_fn(&A)->Option<T>>)
    -> (out:Vec<T>)
    where Display:Fn(&A)->Option<T>,
    requires forall|answer:&A| #[trigger] display.requires((answer,)),
        forall|answer:&A, result:Option<T>| #[trigger] display.ensures((answer,),result)
            ==> result == project(answer),
    ensures out@ == disclosure(answers@,project),
{
    let mut out = Vec::new();
    let mut i = 0;
    while i < answers.len()
        invariant i <= answers.len(),
            forall|answer:&A| #[trigger] display.requires((answer,)),
            forall|answer:&A, result:Option<T>| #[trigger] display.ensures((answer,),result)
                ==> result == project(answer),
            out@ == disclosure(answers@.take(i as int),project),
        decreases answers.len() - i,
    {
        let rendered = display(&answers[i]);
        assert(rendered == project(&answers@[i as int]));
        if let Some(text) = rendered {
            out.push(text);
        }
        proof {
            let next = answers@.take(i as int + 1);
            assert(next.drop_last() =~= answers@.take(i as int));
            assert(next.last() == answers@[i as int]);
            reveal_with_fuel(disclosure, 2);
        }
        i += 1;
    }
    assert(answers@.take(i as int) =~= answers@);
    out
}

/// Release an operation and its exact input only under the live caller binding.
pub(super) fn dns_bound_effect<I,T,Effect>(live:bool, input:I, effect:Effect)
    -> (out:Option<T>)
    where Effect:FnOnce(I)->T,
    requires live ==> effect.requires((input,)),
    ensures if live {
        out matches Some(value) && effect.ensures((input,),value)
    } else { out.is_none() },
{
    if live { Some(effect(input)) } else { None }
}

/// Poll the resolver through the authority adapter with the original task context.
pub(super) fn poll_bound_dns<I,T,Poll>(input:I, poll:Poll) -> (out:Option<T>)
    where Poll:FnOnce(I)->Option<T>,
    requires poll.requires((input,)),
    ensures poll.ensures((input,),out),
{
    poll(input)
}

/// A missing device or caller binding cannot admit a DNS worker.
pub(super) fn dns_worker_may_start(observed:Option<Option<bool>>) -> (out:bool)
    ensures out == (observed == Some(Some(true))),
{
    observed == Some(Some(true))
}

/// Return the worker's owned admission only after its start check and resolver step.
pub(super) fn run_admitted_dns_work<Work,Input,T,Gate,Resolve>(
    work:Work, input:Input, gate:Gate, resolve:Resolve,
)
    -> (out:(Work,Option<T>))
    where Gate:FnOnce(&Work)->bool, Resolve:FnOnce(Input)->T,
    requires gate.requires((&work,)), resolve.requires((input,)),
    ensures out.0 == work,
        (gate.ensures((&work,),false) && out.1.is_none()) ||
        (gate.ensures((&work,),true) && (out.1 matches Some(result)
            && resolve.ensures((input,),result))),
{
    let started = gate(&work);
    let result = dns_bound_effect(started,input,resolve);
    (work,result)
}

/// Unavailable UDP effects return the supplied denial without receiving operands.
pub(super) fn deny_udp<T,E>(denial:E) -> (out:Result<T,E>)
    ensures out == Err(denial),
{
    Err(denial)
}

/// Dispose the exact UDP representation only for an owned handle.
pub(super) fn dispose_udp<T,Delete>(rep:u32, owned:bool, delete:Delete) -> (out:Option<T>)
    where Delete:FnOnce(u32)->T,
    requires owned ==> delete.requires((rep,)),
    ensures if owned { out matches Some(value) && delete.ensures((rep,),value) } else { out.is_none() },
{
    if owned { Some(delete(rep)) } else { None }
}

/// Return the typed closed result without accessing a stream or its buffers.
pub(crate) fn closed_stream<T,E>(closed:E) -> (out:Result<T,E>)
    ensures out == Err(closed),
{
    Err(closed)
}

/// Publish the exact inert stream through the supplied table operation.
pub(crate) fn publish_inert_stream<S,H,E,Insert>(stream:S, insert:Insert) -> (out:Result<H,E>)
    where Insert:FnOnce(S)->Result<H,E>,
    requires insert.requires((stream,)),
    ensures insert.ensures((stream,),out),
{
    insert(stream)
}
}
