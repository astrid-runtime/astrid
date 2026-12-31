//! Select a literal-host endpoint rule and its exact or wildcard port.
use vstd::prelude::*;

verus! {

pub(crate) fn matches<H:Copy,S:Copy>(pattern:Option<(H,S)>,host:H,port:u16,
    same_host:impl FnOnce(H,H)->bool,
    wildcard:impl FnOnce(S)->bool,
    parse:impl FnOnce(S)->Option<u16>,
) -> (out:bool)
    requires pattern matches Some((name,suffix)) ==> same_host.requires((name,host))
        && wildcard.requires((suffix,)) && parse.requires((suffix,)),
    ensures match pattern {
        None => !out,
        Some((name,suffix)) => (!out && same_host.ensures((name,host),false))
            || (same_host.ensures((name,host),true) && (
                out && wildcard.ensures((suffix,),true)
                || wildcard.ensures((suffix,),false) && exists|parsed:Option<u16>|
                    #[trigger] parse.ensures((suffix,),parsed) && out == (parsed==Some(port)))),
    },
{
    let Some((name,suffix))=pattern else {return false;};
    if !same_host(name,host) {return false;}
    if wildcard(suffix) {return true;}
    let parsed = parse(suffix);
    assert(parse.ensures((suffix,),parsed));
    match parsed {Some(number)=>number==port,None=>false}
}

}
