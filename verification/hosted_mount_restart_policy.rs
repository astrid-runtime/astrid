//! Check the resolved principal and device capability view at mount restart.
use vstd::prelude::*;

verus! {

/// Immutable selections from a single admitted profile and device scope.
#[derive(Clone, Copy)]
pub(crate) struct RestartMountPolicy<'a> {
    pub(crate) revoked:&'a [&'a [u8]],
    pub(crate) direct:&'a [&'a [u8]],
    pub(crate) inherited:&'a [&'a [u8]],
    pub(crate) scoped:bool,
    pub(crate) allow:&'a [&'a [u8]],
    pub(crate) deny:&'a [&'a [u8]],
}

impl RestartMountPolicy<'_> {
    pub(crate) open spec fn permits(&self,cap:Seq<u8>) -> bool {
        &&& !matches_recovered_list(self.revoked,cap)
        &&& (matches_recovered_list(self.direct,cap) || matches_recovered_list(self.inherited,cap))
        &&& (!self.scoped || (matches_recovered_list(self.allow,cap) && !matches_recovered_list(self.deny,cap)))
    }

    /// Apply only the selected device's attenuation to the caller's grants.
    pub(crate) fn with_device_scope<'a>(
        principal: RestartMountPolicy<'a>, scoped: bool,
        allow: &'a [&'a [u8]], deny: &'a [&'a [u8]],
    ) -> (policy: RestartMountPolicy<'a>)
        ensures policy.revoked == principal.revoked, policy.direct == principal.direct,
            policy.inherited == principal.inherited,
            policy.scoped == scoped, policy.allow == allow, policy.deny == deny,
    {
        RestartMountPolicy {
            revoked: principal.revoked,
            direct: principal.direct,
            inherited: principal.inherited,
            scoped,
            allow,
            deny,
        }
    }

    pub(crate) fn allows(&self,cap:&[u8]) -> (allowed:bool)
        ensures allowed==self.permits(cap@),
    {
        crate::management_attenuation::intersect(
            cap,
            |key:&[u8]| -> (held:bool)
                requires key==cap,
                ensures held==(!matches_recovered_list(self.revoked,key@)
                    && (matches_recovered_list(self.direct,key@) || matches_recovered_list(self.inherited,key@))),
            {
                crate::management_attenuation::principal_allows(
                    key,
                    |name:&[u8]| -> (out:bool) requires name==key
                        ensures out==matches_recovered_list(self.revoked,name@),
                    {match_recovered_capability(self.revoked,name)},
                    |name:&[u8]| -> (out:bool) requires name==key
                        ensures out==matches_recovered_list(self.direct,name@),
                    {match_recovered_capability(self.direct,name)},
                    |name:&[u8]| -> (out:bool) requires name==key
                        ensures out==matches_recovered_list(self.inherited,name@),
                    {match_recovered_capability(self.inherited,name)},
                )
            },
            |key:&[u8]| -> (held:bool)
                requires key==cap,
                ensures held==(!self.scoped || (matches_recovered_list(self.allow,key@)
                    && !matches_recovered_list(self.deny,key@))),
            {
                crate::management_attenuation::device_allows(
                    key,self.scoped,
                    |name:&[u8]| -> (out:bool) requires name==key
                        ensures out==matches_recovered_list(self.allow,name@),
                    {match_recovered_capability(self.allow,name)},
                    |name:&[u8]| -> (out:bool) requires name==key
                        ensures out==matches_recovered_list(self.deny,name@),
                    {match_recovered_capability(self.deny,name)},
                )
            },
        )
    }
}

pub(crate) open spec fn matches_recovered_list(patterns:&[&[u8]],cap:Seq<u8>) -> bool {
    exists|i:int| 0<=i<patterns.len() && #[trigger] crate::matcher::matches_from(patterns@[i]@,cap,0,0)
}

/// Tie an observed list decision to the production byte matcher.
fn match_recovered_capability(patterns:&[&[u8]],cap:&[u8]) -> (out:bool)
    ensures out==matches_recovered_list(patterns,cap@),
{
    let matches=|pattern:&&[u8],name:&[u8]| -> (matched:bool)
        ensures matched==crate::matcher::matches_from((*pattern)@,name@,0,0),
    {
        crate::matcher::matches(pattern,name)
    };
    let out=crate::management_attenuation::any_match(patterns,cap,matches);
    if out {
        let ghost i=choose|i:int| 0<=i<patterns.len()
            && #[trigger] matches.ensures((&patterns@[i],cap),true);
        assert(crate::matcher::matches_from(patterns@[i]@,cap@,0,0));
    } else {
        assert forall|i:int| 0<=i<patterns.len() implies
            !#[trigger] crate::matcher::matches_from(patterns@[i]@,cap@,0,0) by {
                assert(matches.ensures((&patterns@[i],cap),false));
            }
    }
    out
}

}
