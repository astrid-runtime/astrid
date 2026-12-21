//! Check the resolved principal and device capability view at mount restart.
use vstd::prelude::*;

verus! {

/// Profile memberships and the group definitions sampled for the policy check.
#[derive(Clone, Copy)]
pub(crate) struct RestartGroupView<'a> {
    pub(crate) memberships: &'a [u64],
    pub(crate) definitions: Option<&'a std::collections::BTreeMap<u64,&'a [&'a [u8]]>>,
}

impl RestartGroupView<'_> {
    pub(crate) open spec fn ready(&self) -> bool {
        self.definitions matches Some(groups) ==> vstd::std_specs::btree::btree_map_inv(groups)
    }

    pub(crate) open spec fn permits(&self,cap: Seq<u8>) -> bool {
        self.definitions matches Some(groups) && exists|i:int|
            0 <= i < self.memberships.len()
            && (groups@.get(#[trigger] self.memberships@[i]) matches Some(patterns)
                && matches_recovered_list(patterns,cap))
    }

    pub(crate) fn allows(&self,cap: &[u8]) -> (allowed: bool)
        requires self.ready(), vstd::laws_cmp::obeys_cmp::<u64>(), vstd::laws_cmp::obeys_cmp_concrete_eq::<u64>(),
        ensures allowed == self.permits(cap@),
    {
        let Some(groups) = self.definitions else { return false; };
        let members = self.memberships;
        let matched = |name: &u64, cap: &[u8]| -> (held: bool)
            ensures held == (groups@.get(*name) matches Some(patterns)
                && matches_recovered_list(patterns,cap@)),
        {
            match groups.get(name) {
                Some(patterns) => match_recovered_capability(patterns,cap),
                None => false,
            }
        };
        let allowed = crate::management_attenuation::any_match(members,cap,matched);
        if allowed {
            let ghost i = choose|i:int| 0 <= i < members.len()
                && #[trigger] matched.ensures((&members@[i],cap),true);
            assert(groups@.get(members@[i]) matches Some(patterns) && matches_recovered_list(patterns,cap@));
        } else {
            assert forall|i:int| 0 <= i < members.len() implies
                !(groups@.get(#[trigger] members@[i]) matches Some(patterns)
                    && matches_recovered_list(patterns,cap@)) by {
                assert(matched.ensures((&members@[i],cap),false));
            };
        }
        allowed
    }
}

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
        let decision = |name: &[u8]| -> (allowed: bool)
            ensures allowed == matches_recovered_list(self.inherited,name@),
        { match_recovered_capability(self.inherited,name) };
        self.allows_with_inherited(cap,decision,Ghost(matches_recovered_list(self.inherited,cap@)))
    }

    pub(crate) fn allows_with_inherited<Inherited>(
        &self,cap:&[u8], inherited:Inherited, Ghost(held_by_group):Ghost<bool>,
    ) -> (allowed:bool)
        where Inherited:FnOnce(&[u8])->bool,
        requires inherited.requires((cap,)),
            forall|out:bool| #[trigger] inherited.ensures((cap,),out) ==> out == held_by_group,
        ensures allowed == (!matches_recovered_list(self.revoked,cap@)
            && (matches_recovered_list(self.direct,cap@) || held_by_group)
            && (!self.scoped || (matches_recovered_list(self.allow,cap@)
                && !matches_recovered_list(self.deny,cap@)))),
    {
        crate::management_attenuation::intersect(
            cap,
            |key:&[u8]| -> (held:bool)
                requires key==cap,
                ensures held==(!matches_recovered_list(self.revoked,key@)
                    && (matches_recovered_list(self.direct,key@) || held_by_group)),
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
                        ensures out == held_by_group,
                    {inherited(name)},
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
