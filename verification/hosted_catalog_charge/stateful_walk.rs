//! Preserve owned resources through the existing monotonic catalog walk.
use super::*;
verus! {
pub(super) open spec fn observed_path<S,Load>(load:Load,owner:&u64,name:&crate::ContentName,
    root:crate::ObjectId,leaf:crate::ObjectId,initial:S,last:S,hops:Seq<BranchHop>,states:Seq<(S,S)>) -> bool
    where Load:Fn(S,&u64,crate::ObjectId,&crate::ContentName)->Result<(S,crate::catalog_leaf_reference::LookupStep<(u64,crate::ObjectId),crate::ObjectId>),()>,
{
    &&& states.len()==hops.len()
    &&& last==if states.len()==0 {initial} else {states.last().1}
    &&& if hops.len()==0 {root==leaf} else {hops[0].0==root && hops.last().2==leaf}
    &&& forall|i:int| 0<=i<hops.len() ==> {
        let hop=#[trigger] hops[i];let pair=states[i];
        &&& pair.0==if i==0 {initial} else {states[i-1].1}
        &&& load.ensures((pair.0,owner,hop.0,name),Ok((pair.1,crate::catalog_leaf_reference::LookupStep::Branch((hop.1,hop.2)))))
        &&& (i>0 ==> hops[i-1].2==hop.0 && hops[i-1].1<hop.1)
    }
}
/// Continue a validated walk under the same owner and with an advancing bit.
/// The adapter reports the branch bit and child selected by the checked decoder.
#[verifier::rlimit(60)]
pub(super) fn catalog_walk<S,Load>(
    owner: &u64, root: crate::ObjectId, name: &crate::ContentName, initial:S, load: Load,
) -> (out: Option<(S,crate::ObjectId,crate::ObjectId,Ghost<(S,Seq<BranchHop>,Seq<(S,S)>)>)>)
    where Load: Copy + Fn(S,&u64,crate::ObjectId,&crate::ContentName)
        -> Result<(S,crate::catalog_leaf_reference::LookupStep<(u64,crate::ObjectId),crate::ObjectId>),()>,
    requires forall|state:S,id:crate::ObjectId| #[trigger] load.requires((state,owner,id,name)),
    ensures (forall|result:Result<(S,crate::catalog_leaf_reference::LookupStep<(u64,crate::ObjectId),crate::ObjectId>),()>|
        #[trigger] load.ensures((initial,owner,root,name),result)
            ==> (result matches Ok((_,crate::catalog_leaf_reference::LookupStep::Done(Some(_))))))
        ==> (out matches Some((last,leaf,file,evidence)) && leaf==root && evidence@.0==initial && evidence@.1.len()==0),
        out matches Some((last,leaf,file,evidence)) ==>
        load.ensures((evidence@.0,owner,leaf,name),Ok((last,crate::catalog_leaf_reference::LookupStep::Done(Some(file)))))
        && observed_path(load,owner,name,root,leaf,initial,evidence@.0,evidence@.1,evidence@.2),

{
    let mut state=initial;
    let ghost mut states=Seq::<(S,S)>::empty();
    let mut current = root;
    let mut parent = None::<u64>;
    let ghost mut hops: Seq<BranchHop> = Seq::empty();
    loop
        invariant forall|resource:S,id:crate::ObjectId| #[trigger] load.requires((resource,owner,id,name)),
            observed_path(load,owner,name,root,current,initial,state,hops,states),
            parent == if hops.len() == 0 { None } else { Some(hops.last().1) },
            (forall|result:Result<(S,crate::catalog_leaf_reference::LookupStep<(u64,crate::ObjectId),crate::ObjectId>),()>|
                #[trigger] load.ensures((initial,owner,root,name),result)
                    ==> (result matches Ok((_,crate::catalog_leaf_reference::LookupStep::Done(Some(_))))))
                ==> current==root && state==initial && hops.len()==0,
        decreases match parent { Some(bit) => u64::MAX as int - bit as int, None => u64::MAX as int + 1 },
    {
        let ghost before=state;
        let (after,step)=crate::catalog_leaf_reference::lookup_step_state(
            state,current,name,
            |resource:S,id:crate::ObjectId,key:&crate::ContentName|
                -> (out:Result<(S,crate::catalog_leaf_reference::LookupStep<(u64,crate::ObjectId),crate::ObjectId>),()>)
                requires key==name,
                ensures load.ensures((resource,owner,id,key),out)
            {load(resource,owner,id,key)},
        ).ok()?;
        match step {
            crate::catalog_leaf_reference::LookupStep::Branch((bit,child)) => {
                if !crate::catalog_leaf_reference::advances_bit(parent,bit) { return None; }
                proof {
                    if let Some(previous) = parent { assert(previous < bit); }
                    let extended = hops.push((current,bit,child));
                    let extended_states=states.push((before,after));
                    assert forall|i:int| 0<=i<extended.len() implies {
                        let hop=#[trigger] extended[i];
                        let pair=extended_states[i];
                        &&& pair.0==if i==0 {initial} else {extended_states[i-1].1}
                        &&& load.ensures((pair.0,owner,hop.0,name),Ok((pair.1,crate::catalog_leaf_reference::LookupStep::Branch((hop.1,hop.2)))))
                        &&& (i>0 ==> extended[i-1].2==hop.0 && extended[i-1].1<hop.1)
                    } by {
                        if i<hops.len() {assert(extended[i]==hops[i]);assert(extended_states[i]==states[i]);}
                    }
                    assert(observed_path(load,owner,name,root,child,initial,after,extended,extended_states));
                    hops=extended;states=extended_states;
                }
                state=after;
                parent = Some(bit);
                current = child;
            },
            crate::catalog_leaf_reference::LookupStep::Done(file) => {
                assert(observed_path(load,owner,name,root,current,initial,state,hops,states));
                return match file {
                    Some(file)=>{
                        proof {
                            assert(load.ensures((before,owner,current,name),Ok((after,crate::catalog_leaf_reference::LookupStep::Done(Some(file))))));
                            assert(exists|prior:S,path:Seq<BranchHop>,trace:Seq<(S,S)>|
                                load.ensures((prior,owner,current,name),Ok((after,crate::catalog_leaf_reference::LookupStep::Done(Some(file)))))
                                && observed_path(load,owner,name,root,current,initial,prior,path,trace)) by {
                                assert(observed_path(load,owner,name,root,current,initial,before,hops,states));
                            }
                        }
                        Some((after,current,file,Ghost((before,hops,states))))
                    },
                    None=>None,
                };
            },
        }
    }
}

}
