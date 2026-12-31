//! Select, decode, and collect the sessions in the audit indexes.
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::string::StringSliceAdditionalSpecFns;

verus! {
broadcast use vstd::std_specs::hash::group_hash_axioms;

pub(in super::super) const SESSION_CENSUS_NAMESPACES: [&str;3] =
    ["audit:session_index","audit:session_entries","audit:chain_heads"];

/// Select one census source, retaining its logical namespace.
pub(in super::super) fn session_census_namespace(index:usize) -> (namespace:&'static str)
    requires index < 3,
    ensures namespace == SESSION_CENSUS_NAMESPACES[index as int],
{
    SESSION_CENSUS_NAMESPACES[index]
}

/// A census key carries the session text before its first colon. Legacy
/// session keys may consist of the session text alone.
fn session_census_prefix(key:&str) -> (prefix:&str)
    ensures census_prefix_of(prefix.spec_bytes(),key.spec_bytes()),
{
    let bytes = key.as_bytes();
    let mut index = 0usize;
    while index < bytes.len()
        invariant
            index <= bytes.len(), bytes@ == key.spec_bytes(),
            forall|i:int| 0 <= i < index && vstd::utf8::is_char_boundary(key.spec_bytes(),i)
                ==> #[trigger] bytes@[i] != b':',
        decreases bytes.len() - index,
    {
        if bytes[index] == b':' && key.is_char_boundary(index) {
            let prefix = key.split_at(index).0;
            assert(census_prefix_of(prefix.spec_bytes(),key.spec_bytes()));
            return prefix;
        }
        index = index.saturating_add(1);
    }
    assert(key.spec_bytes().take(key.len() as int) =~= key.spec_bytes());
    key
}

/// Decode the session text in a census key, preserving legacy spellings.
pub(in super::super) fn session_census_id<E,Legacy:FnOnce(&[u8])->Result<[u8;16],E>>(
    key:&str,legacy:Legacy,
) -> (out:Result<[u8;16],E>)
    requires forall|text:&[u8]| census_prefix_of(text@,key.spec_bytes()) ==> legacy.requires((text,)),
    ensures forall|text:Seq<u8>,id:[u8;16]| census_prefix_of(text,key.spec_bytes())
            && #[trigger] astrid_core::uuid_text::spells(id@,text) ==> out == Ok(id),
{
    let prefix = session_census_prefix(key);
    let text = prefix.as_bytes();
    assert(text@ == prefix.spec_bytes());
    let out = astrid_core::uuid_text::decode_compatible(text,legacy);
    proof {
        assert forall|other:Seq<u8>,id:[u8;16]| census_prefix_of(other,key.spec_bytes())
            && #[trigger] astrid_core::uuid_text::spells(id@,other) implies out == Ok(id) by {
            census_prefix_unique(other,text@,key.spec_bytes());
        }
    }
    out
}

pub(in super::super) open spec fn census_prefix_of(prefix:Seq<u8>, key:Seq<u8>) -> bool {
    &&& prefix.len() <= key.len()
    &&& prefix == key.take(prefix.len() as int)
    &&& forall|i:int| 0 <= i < prefix.len() && vstd::utf8::is_char_boundary(key,i)
        ==> #[trigger] key[i] != b':'
    &&& prefix.len() < key.len() ==> key[prefix.len() as int] == b':'
        && vstd::utf8::is_char_boundary(key,prefix.len() as int)
}

proof fn census_prefix_unique(left:Seq<u8>,right:Seq<u8>,key:Seq<u8>)
    requires census_prefix_of(left,key), census_prefix_of(right,key),
    ensures left == right,
{
    if left.len() < right.len() {
        assert(key[left.len() as int] != b':');
    } else if right.len() < left.len() {
        assert(key[right.len() as int] != b':');
    }
}

/// Collect the sessions represented in all three supplied index sources.
pub(in super::super) fn census_sessions<Decode:Fn(&String)->Option<u128>>(
    legacy:&[String], indexed:&[String], heads:&[String], decode:Decode,
) -> (out:std::collections::HashSet<u128>)
    requires forall|key:&String| decode.requires((key,)),
        forall|key:&String,x:Option<u128>,y:Option<u128>|
            decode.ensures((key,),x) && decode.ensures((key,),y) ==> x == y,
    ensures vstd::std_specs::hash::hash_set_inv(&out),
        forall|id:u128| #[trigger] out@.contains(id) ==
            (census_decoded(legacy@,decode,id) || census_decoded(indexed@,decode,id)
                || census_decoded(heads@,decode,id)),
{
    let mut sessions = std::collections::HashSet::new();
    collect_census_source(legacy,&mut sessions,&decode);
    collect_census_source(indexed,&mut sessions,&decode);
    collect_census_source(heads,&mut sessions,&decode);
    sessions
}

pub(in super::super) open spec fn census_decoded<Decode:Fn(&String)->Option<u128>>(
    keys:Seq<String>,decode:Decode,id:u128,
) -> bool {
    exists|i:int| 0 <= i < keys.len() && #[trigger] decode.ensures((&keys[i],),Some(id))
}

fn collect_census_source<Decode:Fn(&String)->Option<u128>>(
    keys:&[String],sessions:&mut std::collections::HashSet<u128>,decode:&Decode,
)
    requires vstd::std_specs::hash::hash_set_inv(old(sessions)),
        forall|key:&String| decode.requires((key,)),
        forall|key:&String,x:Option<u128>,y:Option<u128>|
            decode.ensures((key,),x) && decode.ensures((key,),y) ==> x == y,
    ensures vstd::std_specs::hash::hash_set_inv(final(sessions)),
        forall|id:u128| #[trigger] final(sessions)@.contains(id) ==
            (old(sessions)@.contains(id) || census_decoded(keys@,*decode,id)),
{
    let ghost start = sessions@;
    let mut i = 0usize;
    while i < keys.len()
        invariant i <= keys.len(), vstd::std_specs::hash::hash_set_inv(sessions),
            forall|key:&String| decode.requires((key,)),
            forall|key:&String,x:Option<u128>,y:Option<u128>|
                decode.ensures((key,),x) && decode.ensures((key,),y) ==> x == y,
            forall|id:u128| #[trigger] sessions@.contains(id) ==
                (start.contains(id) || census_decoded(keys@.take(i as int),*decode,id)),
        decreases keys.len()-i,
    {
        let key = &keys[i];
        let result = decode(key);
        let ghost before = sessions@;
        if let Some(session) = result {
            sessions.insert(session);
        }
        assert forall|id:u128| #[trigger] sessions@.contains(id) ==
            (start.contains(id) || census_decoded(keys@.take(i as int+1),*decode,id)) by {
            let earlier = keys@.take(i as int);
            let next = keys@.take(i as int+1);
            assert(next =~= earlier.push(keys@[i as int]));
            if census_decoded(next,*decode,id) {
                let j = choose|j:int| 0 <= j < next.len()
                    && #[trigger] decode.ensures((&next[j],),Some(id));
                if j < i {
                    assert(next[j] == earlier[j]);
                    assert(census_decoded(earlier,*decode,id));
                } else {
                    assert(next[j] == keys@[i as int]);
                    assert(result == Some(id));
                }
            }
            if census_decoded(earlier,*decode,id) {
                let j = choose|j:int| 0 <= j < earlier.len()
                    && #[trigger] decode.ensures((&earlier[j],),Some(id));
                assert(next[j] == earlier[j]);
                assert(census_decoded(next,*decode,id));
            }
            if result == Some(id) {
                assert(next[i as int] == keys@[i as int]);
                assert(census_decoded(next,*decode,id));
            }
            assert(before.contains(id) == (start.contains(id) || census_decoded(earlier,*decode,id)));
        }
        i = i.saturating_add(1);
    }
    assert(keys@.take(i as int) =~= keys@);
}

}
