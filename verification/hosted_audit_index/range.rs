//! Audit key membership through captured storage range reads.
use vstd::prelude::*;
use vstd::string::StringSliceAdditionalSpecFns;

verus! {

/// A complete physical key for the requested audit prefix reaches the logical
/// scan with its entire logical suffix, including the session prefix.
proof fn scoped_index_retains_physical_key(
    namespace:&str,prefix:&str,full_prefix:&str,key:Seq<u8>,suffix:Seq<u8>,
)
    requires
        full_prefix.spec_bytes() == namespace.spec_bytes()+prefix.spec_bytes(),
        key == namespace.spec_bytes()+suffix,
        prefix.spec_bytes().len() <= suffix.len(),
        suffix.take(prefix.spec_bytes().len() as int) == prefix.spec_bytes(),
        vstd::utf8::is_char_boundary(key,namespace.spec_bytes().len() as int),
    ensures crate::audit_binding::projected_key(
        key,namespace.spec_bytes(),full_prefix.spec_bytes()) == Some(suffix),
{
    let ns = namespace.spec_bytes();
    let requested = prefix.spec_bytes();
    assert(key.take(ns.len() as int) =~= ns);
    assert(key.skip(ns.len() as int) =~= suffix);
    assert(key.take((ns.len()+requested.len()) as int) =~= full_prefix.spec_bytes()) by {
        assert forall|i:int| 0 <= i < ns.len()+requested.len() implies
            key.take((ns.len()+requested.len()) as int)[i] == full_prefix.spec_bytes()[i] by {
            if i >= ns.len() {
                assert(suffix[i-ns.len()] == requested[i-ns.len()]);
            }
        }
    }
}

/// The native read combinators carry a selected header and its derived
/// context together to a range scan. Capture failure never reaches the reader.
fn audit_range_at_captured_header<H,C,T,Capture,Context,Scan>(
    owner:u64,capture:Capture,context:Context,scan:Scan,
) -> (out:Result<T,u8>)
    where Capture:FnOnce(u64)->Result<H,u8>,Context:FnOnce(&H)->C,
        Scan:FnOnce(C,&H)->Result<T,u8>,
    requires capture.requires((owner,)),
        forall|header:&H| #[trigger] capture.ensures((owner,),Ok(*header))
            ==> context.requires((header,)),
        forall|header:&H,selected:C| #[trigger] capture.ensures((owner,),Ok(*header))
            && #[trigger] context.ensures((header,),selected) ==> scan.requires((selected,header)),
    ensures match out {
        Ok(rows) => exists|header:&H,selected:C|
            #[trigger] capture.ensures((owner,),Ok(*header))
            && #[trigger] context.ensures((header,),selected)
            && scan.ensures((selected,header),Ok(rows)),
        Err(error) => capture.ensures((owner,),Err(error))
            || exists|header:&H,selected:C|
                #[trigger] capture.ensures((owner,),Ok(*header))
                && #[trigger] context.ensures((header,),selected)
                && scan.ensures((selected,header),Err(error)),
    },
{
    let read = |header:&H| -> (result:Result<T,u8>)
        requires capture.ensures((owner,),Ok(*header)),
        ensures exists|selected:C| #[trigger] context.ensures((header,),selected)
            && scan.ensures((selected,header),result),
    {
        crate::root_capture::with_context(header,context,scan)
    };
    crate::root_capture::with_header(owner,capture,read)
}

/// The durable read retry loop and owned-record adapter preserve the
/// captured address on both a cache hit and a terminal backing read.
fn read_captured_audit_object<S,Probe,Read>(
    owner:&u64,id:crate::ObjectId,state:S,probe:Probe,read:Read,
    Ghost(records):Ghost<Map<(u64,crate::ObjectId),crate::ObjectRecord>>,
) -> (out:Result<Option<crate::ObjectRecord>,u8>)
    where
        Probe:Fn(S,&u64,crate::ObjectId)->Result<(S,Option<std::sync::Arc<crate::ObjectRecord>>),u8>,
        Read:Fn(S,&u64,crate::ObjectId)->Result<(S,crate::read_admission::Attempt<std::sync::Arc<crate::ObjectRecord>>),u8>,
    requires forall|s:S| #[trigger] probe.requires((s,owner,id)),
        forall|s:S| #[trigger] read.requires((s,owner,id)),
        forall|before:S,after:S,row:std::sync::Arc<crate::ObjectRecord>|
            #[trigger] probe.ensures((before,owner,id),Ok((after,Some(row))))
            ==> records.get((*owner,id)) == Some(*row),
        forall|before:S,after:S,row:std::sync::Arc<crate::ObjectRecord>|
            #[trigger] read.ensures((before,owner,id),Ok((after,crate::read_admission::Attempt::Found(row))))
            ==> records.get((*owner,id)) == Some(*row),
        forall|before:S,after:S|
            #[trigger] read.ensures((before,owner,id),Ok((after,crate::read_admission::Attempt::Missing)))
            ==> !records.contains_key((*owner,id)),
    ensures match out {
        Ok(Some(owned)) => records.contains_key((*owner,id)) && owned.same_contents(&records[(*owner,id)]),
        Ok(None) => !records.contains_key((*owner,id)),
        Err(_) => true,
    },
{
    let shared = crate::read_admission::read_until_current(owner,id,state,probe,read);
    let ghost observed = shared;
    proof {
        match observed {
            Ok(Some(row)) => {
                if !records.contains_key((*owner,id)) || !row.same_contents(&records[(*owner,id)]) {
                    assert forall|before:S,after:S|
                        !#[trigger] probe.ensures((before,owner,id),Ok((after,Some(row)))) by {}
                    assert forall|before:S,after:S|
                        !#[trigger] read.ensures((before,owner,id),Ok((after,crate::read_admission::Attempt::Found(row)))) by {}
                    assert(false);
                }
            },
            Ok(None) => {
                if records.contains_key((*owner,id)) {
                    assert forall|before:S,after:S|
                        !#[trigger] read.ensures((before,owner,id),Ok((after,crate::read_admission::Attempt::Missing))) by {}
                    assert(false);
                }
            },
            Err(_) => {},
        }
    }
    crate::read_admission::owned_read(shared)
}

/// Bind a scheduled checkpoint page to its exact record in the captured
/// owner's backing view, and preserve an absent record as a scan error.
fn load_captured_audit_checkpoint<F,Load>(
    staged:&std::collections::BTreeMap<crate::ObjectId,crate::ObjectRecord>,
    owner:&u64,
    page:&crate::checkpoint_range::Page<crate::ObjectId,crate::checkpoint_totals::NodeTotals>,
    version:crate::ObjectFormatVersion,load:Load,validate:F,
    Ghost(records):Ghost<Map<(u64,crate::ObjectId),crate::ObjectRecord>>,
) -> (out:Result<crate::checkpoint_walk::Contents<crate::ObjectId,
        crate::checkpoint_totals::NodeTotals,crate::checkpoint_value::ValueSlot>,
    crate::checkpoint_record::ScheduledError<u8>>)
    where F:Fn(&[u8])->Result<(),u8>+Copy,
        Load:FnOnce(&u64,crate::ObjectId)->Result<Option<crate::ObjectRecord>,u8>,
    requires
        vstd::std_specs::btree::btree_map_inv(staged),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::checkpoint_totals::NodeTotals>(),
        staged@.dom().is_empty(),
        load.requires((owner,crate::checkpoint_page::object(*page))),
        forall|p:&u64,id:crate::ObjectId| #[trigger] load.ensures((p,id),Ok(None))
            ==> !records.contains_key((*p,id)),
        forall|p:&u64,id:crate::ObjectId,record:crate::ObjectRecord|
            #[trigger] load.ensures((p,id),Ok(Some(record)))
            ==> records.get((*p,id)) == Some(record),
        forall|key:&[u8]| #[trigger] validate.requires((key,)),
    ensures ({
        let address = (*owner,crate::checkpoint_page::object(*page));
        match out {
            Err(crate::checkpoint_record::ScheduledError::Source(error)) =>
                load.ensures((owner,address.1),Err(error))
                || (!records.contains_key(address) && error == 1u8),
            _ => records.contains_key(address)
                && crate::checkpoint_record::scheduled_result(page,&records[address],version,validate,out),
        }
    }),
{
    let result = crate::checkpoint_record::owner_page(staged,owner,page,version,load,
        |_:crate::ObjectId| -> (error:u8) ensures error == 1u8 { 1u8 },validate);
    let ghost id = crate::checkpoint_page::object(*page);
    proof {
        if let Err(crate::checkpoint_record::ScheduledError::Source(error)) = result {
            if !load.ensures((owner,id),Err(error)) {
                assert(load.ensures((owner,id),Ok(None)));
                assert(!records.contains_key((*owner,id)));
            }
        } else {
            let record = choose|r:crate::ObjectRecord| #[trigger] load.ensures((owner,id),Ok(Some(r)))
                && crate::checkpoint_record::scheduled_result(page,&r,version,validate,result);
            assert(records.get((*owner,id)) == Some(record));
        }
    }
    result
}

/// Drive the scheduled page decoder through the actual durable retry and
/// owned-read functions, preserving the source record's canonical fields.
pub(super) fn decode_durable_audit_checkpoint<S,Probe,Read,F>(
    staged:&std::collections::BTreeMap<crate::ObjectId,crate::ObjectRecord>,
    owner:&u64,
    page:&crate::checkpoint_range::Page<crate::ObjectId,crate::checkpoint_totals::NodeTotals>,
    id:crate::ObjectId,state:S,probe:Probe,read:Read,version:crate::ObjectFormatVersion,validate:F,
    Ghost(records):Ghost<Map<(u64,crate::ObjectId),crate::ObjectRecord>>,
) -> (out:Result<crate::checkpoint_walk::Contents<crate::ObjectId,
        crate::checkpoint_totals::NodeTotals,crate::checkpoint_value::ValueSlot>,
    crate::checkpoint_record::ScheduledError<u8>>)
    where
        Probe:Fn(S,&u64,crate::ObjectId)->Result<(S,Option<std::sync::Arc<crate::ObjectRecord>>),u8>,
        Read:Fn(S,&u64,crate::ObjectId)->Result<(S,crate::read_admission::Attempt<std::sync::Arc<crate::ObjectRecord>>),u8>,
        F:Fn(&[u8])->Result<(),u8>+Copy,
    requires
        vstd::std_specs::btree::btree_map_inv(staged),staged@.dom().is_empty(),
        vstd::laws_cmp::obeys_cmp::<crate::ObjectId>(),
        vstd::laws_cmp::obeys_cmp_concrete_eq::<crate::ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::ObjectId>(),
        vstd::laws_eq::obeys_concrete_eq::<crate::checkpoint_totals::NodeTotals>(),
        forall|key:&[u8]| #[trigger] validate.requires((key,)),
        id == crate::checkpoint_page::object(*page),
        ({
            &&& forall|s:S| #[trigger] probe.requires((s,owner,id))
            &&& forall|s:S| #[trigger] read.requires((s,owner,id))
            &&& forall|before:S,after:S,row:std::sync::Arc<crate::ObjectRecord>|
                #[trigger] probe.ensures((before,owner,id),Ok((after,Some(row))))
                ==> records.get((*owner,id)) == Some(*row)
            &&& forall|before:S,after:S,row:std::sync::Arc<crate::ObjectRecord>|
                #[trigger] read.ensures((before,owner,id),Ok((after,crate::read_admission::Attempt::Found(row))))
                ==> records.get((*owner,id)) == Some(*row)
            &&& forall|before:S,after:S|
                #[trigger] read.ensures((before,owner,id),Ok((after,crate::read_admission::Attempt::Missing)))
                ==> !records.contains_key((*owner,id))
        }),
    ensures ({
        let address = (*owner,crate::checkpoint_page::object(*page));
        out matches Ok(_) ==> exists|owned:crate::ObjectRecord|
            #[trigger] crate::checkpoint_record::scheduled_result(page,&owned,version,validate,out)
            && records.contains_key(address) && owned.same_contents(&records[address])
    }),
{
    let fetch = |p:&u64,key:crate::ObjectId| -> (result:Result<Option<crate::ObjectRecord>,u8>)
        requires p == owner, key == id,
        ensures match result {
            Ok(Some(owned)) => records.contains_key((*p,key)) && owned.same_contents(&records[(*p,key)]),
            Ok(None) => !records.contains_key((*p,key)),
            Err(_) => true,
        },
    {
        assert forall|s:S| #[trigger] probe.requires((s,p,key)) by {
            assert(probe.requires((s,owner,id)));
        }
        assert forall|s:S| #[trigger] read.requires((s,p,key)) by {
            assert(read.requires((s,owner,id)));
        }
        read_captured_audit_object(p,key,state,probe,read,Ghost(records))
    };
    let out = crate::checkpoint_record::owner_page(staged,owner,page,version,fetch,
        |_:crate::ObjectId| -> (error:u8) ensures error == 1u8 { 1u8 },validate);
    proof {
        if out.is_ok() {
            let owned = choose|r:crate::ObjectRecord| #[trigger] fetch.ensures((owner,id),Ok(Some(r)))
                && crate::checkpoint_record::scheduled_result(page,&r,version,validate,out);
            assert(records.contains_key((*owner,id)));
            assert(owned.same_contents(&records[(*owner,id)]));
        }
    }
    out
}

/// Carry a retained checkpoint or overlay key through the exact range
/// selection, overlay merge, text collection and audit scope projection.
fn scan_retained_audit_index_key<I,T,V,Read,Decode>(
    checkpoint:Option<I>,read:Read,overlay:Option<&std::sync::Arc<crate::traversal::Node>>,
    scope:&[u8],namespace:&str,prefix:&str,full_prefix:&str,
    Ghost(logical):Ghost<Seq<u8>>,
    Ghost(present):Ghost<spec_fn(crate::checkpoint_range::Page<I,T>)->bool>,
    decode:Decode,
) -> (out:Result<Vec<String>,u8>)
    where Read:Fn(crate::checkpoint_range::Page<I,T>)->Result<crate::checkpoint_walk::Contents<I,T,V>,u8>,
        Decode:Copy+Fn(&[u8])->Result<String,u8>,
    requires
        crate::hosted_checkpoint_walk::readable(read),
        crate::traversal::ordered(crate::traversal::deref_option(overlay)),
        vstd::laws_cmp::obeys_cmp::<Vec<u8>>(),
        vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        scope.len() < usize::MAX,
        forall|tail:&[u8]| #[trigger] decode.requires((tail,)),
        full_prefix.spec_bytes() == namespace.spec_bytes()+prefix.spec_bytes(),
        prefix.spec_bytes().len() <= logical.len(),
        logical.take(prefix.spec_bytes().len() as int) == prefix.spec_bytes(),
        vstd::utf8::is_char_boundary(namespace.spec_bytes()+logical,namespace.spec_bytes().len() as int),
        ({
            let address = scope@+seq![0u8]+(namespace.spec_bytes()+logical);
            let start = scope@+seq![0u8]+full_prefix.spec_bytes();
            match crate::traversal::lookup_spec(crate::traversal::deref_option(overlay),address) {
                Some(value) => value.is_some(),
                None => checkpoint matches Some(id)
                    && present(crate::checkpoint_range::Page::Root(id))
                    && forall|end:Seq<u8>| #[trigger] crate::encoding::exact_interval(start,end)
                        ==> crate::hosted_checkpoint_walk::image(read,present,address,start,end),
            }
        }),
    ensures out matches Ok(rows) ==> rows@.map_values(|k:String| vstd::utf8::encode_utf8(k@)).contains(logical),
{
    let (start,end,_) = crate::encoding::projection_range(scope,full_prefix.as_bytes());
    let ghost address = scope@+seq![0u8]+(namespace.spec_bytes()+logical);
    let ghost root = crate::traversal::deref_option(overlay);
    let mut keys = crate::hosted_checkpoint_walk::scan_interval(checkpoint,&start,&end,read)?;
    proof {
        assert(crate::encoding::matches_prefix(address,start@)) by {
            assert forall|i:int| 0 <= i < start.len() implies address[i] == #[trigger] start@[i] by {
                let base = scope.len()+1+namespace.spec_bytes().len();
                if i >= base {
                    assert(logical[i-base] == prefix.spec_bytes()[i-base]);
                }
            }
        }
        assert(crate::encoding::range_contains(start@,end@,address));
        if crate::traversal::lookup_spec(root,address).is_none() {
            assert(crate::hosted_checkpoint_walk::image(read,present,address,start@,end@));
            assert(keys.deep_view().get(address) == Some(true));
        }
    }
    crate::hosted_overlay_range::apply_snapshot(overlay,&start,&end,&mut keys);
    assert(keys.deep_view().get(address) == Some(true));
    collect_visible_audit_index_key(&keys,scope,namespace,prefix,full_prefix,Ghost(logical),decode)
}

/// Compose the hosted KV text collector with the audit scope projection.
/// A visible physical entry in the supplied range map reaches the caller
/// as the complete logical audit index key.
pub(super) fn collect_visible_audit_index_key<Decode>(
    keys:&std::collections::BTreeMap<Vec<u8>,bool>,storage_scope:&[u8],
    namespace:&str,prefix:&str,full_prefix:&str,Ghost(logical):Ghost<Seq<u8>>,
    decode:Decode,
) -> (out:Result<Vec<String>,u8>)
    where Decode:Copy+Fn(&[u8])->Result<String,u8>,
    requires
        vstd::std_specs::btree::btree_map_inv(keys),
        vstd::laws_cmp::obeys_cmp_deep_eq::<Vec<u8>>(),
        vstd::std_specs::btree::btree_map_wf(keys),
        vstd::std_specs::btree::key_obeys_cmp_spec::<Vec<u8>>(),
        storage_scope.len() < usize::MAX,
        forall|tail:&[u8]| #[trigger] decode.requires((tail,)),
        full_prefix.spec_bytes() == namespace.spec_bytes()+prefix.spec_bytes(),
        prefix.spec_bytes().len() <= logical.len(),
        logical.take(prefix.spec_bytes().len() as int) == prefix.spec_bytes(),
        vstd::utf8::is_char_boundary(namespace.spec_bytes()+logical,namespace.spec_bytes().len() as int),
        keys.deep_view().get(storage_scope@+seq![0u8]+(namespace.spec_bytes()+logical)) == Some(true),
    ensures out matches Ok(rows) ==> rows@.map_values(|k:String| vstd::utf8::encode_utf8(k@)).contains(logical),
{
    use vstd::std_specs::btree::increasing_seq;
    let strip = storage_scope.len().saturating_add(1);
    let physical = crate::key_projection::collect_text(keys,strip,decode,
        || -> (error:u8) ensures error == 1u8 { 1u8 })?;
    let ghost scoped_key = namespace.spec_bytes()+logical;
    let ghost address = storage_scope@+seq![0u8]+scoped_key;
    proof {
        crate::hosted_key_projection::visible(keys,address);
        let key = choose|key:Vec<u8>| #[trigger] keys@.get(key) == Some(true) && key@ == address;
        let seen = choose|seen:Seq<Vec<u8>>|
            seen.no_duplicates() && increasing_seq(seen) && seen.len() == physical.len()
            && (forall|k:Vec<u8>| #[trigger] seen.contains(k) == (keys@.get(k) == Some(true)))
            && (forall|i:int| 0 <= i < seen.len() ==> {
                let k = #[trigger] seen[i];
                strip <= k.len() && vstd::utf8::encode_utf8(physical@[i]@) == k@.skip(strip as int)
            });
        assert(seen.contains(key));
        let at = seen.index_of(key);
        assert(seen[at] == key);
        assert(address.skip(strip as int) =~= scoped_key);
        assert(vstd::utf8::encode_utf8(physical@[at]@) == scoped_key);
        scoped_index_retains_physical_key(namespace,prefix,full_prefix,scoped_key,logical);
        let render = crate::audit_binding::system_page_render(namespace,full_prefix);
        assert(render(physical@[at]) == Some(logical));
        filter_map_contains_at(physical@,render,at,logical);
    }
    Ok(crate::audit_binding::project_system_page(physical,namespace,full_prefix))
}

/// A matching persisted key in the backend response has its complete
/// logical suffix in the actual checked projection of that response.
fn project_index_snapshot(
    keys:Vec<String>,namespace:&str,prefix:&str,full_prefix:&str,position:usize,Ghost(suffix):Ghost<Seq<u8>>,
) -> (out:Vec<String>)
    requires
        position < keys.len(),
        full_prefix.spec_bytes() == namespace.spec_bytes()+prefix.spec_bytes(),
        vstd::utf8::encode_utf8(keys@[position as int]@) == namespace.spec_bytes()+suffix,
        prefix.spec_bytes().len() <= suffix.len(),
        suffix.take(prefix.spec_bytes().len() as int) == prefix.spec_bytes(),
        vstd::utf8::is_char_boundary(
            vstd::utf8::encode_utf8(keys@[position as int]@),namespace.spec_bytes().len() as int),
    ensures out@.map_values(|k:String| vstd::utf8::encode_utf8(k@)).contains(suffix),
{
    let ghost selected = keys@[position as int];
    let ghost source = keys@;
    let ghost render = crate::audit_binding::system_page_render(namespace,full_prefix);
    proof {
        scoped_index_retains_physical_key(namespace,prefix,full_prefix,
            vstd::utf8::encode_utf8(selected@),suffix);
        assert(render(selected) == Some(suffix));
        filter_map_contains_at(source,render,position as int,suffix);
    }
    crate::audit_binding::project_system_page(keys,namespace,full_prefix)
}

proof fn filter_map_contains_at<A,B>(
    input:Seq<A>,render:spec_fn(A)->Option<B>,index:int,value:B,
)
    requires 0 <= index < input.len(),render(input[index]) == Some(value),
    ensures input.filter_map(render).contains(value),
    decreases input.len(),
{
    let n = (input.len()-1) as int;
    let before = input.take(n);
    input.lemma_filter_map_take_succ(render,n);
    assert(input.take(n+1) =~= input);
    if index == n {
        let mapped = before.filter_map(render);
        let appended = mapped + seq![value];
        assert(appended[mapped.len() as int] == value);
        assert(appended.contains(value));
    } else {
        assert(before[index] == input[index]);
        filter_map_contains_at(before,render,index,value);
        match render(input[n]) {
            Some(last) => {
                let at = before.filter_map(render).index_of(value);
                assert((before.filter_map(render) + seq![last])[at] == value);
            },
            None => {},
        }
    }
}

}
