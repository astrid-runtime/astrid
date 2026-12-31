//! Preserve owned read resources across actual cold file traversal.
use super::*;
#[path = "pooled_identity.rs"]
mod identity;
pub(crate) use identity::{retained_file_identity,identity_ready};
#[path = "pooled/header.rs"]
mod header;
pub(crate) use header::{cold_graph_from_arena,header_ready};
#[path = "pooled/ready.rs"]
pub(crate) mod ready;
verus! {
/// The next owned point-read slot fits a canonical record already on media.
/// This describes inputs only; it makes no claim about the selected read result.
#[verifier::opaque]
pub(crate) open spec fn point_ready<M,H,I>(media:&M,index:Map<ObjectId,crate::ArenaLocation>,
    id:ObjectId,format:crate::indexed_frame::Format,hash:H,identify:I,
    resources:crate::indexed_frame::PreparedReads) -> bool
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
{
    &&& index.contains_key(id)
    &&& resources.sizes().len()>0
    &&& forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e)
    &&& exists|source:crate::ObjectRecord|
        #[trigger] super::prepared_read::readable_source(media,id,index[id],format,hash,identify,source)
        && resources.sizes().last().0>=index[id].payload_len
        && resources.sizes().last().1>=source.contents().3.len()
}

/// Any nonempty retained prefix keeps the populated slot sizes prepared before startup.
#[verifier::spinoff_prover]
pub(crate) proof fn prepared_point_prefix<M,H,I>(media:&M,index:Map<ObjectId,crate::ArenaLocation>,
    id:ObjectId,source:crate::ObjectRecord,format:crate::indexed_frame::Format,hash:H,identify:I,
    initial:crate::indexed_frame::PreparedReads,remaining:crate::indexed_frame::PreparedReads,
    payload_bound:nat,reference_bound:nat)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires index.contains_key(id),
        super::prepared_read::readable_source(media,id,index[id],format,hash,identify,source),
        index[id].payload_len<=payload_bound,source.contents().3.len()<=reference_bound,
        super::prepared_preload::sized(initial,payload_bound,reference_bound),
        0<remaining.sizes().len()<=initial.sizes().len(),
        remaining.sizes()==initial.sizes().take(remaining.sizes().len() as int),
        forall|at:u64,e:M::Error| at<media.image().len() ==> !#[trigger] media.io_error(at,e),
    ensures point_ready(media,index,id,format,hash,identify,remaining),
{
    reveal(point_ready);
    let i=remaining.sizes().len() as int-1;
    assert(remaining.sizes().last()==remaining.sizes()[i]);
    assert(initial.sizes()[i].0>=payload_bound && initial.sizes()[i].1>=reference_bound);
    assert(exists|row:crate::ObjectRecord|
        #[trigger] super::prepared_read::readable_source(media,id,index[id],format,hash,identify,row)
        && remaining.sizes().last().0>=index[id].payload_len
        && remaining.sizes().last().1>=row.contents().3.len()) by {
        assert(super::prepared_read::readable_source(media,id,index[id],format,hash,identify,source));
    }
}

pub(crate) fn retained_owned_record<M,H,I>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,owner:&u64,id:ObjectId,
    format:crate::indexed_frame::Format,hash:H,identify:I,resources:crate::indexed_frame::PreparedReads,
) -> (out:Result<(crate::indexed_frame::PreparedReads,Option<crate::ObjectRecord>),()>)
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures recovered.records@.contains_key(id)
        && point_ready(&reader.file,index@,id,format,hash,identify,resources)
        ==> (out matches Ok((_,Some(_)))),
        out matches Ok((remaining,_)) ==> remaining.sizes()==resources.sizes()
            || remaining.sizes()==if resources.sizes().len()==0 {resources.sizes()} else {resources.sizes().drop_last()},
        recovered.records@.contains_key(id) && index@.contains_key(id) ==> (out matches Ok((remaining,_))
            ==> remaining.sizes()==if resources.sizes().len()==0 {resources.sizes()} else {resources.sizes().drop_last()}),
        out matches Ok((_,Some(row))) ==> recovered.records@.contains_key(id)
        && row.same_contents(&recovered.records@[id]),
{
    proof {reveal(point_ready);}
    if !recovered.records.contains_key(&id) || !index.contains_key(&id) { return Ok((resources,None)); }
    match crate::hosted_recovered_roots::pooled::cold_read_retained(recovered,reader,index,owner,id,format,hash,identify,resources) {
        Ok((remaining,Some(row))) => {
            let copy = row.owned_record();
            proof {
                assert forall|i:int| 0 <= i < copy.contents().3.len() implies
                    (#[trigger] copy.contents().3[i]).fields() == recovered.records@[id].contents().3[i].fields() by {
                    assert(copy.contents().3[i].fields() == row.contents().3[i].fields());
                };
                assert(copy.same_contents(&recovered.records@[id]));
            }
            Ok((remaining,Some(copy)))
        },
        Ok((remaining,None)) => Ok((remaining,None)),
        Err(_) => Err(()),
    }
}

pub(crate) fn retained_chunk_bytes<M,H,I>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    owner:&u64,id:ObjectId,version:ObjectFormatVersion,
    shape:child_range::RangeShape<()>,bounds:(u32,u32),
    format:crate::indexed_frame::Format,hash:H,identify:I,mut resources:crate::indexed_frame::PreparedReads,
) -> (out:Option<(crate::indexed_frame::PreparedReads,Vec<u8>)>)
    where M:crate::positional_read::Media,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures recovered.records@.contains_key(id)
        && point_ready(&reader.file,index@,id,format,hash,identify,resources)
        && chunk_range::valid(recovered.records@[id],version,shape.logical_bytes,shape.chunk_count,shape.tree_depth)
        && chunk_range::min_profile_bytes(shape.chunk_count,bounds.0,shape.ends_file)<=shape.logical_bytes
            <=chunk_range::max_profile_bytes(shape.chunk_count,bounds.1)
        ==> out.is_some(),
        out matches Some((remaining,_)) ==> remaining.sizes()==
            if resources.sizes().len()==0 {resources.sizes()} else {resources.sizes().drop_last()},
        out matches Some((_,bytes)) ==> recovered.records@.contains_key(id)
        && bytes@ == recovered.records@[id].contents().2
        && chunk_range::valid(recovered.records@[id],version,shape.logical_bytes,shape.chunk_count,shape.tree_depth),
{
    let ghost initial_sizes=resources.sizes();
    proof {reveal(point_ready);}
    if !recovered.records.contains_key(&id) || !index.contains_key(&id) { return None; }
    let (next_resources,row) = match crate::hosted_recovered_roots::pooled::cold_read_retained(
        recovered,reader,index,owner,id,format,hash,identify,resources,
    ) {
        Ok((remaining,Some(row))) => (remaining,row),
        _ => return None,
    };
    resources=next_resources;
    let chunk = match chunk_range::Chunk::admit_range(&row,version,&shape,bounds) {
        Ok(chunk) => chunk,
        Err(_) => return None,
    };
    let source = chunk.bytes();
    let mut bytes = Vec::new();
    let mut i = 0usize;
    while i < source.len()
        invariant i <= source.len(), bytes@ == source@.take(i as int),
            resources.sizes()==if initial_sizes.len()==0 {initial_sizes} else {initial_sizes.drop_last()},
        decreases source.len() - i,
    {
        bytes.push(source[i]);
        i += 1;
    }
    assert(bytes@ =~= source@);
    reveal(content_bytes);
    Some((resources,bytes))
}
#[verifier::spinoff_prover]
pub(crate) fn retained_content_tree<M,H,I>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    owner:&u64,id:ObjectId,version:ObjectFormatVersion,
    shape:child_range::RangeShape<()>,bounds:(u32,u32),
    format:crate::indexed_frame::Format,hash:H,identify:I,mut resources:crate::indexed_frame::PreparedReads,
) -> (out:Option<(crate::indexed_frame::PreparedReads,Vec<u8>)>)
    where M:crate::positional_read::Media,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures shape.tree_depth==0 && recovered.records@.contains_key(id)
        && point_ready(&reader.file,index@,id,format,hash,identify,resources)
        && chunk_range::valid(recovered.records@[id],version,shape.logical_bytes,shape.chunk_count,shape.tree_depth)
        && chunk_range::min_profile_bytes(shape.chunk_count,bounds.0,shape.ends_file)<=shape.logical_bytes
            <=chunk_range::max_profile_bytes(shape.chunk_count,bounds.1)
        ==> out.is_some(),
        out matches Some((_,bytes)) ==> bytes.len() == shape.logical_bytes
        && bytes@ == content_bytes(recovered.records@,id,shape.tree_depth as nat),
    decreases shape.tree_depth,
{
    hide(crate::hosted_recovered_roots::retained);
    if shape.tree_depth == 0 {
        return retained_chunk_bytes(recovered,reader,index,owner,id,version,shape,bounds,format,hash,identify,resources);
    }
    assert(vstd::std_specs::btree::btree_map_inv(&recovered.records)) by {
        reveal(crate::hosted_recovered_roots::retained);
    }
    if !recovered.records.contains_key(&id) || !index.contains_key(&id) { return None; }
    let (next_resources,row) = match crate::hosted_recovered_roots::pooled::cold_read_retained(recovered,reader,index,owner,id,format,hash,identify,resources) {
        Ok((remaining,Some(row))) => (remaining,row),
        _ => return None,
    };
    resources=next_resources;
    let capacity = child_range::tree_capacity(shape.tree_depth-1);
    let children = match child_range::admit_tree(&row,version,&shape,child_range::FANOUT,capacity,bounds) {
        Ok(children) => children,
        Err(_) => return None,
    };
    reveal_with_fuel(child_bytes,1);
    let mut bytes = Vec::new();
    let mut i = 0usize;
    while i < children.len()
        invariant i <= children.len(), shape.tree_depth > 0,
            vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
            crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
            vstd::std_specs::btree::btree_map_inv(index),
            recovered.records@.contains_key(id),
            forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
            forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
            row.same_contents(&recovered.records@[id]),
            children.len() == row.contents().3.len(),
            forall|k:int| 0 <= k < children.len() ==> (#[trigger] children@[k]).0 == row.contents().3[k].fields().1,
            bytes@ == child_bytes(recovered.records@,row.contents().3,(shape.tree_depth-1) as nat,i as int),
        decreases children.len()-i,
    {
        let (child,length,count) = children[i];
        let child_shape = child_range::RangeShape {
            logical_bytes:length,chunk_count:count,tree_depth:shape.tree_depth-1,
            profile:(),ends_file:shape.ends_file && i+1 == children.len(),
        };
        let (remaining,part) = retained_content_tree(recovered,reader,index,owner,child,version,child_shape,bounds,format,hash,identify,resources)?;
        resources=remaining;
        if bytes.len() > usize::MAX - part.len() { return None; }
        let ghost previous = bytes@;
        let mut j = 0usize;
        while j < part.len()
            invariant j <= part.len(), bytes.len() <= usize::MAX - (part.len()-j),
                bytes@ == previous + part@.take(j as int),
            decreases part.len()-j,
        {
            bytes.push(part[j]);
            j += 1;
        }
        assert(bytes@ =~= previous + part@);
        reveal_with_fuel(child_bytes,1);
        i += 1;
    }
    reveal(content_bytes);
    reveal_with_fuel(child_bytes,1);
    proof {
        same_child_bytes(recovered.records@,row.contents().3,recovered.records@[id].contents().3,(shape.tree_depth-1) as nat,row.contents().3.len() as int);
    }
    if bytes.len() as u64 != shape.logical_bytes { return None; }
    Some((resources,bytes))
}

/// Interpret the actual descriptor parse result, without running a second parser.
#[verifier::spinoff_prover]
proof fn descriptor_result<P,E,F>(record:&crate::ObjectRecord,version:ObjectFormatVersion,
    header:crate::file_wire::Header,profile:F,result:Result<(P,u64,u64,Option<ObjectId>),crate::file_wire::Error<E>>)
    where F:FnOnce(u32,u32,u32,u64)->Result<P,E>,
    requires crate::file_wire::supported_descriptor(*record,version,header),
        forall|a:u32,b:u32,c:u32,d:u64| #[trigger] profile.requires((a,b,c,d)),
        forall|e:E| !#[trigger] profile.ensures((header.minimum,header.average,header.maximum,header.seed),Err(e)),
        match result {
            Ok((bounds,length,count,content))=>exists|got:crate::file_wire::Header|
                #[trigger] got.wire()==record.contents().2 && got.logical==length && got.chunks==count
                && profile.ensures((got.minimum,got.average,got.maximum,got.seed),Ok(bounds))
                && (length>0 ==> (count==1)==(length<=got.maximum)),
            Err(crate::file_wire::Error::Invalid(_))=>!exists|h:crate::file_wire::Header|
                #[trigger] crate::file_wire::supported_descriptor(*record,version,h),
            Err(crate::file_wire::Error::Profile(e))=>crate::file_wire::profile_refused(*record,profile,e),
        },
    ensures result matches Ok((bounds,length,count,content)) && length==header.logical && count==header.chunks
        && profile.ensures((header.minimum,header.average,header.maximum,header.seed),Ok(bounds)),
{
    match result {
        Ok((bounds,length,count,content))=>{
            let got=choose|got:crate::file_wire::Header| #[trigger] got.wire()==record.contents().2
                && got.logical==length && got.chunks==count
                && profile.ensures((got.minimum,got.average,got.maximum,got.seed),Ok(bounds))
                && (length>0 ==> (count==1)==(length<=got.maximum));
            crate::file_wire::same_header(header,got);
        },
        Err(crate::file_wire::Error::Invalid(reason))=>{
            assert(result==Err(crate::file_wire::Error::Invalid(reason)));
            assert(!exists|h:crate::file_wire::Header| #[trigger] crate::file_wire::supported_descriptor(*record,version,h));
            assert(exists|h:crate::file_wire::Header| #[trigger] crate::file_wire::supported_descriptor(*record,version,h)) by {
                assert(crate::file_wire::supported_descriptor(*record,version,header));
            }
            assert(false);
        },
        Err(crate::file_wire::Error::Profile(e))=>{
            let got=choose|got:crate::file_wire::Header| got.wire()==record.contents().2
                && #[trigger] profile.ensures((got.minimum,got.average,got.maximum,got.seed),Err(e));
            crate::file_wire::same_header(header,got);
            assert(false);
        },
    }
}

/// The selected one-chunk file is described by its stored descriptor and chunk.
#[verifier::opaque]
pub(crate) open spec fn small_file_ready<M,H,I>(media:&M,index:Map<ObjectId,crate::ArenaLocation>,
    records:Map<ObjectId,crate::ObjectRecord>,file:ObjectId,version:ObjectFormatVersion,
    format:crate::indexed_frame::Format,hash:H,identify:I,resources:crate::indexed_frame::PreparedReads) -> bool
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
{
    &&& records.contains_key(file)
    &&& point_ready(media,index,file,format,hash,identify,resources)
    &&& exists|h:crate::file_wire::Header| #[trigger] crate::file_wire::supported_descriptor(records[file],version,h)
        && h.logical>0 && h.chunks==1
        && h.minimum==crate::file_wire::V1_MINIMUM && h.average==crate::file_wire::V1_AVERAGE
        && h.maximum==crate::file_wire::V1_MAXIMUM && h.seed==crate::file_wire::V1_SEED
        && ({let chunk=records[file].contents().3[0].fields().1;
            &&& records.contains_key(chunk)
            &&& chunk_range::valid(records[chunk],version,h.logical,1,0)
            &&& forall|remaining:crate::indexed_frame::PreparedReads|
                remaining.sizes()==resources.sizes().drop_last() ==>
                    #[trigger] point_ready(media,index,chunk,format,hash,identify,remaining)
        })
}

/// Decode once with the runtime's existing file-profile policy.
#[verifier::spinoff_prover]
fn parse_file_profile(row:&crate::ObjectRecord,version:ObjectFormatVersion)
    -> (parsed:Result<((u32,u32),u64,u64,Option<ObjectId>),crate::file_wire::Error<u8>>)
    ensures parsed matches Ok((bounds,length,count,content)) ==> {
        &&& crate::file_wire::file_record(*row,version)
        &&& exists|h:crate::file_wire::Header| #[trigger] h.wire()==row.contents().2
            && h.logical==length && h.chunks==count
        &&& if length==0 {count==0 && content.is_none() && row.contents().3.len()==0}
            else {count>0 && row.contents().3.len()==1 && content==Some(row.contents().3[0].fields().1)}
    },
        forall|h:crate::file_wire::Header| #[trigger] crate::file_wire::supported_descriptor(*row,version,h)
            && crate::file_wire::kv_profile_fields(h.minimum,h.average,h.maximum,h.seed)
            ==> (parsed matches Ok((bounds,length,count,content)) && length==h.logical && count==h.chunks
                && bounds==(h.minimum,h.maximum)),
{
    let profile = |minimum:u32,average:u32,maximum:u32,seed:u64| -> (out:Result<(u32,u32),u8>)
        ensures out matches Ok(bounds) ==> bounds==(minimum,maximum),
            (out is Err) == (minimum < 64 || minimum > 1_048_576 || average < 256 || average > 4_194_304
                || maximum < 1024 || maximum > 16_777_216 || minimum >= average || average >= maximum
                || (average & average.wrapping_sub(1)) != 0),
    {
        if minimum < 64 || minimum > 1_048_576 || average < 256 || average > 4_194_304
            || maximum < 1024 || maximum > 16_777_216 || minimum >= average || average >= maximum
            || (average & average.wrapping_sub(1)) != 0 { Err(0) }
        else { Ok((minimum,maximum)) }
    };
    let parsed=crate::file_wire::parse(row,version,profile);
    proof {
        assert forall|h:crate::file_wire::Header| #[trigger] crate::file_wire::supported_descriptor(*row,version,h)
            && crate::file_wire::kv_profile_fields(h.minimum,h.average,h.maximum,h.seed)
            implies (parsed matches Ok((bounds,length,count,content)) && length==h.logical && count==h.chunks
                && bounds==(h.minimum,h.maximum)) by {
            assert((65536u32 & 65536u32.wrapping_sub(1))==0) by(bit_vector);
            assert((h.average & h.average.wrapping_sub(1))==0);
            assert forall|e:u8| !#[trigger] profile.ensures((h.minimum,h.average,h.maximum,h.seed),Err(e)) by {
                assert(h.minimum==16384 && h.average==65536 && h.maximum==262144);
            }
            descriptor_result(row,version,h,profile,parsed);
        }
    }
    parsed
}

#[verifier::spinoff_prover]
pub(crate) fn retained_file_bytes<M,H,I>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    owner:&u64,file:ObjectId,version:ObjectFormatVersion,
    format:crate::indexed_frame::Format,hash:H,identify:I,mut resources:crate::indexed_frame::PreparedReads,
) -> (out:Option<(crate::indexed_frame::PreparedReads,Vec<u8>)>)
    where M:crate::positional_read::Media,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures small_file_ready(&reader.file,index@,recovered.records@,file,version,format,hash,identify,resources)
        ==> out.is_some(),
        out.is_some() ==> recovered.records@.contains_key(file)
        && crate::file_wire::file_record(recovered.records@[file],version)
        && file_bytes(recovered.records@,file,out->Some_0.1@),
{
    let ghost initial_resources=resources;
    proof {reveal(small_file_ready);reveal(point_ready);}
    if !recovered.records.contains_key(&file) || !index.contains_key(&file) { return None; }
    let (next_resources,row) = match crate::hosted_recovered_roots::pooled::cold_read_retained(recovered,reader,index,owner,file,format,hash,identify,resources) {
        Ok((remaining,Some(row))) => (remaining,row),
        _ => return None,
    };
    resources=next_resources;
    let ghost retained_record = recovered.records@[file];
    let parsed=parse_file_profile(&row,version);
    proof {
        if small_file_ready(&reader.file,index@,recovered.records@,file,version,format,hash,identify,initial_resources) {
            let h=choose|h:crate::file_wire::Header| #[trigger] crate::file_wire::supported_descriptor(retained_record,version,h)
                && h.logical>0 && h.chunks==1
                && h.minimum==crate::file_wire::V1_MINIMUM && h.average==crate::file_wire::V1_AVERAGE
                && h.maximum==crate::file_wire::V1_MAXIMUM && h.seed==crate::file_wire::V1_SEED
                && ({let chunk=retained_record.contents().3[0].fields().1;
                    &&& recovered.records@.contains_key(chunk)
                    &&& chunk_range::valid(recovered.records@[chunk],version,h.logical,1,0)
                    &&& forall|remaining:crate::indexed_frame::PreparedReads|
                        remaining.sizes()==initial_resources.sizes().drop_last() ==>
                            #[trigger] point_ready(&reader.file,index@,chunk,format,hash,identify,remaining)
                });
            assert(crate::file_wire::supported_descriptor(*row,version,h));
            assert(crate::file_wire::kv_profile_fields(h.minimum,h.average,h.maximum,h.seed));
            assert(parsed matches Ok((bounds,length,count,content)) && length==h.logical && count==1
                && bounds==(h.minimum,h.maximum));
        }
    }
    let (bounds,length,count,content) = match parsed {
        Ok(decoded) => decoded,
        Err(_) => return None,
    };
    assert(crate::file_wire::file_record(recovered.records@[file],version));
    let ghost header = choose|h:crate::file_wire::Header| #[trigger] h.wire() == row.contents().2
        && h.logical == length && h.chunks == count;
    let Some(content) = content else {
        let bytes = Vec::new();
        reveal(file_bytes);
        assert(file_bytes(recovered.records@,file,bytes@));
        return Some((resources,bytes));
    };
    let (depth,_) = child_range::canonical_tiers(count);
    assert(recovered.records@[file].contents().3[0].fields().1 == content);
    assert(header.chunks <= child_range::tier_capacity(depth as nat));
    assert(depth == 0 || child_range::tier_capacity((depth-1) as nat) < header.chunks);
    let shape = child_range::RangeShape {
        logical_bytes:length,chunk_count:count,tree_depth:depth,profile:(),ends_file:true,
    };
    proof {
        if small_file_ready(&reader.file,index@,recovered.records@,file,version,format,hash,identify,initial_resources) {
            assert(count==1);
            assert(depth==0);
            assert(resources.sizes()==initial_resources.sizes().drop_last());
            assert(point_ready(&reader.file,index@,content,format,hash,identify,resources));
            assert(chunk_range::valid(recovered.records@[content],version,length,count,depth));
            assert(chunk_range::min_profile_bytes(count,bounds.0,true)<=length<=chunk_range::max_profile_bytes(count,bounds.1));
        }
    }
    let (remaining,bytes) = retained_content_tree(recovered,reader,index,owner,content,version,shape,bounds,format,hash,identify,resources)?;
    resources=remaining;
    proof {
        assert(header.wire() == retained_record.contents().2);
        assert(bytes@ == content_bytes(recovered.records@,content,depth as nat));
        assert(exists|d:nat| header.chunks <= child_range::tier_capacity(d)
            && (d == 0 || child_range::tier_capacity((d-1) as nat) < header.chunks)
            && bytes@ == content_bytes(recovered.records@,retained_record.contents().3[0].fields().1,d));
        reveal(file_bytes);
        assert(file_bytes(recovered.records@,file,bytes@));
    }
    Some((resources,bytes))
}

/// Select the first stored content edge, preserving native refusal semantics.
#[verifier::spinoff_prover]
fn content_reference(state:&crate::ObjectRecord) -> (out:Option<ObjectId>)
    ensures out matches Some(id) ==> exists|i:int| 0<=i<state.contents().3.len()
        && (#[trigger] state.contents().3[i]).fields()==(b"content"@,id,crate::ReferenceKind::Owns),
        state.contents().3.len()==1 && state.contents().3[0].fields().0==b"content"@
            && state.contents().3[0].fields().2 is Owns ==> out.is_some(),
{
    let refs=state.references();
    let mut i=0usize;
    while i<refs.len()
        invariant refs@==state.contents().3,i<=refs.len(),
            state.contents().3.len()==1 && state.contents().3[0].fields().0==b"content"@
                && state.contents().3[0].fields().2 is Owns ==> i==0,
        decreases refs.len()-i,
    {
        let edge=&refs[i];
        if edge.label_bytes()==b"content" {
            if !matches!(edge.kind(),crate::ReferenceKind::Owns) {return None;}
            let id=edge.target();
            assert(exists|j:int| 0<=j<state.contents().3.len()
                && (#[trigger] state.contents().3[j]).fields()==(b"content"@,id,crate::ReferenceKind::Owns)) by {
                assert(state.contents().3[i as int].fields()==(b"content"@,id,crate::ReferenceKind::Owns));
            }
            return Some(id);
        }
        i+=1;
    }
    None
}

/// Selected catalog layout is a stored owning content edge, not a lookup result.
#[verifier::opaque]
pub(crate) open spec fn single_catalog_state(records:Map<ObjectId,crate::ObjectRecord>,root:crate::RootState) -> bool {
    &&& records.contains_key(root.commit)
    &&& forall|edge:crate::ObjectReference| crate::header_graph::state_edge(records[root.commit])==Some(edge) ==> {
        &&& records.contains_key(edge.fields().1)
        &&& records[edge.fields().1].contents().3.len()==1
        &&& records[edge.fields().1].contents().3[0].fields().0==b"content"@
        &&& records[edge.fields().1].contents().3[0].fields().2 is Owns
    }
}

#[verifier::spinoff_prover]
pub(crate) fn retained_catalog_root<M,H,I>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    owner:&u64,version:ObjectFormatVersion,
    format:crate::indexed_frame::Format,hash:H,identify:I,resources:crate::indexed_frame::PreparedReads,
) -> (out:Option<(crate::indexed_frame::PreparedReads,ObjectId)>)
    where M:crate::positional_read::Media,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
    ensures recovered.history@.contains_key(*owner)
        && header_ready(&reader.file,index@,recovered.records@,recovered.history@[*owner].0,version,format,hash,identify,resources)
        && single_catalog_state(recovered.records@,recovered.history@[*owner].0)
        ==> out.is_some(),
        out matches Some((remaining,_)) ==> remaining.sizes()==
            if resources.sizes().len()<=1 {Seq::empty()} else {resources.sizes().drop_last().drop_last()},
        out matches Some((_,id)) ==> recovered.history@.contains_key(*owner)
        && owner_catalog(recovered.records@,recovered.history@[*owner].0,id),
{
    let ghost initial_sizes=resources.sizes();
    let ghost supported=recovered.history@.contains_key(*owner)
        && single_catalog_state(recovered.records@,recovered.history@[*owner].0);
    proof {reveal(single_catalog_state);}
    let (remaining,graph) = cold_graph_from_arena(recovered,owner,version,reader,index,format,hash,identify,resources)?;
    proof {
        if supported {
            same_selected_fields(recovered.records@[recovered.history@[*owner].0.commit].contents().3,
                graph.commit.contents().3,b"state"@,0,graph.commit.contents().3.len() as int);
            let edge=choose|edge:crate::ObjectReference|
                crate::header_graph::state_edge(recovered.records@[recovered.history@[*owner].0.commit])==Some(edge);
            assert(edge.fields().1==graph.state_id);
            assert(recovered.records@[graph.state_id].contents().3.len()==1);
            assert(graph.state.contents().3.len()==1);
            assert(graph.state.contents().3[0].fields().0==b"content"@);
            assert(graph.state.contents().3[0].fields().2 is Owns);
        }
    }
    let target=content_reference(&graph.state)?;
    proof {
        let i=choose|i:int| 0<=i<graph.state.contents().3.len()
            && graph.state.contents().3[i].fields()==(b"content"@,target,crate::ReferenceKind::Owns);
        assert(recovered.records@[graph.state_id].contents().3[i].fields()==(b"content"@,target,crate::ReferenceKind::Owns));
        same_selected_fields(graph.commit.contents().3,recovered.records@[recovered.history@[*owner].0.commit].contents().3,
            b"state"@,0,graph.commit.contents().3.len() as int);
        assert(owner_catalog(recovered.records@,recovered.history@[*owner].0,target));
    }
    Some((remaining,target))
}


/// Physical input conditions for the selected complete named-file cold read.
#[verifier::opaque]
pub(crate) open spec fn named_ready<M,H,I,D>(media:&M,index:Map<ObjectId,crate::ArenaLocation>,
    records:Map<ObjectId,crate::ObjectRecord>,root:crate::RootState,name:&crate::ContentName,
    graph_version:ObjectFormatVersion,version:ObjectFormatVersion,format:crate::indexed_frame::Format,
    hash:H,identify:I,decode:D,resources:crate::indexed_frame::PreparedReads) -> bool
    where M:crate::positional_read::Media,H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,D:Fn(&[u8])->Option<crate::ContentName>+Copy,
{
    &&& identity_ready(media,index,records,root,name,graph_version,format,hash,identify,decode,resources)
    &&& forall|catalog:ObjectId| #[trigger] owner_catalog(records,root,catalog) ==> {
        let file=records[catalog].contents().3[0].fields().1;
        forall|remaining:crate::indexed_frame::PreparedReads|
            remaining.sizes()==resources.sizes().drop_last().drop_last().drop_last() ==>
                #[trigger] small_file_ready(media,index,records,file,version,format,hash,identify,remaining)
    }
}

/// Recover identity and bytes through one resource-carrying arena view.
#[verifier::spinoff_prover]
pub(crate) fn recover_named_file<M,H,I,D>(
    recovered:&crate::hosted_recovered_roots::Loaded<u64>,
    reader:&crate::read_admission::Reader<M>,
    index:&std::collections::BTreeMap<ObjectId,crate::ArenaLocation>,
    owner:&u64,name:&crate::ContentName,graph_version:ObjectFormatVersion,version:ObjectFormatVersion,
    format:crate::indexed_frame::Format,hash:H,identify:I,decode:D,resources:crate::indexed_frame::PreparedReads,
) -> (out:Option<(crate::indexed_frame::PreparedReads,ObjectId,Vec<u8>)>)
    where M:crate::positional_read::Media,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        I:Fn(&crate::ObjectRecord)->[u8;32]+Copy,
        D:Fn(&[u8])->Option<crate::ContentName>+Copy,
    requires crate::hosted_recovered_roots::retained(recovered,reader.file.image(),index@,format.scheme),
        vstd::std_specs::btree::btree_map_inv(index),
        vstd::laws_cmp::obeys_cmp::<ObjectId>(),vstd::laws_cmp::obeys_cmp_concrete_eq::<ObjectId>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((format.magic,n,b)),
        forall|r:&crate::ObjectRecord| #[trigger] identify.requires((r,)),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|b:&[u8],key:crate::ContentName| #[trigger] decode.ensures((b,),Some(key)) ==>
            vstd::utf8::encode_utf8(key.spelling()) == b@,
    ensures recovered.history@.contains_key(*owner)
        && named_ready(&reader.file,index@,recovered.records@,recovered.history@[*owner].0,name,
            graph_version,version,format,hash,identify,decode,resources) ==> out.is_some(),
        out matches Some((_,file,bytes)) ==> file_bytes(recovered.records@,file,bytes@),
        out matches Some((_,file,bytes)) ==> recovered.history@.contains_key(*owner)
            && owner_file(recovered.records@,recovered.history@[*owner].0,name,file),
        out matches Some((_,file,bytes)) ==> (exists|leaf:ObjectId|
            recovered.records@.contains_key(leaf)
            && crate::hosted_catalog_charge::catalog_leaf_file(recovered.records@[leaf],name,file)),
{
    let ghost initial_resources=resources;
    proof {reveal(named_ready);}
    let (resources,catalog,leaf,file,path) = retained_file_identity(recovered,reader,index,owner,name,graph_version,format,hash,identify,decode,resources)?;
    proof {
        if recovered.history@.contains_key(*owner)
            && named_ready(&reader.file,index@,recovered.records@,recovered.history@[*owner].0,name,
                graph_version,version,format,hash,identify,decode,initial_resources) {
            assert(leaf==catalog);
            assert(crate::hosted_catalog_charge::catalog_leaf_file(recovered.records@[catalog],name,file));
            assert(file==recovered.records@[catalog].contents().3[0].fields().1);
            assert(resources.sizes()==initial_resources.sizes().drop_last().drop_last().drop_last());
            assert(small_file_ready(&reader.file,index@,recovered.records@,file,version,format,hash,identify,resources));
        }
    }
    let (resources,bytes) = retained_file_bytes(recovered,reader,index,owner,file,version,format,hash,identify,resources)?;
    assert(catalog_path(recovered.records@,name,catalog,leaf,path@));
    reveal(owner_file);
    assert(owner_file(recovered.records@,recovered.history@[*owner].0,name,file));
    Some((resources,file,bytes))
}
}
