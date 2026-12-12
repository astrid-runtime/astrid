//! Validate one immutable chunk and emit its requested file-offset interval.
use super::{ObjectClass, ObjectFormatVersion, ObjectId, ObjectKind, ObjectRecord};
use vstd::prelude::*;

verus! {
pub(super) struct Chunk<'a>(&'a [u8]);

pub(super) open spec fn valid(record: ObjectRecord, version: ObjectFormatVersion,
    length: u64, count: u64, depth: u32) -> bool {
    let r = record.contents();
    r.0 == ObjectKind::Chunk && r.1 == version.number() && r.5 == ObjectClass::Data
        && r.4 == 0 && r.3.len() == 0 && r.2.len() == length && count == 1 && depth == 0
}

impl<'a> Chunk<'a> {
    pub(super) closed spec fn payload(&self) -> Seq<u8> { self.0@ }

    pub(super) closed spec fn observed_bytes(&self) -> &'a [u8] { self.0 }

    pub(super) proof fn observed_payload(&self)
        ensures self.observed_bytes()@ == self.payload(),
    {}

    pub(super) fn from_record(record: &'a ObjectRecord, version: ObjectFormatVersion,
        length: u64, count: u64, depth: u32) -> (out: Option<Self>)
        ensures out.is_some() == valid(*record,version,length,count,depth),
            out matches Some(c) ==> c.payload() == record.contents().2,
    {
        let bytes = record.canonical_bytes();
        if !matches!(record.kind(), ObjectKind::Chunk) || record.format_version().get() != version.get()
            || !matches!(record.class(), ObjectClass::Data) || record.logical_bytes() != 0
            || !record.references().is_empty() || bytes.len() as u64 != length
            || count != 1 || depth != 0 {
            return None;
        }
        Some(Self(bytes))
    }

    /// Admit the exact immutable record under both its shape and file profile.
    pub(super) fn admit(record:&'a ObjectRecord,version:ObjectFormatVersion,length:u64,count:u64,
        depth:u32,bounds:(u32,u32),ends_file:bool) -> (out:Result<Self,AdmissionError>)
        ensures out.is_ok() == (valid(*record,version,length,count,depth)
            && min_profile_bytes(count,bounds.0,ends_file) <= length <= max_profile_bytes(count,bounds.1)),
            out matches Ok(chunk) ==> chunk.payload() == record.contents().2,
            (out is Err && out->Err_0 is InvalidRecord) <==> !valid(*record,version,length,count,depth),
    {
        let chunk = Self::from_record(record,version,length,count,depth).ok_or(AdmissionError::InvalidRecord)?;
        match profile_bounds(length,count,bounds.0,bounds.1,ends_file) {
            Ok(()) => Ok(chunk),
            Err(error) => Err(AdmissionError::Profile(error)),
        }
    }

    /// Admit a leaf using every field of its reconstructed range shape.
    pub(super) fn admit_range<P>(record:&'a ObjectRecord,version:ObjectFormatVersion,
        shape:&super::child_range::RangeShape<P>,bounds:(u32,u32)) -> (out:Result<Self,AdmissionError>)
        ensures out.is_ok() == (valid(*record,version,shape.logical_bytes,shape.chunk_count,shape.tree_depth)
            && min_profile_bytes(shape.chunk_count,bounds.0,shape.ends_file) <= shape.logical_bytes
                <= max_profile_bytes(shape.chunk_count,bounds.1)),
            out matches Ok(chunk) ==> chunk.payload() == record.contents().2,
            (out is Err && out->Err_0 is InvalidRecord) <==>
                !valid(*record,version,shape.logical_bytes,shape.chunk_count,shape.tree_depth),
    {
        Self::admit(record,version,shape.logical_bytes,shape.chunk_count,shape.tree_depth,bounds,shape.ends_file)
    }

    pub(super) fn bytes(&self) -> (out: &'a [u8])
        ensures out@ == self.payload(), out == self.observed_bytes(),
    { self.0 }
}

pub(super) enum AdmissionError { InvalidRecord, Profile(ProfileError) }

#[derive(Clone, Copy)]
pub(super) enum ProfileError { Overflow, Outside }

pub(super) open spec fn max_profile_bytes(count:u64,maximum:u32) -> int {
    count as int * maximum as int
}

pub(super) open spec fn min_profile_bytes(count:u64,minimum:u32,ends_file:bool) -> int {
    let complete = if ends_file && count > 0 {count as int-1} else {count as int};
    complete * (minimum as int - minimum as int % 2) + if ends_file {1int} else {0int}
}

/// Check the `FastCDC` byte bounds shared by leaves and inner-node children.
pub(super) fn profile_bounds(logical:u64,count:u64,minimum:u32,maximum:u32,ends_file:bool)
    -> (out:Result<(),ProfileError>)
    ensures
        out.is_ok() == (min_profile_bytes(count,minimum,ends_file) <= logical <= max_profile_bytes(count,maximum)
            && max_profile_bytes(count,maximum) <= u64::MAX && min_profile_bytes(count,minimum,ends_file) <= u64::MAX),
        (out is Err && out->Err_0 is Overflow) <==>
            max_profile_bytes(count,maximum) > u64::MAX || min_profile_bytes(count,minimum,ends_file) > u64::MAX,
{
    let upper = count.checked_mul(u64::from(maximum)).ok_or(ProfileError::Overflow)?;
    let complete = if ends_file { count.saturating_sub(1) } else { count };
    // FastCDC 2020 starts its two-byte loop at floor(minimum / 2).
    let effective_minimum = minimum.saturating_sub(minimum % 2);
    let mut lower = complete.checked_mul(u64::from(effective_minimum)).ok_or(ProfileError::Overflow)?;
    if ends_file {
        lower = lower.checked_add(1).ok_or(ProfileError::Overflow)?;
    }
    if logical < lower || logical > upper { return Err(ProfileError::Outside); }
    Ok(())
}

pub(super) enum RangeOutput<'a> { Buffer(&'a mut Vec<u8>), Count(usize) }

#[cfg(verus_keep_ghost)]
pub(super) ghost enum Output { Bytes(Seq<u8>), Count(nat) }

#[cfg(verus_keep_ghost)]
impl Output {
    pub(super) open spec fn written(self) -> nat {
        match self { Self::Bytes(bytes) => bytes.len(), Self::Count(n) => n }
    }
}

impl RangeOutput<'_> {
    pub(super) open spec fn snapshot(&self) -> Output {
        match self { Self::Buffer(buf) => Output::Bytes(buf@), Self::Count(n) => Output::Count(*n as nat) }
    }

    /// Release the traversal result against the actual output in either mode.
    pub(super) fn complete<T,E>(self_ref:&Self,expected:usize,result:T,mismatch:impl FnOnce()->E)
        -> (out:Result<T,E>)
        requires expected != self_ref.snapshot().written() ==> mismatch.requires(()),
        ensures if expected == self_ref.snapshot().written() { out == Ok(result) }
            else { out matches Err(error) && mismatch.ensures((),error) },
    {
        let written = match self_ref {
            Self::Buffer(bytes) => bytes.len(),
            Self::Count(written) => *written,
        };
        super::file_wire::complete_range(expected,written,result,mismatch)
    }

    /// Release boundary state only after any selected final validation succeeds.
    pub(super) fn validate_and_complete<T,E,Validate,Reject>(
        output:&Self,expected:usize,state:Option<T>,validate:Validate,mismatch:Reject,
    ) -> (out:Result<Option<T>,E>)
        where Validate:FnOnce(T)->Result<T,E>, Reject:FnOnce()->E,
        requires state matches Some(window) ==> validate.requires((window,)),
            expected != output.snapshot().written() ==> mismatch.requires(()),
        ensures match out {
            Ok(None) => state.is_none() && expected == output.snapshot().written(),
            Ok(Some(window)) => state matches Some(before) && validate.ensures((before,),Ok(window))
                && expected == output.snapshot().written(),
            Err(error) => (state matches Some(before) && validate.ensures((before,),Err(error)))
                || (expected != output.snapshot().written() && mismatch.ensures((),error)
                    && (state.is_none() || exists|after:T| #[trigger]
                        validate.ensures((state.unwrap(),),Ok(after)))),
        },
    {
        let validated = match state {
            Some(window) => Some(validate(window)?),
            None => None,
        };
        Self::complete(output,expected,validated,mismatch)
    }

    /// Publish only the delta of the successfully validated traversal window.
    pub(super) fn publish_range<T,D,E,Validate,Reject,Publish>(
        output:&Self,expected:usize,state:Option<T>,validate:Validate,mismatch:Reject,publish:Publish,empty:D,
    ) -> (out:Result<D,E>)
        where Validate:FnOnce(T)->Result<T,E>, Reject:FnOnce()->E, Publish:FnOnce(T)->D,
        requires state matches Some(window) ==> validate.requires((window,)),
            expected != output.snapshot().written() ==> mismatch.requires(()),
            forall|before:T,after:T| state == Some(before) && #[trigger] validate.ensures((before,),Ok(after))
                ==> publish.requires((after,)),
        ensures out matches Ok(delta) ==> expected == output.snapshot().written(),
            out.is_ok() && state.is_none() ==> out == Ok(empty),
            state.is_some() && out.is_ok() ==>
                (exists|after:T| #![trigger validate.ensures((state.unwrap(),),Ok(after)), publish.ensures((after,),out->Ok_0)]
                    validate.ensures((state.unwrap(),),Ok(after)) && publish.ensures((after,),out->Ok_0)),
    {
        let validated = Self::validate_and_complete(output,expected,state,validate,mismatch)?;
        assert(expected == output.snapshot().written());
        if let Some(window) = validated {
            let delta = publish(window);
            proof {
                assert(state.is_some());
                let before = state.unwrap();
                assert(validate.ensures((before,),Ok(window)));
                assert(publish.ensures((window,),delta));
                let published: Result<D,E> = Ok(delta);
                assert(published->Ok_0 == delta);
                assert(validate.ensures((state.unwrap(),),Ok(window)) && publish.ensures((window,),published->Ok_0));
                assert(exists|after:T| #![trigger validate.ensures((state.unwrap(),),Ok(after)), publish.ensures((after,),published->Ok_0)]
                    validate.ensures((state.unwrap(),),Ok(after)) && publish.ensures((after,),published->Ok_0));
            }
            Ok(delta)
        } else {
            assert(state.is_none());
            Ok(empty)
        }
    }

}

/// Apply the two cut tests in byte order, stopping at the first match.
pub(super) enum CutPair {
    First,
    Second,
    Continue(u64),
}

pub(super) open spec fn wrapping_sum(left:u64,right:u64) -> u64 {
    ((left as int + right as int) % (u64::MAX as int + 1)) as u64
}

pub(super) open spec fn cut_pair(hash:u64,first:u64,second:u64,mask:u64,seed:u64) -> CutPair {
    let first_hash = wrapping_sum(hash << 2,(first << 1) ^ (seed << 1));
    let second_hash = wrapping_sum(first_hash,second ^ seed);
    if first_hash & (mask << 1) == 0 { CutPair::First }
    else if second_hash & mask == 0 { CutPair::Second }
    else { CutPair::Continue(second_hash) }
}

pub(super) fn scan_cut_pair(hash:u64,first:u64,second:u64,mask:u64,seed:u64) -> (out:CutPair)
    ensures out == cut_pair(hash,first,second,mask,seed),
{
    let first_hash = (hash << 2).wrapping_add((first << 1) ^ (seed << 1));
    if first_hash & (mask << 1) == 0 {
        return CutPair::First;
    }
    let second_hash = first_hash.wrapping_add(second ^ seed);
    if second_hash & mask == 0 {
        CutPair::Second
    } else {
        CutPair::Continue(second_hash)
    }
}

/// Scan one mask phase and retain the state for the next phase when no cut matches.
pub(super) enum CutPhase {
    Found(usize),
    Continue(usize,u64),
}

#[verifier::opaque]
pub(super) open spec fn phase_result(
    start:usize,end:usize,hash:u64,mask:u64,seed:u64,gear:spec_fn(usize)->u64,out:CutPhase,
) -> bool {
    exists|states:Seq<u64>,entries:Seq<(u64,u64)>|
        #![trigger states[0], entries.len()]
        states.len() == entries.len()+1 && states[0] == hash
        && (forall|i:int| 0 <= i < entries.len() ==> {
            let pair=#[trigger] entries[i];
            &&& gear(((start+i)*2) as usize) == pair.0
            &&& gear(((start+i)*2+1) as usize) == pair.1
            &&& cut_pair(states[i],pair.0,pair.1,mask,seed) == CutPair::Continue(states[i+1])
        })
        && match out {
            CutPhase::Continue(index,after) => index == (if start < end {end} else {start})
                && index == start + entries.len() && after == states.last(),
            CutPhase::Found(offset) => {
                let index = start + entries.len();
                &&& index < end
                &&& (offset == index * 2 || offset == index * 2 + 1)
                &&& cut_pair(states.last(),gear((index*2) as usize),gear((index*2+1) as usize),mask,seed)
                    == if offset == index * 2 {CutPair::First} else {CutPair::Second}
            },
        }
}

#[allow(
    clippy::arithmetic_side_effects,
    reason = "Verus proves the pair offsets and loop increment fit in usize"
)]
pub(super) fn scan_cut_phase<Gear>(
    start:usize,end:usize,hash:u64,mask:u64,seed:u64,gear:Gear, Ghost(read):Ghost<spec_fn(usize)->u64>,
) -> (out:CutPhase)
    where Gear:Fn(usize)->u64,
    requires end <= usize::MAX / 2,
        forall|offset:usize| offset < 2 * end ==> #[trigger] gear.requires((offset,)),
        forall|offset:usize,value:u64| offset < 2 * end && #[trigger] gear.ensures((offset,),value) ==> value == read(offset),
    ensures phase_result(start,end,hash,mask,seed,read,out),
        out matches CutPhase::Found(offset) ==> offset < 2 * end,
{
    proof { reveal(phase_result); }
    let mut index = start;
    let mut current = hash;
    let ghost mut states = seq![hash];
    let ghost mut entries = Seq::<(u64,u64)>::empty();
    while index < end
        invariant start <= index, index <= if start < end {end} else {start},
            end <= usize::MAX / 2,
            states.len() == entries.len()+1, entries.len() == index-start,
            states[0] == hash, states.last() == current,
            forall|offset:usize| offset < 2 * end ==> #[trigger] gear.requires((offset,)),
            forall|offset:usize,value:u64| offset < 2 * end && #[trigger] gear.ensures((offset,),value) ==> value == read(offset),
            forall|i:int| 0 <= i < entries.len() ==> {
                let pair=#[trigger] entries[i];
                &&& read(((start+i)*2) as usize) == pair.0
                &&& read(((start+i)*2+1) as usize) == pair.1
                &&& cut_pair(states[i],pair.0,pair.1,mask,seed) == CutPair::Continue(states[i+1])
            },
        decreases end-index,
    {
        let offset = index * 2;
        let first = gear(offset);
        let second = gear(offset+1);
        let step = scan_cut_pair(current,first,second,mask,seed);
        match step {
            CutPair::First => {
                proof { reveal(phase_result); }
                return CutPhase::Found(offset);
            },
            CutPair::Second => {
                proof { reveal(phase_result); }
                return CutPhase::Found(offset+1);
            },
            CutPair::Continue(next) => {
                proof {
                    let prior = entries;
                    let previous = states;
                    entries = prior.push((first,second));
                    states = previous.push(next);
                    assert forall|i:int| 0 <= i < entries.len() implies {
                        let pair=#[trigger] entries[i];
                        &&& read(((start+i)*2) as usize) == pair.0
                        &&& read(((start+i)*2+1) as usize) == pair.1
                        &&& cut_pair(states[i],pair.0,pair.1,mask,seed) == CutPair::Continue(states[i+1])
                    } by {
                        if i < prior.len() {
                            assert(entries[i] == prior[i] && states[i] == previous[i] && states[i+1] == previous[i+1]);
                        }
                    }
                }
                current = next;
                index += 1;
            },
        }
    }
    CutPhase::Continue(index,current)
}

/// Read the gear-table entry for the same byte in the two concatenated slices.
pub(super) fn gear_at(left:&[u8],right:&[u8],table:&[u64;256],offset:usize) -> (out:u64)
    requires offset < left.len() + right.len(),
    ensures out == table@[(left@ + right@)[offset as int] as int],
{
    let byte = if offset < left.len() {
        left[offset]
    } else {
        right[offset.saturating_sub(left.len())]
    };
    table[byte as usize]
}

pub(super) open spec fn scan_result(
    minimum:usize,center:usize,remaining:usize,masks:(u64,u64),seed:u64,
    read:spec_fn(usize)->u64,out:usize,
) -> bool {
    if remaining <= minimum { out == remaining } else {
        phase_result(minimum/2,center/2,0,masks.0,seed,read,CutPhase::Found(out))
        || (exists|index:usize,hash:u64| #[trigger]
            phase_result(minimum/2,center/2,0,masks.0,seed,read,CutPhase::Continue(index,hash))
            && (phase_result(index,remaining/2,hash,masks.1,seed,read,CutPhase::Found(out))
                || (out == remaining && (exists|end:usize,after:u64| #[trigger]
                    phase_result(index,remaining/2,hash,masks.1,seed,read,CutPhase::Continue(end,after))))))
    }
}

/// Apply the two ordered masks, preserving the first phase's continuation state.
pub(super) fn scan_cut<Gear>(
    minimum:usize,center:usize,remaining:usize,masks:(u64,u64),seed:u64,gear:Gear,
    Ghost(read):Ghost<spec_fn(usize)->u64>,
) -> (out:usize)
    where Gear:Fn(usize)->u64 + Copy,
    requires center <= remaining,
        forall|offset:usize| offset < remaining ==> #[trigger] gear.requires((offset,)),
        forall|offset:usize,value:u64| offset < remaining && #[trigger] gear.ensures((offset,),value) ==> value == read(offset),
    ensures out <= remaining,
        scan_result(minimum,center,remaining,masks,seed,read,out),
{
    if remaining <= minimum {
        return remaining;
    }
    let (index, hash) = match scan_cut_phase(minimum/2,center/2,0,masks.0,seed,gear,Ghost(read)) {
        CutPhase::Found(offset) => return offset,
        CutPhase::Continue(index,hash) => (index,hash),
    };
    match scan_cut_phase(index,remaining/2,hash,masks.1,seed,gear,Ghost(read)) {
        CutPhase::Found(offset) => offset,
        CutPhase::Continue(_end,_after) => {
            proof {
                assert(phase_result(index,remaining/2,hash,masks.1,seed,read,CutPhase::Continue(_end,_after)));
            }
            remaining
        },
    }
}

pub(super) open spec fn profile_masks(average:u32,table:Seq<u64>) -> (u64,u64) {
    let bits = vstd::std_specs::bits::u32_trailing_zeros(average) as int;
    (table[bits+1],table[if bits == 0 {0} else {bits-1}])
}

/// Select the two normalization-level-one masks for the stored average.
pub(super) fn scan_masks(average:u32,table:&[u64;26]) -> (out:(u64,u64))
    requires 256 <= average <= 4_194_304,
    ensures out == profile_masks(average,table@),
{
    let exponent = average.trailing_zeros();
    proof {
        vstd::std_specs::bits::axiom_u32_trailing_zeros(average);
        assert(exponent < 32 && (average >> exponent) & 1 == 1);
        assert(average <= 4_194_304 && 22 < exponent < 32 ==> (average >> exponent) & 1 == 0)
            by (bit_vector);
    }
    let bits = exponent as usize;
    (table[bits.saturating_add(1)],table[bits.saturating_sub(1)])
}

/// Bound both scan phases by the combined slices and the profile's maximum.
pub(super) open spec fn bounded_length(length:int,limit:usize) -> usize {
    if length < limit { length as usize } else {limit}
}

fn scan_limits(left:usize,right:usize,average:usize,maximum:usize) -> (out:(usize,usize))
    ensures out.1 == bounded_length(left + right,maximum),
        out.0 == bounded_length(out.1 as int,average),
{
    let remaining = left.saturating_add(right).min(maximum);
    (average.min(remaining),remaining)
}

#[verifier::opaque]
pub(super) open spec fn byte_scan_result(
    left:Seq<u8>,right:Seq<u8>,table:Seq<u64>,sizes:(usize,usize,usize),
    masks:(u64,u64),seed:u64,out:usize,
) -> bool {
    let remaining = bounded_length(left.len() as int + right.len() as int,sizes.2);
    let center = bounded_length(remaining as int,sizes.1);
    scan_result(sizes.0,center,remaining,masks,seed,
        |offset:usize| table[(left + right)[offset as int] as int],out)
}

/// Scan the two slices in place using the gear value at each exact offset.
pub(super) fn scan_cut_bytes(
    left:&[u8],right:&[u8],table:&[u64;256],sizes:(usize,usize,usize),
    masks:(u64,u64),seed:u64,
) -> (out:usize)
    ensures out <= sizes.2, out <= left.len() + right.len(),
        left.len() + right.len() <= sizes.0 && left.len() + right.len() <= sizes.2
            ==> out == left.len() + right.len(),
        byte_scan_result(left@,right@,table@,sizes,masks,seed,out),
{
    let (minimum,average,maximum) = sizes;
    let (center,remaining) = scan_limits(left.len(),right.len(),average,maximum);
    let gear = |offset:usize| -> (value:u64)
        requires offset < remaining,
        ensures value == table@[(left@ + right@)[offset as int] as int],
    {
        gear_at(left,right,table,offset)
    };
    let offset = scan_cut(minimum,center,remaining,masks,seed,gear,
        Ghost(|offset:usize| table@[(left@ + right@)[offset as int] as int]));
    proof { reveal(byte_scan_result); }
    offset
}

/// A cut must end the left chunk. An interior cut also requires a right prefix.
pub(super) fn canonical_cut<Cut>(
    left:&[u8],right:&[u8],final_chunk:bool,cut:Cut,
) -> (out:bool)
    where Cut:FnOnce(&[u8],&[u8])->usize,
    requires left.len() > 0 && (final_chunk || right.len() > 0) ==> cut.requires((left,right)),
    ensures if left.len() == 0 || (!final_chunk && right.len() == 0) { !out }
        else { exists|offset:usize| #[trigger] cut.ensures((left,right),offset)
            && out == (offset == left.len()) },
{
    !left.is_empty() && (final_chunk || !right.is_empty()) && cut(left,right) == left.len()
}

pub(super) open spec fn byte_cut_result(
    left:Seq<u8>,right:Seq<u8>,final_chunk:bool,table:Seq<u64>,sizes:(usize,usize,usize),
    masks:(u64,u64),seed:u64,accepted:bool,
) -> bool {
    if left.len() == 0 || (!final_chunk && right.len() == 0) { !accepted }
    else { exists|offset:usize| #[trigger] byte_scan_result(left,right,table,sizes,masks,seed,offset)
        && accepted == (offset as int == left.len() as int) }
}

/// Validate the cut by applying the production byte scan to these exact slices.
pub(super) fn canonical_byte_cut(
    left:&[u8],right:&[u8],final_chunk:bool,table:&[u64;256],sizes:(usize,usize,usize),
    masks:(u64,u64),seed:u64,
) -> (out:bool)
    ensures byte_cut_result(left@,right@,final_chunk,table@,sizes,masks,seed,out),
{
    let cut = |a:&[u8],b:&[u8]| -> (offset:usize)
        ensures byte_scan_result(a@,b@,table@,sizes,masks,seed,offset),
    {
        scan_cut_bytes(a,b,table,sizes,masks,seed)
    };
    canonical_cut(left,right,final_chunk,cut)
}

/// The byte before the first selected chunk locates its immediate predecessor.
pub(super) fn left_boundary(start:u64) -> (out:Option<u64>)
    ensures out == if start == 0 { None } else { Some((start - 1) as u64) },
{
    start.checked_sub(1)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TreeStep {
    pub(super) tree:ObjectId,
    pub(super) child_index:u16,
    pub(super) child_count:u16,
}

/// Append the exact parent and child position carried by a point descent.
pub(super) fn push_tree_step(path:Vec<TreeStep>,tree:ObjectId,index:usize,count:usize)
    -> (out:Result<Vec<TreeStep>,Error>)
    ensures match out {
        Ok(next) => index <= u16::MAX && count <= u16::MAX
            && next@ == path@.push(TreeStep {tree,child_index:index as u16,child_count:count as u16}),
        Err(error) => error is Overflow && (index > u16::MAX || count > u16::MAX),
    },
{
    let Ok(child_index) = u16::try_from(index) else { return Err(Error::Overflow); };
    let Ok(child_count) = u16::try_from(count) else { return Err(Error::Overflow); };
    let mut next = path;
    next.push(TreeStep { tree,child_index,child_count });
    Ok(next)
}

pub(super) struct OffsetPosition<P> {
    pub(super) object:ObjectId,
    pub(super) shape:super::child_range::RangeShape<P>,
    pub(super) base:u64,
    pub(super) path:Vec<TreeStep>,
}

pub(super) enum OffsetStep<P> { Next(OffsetPosition<P>), Leaf(LoadedChunk) }

pub(super) open spec fn offset_history<P,R,E,Load,Step>(
    root:OffsetPosition<P>,target:u64,load:Load,step:Step,chunk:LoadedChunk,
    nodes:Seq<OffsetPosition<P>>,records:Seq<R>,
) -> bool
    where Load:Fn(ObjectId)->Result<R,E>, Step:Fn(OffsetPosition<P>,u64,R)->Result<OffsetStep<P>,E>,
{
    nodes.len() > 0 && nodes[0] == root && nodes.len() == records.len()
    && (forall|i:int| 0 <= i < nodes.len() ==> #[trigger] load.ensures((nodes[i].object,),Ok(records[i])))
    && (forall|i:int| 0 <= i < nodes.len()-1 ==> #[trigger]
        step.ensures((nodes[i],target,records[i]),Ok(OffsetStep::Next(nodes[i+1]))))
    && step.ensures((nodes.last(),target,records.last()),Ok(OffsetStep::Leaf(chunk)))
}

/// Walk a point lookup from the supplied root through each exact returned child.
pub(super) fn walk_offset<P,R,E,Load,Step>(
    root:OffsetPosition<P>,target:u64,load:Load,step:Step,
) -> (out:Result<LoadedChunk,E>)
    where Load:Fn(ObjectId)->Result<R,E>, Step:Fn(OffsetPosition<P>,u64,R)->Result<OffsetStep<P>,E>,
    requires forall|id:ObjectId| #[trigger] load.requires((id,)),
        forall|node:OffsetPosition<P>,record:R| #[trigger] load.ensures((node.object,),Ok(record))
            ==> step.requires((node,target,record)),
        forall|node:OffsetPosition<P>,record:R,next:OffsetPosition<P>|
            #[trigger] step.ensures((node,target,record),Ok(OffsetStep::Next(next)))
            ==> next.shape.tree_depth < node.shape.tree_depth,
    ensures out.is_ok() ==> (exists|nodes:Seq<OffsetPosition<P>>,records:Seq<R>| #[trigger]
        offset_history(root,target,load,step,out->Ok_0,nodes,records)),
{
    let mut current = root;
    let ghost mut nodes = seq![root];
    let ghost mut records = Seq::<R>::empty();
    loop
        invariant nodes.len() > 0, nodes[0] == root, nodes.last() == current, nodes.len() == records.len()+1,
            forall|i:int| 0 <= i < records.len() ==> #[trigger] load.ensures((nodes[i].object,),Ok(records[i])),
            forall|i:int| 0 <= i < records.len() ==> #[trigger]
                step.ensures((nodes[i],target,records[i]),Ok(OffsetStep::Next(nodes[i+1]))),
            forall|id:ObjectId| #[trigger] load.requires((id,)),
            forall|node:OffsetPosition<P>,record:R| #[trigger] load.ensures((node.object,),Ok(record))
                ==> step.requires((node,target,record)),
            forall|node:OffsetPosition<P>,record:R,next:OffsetPosition<P>|
                #[trigger] step.ensures((node,target,record),Ok(OffsetStep::Next(next)))
                ==> next.shape.tree_depth < node.shape.tree_depth,
        decreases current.shape.tree_depth,
    {
        let record = load(current.object)?;
        let action = step(current,target,record)?;
        proof {
            let prior = records;
            records = prior.push(record);
            assert forall|i:int| 0 <= i < records.len() implies #[trigger]
                load.ensures((nodes[i].object,),Ok(records[i])) by {
                if i < prior.len() { assert(records[i] == prior[i]); }
                else { assert(nodes[i] == current && records[i] == record); }
            }
            assert forall|i:int| 0 <= i < nodes.len()-1 implies #[trigger]
                step.ensures((nodes[i],target,records[i]),Ok(OffsetStep::Next(nodes[i+1]))) by {
                assert(records[i] == prior[i]);
            }
        }
        match action {
            OffsetStep::Leaf(chunk) => {
                proof {
                    let result:Result<LoadedChunk,E> = Ok(chunk);
                    assert(result->Ok_0 == chunk);
                    assert(records.last() == record);
                    assert(offset_history(root,target,load,step,result->Ok_0,nodes,records));
                }
                return Ok(chunk);
            },
            OffsetStep::Next(next) => {
                proof {
                    let prior = nodes;
                    nodes = prior.push(next);
                    assert forall|i:int| 0 <= i < records.len() implies #[trigger]
                        load.ensures((nodes[i].object,),Ok(records[i])) by { assert(nodes[i] == prior[i]); }
                    assert forall|i:int| 0 <= i < records.len() implies #[trigger]
                        step.ensures((nodes[i],target,records[i]),Ok(OffsetStep::Next(nodes[i+1]))) by {
                        if i+1 < prior.len() { assert(nodes[i] == prior[i] && nodes[i+1] == prior[i+1]); }
                        else { assert(nodes[i] == current && nodes[i+1] == next && records[i] == record); }
                    }
                }
                current = next;
            },
        }
    }
}

pub(super) struct OffsetChild<P> {
    pub(super) visit:super::child_range::Visit,
    pub(super) shape:super::child_range::RangeShape<P>,
    pub(super) path:Vec<TreeStep>,
}

/// Bind one neighbor descent to the exact covering row and extend its path.
pub(super) fn descend_at_offset<P:Copy>(
    children:&[(ObjectId,u64,u64)],tree:ObjectId,parent:super::child_range::RangeShape<P>,
    location:(u64,u64),path:Vec<TreeStep>,
) -> (out:Result<Option<OffsetChild<P>>,Error>)
    ensures out matches Ok(Some(child)) ==> {
        let visit = child.visit;
        &&& super::child_range::visit_position(children@,location.0,visit)
        &&& visit.base <= location.1 < visit.base + visit.length <= u64::MAX
        &&& child.shape.logical_bytes == visit.length && child.shape.chunk_count == visit.chunks
        &&& child.shape.tree_depth as int == if parent.tree_depth == 0 {0int} else {parent.tree_depth as int - 1}
        &&& child.shape.profile == parent.profile
        &&& child.shape.ends_file == (parent.ends_file && visit.index + 1 == children.len())
        &&& visit.index <= u16::MAX && children.len() <= u16::MAX
        &&& child.path@ == path@.push(TreeStep {tree,child_index:visit.index as u16,child_count:children.len() as u16})
    },
{
    let Some(visit) = super::child_range::at_offset(children,location.0,location.1)? else { return Ok(None); };
    let shape = super::child_range::offset_child(visit,parent,children.len());
    let path = push_tree_step(path,tree,visit.index,children.len())?;
    Ok(Some(OffsetChild {visit,shape,path}))
}

pub(super) enum OffsetStepError {
    Leaf(OffsetLeafError), Tree(super::child_range::TreeError), Overflow, NoChild, TerminalTree, Unsupported,
}

/// Dispatch the loaded record using the same checked leaf and tree admission as traversal.
pub(super) fn step_at_offset<P:Copy>(
    node:OffsetPosition<P>,target:u64,record:&ObjectRecord,version:ObjectFormatVersion,
    bounds:(u32,u32),fanout:usize,
) -> (out:Result<OffsetStep<P>,OffsetStepError>)
    ensures match out {
        Ok(OffsetStep::Leaf(chunk)) => valid(*record,version,node.shape.logical_bytes,node.shape.chunk_count,node.shape.tree_depth)
            && chunk.object == node.object && chunk.start == node.base && chunk.path == node.path
            && chunk.bytes@ == record.contents().2 && chunk.start <= target < chunk.start + chunk.bytes@.len(),
        Ok(OffsetStep::Next(next)) => {
            let rows = super::child_range::wire_rows(*record);
            &&& super::child_range::tree_record(*record,version)
            &&& next.shape.tree_depth < node.shape.tree_depth && next.shape.profile == node.shape.profile
            &&& (exists|visit:super::child_range::Visit| #[trigger] super::child_range::visit_position(rows,node.base,visit)
                && visit.base <= target < visit.base + visit.length
                && next.object == visit.object && next.base == visit.base
                && next.shape.logical_bytes == visit.length && next.shape.chunk_count == visit.chunks
                && next.path@ == node.path@.push(TreeStep {tree:node.object,child_index:visit.index as u16,child_count:rows.len() as u16}))
        },
        Err(_) => true,
    },
{
    let object = node.object;
    let shape = node.shape;
    let base = node.base;
    let path = node.path;
    match super::child_range::range_kind(record,shape.tree_depth) {
        super::child_range::RangeKind::Leaf => match admit_offset_leaf(record,version,&shape,bounds,object,(base,target),path) {
            Ok(chunk) => Ok(OffsetStep::Leaf(chunk)),
            Err(error) => Err(OffsetStepError::Leaf(error)),
        },
        super::child_range::RangeKind::Inner => {
            let capacity = super::child_range::tree_capacity(shape.tree_depth.saturating_sub(1));
            let rows = match super::child_range::admit_tree(record,version,&shape,fanout,capacity,bounds) {
                Ok(rows) => rows,
                Err(error) => return Err(OffsetStepError::Tree(error)),
            };
            let child = match descend_at_offset(&rows,object,shape,(base,target),path) {
                Ok(Some(child)) => child,
                Ok(None) => return Err(OffsetStepError::NoChild),
                Err(_) => return Err(OffsetStepError::Overflow),
            };
            assert(rows@ =~= super::child_range::wire_rows(*record));
            Ok(OffsetStep::Next(OffsetPosition {object:child.visit.object,shape:child.shape,base:child.visit.base,path:child.path}))
        },
        super::child_range::RangeKind::TerminalTree => Err(OffsetStepError::TerminalTree),
        super::child_range::RangeKind::Unsupported => Err(OffsetStepError::Unsupported),
    }
}

pub(super) struct FirstChunk {
    pub(super) start:u64,
    pub(super) prefix:Vec<u8>,
    pub(super) path:Vec<TreeStep>,
}

impl FirstChunk {
    /// Retain the exact first offset, path and bytes needed to validate a predecessor.
    pub(super) fn retain(start:u64,bytes:&[u8],path:Vec<TreeStep>) -> (out:Self)
        ensures out.start == start, out.path == path,
            out.prefix@ == bytes@.take(if bytes.len() < 2 {bytes.len() as int} else {2}),
    {
        let selected = neighbor_prefix(bytes);
        let mut prefix = Vec::with_capacity(selected.len());
        prefix.extend_from_slice(selected);
        Self { start,prefix,path }
    }
}

pub(super) struct LoadedChunk {
    pub(super) object:ObjectId,
    pub(super) start:u64,
    pub(super) bytes:Vec<u8>,
    pub(super) path:Vec<TreeStep>,
}

impl LoadedChunk {
    /// Carry exactly the observed payload into the next boundary check.
    pub(super) fn retain(object:ObjectId,start:u64,bytes:&[u8],path:Vec<TreeStep>) -> (out:Self)
        ensures out.object == object, out.start == start, out.bytes@ == bytes@, out.path == path,
    {
        let mut retained = Vec::with_capacity(bytes.len());
        retained.extend_from_slice(bytes);
        Self { object,start,bytes:retained,path }
    }

    pub(super) fn end(&self) -> (out:Option<u64>)
        ensures out == if self.start as int + self.bytes@.len() as int <= u64::MAX {
            Some((self.start as int + self.bytes@.len() as int) as u64)
        } else {None},
    {
        self.start.checked_add(u64::try_from(self.bytes.len()).ok()?)
    }
}

pub(super) enum OffsetLeafError { Admission(AdmissionError), Overflow, Outside }

/// Load a retained leaf only when its admitted payload covers the exact target byte.
pub(super) fn admit_offset_leaf<P>(
    record:&ObjectRecord,version:ObjectFormatVersion,shape:&super::child_range::RangeShape<P>,bounds:(u32,u32),
    object:ObjectId,location:(u64,u64),path:Vec<TreeStep>,
) -> (out:Result<LoadedChunk,OffsetLeafError>)
    ensures out matches Ok(chunk) ==> valid(*record,version,shape.logical_bytes,shape.chunk_count,shape.tree_depth)
        && min_profile_bytes(shape.chunk_count,bounds.0,shape.ends_file) <= shape.logical_bytes
            <= max_profile_bytes(shape.chunk_count,bounds.1)
        && chunk.object == object && chunk.start == location.0 && chunk.path == path
        && chunk.bytes@ == record.contents().2
        && location.0 <= location.1 < location.0 + chunk.bytes@.len() <= u64::MAX,
{
    let chunk = match Chunk::admit_range(record,version,shape,bounds) {
        Ok(chunk) => chunk,
        Err(error) => return Err(OffsetLeafError::Admission(error)),
    };
    let (base,target) = location;
    let Some(end) = base.checked_add(shape.logical_bytes) else { return Err(OffsetLeafError::Overflow); };
    if target < base || target >= end { return Err(OffsetLeafError::Outside); }
    Ok(LoadedChunk::retain(object,base,chunk.bytes(),path))
}

pub(super) enum AdjacentEdge {
    Found(ObjectId,u16,Ghost<int>),
    Inconsistent,
    SharedPath,
}

pub(super) open spec fn edge_at(left:Seq<TreeStep>,right:Seq<TreeStep>,at:int,tree:ObjectId,index:u16) -> bool {
    0 <= at < left.len() && at < right.len() && left[at] != right[at]
    && left[at].tree == tree && right[at].tree == tree && left[at].child_index == index
    && right[at].child_index == (if index == u16::MAX { index } else { (index+1) as u16 })
    && (forall|i:int| 0 <= i < at ==> #[trigger] left[i] == right[i])
}

/// Identify the first divergent pair of adjacent child slots in two chunk paths.
pub(super) fn adjacent_edge(left:&[TreeStep],right:&[TreeStep]) -> (out:AdjacentEdge)
    ensures match out {
        AdjacentEdge::Found(tree,index,at) => edge_at(left@,right@,at@,tree,index),
        AdjacentEdge::Inconsistent => exists|at:int| 0 <= at < left.len() && at < right.len()
            && #[trigger] left@[at] != right@[at]
            && (left@[at].tree != right@[at].tree || right@[at].child_index !=
                if left@[at].child_index == u16::MAX { u16::MAX } else { (left@[at].child_index+1) as u16 })
            && (forall|i:int| 0 <= i < at ==> #[trigger] left@[i] == right@[i]),
        AdjacentEdge::SharedPath => forall|i:int| 0 <= i < left.len() && i < right.len()
            ==> #[trigger] left@[i] == right@[i],
    },
{
    let end = left.len().min(right.len());
    let mut at = 0;
    while at < end
        invariant end == if left.len() < right.len() {left.len()} else {right.len()}, at <= end,
            forall|i:int| 0 <= i < at ==> #[trigger] left@[i] == right@[i],
        decreases end-at,
    {
        let prior = &left[at];
        let next = &right[at];
        let same_tree = prior.tree.same(&next.tree);
        if !same_tree || prior.child_index != next.child_index || prior.child_count != next.child_count {
            if same_tree && next.child_index == prior.child_index.saturating_add(1) {
                assert(edge_at(left@,right@,at as int,prior.tree,prior.child_index));
                return AdjacentEdge::Found(prior.tree,prior.child_index,Ghost(at as int));
            }
            return AdjacentEdge::Inconsistent;
        }
        assert(*prior == *next);
        at = at.saturating_add(1);
    }
    AdjacentEdge::SharedPath
}

/// Bind the observed prefix and selected edge to two contiguous chunk observations.
pub(super) fn observe_adjacent<'a,T,E,Accept,Reject>(
    left:(u64,&'a [u8],&[TreeStep]),right:(u64,&'a [u8],&[TreeStep]),accept:Accept,reject:Reject,
) -> (out:Result<T,E>)
    where Accept:FnOnce(ObjectId,u16,&'a [u8])->Result<T,E>, Reject:FnOnce(AdjacencyError)->E,
    requires forall|tree:ObjectId,index:u16,prefix:&'a [u8]| #[trigger] accept.requires((tree,index,prefix)),
        forall|error:AdjacencyError| #[trigger] reject.requires((error,)),
    ensures out.is_ok() ==> left.0 + left.1.len() == right.0,
        out.is_ok() ==> (exists|at:int,tree:ObjectId,index:u16,prefix:&'a [u8]| #![trigger
            edge_at(left.2@,right.2@,at,tree,index), accept.ensures((tree,index,prefix),out)]
            edge_at(left.2@,right.2@,at,tree,index)
            && prefix@ == right.1@.take(if right.1.len() < 2 {right.1.len() as int} else {2})
            && accept.ensures((tree,index,prefix),out)),
{
    let Ok(length) = u64::try_from(left.1.len()) else {
        return Err(reject(AdjacencyError::Overflow));
    };
    let Some(end) = left.0.checked_add(length) else { return Err(reject(AdjacencyError::Overflow)); };
    if end != right.0 { return Err(reject(AdjacencyError::Gap)); }
    match adjacent_edge(left.2,right.2) {
        AdjacentEdge::Found(tree,index,_at) => {
            let prefix = neighbor_prefix(right.1);
            let result = accept(tree,index,prefix);
            proof {
                assert(edge_at(left.2@,right.2@,_at@,tree,index));
                assert(accept.ensures((tree,index,prefix),result));
            }
            result
        },
        AdjacentEdge::Inconsistent => Err(reject(AdjacencyError::Inconsistent)),
        AdjacentEdge::SharedPath => Err(reject(AdjacencyError::SharedPath)),
    }
}

pub(super) enum AdjacencyError { Overflow, Gap, Inconsistent, SharedPath }

/// Advance the traversal window after any required adjacent-edge check succeeds.
pub(super) fn advance_window<E,Check>(
    first:Option<FirstChunk>,previous:Option<&LoadedChunk>,object:ObjectId,start:u64,
    bytes:&[u8],path:Vec<TreeStep>,check:Check,
) -> (out:Result<(Option<FirstChunk>,LoadedChunk),E>)
    where Check:FnOnce(&LoadedChunk,u64,&[u8],&Vec<TreeStep>)->Result<(),E>,
    requires previous matches Some(prior) ==> check.requires((prior,start,bytes,&path)),
    ensures out matches Ok((next_first,next_last)) ==>
        next_last.object == object && next_last.start == start && next_last.bytes@ == bytes@ && next_last.path == path,
        out matches Ok((next_first,_)) ==> match previous {
            Some(prior) => next_first == first && check.ensures((prior,start,bytes,&path),Ok(())),
            None => next_first matches Some(observed) && observed.start == start && observed.path@ == path@
                && observed.prefix@ == bytes@.take(if bytes.len() < 2 {bytes.len() as int} else {2}),
        },
        out matches Err(error) ==> previous matches Some(prior) && check.ensures((prior,start,bytes,&path),Err(error)),
{
    let first = if let Some(prior) = previous {
        check(prior,start,bytes,&path)?;
        first
    } else {
        let mut first_path = Vec::with_capacity(path.len());
        first_path.extend_from_slice(path.as_slice());
        Some(FirstChunk::retain(start,bytes,first_path))
    };
    Ok((first,LoadedChunk::retain(object,start,bytes,path)))
}

/// Finish the window in traversal order, using both retained observations.
pub(super) fn finish_window<S,E,First,Last,MissingFirst,MissingLast>(
    state:S,first:Option<FirstChunk>,last:Option<LoadedChunk>,
    check_first:First,check_last:Last,missing_first:MissingFirst,missing_last:MissingLast,
) -> (out:Result<S,E>)
    where First:FnOnce(S,FirstChunk)->Result<S,E>, Last:FnOnce(S,LoadedChunk)->Result<S,E>,
        MissingFirst:FnOnce()->E, MissingLast:FnOnce()->E,
    requires first.is_none() ==> missing_first.requires(()),
        first matches Some(observed) ==> check_first.requires((state,observed)),
        forall|next:S| first.is_some() && #[trigger] check_first.ensures((state,first.unwrap()),Ok(next))
            ==> match last { Some(observed) => check_last.requires((next,observed)),
                None => missing_last.requires(()) },
    ensures out.is_ok() ==> first.is_some() && last.is_some(),
        out.is_ok() ==> (exists|next:S| #![trigger check_first.ensures((state,first.unwrap()),Ok(next)),
            check_last.ensures((next,last.unwrap()),out)]
            check_first.ensures((state,first.unwrap()),Ok(next)) && check_last.ensures((next,last.unwrap()),out)),
{
    let first = first.ok_or_else(missing_first)?;
    let checked = check_first(state,first)?;
    let last = last.ok_or_else(missing_last)?;
    let result = check_last(checked,last);
    assert(check_first.ensures((state,first),Ok(checked)));
    assert(check_last.ensures((checked,last),result));
    result
}

pub(super) open spec fn has_neighbor(step:TreeStep,after:bool) -> bool {
    if after { step.child_index + 1 < step.child_count } else { step.child_index > 0 }
}

/// Find the deepest path segment with a sibling on the selected side.
pub(super) fn neighbor_edge(path:&[TreeStep],after:bool) -> (out:Option<(ObjectId,u16)>)
    ensures match out {
        Some((tree,index)) => exists|at:int| 0 <= at < path.len() && has_neighbor(#[trigger] path@[at],after)
            && tree == path@[at].tree
            && index == (if after {path@[at].child_index} else {(path@[at].child_index-1) as u16})
            && (forall|i:int| at < i < path.len() ==> !has_neighbor(#[trigger] path@[i],after)),
        None => forall|i:int| 0 <= i < path.len() ==> !has_neighbor(#[trigger] path@[i],after),
    },
{
    let mut remaining = path.len();
    while remaining > 0
        invariant remaining <= path.len(),
            forall|i:int| remaining <= i < path.len() ==> !has_neighbor(#[trigger] path@[i],after),
        decreases remaining,
    {
        let at = remaining.saturating_sub(1);
        let step = &path[at];
        let index = if after {
            if step.child_index.saturating_add(1) < step.child_count { Some(step.child_index) }
            else { None }
        } else if step.child_index > 0 {
            Some(step.child_index.saturating_sub(1))
        } else {
            None
        };
        if let Some(index) = index {
            assert(has_neighbor(path@[at as int],after));
            return Some((step.tree,index));
        }
        assert(!has_neighbor(path@[at as int],after));
        remaining = at;
    }
    None
}

/// Return the exact edge as newly verified only after its validation succeeds.
pub(super) fn verify_new_edge<Edge,E,Validate>(
    edge:Edge,known:bool,validate:Validate,
) -> (out:Result<Option<Edge>,E>)
    where Validate:FnOnce()->Result<(),E>,
    requires !known ==> validate.requires(()),
    ensures if known { out == Ok(None) } else {
        match out {
            Ok(Some(verified)) => verified == edge && validate.ensures((),Ok(())),
            Ok(None) => false,
            Err(error) => validate.ensures((),Err(error)),
        }
    },
{
    if known { return Ok(None); }
    validate()?;
    Ok(Some(edge))
}

/// The right boundary is either an interior edge or the end of the file.
pub(super) enum RightBoundary {
    Neighbor(u64),
    FinalChunk,
    None,
}

pub(super) fn right_boundary(end:u64,logical_bytes:u64,chunks:u64) -> (out:RightBoundary)
    ensures out == if end < logical_bytes { RightBoundary::Neighbor(end) }
        else if chunks > 1 { RightBoundary::FinalChunk } else { RightBoundary::None },
{
    if end < logical_bytes { RightBoundary::Neighbor(end) }
    else if chunks > 1 { RightBoundary::FinalChunk }
    else { RightBoundary::None }
}

/// `FastCDC`'s two-byte scan may inspect only this prefix of the next chunk.
pub(super) fn neighbor_prefix(bytes:&[u8]) -> (prefix:&[u8])
    ensures prefix@ == bytes@.take(if bytes.len() < 2 { bytes.len() as int } else { 2 }),
{
    let length = bytes.len().min(2);
    &bytes[..length]
}

pub(super) enum Error { Overflow, Outside }

pub(super) open spec fn begin(base:u64,start:u64) -> int {
    if start <= base { 0 } else { start - base }
}

pub(super) open spec fn limit(base:u64,end:u64,length:nat) -> int {
    if end <= base { 0 } else if end-base < length { end-base } else { length as int }
}

pub(super) open spec fn appended(before:Output,after:Output,s:Seq<u8>) -> bool {
    match (before,after) {
        (Output::Bytes(a),Output::Bytes(b)) => b == a+s,
        (Output::Count(a),Output::Count(b)) => b == a+s.len(),
        _ => false,
    }
}

pub(super) open spec fn count_fits(prior:Output,n:int) -> bool {
    match prior { Output::Count(k) => k+n <= usize::MAX, Output::Bytes(_) => true }
}

/// Emit only an admitted chunk and preserve the original refusal.
pub(super) fn emit_admitted<'a,E,F>(admitted:Result<Chunk<'a>,E>,base:u64,start:u64,end:u64,
    output:&mut RangeOutput,observe:F) -> (out:Result<Result<usize,Error>,E>)
    where F:FnOnce(&'a [u8])->Result<(),E>,
    requires admitted matches Ok(chunk) ==> observe.requires((chunk.observed_bytes(),)),
    ensures
        admitted matches Err(error) ==> out == Err(error),
        !(out matches Ok(Ok(_))) ==> final(output).snapshot() == old(output).snapshot(),
        admitted matches Ok(chunk) ==> {
            &&& observe.ensures((chunk.observed_bytes(),),match out { Ok(_) => Ok(()), Err(error) => Err(error) })
            &&& (out matches Ok(Ok(n)) ==> {
                let lo = begin(base,start);
                let hi = limit(base,end,chunk.payload().len());
                &&& 0 <= lo <= hi <= chunk.payload().len() && n == hi-lo
                &&& appended(old(output).snapshot(),final(output).snapshot(),chunk.payload().subrange(lo,hi))
            })
        },
{
    match admitted {
        Ok(chunk) => emit_observed(&chunk,base,start,end,output,observe),
        Err(error) => Err(error),
    }
}

/// Run the boundary observer on the same immutable payload that is emitted.
pub(super) fn emit_observed<'a,E,F>(chunk:&Chunk<'a>,base:u64,start:u64,end:u64,
    output:&mut RangeOutput,observe:F) -> (out:Result<Result<usize,Error>,E>)
    where F:FnOnce(&'a [u8])->Result<(),E>,
    requires observe.requires((chunk.observed_bytes(),)),
    ensures
        out matches Ok(Ok(n)) ==> {
            let lo = begin(base,start);
            let hi = limit(base,end,chunk.payload().len());
            &&& 0 <= lo <= hi <= chunk.payload().len() && n == hi-lo
            &&& appended(old(output).snapshot(),final(output).snapshot(),chunk.payload().subrange(lo,hi))
        },
        !(out matches Ok(Ok(_))) ==> final(output).snapshot() == old(output).snapshot(),
        observe.ensures((chunk.observed_bytes(),),match out { Ok(_) => Ok(()), Err(error) => Err(error) }),
{
    let bytes = chunk.bytes();
    let observed = observe(bytes);
    let result = match observed {
        Ok(_unit) => {
            assert(observed == Ok(_unit));
            assert(_unit == ());
            Ok(emit(chunk,base,start,end,output))
        },
        Err(error) => {
            assert(observed == Err(error));
            Err(error)
        },
    };
    assert(observed == match result { Ok(_) => Ok(()), Err(error) => Err(error) });
    assert(observe.ensures((bytes,),observed));

    result
}

pub(super) fn emit(chunk: &Chunk, base:u64, start:u64, end:u64, output:&mut RangeOutput)
    -> (out:Result<usize,Error>)
    ensures ({
        let data = chunk.payload();
        let lo = begin(base,start);
        let hi = limit(base,end,data.len());
        &&& out.is_ok() == (base + data.len() <= u64::MAX && lo <= hi
            && count_fits(old(output).snapshot(),hi-lo))
        &&& match out {
            Ok(n) => base + data.len() <= u64::MAX && 0 <= lo <= hi <= data.len()
                && n == hi-lo && appended(old(output).snapshot(),final(output).snapshot(),data.subrange(lo,hi)),
            Err(_) => final(output).snapshot() == old(output).snapshot(),
        }
    }),
{
    let bytes = chunk.bytes();
    let length = u64::try_from(bytes.len()).map_err(|_| Error::Overflow)?;
    let extent = base.checked_add(length).ok_or(Error::Overflow)?;
    let lo = usize::try_from(start.saturating_sub(base)).map_err(|_| Error::Overflow)?;
    let hi = usize::try_from(end.min(extent).saturating_sub(base)).map_err(|_| Error::Overflow)?;
    if lo > hi || hi > bytes.len() { return Err(Error::Outside); }
    assert(lo == begin(base,start));
    assert(hi == limit(base,end,chunk.payload().len()));
    let selected = &bytes[lo..hi];
    let ghost prior = output.snapshot();
    match output {
        RangeOutput::Buffer(buffer) => {
            let ghost original = buffer@;
            assert(prior == Output::Bytes(original));
            buffer.extend_from_slice(selected);
            assert(buffer@ == original + selected@);
        },
        RangeOutput::Count(count) => {
            assert(prior == Output::Count(*count as nat));
            *count = count.checked_add(selected.len()).ok_or(Error::Overflow)?;
        }
    }
    assert(appended(prior, output.snapshot(),selected@));
    assert(selected@ =~= chunk.payload().subrange(lo as int,hi as int));
    Ok(selected.len())
}
}
