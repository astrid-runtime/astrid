//! Look up a root transition in WAL order within the original canonical journal.
use vstd::prelude::*;

verus! {

#[cfg(verus_keep_ghost)]
pub(super) type Frames = vstd::imap::IMap<u64,Seq<u8>>;

pub(super) trait Reader {
    type Error;
    spec fn frames(&self) -> Frames;

    /// Read one validated frame, preserving the captured end across the read.
    fn read(&mut self,at:u64,end:u64) -> (out:Result<Option<(u64,Vec<u8>)>,Self::Error>)
        requires at<=end,
        ensures final(self).frames()==old(self).frames(), match out {
            Ok(Some((next,bytes))) => old(self).frames().contains_key(at) &&
                bytes@==old(self).frames()[at] &&
                next==at as int+super::arena_frame::WIDTH+bytes.len() && next<=end,
            Ok(None) => at==end,
            Err(_) => true,
        };
}

pub(super) enum ReadError<E> { Media(E), Extent }

/// Convert a validated payload into the next cursor. Both hosted backends
/// and the physical proof adapter use this check, including at EOF.
pub(super) fn advance<E>(at:u64,end:u64,frame:Result<Option<Vec<u8>>,E>)
    -> (out:Result<Option<(u64,Vec<u8>)>,ReadError<E>>)
    ensures match out {
        Ok(Some((next,bytes))) => frame==Ok(Some(bytes)) &&
            next==at as int+super::arena_frame::WIDTH+bytes.len() && next<=end,
        Ok(None) => at==end && frame==Ok(None),
        Err(ReadError::Media(e)) => frame==Err(e),
        Err(ReadError::Extent) => match frame {
            Ok(None) => at!=end,
            Ok(Some(bytes)) => at as int+super::arena_frame::WIDTH+bytes.len()>end,
            Err(_) => false,
        },
    },
{
    match frame {
        Err(e) => Err(ReadError::Media(e)),
        Ok(None) => if at==end {Ok(None)} else {Err(ReadError::Extent)},
        Ok(Some(bytes)) => {
            let Some(payload)=at.checked_add(super::arena_frame::WIDTH as u64) else {return Err(ReadError::Extent);};
            let Some(next)=payload.checked_add(bytes.len() as u64) else {return Err(ReadError::Extent);};
            if next>end {return Err(ReadError::Extent);}
            Ok(Some((next,bytes)))
        },
    }
}

/// Positions visited up to the current cursor, with no prior matching frame.
pub(super) closed spec fn skipped(frames:Frames,path:Seq<u64>,start:u64,at:u64,needle:Seq<u8>) -> bool {
    &&& path.len()>0 && path.first()==start && path.last()==at
    &&& forall|i:int| 0<=i<path.len()-1 ==> {
        let pos=#[trigger] path[i];
        &&& frames.contains_key(pos) && frames[pos]!=needle
        &&& path[i+1]==pos as int+super::arena_frame::WIDTH+frames[pos].len()
    }
}

/// A supplied journal path identifies the first match when its preceding
/// frames differ and all its frame starts lie inside the captured prefix.
pub(super) closed spec fn known(frames:Frames,path:Seq<u64>,start:u64,at:u64,end:u64,needle:Seq<u8>) -> bool {
    &&& skipped(frames,path,start,at,needle) && frames.contains_key(at) && frames[at]==needle
    &&& at as int+super::arena_frame::WIDTH+needle.len()<=end
    &&& forall|i:int| 0<=i<path.len() ==> #[trigger] path[i]<end
}

/// Establish a search witness from the offsets and lengths of an emitted batch.
pub(super) proof fn certify_path(frames:Frames,path:Seq<u64>,start:u64,at:u64,end:u64,needle:Seq<u8>)
    requires path.len()>0,path.first()==start,path.last()==at,frames.contains_key(at),frames[at]==needle,
        at as int+super::arena_frame::WIDTH+needle.len()<=end,
        forall|i:int| 0<=i<path.len() ==> #[trigger] path[i]<end,
        forall|i:int| 0<=i<path.len()-1 ==> {
            let pos=#[trigger] path[i];
            frames.contains_key(pos) && frames[pos]!=needle &&
                path[i+1]==pos as int+super::arena_frame::WIDTH+frames[pos].len()
        },
    ensures known(frames,path,start,at,end,needle),
{}

proof fn shared_position(frames:Frames,left:Seq<u64>,right:Seq<u64>,start:u64,needle:Seq<u8>,i:int)
    requires skipped(frames,left,start,left.last(),needle), skipped(frames,right,start,right.last(),needle),
        0<=i<left.len(), i<right.len(),
    ensures left[i]==right[i],
    decreases i,
{
    if i>0 {
        shared_position(frames,left,right,start,needle,i-1);
        assert(left[i]==left[i-1] as int+super::arena_frame::WIDTH+frames[left[i-1]].len());
        assert(right[i]==right[i-1] as int+super::arena_frame::WIDTH+frames[right[i-1]].len());
    }
}

/// A completed search cannot miss a known match or return a later duplicate.
pub(super) proof fn first_match(frames:Frames,witness:Seq<u64>,observed:Seq<u64>,start:u64,
    wanted:u64,stop:u64,end:u64,needle:Seq<u8>,found:bool)
    requires known(frames,witness,start,wanted,end,needle),skipped(frames,observed,start,stop,needle),
        if found {frames.contains_key(stop) && frames[stop]==needle} else {stop==end},
    ensures found && stop==wanted,
{
    if witness.len()<observed.len() {
        shared_position(frames,witness,observed,start,needle,witness.len()-1);
        assert(frames[observed[witness.len()-1]]!=needle);
        assert(false);
    } else {
        shared_position(frames,witness,observed,start,needle,observed.len()-1);
        assert(witness[observed.len()-1]<end);
        if observed.len()<witness.len() {
            assert(frames[witness[observed.len()-1]]!=needle);
            assert(false);
        }
    }
}

pub(super) fn find<R:Reader>(reader:&mut R,cursor:&mut u64,end:u64,needle:&[u8])
    -> (out:Result<bool,R::Error>)
    requires *old(cursor)<=end,
    ensures final(reader).frames()==old(reader).frames(), *old(cursor)<=*final(cursor)<=end,
        match out {
            Ok(true) => exists|path:Seq<u64>,at:u64| #[trigger] skipped(old(reader).frames(),path,*old(cursor),at,needle@)
                && *old(cursor)<=at && old(reader).frames().contains_key(at) && old(reader).frames()[at]==needle@
                && *final(cursor)==at as int+super::arena_frame::WIDTH+needle.len(),
            Ok(false) => *final(cursor)==end && exists|path:Seq<u64>| #[trigger] skipped(old(reader).frames(),path,*old(cursor),end,needle@),
            Err(_) => exists|path:Seq<u64>| #[trigger] skipped(old(reader).frames(),path,*old(cursor),*final(cursor),needle@),
        },
{
    let ghost start=*cursor;
    let ghost mut path=seq![start];
    let ghost frames=reader.frames();
    loop
        invariant frames==old(reader).frames(), start==*old(cursor),
            reader.frames()==frames, start<=*cursor<=end, skipped(frames,path,start,*cursor,needle@),
        decreases end-*cursor,
    {
        let at=*cursor;
        let Some((next,bytes))=reader.read(at,end)? else {
            assert(skipped(frames,path,start,end,needle@));
            return Ok(false);
        };
        *cursor=next;
        if bytes.as_slice()==needle {
            assert(bytes@ =~= needle@);
            assert(skipped(frames,path,start,at,needle@));
            return Ok(true);
        }
        proof {
            assert(frames[at]!=needle@);
            let extended=path.push(next);
            assert forall|i:int| 0<=i<extended.len()-1 implies {
                let pos=#[trigger] extended[i];
                &&& frames.contains_key(pos) && frames[pos]!=needle@
                &&& extended[i+1]==pos as int+super::arena_frame::WIDTH+frames[pos].len()
            } by {
                if i<path.len()-1 {assert(extended[i]==path[i]);}
                else {assert(extended[i]==at);}
            }
            path=extended;
        };
    }
}

}
