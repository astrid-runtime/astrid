//! Publish the canonical journals selected by a recovered WAL queue.
use super::super::arena_frame as frame;
use super::{BatchError, BoundJournal, RootState, fold_batch, root_wire};
#[cfg(verus_keep_ghost)]
use super::{btree_map_inv, obeys_cmp, obeys_cmp_concrete_eq};
use std::collections::BTreeMap;
use vstd::prelude::*;

verus! {

pub(in super::super) enum Error<A,E> { Fold(BatchError), Reserve(A), Append(frame::BatchError<E>) }

pub(in super::super) fn payload(row:&Vec<u8>) -> (bytes:&[u8]) ensures bytes@==row@, {row.as_slice()}

pub(in super::super) open spec fn refused<A:FnOnce(&[Vec<u8>])->Result<frame::FrameBatch,E>,E>(
    reserve:A,journals:Seq<Seq<u8>>,e:E) -> bool {
    exists|j:&[Vec<u8>]| j@.map_values(|v:Vec<u8>|v@)==journals && #[trigger] reserve.ensures((j,),Err(e))
}

pub(in super::super) fn write<P:Ord,S:frame::BatchFile,H,A,E>(history:&mut BTreeMap<P,(RootState,u64)>,
    pending:Vec<BoundJournal<'_,P>>,scheme:root_wire::Scheme,file:&mut S,hash:H,reserve:A)
    -> (out:Result<Vec<frame::ArenaLocation>,Error<E,S::Error>>)
    where H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,A:FnOnce(&[Vec<u8>])->Result<frame::FrameBatch,E>,
    requires old(file).image().len()<=u64::MAX,btree_map_inv(old(history)),obeys_cmp::<P>(),obeys_cmp_concrete_eq::<P>(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((frame::ROOT_MAGIC,n,b)),
        forall|rows:&[Vec<u8>]| #[trigger] reserve.requires((rows,)),
        forall|rows:&[Vec<u8>],scratch:frame::FrameBatch| #[trigger] reserve.ensures((rows,),Ok(scratch)) ==>
            scratch.0.len()==0 && scratch.1.len()==0,
    ensures final(file).target()==old(file).target(), ({
        let expected=super::batch::prefix(old(history)@,pending@,pending.len() as nat,scheme);
        let base=old(file).image().len() as u64;
        &&& final(history)@==expected.history
        &&& ((out matches Ok(rows) && rows.len()>0) || (out matches Err(Error::Append(_)))) ==>
            exists|j:&[Vec<u8>],scratch:frame::FrameBatch| j@.map_values(|v:Vec<u8>|v@)==expected.journals &&
                #[trigger] reserve.ensures((j,),Ok(scratch))
        &&& match out {
            Err(Error::Fold(e)) => expected.error==Some(e) && final(file).image()==old(file).image() && final(file).cursor()==old(file).cursor(),
            Err(Error::Reserve(e)) => expected.error.is_none() && expected.journals.len()>0 &&
                final(file).image()==old(file).image() && final(file).cursor()==old(file).cursor() &&
                refused(reserve,expected.journals,e),
            Err(Error::Append(e)) => expected.error.is_none() && expected.journals.len()>0 && match e {
                frame::BatchError::Seek(f) => old(file).seek_failed(f) && final(file).image()==old(file).image(),
                frame::BatchError::Overflow => final(file).image()==old(file).image(),
                frame::BatchError::Write(f) => S::write_failed(old(file).target(),f),
            },
            Ok(rows) => expected.error.is_none() && rows.len()==expected.journals.len() &&
                if rows.len()==0 {final(file).image()==old(file).image() && final(file).cursor()==old(file).cursor()}
                else {final(file).cursor()==final(file).image().len() &&
                    exists|j:&[Vec<u8>],bytes:Seq<u8>| j@.map_values(|v:Vec<u8>|v@)==expected.journals &&
                        final(file).image()==old(file).image()+bytes && #[trigger] frame::packed(j,payload,hash,base,
                            frame::ROOT_MAGIC,frame::FRAME_VERSION,Seq::empty(),bytes,rows@)},
        }
    }),
{
    let ghost expected=super::batch::prefix(history@,pending@,pending.len() as nat,scheme);
    let journals=match fold_batch(history,pending,scheme) {
        Ok(j)=>j, Err(e)=>return Err(Error::Fold(e)),
    };
    if journals.is_empty() {return Ok(Vec::new());}
    let input=journals.as_slice();
    assert(input@.map_values(|v:Vec<u8>|v@)==expected.journals);
    let buffers=match reserve(input) {
        Ok(scratch)=>scratch, Err(e)=>{
            assert(input@.map_values(|v:Vec<u8>|v@)==expected.journals && reserve.ensures((input,),Err(e)));
            assert(expected.error.is_none() && expected.journals.len()>0);
            assert(file.image()==old(file).image() && file.cursor()==old(file).cursor());
            assert(refused(reserve,expected.journals,e)) by {
                let j=input;
                assert(j@.map_values(|v:Vec<u8>|v@)==expected.journals && reserve.ensures((j,),Err(e)));
            }
            return Err(Error::Reserve(e));
        },
    };
    assert(reserve.ensures((input,),Ok(buffers)));
    let out=frame::append_batch(file,input,payload,hash,frame::ROOT_MAGIC,frame::FRAME_VERSION,buffers);
    match out {Ok(rows)=>Ok(rows),Err(e)=>Err(Error::Append(e))}
}

}
