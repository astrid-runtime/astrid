//! Complete a native journal batch through persistence and index advance.
use super::*;

verus! {
/// A singleton encoded batch is exactly its one frame, with no hidden prefix
/// or suffix. This connects the selected receipt to an actual journal append.
pub(super) proof fn singleton_packed<'a,H>(
    payloads:&'a [&'a [u8]],hash:H,base:u64,encoded:Seq<u8>,rows:Seq<arena_frame::ArenaLocation>,
)
    where H:Fn([u8;8],u64,&[u8])->[u8;32],
    requires payloads.len()==1,rows.len()==1,
        arena_frame::packed(payloads,select_body,hash,base,arena_frame::ROOT_MAGIC,
            arena_frame::FRAME_VERSION,Seq::empty(),encoded,rows),
    ensures rows[0].offset==base,
        encoded==arena_frame::header_bytes(arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,
            rows[0].payload_len,rows[0].checksum)+payloads@[0]@,
        rows[0].payload_len==payloads@[0].len(),
{
    reveal_with_fuel(arena_frame::packed,2);
    let body=choose|body:&[u8]| #[trigger] select_body.ensures((&payloads@[0],),body)
        && body.len()==rows[0].payload_len
        && hash.ensures((arena_frame::ROOT_MAGIC,rows[0].payload_len,body),rows[0].checksum)
        && encoded==encoded.take(rows[0].offset as int-base)
            +arena_frame::header_bytes(arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,
                rows[0].payload_len,rows[0].checksum)+body@;
    assert(body==payloads@[0]);
    crate::hosted_acknowledged_root::packed_row(payloads,select_body,hash,base,
        arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,Seq::empty(),encoded,rows,0);
    assert(encoded.take(0)==Seq::<u8>::empty());
}

#[verifier::spinoff_prover]
pub(super) fn finish_native_journal_batch<'a,S,H,MapError,Advance>(
    sink:&mut S,payloads:&'a [&'a [u8]],hash:H,buffers:(Vec<u8>,Vec<arena_frame::ArenaLocation>),
    map_error:MapError,advance:Advance,
) -> (out:Result<(Vec<arena_frame::ArenaLocation>,Ghost<((int,Seq<u8>),Seq<u8>,Seq<u8>)>),<S as crate::group_frontier::JournalSink>::Error>)
    where S:crate::group_frontier::JournalSink+arena_frame::BatchFile<Error=<S as crate::group_frontier::JournalSink>::Error>,
        H:Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        MapError:FnOnce(arena_frame::BatchError<<S as crate::group_frontier::JournalSink>::Error>)
            -><S as crate::group_frontier::JournalSink>::Error,
        Advance:FnOnce()->Result<(),<S as crate::group_frontier::JournalSink>::Error>,
    requires
        buffers.0.len()==0,buffers.1.len()==0,
        old(sink).target()==old(sink).journal_target(),old(sink).image()==old(sink).pending(),old(sink).image().len()<=u64::MAX,
        forall|s:S| #[trigger] old(sink).same_seek_state(&s) && s.target()==old(sink).target() && s.image()==old(sink).image()
            && s.cursor()==old(sink).image().len() ==> s.journal_target()==old(sink).journal_target()
                && s.pending()==old(sink).pending() && s.position()==s.cursor()
                && s.journal_calls()==old(sink).journal_calls(),
        forall|n:u64,b:&[u8]| #[trigger] hash.requires((arena_frame::ROOT_MAGIC,n,b)),
        forall|e:arena_frame::BatchError<<S as crate::group_frontier::JournalSink>::Error>|
            #[trigger] map_error.requires((e,)),
        advance.requires(()),
    ensures S::uses_stable_file()
            && arena_frame::batch_fits(payloads,select_body,old(sink).image().len() as u64,0)
            && (forall|error:<S as crate::group_frontier::JournalSink>::Error|
                !old(sink).seek_failed(error) && !S::journal_write_failed(old(sink).journal_target(),error)
                    && !S::journal_flush_failed(old(sink).journal_target(),error))
            && (forall|error:<S as crate::group_frontier::JournalSink>::Error|
                !(#[trigger] advance.ensures((),Err(error)))) ==> out.is_ok(),
        S::uses_stable_file() ==> (out matches Err(error) ==> (
            advance.ensures((),Err(error))
            || S::journal_write_failed(old(sink).journal_target(),error)
            || S::journal_flush_failed(old(sink).journal_target(),error)
            || exists|failure:arena_frame::BatchError<<S as crate::group_frontier::JournalSink>::Error>|
                #[trigger] map_error.ensures((failure,),error) && match failure {
                    arena_frame::BatchError::Seek(cause)=>old(sink).seek_failed(cause),
                    arena_frame::BatchError::Overflow=>exists|prior:Seq<u8>,rows:Seq<arena_frame::ArenaLocation>,body:&[u8]|
                        #[trigger] arena_frame::refused_at(payloads,select_body,hash,old(sink).image().len() as u64,
                            arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,Seq::empty(),prior,rows,body),
                    arena_frame::BatchError::Write(_)=>false,
                })),
        out matches Ok((rows,witness)) ==> {
        &&& final(sink).journal_target()==old(sink).journal_target()
        &&& (S::uses_stable_file() ==> witness@.1==final(sink).durable())
        &&& witness@.0==old(sink).journal_target()
        &&& advance.ensures((),Ok(()))
        &&& rows.len()==payloads.len()
        &&& arena_frame::packed(payloads,select_body,hash,
            old(sink).image().len() as u64,arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,
            Seq::empty(),witness@.2,rows@)
        &&& witness@.1==old(sink).image()+witness@.2
    },
{
    use crate::group_frontier::{self,JournalContainer};
    let batch=group_frontier::persist_root_batch(
        sink,payloads,arena_frame::ROOT_MAGIC,hash,buffers,map_error,select_body,
    )?;
    let ghost flush=batch.binding().0;
    let ghost locations=batch.binding().1;
    let (rows,stable)=match group_frontier::finish_root_batch(batch,advance) {
        Ok(completed)=>completed,
        Err(error)=>{
            assert(S::uses_stable_file() ==> advance.ensures((),Err(error)));
            proof { if S::uses_stable_file() {
                assert(!(forall|cause:<S as crate::group_frontier::JournalSink>::Error|
                    !(#[trigger] advance.ensures((),Err(cause))))) by {
                    if forall|cause:<S as crate::group_frontier::JournalSink>::Error|
                        !(#[trigger] advance.ensures((),Err(cause))) {
                        assert(!advance.ensures((),Err(error)));
                        assert(false);
                    }
                }
            } }
            return Err(error);
        },
    };
    let ghost completed=match &stable {
        Some(media)=>( (media.container_id(),media.region_id()),media.durable_image()),
        None=>(sink.journal_target(),sink.durable()),
    };
    let ghost encoded=choose|encoded:Seq<u8>|
            #[trigger] arena_frame::packed(payloads,select_body,hash,old(sink).image().len() as u64,
                arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,Seq::empty(),encoded,locations)
            && match flush {
                JournalFlush::StableFile=>sink.durable()==old(sink).pending()+encoded,
                JournalFlush::AwaitingContainer(c)=>
                    (c.container_id(),c.region_id())==old(sink).journal_target()
                    && c.journal_image()==old(sink).pending()+encoded,
            };
    proof {
        assert(completed==(old(sink).journal_target(),old(sink).image()+encoded));
        assert(rows@==locations);
        assert(rows.len()==payloads.len());
        assert(advance.ensures((),Ok(())));
        assert(arena_frame::packed(payloads,select_body,hash,old(sink).image().len() as u64,
            arena_frame::ROOT_MAGIC,arena_frame::FRAME_VERSION,Seq::empty(),encoded,rows@));
    }
    Ok((rows,Ghost((completed.0,completed.1,encoded))))
}

}
