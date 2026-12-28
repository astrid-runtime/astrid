//! Derive the selected receipt's owner table by scanning the journal from zero.
use super::*;
use crate::{frame_repair, positional_read, ArenaLocation, ObjectRecord};

verus! {

/// The caller supplies physical media and arena views, never a recovered table.
pub(crate) fn recover_published_owner<R,M,A,H,D,C,I,F>(
    reader: &mut R, media: &mut M, arena: &A,
    index: &BTreeMap<ObjectId,ArenaLocation>,
    published: &PublishedOwnerJournal, owner: u64,
    end: u64, protected: u64, batch: u64, limit: u64, scheme: root_wire::Scheme,
    hash: H, decode: D, recode: C, identify: I, project: F,
) -> (out: Option<crate::hosted_recovered_roots::Loaded<u64>>)
    where R: frame_repair::FrameReader, M: frame_repair::Medium, A: positional_read::Media,
        H: Fn([u8;8],u64,&[u8])->[u8;32]+Copy,
        D: Fn(&[u8])->Option<u64>+Copy, C: Fn(&u64)->Vec<u8>+Copy,
        I: Fn(&ObjectRecord)->[u8;32]+Copy,
        F: FnOnce(&BTreeMap<u64,(RootState,u64)>)->BTreeMap<u64,RootState>,
    requires
        old(reader).position()==0,
        old(reader).target()==old(media).target(),
        old(reader).target()==published.commit.target@,
        arena.target()!=old(reader).target(),
        old(reader).image()==old(media).bytes(),
        old(media).syncs_file(), old(media).durable()==old(media).bytes(),
        protected<=end==old(reader).image().len(),
        published.durable@.len()<=old(reader).image().len(),
        old(reader).image().take(published.durable@.len() as int)==published.durable@,
        btree_map_inv(index),
        obeys_cmp::<u64>(),obeys_cmp_concrete_eq::<u64>(),
        obeys_cmp::<ObjectId>(),obeys_cmp_concrete_eq::<ObjectId>(),
        forall|b:&[u8]| #[trigger] decode.requires((b,)),
        forall|p:&u64| #[trigger] recode.requires((p,)),
        forall|m:[u8;8],n:u64,b:&[u8]| #[trigger] hash.requires((m,n,b)),
        forall|r:&ObjectRecord| #[trigger] identify.requires((r,)),
        forall|h:&BTreeMap<u64,(RootState,u64)>| #[trigger] project.requires((h,)),
        forall|h:&BTreeMap<u64,(RootState,u64)>,t:BTreeMap<u64,RootState>|
            #[trigger] project.ensures((h,),t) ==> btree_map_inv(&t),
    ensures out matches Some(loaded) ==> {
        &&& loaded.history@.get(owner)==Some((published.commit.outcome.binding().0,published.commit.offset))
        &&& loaded.roots@.get(owner)==Some(published.commit.outcome.binding().0)
        &&& loaded.journal@==Some((published.commit.target@,final(media).durable()))
        &&& crate::hosted_journal_scan::recovered(loaded.history@,final(media).durable(),
            loaded.end,limit,scheme,decode,recode,hash)
        &&& crate::hosted_recovered_roots::retained(&loaded,arena.image(),index@,scheme)
    },
{
    let (retained_end, history) = match crate::hosted_journal_scan::recover_live(
        reader,media,end,protected,limit,scheme,decode,recode,hash,
    ) {
        crate::hosted_journal_scan::Live::Complete(table) => (end,table),
        crate::hosted_journal_scan::Live::Repaired(at,_,table) => (at,table),
        _ => return None,
    };
    // This history is the output of the physical scan. Require the selected
    // publication to remain current for this one overwrite.
    let Some((root,offset)) = history.get(&owner).copied() else { return None; };
    if !root.same(published.commit.outcome.root()) || offset != published.commit.offset {
        return None;
    }
    let mut loaded = crate::hosted_recovered_roots::load_history(
        history,retained_end,arena,index,batch,limit,scheme,hash,identify,project,
    )?;
    loaded.journal = Ghost(Some((media.target(),media.durable())));
    Some(loaded)
}

}
