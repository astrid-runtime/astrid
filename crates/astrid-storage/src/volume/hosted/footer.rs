//! Wire encoding and admission of the hosted volume's durability boundary.
use vstd::prelude::*;

verus! {

pub(super) const MAGIC: [u8;8] = *b"ASTFTR1\0";
pub(super) const WIDTH: usize = 64;

pub(super) struct Boundary {
    pub(super) checkpoint: u64,
    pub(super) end: u64,
    pub(super) sequence: u64,
}

impl Boundary {
    pub(super) open spec fn fields(&self) -> Seq<u8> {
        vstd::bytes::spec_u64_to_le_bytes(self.checkpoint) + vstd::bytes::spec_u64_to_le_bytes(self.end)
            + vstd::bytes::spec_u64_to_le_bytes(self.sequence)
    }

    pub(super) fn prefix(&self) -> (out:[u8;32])
        ensures out@ == MAGIC@ + self.fields(),
    {
        proof { vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes(); }
        let mut prefix=[0;32];
        prefix[..8].copy_from_slice(&MAGIC);
        prefix[8..16].copy_from_slice(&crate::storage_words::little_endian(self.checkpoint));
        prefix[16..24].copy_from_slice(&crate::storage_words::little_endian(self.end));
        prefix[24..32].copy_from_slice(&crate::storage_words::little_endian(self.sequence));
        assert(prefix@ =~= MAGIC@ + self.fields());
        prefix
    }
}

fn word(footer:&[u8;WIDTH],at:usize) -> (out:u64)
    requires at as int+8<=WIDTH,
    ensures out==vstd::bytes::spec_u64_from_le_bytes(footer@.subrange(at as int,at as int+8)),
{
    let mut bytes=[0;8];
    bytes.copy_from_slice(&footer[at..at.saturating_add(8)]);
    u64::from_le_bytes(bytes)
}

/// Recover a boundary only at its declared position and with matching checksum.
pub(super) fn admit<F:FnOnce(&[u8;32])->[u8;32]>(footer:&[u8;WIDTH],offset:u64,first:u64,hash:F)
    -> (out:Option<Boundary>)
    requires forall|prefix:&[u8;32]| #[trigger] hash.requires((prefix,)),
    ensures match out {
        Some(b)=>b.end==offset && first<=b.checkpoint<b.end
            && footer@.take(32)==MAGIC@+b.fields()
            && (exists|prefix:[u8;32],digest:[u8;32]| #[trigger] hash.ensures((&prefix,),digest)
                && prefix@==footer@.take(32) && digest@==footer@.skip(32)),
        None=>true,
    },
{
    if footer[..8] != MAGIC { return None; }
    let boundary=Boundary {checkpoint:word(footer,8),end:word(footer,16),sequence:word(footer,24)};
    let prefix=boundary.prefix();
    proof {
        vstd::bytes::lemma_auto_spec_u64_to_from_le_bytes();
        assert(prefix@ =~= footer@.take(32));
    }
    let digest=hash(&prefix);
    if footer[32..]!=digest || boundary.end!=offset || boundary.checkpoint<first || boundary.checkpoint>=boundary.end {
        return None;
    }
    assert(digest@ =~= footer@.skip(32));
    Some(boundary)
}

}
