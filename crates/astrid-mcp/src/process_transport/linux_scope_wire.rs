//! Fixed wire positions for the host's native containment record.

use vstd::prelude::*;

verus! {

pub(super) const SIZE: usize = 48;
pub(super) const HEADER: [u8; 4] = *b"AMC1";

pub(super) struct Fields {
    pub(super) boot: [u8; 16],
    pub(super) device: [u8; 8],
    pub(super) inode: [u8; 8],
    pub(super) pid: [u8; 4],
    pub(super) ticks: [u8; 8],
}

impl Fields {
    pub(super) open spec fn wire(&self) -> Seq<u8> {
        HEADER@ + self.boot@ + self.device@ + self.inode@ + self.pid@ + self.ticks@
    }
}

pub(super) open spec fn positive_pid(pid: Seq<u8>) -> bool {
    pid[0] < 128 && (pid[0] != 0 || pid[1] != 0 || pid[2] != 0 || pid[3] != 0)
}

pub(super) fn pack(fields: &Fields) -> (wire: [u8; SIZE])
    ensures wire@ == fields.wire(),
{
    let mut wire = [0; SIZE];
    wire[..4].copy_from_slice(&HEADER);
    wire[4..20].copy_from_slice(&fields.boot);
    wire[20..28].copy_from_slice(&fields.device);
    wire[28..36].copy_from_slice(&fields.inode);
    wire[36..40].copy_from_slice(&fields.pid);
    wire[40..].copy_from_slice(&fields.ticks);
    assert(wire@ =~= fields.wire());
    wire
}

pub(super) fn unpack(bytes: &[u8]) -> (out: Option<Fields>)
    ensures
        out.is_some() == (bytes@.len() == SIZE && bytes@.take(4) == HEADER@
            && positive_pid(bytes@.subrange(36, 40))),
        out matches Some(fields) ==> fields.wire() == bytes@
            && fields.boot@ == bytes@.subrange(4, 20)
            && fields.device@ == bytes@.subrange(20, 28)
            && fields.inode@ == bytes@.subrange(28, 36)
            && fields.pid@ == bytes@.subrange(36, 40)
            && fields.ticks@ == bytes@.subrange(40, 48)
            && positive_pid(fields.pid@),
{
    if bytes.len() != SIZE || !bytes.starts_with(&HEADER) {
        return None;
    }
    if bytes[36] >= 128
        || bytes[36] == 0 && bytes[37] == 0 && bytes[38] == 0 && bytes[39] == 0
    {
        return None;
    }
    let mut fields = Fields {
        boot: [0; 16],
        device: [0; 8],
        inode: [0; 8],
        pid: [0; 4],
        ticks: [0; 8],
    };
    fields.boot.copy_from_slice(&bytes[4..20]);
    fields.device.copy_from_slice(&bytes[20..28]);
    fields.inode.copy_from_slice(&bytes[28..36]);
    fields.pid.copy_from_slice(&bytes[36..40]);
    fields.ticks.copy_from_slice(&bytes[40..]);
    assert(bytes@.take(4) =~= HEADER@);
    assert(forall|i: int| 0 <= i < 4 ==> #[trigger] fields.pid@[i] == bytes@[36 + i]);
    assert(fields.wire() =~= bytes@);
    Some(fields)
}

#[cfg(verus_keep_ghost)]
fn recover_packed(fields: &Fields) -> (recovered: Fields)
    requires positive_pid(fields.pid@),
    ensures
        recovered.boot@ == fields.boot@,
        recovered.device@ == fields.device@,
        recovered.inode@ == fields.inode@,
        recovered.pid@ == fields.pid@,
        recovered.ticks@ == fields.ticks@,
{
    let wire = pack(fields);
    assert(wire@.take(4) =~= HEADER@);
    assert(wire@.subrange(36, 40) =~= fields.pid@);
    let result = unpack(&wire);
    assert(result.is_some());
    result.unwrap()
}

}
