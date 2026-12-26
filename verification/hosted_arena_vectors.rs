//! Connect vector construction to physical partial-write progress.
use crate::arena_frame as frame;
use vstd::prelude::*;

verus! {

/// Connect the production vector builder and partial-write driver. The native
/// cursor is required to start on the supplied slice array in array order.
fn submit_vectors<'a,P:crate::arena_vectors::Part<'a>,C:crate::arena_vectors::Cursor,F:FnOnce(Vec<P>)->C>(
    batch:&'a [frame::PreparedFrame],make:F,Ghost(initial):Ghost<Seq<u8>>,
) -> (out:Option<(C,bool)>)
    requires forall|v:Vec<P>| #[trigger] make.requires((v,)),
        forall|v:Vec<P>,c:C| #[trigger] make.ensures((v,),c) ==> c.sent() == initial &&
            c.remaining() == crate::arena_vectors::flatten(v@,v@.len()),
    ensures out matches Some((c,success)) ==> {
        let bytes = frame::prefix(batch@,batch@.len());
        &&& success ==> c.sent() == initial + bytes
        &&& exists|n:int| 0 <= n <= bytes.len() && c.sent() == initial+bytes.take(n) && c.remaining() == bytes.skip(n)
    },
{
    let vectors = crate::arena_vectors::vectors(batch)?;
    let mut cursor = make(vectors);
    let completed = crate::arena_vectors::transmit(&mut cursor).is_ok();
    Some((cursor,completed))
}

}
