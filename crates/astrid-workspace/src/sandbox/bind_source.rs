//! Validate a native bind source while retaining custody of its open descriptor.
use vstd::prelude::*;

verus! {

pub(super) enum BindSourceError<E> {
    Native(E),
    NonAbsolute,
    IdentityChanged,
}

/// Accept the exact opened descriptor only after the descriptor and its
/// observed pathname agree on device and inode.
pub(super) fn validate<Request, F, P, E>(
    request: Request,
    open: impl FnOnce(Request) -> Result<F, E>,
    read_link: impl FnOnce(&F) -> Result<P, E>,
    absolute: impl FnOnce(&P) -> bool,
    file_id: impl FnOnce(&F) -> Result<(u64,u64), E>,
    path_id: impl FnOnce(&P) -> Result<(u64,u64), E>,
    resolve: impl FnOnce(&P) -> Result<P, E>,
) -> (out: Result<(P,F), BindSourceError<E>>)
    requires
        open.requires((request,)),
        forall|f: F| #[trigger] open.ensures((request,),Ok(f))
            ==> read_link.requires((&f,)) && file_id.requires((&f,)),
        forall|f: F, p: P| #[trigger] read_link.ensures((&f,),Ok(p))
            ==> absolute.requires((&p,)) && path_id.requires((&p,)) && resolve.requires((&p,)),
    ensures forall|destination: P, file: F| out == Ok((destination,file)) ==>
        open.ensures((request,),Ok(file)) && exists|source: P|
            #[trigger] read_link.ensures((&file,),Ok(source))
            && absolute.ensures((&source,),true)
            && resolve.ensures((&source,),Ok(destination))
            && exists|id: (u64,u64)| #[trigger] file_id.ensures((&file,),Ok(id))
                && #[trigger] path_id.ensures((&source,),Ok(id)),
{
    let file = match open(request) {
        Ok(file) => file,
        Err(error) => return Err(BindSourceError::Native(error)),
    };
    let source = match read_link(&file) {
        Ok(source) => source,
        Err(error) => return Err(BindSourceError::Native(error)),
    };
    if !absolute(&source) {
        return Err(BindSourceError::NonAbsolute);
    }
    let (opened_device,opened_inode) = match file_id(&file) {
        Ok(id) => id,
        Err(error) => return Err(BindSourceError::Native(error)),
    };
    let (named_device,named_inode) = match path_id(&source) {
        Ok(id) => id,
        Err(error) => return Err(BindSourceError::Native(error)),
    };
    if opened_device != named_device || opened_inode != named_inode {
        return Err(BindSourceError::IdentityChanged);
    }
    let destination = match resolve(&source) {
        Ok(destination) => destination,
        Err(error) => return Err(BindSourceError::Native(error)),
    };
    assert(exists|id: (u64,u64)| #[trigger] file_id.ensures((&file,),Ok(id))
        && #[trigger] path_id.ensures((&source,),Ok(id)));
    assert(exists|p: P| #[trigger] read_link.ensures((&file,),Ok(p))
        && absolute.ensures((&p,),true)
        && resolve.ensures((&p,),Ok(destination))
        && exists|id: (u64,u64)| #[trigger] file_id.ensures((&file,),Ok(id))
            && #[trigger] path_id.ensures((&p,),Ok(id)));
    Ok((destination,file))
}

}
