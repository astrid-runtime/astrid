//! Capture a native handle under its table lock before dispatching filesystem work.
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Arc;
use vstd::prelude::*;

verus! {
broadcast use vstd::std_specs::hash::group_hash_axioms;

pub(super) fn retain<K:Eq+Hash,T>(table:&HashMap<K,Arc<T>>, handle:&K) -> (out:Option<Arc<T>>)
    requires vstd::std_specs::hash::hash_map_inv(table), vstd::std_specs::hash::obeys_key_model::<K>(),
        vstd::laws_eq::obeys_concrete_eq::<K>(),
    ensures out.is_some() == table@.contains_key(*handle),
        out matches Some(owner) ==> owner == table@[*handle],
{
    match table.get(handle) { Some(owner) => Some(Arc::clone(owner)), None => None }
}

/// Native registration permits replacement of a handle.
pub(super) fn install<K:Eq+Hash,T>(table:&mut HashMap<K,Arc<T>>, handle:K, entry:Arc<T>)
    requires vstd::std_specs::hash::hash_map_inv(old(table)), vstd::std_specs::hash::obeys_key_model::<K>(),
        vstd::laws_eq::obeys_concrete_eq::<K>(),
    ensures vstd::std_specs::hash::hash_map_inv(final(table)), final(table)@ == old(table)@.insert(handle,entry),
{ table.insert(handle,entry); }

/// A successful physical open and the table handle for which it was issued.
/// The blocking worker can return this value before the table lock is acquired.
pub(super) struct OpenedDirectory<K,D> {handle:K,directory:D}

impl<K:Eq+Hash,D> OpenedDirectory<K,D> {
    pub(super) closed spec fn binding(&self) -> (K,D) {(self.handle,self.directory)}

    pub(super) fn open<P,E,F:FnOnce(P)->Result<D,E>>(handle:K,path:P,open:F) -> (out:Result<Self,E>)
        requires open.requires((path,)),
        ensures match out {
            Ok(entry)=>entry.binding().0==handle && open.ensures((path,),Ok(entry.binding().1)),
            Err(e)=>open.ensures((path,),Err(e)),
        },
    {
        let directory=open(path)?;
        Ok(Self{handle,directory})
    }

    pub(super) fn publish(self,table:&mut HashMap<K,Arc<D>>)
        requires vstd::std_specs::hash::hash_map_inv(old(table)),vstd::std_specs::hash::obeys_key_model::<K>(),
            vstd::laws_eq::obeys_concrete_eq::<K>(),
        ensures vstd::std_specs::hash::hash_map_inv(final(table)),
            final(table)@.contains_key(self.binding().0) && *final(table)@[self.binding().0]==self.binding().1,
            final(table)@==old(table)@.insert(self.binding().0,final(table)@[self.binding().0]),
    {
        install(table,self.handle,Arc::new(self.directory));
    }
}

pub(super) fn close<K:Eq+Hash,T>(table:&mut HashMap<K,Arc<T>>, handle:&K) -> (removed:bool)
    requires vstd::std_specs::hash::hash_map_inv(old(table)), vstd::std_specs::hash::obeys_key_model::<K>(),
        vstd::laws_eq::obeys_concrete_eq::<K>(),
    ensures vstd::std_specs::hash::hash_map_inv(final(table)), final(table)@ == old(table)@.remove(*handle),
        removed == old(table)@.contains_key(*handle),
{ table.remove(handle).is_some() }

pub(super) struct Address<D,P> {
    directory: Arc<D>,
    path: P,
}

impl<D,P> Address<D,P> {
    pub(super) closed spec fn parts(&self) -> (Arc<D>,P) { (self.directory,self.path) }

    pub(super) fn new<'a,F:FnOnce(&'a str)->P>(directory:Arc<D>, path:&'a str, normalize:F) -> (out:Self)
        requires normalize.requires((path,)),
        ensures out.parts().0 == directory, normalize.ensures((path,),out.parts().1),
    { Self { directory, path:normalize(path) } }

    pub(super) fn path(&self) -> (p:&P)
        ensures *p == self.parts().1,
    { &self.path }

    pub(super) fn run<R,F:FnOnce(Arc<D>,P)->R>(self, operation:F) -> (out:R)
        requires operation.requires(self.parts()),
        ensures operation.ensures(self.parts(),out),
    { operation(self.directory,self.path) }
}
/// Query the captured root or exact relative entry and keep its observation.
pub(super) fn observe_metadata<D, P, M, E, Root, Entry>(
    directory: D, path: P, is_root: bool, root: Root, entry: Entry,
) -> (observed: Result<M,E>)
    where Root: FnOnce(D) -> Result<M,E>, Entry: FnOnce(D,P) -> Result<M,E>,
    requires is_root ==> root.requires((directory,)),
        !is_root ==> entry.requires((directory,path)),
    ensures if is_root { root.ensures((directory,),observed) }
        else { entry.ensures((directory,path),observed) },
{
    if is_root { root(directory) } else { entry(directory,path) }
}

/// Project metadata already observed by the native filesystem.
pub(super) fn metadata_values(is_dir: bool, is_file: bool, size: u64, modified: Option<u64>)
    -> (fields: (bool,bool,u64,u64))
    ensures fields == (is_dir,is_file,size,match modified { Some(s) => s, None => 0 }),
{
    (is_dir,is_file,size,modified.unwrap_or_default())
}

}
