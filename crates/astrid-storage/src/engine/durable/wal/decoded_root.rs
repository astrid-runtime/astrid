//! Bind the decoded WAL root fields to their canonical bytes before replay.
use super::{
    RootState, journal_transition, root_history::BoundJournal, root_transition, root_wire,
};
use vstd::prelude::*;

verus! {

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct WalRootTransition {
    principal: Vec<u8>,
    expected: Option<RootState>,
    replacement: RootState,
}

pub(super) enum InvalidRoot { Generation, Encoding, Noncanonical }

impl WalRootTransition {
    pub(super) closed spec fn fields(&self) -> (Seq<u8>, Option<RootState>, RootState) {
        (self.principal@, self.expected, self.replacement)
    }

    pub(super) fn checked(body: &[u8], scheme: root_wire::Scheme, name: &[u8],
        expected: Option<RootState>, replacement: RootState) -> (out: Result<Self, InvalidRoot>)
        ensures ({
            let next = match expected { None => 0int, Some(r) => r.generation.value() as int + 1 };
            let valid = replacement.generation.value() == next;
            let fits = name.len() < u64::MAX;
            let canonical = body@ == journal_transition::wire(name@, scheme, expected, replacement);
            &&& out.is_ok() == (valid && fits && canonical)
            &&& out matches Ok(t) ==> t.fields() == (name@, expected, replacement)
            &&& (out matches Err(InvalidRoot::Generation)) == !valid
            &&& (out matches Err(InvalidRoot::Encoding)) == (valid && !fits)
            &&& (out matches Err(InvalidRoot::Noncanonical)) == (valid && fits && !canonical)
        }),
    {
        if !root_transition::valid_successor(expected, replacement) {
            return Err(InvalidRoot::Generation);
        }
        let bytes = journal_transition::encode(name, scheme, expected, replacement)
            .ok_or(InvalidRoot::Encoding)?;
        if bytes.as_slice() != body { return Err(InvalidRoot::Noncanonical); }
        assert(bytes@ =~= body@);
        let mut principal = Vec::new();
        principal.extend_from_slice(name);
        assert(principal@ =~= name@);
        Ok(Self {principal, expected, replacement})
    }

    pub(super) fn principal(&self) -> (out: &[u8]) ensures out@ == self.fields().0 {
        self.principal.as_slice()
    }

    pub(super) const fn expected(&self) -> (out: Option<RootState>) ensures out == self.fields().1 { self.expected }

    pub(super) const fn replacement(&self) -> (out: RootState) ensures out == self.fields().2 { self.replacement }

    pub(super) fn bind<P:Ord,D:FnOnce(&[u8])->Option<P>,C:FnOnce(&P)->Vec<u8>>(
        &self, offset:u64, decode:D, recode:C) -> (out:Option<BoundJournal<'_,P>>)
        requires forall|n:&[u8]| n@ == self.fields().0 ==> #[trigger] decode.requires((n,)),
            forall|n:&[u8],p:P| n@ == self.fields().0 && #[trigger] decode.ensures((n,),Some(p)) ==> recode.requires((&p,)),
        ensures match out {
            Some(b) => {
                let (p,n,e,r,at) = b.binding();
                &&& (n,e,r) == self.fields() && at == offset
                &&& exists|bytes:&[u8]| bytes@ == n && #[trigger] journal_transition::named(bytes,p,decode,recode)
            },
            None => journal_transition::invalid_name(self.fields().0,decode,recode),
        },
    {
        let name=self.principal();
        let out=BoundJournal::bind(name,self.expected(),self.replacement(),offset,decode,recode);
        proof {
            match &out {
                Some(b) => { assert(journal_transition::named(name,b.binding().0,decode,recode)); },
                None => { assert(journal_transition::rejected_name(name,decode,recode)); },
            }
        }
        out
    }
}

}
