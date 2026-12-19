//! Preserve persisted keys across the asynchronous receipt lookup for each row.
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::{std_specs::iter::IteratorSpec, string::StringSliceAdditionalSpecFns};

verus! {

pub(in super::super) open spec fn last_separator(bytes:Seq<u8>,at:int) -> bool {
    &&& 0 <= at < bytes.len()
    &&& bytes[at] == b':'
    &&& forall|i:int| at < i < bytes.len() ==> #[trigger] bytes[i] != b':'
}

/// Slice after the last colon, preserving the released UUID text spellings.
fn session_receipt_suffix(key:&str) -> (out:Option<&[u8]>)
    ensures match out {
        Some(suffix) => exists|at:int| #[trigger] last_separator(key.spec_bytes(),at)
            && suffix@ == key.spec_bytes().skip(at+1),
        None => forall|at:int| 0 <= at < key.spec_bytes().len()
            ==> #[trigger] key.spec_bytes()[at] != b':',
    },
{
    let bytes = key.as_bytes();
    let mut end = bytes.len();
    while end > 0
        invariant end <= bytes.len(), bytes@ == key.spec_bytes(),
            forall|i:int| end <= i < bytes.len() ==> #[trigger] bytes@[i] != b':',
        decreases end,
    {
        let at = end.saturating_sub(1);
        if bytes[at] == b':' {
            let start = end;
            assert(last_separator(bytes@,at as int));
            let (_,suffix) = bytes.split_at(start);
            assert(suffix@ =~= bytes@.skip(start as int));
            return Some(suffix);
        }
        end = at;
    }
    None
}

/// Decode the actual key suffix, invoking compatibility parsing only when
/// the canonical decoder does not recognize the spelling.
pub(in super::super) fn decode_session_receipt<E,Missing,Legacy>(
    key:&str,missing:Missing,legacy:Legacy,
) -> (out:Result<[u8;16],E>)
    where Missing:FnOnce()->E,Legacy:FnOnce(&[u8])->Result<[u8;16],E>,
    requires missing.requires(()),forall|suffix:&[u8]| #[trigger] legacy.requires((suffix,)),
    ensures forall|at:int,id:[u8;16]| last_separator(key.spec_bytes(),at)
        && #[trigger] astrid_core::uuid_text::spells(id@,key.spec_bytes().skip(at+1)) ==> out == Ok(id),
{
    let Some(suffix) = session_receipt_suffix(key) else { return Err(missing()); };
    let result = astrid_core::uuid_text::decode_compatible(suffix,legacy);
    proof {
        let actual = choose|at:int| #[trigger] last_separator(key.spec_bytes(),at)
            && suffix@ == key.spec_bytes().skip(at+1);
        assert forall|at:int,id:[u8;16]| last_separator(key.spec_bytes(),at)
            && #[trigger] astrid_core::uuid_text::spells(id@,key.spec_bytes().skip(at+1))
            implies result == Ok(id) by {
            if at < actual {
                assert(key.spec_bytes()[actual] != b':');
            } else if actual < at {
                assert(key.spec_bytes()[at] != b':');
            }
            assert(at == actual);
        }
    }
    result
}

pub(in super::super) struct SessionPage<R> {
    remaining: std::vec::IntoIter<String>,
    rows: Vec<(String,R)>,
    _input: Ghost<Seq<String>>,
}

pub(in super::super) enum SessionPageStep<R> {
    Complete(Vec<(String,R)>),
    Key(SessionPageKey<R>),
}

pub(in super::super) struct SessionPageKey<R> {
    page: SessionPage<R>,
    key: String,
}

impl<R> SessionPage<R> {
    pub(in super::super) closed spec fn input(&self) -> Seq<String> { self._input@ }
    pub(in super::super) closed spec fn rows(&self) -> Seq<(String,R)> { self.rows@ }

    #[verifier::prophetic]
    pub(in super::super) closed spec fn linked(&self) -> bool {
        &&& self.rows().len() <= self.input().len()
        &&& self.remaining.remaining() == self.input().skip(self.rows().len() as int)
        &&& forall|i:int| 0 <= i < self.rows().len() ==>
            (#[trigger] self.rows()[i]).0 == self.input()[i]
    }

    pub(in super::super) fn start(keys:Vec<String>) -> (out:Self)
        ensures out.input() == keys@, out.rows().len() == 0, out.linked(),
    {
        let ghost input = keys@;
        let rows = Vec::with_capacity(keys.len());
        let remaining = keys.into_iter();
        assert(input.skip(0) =~= input);
        Self { remaining, rows, _input: Ghost(input) }
    }

    pub(in super::super) fn next(mut self) -> (out:SessionPageStep<R>)
        requires self.linked(),
        ensures match out {
            SessionPageStep::Complete(rows) => rows@ == self.rows() && rows.len() == self.input().len()
                && forall|i:int| 0 <= i < rows.len() ==> (#[trigger] rows@[i]).0 == self.input()[i],
            SessionPageStep::Key(key) => key.waiting() && key.input() == self.input()
                && key.rows() == self.rows() && self.rows().len() < self.input().len()
                && key.selected() == self.input()[self.rows().len() as int],
        },
    {
        let ghost input = self.input();
        let ghost seen = self.rows();
        let ghost index = seen.len() as int;
        let ghost before = self.remaining.remaining();
        if let Some(key) = self.remaining.next() {
            assert(before == input.skip(index));
            assert(key == input[index]);
            assert(self.remaining.remaining() =~= input.skip(index+1));
            SessionPageStep::Key(SessionPageKey { page:self,key })
        } else {
            assert(index == input.len());
            SessionPageStep::Complete(self.rows)
        }
    }
}

impl<R> SessionPageKey<R> {
    pub(in super::super) closed spec fn input(&self) -> Seq<String> { self.page.input() }
    pub(in super::super) closed spec fn rows(&self) -> Seq<(String,R)> { self.page.rows() }
    pub(in super::super) closed spec fn selected(&self) -> String { self.key }

    #[verifier::prophetic]
    pub(in super::super) closed spec fn waiting(&self) -> bool {
        let index = self.rows().len() as int;
        &&& index < self.input().len()
        &&& self.selected() == self.input()[index]
        &&& self.page.remaining.remaining() == self.input().skip(index+1)
        &&& forall|i:int| 0 <= i < index ==> (#[trigger] self.rows()[i]).0 == self.input()[i]
    }

    pub(in super::super) fn key(&self) -> (out:&String)
        ensures *out == self.selected(),
    { &self.key }

    /// Supply the original persisted key to the lookup and retain custody
    /// of that key until the caller accepts the looked-up row.
    pub(in super::super) fn lookup<'a,W,Read:FnOnce(&'a String)->W>(&'a self,read:Read) -> (out:W)
        requires self.waiting(),forall|key:&'a String| *key == self.selected() ==> #[trigger] read.requires((key,)),
        ensures exists|key:&'a String| *key == self.selected() && #[trigger] read.ensures((key,),out),
    {
        let key = self.key();
        let work = read(key);
        assert(read.ensures((key,),work));
        work
    }

    pub(in super::super) fn accept(mut self,row:R) -> (out:SessionPage<R>)
        requires self.waiting(),
        ensures out.linked(),out.input() == self.input(),
            out.rows() == self.rows().push((self.selected(),row)),
    {
        let ghost seen = self.rows();
        let ghost input = self.input();
        self.page.rows.push((self.key,row));
        assert forall|i:int| 0 <= i < self.page.rows().len()
            implies (#[trigger] self.page.rows()[i]).0 == input[i] by {
            if i < seen.len() {
                assert(self.page.rows()[i] == seen[i]);
            }
        }
        self.page
    }
}

}
