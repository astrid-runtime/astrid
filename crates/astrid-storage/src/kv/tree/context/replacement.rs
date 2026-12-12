//! Bind each point-write result to the key and bytes observed for this attempt.
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::iter::IteratorSpec;

verus! {
pub(crate) struct Replacement {
    pub(super) key: Vec<u8>,
    pub(super) previous: PreviousValue,
    pub(super) value: Option<Vec<u8>>,
}

pub(super) enum PreviousValue {
    Unread,
    Loaded { previous_len: Option<usize>, unchanged: bool },
}

pub(crate) open spec fn bytes(value:Option<Vec<u8>>) -> Option<Seq<u8>> {
    match value {Some(v) => Some(v@),None => None}
}

fn same(previous:Option<&Vec<u8>>,expected:Option<&[u8]>) -> (equal:bool)
    ensures equal == ((match previous {Some(v) => Some(v@),None => None}) == match expected {Some(v) => Some(v@),None => None}),
{
    match (previous,expected) {
        (Some(a),Some(b)) => {
            let same = a.as_slice() == b;
            assert(same == (a@ =~= b@));
            same
        },
        (None,None) => true,
        _ => false,
    }
}

/// Carry the sorted input across staging. Only accepting the current row advances it.
pub(super) struct DeltaRows<T> {
    pending: std::vec::IntoIter<Replacement>,
    rows: Vec<T>,
    _original: Ghost<Seq<Replacement>>,
}

pub(super) struct DeltaRow<T> {
    batch: DeltaRows<T>,
    replacement: Replacement,
}

pub(super) enum DeltaStep<T> {
    Complete(Vec<T>),
    Stage(DeltaRow<T>),
}

impl<T> DeltaRows<T> {
    pub(super) closed spec fn original(&self) -> Seq<Replacement> { self._original@ }

    pub(super) closed spec fn rows(&self) -> Seq<T> { self.rows@ }

    #[verifier::prophetic]
    pub(super) closed spec fn ready(&self) -> bool {
        self.rows().len() <= self.original().len()
        && self.pending.remaining() == self.original().skip(self.rows().len() as int)
    }

    pub(super) fn new(replacements:Vec<Replacement>) -> (out:Self)
        ensures out.original() == replacements@, out.rows().len() == 0, out.ready(),
    {
        let original = Ghost(replacements@);
        let rows = Vec::with_capacity(replacements.len());
        let pending = replacements.into_iter();
        assert(replacements@.skip(0) =~= replacements@);
        Self { pending,rows,_original:original }
    }

    pub(super) fn advance(mut self) -> (out:DeltaStep<T>)
        requires self.ready(),
        ensures match out {
            DeltaStep::Complete(rows) => rows@ == self.rows() && rows.len() == self.original().len(),
            DeltaStep::Stage(stage) => self.rows().len() < self.original().len() && stage.waiting()
                && stage.original() == self.original() && stage.rows() == self.rows(),
        },
    {
        let ghost original = self.original();
        let ghost index = self.rows().len() as int;
        assert(self.pending.remaining() == original.skip(index));
        if let Some(replacement) = self.pending.next() {
            assert(replacement == original[index]);
            assert(self.pending.remaining() =~= original.skip(index + 1));
            DeltaStep::Stage(DeltaRow { batch:self,replacement })
        } else {
            assert(index == original.len());
            DeltaStep::Complete(self.rows)
        }
    }
}

impl<T> DeltaRow<T> {
    pub(super) closed spec fn original(&self) -> Seq<Replacement> { self.batch.original() }

    pub(super) closed spec fn rows(&self) -> Seq<T> { self.batch.rows() }

    #[verifier::prophetic]
    pub(super) closed spec fn waiting(&self) -> bool {
        let index = self.rows().len() as int;
        index < self.original().len() && self.replacement == self.original()[index]
        && self.batch.pending.remaining() == self.original().skip(index + 1)
    }

    pub(super) fn stage<E,F:FnOnce(Replacement)->Result<T,E>>(
        self, stage:F,
    ) -> (out:Result<DeltaRows<T>,E>)
        requires self.waiting(), stage.requires((self.original()[self.rows().len() as int],)),
        ensures match out {
            Err(error) => stage.ensures((self.original()[self.rows().len() as int],),Err(error)),
            Ok(next) => next.ready() && next.original() == self.original()
                && (exists|row:T| next.rows() == self.rows().push(row)
                    && #[trigger] stage.ensures((self.original()[self.rows().len() as int],),Ok(row))),
        },
    {
        let row = stage(self.replacement)?;
        let mut batch = self.batch;
        batch.rows.push(row);
        Ok(batch)
    }
}

/// Preserve all condition results in order and permit staging only when all match.
pub(crate) fn collect_batch_conditions<R>(observed:Vec<(bool,R)>) -> (out:(bool,Vec<R>))
    ensures
        out.0 == (forall|i:int| 0 <= i < observed@.len() ==> (#[trigger] observed@[i]).0),
        out.1.len() == observed.len(),
        forall|i:int| 0 <= i < observed@.len() ==> out.1@[i] == (#[trigger] observed@[i]).1,
{
    let ghost original = observed@;
    let mut matched = true;
    let mut rows = Vec::with_capacity(observed.len());
    for (equal,row) in iter: observed
        invariant iter.seq() == original, rows.len() == iter.index(),
            matched == (forall|i:int| 0 <= i < iter.index() ==> (#[trigger] original[i]).0),
            forall|i:int| 0 <= i < iter.index() ==> rows@[i] == (#[trigger] original[i]).1,
    {
        let ghost all_before = matched;
        matched &= equal;
        rows.push(row);
        assert((forall|i:int| 0 <= i <= iter.index() ==> (#[trigger] original[i]).0)
            == (all_before && equal)) by {
            assert(original[iter.index()].0 == equal);
        };
    }
    (matched,rows)
}

/// Compare the value read at the exact condition address with the expected value.
pub(crate) fn batch_condition_at<H,E,Read:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,E>>(
    header:&H,key:&[u8],expected:Option<&[u8]>,read:Read,
) -> (out:Result<bool,E>)
    requires read.requires((header,key)),
    ensures match out {
        Ok(matched) => exists|previous:Option<Vec<u8>>| #[trigger] read.ensures((header,key),Ok(previous))
            && matched == (bytes(previous) == match expected { Some(value)=>Some(value@), None=>None }),
        Err(error) => read.ensures((header,key),Err(error)),
    },
{
    let previous = read(header,key)?;
    Ok(same(previous.as_ref(),expected))
}

impl Replacement {
    pub(crate) closed spec fn fields(&self) -> (Seq<u8>,Option<Seq<u8>>,Option<(Option<usize>,bool)>) {
        (self.key@,bytes(self.value),match self.previous {
            PreviousValue::Unread => None,
            PreviousValue::Loaded {previous_len,unchanged} => Some((previous_len,unchanged)),
        })
    }

    pub(super) fn into_parts(self) -> (out:(Vec<u8>,PreviousValue,Option<Vec<u8>>))
        ensures out.0@ == self.fields().0, bytes(out.2) == self.fields().1,
            self.fields().2 == match out.1 {
                PreviousValue::Unread => None,
                PreviousValue::Loaded {previous_len,unchanged} => Some((previous_len,unchanged)),
            },
    {
        (self.key,self.previous,self.value)
    }

    #[cfg(any(test, all(feature = "legacy-surrealkv", not(target_family = "wasm"))))]
    pub(crate) fn new(key:Vec<u8>,value:Option<Vec<u8>>) -> Self {
        Self {key,previous:PreviousValue::Unread,value}
    }

    pub(crate) fn observed(key:Vec<u8>,previous:Option<Vec<u8>>,value:Option<Vec<u8>>) -> (out:Self)
        ensures out.fields() == (key@,bytes(value),Some((match previous {Some(v) => Some(v.len()),None => None},
            bytes(previous) == bytes(value)))),
    {
        let unchanged = same(previous.as_ref(),match &value {Some(v) => Some(v.as_slice()),None => None});
        let previous_len = previous.map(|v:Vec<u8>| -> (n:usize) ensures n == v.len(), {v.len()});
        Self {key,previous:PreviousValue::Loaded {previous_len,unchanged},value}
    }

    /// Stage exactly the requested change after reading the same address at this header.
    pub(crate) fn stage_if_changed<H,E,F:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,E>>(
        header:&H,key:Vec<u8>,value:Option<Vec<u8>>,read:F,
    ) -> (out:Result<Option<Self>,E>)
        requires forall|address:&[u8]| #[trigger] address@ == key@ ==> read.requires((header,address)),
        ensures match out {
            Err(error) => exists|address:&[u8]| address@ == key@ && #[trigger] read.ensures((header,address),Err(error)),
            Ok(row) => exists|address:&[u8],previous:Option<Vec<u8>>|
                address@ == key@ && #[trigger] read.ensures((header,address),Ok(previous))
                && match row {
                    None => bytes(previous) == bytes(value),
                    Some(change) => bytes(previous) != bytes(value)
                        && change.fields() == (key@,bytes(value),
                            Some((match previous {Some(v)=>Some(v.len()),None=>None},false))),
                },
        },
    {
        let address = key.as_slice();
        let previous = read(header,address)?;
        if same(previous.as_ref(),match &value { Some(bytes)=>Some(bytes.as_slice()),None=>None }) {
            Ok(None)
        } else {
            Ok(Some(Self::observed(key,previous,value)))
        }
    }

    pub(crate) open spec fn decision(out:(bool,Vec<Self>,bool),key:Seq<u8>,prior:Option<Seq<u8>>,
        expected:Option<Seq<u8>>,new:Seq<u8>) -> bool {
        &&& out.0 == (prior == expected)
        &&& out.2 == (prior == expected && prior != Some(new))
        &&& out.1.len() == if out.2 {1int} else {0int}
        &&& out.2 ==> out.1@[0].fields() == (key,Some(new),Some((match prior {Some(v) => Some(v.len() as usize),None => None},false)))
    }

    pub(crate) fn compare_at<H,E,F:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,E>>(
        header:&H,key:&[u8],expected:Option<&[u8]>,new:&[u8],read:F)
        -> (out:Result<(bool,Vec<Self>,bool),E>)
        requires read.requires((header,key)),
        ensures match out {
            Err(e) => read.ensures((header,key),Err(e)),
            Ok(r) => exists|old:Option<Vec<u8>>| #[trigger] read.ensures((header,key),Ok(old)) &&
                Self::decision(r,key@,bytes(old),match expected {Some(v) => Some(v@),None => None},new@),
        },
    {
        let previous = read(header,key)?;
        Ok(Self::compare_exchange(key,previous,expected,new))
    }

    /// Read the addressed value at this attempt's header before choosing a replacement.
    pub(crate) fn set_at<H,E,F:FnOnce(&H,&[u8])->Result<Option<Vec<u8>>,E>>(
        header:&H,key:&[u8],new:&[u8],read:F,
    ) -> (out:Result<((),Vec<Self>,bool),E>)
        requires read.requires((header,key)),
        ensures match out {
            Err(e)=>read.ensures((header,key),Err(e)),
            Ok((_,rows,changed))=>exists|observed:Option<Vec<u8>>| #[trigger] read.ensures((header,key),Ok(observed)) &&
                Self::assignment(rows@,changed,key@,bytes(observed),new@),
        },
    {
        let previous=read(header,key)?;
        let (rows,changed)=Self::assign(key,previous,new);
        Ok(((),rows,changed))
    }

    pub(crate) open spec fn assignment(rows:Seq<Self>,changed:bool,key:Seq<u8>,prior:Option<Seq<u8>>,new:Seq<u8>) -> bool {
        &&& changed==(prior!=Some(new))
        &&& rows.len()==if changed {1int} else {0int}
        &&& changed ==> rows[0].fields()==(key,Some(new),Some((match prior {Some(v)=>Some(v.len() as usize),None=>None},false)))
    }

    /// The enclosing writer retries on a root conflict. This decision uses only
    /// the value read at the current attempt's immutable header.
    fn compare_exchange(key:&[u8],previous:Option<Vec<u8>>,expected:Option<&[u8]>,new:&[u8])
        -> (out:(bool,Vec<Self>,bool))
        ensures Self::decision(out,key@,bytes(previous),match expected {Some(v) => Some(v@),None => None},new@),
    {
        if !same(previous.as_ref(),expected) {return (false,Vec::new(),false);}
        let (rows,changed)=Self::assign(key,previous,new);
        (true,rows,changed)
    }

    fn assign(key:&[u8],previous:Option<Vec<u8>>,new:&[u8]) -> (out:(Vec<Self>,bool))
        ensures Self::assignment(out.0@,out.1,key@,bytes(previous),new@),
    {
        if same(previous.as_ref(),Some(new)) {return (Vec::new(),false);}
        let previous_len = previous.map(|v:Vec<u8>| -> (n:usize) ensures n == v.len(), {v.len()});
        let mut address = Vec::with_capacity(key.len());
        address.extend_from_slice(key);
        let mut value = Vec::with_capacity(new.len());
        value.extend_from_slice(new);
        assert(address@ =~= key@);
        assert(value@ =~= new@);
        assert(previous_len == match bytes(previous) {Some(v) => Some(v.len() as usize),None => None});
        let row = Self {key:address,previous:PreviousValue::Loaded {previous_len,unchanged:false},
            value:Some(value)};
        (vec![row],true)
    }
}
}
