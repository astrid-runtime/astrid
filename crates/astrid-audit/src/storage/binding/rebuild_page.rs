//! Checked transfer of an audit rebuild cursor through row acknowledgements.
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::iter::IteratorSpec;

verus! {

/// Keep a page cursor private until all of its rows have been handled.
pub(in super::super) struct RebuildPage<C,R> {
    remaining: std::vec::IntoIter<(C,R)>,
    after: Option<C>,
    _input: Ghost<Seq<(C,R)>>,
}

pub(in super::super) enum RebuildPageStep<C,R> {
    Complete(Option<C>),
    Apply(RebuildPageRow<C,R>),
}

pub(in super::super) struct ApplyingRebuildRow<C,R>(RebuildPage<C,R>);

impl<C,R> ApplyingRebuildRow<C,R> {
    #[verifier::prophetic]
    pub(in super::super) closed spec fn page(&self) -> RebuildPage<C,R> { self.0 }

    pub(in super::super) fn acknowledge<E>(self,result:Result<(),E>) -> (out:Result<RebuildPage<C,R>,E>)
        requires self.page().settled(),
        ensures out.is_ok() == result.is_ok(),
            out == match result { Ok(()) => Ok(self.page()), Err(error) => Err(error) },
    {
        result?;
        Ok(self.0)
    }
}

/// The sequence-index rebuild uses the same page budget at either read.
pub(in super::super) const REBUILD_PAGE_LIMIT: usize = 128;

pub(in super::super) fn request_rebuild_page<S,C,W,Read:FnOnce(S,Option<C>,usize)->W>(
    session:S,cursor:Option<C>,read:Read,
) -> (out:W)
    requires read.requires((session,cursor,REBUILD_PAGE_LIMIT)),
    ensures read.ensures((session,cursor,REBUILD_PAGE_LIMIT),out),
{
    read(session,cursor,REBUILD_PAGE_LIMIT)
}

/// Start the next read only when the just-settled page returned a cursor.
pub(in super::super) fn continue_rebuild<S,C,W,Read:FnOnce(S,C)->W>(
    session:S,cursor:Option<C>,read:Read,
) -> (out:Option<W>)
    requires cursor matches Some(key) ==> read.requires((session,key)),
    ensures match cursor {
        None => out.is_none(),
        Some(key) => out matches Some(work) && read.ensures((session,key),work),
    },
{
    let key = cursor?;
    Some(read(session,key))
}

pub(in super::super) struct RebuildPageRow<C,R> {
    page: RebuildPage<C,R>,
    row: (C,R),
}

impl<C,R> RebuildPage<C,R> {
    pub(in super::super) closed spec fn input(&self) -> Seq<(C,R)> { self._input@ }

    #[verifier::prophetic]
    pub(in super::super) closed spec fn rows_left(&self) -> nat {
        self.remaining.remaining().len()
    }

    #[verifier::prophetic]
    pub(in super::super) closed spec fn settled(&self) -> bool {
        let left = self.remaining.remaining();
        let done = self.input().len()-left.len();
        &&& 0 <= done <= self.input().len()
        &&& left == self.input().skip(done)
        &&& self.after == if done == 0 { None } else { Some(self.input()[done-1].0) }
    }

    pub(in super::super) fn start(rows:Vec<(C,R)>) -> (page:Self)
        ensures page.input() == rows@, page.rows_left() == rows.len(), page.settled(),
    {
        let ghost original = rows@;
        let remaining = rows.into_iter();
        assert(original.skip(0) =~= original);
        Self { remaining, after: None, _input: Ghost(original) }
    }

    pub(in super::super) fn next(mut self) -> (step:RebuildPageStep<C,R>)
        requires self.settled(),
        ensures match step {
            RebuildPageStep::Complete(cursor) => self.rows_left() == 0 && cursor == if self.input().len() == 0 {
                None
            } else { Some(self.input().last().0) },
            RebuildPageStep::Apply(row) => row.waiting() && row.input() == self.input()
                && 0 < self.rows_left() <= self.input().len()
                && row.row() == self.input()[self.input().len()-self.rows_left()]
                && row.rows_left_after_write()+1 == self.rows_left(),
        },
    {
        let ghost original = self.input();
        let ghost before = self.remaining.remaining();
        let ghost done = original.len()-before.len();
        if let Some(row) = self.remaining.next() {
            assert(row == original[done]);
            assert(self.remaining.remaining() =~= original.skip(done+1));
            RebuildPageStep::Apply(RebuildPageRow { page:self,row })
        } else {
            assert(done == original.len());
            RebuildPageStep::Complete(self.after)
        }
    }
}

impl<C,R> RebuildPageRow<C,R> {
    pub(in super::super) closed spec fn input(&self) -> Seq<(C,R)> { self.page.input() }

    pub(in super::super) closed spec fn row(&self) -> (C,R) { self.row }

    #[verifier::prophetic]
    pub(in super::super) closed spec fn rows_left_after_write(&self) -> nat {
        self.page.rows_left()
    }

    #[verifier::prophetic]
    pub(in super::super) closed spec fn waiting(&self) -> bool {
        let left = self.page.remaining.remaining();
        let done = self.input().len()-left.len()-1;
        &&& 0 <= done < self.input().len()
        &&& self.row() == self.input()[done]
        &&& left == self.input().skip(done+1)
    }

    pub(in super::super) fn apply<W,Seen:FnOnce(&R)->bool,Apply:FnOnce(Option<R>)->W>(self,seen:Seen,apply:Apply)
        -> (out:(ApplyingRebuildRow<C,R>,W))
        requires self.waiting(), seen.requires((&self.row().1,)),
            seen.ensures((&self.row().1,),true) ==> apply.requires((None,)),
            seen.ensures((&self.row().1,),false) ==> apply.requires((Some(self.row().1),)),
        ensures out.0.page().input() == self.input(), out.0.page().settled(),
            out.0.page().rows_left() == self.rows_left_after_write(),
            (seen.ensures((&self.row().1,),true) && apply.ensures((None,),out.1))
            || (seen.ensures((&self.row().1,),false) && apply.ensures((Some(self.row().1),),out.1)),
    {
        let mut page = self.page;
        let selected = super::pending_rebuild_unseen(self.row,seen);
        let (key, work) = super::pending_rebuild_row(selected,apply);
        page.after = Some(key);
        (ApplyingRebuildRow(page),work)
    }
}

}
