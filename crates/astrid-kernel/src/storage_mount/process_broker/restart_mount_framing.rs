//! Frame a complete mount-table read before exposing rows to restart recovery.
use vstd::prelude::*;

verus! {

pub(super) closed spec fn framed(bytes: Seq<u8>, ends: Seq<usize>, limit: usize) -> bool {
    &&& forall|j: int| 0 <= j < ends.len() ==> (#[trigger] ends[j]) < limit
        && bytes[ends[j] as int] == b'\n'
        && (j > 0 ==> ends[j-1] < ends[j])
    &&& forall|i: int| 0 <= i < limit && #[trigger] bytes[i] == b'\n'
        ==> ends.contains(i as usize)
}

pub(super) proof fn covers_newline(bytes: Seq<u8>, ends: Seq<usize>, limit: usize, i: int)
    requires framed(bytes, ends, limit), 0 <= i < limit, bytes[i] == b'\n',
    ensures ends.contains(i as usize),
{
    reveal(framed);
}

pub(super) open spec fn start(ends: Seq<usize>, j: int) -> int {
    if j == 0 { 0 } else { ends[j-1] as int + 1 }
}

pub(super) proof fn row_bounds(bytes: Seq<u8>, ends: Seq<usize>, limit: usize, i: int)
    requires framed(bytes, ends, limit), 0 <= i < ends.len(),
    ensures 0 <= start(ends, i) <= ends[i] < limit,
{
    reveal(framed);
}

proof fn extend_frames(bytes: Seq<u8>, prior: Seq<usize>, cursor: usize)
    requires bytes.len() <= usize::MAX, cursor < bytes.len(), framed(bytes, prior, cursor), bytes[cursor as int] == b'\n',
    ensures framed(bytes, prior.push(cursor), cursor.saturating_add(1)),
{
    reveal(framed);
    let ends = prior.push(cursor);
    let next = cursor.saturating_add(1);
    assert(next > cursor);
    assert forall|j: int| 0 <= j < ends.len() implies
        (#[trigger] ends[j]) < next && bytes[ends[j] as int] == b'\n'
            && (j > 0 ==> ends[j-1] < ends[j]) by {
        if j == prior.len() {
            assert(ends[j] == cursor);
        } else {
            assert(ends[j] == prior[j]);
        }
    }
    assert forall|i: int| 0 <= i < next && #[trigger] bytes[i] == b'\n'
        implies ends.contains(i as usize) by {
        if i == cursor {
            assert(ends[prior.len() as int] == cursor);
        } else {
            assert(prior.contains(i as usize));
            let j = choose|j: int| 0 <= j < prior.len() && prior[j] == i as usize;
            assert(ends[j] == prior[j]);
        }
    }
}

proof fn advance_inside_row(bytes: Seq<u8>, ends: Seq<usize>, cursor: usize)
    requires bytes.len() <= usize::MAX, cursor < bytes.len(), framed(bytes, ends, cursor), bytes[cursor as int] != b'\n',
    ensures framed(bytes, ends, cursor.saturating_add(1)),
{
    reveal(framed);
}

pub(super) open spec fn separator_at(row: Seq<u8>, i: int) -> bool {
    0 <= i && i + 1 < row.len() && (i == 0 || row[i-1] == b' ') && row[i] == b'-' && row[i+1] == b' '
}

/// Locate the first standalone mountinfo separator, excluding embedded hyphens.
pub(super) fn field_separator(row: &[u8]) -> (out: Option<usize>)
    ensures match out {
        Some(i) => separator_at(row@, i as int)
            && forall|j: int| 0 <= j < i ==> !#[trigger] separator_at(row@, j),
        None => forall|j: int| 0 <= j < row.len() ==> !#[trigger] separator_at(row@, j),
    },
{
    let mut cursor = 0usize;
    while cursor.saturating_add(1) < row.len()
        invariant cursor <= row.len(),
            forall|j: int| 0 <= j < cursor ==> !#[trigger] separator_at(row@, j),
        decreases row.len() - cursor,
    {
        let previous = cursor.saturating_sub(1);
        let next = cursor.saturating_add(1);
        if (cursor == 0 || row[previous] == b' ') && row[cursor] == b'-' && row[next] == b' ' {
            return Some(cursor);
        }
        assert(!separator_at(row@, cursor as int));
        cursor = next;
    }
    assert forall|j: int| 0 <= j < row.len() implies !#[trigger] separator_at(row@, j) by {
        if j < cursor { assert(!separator_at(row@, j)); };
    }
    None
}

pub(super) open spec fn suffix_fields(bytes: Seq<u8>, first: int, second: int) -> bool {
    0 < first && first + 1 < second && second + 1 < bytes.len()
        && bytes[first] == b' ' && bytes[second] == b' '
        && forall|i: int| 0 <= i < bytes.len() && i != first && i != second
            ==> #[trigger] bytes[i] != b' '
}

pub(super) open spec fn fixed_fields(row: Seq<u8>, ends: Seq<usize>) -> bool {
    &&& ends.len() == 6
    &&& forall|j: int| 0 <= j < ends.len() ==>
        start(ends,j) < (#[trigger] ends[j]) < row.len() && row[ends[j] as int] == b' '
        && (forall|k: int| start(ends,j) <= k < ends[j] ==> #[trigger] row[k] != b' ')
    &&& ends[5] as int + 1 < row.len()
}

/// Locate the six required prefix fields without shifting an empty field.
pub(super) fn prefix_boundaries(row: &[u8]) -> (out: Option<[usize;6]>)
    ensures out matches Some(ends) ==> fixed_fields(row@, ends@),
{
    let mut ends = [0usize; 6];
    let mut field = 0usize;
    let mut lo = 0usize;
    let mut cursor = 0usize;
    while cursor < row.len()
        invariant field < 6, lo <= cursor <= row.len(),
            lo as int == start(ends@, field as int),
            forall|j: int| 0 <= j < field ==>
                start(ends@,j) < (#[trigger] ends@[j]) < row.len() && row@[ends@[j] as int] == b' '
                && (forall|k: int| start(ends@,j) <= k < ends@[j] ==> #[trigger] row@[k] != b' '),
            forall|k: int| lo <= k < cursor ==> #[trigger] row@[k] != b' ',
        decreases row.len() - cursor,
    {
        let next = cursor.saturating_add(1);
        if row[cursor] == b' ' {
            if lo == cursor {
                return None;
            }
            let ghost before = ends@;
            ends[field] = cursor;
            assert forall|j: int| 0 <= j <= field implies
                start(ends@,j) < (#[trigger] ends@[j]) < row.len() && row@[ends@[j] as int] == b' '
                && (forall|k: int| start(ends@,j) <= k < ends@[j] ==> #[trigger] row@[k] != b' ') by {
                assert(start(ends@,j) == start(before,j));
            }
            if field == 5 {
                if next == row.len() {
                    return None;
                }
                assert(fixed_fields(row@, ends@));
                return Some(ends);
            }
            field = field.saturating_add(1);
            lo = next;
        }
        cursor = next;
    }
    None
}

/// Locate the exact boundaries of the filesystem kind, source and super options.
pub(super) fn suffix_boundaries(bytes: &[u8]) -> (out: Option<(usize,usize)>)
    ensures out matches Some((first,second)) ==> suffix_fields(bytes@, first as int, second as int),
{
    let mut cursor = 0usize;
    let mut first: Option<usize> = None;
    let mut second: Option<usize> = None;
    while cursor < bytes.len()
        invariant cursor <= bytes.len(),
            first matches Some(i) ==> 0 < i < cursor && bytes@[i as int] == b' ',
            second matches Some(j) ==> j < cursor && bytes@[j as int] == b' '
                && (first matches Some(i) && i as int + 1 < j),
            forall|i: int| 0 <= i < cursor && first != Some(i as usize)
                && second != Some(i as usize) ==> #[trigger] bytes@[i] != b' ',
        decreases bytes.len() - cursor,
    {
        if bytes[cursor] == b' ' {
            if let Some(i) = first {
                if second.is_some() || i.saturating_add(1) == cursor {
                    return None;
                }
                second = Some(cursor);
            } else {
                if cursor == 0 {
                    return None;
                }
                first = Some(cursor);
            }
        }
        cursor = cursor.saturating_add(1);
    }
    let first = first?;
    let second = second?;
    if second.saturating_add(1) == bytes.len() {
        return None;
    }
    assert(suffix_fields(bytes@, first as int, second as int));
    Some((first,second))
}

/// Expose a table only when every complete row was accepted in order.
#[verifier::rlimit(30)]
pub(super) fn read_rows<Row, Error, Parse, Invalid>(
    bytes: &[u8], parse: Parse, invalid: Invalid,
) -> (out: Result<Vec<Row>, Error>)
    where Parse: Fn(&[u8], usize, usize) -> Result<Row, Error>,
        Invalid: FnOnce() -> Error,
    requires invalid.requires(()),
        forall|lo: usize, hi: usize| lo <= hi < bytes.len() ==>
            #[trigger] parse.requires((bytes, lo, hi)),
    ensures match out {
        Ok(rows) => bytes@.len() > 0 && bytes@.last() == b'\n'
            && exists|ends: Seq<usize>| framed(bytes@, ends, bytes.len()) && ends.len() == rows@.len()
                && forall|j: int| 0 <= j < ends.len() ==>
                    #[trigger] parse.ensures((bytes, start(ends,j) as usize, ends[j]), Ok(rows@[j])),
        Err(error) => invalid.ensures((), error)
            || exists|lo: usize, hi: usize| lo <= hi < bytes.len()
                && #[trigger] parse.ensures((bytes, lo, hi), Err(error)),
    },
{
    if bytes.last() != Some(&b'\n') {
        return Err(invalid());
    }
    let mut rows = Vec::new();
    let mut lo = 0usize;
    let mut cursor = 0usize;
    let ghost mut ends = Seq::<usize>::empty();
    proof { assert(framed(bytes@, ends, 0)) by { reveal(framed); }; }
    while cursor < bytes.len()
        invariant
            cursor <= bytes.len(), lo <= cursor,
            bytes@.len() > 0 && bytes@.last() == b'\n',
            lo as int == start(ends, ends.len() as int),
            framed(bytes@, ends, cursor), ends.len() == rows@.len(),
            forall|l: usize, h: usize| l <= h < bytes.len() ==>
                #[trigger] parse.requires((bytes,l,h)),
            forall|j: int| 0 <= j < ends.len() ==>
                #[trigger] parse.ensures((bytes, start(ends,j) as usize, ends[j]), Ok(rows@[j])),
        decreases bytes.len() - cursor,
    {
        let next = cursor.saturating_add(1);
        if bytes[cursor] == b'\n' {
            let row = parse(bytes, lo, cursor)?;
            let ghost before = rows@;
            let ghost prior = ends;
            let ghost lower = lo;
            rows.push(row);
            proof {
                ends = prior.push(cursor);
                extend_frames(bytes@, prior, cursor);
                assert forall|j: int| 0 <= j < ends.len() implies
                    #[trigger] parse.ensures((bytes, start(ends,j) as usize, ends[j]), Ok(rows@[j])) by {
                    if j == prior.len() {
                        assert(start(ends,j) == lower);
                        assert(rows@[j] == row);
                    } else {
                        assert(start(ends,j) == start(prior,j));
                        assert(rows@[j] == before[j]);
                    }
                }
            }
            lo = next;
        }
        proof {
            if bytes@[cursor as int] != b'\n' {
                advance_inside_row(bytes@, ends, cursor);
            }
        }
        cursor = next;
    }
    Ok(rows)
}

}
