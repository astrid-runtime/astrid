//! Selection from the compatibility backend's sorted key snapshot.
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::string::StringSliceAdditionalSpecFns;

verus! {

pub(super) open spec fn eligible(key: String, after: Option<&str>) -> bool {
    match after {
        None => true,
        Some(cursor) => crate::byte_order::below(cursor.spec_bytes(), vstd::utf8::encode_utf8(key@)),
    }
}

pub(super) open spec fn page(keys: Seq<String>, after: Option<&str>, limit: nat) -> Seq<String>
    decreases keys.len(),
{
    if keys.len() == 0 || limit == 0 {
        Seq::empty()
    } else if eligible(keys.last(), after) {
        seq![keys.last()] + page(keys.drop_last(), after, (limit - 1) as nat)
    } else {
        page(keys.drop_last(), after, limit)
    }
}

/// Consume the descending input from its smallest key, keeping the original
/// key objects and stopping once the requested page is full.
pub(super) fn select(mut keys: Vec<String>, after: Option<&str>, limit: usize) -> (out: Vec<String>)
    ensures
        out.len() <= limit,
        out@ == page(keys@, after, limit as nat),
        limit > 0 && out.len() == 0 ==> forall|i: int| 0 <= i < keys@.len()
            ==> !#[trigger] eligible(keys@[i], after),
{
    let ghost input = keys@;
    let mut out = Vec::new();
    while out.len() < limit && !keys.is_empty()
        invariant
            out.len() <= limit,
            keys.len() <= input.len(),
            keys@ == input.take(keys.len() as int),
            page(input, after, limit as nat)
                == out@ + page(keys@, after, (limit - out.len()) as nat),
            out.len() == 0 ==> forall|i: int| keys.len() <= i < input.len()
                ==> !#[trigger] eligible(input[i], after),
        decreases keys.len(),
    {
        let ghost before = keys@;
        let ghost selected = out@;
        if let Some(key) = keys.pop() {
            let key_text: &str = &key;
            let keep = match after {
                None => true,
                Some(cursor) => crate::byte_order::bytewise_less(cursor.as_bytes(), key_text.as_bytes()),
            };
            assert(keys@ =~= before.drop_last());
            assert(keys@ =~= input.take(keys.len() as int));
            assert(keep == eligible(before.last(), after));
            if keep {
                out.push(key);
                assert(out@ =~= selected + seq![before.last()]);
                assert(page(before, after, (limit - selected.len()) as nat)
                    == seq![before.last()] + page(keys@, after, (limit - out.len()) as nat));
                assert(out@ + page(keys@, after, (limit - out.len()) as nat)
                    =~= selected + page(before, after, (limit - selected.len()) as nat));
            } else {
                assert(page(before, after, (limit - out.len()) as nat)
                    == page(keys@, after, (limit - out.len()) as nat));
                assert(before.last() == input[keys.len() as int]);
            }
        } else {
            assert(false);
        }
    }
    assert(out.len() == limit || keys.len() == 0);
    assert(page(keys@, after, (limit - out.len()) as nat) == Seq::<String>::empty());
    assert(out@ + Seq::<String>::empty() =~= out@);
    out
}

}
