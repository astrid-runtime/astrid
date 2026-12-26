//! Signed transcript for gateway bearers carrying a pairing generation.

use vstd::prelude::*;

verus! {

pub open spec fn encoding(claims: Seq<char>, registration: Seq<char>) -> Seq<char> {
    "astrid.gateway.device.v4\0"@ + claims + seq!['.'] + registration
}

proof fn unique_registration(a: Seq<char>, x: Seq<char>, b: Seq<char>, y: Seq<char>)
    requires
        !x.contains('.'), !y.contains('.'), encoding(a, x) == encoding(b, y),
    ensures a == b, x == y,
{
    let prefix = "astrid.gateway.device.v4\0"@;
    assert(encoding(a, x).len() == prefix.len() + a.len() + 1 + x.len());
    assert(encoding(b, y).len() == prefix.len() + b.len() + 1 + y.len());
    if a.len() < b.len() {
        let i = (prefix.len() + b.len()) as int;
        assert(0 <= i - prefix.len() - a.len() - 1 < x.len());
        assert(encoding(b, y)[i] == '.');
        assert(encoding(a, x)[i] == x[i - prefix.len() - a.len() - 1]);
        assert(x.contains('.'));
    }
    if b.len() < a.len() {
        let i = (prefix.len() + a.len()) as int;
        assert(0 <= i - prefix.len() - b.len() - 1 < y.len());
        assert(encoding(a, x)[i] == '.');
        assert(encoding(b, y)[i] == y[i - prefix.len() - b.len() - 1]);
        assert(y.contains('.'));
    }
    assert(a =~= b) by {
        assert forall|i: int| 0 <= i < a.len() implies a[i] == b[i] by {
            assert(encoding(a, x)[prefix.len() + i] == a[i]);
            assert(encoding(b, y)[prefix.len() + i] == b[i]);
        }
    }
    assert(encoding(a, x).len() == prefix.len() + a.len() + 1 + x.len());
    assert(encoding(b, y).len() == prefix.len() + b.len() + 1 + y.len());
    assert(x =~= y) by {
        assert forall|i: int| 0 <= i < x.len() implies x[i] == y[i] by {
            let j = prefix.len() + a.len() + 1 + i;
            assert(encoding(a, x)[j] == x[i]);
            assert(encoding(b, y)[j] == y[i]);
        }
    }
}

/// Construct the signed v4 transcript from the first five wire fields and the
/// canonical registration UUID. Equal transcripts bind equal claims and registrations.
#[must_use]
pub fn registration_transcript(claims: &str, registration: &str) -> (signed: String)
    ensures
        signed@ == encoding(claims@, registration@),
        !registration@.contains('.') ==> forall|c: Seq<char>, r: Seq<char>|
            !r.contains('.') && #[trigger] encoding(c, r) == signed@ ==> c == claims@ && r == registration@,
{
    let mut signed = "astrid.gateway.device.v4\0".to_owned();
    signed.push_str(claims);
    signed.push('.');
    signed.push_str(registration);
    proof {
        assert(signed@ == encoding(claims@, registration@));
        assert forall|c: Seq<char>, r: Seq<char>| !registration@.contains('.') && !r.contains('.')
            && #[trigger] encoding(c, r) == signed@ implies c == claims@ && r == registration@ by {
            unique_registration(c, r, claims@, registration@);
        }
    }
    signed
}

/// Domain-separate the device bearer carrying both a registration and an owner.
#[must_use]
pub fn device_owner_transcript(claims: &str, owner: &str) -> (signed: String)
    ensures signed@ == "astrid.gateway.device.v5\0"@ + encoding(claims@, owner@),
        !owner@.contains('.') ==> forall|c: Seq<char>, u: Seq<char>|
            !u.contains('.') && #[trigger] ("astrid.gateway.device.v5\0"@ + encoding(c, u)) == signed@
                ==> c == claims@ && u == owner@,
{
    let bound = registration_transcript(claims, owner);
    let mut signed = "astrid.gateway.device.v5\0".to_owned();
    signed.push_str(&bound);
    proof {
        let prefix = "astrid.gateway.device.v5\0"@;
        assert(signed@ == prefix + encoding(claims@, owner@));
        assert forall|c: Seq<char>, u: Seq<char>| !owner@.contains('.') && !u.contains('.')
            && #[trigger] ("astrid.gateway.device.v5\0"@ + encoding(c, u)) == signed@
            implies c == claims@ && u == owner@ by {
            let left = encoding(c, u);
            let right = encoding(claims@, owner@);
            assert(prefix + left == prefix + right);
            assert((prefix + left).len() == prefix.len() + left.len());
            assert((prefix + right).len() == prefix.len() + right.len());
            assert(left.len() == right.len());
            assert(left =~= right) by {
                assert forall|i: int| 0 <= i < left.len() implies left[i] == right[i] by {
                    assert((prefix + left)[prefix.len() + i] == left[i]);
                    assert((prefix + right)[prefix.len() + i] == right[i]);
                }
            }
            unique_registration(c, u, claims@, owner@);
        }
    }
    signed
}

}
