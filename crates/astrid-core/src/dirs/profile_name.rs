//! Lexical filename of a principal's entry in the system-managed profiles directory.
use vstd::prelude::*;

verus! {

pub(super) fn filename(owner:&str) -> (name:String)
    ensures name@ == owner@ + ".toml"@,
{
    let mut name=owner.to_owned();
    name.push_str(".toml");
    name
}

}
