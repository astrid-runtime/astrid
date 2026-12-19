//! Match the native MCP executable field against the manifest's grants.

use vstd::prelude::*;

verus! {

pub(super) fn allows(command: &str, grants: &[String]) -> (allowed: bool)
    ensures allowed <==> exists|i: int| 0 <= i < grants@.len()
        && #[trigger] grants@[i]@ == command@,
{
    let mut index = 0usize;
    while index < grants.len()
        invariant
            index <= grants@.len(),
            forall|i: int| 0 <= i < index ==> #[trigger] grants@[i]@ != command@,
        decreases grants@.len() - index,
    {
        if grants[index].as_str() == command {
            return true;
        }
        let Some(next) = index.checked_add(1) else {
            return false;
        };
        index = next;
    }
    false
}

}

#[cfg(test)]
mod tests {
    use super::allows;

    #[test]
    fn matches_the_complete_command_field() {
        let grants = ["demo".to_owned(), "tools/Example Tool".to_owned()];
        assert!(allows("demo", &grants));
        assert!(allows("tools/Example Tool", &grants));
        assert!(!allows("demo other", &grants));
        assert!(!allows("tools/Example", &grants));
        assert!(!allows("demo", &[]));
    }
}
