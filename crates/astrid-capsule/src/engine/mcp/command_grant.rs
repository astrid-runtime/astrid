//! Match the native MCP executable field against the manifest's grants.

pub(super) fn allows(command: &str, grants: &[String]) -> bool {
    grants.iter().any(|grant| grant == command)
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
