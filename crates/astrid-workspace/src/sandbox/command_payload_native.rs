//! Native Rust command observations and updates for the checked payload copy.
use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;

use super::command_payload::{CommandSink, Payload, append_payload};

pub(super) fn append(outer: &mut Command, inner: &Command, clear_env: bool) {
    let args: Vec<_> = inner.get_args().collect();
    let environment: Vec<_> = inner.get_envs().collect();
    append_payload(
        outer,
        &Payload {
            program: inner.get_program(),
            args: &args,
            environment: &environment,
            directory: inner.get_current_dir(),
        },
        clear_env,
    );
}

impl<'a> CommandSink<'a, OsStr, Path> for Command {
    fn clear_environment(&mut self) {
        self.env_clear();
    }

    fn append(&mut self, argument: &'a OsStr) {
        self.arg(argument);
    }

    fn override_variable(&mut self, key: &'a OsStr, value: Option<&'a OsStr>) {
        match value {
            Some(value) => self.env(key, value),
            None => self.env_remove(key),
        };
    }

    fn change_directory(&mut self, directory: &'a Path) {
        self.current_dir(directory);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requested_clear_drops_wrapper_environment_before_child_settings() {
        let mut child = Command::new("/usr/bin/true");
        child.env("ASTRID_PAYLOAD_CHILD", "child");

        for clear_env in [false, true] {
            let mut wrapper = Command::new("/usr/bin/true");
            wrapper.env("ASTRID_PAYLOAD_OUTER", "outer");
            append(&mut wrapper, &child, clear_env);
            assert_eq!(
                wrapper
                    .get_envs()
                    .any(|(key, _)| key == "ASTRID_PAYLOAD_OUTER"),
                !clear_env,
            );
            assert!(
                wrapper
                    .get_envs()
                    .any(|(key, value)| key == "ASTRID_PAYLOAD_CHILD"
                        && value == Some(OsStr::new("child")))
            );
        }
    }
}
