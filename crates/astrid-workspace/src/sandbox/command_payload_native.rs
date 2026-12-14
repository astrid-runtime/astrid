//! Native Rust command observations and updates for the checked payload copy.
use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;

use super::command_payload::{CommandSink, Payload, append_payload};

pub(super) fn append(outer: &mut Command, inner: &Command) {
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
    );
}

impl<'a> CommandSink<'a, OsStr, Path> for Command {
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
