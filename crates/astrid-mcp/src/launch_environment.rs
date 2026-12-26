//! Keep payload settings inert until a hosted Linux launch has been admitted.

use std::collections::HashMap;

use astrid_core::env_policy::native_payload;
use tokio::process::Command;
use tracing::warn;

use crate::error::{McpError, McpResult};

pub(crate) fn configure(
    command: &mut Command,
    server: &str,
    env: &HashMap<String, String>,
    gated: bool,
) -> McpResult<()> {
    command.env_clear();

    command.env(
        native_payload::spawn_key("PATH", gated),
        "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
    );
    for name in ["HOME", "USER", "SHELL", "TERM", "LANG"] {
        if let Ok(value) = std::env::var(name) {
            command.env(native_payload::spawn_key(name, gated), value);
        }
    }
    for (name, value) in env {
        if gated && (name.is_empty() || name.contains(['=', '\0'])) {
            return Err(McpError::ConfigError(
                "native MCP payload environment has an invalid variable name".to_owned(),
            ));
        }
        if astrid_core::env_policy::is_blocked_spawn_env(name) {
            warn!(%server, key = %name, "Ignoring blocked env var from server config");
            continue;
        }
        command.env(native_payload::spawn_key(name, gated), value);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gated_wrapper_receives_only_inert_payload_names() {
        let mut command = Command::new("/bin/echo");
        configure(
            &mut command,
            "test",
            &HashMap::from([
                ("CUSTOM".to_owned(), "value".to_owned()),
                ("LD_PRELOAD".to_owned(), "blocked".to_owned()),
                (
                    "ASTRID_NATIVE_PAYLOAD_ENV_CUSTOM".to_owned(),
                    "nested".to_owned(),
                ),
            ]),
            true,
        )
        .unwrap();

        let decoded: HashMap<_, _> = command
            .as_std()
            .get_envs()
            .map(|(key, value)| {
                let key = native_payload::decode_key(key.to_str().unwrap()).unwrap();
                (key, value.unwrap().to_str().unwrap())
            })
            .collect();
        assert_eq!(
            decoded["PATH"],
            "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
        );
        assert_eq!(decoded["CUSTOM"], "value");
        assert_eq!(decoded["ASTRID_NATIVE_PAYLOAD_ENV_CUSTOM"], "nested");
        assert!(!decoded.contains_key("LD_PRELOAD"));
    }

    #[test]
    fn gated_environment_refuses_names_that_cannot_round_trip() {
        for name in ["", "PATH=alternate", "NAME\0suffix"] {
            let result = configure(
                &mut Command::new("/bin/echo"),
                "test",
                &HashMap::from([(name.to_owned(), "value".to_owned())]),
                true,
            );
            assert!(matches!(result, Err(McpError::ConfigError(_))));
        }
    }
}
