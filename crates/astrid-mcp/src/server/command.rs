//! Adapt the configured stdio server to the native command builders.
use super::{ServerManager, build_unsandboxed_command, stdio_policy};
use crate::config::ServerConfig;
use crate::error::{McpError, McpResult};
use tokio::process::Command;

pub(super) struct PreparedStdio {
    pub(super) command: Command,
    #[cfg(target_os = "linux")]
    pub(super) gated: Option<GatedStdio>,
}

#[cfg(target_os = "linux")]
pub(super) struct GatedStdio {
    pub(super) report: astrid_workspace::sandbox::LinuxSandboxLaunchReport,
    pub(super) payload_pin: std::fs::File,
}

impl PreparedStdio {
    fn ordinary(command: Command) -> Self {
        Self {
            command,
            #[cfg(target_os = "linux")]
            gated: None,
        }
    }
}

struct NativeBuilder<'a> {
    manager: &'a ServerManager,
    name: &'a str,
    #[cfg(target_os = "linux")]
    package: Option<&'a astrid_core::native_executable::PackageExecutable>,
}

impl stdio_policy::Builder<ServerConfig, PreparedStdio, McpError> for NativeBuilder<'_> {
    fn sandboxed(
        &mut self,
        program: &str,
        config: &ServerConfig,
        network: bool,
    ) -> McpResult<PreparedStdio> {
        self.manager.build_sandboxed_command(
            self.name,
            program,
            config,
            network,
            #[cfg(target_os = "linux")]
            self.package,
        )
    }

    fn direct(&mut self, program: &str, config: &ServerConfig) -> PreparedStdio {
        PreparedStdio::ordinary(build_unsandboxed_command(self.name, program, config))
    }
}

impl ServerManager {
    pub(super) fn prepare_stdio(
        &self,
        name: &str,
        program: &str,
        config: &ServerConfig,
        #[cfg(target_os = "linux")] package: Option<
            &astrid_core::native_executable::PackageExecutable,
        >,
    ) -> McpResult<PreparedStdio> {
        stdio_policy::prepare(
            &mut NativeBuilder {
                manager: self,
                name,
                #[cfg(target_os = "linux")]
                package,
            },
            program,
            config,
            config.trusted,
            config.allow_network,
        )
    }

    #[cfg(test)]
    pub(super) fn prepare_stdio_command(
        &self,
        name: &str,
        program: &str,
        config: &ServerConfig,
    ) -> McpResult<Command> {
        self.prepare_stdio(
            name,
            program,
            config,
            #[cfg(target_os = "linux")]
            None,
        )
        .map(|prepared| prepared.command)
    }
}

struct Child<'a> {
    program: &'a std::path::Path,
    args: &'a [String],
    #[cfg(target_os = "linux")]
    package: Option<&'a astrid_core::native_executable::PackageExecutable>,
}

struct NativeAssembler {
    #[cfg(target_os = "linux")]
    gate: Option<std::sync::Arc<std::fs::File>>,
}

impl stdio_policy::Assembler<astrid_workspace::SandboxPrefix, Child<'_>, McpResult<PreparedStdio>>
    for NativeAssembler
{
    fn wrapped(
        &mut self,
        prefix: astrid_workspace::SandboxPrefix,
        child: &Child<'_>,
    ) -> McpResult<PreparedStdio> {
        #[cfg(target_os = "linux")]
        if let Some(gate) = self.gate.take() {
            use super::linux_launch::{
                GATE_TARGET, LINUX_LAUNCH_GATE_ARGUMENT, LINUX_SEALED_LAUNCH_GATE_ARGUMENT,
            };

            let mut prefix = prefix;
            let (payload_pin, selected, sealed) = payload_policy::prepare(
                child.package,
                |package| {
                    prefix.mount_sealed_package_image(package)?;
                    let (pin, selected) = package.gate_pin()?;
                    Ok((pin, selected, package.sealed_content()))
                },
                || {
                    astrid_core::native_executable::open_executable(child.program)
                        .map(|(pin, selected)| (pin, selected, None))
                },
            )
            .map_err(McpError::IoError)?;
            let (command, report) = prefix
                .into_gated_reported_command(gate, std::path::Path::new(GATE_TARGET))
                .map_err(McpError::IoError)?;
            let mut command = Command::from(command);
            command.arg(GATE_TARGET);
            if let Some(content) = sealed {
                let (len, digest) = content.gate_fields();
                command
                    .arg(LINUX_SEALED_LAUNCH_GATE_ARGUMENT)
                    .arg(child.program)
                    .arg(len.to_string())
                    .arg(digest.to_hex().as_str());
            } else {
                let (device, inode) = selected.components();
                command
                    .arg(LINUX_LAUNCH_GATE_ARGUMENT)
                    .arg(child.program)
                    .arg(device.to_string())
                    .arg(inode.to_string());
            }
            command.args(child.args);
            return Ok(PreparedStdio {
                command,
                gated: Some(GatedStdio {
                    report,
                    payload_pin,
                }),
            });
        }
        #[cfg(target_os = "linux")]
        if child.package.is_some() {
            return Err(package_requires_gate());
        }
        let mut command = Command::from(prefix.into_command());
        command.arg(child.program).args(child.args);
        Ok(PreparedStdio::ordinary(command))
    }

    fn bare(&mut self, child: &Child<'_>) -> McpResult<PreparedStdio> {
        #[cfg(target_os = "linux")]
        if child.package.is_some() {
            return Err(package_requires_gate());
        }
        #[cfg(target_os = "linux")]
        if self.gate.is_some() {
            return Err(McpError::ConfigError(
                "hosted native MCP launch requires Bubblewrap containment".to_owned(),
            ));
        }
        let mut command = Command::new(child.program);
        command.args(child.args);
        Ok(PreparedStdio::ordinary(command))
    }
}

#[cfg(target_os = "linux")]
fn package_requires_gate() -> McpError {
    McpError::ConfigError("native MCP package execution requires its hosted gate".to_owned())
}

#[cfg(target_os = "linux")]
mod payload_policy;

pub(super) fn assemble_child(
    prefix: McpResult<Option<astrid_workspace::SandboxPrefix>>,
    program: &std::path::Path,
    args: &[String],
    #[cfg(target_os = "linux")] launch: Option<&super::linux_launch::LinuxLaunch>,
    #[cfg(target_os = "linux")] package: Option<&astrid_core::native_executable::PackageExecutable>,
) -> McpResult<PreparedStdio> {
    #[cfg(target_os = "linux")]
    let gate = match launch {
        Some(launch) => Some(std::sync::Arc::clone(launch.gate.as_ref().ok_or_else(
            || {
                McpError::ConfigError(
                    "hosted native MCP launch has no trusted payload gate".to_owned(),
                )
            },
        )?)),
        None => None,
    };
    stdio_policy::assemble(
        &mut NativeAssembler {
            #[cfg(target_os = "linux")]
            gate,
        },
        prefix,
        &Child {
            program,
            args,
            #[cfg(target_os = "linux")]
            package,
        },
    )?
}
