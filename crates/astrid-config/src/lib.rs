//! Unified configuration system for the Astrid runtime.
//!
//! This crate provides a single [`Config`] type that consolidates all
//! configuration previously scattered across `RuntimeConfig`, `BudgetConfig`,
//! `ServersConfig`, `GatewayConfig`, and `HooksConfig`.
//!
//! # Usage
//!
//! ```rust,no_run
//! use astrid_config::Config;
//!
//! // Load with full precedence chain (defaults → system → user → workspace → env).
//! let resolved = Config::load(Some(std::path::Path::new("."))).unwrap();
//! let config = resolved.config;
//! println!(
//!     "Max context tokens: {}",
//!     config.runtime.max_context_tokens
//! );
//! ```
//!
//! # Configuration Precedence
//!
//! From highest to lowest priority:
//!
//! 1. **Workspace** (selected project state config) — can only *tighten* security
//! 2. **User** (`~/.astrid/config.toml`)
//! 3. **System** (`/etc/astrid/config.toml`)
//! 4. **Environment variables** (`ASTRID_*`) — fallback only
//! 5. **Embedded defaults** (`defaults.toml` compiled into binary)
//!
//! Workspace file discovery accepts the runtime's validated
//! [`WorkspaceLayout`](astrid_core::dirs::WorkspaceLayout).

#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::all)]
#![deny(unreachable_pub)]
#![deny(clippy::unwrap_used)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

/// Audit log settings, including anchor-aware retention.
pub mod audit;
/// Pre-mount client configuration.
pub mod client;
/// Environment variable fallback resolution.
pub mod env;
/// Configuration error types.
pub mod error;
/// Native filesystem presentation settings.
pub mod filesystem;
/// Gateway and MCP listener configuration.
pub mod gateway;
/// Configuration file discovery and loading.
pub mod loader;
/// Layered configuration merging with precedence.
pub mod merge;
/// Operator-selected native secret responders.
pub mod native_input;
mod quiesce;
pub mod resources;
/// Resolved configuration display and serialization.
pub mod show;
/// Configuration struct definitions.
pub mod types;
/// Configuration validation rules.
pub mod validate;

// Re-export primary types at the crate root.
pub use client::{ClientConfig, MAX_RUN_IDLE_TIMEOUT_SECS};
pub use error::{ConfigError, ConfigResult};
pub use show::{ResolvedConfig, ShowFormat};
pub use types::*;

impl Config {
    /// Load configuration with full precedence chain.
    ///
    /// See [`loader::load`] for the full algorithm.
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`] if any config file is malformed or the final
    /// configuration fails validation.
    pub fn load(workspace_root: Option<&std::path::Path>) -> ConfigResult<ResolvedConfig> {
        loader::load(workspace_root, None)
    }

    /// Load configuration with an explicit home directory override.
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`] if any config file is malformed or the final
    /// configuration fails validation.
    pub fn load_with_home(
        workspace_root: Option<&std::path::Path>,
        astrid_home: &std::path::Path,
    ) -> ConfigResult<ResolvedConfig> {
        loader::load(workspace_root, Some(astrid_home))
    }

    /// Load configuration with an explicit workspace layout.
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`] if any config file is malformed or the final
    /// configuration fails validation.
    pub fn load_with_layout(
        workspace_root: Option<&std::path::Path>,
        workspace_layout: &astrid_core::dirs::WorkspaceLayout,
    ) -> ConfigResult<ResolvedConfig> {
        loader::load_with_layout(workspace_root, None, workspace_layout)
    }

    /// Load configuration with explicit home and workspace layout inputs.
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`] if any config file is malformed or the final
    /// configuration fails validation.
    pub fn load_with_home_and_layout(
        workspace_root: Option<&std::path::Path>,
        astrid_home: &std::path::Path,
        workspace_layout: &astrid_core::dirs::WorkspaceLayout,
    ) -> ConfigResult<ResolvedConfig> {
        loader::load_with_layout(workspace_root, Some(astrid_home), workspace_layout)
    }

    /// Load configuration from a single file (no layering).
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`] if the file cannot be read, parsed, or fails
    /// validation.
    pub fn load_file(path: &std::path::Path) -> ConfigResult<Self> {
        loader::load_file(path)
    }
}
