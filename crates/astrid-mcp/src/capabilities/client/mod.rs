//! `AstridClientHandler` and bridge channel types.
//!
//! Split into focused submodules:
//! - [`bridge`] — bridge channel types from plugin subprocess output
//! - [`notice`] — connection identity and size constants
//! - [`handler`] — `AstridClientHandler` struct, builders, and core methods
//! - [`helpers`] — pure helper fns for inbound message processing
//! - [`rmcp_impl`] — `impl rmcp::ClientHandler for AstridClientHandler`

mod bridge;
mod handler;
mod helpers;
mod notice;
mod refresh;
mod refresh_policy;
mod rmcp_impl;

#[cfg(test)]
mod tests;

pub(crate) use handler::AstridClientHandler;
pub(crate) use notice::ConnectionIdentity;
pub(crate) use refresh::ToolRefresh;
