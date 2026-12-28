//! A local, security-first MCP server for Tuta Mail.
//!
//! The crate is split along its trust boundaries:
//!
//! - [`session`] keeps the signed-in session in the system credential store.
//! - [`tuta`] reaches Tuta through its official SDK.
//! - [`mail`] defines what can be done with a mailbox, and does it with Tuta.
//! - [`server`] exposes a mailbox as MCP tools and asks a human before
//!   anything is moved to Trash.
//! - [`token`] is what clients of the HTTP server have to present.
//! - `handover` brings a session from `tutamcp sign-in` to a waiting server.
//! - [`cli`] and [`commands`] are the command line around them.

pub mod cli;
pub mod commands;
pub mod error;
mod handover;
pub mod mail;
pub mod server;
pub mod session;
pub mod token;
pub mod tuta;

pub use error::{Error, Result};
