//! Shared vaults on this device (ADR 0017, `docs/design/team-sync.md` §6).
//!
//! * [`client::Server`] — the HTTPS API client (OS trust store, system proxy);
//! * [`replica::Replica`] — the encrypted local copy of one shared vault;
//! * [`shared::SharedVault`] — create, join, sync, read/write, members, invites, rotation.
#![warn(missing_docs)]

pub mod client;
mod error;
pub mod replica;
pub mod shared;

pub use error::SyncError;
pub use kw_protocol::Id;
pub use kw_protocol::identity::Identity;
pub use kw_protocol::log::{Role, Scope};
pub use shared::{InviteView, MemberView, ReportLine, SharedItem, SharedVault, SyncReport};
