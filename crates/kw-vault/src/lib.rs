//! Vault storage — schema 1 (ADR 0005, `docs/spec/vault-format.md` section 5).
//!
//! A vault is a single SQLite file. Rows hold only identifiers, revisions, timestamps
//! and encrypted envelopes. Each item has two envelopes:
//!
//! * **payload** — non-secret metadata (name, folder, template, fields). Decrypted when
//!   the vault is listed or searched.
//! * **secrets** — passwords and other secret fields. Decrypted only by
//!   [`Vault::reveal_secrets`].
#![warn(missing_docs)]

mod error;
mod model;
pub mod search;
mod store;
mod vault;
pub mod window;

pub use error::VaultError;
pub use model::{
    AutoTypeMode, Field, Item, ItemKind, ItemMeta, SecretPolicy, Secrets, WindowRule, templates,
};
pub use vault::Vault;

pub use kw_crypto::ids::Id as ItemId;
pub use kw_crypto::kdf::KdfParams;
pub use kw_crypto::recovery::RecoveryKey;

/// Vault file extension (ADR 0002).
pub const FILE_EXTENSION: &str = "kwvault";
/// Current schema version.
pub const SCHEMA_VERSION: i64 = 1;
