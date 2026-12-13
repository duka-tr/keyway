use kw_crypto::CryptoError;
use thiserror::Error;

/// Errors returned by `kw-vault`. Messages are developer-facing; UIs map variants to
/// localized text.
#[derive(Debug, Error)]
pub enum VaultError {
    /// The file does not exist.
    #[error("vault file not found")]
    NotFound,
    /// Refusing to overwrite an existing file on create.
    #[error("a file already exists at the target path")]
    AlreadyExists,
    /// The file is not a Keyway vault.
    #[error("not a Keyway vault")]
    NotAVault,
    /// The vault was written by a newer or unknown schema.
    #[error("unsupported vault schema version {0}")]
    UnsupportedSchema(i64),
    /// The master password is wrong.
    #[error("wrong master password")]
    WrongPassword,
    /// The recovery key does not unlock this vault.
    #[error("wrong recovery key")]
    WrongRecoveryKey,
    /// The vault structure is damaged or was tampered with.
    #[error("vault is corrupt: {0}")]
    Corrupt(&'static str),
    /// No (live) item with this id.
    #[error("item not found")]
    ItemNotFound,
    /// Secrets were supplied for an item whose policy forbids storing them.
    #[error("this item's policy forbids storing secrets")]
    SecretPolicyViolation,
    /// A parent id does not reference a live folder, or the move would create a cycle.
    #[error("parent is not a valid folder in this vault")]
    InvalidParent,
    /// Only empty folders can be deleted.
    #[error("folder is not empty")]
    FolderNotEmpty,
    /// An item with this id already exists (live or deleted).
    #[error("an item with this id already exists")]
    IdInUse,
    /// An update tried to turn a folder into an entry or vice versa.
    #[error("an item cannot change between folder and entry")]
    KindMismatch,
    /// Cryptographic failure other than a wrong key.
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    /// SQLite error.
    #[error("storage error: {0}")]
    Storage(#[from] rusqlite::Error),
    /// Payload (de)serialization error.
    #[error("payload encoding error: {0}")]
    Encoding(#[from] serde_json::Error),
}
