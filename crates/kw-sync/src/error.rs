use kw_protocol::ProtocolError;
use thiserror::Error;

/// Why a shared-vault operation failed. The app maps these to localized messages.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SyncError {
    /// The server cannot be reached (network, DNS, TLS, proxy). Local data still works.
    #[error("server unreachable")]
    Offline,
    /// The server speaks an incompatible protocol version.
    #[error("incompatible server")]
    IncompatibleServer,
    /// The device could not log in.
    #[error("not authorized")]
    Unauthorized,
    /// The log shows this user's signed removal, or the vault's signed deletion: the
    /// local copy may be deleted.
    #[error("removed from the vault")]
    Removed,
    /// The server says this user has no access (not a member, removed, vault deleted or
    /// unknown) without signed proof: keep the local copy.
    #[error("no access")]
    NotMember,
    /// The role or scope does not allow the action.
    #[error("not allowed")]
    Forbidden,
    /// The invite code was already used, revoked, or has expired.
    #[error("invite not usable")]
    InviteUnusable,
    /// The code is malformed or mistyped.
    #[error("invalid code")]
    InvalidCode,
    /// The device code was already used or has expired (the server no longer has it).
    #[error("device code not usable")]
    TransferUnusable,
    /// The organization of a vault here allows no more devices for this person.
    #[error("device limit reached")]
    DeviceLimit,
    /// The server refused to create a vault (creation token).
    #[error("creation token required")]
    CreationToken,
    /// The server does not know this user (any more): no member of a vault there, and no
    /// token or invite to register with. Not proof of a removal: keep the local copy.
    #[error("unknown to the server")]
    NotAdmitted,
    /// The server operator suspended the account this vault belongs to.
    #[error("account suspended")]
    AccountSuspended,
    /// The subscription this vault belongs to has ended.
    #[error("account expired")]
    AccountExpired,
    /// The server or the data broke a protocol rule (possible tampering). Syncing that
    /// vault stops; nothing is accepted.
    #[error("rejected: {0}")]
    Protocol(ProtocolError),
    /// The server's log contradicts what this device already accepted.
    #[error("server history changed")]
    Fork,
    /// A unit key needed for this item has not been delivered yet.
    #[error("key not available yet")]
    KeyMissing,
    /// The item does not exist.
    #[error("not found")]
    NotFound,
    /// Another server answer (code from the server).
    #[error("server error: {0}")]
    Server(String),
    /// Local storage failed.
    #[error("local storage error")]
    Storage,
}

impl From<ProtocolError> for SyncError {
    fn from(e: ProtocolError) -> Self {
        match e {
            ProtocolError::Forbidden(_) => Self::Forbidden,
            other => Self::Protocol(other),
        }
    }
}

impl From<rusqlite::Error> for SyncError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

impl From<serde_json::Error> for SyncError {
    fn from(_: serde_json::Error) -> Self {
        Self::Storage
    }
}

impl From<kw_crypto::CryptoError> for SyncError {
    fn from(_: kw_crypto::CryptoError) -> Self {
        Self::Protocol(ProtocolError::Decrypt)
    }
}
