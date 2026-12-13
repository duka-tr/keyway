use serde::Serialize;
use thiserror::Error;

/// UI-facing error codes. Serialized as camelCase strings (`"wrongPassword"`); front-ends
/// map each code to a localized message (`error-wrong-password` etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum AppError {
    /// No vault file yet.
    #[error("noVault")]
    NoVault,
    /// A vault already exists.
    #[error("vaultExists")]
    VaultExists,
    /// The file is not a (supported) vault.
    #[error("notAVault")]
    NotAVault,
    /// The vault is locked.
    #[error("locked")]
    Locked,
    /// Wrong master password.
    #[error("wrongPassword")]
    WrongPassword,
    /// The recovery key text is malformed or has a typo.
    #[error("invalidRecoveryKey")]
    InvalidRecoveryKey,
    /// The recovery key does not belong to this vault.
    #[error("wrongRecoveryKey")]
    WrongRecoveryKey,
    /// Master password too short.
    #[error("weakPassword")]
    WeakPassword,
    /// The password of a share package is too short.
    #[error("weakSharePassword")]
    WeakSharePassword,
    /// The password is one of the first anyone would guess.
    #[error("commonPassword")]
    CommonPassword,
    /// The vault is damaged or tampered with.
    #[error("corrupt")]
    Corrupt,
    /// Unknown item.
    #[error("notFound")]
    NotFound,
    /// Unknown field or secret key.
    #[error("fieldNotFound")]
    FieldNotFound,
    /// A name is required.
    #[error("nameRequired")]
    NameRequired,
    /// Secrets not allowed by the item's policy.
    #[error("policyViolation")]
    PolicyViolation,
    /// Invalid folder.
    #[error("invalidParent")]
    InvalidParent,
    /// Folder not empty.
    #[error("folderNotEmpty")]
    FolderNotEmpty,
    /// Custom field names must be non-empty and unique.
    #[error("invalidField")]
    InvalidField,
    /// A window rule is empty or too long, or there are too many rules.
    #[error("invalidWindowRule")]
    InvalidWindowRule,
    /// A settings value is out of range.
    #[error("invalidSettings")]
    InvalidSettings,
    /// The entry has neither a username nor a password to type.
    #[error("nothingToType")]
    NothingToType,
    /// The window to type into is gone or no longer in the foreground; nothing was typed.
    #[error("autoTypeTargetLost")]
    AutoTypeTargetLost,
    /// Windows refused the input (typically an elevated target window).
    #[error("autoTypeBlocked")]
    AutoTypeBlocked,
    /// The shortcut is not a valid combination.
    #[error("invalidHotkey")]
    InvalidHotkey,
    /// Another application has registered this shortcut.
    #[error("hotkeyUnavailable")]
    HotkeyUnavailable,
    /// The import file is not a valid package or CSV.
    #[error("invalidImport")]
    InvalidImport,
    /// The share password does not open the package (or the package was altered).
    #[error("wrongSharePassword")]
    WrongSharePassword,
    /// Windows Hello is not set up on this device.
    #[error("helloUnavailable")]
    HelloUnavailable,
    /// The Windows Hello prompt was cancelled.
    #[error("helloCancelled")]
    HelloCancelled,
    /// Hello is not enabled for this vault, or its credential is gone (re-enable it).
    #[error("helloNotEnabled")]
    HelloNotEnabled,
    /// Windows Hello failed, or did not produce a stable key; use the master password.
    #[error("helloFailed")]
    HelloFailed,
    /// The sync server cannot be reached; local copies still work.
    #[error("syncOffline")]
    SyncOffline,
    /// This user was removed from a shared vault; its local copy was deleted.
    #[error("syncRemoved")]
    SyncRemoved,
    /// The server says this user has no access to a shared vault but sent no signed
    /// proof; the local copy is kept.
    #[error("syncAccessLost")]
    SyncAccessLost,
    /// An item id exists in more than one shared vault; it is not used.
    #[error("itemAmbiguous")]
    ItemAmbiguous,
    /// The role in the shared vault does not allow this.
    #[error("syncForbidden")]
    SyncForbidden,
    /// The invite code was already used, revoked or has expired.
    #[error("inviteUnusable")]
    InviteUnusable,
    /// The code is mistyped or not a KeyWay code.
    #[error("invalidCode")]
    InvalidCode,
    /// The generator's options leave no characters to choose from, or are out of range.
    #[error("invalidGenerator")]
    InvalidGenerator,
    /// The device code was already used or has expired.
    #[error("deviceCodeUnusable")]
    DeviceCodeUnusable,
    /// This computer is connected to shared vaults as another person; the device code
    /// was not used.
    #[error("otherIdentity")]
    OtherIdentity,
    /// The organization allows no more computers for this person.
    #[error("deviceLimit")]
    DeviceLimit,
    /// The server needs a vault creation token (wrong or missing).
    #[error("creationToken")]
    CreationToken,
    /// The server operator suspended the account of this shared vault.
    #[error("accountSuspended")]
    AccountSuspended,
    /// The subscription of this shared vault has ended.
    #[error("accountExpired")]
    AccountExpired,
    /// Someone else changed this entry meanwhile; their version is now shown.
    #[error("syncConflict")]
    SyncConflict,
    /// The key for this part of the shared vault has not arrived yet.
    #[error("keyMissing")]
    KeyMissing,
    /// The server is too old or too new for this version of the app.
    #[error("incompatibleServer")]
    IncompatibleServer,
    /// The server refused or the data failed validation (details in the log).
    #[error("syncFailed")]
    SyncFailed,
    /// Reset refused: this user is the only admin of a shared vault others use.
    #[error("resetBlocked")]
    ResetBlocked,
    /// Clipboard unavailable.
    #[error("clipboard")]
    Clipboard,
    /// File system error.
    #[error("io")]
    Io,
    /// Unexpected internal error.
    #[error("internal")]
    Internal,
}
