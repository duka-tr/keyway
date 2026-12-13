use thiserror::Error;

/// Errors returned by `kw-crypto`.
///
/// Decryption failures are deliberately undifferentiated: a wrong key, wrong associated
/// data and a tampered ciphertext all produce [`CryptoError::Decrypt`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    /// The operating system random number generator failed.
    #[error("the system random number generator is unavailable")]
    Rng,
    /// KDF parameters are outside the accepted bounds.
    #[error("key derivation parameters out of bounds: {0}")]
    KdfParams(&'static str),
    /// The key derivation function failed.
    #[error("key derivation failed")]
    Kdf,
    /// Authentication failed: wrong key, wrong context, or tampered data.
    #[error("decryption failed")]
    Decrypt,
    /// Encryption failed (only possible for absurdly large inputs).
    #[error("encryption failed")]
    Encrypt,
    /// The envelope is malformed or uses an unknown version or suite.
    #[error("malformed envelope: {0}")]
    Envelope(&'static str),
    /// A decrypted key has the wrong length.
    #[error("unwrapped key has the wrong length")]
    KeyLength,
    /// The recovery key text is malformed.
    #[error("invalid recovery key: {0}")]
    RecoveryKeyFormat(&'static str),
    /// The recovery key checksum does not match (typing error).
    #[error("recovery key checksum mismatch")]
    RecoveryKeyChecksum,
}
