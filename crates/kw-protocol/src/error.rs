use thiserror::Error;

/// Why a protocol object was rejected. Messages are developer-facing; the client maps
/// them to localized text.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtocolError {
    /// The system random number generator failed.
    #[error("random number generator unavailable")]
    Rng,
    /// A signature does not verify.
    #[error("bad signature")]
    Signature,
    /// Decryption failed (wrong key, wrong context or tampered data).
    #[error("decryption failed")]
    Decrypt,
    /// Malformed bytes or text.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// The membership log breaks a rule (with the rule).
    #[error("membership log rejected: {0}")]
    Log(&'static str),
    /// The author lacks the role or scope for this action.
    #[error("not allowed: {0}")]
    Forbidden(&'static str),
    /// A code has a typing error (checksum mismatch).
    #[error("code checksum mismatch")]
    Checksum,
    /// The object refers to something unknown (user, invite, unit, sequence).
    #[error("unknown {0}")]
    Unknown(&'static str),
    /// The object was made on a different log history than ours (same position, other
    /// head): the server shows members different histories.
    #[error("log fork")]
    Fork,
}

impl From<kw_crypto::CryptoError> for ProtocolError {
    fn from(e: kw_crypto::CryptoError) -> Self {
        match e {
            kw_crypto::CryptoError::Rng => Self::Rng,
            _ => Self::Decrypt,
        }
    }
}
