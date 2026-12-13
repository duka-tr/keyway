//! Keyway team sync protocol (ADR 0017, `docs/design/team-sync.md`).
//!
//! This crate contains **no I/O**. It defines what clients and the server exchange and
//! how every piece is signed, encrypted and validated:
//!
//! * [`identity`] — user identities (Ed25519 + HPKE X25519), user ids, device certificates;
//! * [`log`] — the signed, hash-chained membership log and its validation rules;
//! * [`grant`] — delivery of unit keys to members and invites (HPKE);
//! * [`record`] — encrypted, signed item records of a shared vault;
//! * [`code`] — invite (`KWI2-`) and device (`KWD1-`) codes.
//!
//! The server and every client run the same validation code, so a malicious server can
//! refuse service but cannot make a client accept a forged change.
//!
//! Protocol 2 (security audit, 2026-11) differs from protocol 1 in: records and grants
//! name the log head they were made at (fork detection), writes are checked against the
//! author's *current* rights, invite codes carry a hash of the vault's genesis entry,
//! log entries have size limits, pending invites lapse when their creator stops being
//! an admin, and vault deletion is a signed log operation.
//!
//! Verification round 1 (R1) refined protocol 2 before release: a record or grant is
//! valid if its author had the right *at the log position it names* (so an edit made
//! just before its author left stays valid, while nobody can sign at a position where
//! they had no right), and the log commits to every unit key, so a delivered key is
//! checked against the commitment.
#![warn(missing_docs)]

pub mod code;
mod error;
pub mod grant;
pub mod identity;
pub mod log;
pub mod record;
pub mod wire;

pub use error::ProtocolError;
pub use kw_crypto::ids::Id;

/// Protocol version spoken by this crate.
pub const PROTOCOL_VERSION: u32 = 2;

/// Size limits enforced by the log rules, so that the replayed state stays small.
pub mod limits {
    /// Largest encrypted invite label or display name (bytes).
    pub const MAX_LABEL: usize = 1024;
    /// Most units named in one scope.
    pub const MAX_SCOPE_UNITS: usize = 512;
    /// Most live units in a vault.
    pub const MAX_UNITS: usize = 2000;
    /// Most invites (any status) in a vault.
    pub const MAX_INVITES: usize = 2000;
    /// Longest invite validity (seconds after the entry's time): 31 days.
    pub const MAX_INVITE_SECONDS: i64 = 31 * 86_400;
}

/// The implicit unit holding top-level entries and vault settings. Every member can
/// access it.
pub const GENERAL_UNIT: Id = Id::from_bytes([0; 16]);

const KEY_COMMITMENT_DOMAIN: &str = "keyway/v2/unit-key-commitment";

/// The commitment to a unit key that the log entry creating it carries (`Genesis` for
/// General at epoch 0, `AddUnit` for a unit's first key, `Rotate` for every later one).
/// Recipients accept a delivered key only if it matches, so a member cannot slip
/// another member a key of their own (security audit R1-3). Unit keys are 256-bit
/// random, so the commitment reveals nothing about them.
pub fn key_commitment(
    vault: &Id,
    unit: &Id,
    epoch: u32,
    key: &kw_crypto::keys::SecretKey,
) -> [u8; 32] {
    hash(
        KEY_COMMITMENT_DOMAIN,
        &[
            vault.as_bytes(),
            unit.as_bytes(),
            &epoch.to_le_bytes(),
            key.expose(),
        ],
    )
}

/// Fill `buf` from the operating system CSPRNG.
pub(crate) fn random<const N: usize>() -> Result<[u8; N], ProtocolError> {
    let mut buf = [0u8; N];
    rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut buf)
        .map_err(|_| ProtocolError::Rng)?;
    Ok(buf)
}

/// SHA-256 over domain-separated, length-prefixed parts.
pub(crate) fn hash(domain: &str, parts: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut ad = kw_crypto::ad::AssociatedData::new(domain);
    for p in parts {
        ad = ad.with(p);
    }
    Sha256::digest(ad.as_bytes()).into()
}
