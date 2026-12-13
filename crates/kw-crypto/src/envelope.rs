//! Authenticated encryption envelopes — spec section 3.
//!
//! ```text
//! version (1) | suite (1) | nonce (24) | ciphertext (n) | tag (16)
//! ```
//!
//! The two header bytes are authenticated together with the caller's associated data.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

use crate::ad::AssociatedData;
use crate::keys::{SecretBytes, SecretKey};
use crate::{CryptoError, SUITE, fill_random};

/// Envelope format version.
pub const ENVELOPE_VERSION: u8 = 0x01;
/// Header length (version + suite).
pub const HEADER_LEN: usize = 2;
/// Nonce length for XChaCha20-Poly1305.
pub const NONCE_LEN: usize = 24;
/// Authentication tag length.
pub const TAG_LEN: usize = 16;
/// Minimum envelope length (empty plaintext).
pub const MIN_LEN: usize = HEADER_LEN + NONCE_LEN + TAG_LEN;

/// Encrypt `plaintext` under `key`, bound to `ad`, with a fresh random nonce.
pub fn seal(
    key: &SecretKey,
    ad: &AssociatedData,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;
    seal_with_nonce(key, ad, plaintext, &nonce)
}

/// Deterministic sealing with a caller-chosen nonce.
///
/// Only for generating golden test vectors. Reusing a nonce with the same key breaks
/// confidentiality; production code must use [`seal`].
#[doc(hidden)]
pub fn seal_with_nonce(
    key: &SecretKey,
    ad: &AssociatedData,
    plaintext: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let header = [ENVELOPE_VERSION, SUITE];
    let full_ad = authenticated_data(&header, ad);
    let cipher = XChaCha20Poly1305::new(key.expose().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad: &full_ad,
            },
        )
        .map_err(|_| CryptoError::Encrypt)?;

    let mut out = Vec::with_capacity(HEADER_LEN + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt and authenticate an envelope.
pub fn open(
    key: &SecretKey,
    ad: &AssociatedData,
    envelope: &[u8],
) -> Result<SecretBytes, CryptoError> {
    let parsed = Envelope::parse(envelope)?;
    let full_ad = authenticated_data(&parsed.header, ad);
    let cipher = XChaCha20Poly1305::new(key.expose().into());
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(parsed.nonce),
            Payload {
                msg: parsed.ciphertext_and_tag,
                aad: &full_ad,
            },
        )
        .map_err(|_| CryptoError::Decrypt)?;
    Ok(SecretBytes::new(plaintext))
}

fn authenticated_data(header: &[u8; HEADER_LEN], ad: &AssociatedData) -> Vec<u8> {
    let mut full = Vec::with_capacity(HEADER_LEN + ad.as_bytes().len());
    full.extend_from_slice(header);
    full.extend_from_slice(ad.as_bytes());
    full
}

/// A parsed (not yet authenticated) envelope.
#[derive(Debug, PartialEq, Eq)]
pub struct Envelope<'a> {
    header: [u8; HEADER_LEN],
    nonce: &'a [u8],
    ciphertext_and_tag: &'a [u8],
}

impl<'a> Envelope<'a> {
    /// Strictly parse envelope bytes. Never panics, whatever the input.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, CryptoError> {
        if bytes.len() < MIN_LEN {
            return Err(CryptoError::Envelope("too short"));
        }
        let (header, rest) = bytes.split_at(HEADER_LEN);
        if header[0] != ENVELOPE_VERSION {
            return Err(CryptoError::Envelope("unknown version"));
        }
        if header[1] != SUITE {
            return Err(CryptoError::Envelope("unknown suite"));
        }
        let (nonce, ciphertext_and_tag) = rest.split_at(NONCE_LEN);
        Ok(Self {
            header: [header[0], header[1]],
            nonce,
            ciphertext_and_tag,
        })
    }

    /// Length of the plaintext this envelope would decrypt to.
    pub fn plaintext_len(&self) -> usize {
        self.ciphertext_and_tag.len() - TAG_LEN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SecretKey {
        SecretKey::from_bytes([7; 32])
    }

    #[test]
    fn layout_matches_spec() {
        let ad = AssociatedData::new("t");
        let env = seal_with_nonce(&key(), &ad, b"abc", &[9; NONCE_LEN]).unwrap();
        assert_eq!(env.len(), MIN_LEN + 3);
        assert_eq!(env[0], ENVELOPE_VERSION);
        assert_eq!(env[1], SUITE);
        assert_eq!(&env[2..26], &[9; NONCE_LEN]);
        assert_eq!(Envelope::parse(&env).unwrap().plaintext_len(), 3);
    }

    #[test]
    fn rejects_unknown_version_and_suite() {
        let ad = AssociatedData::new("t");
        let mut env = seal(&key(), &ad, b"x").unwrap();
        env[0] = 0x02;
        assert_eq!(
            open(&key(), &ad, &env),
            Err(CryptoError::Envelope("unknown version"))
        );
        env[0] = ENVELOPE_VERSION;
        env[1] = 0x99;
        assert_eq!(
            open(&key(), &ad, &env),
            Err(CryptoError::Envelope("unknown suite"))
        );
    }

    #[test]
    fn rejects_short_input() {
        assert_eq!(
            Envelope::parse(&[1u8; MIN_LEN - 1]),
            Err(CryptoError::Envelope("too short"))
        );
    }

    #[test]
    fn nonces_are_fresh() {
        let ad = AssociatedData::new("t");
        let a = seal(&key(), &ad, b"same").unwrap();
        let b = seal(&key(), &ad, b"same").unwrap();
        assert_ne!(a, b);
    }
}
