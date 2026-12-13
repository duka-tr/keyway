//! Keyway cryptographic core — algorithm suite 1.
//!
//! This crate contains **no I/O**. It implements the key hierarchy and envelope format
//! specified in `docs/spec/vault-format.md` (ADR 0004):
//!
//! ```text
//! master password --Argon2id--> master key --HKDF--> password KEK --wraps--> vault key
//! recovery key ---------------------------HKDF--> recovery KEK --wraps--^       |
//!                                                                    item key <-+ wraps
//!                                                                        |
//!                                                                  item payload
//! ```
//!
//! Every secret lives in a type that zeroizes its memory on drop and never prints its
//! content.
#![warn(missing_docs)]

pub mod ad;
pub mod envelope;
mod error;
pub mod ids;
pub mod kdf;
pub mod keys;
pub mod recovery;
pub mod wrap;

pub use error::CryptoError;

/// Identifier of the algorithm suite implemented by this crate (ADR 0004).
pub const SUITE: u8 = 0x01;

/// Fill `buf` with bytes from the operating system CSPRNG.
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::getrandom(buf).map_err(|_| CryptoError::Rng)
}
