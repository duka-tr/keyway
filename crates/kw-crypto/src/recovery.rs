//! Recovery key — spec section 4.2, ADR 0009.
//!
//! Text form: `KW1-` + 8 groups of 7 Crockford Base32 characters encoding
//! `key (32 bytes) || checksum (3 bytes)`.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::kdf::{INFO_KEK_RECOVERY, hkdf_derive};
use crate::keys::{KEY_LEN, SecretKey};

/// Text prefix identifying a suite-1 recovery key.
pub const PREFIX: &str = "KW1-";
const PREFIX_COMPACT: &str = "KW1";
const CHECKSUM_DOMAIN: &[u8] = b"keyway/v1/recovery-checksum";
const CHECKSUM_LEN: usize = 3;
const DATA_LEN: usize = KEY_LEN + CHECKSUM_LEN; // 35 bytes = 280 bits
const CHAR_COUNT: usize = DATA_LEN * 8 / 5; // 56
const GROUP_LEN: usize = 7;
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A 256-bit recovery key. Zeroized on drop; never printed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RecoveryKey(SecretKey);

impl RecoveryKey {
    /// Generate a fresh recovery key.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self(SecretKey::generate()?))
    }

    /// Construct from raw key material.
    pub fn from_key(key: SecretKey) -> Self {
        Self(key)
    }

    /// The recovery key-encryption key (spec 4.2).
    pub fn kek(&self) -> SecretKey {
        hkdf_derive(&self.0, INFO_KEK_RECOVERY)
    }

    /// Render the human-readable text form. Treat the result as a secret.
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut data = Zeroizing::new([0u8; DATA_LEN]);
        data[..KEY_LEN].copy_from_slice(self.0.expose());
        data[KEY_LEN..].copy_from_slice(&checksum(self.0.expose()));

        let chars = Zeroizing::new(base32_encode(data.as_ref()));
        let mut out = String::with_capacity(PREFIX.len() + CHAR_COUNT + CHAR_COUNT / GROUP_LEN);
        out.push_str(PREFIX);
        for (i, c) in chars.iter().enumerate() {
            if i > 0 && i % GROUP_LEN == 0 {
                out.push('-');
            }
            out.push(char::from(*c));
        }
        Zeroizing::new(out)
    }

    /// Parse the text form. Case-insensitive; ignores spaces and hyphens; maps the
    /// ambiguous letters `O`, `I`, `L` to digits; verifies the checksum.
    pub fn parse(text: &str) -> Result<Self, CryptoError> {
        // Drop separators first so "KW1-ABC...", "kw1 abc..." and "KW1ABC..." all parse.
        let compact: Zeroizing<String> = Zeroizing::new(
            text.chars()
                .filter(|c| !(c.is_whitespace() || *c == '-'))
                .map(|c| c.to_ascii_uppercase())
                .collect(),
        );
        let body = compact
            .strip_prefix(PREFIX_COMPACT)
            .ok_or(CryptoError::RecoveryKeyFormat("missing KW1- prefix"))?;

        let mut values = Zeroizing::new(Vec::with_capacity(CHAR_COUNT));
        for c in body.chars() {
            values.push(decode_char(c).ok_or(CryptoError::RecoveryKeyFormat("invalid character"))?);
        }
        if values.len() != CHAR_COUNT {
            return Err(CryptoError::RecoveryKeyFormat("wrong length"));
        }

        let data = Zeroizing::new(base32_decode(&values));
        let (key, sum) = data.split_at(KEY_LEN);
        if checksum(key) != sum {
            return Err(CryptoError::RecoveryKeyChecksum);
        }
        Ok(Self(SecretKey::from_slice(key)?))
    }
}

fn checksum(key: &[u8]) -> [u8; CHECKSUM_LEN] {
    let digest = Sha256::new()
        .chain_update(CHECKSUM_DOMAIN)
        .chain_update(key)
        .finalize();
    [digest[0], digest[1], digest[2]]
}

fn decode_char(c: char) -> Option<u8> {
    let c = match c {
        'O' => '0',
        'I' | 'L' => '1',
        other => other,
    };
    let byte = u8::try_from(c).ok()?;
    ALPHABET
        .iter()
        .position(|&a| a == byte)
        .and_then(|p| u8::try_from(p).ok())
}

/// Encode bytes (length multiple of 5) as Crockford Base32 characters, MSB first.
fn base32_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() * 8 / 5);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 0x1F) as usize]);
        }
        buffer &= (1 << bits) - 1;
    }
    out
}

/// Decode 5-bit values (count multiple of 8) back to bytes.
fn base32_decode(values: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &v in values {
        buffer = (buffer << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
        buffer &= (1 << bits) - 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_shape() {
        let rk = RecoveryKey::from_key(SecretKey::from_bytes([0; KEY_LEN]));
        let text = rk.to_text();
        assert!(text.starts_with(PREFIX));
        let groups: Vec<&str> = text[PREFIX.len()..].split('-').collect();
        assert_eq!(groups.len(), 8);
        assert!(groups.iter().all(|g| g.len() == GROUP_LEN));
    }

    #[test]
    fn lenient_parsing() {
        let rk = RecoveryKey::generate().unwrap();
        let text = rk.to_text();
        let body = text[PREFIX.len()..]
            .to_lowercase()
            .replace('-', " ")
            .replace('0', "o")
            .replace('1', "l");
        assert_eq!(RecoveryKey::parse(&format!("  kw1 {body}  ")).unwrap(), rk);
        assert_eq!(RecoveryKey::parse(&text.replace('-', "")).unwrap(), rk);
    }

    #[test]
    fn typo_is_detected_by_checksum() {
        let rk = RecoveryKey::from_key(SecretKey::from_bytes([9; KEY_LEN]));
        let mut text = rk.to_text().to_string();
        // Change one character of the key part.
        let pos = PREFIX.len() + 2;
        let replacement = if &text[pos..=pos] == "A" { "B" } else { "A" };
        text.replace_range(pos..=pos, replacement);
        assert_eq!(
            RecoveryKey::parse(&text),
            Err(CryptoError::RecoveryKeyChecksum)
        );
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(
            RecoveryKey::parse("XX-ABC"),
            Err(CryptoError::RecoveryKeyFormat("missing KW1- prefix"))
        );
        assert_eq!(
            RecoveryKey::parse("KW1-ABC"),
            Err(CryptoError::RecoveryKeyFormat("wrong length"))
        );
        assert_eq!(
            RecoveryKey::parse("KW1-ABCU"),
            Err(CryptoError::RecoveryKeyFormat("invalid character"))
        );
    }
}
