//! Password, PIN and key generator (decided with the owner 2026-12-12).
//!
//! Values come from the operating system's CSPRNG, are chosen without bias (rejection
//! sampling), are never stored and never leave the device. The options the user last
//! chose are kept in the settings (they are not secret).

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::AppError;

/// Upper-case letters.
pub const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
/// Lower-case letters.
pub const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
/// Digits.
pub const DIGITS: &str = "0123456789";
/// Special characters. Quotes, backslash, backtick, space, `<`, `>`, `|` and `/` are
/// left out: they break shells, CSV, XML and some login forms.
pub const SYMBOLS: &str = "!#$%&*+-=?@^_.:,;~()[]{}";
/// Characters that are easy to mix up when read or typed by hand.
pub const AMBIGUOUS: &str = "0O1lI";

/// Password lengths offered.
pub const PASSWORD_LENGTH: std::ops::RangeInclusive<u32> = 8..=128;
/// PIN lengths offered.
pub const PIN_LENGTH: std::ops::RangeInclusive<u32> = 4..=12;
/// Key sizes offered, in bytes.
pub const KEY_BYTES: [u32; 3] = [16, 32, 64];
/// Longest "characters not to use" list.
pub const MAX_EXCLUDE: usize = 64;

/// What to generate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GeneratorKind {
    /// Letters, digits and special characters as chosen.
    Password,
    /// Digits only.
    Pin,
    /// Random bytes, encoded.
    Key,
}

/// How a key is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum KeyFormat {
    /// Lower-case hexadecimal.
    Hex,
    /// Base64 with padding.
    Base64,
    /// URL-safe Base64 without padding.
    Base64Url,
}

/// The generator's options (remembered in the settings).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GeneratorOptions {
    /// What to generate.
    pub kind: GeneratorKind,
    /// Password length.
    pub length: u32,
    /// Use upper-case letters.
    pub upper: bool,
    /// Use lower-case letters.
    pub lower: bool,
    /// Use digits.
    pub digits: bool,
    /// Use special characters.
    pub symbols: bool,
    /// Leave out characters that are easy to mix up.
    pub avoid_ambiguous: bool,
    /// Characters never to use.
    pub exclude: String,
    /// PIN length.
    pub pin_length: u32,
    /// Key size in bytes.
    pub key_bytes: u32,
    /// Key encoding.
    pub key_format: KeyFormat,
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        Self {
            kind: GeneratorKind::Password,
            length: 20,
            upper: true,
            lower: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: true,
            exclude: String::new(),
            pin_length: 6,
            key_bytes: 32,
            key_format: KeyFormat::Hex,
        }
    }
}

impl GeneratorOptions {
    /// The character classes a password draws from, after the exclusions. Each chosen
    /// class must keep at least one character.
    fn classes(&self) -> Result<Vec<Vec<char>>, AppError> {
        let chosen = [
            (self.upper, UPPER),
            (self.lower, LOWER),
            (self.digits, DIGITS),
            (self.symbols, SYMBOLS),
        ];
        let mut out = Vec::new();
        for (on, set) in chosen {
            if !on {
                continue;
            }
            let class: Vec<char> = set
                .chars()
                .filter(|c| !(self.avoid_ambiguous && AMBIGUOUS.contains(*c)))
                .filter(|c| !self.exclude.contains(*c))
                .collect();
            if class.is_empty() {
                return Err(AppError::InvalidGenerator);
            }
            out.push(class);
        }
        if out.is_empty() {
            return Err(AppError::InvalidGenerator);
        }
        Ok(out)
    }

    /// Check the ranges (also used when loading the settings).
    pub fn validate(&self) -> Result<(), AppError> {
        let ok = PASSWORD_LENGTH.contains(&self.length)
            && PIN_LENGTH.contains(&self.pin_length)
            && KEY_BYTES.contains(&self.key_bytes)
            && self.exclude.chars().count() <= MAX_EXCLUDE;
        if !ok {
            return Err(AppError::InvalidGenerator);
        }
        if self.kind == GeneratorKind::Password {
            self.classes()?;
        }
        Ok(())
    }
}

/// A generated value and roughly how strong it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Generated {
    /// The value.
    pub value: String,
    /// Strength in bits (rounded down).
    pub bits: u32,
}

/// Generate a value with the operating system's CSPRNG.
pub fn generate(options: &GeneratorOptions) -> Result<Generated, AppError> {
    generate_with(options, &mut |buf| {
        getrandom::getrandom(buf).map_err(|_| AppError::Internal)
    })
}

/// Generate with a given random source (tests).
pub fn generate_with(
    options: &GeneratorOptions,
    random: &mut dyn FnMut(&mut [u8]) -> Result<(), AppError>,
) -> Result<Generated, AppError> {
    options.validate()?;
    match options.kind {
        GeneratorKind::Password => {
            let classes = options.classes()?;
            let all: Vec<char> = classes.iter().flatten().copied().collect();
            let length = options.length as usize;
            let mut chars = Vec::with_capacity(length);
            // One of each chosen class, the rest from all of them, then shuffled: every
            // chosen kind of character is always present.
            for class in &classes {
                chars.push(class[uniform(class.len(), random)?]);
            }
            while chars.len() < length {
                chars.push(all[uniform(all.len(), random)?]);
            }
            for i in (1..chars.len()).rev() {
                chars.swap(i, uniform(i + 1, random)?);
            }
            Ok(Generated {
                value: chars.into_iter().collect(),
                bits: bits(length, all.len()),
            })
        }
        GeneratorKind::Pin => {
            let digits: Vec<char> = DIGITS.chars().collect();
            let length = options.pin_length as usize;
            let mut value = String::with_capacity(length);
            for _ in 0..length {
                value.push(digits[uniform(digits.len(), random)?]);
            }
            Ok(Generated {
                value,
                bits: bits(length, digits.len()),
            })
        }
        GeneratorKind::Key => {
            let mut bytes = Zeroizing::new(vec![0u8; options.key_bytes as usize]);
            random(&mut bytes)?;
            let value = match options.key_format {
                KeyFormat::Hex => hex::encode(&*bytes),
                KeyFormat::Base64 => STANDARD.encode(&*bytes),
                KeyFormat::Base64Url => URL_SAFE_NO_PAD.encode(&*bytes),
            };
            Ok(Generated {
                value,
                bits: options.key_bytes * 8,
            })
        }
    }
}

/// A uniform index below `n` (rejection sampling: no modulo bias).
fn uniform(
    n: usize,
    random: &mut dyn FnMut(&mut [u8]) -> Result<(), AppError>,
) -> Result<usize, AppError> {
    let n = u32::try_from(n).map_err(|_| AppError::Internal)?;
    if n == 0 {
        return Err(AppError::Internal);
    }
    // The largest multiple of n that fits: values at or above it are drawn again.
    let zone = u32::MAX - (u32::MAX % n);
    loop {
        let mut buf = [0u8; 4];
        random(&mut buf)?;
        let r = u32::from_le_bytes(buf);
        if r < zone {
            return usize::try_from(r % n).map_err(|_| AppError::Internal);
        }
    }
}

/// `length` characters drawn from `alphabet` characters, in bits.
fn bits(length: usize, alphabet: usize) -> u32 {
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let b = (length as f64 * (alphabet as f64).log2()).floor() as u32;
    b
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn password(f: impl FnOnce(&mut GeneratorOptions)) -> GeneratorOptions {
        let mut o = GeneratorOptions::default();
        f(&mut o);
        o
    }

    #[test]
    fn every_chosen_kind_is_present_and_nothing_else() {
        for _ in 0..200 {
            let o = password(|o| o.length = 8);
            let v = generate(&o).unwrap().value;
            assert_eq!(v.chars().count(), 8);
            assert!(v.chars().any(|c| UPPER.contains(c)));
            assert!(v.chars().any(|c| LOWER.contains(c)));
            assert!(v.chars().any(|c| DIGITS.contains(c)));
            assert!(v.chars().any(|c| SYMBOLS.contains(c)));
            assert!(!v.chars().any(|c| AMBIGUOUS.contains(c)));
        }
        let o = password(|o| {
            o.symbols = false;
            o.upper = false;
            o.exclude = "abc".into();
        });
        for _ in 0..100 {
            let v = generate(&o).unwrap().value;
            assert!(
                v.chars()
                    .all(|c| (LOWER.contains(c) || DIGITS.contains(c)) && !"abc".contains(c))
            );
        }
    }

    #[test]
    fn options_out_of_range_or_without_characters_are_refused() {
        for o in [
            password(|o| o.length = 7),
            password(|o| o.length = 129),
            password(|o| o.pin_length = 13),
            password(|o| o.key_bytes = 48),
            password(|o| {
                o.upper = false;
                o.lower = false;
                o.digits = false;
                o.symbols = false;
            }),
            password(|o| {
                o.upper = false;
                o.lower = false;
                o.symbols = false;
                o.exclude = "23456789".into();
            }),
        ] {
            assert_eq!(
                generate(&o).unwrap_err(),
                AppError::InvalidGenerator,
                "{o:?}"
            );
        }
        // A key or PIN does not care about the password's character choice.
        let pin = password(|o| {
            o.kind = GeneratorKind::Pin;
            o.upper = false;
            o.lower = false;
            o.digits = false;
            o.symbols = false;
        });
        assert!(generate(&pin).is_ok());
    }

    #[test]
    fn pins_and_keys_have_their_form() {
        let pin = generate(&password(|o| {
            o.kind = GeneratorKind::Pin;
            o.pin_length = 6;
        }))
        .unwrap();
        assert!(pin.value.len() == 6 && pin.value.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(pin.bits, 19);
        let key = |bytes, format| {
            generate(&password(|o| {
                o.kind = GeneratorKind::Key;
                o.key_bytes = bytes;
                o.key_format = format;
            }))
            .unwrap()
        };
        let hex = key(32, KeyFormat::Hex);
        assert_eq!((hex.value.len(), hex.bits), (64, 256));
        assert!(hex.value.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(
            STANDARD
                .decode(key(64, KeyFormat::Base64).value)
                .unwrap()
                .len(),
            64
        );
        let url = key(16, KeyFormat::Base64Url).value;
        assert!(!url.contains(['+', '/', '=']));
        assert_eq!(URL_SAFE_NO_PAD.decode(url).unwrap().len(), 16);
    }

    #[test]
    fn choice_is_uniform() {
        // 20 000 digits: each of the ten should come up about 2 000 times.
        let o = password(|o| {
            o.kind = GeneratorKind::Pin;
            o.pin_length = 10;
        });
        let mut counts = [0u32; 10];
        for _ in 0..2_000 {
            for c in generate(&o).unwrap().value.chars() {
                counts[c.to_digit(10).unwrap() as usize] += 1;
            }
        }
        assert!(
            counts.iter().all(|&n| (1_700..=2_300).contains(&n)),
            "{counts:?}"
        );
    }

    #[test]
    fn rejection_sampling_draws_again_above_the_zone() {
        // First draw is u32::MAX (in the rejected zone for n = 10), then 13: 13 % 10.
        let mut draws = vec![u32::MAX, 13].into_iter();
        let mut source = |buf: &mut [u8]| {
            buf.copy_from_slice(&draws.next().unwrap().to_le_bytes());
            Ok(())
        };
        assert_eq!(uniform(10, &mut source).unwrap(), 3);
    }
}
