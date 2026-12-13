//! Key derivation — spec section 4.1 and 4.2.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use crate::keys::{KEY_LEN, SecretKey};
use crate::{CryptoError, fill_random};

/// HKDF info for the key-encryption key derived from the master password.
pub const INFO_KEK_PASSWORD: &str = "keyway/v1/kek/password";
/// HKDF info for the key-encryption key derived from the recovery key.
pub const INFO_KEK_RECOVERY: &str = "keyway/v1/kek/recovery";
/// HKDF info for the key-encryption key derived from a Windows Hello signature.
pub const INFO_KEK_HELLO: &str = "keyway/v1/kek/hello";
/// Domain prefix of the challenge signed by Windows Hello.
pub const HELLO_CHALLENGE_DOMAIN: &[u8] = b"keyway/v1/hello-challenge";

/// Challenge for the Hello slot: domain || vault id || per-slot salt (spec 4.4).
pub fn hello_challenge(vault_id: &[u8; 16], salt: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HELLO_CHALLENGE_DOMAIN.len() + 48);
    out.extend_from_slice(HELLO_CHALLENGE_DOMAIN);
    out.extend_from_slice(vault_id);
    out.extend_from_slice(salt);
    out
}

/// Key-encryption key from a (deterministic) Hello signature: HKDF(SHA-256(sig)).
pub fn hello_kek(signature: &[u8]) -> SecretKey {
    use sha2::{Digest, Sha256};
    let digest = Zeroizing::new(<[u8; KEY_LEN]>::from(Sha256::digest(signature)));
    hkdf_derive(&SecretKey::from_bytes(*digest), INFO_KEK_HELLO)
}

/// HKDF info for the key derived from a share-package password.
pub const INFO_KEY_SHARE: &str = "keyway/v1/key/share";

/// Salt length for Argon2id.
pub const SALT_LEN: usize = 16;

/// Argon2id parameters. Bounds are checked *before* any work is done, so a hostile vault
/// file cannot make us allocate gigabytes or spin forever.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub memory_kib: u32,
    /// Number of passes.
    pub iterations: u32,
    /// Degree of parallelism.
    pub parallelism: u32,
}

impl KdfParams {
    /// Lowest accepted memory cost (19 MiB, OWASP recommendation).
    pub const MIN_MEMORY_KIB: u32 = 19_456;
    /// Highest accepted memory cost (4 GiB).
    pub const MAX_MEMORY_KIB: u32 = 4 * 1024 * 1024;
    /// Lowest accepted number of passes.
    pub const MIN_ITERATIONS: u32 = 2;
    /// Highest accepted number of passes.
    pub const MAX_ITERATIONS: u32 = 64;
    /// Lowest accepted parallelism.
    pub const MIN_PARALLELISM: u32 = 1;
    /// Highest accepted parallelism.
    pub const MAX_PARALLELISM: u32 = 64;

    /// Default parameters for new vaults: 64 MiB, 3 passes, 4 lanes.
    pub const DEFAULT: Self = Self {
        memory_kib: 64 * 1024,
        iterations: 3,
        parallelism: 4,
    };

    /// The weakest accepted parameters. Used by tests to stay fast; never for new vaults.
    pub const MINIMUM: Self = Self {
        memory_kib: Self::MIN_MEMORY_KIB,
        iterations: Self::MIN_ITERATIONS,
        parallelism: Self::MIN_PARALLELISM,
    };

    /// Highest memory cost accepted in a share package (256 MiB: four times
    /// [`KdfParams::DEFAULT`], the only cost KeyWay writes).
    pub const PACKAGE_MAX_MEMORY_KIB: u32 = 256 * 1024;
    /// Highest number of passes accepted in a share package.
    pub const PACKAGE_MAX_ITERATIONS: u32 = 10;
    /// Highest parallelism accepted in a share package.
    pub const PACKAGE_MAX_PARALLELISM: u32 = 8;

    /// Check parameters read from a share package (untrusted input from another person):
    /// the general bounds plus tighter caps, so a hostile file cannot make one import
    /// attempt allocate gigabytes or run for minutes (threat model T4).
    pub fn validate_package(&self) -> Result<(), CryptoError> {
        self.validate()?;
        if self.memory_kib > Self::PACKAGE_MAX_MEMORY_KIB {
            return Err(CryptoError::KdfParams("memory"));
        }
        if self.iterations > Self::PACKAGE_MAX_ITERATIONS {
            return Err(CryptoError::KdfParams("iterations"));
        }
        if self.parallelism > Self::PACKAGE_MAX_PARALLELISM {
            return Err(CryptoError::KdfParams("parallelism"));
        }
        Ok(())
    }

    /// Check the parameters against the accepted bounds.
    pub fn validate(&self) -> Result<(), CryptoError> {
        if !(Self::MIN_MEMORY_KIB..=Self::MAX_MEMORY_KIB).contains(&self.memory_kib) {
            return Err(CryptoError::KdfParams("memory"));
        }
        if !(Self::MIN_ITERATIONS..=Self::MAX_ITERATIONS).contains(&self.iterations) {
            return Err(CryptoError::KdfParams("iterations"));
        }
        if !(Self::MIN_PARALLELISM..=Self::MAX_PARALLELISM).contains(&self.parallelism) {
            return Err(CryptoError::KdfParams("parallelism"));
        }
        // Argon2 requires at least 8 KiB of memory per lane.
        if self.memory_kib < 8 * self.parallelism {
            return Err(CryptoError::KdfParams("memory per lane"));
        }
        Ok(())
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// A random Argon2id salt (not secret).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Salt(pub [u8; SALT_LEN]);

impl Salt {
    /// Generate a fresh random salt.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; SALT_LEN];
        fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }
}

/// Derive the master key from the master password (spec 4.1).
///
/// The password is NFC-normalized first so that the same password typed through
/// different input methods derives the same key.
pub fn derive_master_key(
    password: &str,
    salt: &Salt,
    params: &KdfParams,
) -> Result<SecretKey, CryptoError> {
    params.validate()?;
    let normalized: Zeroizing<String> = Zeroizing::new(password.nfc().collect());

    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|_| CryptoError::KdfParams("rejected by argon2"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    // The working memory is allocated fallibly (a failed allocation is an error, not a
    // process abort) and wiped after use: any block of it is enough to recompute the key.
    let count = argon.params().block_count();
    let mut blocks: Vec<Block> = Vec::new();
    blocks
        .try_reserve_exact(count)
        .map_err(|_| CryptoError::Kdf)?;
    blocks.resize(count, Block::default());
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    let result = argon.hash_password_into_with_memory(
        normalized.as_bytes(),
        &salt.0,
        out.as_mut(),
        &mut blocks,
    );
    blocks.iter_mut().for_each(Zeroize::zeroize);
    result.map_err(|_| CryptoError::Kdf)?;
    Ok(SecretKey::from_bytes(*out))
}

/// Derive a sub-key with HKDF-SHA-256 (empty salt) for domain separation (spec 1).
pub fn hkdf_derive(ikm: &SecretKey, info: &str) -> SecretKey {
    let hk = Hkdf::<Sha256>::new(None, ikm.expose());
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    // A 32-byte output is always valid for HKDF-SHA-256 (max 255 * 32 bytes).
    if hk.expand(info.as_bytes(), out.as_mut()).is_err() {
        unreachable_hkdf();
    }
    SecretKey::from_bytes(*out)
}

#[cold]
#[allow(clippy::panic)]
fn unreachable_hkdf() -> ! {
    panic!("HKDF-SHA-256 rejected a 32-byte output length")
}

/// Derive the password key-encryption key from the master password (spec 4.1).
pub fn password_kek(
    password: &str,
    salt: &Salt,
    params: &KdfParams,
) -> Result<SecretKey, CryptoError> {
    let master = derive_master_key(password, salt, params)?;
    Ok(hkdf_derive(&master, INFO_KEK_PASSWORD))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_params_are_valid() {
        KdfParams::DEFAULT.validate().unwrap();
        KdfParams::MINIMUM.validate().unwrap();
    }

    #[test]
    fn out_of_bounds_params_rejected_before_work() {
        let salt = Salt([0; SALT_LEN]);
        let huge = KdfParams {
            memory_kib: u32::MAX,
            ..KdfParams::MINIMUM
        };
        assert_eq!(
            derive_master_key("pw", &salt, &huge),
            Err(CryptoError::KdfParams("memory"))
        );
        let weak = KdfParams {
            iterations: 1,
            ..KdfParams::MINIMUM
        };
        assert_eq!(weak.validate(), Err(CryptoError::KdfParams("iterations")));
        let wide = KdfParams {
            parallelism: 65,
            ..KdfParams::MINIMUM
        };
        assert_eq!(wide.validate(), Err(CryptoError::KdfParams("parallelism")));
    }

    #[test]
    fn package_bounds_are_tighter_than_vault_bounds() {
        KdfParams::DEFAULT.validate_package().unwrap();
        KdfParams::MINIMUM.validate_package().unwrap();
        let big = KdfParams {
            memory_kib: KdfParams::MAX_MEMORY_KIB,
            ..KdfParams::DEFAULT
        };
        big.validate().unwrap();
        assert_eq!(
            big.validate_package(),
            Err(CryptoError::KdfParams("memory"))
        );
        let slow = KdfParams {
            iterations: 64,
            ..KdfParams::DEFAULT
        };
        assert_eq!(
            slow.validate_package(),
            Err(CryptoError::KdfParams("iterations"))
        );
    }

    #[test]
    fn nfc_normalization_unifies_input_methods() {
        let salt = Salt([3; SALT_LEN]);
        let composed = "\u{015F}ifre"; // "şifre" with precomposed ş
        let decomposed = "s\u{0327}ifre"; // s + combining cedilla
        let a = derive_master_key(composed, &salt, &KdfParams::MINIMUM).unwrap();
        let b = derive_master_key(decomposed, &salt, &KdfParams::MINIMUM).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn hkdf_infos_are_domain_separated() {
        let ikm = SecretKey::from_bytes([5; KEY_LEN]);
        assert_ne!(
            hkdf_derive(&ikm, INFO_KEK_PASSWORD),
            hkdf_derive(&ikm, INFO_KEK_RECOVERY)
        );
    }
}
