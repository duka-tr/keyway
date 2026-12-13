//! User identities and device certificates (design §4.2).
//!
//! An identity is two 32-byte seeds: one for Ed25519 signing, one for an HPKE X25519
//! key pair (derived with the RFC 9180 `DeriveKeyPair`). The user id is a hash of the
//! signing public key, so it cannot be claimed by another key.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{Id, ProtocolError, hash, random, wire};

/// A user id: the first 16 bytes of `SHA-256(domain, signing public key)`.
pub type UserId = Id;

/// An Ed25519 signature.
pub type Sig = [u8; 64];

const USER_ID_DOMAIN: &str = "keyway/v1/user-id";
const DEVICE_CERT_DOMAIN: &str = "keyway/v1/device-cert";
const HPKE_ENC_LEN: usize = 32;

/// The secret half of an identity (also used for invite and transfer key pairs derived
/// from a code's secret). Zeroized on drop; never printed.
#[derive(Clone)]
pub struct Identity {
    sign_seed: Zeroizing<[u8; 32]>,
    enc_seed: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Identity({})", self.user_id())
    }
}

impl Identity {
    /// A fresh random identity.
    pub fn generate() -> Result<Self, ProtocolError> {
        Ok(Self::from_seeds(random()?, random()?))
    }

    /// An identity from its two seeds.
    pub fn from_seeds(sign_seed: [u8; 32], enc_seed: [u8; 32]) -> Self {
        Self {
            sign_seed: Zeroizing::new(sign_seed),
            enc_seed: Zeroizing::new(enc_seed),
        }
    }

    /// Deterministic key pairs derived from a code secret (`purpose` separates invite
    /// and device-transfer keys).
    pub fn derive(secret: &[u8; 32], purpose: &str) -> Self {
        let ikm = kw_crypto::keys::SecretKey::from_bytes(*secret);
        let sign = kw_crypto::kdf::hkdf_derive(&ikm, &format!("{purpose}/sign"));
        let enc = kw_crypto::kdf::hkdf_derive(&ikm, &format!("{purpose}/enc"));
        Self::from_seeds(*sign.expose(), *enc.expose())
    }

    /// The 64 secret bytes (`sign seed || enc seed`), for storage in the personal vault.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(self.sign_seed.as_ref());
        out[32..].copy_from_slice(self.enc_seed.as_ref());
        out
    }

    /// Restore from [`Identity::to_secret_bytes`].
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != 64 {
            return Err(ProtocolError::Malformed("identity"));
        }
        let mut sign = [0u8; 32];
        let mut enc = [0u8; 32];
        sign.copy_from_slice(&bytes[..32]);
        enc.copy_from_slice(&bytes[32..]);
        Ok(Self::from_seeds(sign, enc))
    }

    fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.sign_seed)
    }

    fn hpke_keys(
        &self,
    ) -> (
        <X25519HkdfSha256 as Kem>::PrivateKey,
        <X25519HkdfSha256 as Kem>::PublicKey,
    ) {
        X25519HkdfSha256::derive_keypair(self.enc_seed.as_ref())
    }

    /// The public half.
    pub fn public(&self) -> PublicIdentity {
        let (_, enc) = self.hpke_keys();
        let mut enc_bytes = [0u8; 32];
        enc_bytes.copy_from_slice(&enc.to_bytes());
        PublicIdentity {
            sign: self.signing_key().verifying_key().to_bytes(),
            enc: enc_bytes,
        }
    }

    /// The user id of this identity.
    pub fn user_id(&self) -> UserId {
        self.public().user_id()
    }

    /// Sign `message` (already a canonical encoding).
    pub fn sign(&self, message: &[u8]) -> Sig {
        self.signing_key().sign(message).to_bytes()
    }

    /// Open a box sealed with [`PublicIdentity::seal`] for this identity.
    pub fn open(
        &self,
        sealed: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
        if sealed.len() < HPKE_ENC_LEN {
            return Err(ProtocolError::Malformed("sealed box"));
        }
        let (enc, ct) = sealed.split_at(HPKE_ENC_LEN);
        let encapped = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(enc)
            .map_err(|_| ProtocolError::Malformed("sealed box"))?;
        let (sk, _) = self.hpke_keys();
        hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            &sk,
            &encapped,
            info,
            ct,
            aad,
        )
        .map(Zeroizing::new)
        .map_err(|_| ProtocolError::Decrypt)
    }
}

/// The public half of an identity, as published in the membership log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicIdentity {
    /// Ed25519 verifying key.
    #[serde(with = "wire::hex_array")]
    pub sign: [u8; 32],
    /// HPKE X25519 public key.
    #[serde(with = "wire::hex_array")]
    pub enc: [u8; 32],
}

impl PublicIdentity {
    /// The user id for this key.
    pub fn user_id(&self) -> UserId {
        let digest = hash(USER_ID_DOMAIN, &[&self.sign]);
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        Id::from_bytes(id)
    }

    /// Canonical bytes (`sign || enc`).
    pub fn canon(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.sign);
        out[32..].copy_from_slice(&self.enc);
        out
    }

    /// Verify a strict Ed25519 signature over `message`.
    pub fn verify(&self, message: &[u8], signature: &Sig) -> Result<(), ProtocolError> {
        verify(&self.sign, message, signature)
    }

    /// HPKE-seal `plaintext` to this identity. Output: `enc (32) || ciphertext`.
    pub fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ProtocolError> {
        let pk = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&self.enc)
            .map_err(|_| ProtocolError::Malformed("public key"))?;
        let (encapped, ct) =
            // The ephemeral key comes from the operating system's RNG (hpke's SysRng).
            hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
                &OpModeS::Base,
                &pk,
                info,
                plaintext,
                aad,
            )
            .map_err(|_| ProtocolError::Rng)?;
        let mut out = encapped.to_bytes().to_vec();
        out.extend_from_slice(&ct);
        Ok(out)
    }
}

/// Verify a strict Ed25519 signature with a raw verifying key.
pub fn verify(key: &[u8; 32], message: &[u8], signature: &Sig) -> Result<(), ProtocolError> {
    let key = VerifyingKey::from_bytes(key).map_err(|_| ProtocolError::Signature)?;
    key.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| ProtocolError::Signature)
}

const DEVICE_AUTH_DOMAIN: &str = "keyway/v2/auth";
const DEVICE_REGISTER_DOMAIN: &str = "keyway/v2/device-register";

/// The bytes a device signs to open a session: the server's challenge, the device key
/// and the server address the client connects to (protocol 2). Clients also use a
/// different device key per server and identity, so a login signature made for one
/// server is useless at another (security audit C-3).
pub fn device_auth_message(challenge: &[u8; 32], device_key: &[u8; 32], origin: &str) -> Vec<u8> {
    kw_crypto::ad::AssociatedData::new(DEVICE_AUTH_DOMAIN)
        .with(challenge)
        .with(device_key)
        .with(origin.as_bytes())
        .as_bytes()
        .to_vec()
}

/// The bytes a device signs when it is registered: proof that whoever registers it holds
/// the device key, for this user (security audit C-6).
pub fn device_possession_message(user: &UserId, device_key: &[u8; 32]) -> Vec<u8> {
    kw_crypto::ad::AssociatedData::new(DEVICE_REGISTER_DOMAIN)
        .with(user.as_bytes())
        .with(device_key)
        .as_bytes()
        .to_vec()
}

impl Identity {
    /// A deterministic sub-identity for `purpose` (e.g. this device's key for one
    /// server and one user).
    pub fn derive_child(&self, purpose: &str) -> Self {
        let digest = hash("keyway/v2/child-key", &[self.to_secret_bytes().as_ref()]);
        let derived = Self::derive(&digest, purpose);
        // `digest` is key material: overwrite the stack copy.
        let mut digest = digest;
        zeroize::Zeroize::zeroize(&mut digest);
        derived
    }
}

/// A device key certified by a user's identity: the server authenticates devices, and
/// every device of a user is tied to that user's identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCert {
    /// The user the device belongs to.
    #[serde(with = "wire::id")]
    pub user: UserId,
    /// The device's Ed25519 verifying key.
    #[serde(with = "wire::hex_array")]
    pub device_key: [u8; 32],
    /// Identity signature over the canonical bytes.
    #[serde(with = "wire::hex_array")]
    pub signature: Sig,
}

impl DeviceCert {
    fn message(user: &UserId, device_key: &[u8; 32]) -> Vec<u8> {
        kw_crypto::ad::AssociatedData::new(DEVICE_CERT_DOMAIN)
            .with(user.as_bytes())
            .with(device_key)
            .as_bytes()
            .to_vec()
    }

    /// Certify `device` with `identity`.
    pub fn issue(identity: &Identity, device: &Identity) -> Self {
        let user = identity.user_id();
        let device_key = device.public().sign;
        Self {
            user,
            device_key,
            signature: identity.sign(&Self::message(&user, &device_key)),
        }
    }

    /// Check the certificate against the user's public identity.
    pub fn verify(&self, owner: &PublicIdentity) -> Result<(), ProtocolError> {
        if owner.user_id() != self.user {
            return Err(ProtocolError::Signature);
        }
        owner.verify(
            &Self::message(&self.user, &self.device_key),
            &self.signature,
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn identity_roundtrip_sign_and_seal() {
        let id = Identity::generate().unwrap();
        let back = Identity::from_secret_bytes(id.to_secret_bytes().as_ref()).unwrap();
        assert_eq!(id.public(), back.public());

        let sig = id.sign(b"msg");
        id.public().verify(b"msg", &sig).unwrap();
        assert_eq!(
            id.public().verify(b"other", &sig),
            Err(ProtocolError::Signature)
        );

        let sealed = id.public().seal(b"info", b"aad", b"secret").unwrap();
        assert_eq!(
            id.open(&sealed, b"info", b"aad").unwrap().as_slice(),
            b"secret"
        );
        assert_eq!(
            id.open(&sealed, b"info", b"other").unwrap_err(),
            ProtocolError::Decrypt
        );
        let stranger = Identity::generate().unwrap();
        assert_eq!(
            stranger.open(&sealed, b"info", b"aad").unwrap_err(),
            ProtocolError::Decrypt
        );
    }

    #[test]
    fn derived_identities_are_deterministic_and_separated() {
        let secret = [7u8; 32];
        let a = Identity::derive(&secret, "keyway/v1/invite");
        let b = Identity::derive(&secret, "keyway/v1/invite");
        let c = Identity::derive(&secret, "keyway/v1/transfer");
        assert_eq!(a.public(), b.public());
        assert_ne!(a.public(), c.public());
    }

    #[test]
    fn device_certificates() {
        let user = Identity::generate().unwrap();
        let device = Identity::generate().unwrap();
        let cert = DeviceCert::issue(&user, &device);
        cert.verify(&user.public()).unwrap();
        let other = Identity::generate().unwrap();
        assert!(cert.verify(&other.public()).is_err());
    }
}
