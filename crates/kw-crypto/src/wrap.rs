//! Key wrapping — spec section 4.3.
//!
//! A key is "wrapped" by sealing its 32 raw bytes in an envelope under another key.

use crate::CryptoError;
use crate::ad::{self, AssociatedData, SlotKind};
use crate::envelope;
use crate::ids::Id;
use crate::keys::SecretKey;

/// Wrap `key` under `kek`, bound to `ad`.
pub fn wrap_key(
    kek: &SecretKey,
    ad: &AssociatedData,
    key: &SecretKey,
) -> Result<Vec<u8>, CryptoError> {
    envelope::seal(kek, ad, key.expose())
}

/// Unwrap a key previously wrapped with [`wrap_key`].
pub fn unwrap_key(
    kek: &SecretKey,
    ad: &AssociatedData,
    wrapped: &[u8],
) -> Result<SecretKey, CryptoError> {
    let plain = envelope::open(kek, ad, wrapped)?;
    SecretKey::from_slice(plain.expose())
}

/// Wrap the vault key for an unlock slot.
pub fn wrap_vault_key(
    kek: &SecretKey,
    vault_id: &Id,
    kind: SlotKind,
    vault_key: &SecretKey,
) -> Result<Vec<u8>, CryptoError> {
    wrap_key(kek, &ad::vault_key_wrap(vault_id, kind), vault_key)
}

/// Unwrap the vault key from an unlock slot.
pub fn unwrap_vault_key(
    kek: &SecretKey,
    vault_id: &Id,
    kind: SlotKind,
    wrapped: &[u8],
) -> Result<SecretKey, CryptoError> {
    unwrap_key(kek, &ad::vault_key_wrap(vault_id, kind), wrapped)
}

/// Wrap an item key under the vault key.
pub fn wrap_item_key(
    vault_key: &SecretKey,
    vault_id: &Id,
    item_id: &Id,
    item_key: &SecretKey,
) -> Result<Vec<u8>, CryptoError> {
    wrap_key(vault_key, &ad::item_key_wrap(vault_id, item_id), item_key)
}

/// Unwrap an item key with the vault key.
pub fn unwrap_item_key(
    vault_key: &SecretKey,
    vault_id: &Id,
    item_id: &Id,
    wrapped: &[u8],
) -> Result<SecretKey, CryptoError> {
    unwrap_key(vault_key, &ad::item_key_wrap(vault_id, item_id), wrapped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_kind_is_bound() {
        let kek = SecretKey::from_bytes([1; 32]);
        let vk = SecretKey::from_bytes([2; 32]);
        let vid = Id::from_bytes([3; 16]);
        let wrapped = wrap_vault_key(&kek, &vid, SlotKind::Password, &vk).unwrap();
        assert_eq!(
            unwrap_vault_key(&kek, &vid, SlotKind::Password, &wrapped).unwrap(),
            vk
        );
        assert_eq!(
            unwrap_vault_key(&kek, &vid, SlotKind::Recovery, &wrapped),
            Err(CryptoError::Decrypt)
        );
    }

    #[test]
    fn item_key_cannot_move_between_items() {
        let vk = SecretKey::from_bytes([4; 32]);
        let ik = SecretKey::from_bytes([5; 32]);
        let vid = Id::from_bytes([6; 16]);
        let a = Id::from_bytes([7; 16]);
        let b = Id::from_bytes([8; 16]);
        let wrapped = wrap_item_key(&vk, &vid, &a, &ik).unwrap();
        assert_eq!(
            unwrap_item_key(&vk, &vid, &b, &wrapped),
            Err(CryptoError::Decrypt)
        );
    }
}
