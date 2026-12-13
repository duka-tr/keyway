//! Associated data (AD) construction — spec section 2.
//!
//! AD binds a ciphertext to its context (purpose, vault, item, revision) so that a
//! ciphertext cannot be moved to another slot. Every component is length-prefixed, so
//! no two different inputs produce the same encoding.

use crate::ids::Id;

/// Purpose string for unlock slots wrapping the vault key.
pub const PURPOSE_WRAP_VAULT_KEY: &str = "keyway/v1/wrap/vault-key";
/// Purpose string for item keys wrapped by the vault key.
pub const PURPOSE_WRAP_ITEM_KEY: &str = "keyway/v1/wrap/item-key";
/// Purpose string for item payloads (non-secret metadata).
pub const PURPOSE_ITEM_PAYLOAD: &str = "keyway/v1/item/payload";
/// Purpose string for item secrets, decrypted only when used.
pub const PURPOSE_ITEM_SECRETS: &str = "keyway/v1/item/secrets";
/// Purpose string for share packages (`.kwx`).
pub const PURPOSE_SHARE_PACKAGE: &str = "keyway/v1/share/package";

/// Kind of unlock slot wrapping the vault key (spec 4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SlotKind {
    /// Master-password slot.
    Password = 0x01,
    /// Recovery-key slot.
    Recovery = 0x02,
    /// Windows Hello / TPM slot (Phase 1).
    Hello = 0x03,
}

/// Length-prefixed associated data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssociatedData(Vec<u8>);

impl AssociatedData {
    /// Start AD with a purpose string.
    pub fn new(purpose: &str) -> Self {
        let mut ad = Self(Vec::with_capacity(64));
        ad.push(purpose.as_bytes());
        ad
    }

    /// Append a component.
    pub fn with(mut self, component: &[u8]) -> Self {
        self.push(component);
        self
    }

    fn push(&mut self, component: &[u8]) {
        let len = u32::try_from(component.len()).unwrap_or(u32::MAX);
        self.0.extend_from_slice(&len.to_le_bytes());
        self.0.extend_from_slice(component);
    }

    /// The encoded bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// AD for an unlock slot wrapping the vault key.
pub fn vault_key_wrap(vault_id: &Id, kind: SlotKind) -> AssociatedData {
    AssociatedData::new(PURPOSE_WRAP_VAULT_KEY)
        .with(vault_id.as_bytes())
        .with(&[kind as u8])
}

/// AD for an item key wrapped by the vault key.
pub fn item_key_wrap(vault_id: &Id, item_id: &Id) -> AssociatedData {
    AssociatedData::new(PURPOSE_WRAP_ITEM_KEY)
        .with(vault_id.as_bytes())
        .with(item_id.as_bytes())
}

/// AD for an item's secrets at a given revision.
pub fn item_secrets(vault_id: &Id, item_id: &Id, revision: u64) -> AssociatedData {
    AssociatedData::new(PURPOSE_ITEM_SECRETS)
        .with(vault_id.as_bytes())
        .with(item_id.as_bytes())
        .with(&revision.to_le_bytes())
}

/// AD for an item payload at a given revision.
pub fn item_payload(vault_id: &Id, item_id: &Id, revision: u64) -> AssociatedData {
    AssociatedData::new(PURPOSE_ITEM_PAYLOAD)
        .with(vault_id.as_bytes())
        .with(item_id.as_bytes())
        .with(&revision.to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_is_length_prefixed() {
        let ad = AssociatedData::new("p").with(b"ab");
        assert_eq!(ad.as_bytes(), &[1, 0, 0, 0, b'p', 2, 0, 0, 0, b'a', b'b']);
    }

    #[test]
    fn component_boundaries_are_unambiguous() {
        let a = AssociatedData::new("x").with(b"ab").with(b"c");
        let b = AssociatedData::new("x").with(b"a").with(b"bc");
        assert_ne!(a, b);
    }

    #[test]
    fn different_revisions_differ() {
        let v = Id::from_bytes([1; 16]);
        let i = Id::from_bytes([2; 16]);
        assert_ne!(item_payload(&v, &i, 1), item_payload(&v, &i, 2));
    }
}
