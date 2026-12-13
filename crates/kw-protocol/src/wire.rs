//! Serde helpers for the JSON transport: fixed-size values as lowercase hex, blobs as
//! base64 (standard alphabet, padded). Signatures never cover JSON text; they cover the
//! canonical encodings defined next to each type.

use base64::Engine;
use serde::{Deserialize, Deserializer, Serializer};

use crate::Id;

/// `[u8; N]` as hex.
pub mod hex_array {
    use super::*;

    /// Serialize as lowercase hex.
    pub fn serialize<S: Serializer, const N: usize>(v: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    /// Deserialize from hex of exactly `N` bytes.
    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
        d: D,
    ) -> Result<[u8; N], D::Error> {
        let text = String::deserialize(d)?;
        let bytes = hex::decode(text).map_err(serde::de::Error::custom)?;
        bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("wrong length"))
    }
}

/// `Vec<u8>` as base64.
pub mod b64 {
    use super::*;

    /// Serialize as base64.
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(v))
    }

    /// Deserialize from base64.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .map_err(serde::de::Error::custom)
    }
}

/// `Option<Vec<u8>>` as base64 or null.
pub mod b64_opt {
    use super::*;

    /// Serialize as base64 or null.
    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(bytes) => b64::serialize(bytes, s),
            None => s.serialize_none(),
        }
    }

    /// Deserialize from base64 or null.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let text = Option::<String>::deserialize(d)?;
        text.map(|t| {
            base64::engine::general_purpose::STANDARD
                .decode(t)
                .map_err(serde::de::Error::custom)
        })
        .transpose()
    }
}

/// [`Id`] as hex.
pub mod id {
    use super::*;

    /// Serialize as hex.
    pub fn serialize<S: Serializer>(v: &Id, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }

    /// Deserialize from hex.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Id, D::Error> {
        let text = String::deserialize(d)?;
        parse_id(&text).ok_or_else(|| serde::de::Error::custom("bad id"))
    }
}

/// `BTreeSet<Id>` as a list of hex strings.
pub mod id_set {
    use std::collections::BTreeSet;

    use serde::Serialize;

    use super::*;

    /// Serialize as a sorted list of hex strings.
    pub fn serialize<S: Serializer>(v: &BTreeSet<Id>, s: S) -> Result<S::Ok, S::Error> {
        v.iter().map(Id::to_string).collect::<Vec<_>>().serialize(s)
    }

    /// Deserialize from a list of hex strings.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeSet<Id>, D::Error> {
        let list = Vec::<String>::deserialize(d)?;
        list.iter()
            .map(|t| parse_id(t).ok_or_else(|| serde::de::Error::custom("bad id")))
            .collect()
    }
}

/// Parse a 32-character hex id.
pub fn parse_id(text: &str) -> Option<Id> {
    let bytes: [u8; 16] = hex::decode(text).ok()?.try_into().ok()?;
    Some(Id::from_bytes(bytes))
}
