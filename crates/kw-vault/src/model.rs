//! Item data model (payload JSON, spec section 5).

use std::collections::BTreeMap;
use std::fmt;

use kw_crypto::ids::Id;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Built-in entry templates. Templates only describe which fields an entry usually has;
/// any entry may carry any fields.
pub mod templates {
    /// Plain login.
    pub const GENERIC: &str = "generic";
    /// SAP system: `sid`, `client`, `language`, `appServer`, `instance`, `router`.
    pub const SAP_SYSTEM: &str = "sap-system";
    /// VPN profile: `vpnClient`, `gateway`, `group`.
    pub const VPN: &str = "vpn";
    /// Web login: `url`.
    pub const WEB: &str = "web";
    /// Remote desktop: `host`, `port`, `domain`.
    pub const RDP: &str = "rdp";
}

/// Folder or entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ItemKind {
    /// A folder grouping other items.
    Folder,
    /// A credential / system entry.
    Entry,
}

/// Whether an entry may store secrets (ADR 0009 context: organization policies).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SecretPolicy {
    /// Secrets are stored encrypted.
    #[default]
    Store,
    /// Secrets are never stored; the user is asked every time.
    Never,
}

/// How auto-type fills in an entry (ADR 0013).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AutoTypeMode {
    /// Username, Tab, password, Enter: both fields on one screen (SAP GUI, most forms).
    #[default]
    Standard,
    /// Username, Enter, wait, password, Enter: the password is asked on a second page
    /// (Microsoft, Google).
    TwoStep,
    /// Password, Enter: the username is already filled in.
    PasswordOnly,
}

impl AutoTypeMode {
    /// Serde helper: the default is not written.
    pub fn is_standard(&self) -> bool {
        *self == Self::Standard
    }
}

/// A non-secret field (username, host, SID, client, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Field {
    /// Stable key, e.g. `username`, `sid`, `client`.
    pub key: String,
    /// Value.
    pub value: String,
}

impl Field {
    /// Convenience constructor.
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
        }
    }
}

/// A rule that links an entry to the window it logs in to (ADR 0016). A rule matches a
/// window when every part it sets matches; at least one part must be set.
///
/// * `process` — executable file name, e.g. `saplogon.exe` (`.exe` optional,
///   case-insensitive, no path).
/// * `title` — window title pattern: `*` stands for any text; without `*` the pattern
///   only has to occur somewhere in the title. Case-, accent- and Turkish-I-insensitive.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowRule {
    /// Executable file name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    /// Window title pattern.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// Non-secret item metadata — encrypted in the item payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemMeta {
    /// Folder or entry.
    pub kind: ItemKind,
    /// Display name.
    pub name: String,
    /// Parent folder, `None` for the root.
    #[serde(with = "id_opt_hex", default)]
    pub parent: Option<Id>,
    /// Entry template (see [`templates`]); `None` for folders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// Non-secret fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<Field>,
    /// Free-form notes (not secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Secret storage policy.
    #[serde(default)]
    pub secret_policy: SecretPolicy,
    /// Keys of the secrets stored for this item (values live in the secrets envelope).
    /// Maintained by the vault.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_keys: Vec<String>,
    /// Windows this entry logs in to (entries only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub window_rules: Vec<WindowRule>,
    /// How auto-type fills in this entry.
    #[serde(default, skip_serializing_if = "AutoTypeMode::is_standard")]
    pub auto_type: AutoTypeMode,
}

impl ItemMeta {
    /// A folder.
    pub fn folder(name: impl Into<String>, parent: Option<Id>) -> Self {
        Self {
            kind: ItemKind::Folder,
            name: name.into(),
            parent,
            template: None,
            fields: Vec::new(),
            notes: None,
            secret_policy: SecretPolicy::Store,
            secret_keys: Vec::new(),
            window_rules: Vec::new(),
            auto_type: AutoTypeMode::Standard,
        }
    }

    /// An entry using a template.
    pub fn entry(name: impl Into<String>, parent: Option<Id>, template: &str) -> Self {
        Self {
            kind: ItemKind::Entry,
            template: Some(template.to_owned()),
            ..Self::folder(name, parent)
        }
    }

    /// Builder: add a field.
    pub fn with_field(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.fields.push(Field::new(key, value));
        self
    }

    /// Value of the first field with this key.
    pub fn field(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|f| f.key == key)
            .map(|f| f.value.as_str())
    }
}

/// Secret values of an item, keyed like fields (`password`, `totp`, ...). Zeroized on
/// drop; never printed.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secrets(BTreeMap<String, Zeroizing<String>>);

impl Secrets {
    /// No secrets.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder: add a secret.
    pub fn with(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.0.insert(key.into(), Zeroizing::new(value.into()));
        self
    }

    /// Set or replace one secret.
    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.0.insert(key.into(), Zeroizing::new(value.into()));
    }

    /// Remove one secret.
    pub fn remove(&mut self, key: &str) {
        self.0.remove(key);
    }

    /// Look up a secret.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(|v| v.as_str())
    }

    /// Secret keys in order.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    /// Whether there are no secrets.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.0.keys()).finish()?;
        f.write_str(" (values redacted)")
    }
}

/// A decrypted item (metadata only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Item id.
    pub id: Id,
    /// Revision, incremented on every change.
    pub revision: u64,
    /// Last modification, Unix seconds.
    pub updated_at: i64,
    /// Decrypted metadata.
    pub meta: ItemMeta,
}

/// Serde helper: `Option<Id>` as lowercase hex.
mod id_opt_hex {
    use kw_crypto::ids::Id;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &Option<Id>, s: S) -> Result<S::Ok, S::Error> {
        match id {
            Some(id) => s.serialize_some(&id.to_string()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Id>, D::Error> {
        let Some(text) = Option::<String>::deserialize(d)? else {
            return Ok(None);
        };
        let err = || serde::de::Error::custom("invalid item id");
        if text.len() != 32 {
            return Err(err());
        }
        let mut bytes = [0u8; 16];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::from_str_radix(text.get(i * 2..i * 2 + 2).ok_or_else(err)?, 16)
                .map_err(|_| err())?;
        }
        Ok(Some(Id::from_bytes(bytes)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_debug_redacts_values() {
        let s = Secrets::new().with("password", "hunter2");
        let printed = format!("{s:?}");
        assert!(printed.contains("password"));
        assert!(!printed.contains("hunter2"));
    }

    #[test]
    fn meta_json_roundtrip_with_parent() {
        let parent = Id::from_bytes([0xAB; 16]);
        let meta = ItemMeta::entry("ACME DEV", Some(parent), templates::SAP_SYSTEM)
            .with_field("sid", "DEV")
            .with_field("client", "100");
        let json = serde_json::to_string(&meta).unwrap();
        assert!(json.contains("\"parent\":\"abababababababababababababababab\""));
        let back: ItemMeta = serde_json::from_str(&json).unwrap();
        assert_eq!(back, meta);
    }

    #[test]
    fn window_rules_roundtrip_and_stay_optional() {
        let mut meta = ItemMeta::entry("ABD", None, templates::SAP_SYSTEM);
        assert!(
            !serde_json::to_string(&meta)
                .unwrap()
                .contains("windowRules")
        );
        meta.window_rules.push(WindowRule {
            process: Some("saplogon.exe".into()),
            title: None,
        });
        let json = serde_json::to_string(&meta).unwrap();
        assert!(json.contains(r#""windowRules":[{"process":"saplogon.exe"}]"#));
        assert_eq!(serde_json::from_str::<ItemMeta>(&json).unwrap(), meta);
    }

    #[test]
    fn unknown_payload_fields_are_tolerated() {
        // Forward compatibility: a newer client may add fields.
        let json = r#"{"kind":"folder","name":"x","parent":null,"futureField":1}"#;
        assert!(serde_json::from_str::<ItemMeta>(json).is_ok());
    }
}
