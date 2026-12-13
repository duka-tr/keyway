//! Serializable data exchanged with UIs. None of these types carries secret values.

use std::collections::BTreeMap;

use kw_vault::{AutoTypeMode, Field, Item, ItemId, ItemKind, ItemMeta, SecretPolicy, WindowRule};
use serde::{Deserialize, Serialize};

/// Session status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    /// A vault file exists.
    pub vault_exists: bool,
    /// The vault is unlocked.
    pub unlocked: bool,
    /// Seconds after which copied values are cleared.
    pub clipboard_clear_seconds: u64,
    /// Idle seconds before auto-lock.
    pub auto_lock_seconds: u64,
    /// The vault has a Windows Hello slot.
    pub hello_enabled: bool,
}

/// An item as shown in the UI (metadata only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemDto {
    /// Hex id.
    pub id: String,
    /// Folder or entry.
    pub kind: ItemKind,
    /// Display name.
    pub name: String,
    /// Parent folder id.
    pub parent_id: Option<String>,
    /// Folder names from the root.
    pub path: Vec<String>,
    /// Entry template.
    pub template: Option<String>,
    /// Non-secret fields.
    pub fields: Vec<Field>,
    /// Notes.
    pub notes: Option<String>,
    /// Secret policy.
    pub secret_policy: SecretPolicy,
    /// Names of stored secrets (values are never sent).
    pub secret_keys: Vec<String>,
    /// Windows this entry logs in to.
    pub window_rules: Vec<WindowRule>,
    /// How auto-type fills in this entry.
    pub auto_type: AutoTypeMode,
    /// Shared vault id (hex), `None` for the personal vault.
    pub vault: Option<String>,
    /// Whether this user may change or delete it (role in a shared vault).
    pub can_edit: bool,
}

impl ItemDto {
    pub(crate) fn from_item(item: &Item, path: Vec<String>) -> Self {
        let m = &item.meta;
        Self {
            id: item.id.to_string(),
            kind: m.kind,
            name: m.name.clone(),
            parent_id: m.parent.map(|p| p.to_string()),
            path,
            template: m.template.clone(),
            fields: m.fields.clone(),
            notes: m.notes.clone(),
            secret_policy: m.secret_policy,
            secret_keys: m.secret_keys.clone(),
            window_rules: m.window_rules.clone(),
            auto_type: m.auto_type,
            vault: None,
            can_edit: true,
        }
    }
}

/// Entry create/update request from the UI. Its secret values are wiped when it is
/// dropped and never printed (audit A-6/E-8).
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntryInput {
    /// `None` creates a new entry.
    pub id: Option<String>,
    /// Display name.
    pub name: String,
    /// Parent folder.
    pub parent_id: Option<String>,
    /// Template id.
    pub template: String,
    /// Non-secret fields.
    #[serde(default)]
    pub fields: Vec<Field>,
    /// Notes.
    #[serde(default)]
    pub notes: Option<String>,
    /// Secret policy.
    #[serde(default)]
    pub secret_policy: SecretPolicy,
    /// Secrets to set or replace (e.g. `password`, or a hidden custom field). Empty
    /// values are ignored, so an untouched password box keeps the stored password.
    #[serde(default)]
    pub secrets: Option<BTreeMap<String, String>>,
    /// Secret keys to delete on update (e.g. a removed hidden custom field).
    #[serde(default)]
    pub removed_secrets: Vec<String>,
    /// Windows this entry logs in to (ADR 0016).
    #[serde(default)]
    pub window_rules: Vec<WindowRule>,
    /// How auto-type fills in this entry.
    #[serde(default)]
    pub auto_type: AutoTypeMode,
}

impl Drop for EntryInput {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some(secrets) = self.secrets.as_mut() {
            secrets.values_mut().for_each(Zeroize::zeroize);
        }
    }
}

impl std::fmt::Debug for EntryInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntryInput")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("parent_id", &self.parent_id)
            .field(
                "secret_keys",
                &self.secrets.as_ref().map(|s| s.keys().collect::<Vec<_>>()),
            )
            .finish_non_exhaustive()
    }
}

/// Most window rules one entry may have.
pub const MAX_WINDOW_RULES: usize = 20;
/// Longest process name or title pattern, in characters.
pub const MAX_WINDOW_RULE_CHARS: usize = 260;

/// Keys with a fixed meaning that custom fields may not reuse.
pub(crate) const RESERVED_KEYS: &[&str] = &["password", "name"];

impl EntryInput {
    /// Name required; field names (visible and hidden) non-empty, unique, not reserved.
    pub(crate) fn validate(&self) -> Result<(), crate::AppError> {
        if self.name.trim().is_empty() {
            return Err(crate::AppError::NameRequired);
        }
        let mut seen = std::collections::BTreeSet::new();
        let hidden = self
            .secrets
            .iter()
            .flat_map(|m| m.keys())
            .filter(|k| k.as_str() != "password");
        for key in self.fields.iter().map(|f| &f.key).chain(hidden) {
            let folded = key.trim().to_lowercase();
            if folded.is_empty() || RESERVED_KEYS.contains(&folded.as_str()) || !seen.insert(folded)
            {
                return Err(crate::AppError::InvalidField);
            }
        }
        if self.window_rules.len() > MAX_WINDOW_RULES {
            return Err(crate::AppError::InvalidWindowRule);
        }
        for rule in &self.window_rules {
            let too_long = [&rule.process, &rule.title]
                .into_iter()
                .flatten()
                .any(|v| v.chars().count() > MAX_WINDOW_RULE_CHARS);
            if too_long || !kw_vault::window::is_usable(rule) {
                return Err(crate::AppError::InvalidWindowRule);
            }
        }
        Ok(())
    }

    pub(crate) fn to_meta(&self, parent: Option<ItemId>) -> ItemMeta {
        let mut meta = ItemMeta::entry(self.name.trim(), parent, &self.template);
        meta.fields = self
            .fields
            .iter()
            .filter(|f| !f.value.trim().is_empty())
            .map(|f| Field::new(f.key.trim(), f.value.clone()))
            .collect();
        meta.notes = self.notes.clone().filter(|n| !n.trim().is_empty());
        meta.secret_policy = self.secret_policy;
        meta.auto_type = self.auto_type;
        meta.window_rules = self
            .window_rules
            .iter()
            .map(|r| WindowRule {
                process: trimmed(r.process.as_ref()),
                title: trimmed(r.title.as_ref()),
            })
            .collect();
        meta
    }
}

fn trimmed(value: Option<&String>) -> Option<String> {
    value
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

/// The window the panel was opened from and the entries whose rules match it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowContext {
    /// Executable file name of the window, e.g. `saplogon.exe`.
    pub process: String,
    /// Window title.
    pub title: String,
    /// Set when the window is an SAP GUI screen (`TST(1)/000`).
    pub sap: Option<kw_vault::window::SapWindow>,
    /// The rule "Link to this window" adds (`saplogon.exe` + `TST*` for SAP).
    pub suggested_rule: WindowRule,
    /// Matching entries, best first.
    pub matches: Vec<ItemDto>,
}

/// Result of an import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportSummary {
    /// Folders created.
    pub folders: u32,
    /// Entries created.
    pub entries: u32,
    /// Folders and entries that already existed (same id) and were updated.
    pub updated: u32,
}

/// Folder create/update request from the UI.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FolderInput {
    /// `None` creates a new folder.
    pub id: Option<String>,
    /// Folder name.
    pub name: String,
    /// Parent folder.
    pub parent_id: Option<String>,
}
