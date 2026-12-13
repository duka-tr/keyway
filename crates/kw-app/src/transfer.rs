//! Export and import (ADR 0014).
//!
//! * **Share package (`.kwx`)** — a folder (with sub-folders) or the whole vault,
//!   encrypted with a share password: Argon2id → HKDF("keyway/v1/key/share") →
//!   XChaCha20-Poly1305 envelope. Meant for handing a folder of credentials to
//!   someone who imports them into their own vault.
//! * **CSV** — unencrypted, Excel-friendly (UTF-8 BOM, `sep=,` hint, formula-injection
//!   guard). Export requires the master password again in the UI layer.
//! * **CSV import** — header synonyms in English and Turkish, `,` or `;` separators,
//!   UTF-8 or Windows-1254 (Turkish "CSV (comma delimited)" from Excel).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use kw_crypto::ad::{AssociatedData, PURPOSE_SHARE_PACKAGE};
use kw_crypto::envelope::{open, seal};
use kw_crypto::kdf::{INFO_KEY_SHARE, KdfParams, Salt, derive_master_key, hkdf_derive};
use kw_vault::{AutoTypeMode, Field, Item, ItemKind, ItemMeta, SecretPolicy, Secrets, WindowRule};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use kw_vault::search::fold as search_fold;

use crate::AppError;

/// `format` value of a share package.
pub const PACKAGE_FORMAT: &str = "keyway-share";
/// Share package version.
pub const PACKAGE_VERSION: u32 = 1;
/// File extension of share packages.
pub const PACKAGE_EXTENSION: &str = "kwx";
/// Upper bound for share packages we are willing to parse (hostile input).
pub const MAX_IMPORT_BYTES: usize = 64 * 1024 * 1024;
/// Upper bound for CSV files: parsing expands text into many small strings, so the cap
/// is lower than for packages (audit A-4).
pub const MAX_CSV_BYTES: usize = 16 * 1024 * 1024;
/// Upper bound for items in one import.
pub const MAX_IMPORT_ITEMS: usize = 100_000;
/// Deepest folder nesting a package may carry (the vault's own limit).
const MAX_PACKAGE_DEPTH: usize = 64;
/// Most cells in one CSV row.
const MAX_CSV_COLUMNS: usize = 256;
/// Longest CSV cell, in bytes.
const MAX_CSV_CELL_BYTES: usize = 256 * 1024;
/// Estimated memory the parsed items of one CSV may use; larger imports are refused.
const CSV_MEMORY_BUDGET: usize = 256 * 1024 * 1024;

/// One exported item. `reference`/`parent` are package-local numbers.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TransferItem {
    /// Package-local id.
    #[serde(rename = "ref")]
    pub reference: u32,
    /// Stable item id in the exporting vault (hex). Importing the same item again
    /// updates it instead of adding a copy. Absent in CSV and in older packages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Parent's package-local id (`None` = top level of the export).
    pub parent: Option<u32>,
    /// Folder or entry.
    pub kind: ItemKind,
    /// Name.
    pub name: String,
    /// Template (kept for future automation).
    #[serde(default)]
    pub template: Option<String>,
    /// Visible fields.
    #[serde(default)]
    pub fields: Vec<Field>,
    /// Notes.
    #[serde(default)]
    pub notes: Option<String>,
    /// Secret policy.
    #[serde(default)]
    pub secret_policy: SecretPolicy,
    /// Window rules (ADR 0016); absent in packages from older versions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub window_rules: Vec<WindowRule>,
    /// Auto-type mode; absent means standard.
    #[serde(default, skip_serializing_if = "AutoTypeMode::is_standard")]
    pub auto_type: AutoTypeMode,
    /// Secret values (password and hidden fields).
    #[serde(default)]
    pub secrets: BTreeMap<String, Zeroizing<String>>,
}

/// Secret values are never printed (CONTRIBUTING rule 8, audit A-6/E-8).
impl std::fmt::Debug for TransferItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransferItem")
            .field("reference", &self.reference)
            .field("id", &self.id)
            .field("parent", &self.parent)
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("secret_keys", &self.secrets.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PackageBody {
    exported_at: i64,
    items: Vec<TransferItem>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PackageFile {
    format: String,
    version: u32,
    kdf: PackageKdf,
    payload: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PackageKdf {
    salt: String,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

fn package_ad() -> AssociatedData {
    AssociatedData::new(PURPOSE_SHARE_PACKAGE).with(&PACKAGE_VERSION.to_le_bytes())
}

/// Encrypt items into a share package (JSON text).
pub fn encode_package(
    items: Vec<TransferItem>,
    password: &str,
    params: KdfParams,
    now: i64,
) -> Result<String, AppError> {
    let salt = Salt::generate().map_err(|_| AppError::Internal)?;
    let key = hkdf_derive(
        &derive_master_key(password, &salt, &params)?,
        INFO_KEY_SHARE,
    );
    let body = Zeroizing::new(
        serde_json::to_vec(&PackageBody {
            exported_at: now,
            items,
        })
        .map_err(|_| AppError::Internal)?,
    );
    let envelope = seal(&key, &package_ad(), &body)?;
    let file = PackageFile {
        format: PACKAGE_FORMAT.to_owned(),
        version: PACKAGE_VERSION,
        kdf: PackageKdf {
            salt: hex::encode(salt.0),
            memory_kib: params.memory_kib,
            iterations: params.iterations,
            parallelism: params.parallelism,
        },
        payload: hex::encode(envelope),
    };
    serde_json::to_string_pretty(&file).map_err(|_| AppError::Internal)
}

/// Decrypt a share package. A wrong password and a damaged file are indistinguishable.
pub fn decode_package(text: &str, password: &str) -> Result<Vec<TransferItem>, AppError> {
    if text.len() > MAX_IMPORT_BYTES {
        return Err(AppError::InvalidImport);
    }
    let file: PackageFile = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|_| AppError::InvalidImport)?;
    if file.format != PACKAGE_FORMAT || file.version != PACKAGE_VERSION {
        return Err(AppError::InvalidImport);
    }
    let salt: [u8; 16] = hex::decode(&file.kdf.salt)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(AppError::InvalidImport)?;
    let params = KdfParams {
        memory_kib: file.kdf.memory_kib,
        iterations: file.kdf.iterations,
        parallelism: file.kdf.parallelism,
    };
    // Bounds are checked before any work: a hostile package cannot exhaust memory or
    // CPU. Packages get tighter bounds than vault files (audit A-3).
    params
        .validate_package()
        .map_err(|_| AppError::InvalidImport)?;
    let envelope = hex::decode(&file.payload).map_err(|_| AppError::InvalidImport)?;
    let key = hkdf_derive(
        &derive_master_key(password, &Salt(salt), &params)?,
        INFO_KEY_SHARE,
    );
    let plain = open(&key, &package_ad(), &envelope).map_err(|_| AppError::WrongSharePassword)?;
    let body: PackageBody =
        serde_json::from_slice(plain.expose()).map_err(|_| AppError::InvalidImport)?;
    check_structure(&body.items)?;
    Ok(body.items)
}

/// References unique; parents precede children; sizes bounded.
fn check_structure(items: &[TransferItem]) -> Result<(), AppError> {
    if items.len() > MAX_IMPORT_ITEMS {
        return Err(AppError::InvalidImport);
    }
    let mut seen = BTreeSet::new();
    // Folder reference -> nesting depth (top level = 1).
    let mut folders: HashMap<u32, usize> = HashMap::new();
    for item in items {
        let depth = match item.parent {
            None => 1,
            Some(parent) => match folders.get(&parent) {
                Some(d) => d + 1,
                None => return Err(AppError::InvalidImport),
            },
        };
        if depth > MAX_PACKAGE_DEPTH {
            return Err(AppError::InvalidImport);
        }
        if !seen.insert(item.reference) || item.name.trim().is_empty() {
            return Err(AppError::InvalidImport);
        }
        if item.kind == ItemKind::Folder {
            folders.insert(item.reference, depth);
        }
    }
    Ok(())
}

/// Items of the subtree rooted at `root` (or everything), parents before children.
/// The root folder itself is included as a top-level item.
pub fn subtree(all: &[Item], root: Option<kw_vault::ItemId>) -> Vec<&Item> {
    let mut children: HashMap<Option<kw_vault::ItemId>, Vec<&Item>> = HashMap::new();
    for item in all {
        children.entry(item.meta.parent).or_default().push(item);
    }
    let mut out = Vec::new();
    let mut queue: std::collections::VecDeque<&Item> = match root {
        Some(id) => all.iter().filter(|i| i.id == id).collect(),
        None => children.get(&None).cloned().unwrap_or_default().into(),
    };
    while let Some(item) = queue.pop_front() {
        if out.len() >= MAX_IMPORT_ITEMS {
            break;
        }
        out.push(item);
        if item.meta.kind == ItemKind::Folder {
            queue.extend(children.get(&Some(item.id)).into_iter().flatten().copied());
        }
    }
    out
}

/// Turn vault items (+ their secrets) into transfer items with local references.
pub fn to_transfer(
    items: &[&Item],
    mut secrets_of: impl FnMut(&Item) -> Result<Secrets, AppError>,
) -> Result<Vec<TransferItem>, AppError> {
    let refs: HashMap<kw_vault::ItemId, u32> = items
        .iter()
        .zip(1u32..)
        .map(|(item, r)| (item.id, r))
        .collect();
    items
        .iter()
        .map(|item| {
            let secrets = secrets_of(item)?;
            Ok(TransferItem {
                reference: refs[&item.id],
                id: Some(item.id.to_string()),
                parent: item.meta.parent.and_then(|p| refs.get(&p).copied()),
                kind: item.meta.kind,
                name: item.meta.name.clone(),
                template: item.meta.template.clone(),
                fields: item.meta.fields.clone(),
                notes: item.meta.notes.clone(),
                secret_policy: item.meta.secret_policy,
                auto_type: item.meta.auto_type,
                window_rules: item.meta.window_rules.clone(),
                secrets: secrets
                    .keys()
                    .filter_map(|k| {
                        secrets
                            .get(k)
                            .map(|v| (k.to_owned(), Zeroizing::new(v.to_owned())))
                    })
                    .collect(),
            })
        })
        .collect()
}

/// Vault metadata and secrets for one transfer item. Imported data meets the same rules
/// as data typed in the editor (audit A-12): fields with empty, reserved or duplicate
/// names, secrets without a name and oversized or unusable window rules are dropped.
pub fn from_transfer(item: &TransferItem, parent: Option<kw_vault::ItemId>) -> (ItemMeta, Secrets) {
    let mut meta = match item.kind {
        ItemKind::Folder => ItemMeta::folder(item.name.trim(), parent),
        ItemKind::Entry => ItemMeta::entry(
            item.name.trim(),
            parent,
            item.template.as_deref().unwrap_or("generic"),
        ),
    };
    let mut secrets = Secrets::new();
    if item.kind == ItemKind::Entry {
        let mut seen = BTreeSet::new();
        meta.fields = item
            .fields
            .iter()
            .filter(|f| {
                let folded = f.key.trim().to_lowercase();
                !folded.is_empty()
                    && !crate::dto::RESERVED_KEYS.contains(&folded.as_str())
                    && seen.insert(folded)
            })
            .map(|f| Field::new(f.key.trim(), f.value.clone()))
            .collect();
        meta.notes = item.notes.clone();
        meta.secret_policy = item.secret_policy;
        meta.auto_type = item.auto_type;
        meta.window_rules = item
            .window_rules
            .iter()
            .filter(|r| {
                [&r.process, &r.title]
                    .into_iter()
                    .flatten()
                    .all(|v| v.chars().count() <= crate::MAX_WINDOW_RULE_CHARS)
                    && kw_vault::window::is_usable(r)
            })
            .take(crate::MAX_WINDOW_RULES)
            .cloned()
            .collect();
        if item.secret_policy == SecretPolicy::Store {
            for (k, v) in &item.secrets {
                if !k.trim().is_empty() && !v.is_empty() {
                    secrets.set(k.trim(), v.as_str());
                }
            }
        }
    }
    (meta, secrets)
}

// ------------------------------------------------------------------------------- CSV

const COL_FOLDER: &str = "folder";
const COL_NAME: &str = "name";
const COL_USERNAME: &str = "username";
const COL_PASSWORD: &str = "password";
const COL_NOTES: &str = "notes";
const COL_WINDOW: &str = "window";

/// Window rules as one CSV cell: `program | title` per rule, rules separated by `;`
/// (e.g. `saplogon.exe | TST*`, `| *Portal*`).
fn rules_to_cell(rules: &[WindowRule]) -> String {
    rules
        .iter()
        .map(|r| {
            format!(
                "{} | {}",
                r.process.as_deref().unwrap_or(""),
                r.title.as_deref().unwrap_or("")
            )
            .trim()
            .to_owned()
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Parse a CSV window cell. A part without `|` is a program if it ends in `.exe`,
/// otherwise a title. Empty, oversized and surplus rules are dropped.
fn rules_from_cell(cell: &str) -> Vec<WindowRule> {
    let part = |v: &str| Some(v.trim().to_owned()).filter(|v| !v.is_empty());
    cell.split(';')
        .filter_map(|raw| {
            let raw = raw.trim();
            let rule = match raw.split_once('|') {
                Some((process, title)) => WindowRule {
                    process: part(process),
                    title: part(title),
                },
                None if raw.to_lowercase().ends_with(".exe") => WindowRule {
                    process: part(raw),
                    title: None,
                },
                None => WindowRule {
                    process: None,
                    title: part(raw),
                },
            };
            let fits = [&rule.process, &rule.title]
                .into_iter()
                .flatten()
                .all(|v| v.chars().count() <= crate::MAX_WINDOW_RULE_CHARS);
            (fits && kw_vault::window::is_usable(&rule)).then_some(rule)
        })
        .take(crate::MAX_WINDOW_RULES)
        .collect()
}

/// Recognized header names (folded: lower case, no accents, `ı` → `i`).
fn column_for(header: &str) -> Option<&'static str> {
    let h = search_fold(header).replace(['_', '-'], " ");
    let h = h.trim();
    Some(match h {
        "folder" | "group" | "path" | "klasor" | "grup" | "musteri" | "customer" => COL_FOLDER,
        "name" | "title" | "entry" | "ad" | "isim" | "baslik" | "kayit" | "sistem" | "system" => {
            COL_NAME
        }
        "username" | "user" | "user name" | "login" | "kullanici" | "kullanici adi"
        | "kullaniciadi" => COL_USERNAME,
        "password" | "pass" | "parola" | "sifre" => COL_PASSWORD,
        "notes" | "note" | "not" | "notlar" | "aciklama" | "description" => COL_NOTES,
        "window" | "windows" | "window rules" | "pencere" | "pencereler" | "pencere kurali"
        | "pencere kurallari" => COL_WINDOW,
        _ => return None,
    })
}

/// Leading characters that get a `'` prefix on export. `'` itself is included so that a
/// value which really starts with `'=` survives the round trip (audit A-7).
const GUARDED: [char; 7] = ['=', '+', '-', '@', '\t', '\r', '\''];

/// Guard against spreadsheet formula injection (OWASP): a leading `=`, `+`, `-`, `@`,
/// tab, CR or `'` is prefixed with `'`. [`parse_csv`] removes exactly that prefix again.
fn guard(value: &str) -> String {
    if value.starts_with(GUARDED) {
        format!("'{value}")
    } else {
        value.to_owned()
    }
}

fn unguard(value: String) -> String {
    match value.strip_prefix('\'') {
        Some(rest) if rest.starts_with(GUARDED) => rest.to_owned(),
        _ => value,
    }
}

fn quote(value: &str) -> String {
    format!("\"{}\"", guard(value).replace('"', "\"\""))
}

/// CSV text for transfer items (entries only; folders become the `folder` column).
/// Returned text contains secrets in clear: callers must treat it as sensitive.
pub fn encode_csv(items: &[TransferItem]) -> Zeroizing<String> {
    let names: HashMap<u32, (&str, Option<u32>)> = items
        .iter()
        .filter(|i| i.kind == ItemKind::Folder)
        .map(|i| (i.reference, (i.name.as_str(), i.parent)))
        .collect();
    let path_of = |mut parent: Option<u32>| {
        let mut parts = Vec::new();
        while let Some(p) = parent {
            let Some((name, up)) = names.get(&p) else {
                break;
            };
            parts.push(*name);
            parent = *up;
            if parts.len() > 64 {
                break;
            }
        }
        parts.reverse();
        parts.join(" / ")
    };
    let entries: Vec<&TransferItem> = items.iter().filter(|i| i.kind == ItemKind::Entry).collect();
    let extra: BTreeSet<&str> = entries
        .iter()
        .flat_map(|e| {
            e.fields
                .iter()
                .map(|f| f.key.as_str())
                .chain(e.secrets.keys().map(String::as_str))
        })
        .filter(|k| *k != "username" && *k != "password")
        .collect();

    // The window column only appears when some entry has window rules.
    let with_rules = entries.iter().any(|e| !e.window_rules.is_empty());
    let mut out = Zeroizing::new(String::from("\u{feff}sep=,\r\n"));
    let header: Vec<String> = [COL_FOLDER, COL_NAME, COL_USERNAME, COL_PASSWORD, COL_NOTES]
        .iter()
        .copied()
        .chain(with_rules.then_some(COL_WINDOW))
        .chain(extra.iter().copied())
        .map(quote)
        .collect();
    out.push_str(&header.join(","));
    out.push_str("\r\n");
    for e in entries {
        let field = |k: &str| {
            e.fields
                .iter()
                .find(|f| f.key == k)
                .map(|f| f.value.clone())
                .or_else(|| e.secrets.get(k).map(|s| s.to_string()))
                .unwrap_or_default()
        };
        let mut row = vec![
            quote(&path_of(e.parent)),
            quote(&e.name),
            quote(&field("username")),
            quote(&field("password")),
            quote(e.notes.as_deref().unwrap_or("")),
        ];
        if with_rules {
            row.push(quote(&rules_to_cell(&e.window_rules)));
        }
        row.extend(extra.iter().map(|k| quote(&field(k))));
        out.push_str(&row.join(","));
        out.push_str("\r\n");
    }
    out
}

/// Decode CSV bytes: UTF-8 (with or without BOM), else Windows-1254.
pub fn decode_text(bytes: &[u8]) -> Result<Zeroizing<String>, AppError> {
    if bytes.len() > MAX_CSV_BYTES {
        return Err(AppError::InvalidImport);
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    match std::str::from_utf8(bytes) {
        Ok(s) => Ok(Zeroizing::new(s.to_owned())),
        Err(_) => {
            let (text, _, _) = encoding_rs::WINDOWS_1254.decode(bytes);
            Ok(Zeroizing::new(text.into_owned()))
        }
    }
}

/// RFC 4180 parsing with automatic `,`/`;` detection and an optional `sep=` line.
fn parse_rows(text: &str) -> CsvRows<'_> {
    let mut lines = text.trim_start_matches('\u{feff}');
    let mut sep = None;
    if let Some(rest) = lines.strip_prefix("sep=") {
        sep = rest.chars().next();
        lines = rest.split_once('\n').map_or("", |(_, r)| r);
    }
    let first_line = lines.lines().next().unwrap_or_default();
    let sep = sep.unwrap_or_else(|| {
        if first_line.matches(';').count() > first_line.matches(',').count() {
            ';'
        } else {
            ','
        }
    });

    CsvRows {
        chars: lines.chars().peekable(),
        sep,
        done: false,
    }
}

/// Streaming RFC 4180 rows: one row in memory at a time, blank rows skipped at once, row
/// width and cell size bounded (audit A-4).
struct CsvRows<'a> {
    chars: std::iter::Peekable<std::str::Chars<'a>>,
    sep: char,
    done: bool,
}

impl Iterator for CsvRows<'_> {
    type Item = Result<Vec<String>, AppError>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.done {
            let mut row = Vec::new();
            let mut cell = String::new();
            let mut quoted = false;
            let mut ended = false;
            while let Some(c) = self.chars.next() {
                match (quoted, c) {
                    (true, '"') if self.chars.peek() == Some(&'"') => {
                        self.chars.next();
                        cell.push('"');
                    }
                    (true, '"') => quoted = false,
                    (true, c) => cell.push(c),
                    (false, '"') if cell.is_empty() => quoted = true,
                    (false, c) if c == self.sep => {
                        row.push(std::mem::take(&mut cell));
                        if row.len() >= MAX_CSV_COLUMNS {
                            self.done = true;
                            return Some(Err(AppError::InvalidImport));
                        }
                    }
                    (false, '\r') => {}
                    (false, '\n') => {
                        ended = true;
                        break;
                    }
                    (false, c) => cell.push(c),
                }
                if cell.len() > MAX_CSV_CELL_BYTES {
                    self.done = true;
                    return Some(Err(AppError::InvalidImport));
                }
            }
            if !ended {
                self.done = true;
                if cell.is_empty() && row.is_empty() {
                    return None;
                }
            }
            row.push(cell);
            if row.iter().any(|c| !c.trim().is_empty()) {
                return Some(Ok(row));
            }
        }
        None
    }
}

/// Parse CSV into transfer items. Unknown columns become visible custom fields; the
/// folder column (`A / B`) becomes nested folders.
pub fn parse_csv(text: &str) -> Result<Vec<TransferItem>, AppError> {
    let mut rows = parse_rows(text);
    let header = rows.next().ok_or(AppError::InvalidImport)??;
    let columns: Vec<(String, Option<&'static str>)> = header
        .into_iter()
        .map(unguard)
        .map(|h| (h.trim().to_owned(), column_for(&h)))
        .collect();
    // Rough size of what is kept per item and field; a file that would need more than
    // the budget is refused instead of exhausting memory.
    let mut budget = CSV_MEMORY_BUDGET;
    let mut spend = |bytes: usize| -> Result<(), AppError> {
        budget = budget
            .checked_sub(bytes + 96)
            .ok_or(AppError::InvalidImport)?;
        Ok(())
    };
    if !columns
        .iter()
        .any(|(_, c)| *c == Some(COL_NAME) || *c == Some(COL_USERNAME))
    {
        return Err(AppError::InvalidImport);
    }

    let mut items: Vec<TransferItem> = Vec::new();
    let mut folders: HashMap<(Option<u32>, String), u32> = HashMap::new();
    let mut next_ref = 1u32;
    for row in rows {
        let row = row?;
        if items.len() >= MAX_IMPORT_ITEMS {
            return Err(AppError::InvalidImport);
        }
        spend(256)?;
        let mut entry = TransferItem {
            reference: 0,
            id: None,
            parent: None,
            kind: ItemKind::Entry,
            name: String::new(),
            template: Some("generic".into()),
            fields: Vec::new(),
            notes: None,
            secret_policy: SecretPolicy::Store,
            window_rules: Vec::new(),
            auto_type: AutoTypeMode::Standard,
            secrets: BTreeMap::new(),
        };
        let mut folder_path = String::new();
        for ((header, column), value) in columns.iter().zip(row.into_iter().map(unguard)) {
            if value.trim().is_empty() {
                continue;
            }
            spend(header.len() + value.len())?;
            match column {
                Some(COL_FOLDER) => folder_path = value,
                Some(COL_NAME) => entry.name = value.trim().to_owned(),
                Some(COL_USERNAME) => entry.fields.insert(0, Field::new("username", value.trim())),
                Some(COL_PASSWORD) => {
                    entry
                        .secrets
                        .insert("password".into(), Zeroizing::new(value));
                }
                Some(COL_NOTES) => entry.notes = Some(value),
                Some(COL_WINDOW) => entry.window_rules = rules_from_cell(&value),
                _ if !header.is_empty() && !entry.fields.iter().any(|f| f.key == *header) => {
                    entry.fields.push(Field::new(header.as_str(), value));
                }
                _ => {}
            }
        }
        if entry.name.is_empty() {
            match entry.fields.iter().find(|f| f.key == "username") {
                Some(u) => entry.name = u.value.clone(),
                None => continue,
            }
        }
        // Folders "A / B" (also "A/B" or "A\B"), created once per parent and name.
        let mut parent = None;
        for part in folder_path
            .split(['/', '\\'])
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            let key = (parent, search_fold(part));
            let reference = match folders.get(&key) {
                Some(r) => *r,
                None => {
                    let r = next_ref;
                    next_ref += 1;
                    folders.insert(key, r);
                    items.push(TransferItem {
                        reference: r,
                        id: None,
                        parent,
                        kind: ItemKind::Folder,
                        name: part.to_owned(),
                        template: None,
                        fields: Vec::new(),
                        notes: None,
                        secret_policy: SecretPolicy::Store,
                        window_rules: Vec::new(),
                        auto_type: AutoTypeMode::Standard,
                        secrets: BTreeMap::new(),
                    });
                    r
                }
            };
            parent = Some(reference);
        }
        entry.reference = next_ref;
        next_ref += 1;
        entry.parent = parent;
        items.push(entry);
    }
    check_structure(&items)?;
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(text: &str) -> Vec<Vec<String>> {
        parse_rows(text).collect::<Result<_, _>>().unwrap()
    }

    #[test]
    fn csv_parser_handles_quotes_separators_and_newlines() {
        let parsed = rows("a;b;c\n\"x;1\";\"he said \"\"hi\"\"\";\"multi\nline\"\n");
        assert_eq!(
            parsed,
            vec![
                vec!["a", "b", "c"],
                vec!["x;1", "he said \"hi\"", "multi\nline"]
            ]
        );
        let parsed = rows("sep=,\r\nname,user\r\n\r\n , \r\nA,B");
        assert_eq!(parsed, vec![vec!["name", "user"], vec!["A", "B"]]);
    }

    #[test]
    fn csv_parser_bounds_rows_and_cells() {
        let wide = ",".repeat(MAX_CSV_COLUMNS);
        assert!(parse_rows(&wide).any(|r| r.is_err()));
        let long = "x".repeat(MAX_CSV_CELL_BYTES + 1);
        assert!(parse_rows(&long).any(|r| r.is_err()));
        // Only blank rows: nothing at all, without keeping them in memory.
        assert_eq!(parse_rows(&"\n".repeat(10_000)).count(), 0);
    }

    #[test]
    fn formula_guard_roundtrips() {
        assert_eq!(guard("=SUM(A1)"), "'=SUM(A1)");
        assert_eq!(unguard(guard("-secret")), "-secret");
        assert_eq!(unguard("'plain".into()), "'plain");
        // Audit A-7: values that really start with a quote survive.
        for value in ["'=Pw1", "''", "'", "'+x", "'plain"] {
            assert_eq!(unguard(guard(value)), value);
        }
    }

    #[test]
    fn windows_1254_is_decoded() {
        // "Şifre" in Windows-1254: Ş = 0xDE.
        assert_eq!(
            decode_text(&[0xDE, b'i', b'f', b'r', b'e'])
                .unwrap()
                .as_str(),
            "Şifre"
        );
    }
}
