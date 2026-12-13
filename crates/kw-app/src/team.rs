//! Shared vaults inside the session (ADR 0017).
//!
//! The team-sync identity, this device's key and the replica key live in the personal
//! vault as app data, so unlocking KeyWay unlocks shared vaults too and locking forgets
//! them. Shared items are presented with the same DTOs as personal ones, tagged with
//! their vault and whether this user may edit them.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use kw_crypto::keys::SecretKey;
use kw_protocol::GENERAL_UNIT;
use kw_protocol::log::InviteStatus;
use kw_sync::client::Server;
use kw_sync::shared::{finish_device_transfer, start_device_transfer};
use kw_sync::{Id, Identity, Role, Scope, SharedItem, SharedVault, SyncError};
use kw_vault::{Item, ItemKind, ItemMeta, Secrets, Vault};
use serde::{Deserialize, Serialize};

use crate::{AppError, ItemDto};

const IDENTITY: &str = "team.identity";
const DEVICE: &str = "team.device";
const REPLICA_KEY: &str = "team.replica-key";
/// Extension of shared vault replica files.
pub const REPLICA_EXTENSION: &str = "kwshared";

impl From<SyncError> for AppError {
    fn from(e: SyncError) -> Self {
        match e {
            SyncError::Offline => Self::SyncOffline,
            SyncError::Removed => Self::SyncRemoved,
            SyncError::NotMember | SyncError::NotAdmitted => Self::SyncAccessLost,
            SyncError::AccountSuspended => Self::AccountSuspended,
            SyncError::AccountExpired => Self::AccountExpired,
            SyncError::Forbidden => Self::SyncForbidden,
            SyncError::InviteUnusable => Self::InviteUnusable,
            SyncError::InvalidCode => Self::InvalidCode,
            SyncError::TransferUnusable => Self::DeviceCodeUnusable,
            SyncError::DeviceLimit => Self::DeviceLimit,
            SyncError::CreationToken => Self::CreationToken,
            SyncError::KeyMissing => Self::KeyMissing,
            SyncError::IncompatibleServer => Self::IncompatibleServer,
            SyncError::NotFound => Self::NotFound,
            SyncError::Server(code) if code == "revision_conflict" => Self::SyncConflict,
            SyncError::Storage => Self::Io,
            SyncError::Unauthorized
            | SyncError::Protocol(_)
            | SyncError::Fork
            | SyncError::Server(_) => Self::SyncFailed,
        }
    }
}

/// A shared vault as listed in the panel (tabs) and settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedVaultDto {
    /// Vault id.
    pub id: String,
    /// Display name.
    pub name: String,
    /// This user's role.
    pub role: Role,
    /// Server URL.
    pub server: String,
    /// Members.
    pub members: usize,
    /// Error code of the last sync, if it failed.
    pub error: Option<AppError>,
}

/// Scope as the UI edits it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeDto {
    /// `all`, `allExcept` or `only`.
    pub kind: String,
    /// Unit (top-level folder) ids.
    #[serde(default)]
    pub units: Vec<String>,
}

impl ScopeDto {
    fn from_scope(scope: &Scope) -> Self {
        let (kind, units) = match scope {
            Scope::All => ("all", Vec::new()),
            Scope::AllExcept { units } => ("allExcept", units.iter().map(Id::to_string).collect()),
            Scope::Only { units } => ("only", units.iter().map(Id::to_string).collect()),
        };
        Self {
            kind: kind.into(),
            units,
        }
    }

    fn to_scope(&self) -> Result<Scope, AppError> {
        let units = self
            .units
            .iter()
            .map(|u| parse(u))
            .collect::<Result<BTreeSet<_>, _>>()?;
        match self.kind.as_str() {
            "all" => Ok(Scope::All),
            "allExcept" if units.is_empty() => Ok(Scope::All),
            "allExcept" => Ok(Scope::AllExcept { units }),
            "only" => Ok(Scope::Only { units }),
            _ => Err(AppError::InvalidSettings),
        }
    }
}

/// A member in the sharing window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberDto {
    /// User id.
    pub id: String,
    /// Display name.
    pub name: Option<String>,
    /// Role.
    pub role: Role,
    /// Scope.
    pub scope: ScopeDto,
    /// This user.
    pub me: bool,
}

/// An invite in the sharing window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteDto {
    /// Invite id.
    pub id: String,
    /// Name entered by the admin.
    pub name: Option<String>,
    /// Role on joining.
    pub role: Role,
    /// Expiry (unix seconds).
    pub expires: i64,
    /// `pending`, `consumed` or `revoked`.
    pub status: InviteStatus,
}

/// A unit (top-level folder) of a shared vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnitDto {
    /// Unit id.
    pub id: String,
    /// Name.
    pub name: String,
}

/// Everything the sharing window shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedDetailDto {
    /// The vault.
    pub vault: SharedVaultDto,
    /// Members.
    pub members: Vec<MemberDto>,
    /// Invites (all states).
    pub invites: Vec<InviteDto>,
    /// Units.
    pub units: Vec<UnitDto>,
}

/// What resetting the personal vault does to a shared vault (its key lives there).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ResetAction {
    /// This user is the only member: the vault is deleted on the server.
    Delete,
    /// Others stay: this user leaves the vault.
    Leave,
    /// This user is the only admin of a vault with other members: hand over first.
    Blocked,
}

/// One shared vault in the reset dialog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResetPlanDto {
    /// Vault id.
    pub id: String,
    /// Display name.
    pub name: String,
    /// What reset does to it.
    pub action: ResetAction,
}

/// One line of the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportLineDto {
    /// Unix seconds.
    pub time: i64,
    /// Author.
    pub author: String,
    /// Item path, if still readable.
    pub item: Option<String>,
    /// `created`, `updated`, `deleted`.
    pub action: String,
    /// Matches the signed record held; otherwise as reported by the server.
    pub verified: bool,
}

struct Slot {
    vault: SharedVault,
    error: Option<AppError>,
}

/// The copy to keep of two copies of one vault: the one in which this user is a member,
/// then the one that has seen more of the vault's history.
fn copy_rank(vault: &SharedVault) -> (bool, u64) {
    (vault.my_role().is_some(), vault.state().seq)
}

/// A replica file that could not be opened (damaged, written by another version, wrong
/// key). It is listed with an error instead of being skipped silently, and can be
/// removed from this device (audit E-3).
struct Broken {
    path: PathBuf,
    id: String,
    server: String,
}

/// Shared vault state of an unlocked session.
pub(crate) struct Team {
    dir: PathBuf,
    identity: Option<Identity>,
    device: Option<Identity>,
    replica_key: Option<SecretKey>,
    slots: Vec<Slot>,
    broken: Vec<Broken>,
    servers: HashMap<String, Arc<Server>>,
    /// Notes for the diagnostics log (see [`Team::take_notes`]).
    notes: Vec<String>,
    /// The team keys exist in the personal vault but could not be read: never replace
    /// them (that would orphan every shared vault), refuse instead (audit E-3).
    unreadable: bool,
}

fn parse(text: &str) -> Result<Id, AppError> {
    kw_protocol::wire::parse_id(text).ok_or(AppError::NotFound)
}

impl Team {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            identity: None,
            device: None,
            replica_key: None,
            slots: Vec::new(),
            broken: Vec::new(),
            servers: HashMap::new(),
            notes: Vec::new(),
            unreadable: false,
        }
    }

    /// Load the identity from the unlocked personal vault and open every replica.
    pub(crate) fn load(&mut self, personal: &Vault) {
        self.clear();
        // Only a record that is really absent counts as "not set up yet"; a record that
        // exists but cannot be read or decoded blocks shared vaults instead of being
        // silently replaced by new keys.
        let mut unreadable = false;
        let mut read =
            |name: &str, decode: &dyn Fn(&[u8]) -> bool| -> Option<zeroize::Zeroizing<Vec<u8>>> {
                match personal.app_data(name) {
                    Ok(None) => None,
                    Ok(Some(b)) if decode(b.expose()) => {
                        Some(zeroize::Zeroizing::new(b.expose().to_vec()))
                    }
                    Ok(Some(_)) | Err(_) => {
                        unreadable = true;
                        None
                    }
                }
            };
        let identity_ok = |b: &[u8]| Identity::from_secret_bytes(b).is_ok();
        let key_ok = |b: &[u8]| SecretKey::from_slice(b).is_ok();
        let identity = read(IDENTITY, &identity_ok);
        let device = read(DEVICE, &identity_ok);
        let replica_key = read(REPLICA_KEY, &key_ok);
        self.unreadable = unreadable;
        self.identity = identity.and_then(|b| Identity::from_secret_bytes(&b).ok());
        self.device = device.and_then(|b| Identity::from_secret_bytes(&b).ok());
        self.replica_key = replica_key.and_then(|b| SecretKey::from_slice(&b).ok());
        if self.unreadable {
            return;
        }
        let (Some(identity), Some(key)) = (self.identity.clone(), self.replica_key.clone()) else {
            return;
        };
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some(REPLICA_EXTENSION) {
                continue;
            }
            match SharedVault::open(&path, key.clone(), identity.clone()) {
                Ok(vault) => self.hold(vault),
                Err(_) => self.broken.push(broken(&path, &key)),
            }
        }
        self.sort();
    }

    /// Keep `vault` as the only copy of its vault on this device. Someone removed and
    /// invited again may still hold the copy of their first membership (their device was
    /// off when they were removed): one vault never shows twice.
    fn hold(&mut self, vault: SharedVault) {
        let id = vault.id();
        let Some(i) = self.slots.iter().position(|s| s.vault.id() == id) else {
            self.slots.push(Slot { vault, error: None });
            return;
        };
        let old = self.slots.remove(i).vault;
        let (keep, drop) = if copy_rank(&vault) >= copy_rank(&old) {
            (vault, old)
        } else {
            (old, vault)
        };
        // Best effort: a copy that cannot be deleted now is dropped again on next unlock.
        let _ = drop.forget();
        self.slots.push(Slot {
            vault: keep,
            error: None,
        });
    }

    /// Forget everything (lock).
    pub(crate) fn clear(&mut self) {
        self.identity = None;
        self.device = None;
        self.replica_key = None;
        self.slots.clear();
        self.broken.clear();
        self.servers.clear();
        self.unreadable = false;
    }

    fn sort(&mut self) {
        self.slots
            .sort_by_cached_key(|s| s.vault.name().unwrap_or_default().to_lowercase());
    }

    /// Create the identity, device key and replica key on first use.
    pub(crate) fn ensure_identity(&mut self, personal: &mut Vault) -> Result<(), AppError> {
        if self.unreadable {
            return Err(AppError::Corrupt);
        }
        if self.identity.is_none() {
            let identity = Identity::generate().map_err(SyncError::from)?;
            personal.put_app_data(IDENTITY, identity.to_secret_bytes().as_ref())?;
            self.identity = Some(identity);
        }
        if self.device.is_none() {
            let device = Identity::generate().map_err(SyncError::from)?;
            personal.put_app_data(DEVICE, device.to_secret_bytes().as_ref())?;
            self.device = Some(device);
        }
        if self.replica_key.is_none() {
            let key = SecretKey::generate()?;
            personal.put_app_data(REPLICA_KEY, key.expose())?;
            self.replica_key = Some(key);
        }
        Ok(())
    }

    /// Replace the identity (a new device received it with "Add a device"). The device
    /// key can stay: the key a server sees is derived per identity (`Server::new`).
    fn adopt_identity(&mut self, personal: &mut Vault, identity: Identity) -> Result<(), AppError> {
        personal.put_app_data(IDENTITY, identity.to_secret_bytes().as_ref())?;
        self.identity = Some(identity);
        self.servers.clear();
        self.ensure_identity(personal)
    }

    fn identity(&self) -> Result<&Identity, AppError> {
        self.identity.as_ref().ok_or(AppError::Locked)
    }

    fn key(&self) -> Result<SecretKey, AppError> {
        self.replica_key.clone().ok_or(AppError::Locked)
    }

    fn server(&mut self, url: &str) -> Result<Arc<Server>, AppError> {
        if let Some(s) = self.servers.get(url) {
            return Ok(Arc::clone(s));
        }
        let identity = self.identity()?.clone();
        let device = self.device.clone().ok_or(AppError::Locked)?;
        let server = Arc::new(Server::new(url, identity, device)?);
        self.servers.insert(url.to_owned(), Arc::clone(&server));
        Ok(server)
    }

    fn index(&self, vault: &str) -> Result<usize, AppError> {
        let id = parse(vault)?;
        self.slots
            .iter()
            .position(|s| s.vault.id() == id)
            .ok_or(AppError::NotFound)
    }

    /// Run an operation on one shared vault with its server. A verified removal (signed
    /// in the log) deletes the local copy; a server that only says "no access" marks the
    /// vault and keeps the copy (security audit B-5).
    fn with<T>(
        &mut self,
        vault: &str,
        f: impl FnOnce(&mut SharedVault, &Server) -> Result<T, SyncError>,
    ) -> Result<T, AppError> {
        let i = self.index(vault)?;
        let url = self.slots[i].vault.server_url().to_owned();
        let server = self.server(&url)?;
        match f(&mut self.slots[i].vault, &server) {
            Err(SyncError::Removed) => {
                let slot = self.slots.remove(i);
                let _ = slot.vault.forget();
                Err(AppError::SyncRemoved)
            }
            Err(e) => {
                let e = AppError::from(e);
                if e == AppError::SyncAccessLost {
                    self.slots[i].error = Some(e);
                }
                Err(e)
            }
            Ok(v) => Ok(v),
        }
    }

    fn new_path(&self) -> Result<PathBuf, AppError> {
        std::fs::create_dir_all(&self.dir).map_err(|_| AppError::Io)?;
        Ok(self
            .dir
            .join(format!("{}.{REPLICA_EXTENSION}", Id::generate()?)))
    }

    // ------------------------------------------------------------------ lifecycle

    pub(crate) fn vaults(&self) -> Vec<SharedVaultDto> {
        let mut out: Vec<SharedVaultDto> = self.slots.iter().map(dto).collect();
        out.extend(self.broken.iter().map(|b| SharedVaultDto {
            id: b.id.clone(),
            name: String::new(),
            role: Role::Viewer,
            server: b.server.clone(),
            members: 0,
            error: Some(AppError::Corrupt),
        }));
        out
    }

    pub(crate) fn create(
        &mut self,
        name: &str,
        url: &str,
        token: Option<&str>,
        my_name: &str,
    ) -> Result<String, AppError> {
        if name.trim().is_empty() || my_name.trim().is_empty() {
            return Err(AppError::NameRequired);
        }
        let server = self.server(url.trim().trim_end_matches('/'))?;
        let mut vault = SharedVault::create(
            &self.new_path()?,
            self.key()?,
            &server,
            self.identity()?.clone(),
            name,
            token,
        )?;
        // The vault exists on the server now: keep it even if the name cannot be set
        // (it can be set again later).
        let _ = vault.set_my_name(&server, my_name);
        let id = vault.id().to_string();
        self.slots.push(Slot { vault, error: None });
        self.sort();
        Ok(id)
    }

    pub(crate) fn join(&mut self, code: &str) -> Result<String, AppError> {
        let device = self.device.clone().ok_or(AppError::Locked)?;
        let (vault, server) = SharedVault::join(
            &self.new_path()?,
            self.key()?,
            self.identity()?.clone(),
            device,
            code.trim(),
        )?;
        self.servers
            .insert(server.base().to_owned(), Arc::new(server));
        let id = vault.id().to_string();
        self.hold(vault);
        self.sort();
        Ok(id)
    }

    /// Changes in how syncs end, for the diagnostics log.
    pub(crate) fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    fn note(&mut self, vault: &Id, text: &str) {
        // Server answers may be part of `text`: one short line, whatever they contain.
        let text: String = text.chars().filter(|c| !c.is_control()).take(120).collect();
        let id: String = vault.to_string().chars().take(8).collect();
        if self.notes.len() < 100 {
            self.notes.push(format!("{id} {text}"));
        }
    }

    /// Sync every shared vault. Returns the names of vaults this user was removed from.
    pub(crate) fn sync_all(&mut self) -> Vec<String> {
        let mut removed = Vec::new();
        let mut i = 0;
        while i < self.slots.len() {
            let url = self.slots[i].vault.server_url().to_owned();
            let id = self.slots[i].vault.id();
            let mut reason = String::new();
            let result = self.server(&url).and_then(|s| {
                self.slots[i].vault.sync(&s).map_err(|e| {
                    reason = e.to_string();
                    AppError::from(e)
                })
            });
            let before = self.slots[i].error;
            match result {
                Err(AppError::SyncRemoved) => {
                    let slot = self.slots.remove(i);
                    removed.push(slot.vault.name().unwrap_or_default());
                    let gone = slot.vault.forget().is_ok();
                    self.note(
                        &id,
                        if gone {
                            "removed, local copy deleted"
                        } else {
                            "removed, local copy could not be deleted"
                        },
                    );
                    continue;
                }
                Err(e) => {
                    self.slots[i].error = Some(e);
                    if before != Some(e) {
                        self.note(&id, &format!("sync failed: {reason}"));
                    }
                }
                Ok(_) => {
                    self.slots[i].error = None;
                    if before.is_some() {
                        self.note(&id, "sync works again");
                    }
                }
            }
            i += 1;
        }
        self.sort();
        removed
    }

    /// Show a code that moves this person (the identity, with every shared vault it
    /// belongs to on any server) to another computer. The code is parked on the server
    /// of one of the vaults; the other servers travel inside it.
    pub(crate) fn start_device_transfer(&mut self) -> Result<String, AppError> {
        let urls: Vec<String> = self
            .slots
            .iter()
            .map(|s| s.vault.server_url().to_owned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut last = AppError::NotFound;
        // The first server that takes the code; one that is down does not block it.
        for url in &urls {
            let result = self
                .server(url)
                .and_then(|server| Ok(start_device_transfer(&server, self.identity()?, &urls)?));
            match result {
                Ok(code) => return Ok(code),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Whether a device code could be adopted here, checked before the one-time code is
    /// spent: a computer connected to shared vaults as another person keeps that
    /// identity (adopting the code would cut it off from those vaults).
    fn check_device_code(&self, code: &str) -> Result<(), AppError> {
        let user = kw_sync::shared::device_code_user(code)?;
        let other = self.identity.as_ref().is_some_and(|i| i.user_id() != user);
        if other && (!self.slots.is_empty() || !self.broken.is_empty()) {
            return Err(AppError::OtherIdentity);
        }
        Ok(())
    }

    /// Adopt the identity behind a device code and restore its vaults from every server
    /// it names. Returns the names of the vaults that came.
    pub(crate) fn finish_device_transfer(
        &mut self,
        personal: &mut Vault,
        code: &str,
    ) -> Result<Vec<String>, AppError> {
        let code = code.trim();
        self.check_device_code(code)?;
        let transfer = finish_device_transfer(code)?;
        let identity = transfer.identity;
        self.adopt_identity(personal, identity.clone())?;
        let mut held: BTreeSet<Id> = self.slots.iter().map(|s| s.vault.id()).collect();
        let mut restored = Vec::new();
        let mut failed = None;
        for url in std::iter::once(transfer.server).chain(transfer.servers) {
            let listed = self
                .server(&url)
                .and_then(|server| Ok((server.my_vaults()?, server)));
            let (vaults, server) = match listed {
                Ok(v) => v,
                Err(e) => {
                    failed.get_or_insert(e);
                    continue;
                }
            };
            for vault in vaults {
                if !held.insert(vault) {
                    continue;
                }
                // One vault that cannot be restored (deleted or left meanwhile, refused)
                // does not stop the others (R1-6); its half-made copy is removed.
                let path = self.new_path()?;
                match SharedVault::restore(&path, self.key()?, &server, identity.clone(), vault) {
                    Ok(shared) => {
                        restored.push(shared.name().unwrap_or_default());
                        self.slots.push(Slot {
                            vault: shared,
                            error: None,
                        });
                    }
                    Err(e) => {
                        let _ = std::fs::remove_file(&path);
                        if !matches!(e, SyncError::Removed | SyncError::NotMember) {
                            failed.get_or_insert(AppError::from(e));
                        }
                    }
                }
            }
        }
        self.sort();
        // Nothing restored and something failed: report why. Otherwise the vaults that
        // did not come are retried by the next "Add a device" or show on next start.
        if restored.is_empty()
            && let Some(e) = failed
        {
            return Err(e);
        }
        Ok(restored)
    }

    // ------------------------------------------------------------------ items

    /// Items of every shared vault as DTOs.
    pub(crate) fn items(&self) -> Vec<ItemDto> {
        let mut out = Vec::new();
        for slot in &self.slots {
            out.extend(items_of(&slot.vault));
        }
        out
    }

    /// Which shared vault holds `id`. Item ids are chosen by writers, so a member of two
    /// vaults could plant an item with the id of another vault's item; an id held by
    /// more than one vault is refused rather than guessed (security audit B-8).
    /// Every item id held in any shared vault.
    pub(crate) fn all_ids(&self) -> std::collections::HashSet<Id> {
        self.slots
            .iter()
            .filter_map(|s| s.vault.items().ok())
            .flatten()
            .map(|i| i.id)
            .collect()
    }

    pub(crate) fn owner(&self, id: &Id) -> Result<Option<String>, AppError> {
        let mut holders = self.slots.iter().filter(|s| {
            s.vault
                .items()
                .is_ok_and(|items| items.iter().any(|i| i.id == *id))
        });
        let first = holders.next().map(|s| s.vault.id().to_string());
        if holders.next().is_some() {
            return Err(AppError::ItemAmbiguous);
        }
        Ok(first)
    }

    pub(crate) fn item(&self, vault: &str, id: &Id) -> Result<SharedItem, AppError> {
        let i = self.index(vault)?;
        self.slots[i]
            .vault
            .items()?
            .into_iter()
            .find(|x| x.id == *id)
            .ok_or(AppError::NotFound)
    }

    pub(crate) fn secrets(&self, vault: &str, id: &Id) -> Result<Secrets, AppError> {
        let i = self.index(vault)?;
        Ok(self.slots[i].vault.secrets(id)?)
    }

    /// Create or update an entry in a shared vault. `parent` is a unit or sub-folder.
    pub(crate) fn save_entry(
        &mut self,
        vault: &str,
        id: Option<Id>,
        parent: Option<Id>,
        meta: ItemMeta,
        secrets: Secrets,
    ) -> Result<String, AppError> {
        let (unit, parent) = self.placement(vault, parent)?;
        let mut meta = meta;
        meta.parent = parent;
        self.with(vault, |v, s| v.put(s, id, unit, &meta, &secrets))
            .map(|i| i.to_string())
    }

    /// Unit and stored parent for an item placed under `parent` (`None` = top level).
    fn placement(&self, vault: &str, parent: Option<Id>) -> Result<(Id, Option<Id>), AppError> {
        let Some(parent) = parent else {
            return Ok((GENERAL_UNIT, None));
        };
        let item = self.item(vault, &parent)?;
        if item.meta.kind != ItemKind::Folder {
            return Err(AppError::InvalidParent);
        }
        // Directly in a unit folder: stored without a parent (the unit is the folder).
        Ok(if item.id == item.unit {
            (item.unit, None)
        } else {
            (item.unit, Some(item.id))
        })
    }

    pub(crate) fn save_folder(
        &mut self,
        vault: &str,
        id: Option<Id>,
        parent: Option<Id>,
        name: &str,
    ) -> Result<String, AppError> {
        if name.trim().is_empty() {
            return Err(AppError::NameRequired);
        }
        match (id, parent) {
            // A top-level folder is a unit.
            (None, None) => self
                .with(vault, |v, s| v.add_unit(s, name))
                .map(|u| u.to_string()),
            (Some(id), _) if self.item(vault, &id)?.unit == id => {
                self.with(vault, |v, s| v.rename_unit(s, &id, name))?;
                Ok(id.to_string())
            }
            (id, parent) => {
                let (unit, parent) = self.placement(vault, parent)?;
                let meta = ItemMeta::folder(name.trim(), parent);
                self.with(vault, |v, s| v.put(s, id, unit, &meta, &Secrets::new()))
                    .map(|i| i.to_string())
            }
        }
    }

    /// Delete an item; folders must be empty.
    /// Delete a folder with everything under it (a unit is retired as a whole). Returns
    /// how many entries were deleted.
    pub(crate) fn delete_tree(&mut self, vault: &str, id: &Id) -> Result<usize, AppError> {
        let item = self.item(vault, id)?;
        if item.meta.kind != ItemKind::Folder {
            self.delete(vault, id)?;
            return Ok(0);
        }
        let i = self.index(vault)?;
        let all = self.slots[i].vault.items()?;
        let by_id = id_map(&all);
        let links: Vec<(Id, Option<Id>, bool)> = all
            .iter()
            .map(|x| (x.id, parent_of(x, &by_id), x.meta.kind == ItemKind::Entry))
            .collect();
        let under = crate::descendants(&links, id);
        let entries = under.iter().filter(|(_, entry)| *entry).count();
        if item.unit == *id {
            self.with(vault, |v, s| v.remove_unit(s, id))?;
        } else {
            for (child, _) in under.iter().rev() {
                self.with(vault, |v, s| v.delete(s, child))?;
            }
            self.with(vault, |v, s| v.delete(s, id))?;
        }
        Ok(entries)
    }

    pub(crate) fn delete(&mut self, vault: &str, id: &Id) -> Result<(), AppError> {
        let item = self.item(vault, id)?;
        let i = self.index(vault)?;
        let all = self.slots[i].vault.items()?;
        if item.meta.kind == ItemKind::Folder {
            let by_id = id_map(&all);
            let has_children = all
                .iter()
                .any(|x| x.id != *id && parent_of(x, &by_id) == Some(*id));
            if has_children {
                return Err(AppError::FolderNotEmpty);
            }
        }
        if item.unit == *id {
            self.with(vault, |v, s| v.remove_unit(s, id))
        } else {
            self.with(vault, |v, s| v.delete(s, id))
        }
    }

    // ------------------------------------------------------------------ members

    pub(crate) fn detail(&self, vault: &str) -> Result<SharedDetailDto, AppError> {
        let i = self.index(vault)?;
        let v = &self.slots[i].vault;
        let units = v
            .items()?
            .into_iter()
            .filter(|x| x.id == x.unit && x.unit != GENERAL_UNIT)
            .map(|x| UnitDto {
                id: x.id.to_string(),
                name: x.meta.name,
            })
            .collect();
        Ok(SharedDetailDto {
            vault: dto(&self.slots[i]),
            members: v
                .members()
                .into_iter()
                .map(|m| MemberDto {
                    id: m.user.to_string(),
                    name: m.name,
                    role: m.role,
                    scope: ScopeDto::from_scope(&m.scope),
                    me: m.me,
                })
                .collect(),
            invites: v
                .invites()
                .into_iter()
                .map(|x| InviteDto {
                    id: x.id.to_string(),
                    name: x.name,
                    role: x.role,
                    expires: x.expires,
                    status: x.status,
                })
                .collect(),
            units,
        })
    }

    pub(crate) fn invite(
        &mut self,
        vault: &str,
        name: &str,
        role: Role,
        scope: &ScopeDto,
        days: i64,
    ) -> Result<String, AppError> {
        if name.trim().is_empty() {
            return Err(AppError::NameRequired);
        }
        let scope = scope.to_scope()?;
        self.with(vault, |v, s| v.invite(s, name, role, scope, days))
    }

    pub(crate) fn revoke_invite(&mut self, vault: &str, invite: &str) -> Result<(), AppError> {
        let invite = parse(invite)?;
        self.with(vault, |v, s| v.revoke_invite(s, &invite))
    }

    pub(crate) fn set_role(&mut self, vault: &str, user: &str, role: Role) -> Result<(), AppError> {
        let user = parse(user)?;
        self.with(vault, |v, s| v.set_role(s, &user, role))
    }

    pub(crate) fn set_scope(
        &mut self,
        vault: &str,
        user: &str,
        scope: &ScopeDto,
    ) -> Result<(), AppError> {
        let user = parse(user)?;
        let scope = scope.to_scope()?;
        self.with(vault, |v, s| v.set_scope(s, &user, scope))
    }

    /// Remove a member; returns the names of entries whose secrets should be changed.
    pub(crate) fn remove_member(
        &mut self,
        vault: &str,
        user: &str,
    ) -> Result<Vec<String>, AppError> {
        let user = parse(user)?;
        let exposed = self.with(vault, |v, s| v.remove_member(s, &user))?;
        let i = self.index(vault)?;
        let all = self.slots[i].vault.items()?;
        Ok(all
            .into_iter()
            .filter(|x| exposed.contains(&x.id))
            .map(|x| x.meta.name)
            .collect())
    }

    pub(crate) fn rename(&mut self, vault: &str, name: &str) -> Result<(), AppError> {
        if name.trim().is_empty() {
            return Err(AppError::NameRequired);
        }
        self.with(vault, |v, s| v.rename(s, name))?;
        self.sort();
        Ok(())
    }

    pub(crate) fn report(&mut self, vault: &str) -> Result<Vec<ReportLineDto>, AppError> {
        let lines = self.with(vault, |v, s| v.report(s))?;
        Ok(lines
            .into_iter()
            .map(|l| ReportLineDto {
                time: l.time,
                author: l.author,
                item: l.item,
                action: l.action,
                verified: l.verified,
            })
            .collect())
    }

    /// Leave (`delete = false`) or delete for everyone (`delete = true`, admins).
    /// Leave (or, for admins, delete) a shared vault. The vault stays in the session until
    /// the server accepted the request, so an offline attempt does not make it disappear
    /// (audit D-10). A vault the server no longer has for this user (removed, deleted,
    /// access lost, another protocol version) is removed from this device anyway; `force`
    /// also removes it when the server cannot be reached (the membership stays on the
    /// server).
    pub(crate) fn leave(&mut self, vault: &str, delete: bool, force: bool) -> Result<(), AppError> {
        if let Some(b) = self.broken.iter().position(|b| b.id == vault) {
            // A copy this version cannot open: nothing can be sent to the server, so it
            // is only removed from this device, and only when asked to (force).
            if !force {
                return Err(AppError::Corrupt);
            }
            let gone = self.broken.remove(b);
            return std::fs::remove_file(&gone.path).map_err(|_| AppError::Io);
        }
        let i = self.index(vault)?;
        let url = self.slots[i].vault.server_url().to_owned();
        let result = self.server(&url).and_then(|server| {
            let vault = &mut self.slots[i].vault;
            if delete {
                vault.delete_vault(&server)
            } else {
                vault.leave(&server)
            }
            .map_err(AppError::from)
        });
        match result {
            Ok(())
            | Err(
                AppError::SyncRemoved
                | AppError::SyncAccessLost
                | AppError::NotFound
                | AppError::IncompatibleServer,
            ) => {}
            Err(_) if force => {}
            Err(e) => return Err(e),
        }
        Ok(self.slots.remove(i).vault.forget()?)
    }

    /// What resetting the personal vault would do to each shared vault.
    pub(crate) fn reset_plan(&self) -> Vec<ResetPlanDto> {
        let Some(me) = self.identity.as_ref().map(Identity::user_id) else {
            return Vec::new();
        };
        self.slots
            .iter()
            .map(|slot| {
                let state = slot.vault.state();
                let admins = state
                    .members
                    .values()
                    .filter(|m| m.role == Role::Admin)
                    .count();
                let action = if state.members.len() <= 1 {
                    ResetAction::Delete
                } else if state.role(&me) == Some(Role::Admin) && admins == 1 {
                    ResetAction::Blocked
                } else {
                    ResetAction::Leave
                };
                ResetPlanDto {
                    id: slot.vault.id().to_string(),
                    name: slot.vault.name().unwrap_or_default(),
                    action,
                }
            })
            .collect()
    }

    /// Before the personal vault (and with it this user's identity) is deleted: delete the
    /// shared vaults only this user is in, leave the others. Refused while this user is
    /// the only admin of a vault others use. `force` goes on when a server cannot be
    /// reached; those vaults then stay on their server.
    pub(crate) fn release_all(&mut self, force: bool) -> Result<(), AppError> {
        let plan = self.reset_plan();
        if plan.iter().any(|p| p.action == ResetAction::Blocked) {
            return Err(AppError::ResetBlocked);
        }
        if !force {
            let urls: BTreeSet<String> = self
                .slots
                .iter()
                .map(|s| s.vault.server_url().to_owned())
                .collect();
            for url in urls {
                self.server(&url)?.health()?;
            }
        }
        for p in plan {
            match self.leave(&p.id, p.action == ResetAction::Delete, force) {
                // Already gone on the server.
                Ok(())
                | Err(AppError::SyncRemoved | AppError::SyncAccessLost | AppError::NotFound) => {}
                Err(_) if force => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Copy a personal folder (with sub-folders and secrets) into a shared vault as a new
    /// unit. Returns how many entries were copied.
    pub(crate) fn copy_folder(
        &mut self,
        vault: &str,
        personal: &Vault,
        folder: &Id,
    ) -> Result<usize, AppError> {
        let all = personal.list()?;
        let root = all
            .iter()
            .find(|i| i.id == *folder && i.meta.kind == ItemKind::Folder)
            .ok_or(AppError::NotFound)?;
        let unit = parse(&self.save_folder(vault, None, None, &root.meta.name)?)?;
        let mut map: HashMap<Id, Option<Id>> = HashMap::from([(*folder, None)]);
        let mut copied = 0;
        // Parents first: walk the tree breadth-first.
        let mut queue = vec![*folder];
        while let Some(parent) = queue.pop() {
            for item in all.iter().filter(|i| i.meta.parent == Some(parent)) {
                let target_parent = map.get(&parent).copied().flatten();
                let mut meta = item.meta.clone();
                meta.parent = target_parent;
                if item.meta.kind == ItemKind::Folder {
                    let id =
                        self.with(vault, |v, s| v.put(s, None, unit, &meta, &Secrets::new()))?;
                    map.insert(item.id, Some(id));
                    queue.push(item.id);
                } else {
                    let secrets = personal.reveal_secrets(&item.id)?;
                    self.with(vault, |v, s| v.put(s, None, unit, &meta, &secrets))?;
                    copied += 1;
                }
            }
        }
        Ok(copied)
    }

    /// The whole shared vault, or one folder of it, with its secrets, for an export.
    /// Admins only: shared items are otherwise never copied out of the vault.
    pub(crate) fn export_items(
        &self,
        vault: &str,
        root: Option<Id>,
    ) -> Result<Vec<crate::transfer::TransferItem>, AppError> {
        let i = self.index(vault)?;
        let v = &self.slots[i].vault;
        if v.my_role() != Some(Role::Admin) {
            return Err(AppError::SyncForbidden);
        }
        let all = v.items()?;
        if let Some(root) = root
            && !all
                .iter()
                .any(|i| i.id == root && i.meta.kind == ItemKind::Folder)
        {
            return Err(AppError::NotFound);
        }
        let by_id = id_map(&all);
        let items: Vec<Item> = all
            .iter()
            .map(|i| {
                let mut meta = i.meta.clone();
                meta.parent = parent_of(i, &by_id);
                Item {
                    id: i.id,
                    revision: i.revision,
                    updated_at: 0,
                    meta,
                }
            })
            .collect();
        let picked = crate::transfer::subtree(&items, root);
        let mut out = crate::transfer::to_transfer(&picked, |item| {
            if item.meta.kind == ItemKind::Entry {
                Ok(v.secrets(&item.id)?)
            } else {
                Ok(Secrets::new())
            }
        })?;
        // An exported folder becomes the top level of the export.
        if root.is_some()
            && let Some(first) = out.first_mut()
        {
            first.parent = None;
        }
        Ok(out)
    }
}

/// Parent of a shared item as the panel shows it: top-level items of a unit sit under
/// the unit's folder. The stored parent (inside the encrypted payload) counts only if
/// it is a folder of the same unit: an item in General cannot place itself inside a
/// unit the author has no access to (security audit B-2).
fn parent_of(i: &SharedItem, by_id: &HashMap<Id, &SharedItem>) -> Option<Id> {
    let unit_folder = (i.unit != GENERAL_UNIT && i.id != i.unit).then_some(i.unit);
    match i.meta.parent {
        Some(p)
            if by_id
                .get(&p)
                .is_some_and(|x| x.unit == i.unit && x.id != i.id) =>
        {
            Some(p)
        }
        _ => unit_folder,
    }
}

/// What can still be read of a replica that does not open: its vault id and server if
/// the file itself is readable, otherwise the file name.
fn broken(path: &Path, key: &SecretKey) -> Broken {
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (id, server) = match kw_sync::replica::Replica::open(path, key.clone()) {
        Ok(r) => (
            r.vault().to_string(),
            r.meta("server").ok().flatten().unwrap_or_default(),
        ),
        Err(_) => (stem, String::new()),
    };
    Broken {
        path: path.to_owned(),
        id,
        server,
    }
}

fn id_map(items: &[SharedItem]) -> HashMap<Id, &SharedItem> {
    items.iter().map(|i| (i.id, i)).collect()
}

fn dto(slot: &Slot) -> SharedVaultDto {
    let v = &slot.vault;
    SharedVaultDto {
        id: v.id().to_string(),
        name: v.name().unwrap_or_default(),
        role: v.my_role().unwrap_or(Role::Viewer),
        server: v.server_url().to_owned(),
        members: v.state().members.len(),
        error: slot.error,
    }
}

/// A shared vault's items as DTOs: unit folders at the top level, entries of a unit under
/// it, paths and edit rights filled in.
fn items_of(vault: &SharedVault) -> Vec<ItemDto> {
    let Ok(items) = vault.items() else {
        return Vec::new();
    };
    let role = vault.my_role().unwrap_or(Role::Viewer);
    let by_id = id_map(&items);
    let vault_id = vault.id().to_string();
    items
        .iter()
        .map(|i| {
            let mut path = Vec::new();
            let mut cursor = parent_of(i, &by_id);
            while let Some(p) = cursor {
                let Some(parent) = by_id.get(&p) else { break };
                path.push(parent.meta.name.clone());
                cursor = parent_of(parent, &by_id);
                if path.len() > 32 {
                    break;
                }
            }
            path.reverse();
            let mut meta = i.meta.clone();
            meta.parent = parent_of(i, &by_id);
            let item = Item {
                id: i.id,
                revision: i.revision,
                updated_at: 0,
                meta,
            };
            let mut dto = ItemDto::from_item(&item, path);
            dto.vault = Some(vault_id.clone());
            let needed = if i.id == i.unit {
                Role::Organiser
            } else {
                Role::Editor
            };
            dto.can_edit = role >= needed;
            dto
        })
        .collect()
}

/// Shared replica directory next to the personal vault.
pub fn shared_dir(vault_path: &Path) -> PathBuf {
    vault_path
        .parent()
        .map_or_else(|| PathBuf::from("shared"), |p| p.join("shared"))
}

/// Delete every shared vault replica next to the personal vault (after a reset).
pub(crate) fn delete_replicas(dir: &Path) -> Result<(), AppError> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.contains(&format!(".{REPLICA_EXTENSION}")) {
            std::fs::remove_file(entry.path()).map_err(|_| AppError::Io)?;
        }
    }
    Ok(())
}
