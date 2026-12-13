//! Application session shared by the desktop app and future front-ends.
//!
//! The session owns the (optional) unlocked vault, the secure clipboard and the auto-lock
//! timer. UI layers call these methods and get serializable DTOs back. **Secrets never
//! leave this crate except into the clipboard** (threat model T8): the UI asks to *copy*
//! a secret, it never receives it.
#![warn(missing_docs)]

mod dto;
mod error;
pub mod generator;
mod hotkey;
pub mod password;
pub mod placement;
mod settings;
mod team;
pub mod transfer;
mod watchdog;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

pub use dto::{
    EntryInput, FolderInput, ImportSummary, ItemDto, MAX_WINDOW_RULE_CHARS, MAX_WINDOW_RULES,
    Status, WindowContext,
};
pub use error::AppError;
pub use hotkey::{DEFAULT_HOTKEY, Hotkey};
pub use kw_platform::autotype::Key as TypeKey;
use kw_platform::clipboard::{ClipboardBackend, SecureClipboard};
pub use kw_platform::hello::{Authenticator, HelloError};
pub use kw_sync::Role as SharedRole;
pub use kw_vault::AutoTypeMode;
use kw_vault::{ItemId, ItemMeta, KdfParams, RecoveryKey, Secrets, Vault, VaultError};
pub use password::{MIN_PASSWORD_CHARS, MIN_SHARE_PASSWORD_CHARS};
pub use settings::{
    AUTO_LOCK_MINUTES, CLIPBOARD_SECONDS, LANGUAGES, PanelPosition, PanelSize, SETTINGS_FILE,
    Settings,
};
pub use team::{
    InviteDto, MemberDto, REPLICA_EXTENSION, ReportLineDto, ResetAction, ResetPlanDto, ScopeDto,
    SharedDetailDto, SharedVaultDto, UnitDto, shared_dir,
};
pub use watchdog::{LockReason, SLEEP_GAP, Watchdog};
use zeroize::Zeroizing;

/// Default idle time before the vault locks itself.
pub const DEFAULT_AUTO_LOCK: Duration = Duration::from_secs(5 * 60);
/// Default vault file name inside the data directory.
pub const DEFAULT_VAULT_FILE: &str = "default.kwvault";

/// Session configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Vault file.
    pub vault_path: PathBuf,
    /// Idle time before auto-lock.
    pub auto_lock_after: Duration,
    /// Clipboard clear timeout.
    pub clipboard_clear_after: Duration,
    /// KDF parameters for new vaults and password changes.
    pub kdf: KdfParams,
}

impl Config {
    /// Production defaults for a vault path.
    pub fn new(vault_path: PathBuf) -> Self {
        Self {
            vault_path,
            auto_lock_after: DEFAULT_AUTO_LOCK,
            clipboard_clear_after: kw_platform::clipboard::DEFAULT_CLEAR_AFTER,
            kdf: KdfParams::DEFAULT,
        }
    }

    /// The default vault location (`%APPDATA%\Keyway\default.kwvault`).
    pub fn default_location() -> Self {
        Self::new(kw_platform::data_dir().join(DEFAULT_VAULT_FILE))
    }
}

/// The application session. Thread-safe; share it behind an `Arc` or framework state.
pub struct Session<C: ClipboardBackend> {
    config: Config,
    auto_lock_ms: AtomicU64,
    vault: Mutex<Option<Vault>>,
    clipboard: SecureClipboard<C>,
    last_activity: Mutex<Instant>,
    team: Mutex<team::Team>,
    /// Mirrors `vault.is_some()`; readable without waiting for the vault mutex, which
    /// a long operation (a shared-vault server call) may hold.
    unlocked: AtomicBool,
    /// A lock was requested while the vault mutex was busy: the session already reports
    /// itself locked, refuses every vault operation, and the current holder drops the
    /// vault as soon as it is done (audit E-4).
    lock_requested: AtomicBool,
    /// The value the generator showed last: only this can be copied from it, and it is
    /// forgotten on lock.
    generated: Mutex<Option<zeroize::Zeroizing<String>>>,
}

impl<C: ClipboardBackend> Session<C> {
    /// Create a locked session.
    pub fn new(config: Config, clipboard: C) -> Self {
        let clipboard = SecureClipboard::new(clipboard, config.clipboard_clear_after);
        Self {
            auto_lock_ms: AtomicU64::new(millis(config.auto_lock_after)),
            vault: Mutex::new(None),
            clipboard,
            last_activity: Mutex::new(Instant::now()),
            team: Mutex::new(team::Team::new(shared_dir(&config.vault_path))),
            config,
            unlocked: AtomicBool::new(false),
            lock_requested: AtomicBool::new(false),
            generated: Mutex::new(None),
        }
    }

    /// Whether the vault is unlocked and no lock is pending.
    fn is_unlocked(&self) -> bool {
        self.unlocked.load(Ordering::SeqCst) && !self.lock_requested.load(Ordering::SeqCst)
    }

    /// The clipboard backend (tests).
    pub fn clipboard(&self) -> &C {
        self.clipboard.backend()
    }

    /// Vault file path.
    pub fn vault_path(&self) -> &Path {
        &self.config.vault_path
    }

    /// Whether a vault exists and whether it is unlocked.
    pub fn status(&self) -> Status {
        Status {
            vault_exists: self.config.vault_path.is_file(),
            unlocked: self.is_unlocked(),
            clipboard_clear_seconds: self.clipboard.clear_after().as_secs(),
            auto_lock_seconds: self.auto_lock().as_secs(),
            hello_enabled: Vault::hello_slot(&self.config.vault_path)
                .ok()
                .flatten()
                .is_some(),
        }
    }

    /// Create the vault and unlock it. Returns the recovery key text, to be shown once.
    pub fn create_vault(&self, password: &str) -> Result<Zeroizing<String>, AppError> {
        password::check_master(password)?;
        if self.config.vault_path.exists() {
            return Err(AppError::VaultExists);
        }
        if let Some(dir) = self.config.vault_path.parent() {
            std::fs::create_dir_all(dir).map_err(|_| AppError::Io)?;
        }
        let (vault, recovery) = Vault::create(&self.config.vault_path, password, self.config.kdf)?;
        self.set_vault(Some(vault))?;
        Ok(recovery_text_of(&recovery))
    }

    /// Unlock with the master password.
    pub fn unlock(&self, password: &str) -> Result<(), AppError> {
        let vault = Vault::open_with_password(&self.config.vault_path, password)?;
        self.set_vault(Some(vault))
    }

    /// Turn on Windows Hello for this vault (ADR 0015). Signs the challenge twice and
    /// refuses if the signatures differ, so a non-deterministic signer can never lock
    /// the user out.
    pub fn enable_hello(&self, auth: &dyn Authenticator) -> Result<(), AppError> {
        if !auth.is_available() {
            return Err(AppError::HelloUnavailable);
        }
        self.with_vault(|v| {
            let salt_key = kw_crypto::keys::SecretKey::generate()?;
            let salt = *salt_key.expose();
            let challenge = kw_crypto::kdf::hello_challenge(v.id().as_bytes(), &salt);
            let name = hello_credential_name(&v.id());
            let first = auth.enroll(&name, &challenge).map_err(hello_error)?;
            let second = auth.sign(&name, &challenge).map_err(hello_error)?;
            if first != second {
                auth.remove(&name);
                return Err(AppError::HelloFailed);
            }
            v.set_hello_slot(salt, &kw_crypto::kdf::hello_kek(&first))?;
            Ok(())
        })
    }

    /// Unlock with Windows Hello.
    pub fn unlock_with_hello(&self, auth: &dyn Authenticator) -> Result<(), AppError> {
        let (vault_id, salt) =
            Vault::hello_slot(&self.config.vault_path)?.ok_or(AppError::HelloNotEnabled)?;
        let challenge = kw_crypto::kdf::hello_challenge(vault_id.as_bytes(), &salt);
        let signature = auth
            .sign(&hello_credential_name(&vault_id), &challenge)
            .map_err(hello_error)?;
        let vault = Vault::open_with_hello(
            &self.config.vault_path,
            &kw_crypto::kdf::hello_kek(&signature),
        )
        .map_err(|e| match e {
            VaultError::WrongPassword => AppError::HelloFailed,
            other => other.into(),
        })?;
        self.set_vault(Some(vault))
    }

    /// Turn off Windows Hello for this vault and delete its credential.
    pub fn disable_hello(&self, auth: &dyn Authenticator) -> Result<(), AppError> {
        self.with_vault(|v| {
            v.remove_hello_slot()?;
            auth.remove(&hello_credential_name(&v.id()));
            Ok(())
        })
    }

    /// Unlock with the recovery key and set a new master password. Returns a **new**
    /// recovery key. The vault is re-keyed in one transaction, so the used recovery key
    /// and the forgotten password stop working, also with old copies of the file
    /// (audit A-2). Windows Hello must be enabled again.
    pub fn recover(
        &self,
        recovery_text: &str,
        new_password: &str,
    ) -> Result<Zeroizing<String>, AppError> {
        password::check_master(new_password)?;
        let recovery =
            RecoveryKey::parse(recovery_text).map_err(|_| AppError::InvalidRecoveryKey)?;
        let mut vault = Vault::open_with_recovery(&self.config.vault_path, &recovery)?;
        let fresh = vault.rekey(new_password, self.config.kdf)?;
        self.set_vault(Some(vault))?;
        Ok(recovery_text_of(&fresh))
    }

    /// Delete the vault for good after checking the master password: every entry, the
    /// Windows Hello credential and the file itself. The app returns to first-run setup.
    /// Settings are kept.
    ///
    /// The team-sync identity lives in this vault, so shared vaults are released first
    /// (`Team::release_all`): deleted when this user is their only member, left otherwise.
    /// `force` continues when a server cannot be reached.
    pub fn reset_vault(
        &self,
        password: &str,
        auth: &dyn Authenticator,
        force: bool,
    ) -> Result<(), AppError> {
        let path = self.config.vault_path.clone();
        let check = Vault::open_with_password(&path, password)?;
        let id = check.id();
        let unlocked = self.lock_vault().is_some();
        {
            let mut team = self.lock_team();
            if unlocked {
                team.release_all(force)?;
            } else {
                let mut temporary = team::Team::new(team::shared_dir(&path));
                temporary.load(&check);
                temporary.release_all(force)?;
            }
        }
        drop(check);
        self.set_vault(None)?;
        team::delete_replicas(&team::shared_dir(&path))?;
        auth.remove(&hello_credential_name(&id));
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut file = path.clone().into_os_string();
            file.push(suffix);
            match std::fs::remove_file(&file) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(AppError::Io),
            }
        }
        Ok(())
    }

    /// Lock: drop the vault key and clear any secret still on the clipboard. Waits for an
    /// operation in progress; works even after a panic poisoned the session's mutexes.
    pub fn lock(&self) -> Result<(), AppError> {
        self.lock_requested.store(true, Ordering::SeqCst);
        self.set_vault(None)
    }

    /// Lock without waiting (watchdog, suspend): if an operation holds the vault right
    /// now, the session reports itself locked at once, refuses further vault operations,
    /// and that operation drops the vault when it ends. Returns whether the vault key was
    /// dropped immediately.
    pub fn request_lock(&self) -> bool {
        self.lock_requested.store(true, Ordering::SeqCst);
        let mut guard = match self.vault.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => return false,
        };
        self.install(&mut guard, None);
        true
    }

    /// Record user activity (resets the auto-lock timer). Only genuine user actions count:
    /// background refreshes (sync events, list and window-context reloads) must never call
    /// this, or the idle lock would never fire (audit D-1).
    pub fn touch(&self) {
        if let Ok(mut t) = self.last_activity.lock() {
            *t = Instant::now();
        }
    }

    /// The user was last active `ago`, somewhere else on this computer (the optional
    /// "count any use of the computer" setting). Never moves the last activity back.
    pub fn touch_ago(&self, ago: Duration) {
        if let Ok(mut t) = self.last_activity.lock()
            && let Some(then) = Instant::now().checked_sub(ago)
            && then > *t
        {
            *t = then;
        }
    }

    /// Whether the idle timeout has passed since the last activity.
    pub fn idle_expired(&self) -> bool {
        let idle = self
            .last_activity
            .lock()
            .map(|t| t.elapsed())
            .unwrap_or_default();
        idle >= self.auto_lock()
    }

    fn auto_lock(&self) -> Duration {
        Duration::from_millis(self.auto_lock_ms.load(Ordering::Relaxed))
    }

    /// Apply new timeouts from the user's settings.
    pub fn apply_settings(&self, settings: &Settings) {
        self.auto_lock_ms
            .store(millis(settings.auto_lock()), Ordering::Relaxed);
        self.clipboard.set_clear_after(settings.clipboard_clear());
    }

    /// Change the master password after verifying the current one. The vault is re-keyed
    /// in one transaction (audit A-2): a new vault key, so the old password stops working
    /// also with old copies of the file. Returns the **new recovery key** (the previous
    /// one is retired too and cannot re-wrap a key it never saw); Windows Hello must be
    /// enabled again.
    pub fn change_password(
        &self,
        current: &str,
        new_password: &str,
    ) -> Result<Zeroizing<String>, AppError> {
        password::check_master(new_password)?;
        self.check_master_password(current)?;
        let kdf = self.config.kdf;
        let fresh = self.with_vault(|v| Ok(v.rekey(new_password, kdf)?))?;
        Ok(recovery_text_of(&fresh))
    }

    /// Verify the master password independently of the open handle (it must unlock the
    /// file), for actions that an unattended unlocked panel must not allow.
    fn check_master_password(&self, password: &str) -> Result<(), AppError> {
        drop(Vault::open_with_password(
            &self.config.vault_path,
            password,
        )?);
        Ok(())
    }

    /// Lock if idle for longer than the configured timeout. Returns `true` if it locked.
    pub fn tick(&self) -> bool {
        if self.status().unlocked && self.idle_expired() {
            return self.lock().is_ok();
        }
        false
    }

    /// All items (folders and entries) with their folder paths: the personal vault, then
    /// every shared vault (tagged with `vault`). A background read: not user activity.
    pub fn items(&self) -> Result<Vec<ItemDto>, AppError> {
        let mut items = self.read_vault(|v| {
            let all = v.list()?;
            Ok(all
                .iter()
                .map(|i| ItemDto::from_item(i, v.path_of(i, &all)))
                .collect::<Vec<_>>())
        })?;
        items.extend(self.team()?.items());
        Ok(items)
    }

    /// Ranked entry search over the personal vault, then shared vaults. Not user activity
    /// by itself (the panel re-runs searches on background reloads); typing is reported
    /// with [`Session::touch`].
    pub fn search(&self, query: &str) -> Result<Vec<ItemDto>, AppError> {
        let mut hits = self.read_vault(|v| {
            let all = v.list()?;
            let hits = v.search(query)?;
            Ok(hits
                .iter()
                .map(|i| ItemDto::from_item(i, v.path_of(i, &all)))
                .collect::<Vec<_>>())
        })?;
        hits.extend(search_dtos(&self.team()?.items(), query));
        Ok(hits)
    }

    fn team(&self) -> Result<MutexGuard<'_, team::Team>, AppError> {
        Ok(self.lock_team())
    }

    /// The shared-vault state, recovered after a panic; forgotten (cleared) whenever the
    /// session is locked, also when the lock happened while another thread held it.
    fn lock_team(&self) -> MutexGuard<'_, team::Team> {
        let mut team = self.team.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.unlocked.load(Ordering::SeqCst) {
            team.clear();
        }
        team
    }

    /// The personal vault slot, recovered after a panic.
    fn lock_vault(&self) -> MutexGuard<'_, Option<Vault>> {
        self.vault.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Run `f` with the shared-vault state and the unlocked personal vault (to create or
    /// replace the team identity). Lock order: personal vault, then team.
    fn with_team<T>(
        &self,
        f: impl FnOnce(&mut team::Team, &mut Vault) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        if self.lock_requested.load(Ordering::SeqCst) {
            self.finish_pending_lock();
            return Err(AppError::Locked);
        }
        let mut vault = self.lock_vault();
        let v = vault.as_mut().ok_or(AppError::Locked)?;
        let mut team = self.lock_team();
        let result = team.ensure_identity(v).and_then(|()| f(&mut team, v));
        drop(team);
        drop(vault);
        self.touch();
        self.finish_pending_lock();
        result
    }

    /// Entries whose window rules match the window the user came from (ADR 0016). A
    /// background read: not user activity.
    pub fn window_context(&self, process: &str, title: &str) -> Result<WindowContext, AppError> {
        self.read_vault(|v| {
            let all = v.list()?;
            let mut matches: Vec<ItemDto> = v
                .match_window(process, title)?
                .iter()
                .map(|i| ItemDto::from_item(i, v.path_of(i, &all)))
                .collect();
            matches.extend(match_dtos(&self.lock_team().items(), process, title));
            Ok(WindowContext {
                process: process.to_owned(),
                title: title.to_owned(),
                sap: kw_vault::window::sap_window(process, title),
                suggested_rule: kw_vault::window::suggested_rule(process, title),
                matches,
            })
        })
    }

    /// Copy a non-secret field (e.g. `username`) to the clipboard.
    pub fn copy_field(&self, id: &str, key: &str) -> Result<(), AppError> {
        let id = parse_id(id)?;
        let meta = self.meta_anywhere(&id)?;
        let value = match key {
            "name" => meta.name,
            _ => meta
                .field(key)
                .map(str::to_owned)
                .ok_or(AppError::FieldNotFound)?,
        };
        self.copy_text(&value)
    }

    /// Where an item id lives: the personal vault or one shared vault. Ids are chosen
    /// by writers, so an id found in more than one place is refused, never guessed: a
    /// planted twin must not receive a copy or auto-type meant for the other (security
    /// audit B-8).
    fn locate(&self, id: &ItemId) -> Result<Option<String>, AppError> {
        let personal = match self.with_vault(|v| Ok(v.get(id)?)) {
            Ok(_) => true,
            Err(AppError::NotFound) => false,
            Err(e) => return Err(e),
        };
        match (personal, self.team()?.owner(id)?) {
            (true, Some(_)) => Err(AppError::ItemAmbiguous),
            (true, None) => Ok(None),
            (false, Some(vault)) => Ok(Some(vault)),
            (false, None) => Err(AppError::NotFound),
        }
    }

    /// Metadata of an item in the personal vault or any shared vault.
    fn meta_anywhere(&self, id: &ItemId) -> Result<ItemMeta, AppError> {
        match self.locate(id)? {
            None => self.with_vault(|v| Ok(v.get(id)?.meta)),
            Some(vault) => Ok(self.team()?.item(&vault, id)?.meta),
        }
    }

    /// Secrets of an item in the personal vault or any shared vault.
    fn secrets_anywhere(&self, id: &ItemId) -> Result<Secrets, AppError> {
        match self.locate(id)? {
            None => self.with_vault(|v| Ok(v.reveal_secrets(id)?)),
            Some(vault) => self.team()?.secrets(&vault, id),
        }
    }

    /// Copy a secret (e.g. `password`) to the clipboard. The secret never reaches the UI.
    pub fn copy_secret(&self, id: &str, key: &str) -> Result<(), AppError> {
        let id = parse_id(id)?;
        let secrets = self.secrets_anywhere(&id)?;
        let value = secrets
            .get(key)
            .map(|s| zeroize::Zeroizing::new(s.to_owned()))
            .ok_or(AppError::FieldNotFound)?;
        self.copy_text(&value)
    }

    /// The auto-type sequence for an entry (ADR 0013). Secrets stay in this process and
    /// go straight to the keyboard injector; they are never returned to the UI.
    pub fn auto_type_sequence(&self, id: &str) -> Result<Vec<TypeKey>, AppError> {
        let id = parse_id(id)?;
        let meta = self.meta_anywhere(&id)?;
        let secrets = self.secrets_anywhere(&id)?;
        plan_auto_type(
            meta.field("username"),
            secrets.get("password"),
            meta.auto_type,
        )
    }

    /// Export a folder with its sub-folders (or the whole vault) as an encrypted share
    /// package. Returns the file content. The master password is required again: the
    /// share password is chosen by whoever sits at the panel, so without it an unattended
    /// unlocked panel could dump the vault (audit D-3).
    pub fn export_package(
        &self,
        folder: Option<&str>,
        master_password: &str,
        share_password: &str,
    ) -> Result<String, AppError> {
        password::check_share(share_password)?;
        self.check_master_password(master_password)?;
        let items = self.transfer_items(folder)?;
        transfer::encode_package(items, share_password, self.config.kdf, now_unix())
    }

    /// Export a whole shared vault as an encrypted share package (admins only). The
    /// master password is required again (audit D-3).
    pub fn export_shared_package(
        &self,
        vault: &str,
        master_password: &str,
        share_password: &str,
    ) -> Result<String, AppError> {
        password::check_share(share_password)?;
        self.check_master_password(master_password)?;
        if !self.is_unlocked() {
            return Err(AppError::Locked);
        }
        self.touch();
        let items = self.team()?.export_items(vault, None)?;
        transfer::encode_package(items, share_password, self.config.kdf, now_unix())
    }

    /// Export a whole shared vault as **unencrypted** CSV (admins only), e.g. to hand
    /// the passwords over when a project ends. The master password is required.
    pub fn export_shared_csv(
        &self,
        vault: &str,
        master_password: &str,
    ) -> Result<Zeroizing<String>, AppError> {
        self.check_master_password(master_password)?;
        if !self.is_unlocked() {
            return Err(AppError::Locked);
        }
        self.touch();
        let items = self.team()?.export_items(vault, None)?;
        Ok(transfer::encode_csv(&items))
    }

    /// Export a folder (or the whole vault) as **unencrypted** CSV. The master password
    /// is required again so an unattended unlocked panel cannot dump the vault.
    pub fn export_csv(
        &self,
        folder: Option<&str>,
        master_password: &str,
    ) -> Result<Zeroizing<String>, AppError> {
        self.check_master_password(master_password)?;
        let items = self.transfer_items(folder)?;
        Ok(transfer::encode_csv(&items))
    }

    /// Import a share package into `target` (a folder id, or the top level).
    pub fn import_package(
        &self,
        text: &str,
        share_password: &str,
        target: Option<&str>,
    ) -> Result<ImportSummary, AppError> {
        let items = transfer::decode_package(text, share_password)?;
        self.import_items(&items, target)
    }

    /// Import CSV bytes into `target`.
    pub fn import_csv(
        &self,
        bytes: &[u8],
        target: Option<&str>,
    ) -> Result<ImportSummary, AppError> {
        let text = transfer::decode_text(bytes)?;
        let items = transfer::parse_csv(&text)?;
        self.import_items(&items, target)
    }

    /// The items to export: everything personal, or one folder. A folder of a shared
    /// vault may be exported by that vault's admins only.
    fn transfer_items(
        &self,
        folder: Option<&str>,
    ) -> Result<Vec<transfer::TransferItem>, AppError> {
        let root = folder.map(parse_id).transpose()?;
        if let Some(id) = &root
            && let Some(vault) = self.locate(id)?
        {
            return self.team()?.export_items(&vault, Some(*id));
        }
        self.with_vault(|v| {
            let all = v.list()?;
            if let Some(id) = root
                && !all
                    .iter()
                    .any(|i| i.id == id && i.meta.kind == kw_vault::ItemKind::Folder)
            {
                return Err(AppError::NotFound);
            }
            let picked = transfer::subtree(&all, root);
            let mut out = transfer::to_transfer(&picked, |item| {
                if item.meta.kind == kw_vault::ItemKind::Entry {
                    Ok(v.reveal_secrets(&item.id)?)
                } else {
                    Ok(Secrets::new())
                }
            })?;
            // The exported folder becomes the top level of the package.
            if let Some(first) = out.first_mut() {
                first.parent = None;
            }
            Ok(out)
        })
    }

    fn import_items(
        &self,
        items: &[transfer::TransferItem],
        target: Option<&str>,
    ) -> Result<ImportSummary, AppError> {
        let target = target.map(parse_id).transpose()?;
        // Ids used by shared vaults (e.g. an admin's backup of one) get fresh ids here: the
        // same id in two vaults is refused for copy and auto-type (audit B-8).
        let shared = self.team().map(|t| t.all_ids()).unwrap_or_default();
        // One transaction: a failure part-way leaves nothing imported (audit A-10).
        self.with_vault(|v| v.atomically(|v| Self::import_into(v, items, target, &shared)))
    }

    fn import_into(
        v: &mut Vault,
        items: &[transfer::TransferItem],
        target: Option<ItemId>,
        shared: &std::collections::HashSet<ItemId>,
    ) -> Result<ImportSummary, AppError> {
        {
            let all = v.list()?;
            // Updates by id are limited to the chosen target: a package can never reach an
            // item elsewhere in the vault just because it knows its id (audit A-1).
            let parents: std::collections::HashMap<ItemId, Option<ItemId>> =
                all.iter().map(|i| (i.id, i.meta.parent)).collect();
            // At the top level the "target" is the package's own top-level folders where they
            // already exist here (a re-import of the same folder): an item elsewhere
            // in the vault is never reached by a known id (audit A-1, R2-2).
            let roots: Vec<ItemId> = match target {
                Some(root) => vec![root],
                None => items
                    .iter()
                    .filter(|i| i.parent.is_none() && i.kind == kw_vault::ItemKind::Folder)
                    .filter_map(|i| i.id.as_deref().and_then(|h| parse_id(h).ok()))
                    .filter(|id| {
                        !shared.contains(id)
                            && all.iter().any(|x| {
                                x.id == *id
                                    && x.meta.kind == kw_vault::ItemKind::Folder
                                    && x.meta.parent.is_none()
                            })
                    })
                    .collect(),
            };
            let in_target = |id: &ItemId| {
                if target.is_none() && roots.contains(id) {
                    return true;
                }
                let mut cursor = parents.get(id).copied().flatten();
                let mut depth = 0;
                while let Some(p) = cursor {
                    if roots.contains(&p) {
                        return true;
                    }
                    depth += 1;
                    if depth > 64 {
                        break;
                    }
                    cursor = parents.get(&p).copied().flatten();
                }
                false
            };
            let mut ids: std::collections::HashMap<u32, ItemId> = std::collections::HashMap::new();
            let mut summary = ImportSummary {
                folders: 0,
                entries: 0,
                updated: 0,
            };
            for item in items {
                let parent = item.parent.and_then(|p| ids.get(&p).copied()).or(target);
                let known = item
                    .id
                    .as_deref()
                    .and_then(|h| parse_id(h).ok())
                    .filter(|id| !shared.contains(id));
                // Same id and kind inside the target: update in place, keep where the user
                // put it. Anything else becomes a new item.
                let existing = match known {
                    Some(id) if in_target(&id) => {
                        v.get(&id).ok().filter(|i| i.meta.kind == item.kind)
                    }
                    _ => None,
                };
                if let Some(current) = existing {
                    let (meta, secrets) = transfer::from_transfer(item, current.meta.parent);
                    // Secrets are merged, never dropped: a package without a stored password
                    // keeps the one already here.
                    let secrets = if meta.secret_policy == kw_vault::SecretPolicy::Never {
                        Some(Secrets::new())
                    } else if item.kind == kw_vault::ItemKind::Entry {
                        let mut merged = v.reveal_secrets(&current.id)?;
                        for key in secrets.keys().map(str::to_owned).collect::<Vec<_>>() {
                            if let Some(value) = secrets.get(&key) {
                                merged.set(key, value);
                            }
                        }
                        Some(merged)
                    } else {
                        None
                    };
                    v.update(&current.id, meta, secrets)?;
                    ids.insert(item.reference, current.id);
                    summary.updated += 1;
                    continue;
                }
                let (meta, secrets) = transfer::from_transfer(item, parent);
                let id = match known {
                    // Keep the package id so the next import of this package updates it.
                    Some(id) if !v.contains(&id)? => v.insert_with_id(id, meta, secrets)?,
                    _ => v.insert(meta, secrets)?,
                };
                ids.insert(item.reference, id);
                match item.kind {
                    kw_vault::ItemKind::Folder => summary.folders += 1,
                    kw_vault::ItemKind::Entry => summary.entries += 1,
                }
            }
            Ok(summary)
        }
    }

    /// Create or update an entry.
    ///
    /// Secrets are merged on update: `secrets` sets or replaces values (empty values are
    /// ignored), `removed_secrets` deletes keys, every other stored secret is kept. With
    /// the `never` policy all secrets are removed.
    pub fn save_entry(&self, input: EntryInput) -> Result<String, AppError> {
        input.validate()?;
        let parent = input.parent_id.as_deref().map(parse_id).transpose()?;
        let meta = input.to_meta(parent);
        let provided = input.secrets.as_ref().map(to_secrets).unwrap_or_default();
        self.with_vault(|v| match input.id.as_deref() {
            None => Ok(v.insert(meta, provided)?.to_string()),
            Some(id) => {
                let id = parse_id(id)?;
                let mut merged = v.reveal_secrets(&id)?;
                for key in &input.removed_secrets {
                    merged.remove(key);
                }
                for key in provided.keys().map(str::to_owned).collect::<Vec<_>>() {
                    if let Some(value) = provided.get(&key) {
                        merged.set(key, value);
                    }
                }
                v.update(&id, meta, Some(merged))?;
                Ok(id.to_string())
            }
        })
    }

    /// Create or rename/move a folder.
    pub fn save_folder(&self, input: FolderInput) -> Result<String, AppError> {
        let parent = input.parent_id.as_deref().map(parse_id).transpose()?;
        let meta = ItemMeta::folder(input.name.trim(), parent);
        if meta.name.is_empty() {
            return Err(AppError::NameRequired);
        }
        self.with_vault(|v| match input.id.as_deref() {
            None => Ok(v.insert(meta, Secrets::new())?.to_string()),
            Some(id) => {
                let id = parse_id(id)?;
                v.update(&id, meta, None)?;
                Ok(id.to_string())
            }
        })
    }

    /// Delete an item (personal or shared).
    pub fn delete(&self, id: &str) -> Result<(), AppError> {
        let id = parse_id(id)?;
        match self.locate(&id)? {
            None => self.with_vault(|v| Ok(v.delete(&id)?)),
            Some(vault) => self.with_team(|t, _| t.delete(&vault, &id)),
        }
    }

    /// Delete a folder with all its sub-folders and entries (personal or shared). Returns
    /// how many entries were deleted.
    pub fn delete_folder_tree(&self, id: &str) -> Result<usize, AppError> {
        let id = parse_id(id)?;
        match self.locate(&id)? {
            None => self.with_vault(|v| delete_personal_tree(v, &id)),
            Some(vault) => self.with_team(|t, _| t.delete_tree(&vault, &id)),
        }
    }

    /// Move a personal folder into a shared vault: copy it (as a new top-level folder),
    /// then delete it from the personal vault. Returns how many entries were moved.
    pub fn move_folder_to_shared(&self, folder: &str, vault: &str) -> Result<usize, AppError> {
        let folder = parse_id(folder)?;
        self.with_team(|t, v| {
            let moved = t.copy_folder(vault, v, &folder)?;
            delete_personal_tree(v, &folder)?;
            Ok(moved)
        })
    }

    // ------------------------------------------------------------------ shared vaults

    /// Copy an invite, device code or recovery key like a secret (excluded from clipboard
    /// history, cleared after the timeout). Only KeyWay codes are accepted.
    pub fn copy_code(&self, code: &str) -> Result<(), AppError> {
        let code = code.trim();
        let known = code.starts_with("KWI2-")
            || code.starts_with("KWD1-")
            || RecoveryKey::parse(code).is_ok();
        if !known || code.len() > 600 {
            return Err(AppError::InvalidCode);
        }
        self.copy_text(code)
    }

    /// Generate a password, PIN or key (nothing is stored; the value is kept in memory
    /// until the next one or the lock, so it can be copied).
    pub fn generate_secret(
        &self,
        options: &generator::GeneratorOptions,
    ) -> Result<generator::Generated, AppError> {
        if !self.is_unlocked() {
            return Err(AppError::Locked);
        }
        let generated = generator::generate(options)?;
        *self.generated.lock().map_err(|_| AppError::Internal)? =
            Some(zeroize::Zeroizing::new(generated.value.clone()));
        Ok(generated)
    }

    /// Copy the value the generator showed last (history-excluded, auto-cleared).
    pub fn copy_generated(&self) -> Result<(), AppError> {
        if !self.is_unlocked() {
            return Err(AppError::Locked);
        }
        let value = self
            .generated
            .lock()
            .map_err(|_| AppError::Internal)?
            .clone()
            .ok_or(AppError::NotFound)?;
        self.copy_text(&value)
    }

    /// Shared vaults on this device.
    pub fn shared_vaults(&self) -> Result<Vec<SharedVaultDto>, AppError> {
        if !self.status().unlocked {
            return Err(AppError::Locked);
        }
        Ok(self.team()?.vaults())
    }

    /// Create a shared vault on a server. Returns its id.
    pub fn create_shared_vault(
        &self,
        name: &str,
        server: &str,
        token: Option<&str>,
        my_name: &str,
    ) -> Result<String, AppError> {
        self.with_team(|t, _| {
            t.create(
                name,
                server,
                token.filter(|t| !t.trim().is_empty()),
                my_name,
            )
        })
    }

    /// Join a shared vault with an invite code. Returns its id.
    pub fn join_shared_vault(&self, code: &str) -> Result<String, AppError> {
        self.with_team(|t, _| t.join(code))
    }

    /// Sync every shared vault (no-op when locked). Returns the names of vaults this user
    /// was removed from (their local copies are deleted).
    pub fn sync_shared(&self) -> Vec<String> {
        if !self.status().unlocked {
            return Vec::new();
        }
        let mut team = self.lock_team();
        let removed = team.sync_all();
        // Locked while the server was being contacted: forget the shared vaults now.
        if !self.unlocked.load(Ordering::SeqCst) {
            team.clear();
        }
        removed
    }

    /// What went wrong (or right again) in syncs since the last call, for the diagnostics
    /// log: the start of the vault id and a technical reason, never a name or a secret.
    pub fn take_sync_notes(&self) -> Vec<String> {
        self.lock_team().take_notes()
    }

    /// Members, invites and units of a shared vault.
    pub fn shared_detail(&self, vault: &str) -> Result<SharedDetailDto, AppError> {
        self.team()?.detail(vault)
    }

    /// Invite a person; returns the code to send them.
    pub fn invite_member(
        &self,
        vault: &str,
        name: &str,
        role: SharedRole,
        scope: &ScopeDto,
        days: i64,
    ) -> Result<String, AppError> {
        self.with_team(|t, _| t.invite(vault, name, role, scope, days))
    }

    /// Cancel a pending invite.
    pub fn revoke_invite(&self, vault: &str, invite: &str) -> Result<(), AppError> {
        self.with_team(|t, _| t.revoke_invite(vault, invite))
    }

    /// Change a member's role.
    pub fn set_member_role(
        &self,
        vault: &str,
        user: &str,
        role: SharedRole,
    ) -> Result<(), AppError> {
        self.with_team(|t, _| t.set_role(vault, user, role))
    }

    /// Change a member's folders.
    pub fn set_member_scope(
        &self,
        vault: &str,
        user: &str,
        scope: &ScopeDto,
    ) -> Result<(), AppError> {
        self.with_team(|t, _| t.set_scope(vault, user, scope))
    }

    /// Remove a member; returns the names of entries whose secrets should be changed.
    pub fn remove_member(&self, vault: &str, user: &str) -> Result<Vec<String>, AppError> {
        self.with_team(|t, _| t.remove_member(vault, user))
    }

    /// Rename a shared vault.
    pub fn rename_shared_vault(&self, vault: &str, name: &str) -> Result<(), AppError> {
        self.with_team(|t, _| t.rename(vault, name))
    }

    /// Leave a shared vault, or delete it for everyone (`delete`, admins).
    /// Leave or delete a shared vault; `force` removes it from this device even when the
    /// server cannot be reached.
    pub fn leave_shared_vault(
        &self,
        vault: &str,
        delete: bool,
        force: bool,
    ) -> Result<(), AppError> {
        self.with_team(|t, _| t.leave(vault, delete, force))
    }

    /// Change history of a shared vault (admins).
    pub fn shared_report(&self, vault: &str) -> Result<Vec<ReportLineDto>, AppError> {
        self.with_team(|t, _| t.report(vault))
    }

    /// Show a code that connects another computer of this person: it receives the
    /// identity and with it every shared vault this person belongs to.
    pub fn start_device_transfer(&self) -> Result<String, AppError> {
        self.with_team(|t, _| t.start_device_transfer())
    }

    /// Receive the identity from another computer and restore its shared vaults.
    /// Returns the names of the vaults restored.
    pub fn finish_device_transfer(&self, code: &str) -> Result<Vec<String>, AppError> {
        self.with_team(|t, v| t.finish_device_transfer(v, code))
    }

    /// What "Reset vault" would do to each shared vault (shown before confirming).
    pub fn shared_reset_plan(&self) -> Result<Vec<ResetPlanDto>, AppError> {
        Ok(self.lock_team().reset_plan())
    }

    /// Copy a personal folder into a shared vault (as a new top-level folder).
    pub fn copy_folder_to_shared(&self, folder: &str, vault: &str) -> Result<usize, AppError> {
        let folder = parse_id(folder)?;
        self.with_team(|t, v| t.copy_folder(vault, v, &folder))
    }

    /// Create or update an entry in a shared vault (secrets merged like personal ones).
    pub fn save_shared_entry(&self, vault: &str, input: EntryInput) -> Result<String, AppError> {
        input.validate()?;
        let parent = input.parent_id.as_deref().map(parse_id).transpose()?;
        let id = input.id.as_deref().map(parse_id).transpose()?;
        let meta = input.to_meta(parent);
        let provided = input.secrets.as_ref().map(to_secrets).unwrap_or_default();
        self.with_team(|t, _| {
            let mut merged = match id {
                Some(id) => t.secrets(vault, &id)?,
                None => Secrets::new(),
            };
            for key in &input.removed_secrets {
                merged.remove(key);
            }
            for key in provided.keys().map(str::to_owned).collect::<Vec<_>>() {
                if let Some(value) = provided.get(&key) {
                    merged.set(key, value);
                }
            }
            if meta.secret_policy == kw_vault::SecretPolicy::Never {
                merged = Secrets::new();
            }
            t.save_entry(vault, id, parent, meta, merged)
        })
    }

    /// Create or rename a folder in a shared vault (top level = a new unit).
    pub fn save_shared_folder(&self, vault: &str, input: FolderInput) -> Result<String, AppError> {
        let parent = input.parent_id.as_deref().map(parse_id).transpose()?;
        let id = input.id.as_deref().map(parse_id).transpose()?;
        self.with_team(|t, _| t.save_folder(vault, id, parent, &input.name))
    }

    // ------------------------------------------------------------------ internals

    fn copy_text(&self, text: &str) -> Result<(), AppError> {
        self.clipboard
            .copy(text)
            .map(drop)
            .map_err(|_| AppError::Clipboard)
    }

    /// Install (`Some`, unlock) or drop (`None`, lock) the personal vault. Locking never
    /// fails: poisoned mutexes are recovered so the key is always dropped (audit E-5).
    fn set_vault(&self, vault: Option<Vault>) -> Result<(), AppError> {
        let mut guard = self.lock_vault();
        self.install(&mut guard, vault);
        Ok(())
    }

    fn install(&self, guard: &mut MutexGuard<'_, Option<Vault>>, vault: Option<Vault>) {
        let locking = vault.is_none() && guard.is_some();
        match vault {
            Some(v) => {
                let mut team = self.team.lock().unwrap_or_else(PoisonError::into_inner);
                team.load(&v);
                **guard = Some(v);
                self.unlocked.store(true, Ordering::SeqCst);
                self.lock_requested.store(false, Ordering::SeqCst);
                drop(team);
            }
            None => {
                self.unlocked.store(false, Ordering::SeqCst);
                **guard = None;
                *self
                    .generated
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                // A sync may hold the team state during a server call: it is cleared by
                // whoever takes it next (`lock_team`, `sync_shared`).
                match self.team.try_lock() {
                    Ok(mut team) => team.clear(),
                    Err(TryLockError::Poisoned(p)) => p.into_inner().clear(),
                    Err(TryLockError::WouldBlock) => {}
                }
                self.lock_requested.store(false, Ordering::SeqCst);
            }
        }
        if locking {
            // Best effort: do not leave our secret on the clipboard after locking (content
            // the user copied since then is left alone).
            self.clipboard.clear_if_ours();
        }
        self.touch();
    }

    /// Complete a lock requested while the vault was busy (see [`Session::request_lock`]).
    fn finish_pending_lock(&self) {
        if self.lock_requested.load(Ordering::SeqCst) {
            let mut guard = self.lock_vault();
            if self.lock_requested.load(Ordering::SeqCst) {
                self.install(&mut guard, None);
            }
        }
    }

    /// Run `f` on the unlocked vault as a **user action** (resets the idle timer).
    fn with_vault<T>(
        &self,
        f: impl FnOnce(&mut Vault) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let result = self.read_vault(f);
        if result.is_ok() {
            self.touch();
        }
        result
    }

    /// Run `f` on the unlocked vault without counting it as user activity: background
    /// reloads must not keep the vault unlocked forever (audit D-1).
    fn read_vault<T>(
        &self,
        f: impl FnOnce(&mut Vault) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        if self.lock_requested.load(Ordering::SeqCst) {
            self.finish_pending_lock();
            return Err(AppError::Locked);
        }
        let mut guard = self.lock_vault();
        let vault = guard.as_mut().ok_or(AppError::Locked)?;
        let result = f(vault);
        drop(guard);
        self.finish_pending_lock();
        result
    }
}

/// Pause between the two pages of a two-step login (username page, password page).
pub const TWO_STEP_WAIT: Duration = Duration::from_millis(2000);

/// The keys auto-type sends, leaving out what the entry does not have:
///
/// * standard: username, Tab, password, Enter (username only: stops after Tab so the
///   user can type the password);
/// * two-step: username, Enter, wait, password, Enter;
/// * password only: password, Enter.
pub fn plan_auto_type(
    username: Option<&str>,
    password: Option<&str>,
    mode: AutoTypeMode,
) -> Result<Vec<TypeKey>, AppError> {
    let text = |s: &str| TypeKey::Text(zeroize::Zeroizing::new(s.to_owned()));
    let username = username.filter(|u| !u.is_empty());
    let password = password.filter(|p| !p.is_empty());
    Ok(match (mode, username, password) {
        (AutoTypeMode::PasswordOnly, _, Some(p)) | (_, None, Some(p)) => {
            vec![text(p), TypeKey::Enter]
        }
        (AutoTypeMode::PasswordOnly, _, None) | (_, None, None) => {
            return Err(AppError::NothingToType);
        }
        (AutoTypeMode::Standard, Some(u), Some(p)) => {
            vec![text(u), TypeKey::Tab, text(p), TypeKey::Enter]
        }
        (AutoTypeMode::Standard, Some(u), None) => vec![text(u), TypeKey::Tab],
        (AutoTypeMode::TwoStep, Some(u), Some(p)) => vec![
            text(u),
            TypeKey::Enter,
            TypeKey::Wait(TWO_STEP_WAIT),
            text(p),
            TypeKey::Enter,
        ],
        (AutoTypeMode::TwoStep, Some(u), None) => vec![text(u), TypeKey::Enter],
    })
}

/// Rank shared entries for a query, like the personal search (name first, then path and
/// fields).
fn search_dtos(items: &[ItemDto], query: &str) -> Vec<ItemDto> {
    let tokens = kw_vault::search::tokens(query);
    let mut hits: Vec<(u32, String, &ItemDto)> = items
        .iter()
        .filter(|i| i.kind == kw_vault::ItemKind::Entry)
        .filter_map(|i| {
            let name = kw_vault::search::fold(&i.name);
            let mut haystack = i.path.join(" ");
            haystack.push(' ');
            haystack.push_str(&i.name);
            for f in &i.fields {
                haystack.push(' ');
                haystack.push_str(&f.key);
                haystack.push(' ');
                haystack.push_str(&f.value);
            }
            kw_vault::search::score(&tokens, &name, &kw_vault::search::fold(&haystack))
                .map(|s| (s, name, i))
        })
        .collect();
    hits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    hits.into_iter().map(|(_, _, i)| i.clone()).collect()
}

/// Shared entries whose window rules match a window, most specific first.
fn match_dtos(items: &[ItemDto], process: &str, title: &str) -> Vec<ItemDto> {
    let mut hits: Vec<(u32, &ItemDto)> = items
        .iter()
        .filter(|i| i.kind == kw_vault::ItemKind::Entry)
        .filter_map(|i| {
            kw_vault::window::best_score(&i.window_rules, process, title).map(|s| (s, i))
        })
        .collect();
    hits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));
    hits.into_iter().map(|(_, i)| i.clone()).collect()
}

/// Name of the Windows Hello credential of a vault (technical, never shown).
fn hello_credential_name(vault_id: &ItemId) -> String {
    format!("keyway-vault-{vault_id}")
}

fn hello_error(e: HelloError) -> AppError {
    match e {
        HelloError::Unavailable => AppError::HelloUnavailable,
        HelloError::Cancelled => AppError::HelloCancelled,
        HelloError::NotFound => AppError::HelloNotEnabled,
        HelloError::Failed => AppError::HelloFailed,
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn parse_id(text: &str) -> Result<ItemId, AppError> {
    if text.len() != 32 {
        return Err(AppError::NotFound);
    }
    let mut bytes = [0u8; 16];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = text
            .get(i * 2..i * 2 + 2)
            .and_then(|h| u8::from_str_radix(h, 16).ok())
            .ok_or(AppError::NotFound)?;
    }
    Ok(ItemId::from_bytes(bytes))
}

fn to_secrets(map: &BTreeMap<String, String>) -> Secrets {
    map.iter()
        .filter(|(_, v)| !v.is_empty())
        .fold(Secrets::new(), |s, (k, v)| s.with(k.trim(), v.as_str()))
}

/// The recovery key's text form; wiped from memory when the caller drops it.
fn recovery_text_of(key: &RecoveryKey) -> Zeroizing<String> {
    Zeroizing::new(key.to_text().to_string())
}

impl From<kw_crypto::CryptoError> for AppError {
    fn from(_: kw_crypto::CryptoError) -> Self {
        Self::Internal
    }
}

/// Items under `folder` (not itself) as `(id, is_entry)`, every parent before its children.
/// `links` are `(id, parent, is_entry)` of the whole vault.
pub(crate) fn descendants(
    links: &[(ItemId, Option<ItemId>, bool)],
    folder: &ItemId,
) -> Vec<(ItemId, bool)> {
    let mut out = Vec::new();
    let mut queue = std::collections::VecDeque::from([*folder]);
    let mut seen = std::collections::HashSet::from([*folder]);
    while let Some(parent) = queue.pop_front() {
        for (id, p, entry) in links {
            if *p == Some(parent) && seen.insert(*id) {
                out.push((*id, *entry));
                if !entry {
                    queue.push_back(*id);
                }
            }
        }
    }
    out
}

/// Delete a personal folder and everything under it, children first.
fn delete_personal_tree(v: &mut Vault, folder: &ItemId) -> Result<usize, AppError> {
    let all = v.list()?;
    if !all.iter().any(|i| i.id == *folder) {
        return Err(AppError::NotFound);
    }
    let links: Vec<(ItemId, Option<ItemId>, bool)> = all
        .iter()
        .map(|i| {
            (
                i.id,
                i.meta.parent,
                i.meta.kind == kw_vault::ItemKind::Entry,
            )
        })
        .collect();
    let under = descendants(&links, folder);
    // Children first, then the folder, all in one transaction (audit E-12).
    let order: Vec<ItemId> = under
        .iter()
        .rev()
        .map(|(id, _)| *id)
        .chain(std::iter::once(*folder))
        .collect();
    v.delete_all(&order)?;
    Ok(under.iter().filter(|(_, entry)| *entry).count())
}

impl From<VaultError> for AppError {
    fn from(e: VaultError) -> Self {
        match e {
            VaultError::NotFound => Self::NoVault,
            VaultError::AlreadyExists => Self::VaultExists,
            VaultError::NotAVault | VaultError::UnsupportedSchema(_) => Self::NotAVault,
            VaultError::WrongPassword => Self::WrongPassword,
            VaultError::WrongRecoveryKey => Self::WrongRecoveryKey,
            VaultError::Corrupt(_) => Self::Corrupt,
            VaultError::ItemNotFound => Self::NotFound,
            VaultError::SecretPolicyViolation => Self::PolicyViolation,
            VaultError::InvalidParent | VaultError::KindMismatch => Self::InvalidParent,
            VaultError::IdInUse => Self::Internal,
            VaultError::FolderNotEmpty => Self::FolderNotEmpty,
            VaultError::Crypto(_) | VaultError::Storage(_) | VaultError::Encoding(_) => {
                Self::Internal
            }
        }
    }
}
