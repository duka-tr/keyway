//! The unlocked vault.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use kw_crypto::CryptoError;
use kw_crypto::ad::{self, SlotKind};
use kw_crypto::envelope::{open, seal};
use kw_crypto::ids::Id;
use kw_crypto::kdf::{KdfParams, Salt, password_kek};
use kw_crypto::keys::{SecretBytes, SecretKey};
use kw_crypto::recovery::RecoveryKey;
use kw_crypto::wrap::{unwrap_item_key, unwrap_vault_key, wrap_item_key, wrap_vault_key};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use zeroize::Zeroizing;

use crate::model::{Item, ItemKind, ItemMeta, SecretPolicy, Secrets};
use crate::search;
use crate::store::{self, APPLICATION_ID, Row};
use crate::{SCHEMA_VERSION, VaultError};

/// Field keys defined by the product (not by the user); excluded from label search.
const BUILT_IN_FIELD_KEYS: &[&str] = &[
    "username",
    "url",
    "sid",
    "client",
    "language",
    "appServer",
    "instance",
    "router",
    "vpnClient",
    "gateway",
    "group",
    "host",
    "port",
    "domain",
];

/// Encoding byte of the Hello slot's `kdf` column: `0x02 || salt (32)`.
const HELLO_SLOT_V1: u8 = 0x02;

/// Maximum folder nesting depth (guards against cycles in damaged files).
const MAX_DEPTH: usize = 64;

/// An unlocked vault. The vault key lives in memory until the value is dropped; dropping
/// it is "locking" (the key is zeroized and the database is checkpointed).
pub struct Vault {
    conn: Connection,
    path: PathBuf,
    vault_id: Id,
    key: SecretKey,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("path", &self.path)
            .field("vault_id", &self.vault_id)
            .finish_non_exhaustive()
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        // Fold the WAL back into the main file so a locked vault is a single file.
        let _ = self.conn.pragma_update(None, "journal_mode", "DELETE");
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn map_open_error(e: rusqlite::Error) -> VaultError {
    match e.sqlite_error_code() {
        Some(rusqlite::ErrorCode::NotADatabase) => VaultError::NotAVault,
        Some(rusqlite::ErrorCode::CannotOpen) => VaultError::NotFound,
        _ => VaultError::Storage(e),
    }
}

impl Vault {
    /// Create a new vault file protected by `password`. Returns the vault and its
    /// recovery key, which must be shown to the user exactly once (ADR 0009).
    pub fn create(
        path: &Path,
        password: &str,
        params: KdfParams,
    ) -> Result<(Self, RecoveryKey), VaultError> {
        params.validate()?;
        if path.exists() {
            return Err(VaultError::AlreadyExists);
        }
        // Built under a temporary name and renamed when complete, so a crash never leaves
        // a half-written file at `path` that blocks creating the vault again.
        let mut temp = path.as_os_str().to_owned();
        temp.push(format!(".creating-{}", Id::generate()?));
        let temp = PathBuf::from(temp);
        let built = Self::build(&temp, password, params);
        let renamed = built.and_then(|recovery| {
            std::fs::rename(&temp, path)
                .map(|()| recovery)
                .map_err(|_| VaultError::Corrupt("cannot move the new vault into place"))
        });
        let recovery = match renamed {
            Ok(r) => r,
            Err(e) => {
                let _ = std::fs::remove_file(&temp);
                return Err(e);
            }
        };
        let vault = Self::open_with_recovery(path, &recovery)?;
        Ok((vault, recovery))
    }

    /// Write a complete new vault file at `path` (closed again on return).
    fn build(path: &Path, password: &str, params: KdfParams) -> Result<RecoveryKey, VaultError> {
        let mut conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;
        conn.pragma_update(None, "application_id", APPLICATION_ID)?;
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        conn.pragma_update(None, "secure_delete", "ON")?;

        let vault_id = Id::generate()?;
        let vault_key = SecretKey::generate()?;
        let salt = Salt::generate()?;
        let kek = password_kek(password, &salt, &params)?;
        let recovery = RecoveryKey::generate()?;

        let tx = conn.transaction()?;
        tx.execute_batch(store::SCHEMA_SQL)?;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2), (?3, ?4), (?5, ?6)",
            params![
                store::META_VAULT_ID,
                vault_id.as_bytes().as_slice(),
                store::META_SUITE,
                i64::from(kw_crypto::SUITE),
                store::META_CREATED_AT,
                now(),
            ],
        )?;
        insert_slot(
            &tx,
            SlotKind::Password,
            Some(store::encode_kdf(&salt, &params)),
            wrap_vault_key(&kek, &vault_id, SlotKind::Password, &vault_key)?,
        )?;
        insert_slot(
            &tx,
            SlotKind::Recovery,
            None,
            wrap_vault_key(&recovery.kek(), &vault_id, SlotKind::Recovery, &vault_key)?,
        )?;
        tx.commit()?;
        drop(vault_key);
        conn.close().map_err(|(_, e)| VaultError::Storage(e))?;
        Ok(recovery)
    }

    /// Open and unlock with the master password.
    pub fn open_with_password(path: &Path, password: &str) -> Result<Self, VaultError> {
        let (conn, vault_id) = open_file(path)?;
        let (kdf, wrapped) = load_slot(&conn, SlotKind::Password)?;
        let (salt, params) = store::decode_kdf(
            &kdf.ok_or(VaultError::Corrupt("password slot has no KDF settings"))?,
        )?;
        let kek = password_kek(password, &salt, &params).map_err(|e| match e {
            CryptoError::KdfParams(_) => VaultError::Corrupt("KDF parameters out of bounds"),
            other => VaultError::Crypto(other),
        })?;
        let key =
            unwrap_vault_key(&kek, &vault_id, SlotKind::Password, &wrapped).map_err(
                |e| match e {
                    CryptoError::Decrypt => VaultError::WrongPassword,
                    other => VaultError::Crypto(other),
                },
            )?;
        Self::finish_open(conn, path, vault_id, key)
    }

    /// Whether the vault file has a Windows Hello slot, and its challenge inputs
    /// `(vault id, salt)`. Readable while locked; nothing secret is returned.
    pub fn hello_slot(path: &Path) -> Result<Option<(Id, [u8; 32])>, VaultError> {
        let (conn, vault_id) = open_file(path)?;
        let blob: Option<Option<Vec<u8>>> = conn
            .query_row(
                "SELECT kdf FROM unlock_slot WHERE kind = ?1",
                params![SlotKind::Hello as u8],
                |r| r.get(0),
            )
            .optional()?;
        match blob {
            None => Ok(None),
            Some(Some(b)) if b.len() == 33 && b[0] == HELLO_SLOT_V1 => {
                let mut salt = [0u8; 32];
                salt.copy_from_slice(&b[1..]);
                Ok(Some((vault_id, salt)))
            }
            Some(_) => Err(VaultError::Corrupt("unknown Hello slot encoding")),
        }
    }

    /// Open and unlock with a key-encryption key derived from Windows Hello.
    pub fn open_with_hello(path: &Path, kek: &SecretKey) -> Result<Self, VaultError> {
        let (conn, vault_id) = open_file(path)?;
        let (_, wrapped) = load_slot(&conn, SlotKind::Hello)?;
        let key =
            unwrap_vault_key(kek, &vault_id, SlotKind::Hello, &wrapped).map_err(|e| match e {
                CryptoError::Decrypt => VaultError::WrongPassword,
                other => VaultError::Crypto(other),
            })?;
        Self::finish_open(conn, path, vault_id, key)
    }

    /// Add or replace the Windows Hello slot: `salt` is part of the signed challenge,
    /// `kek` comes from the signature.
    pub fn set_hello_slot(&mut self, salt: [u8; 32], kek: &SecretKey) -> Result<(), VaultError> {
        let wrapped = wrap_vault_key(kek, &self.vault_id, SlotKind::Hello, &self.key)?;
        let mut blob = Vec::with_capacity(33);
        blob.push(HELLO_SLOT_V1);
        blob.extend_from_slice(&salt);
        self.conn.execute(
            "DELETE FROM unlock_slot WHERE kind = ?1",
            params![SlotKind::Hello as u8],
        )?;
        insert_slot(&self.conn, SlotKind::Hello, Some(blob), wrapped)
    }

    /// Remove the Windows Hello slot (no-op if absent).
    pub fn remove_hello_slot(&mut self) -> Result<(), VaultError> {
        self.conn.execute(
            "DELETE FROM unlock_slot WHERE kind = ?1",
            params![SlotKind::Hello as u8],
        )?;
        Ok(())
    }

    /// Open and unlock with the recovery key.
    pub fn open_with_recovery(path: &Path, recovery: &RecoveryKey) -> Result<Self, VaultError> {
        let (conn, vault_id) = open_file(path)?;
        let (_, wrapped) = load_slot(&conn, SlotKind::Recovery)?;
        let key = unwrap_vault_key(&recovery.kek(), &vault_id, SlotKind::Recovery, &wrapped)
            .map_err(|e| match e {
                CryptoError::Decrypt => VaultError::WrongRecoveryKey,
                other => VaultError::Crypto(other),
            })?;
        Self::finish_open(conn, path, vault_id, key)
    }

    fn finish_open(
        conn: Connection,
        path: &Path,
        vault_id: Id,
        key: SecretKey,
    ) -> Result<Self, VaultError> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "secure_delete", "ON")?;
        // App data (spec 5.4): added after the first drafts, created on demand.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS app_data (name TEXT PRIMARY KEY, value BLOB NOT NULL)",
        )?;
        Ok(Self {
            conn,
            path: path.to_path_buf(),
            vault_id,
            key,
        })
    }

    /// Store a named secret value of the application (e.g. the team-sync identity),
    /// encrypted with the vault key (spec 5.4).
    pub fn put_app_data(&mut self, name: &str, value: &[u8]) -> Result<(), VaultError> {
        let sealed = seal(&self.key, &app_data_ad(&self.vault_id, name), value)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO app_data (name, value) VALUES (?1, ?2)",
            params![name, sealed],
        )?;
        Ok(())
    }

    /// Read a named application value stored with [`Vault::put_app_data`].
    pub fn app_data(&self, name: &str) -> Result<Option<SecretBytes>, VaultError> {
        let sealed: Option<Vec<u8>> = self
            .conn
            .query_row("SELECT value FROM app_data WHERE name = ?1", [name], |r| {
                r.get(0)
            })
            .optional()?;
        sealed
            .map(|s| {
                kw_crypto::envelope::open(&self.key, &app_data_ad(&self.vault_id, name), &s)
                    .map_err(tamper)
            })
            .transpose()
    }

    /// The vault identifier.
    pub fn id(&self) -> Id {
        self.vault_id
    }

    /// The vault file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Re-key the vault: a **new vault key**, every item key and app-data value
    /// re-wrapped under it, the password slot set to `password` (new or unchanged) and a
    /// new recovery key issued; the Windows Hello slot is removed (it must be enabled
    /// again). All in one SQLite transaction: a crash leaves the old or the new state.
    ///
    /// Re-wrapping alone would let a retired password or recovery key, together with any
    /// old copy of the file (backups, sync history), unwrap the unchanged vault key and
    /// read every later version of the vault (audit A-2). After a re-key, retired
    /// credentials only open copies made before it.
    pub fn rekey(&mut self, password: &str, params: KdfParams) -> Result<RecoveryKey, VaultError> {
        params.validate()?;
        let salt = Salt::generate()?;
        let kek = password_kek(password, &salt, &params)?;
        let recovery = RecoveryKey::generate()?;
        let new_key = SecretKey::generate()?;

        let tx = self.conn.unchecked_transaction()?;
        // Every item gets a fresh item key and its payload and secrets are re-encrypted
        // (live rows and tombstones alike), so a retired password or recovery key plus an
        // old copy of the file reveals nothing current, not even items that existed
        // before (audit A-2, R2-1). A row that cannot be decrypted is left as it is: it
        // was unreadable already, and must not make recovery impossible (R2-4).
        type ItemRow = (Vec<u8>, i64, Vec<u8>, Vec<u8>, Option<Vec<u8>>);
        let rows: Vec<ItemRow> = {
            let mut stmt =
                tx.prepare("SELECT item_id, revision, wrapped_key, payload, secrets FROM item")?;
            stmt.query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<Result<_, _>>()?
        };
        for (id_blob, revision, wrapped, payload, secrets) in rows {
            let id = store::id_from_blob(&id_blob)?;
            let Ok(revision) = u64::try_from(revision) else {
                continue;
            };
            let payload_ad = ad::item_payload(&self.vault_id, &id, revision);
            let secrets_ad = ad::item_secrets(&self.vault_id, &id, revision);
            let Ok(old_key) = unwrap_item_key(&self.key, &self.vault_id, &id, &wrapped) else {
                continue;
            };
            let Ok(plain_payload) = open(&old_key, &payload_ad, &payload) else {
                continue;
            };
            let plain_secrets = match &secrets {
                Some(sealed) => match open(&old_key, &secrets_ad, sealed) {
                    Ok(plain) => Some(plain),
                    Err(_) => continue,
                },
                None => None,
            };
            let item_key = SecretKey::generate()?;
            let new_payload = seal(&item_key, &payload_ad, plain_payload.expose())?;
            let new_secrets = plain_secrets
                .map(|plain| seal(&item_key, &secrets_ad, plain.expose()))
                .transpose()?;
            let rewrapped = wrap_item_key(&new_key, &self.vault_id, &id, &item_key)?;
            tx.execute(
                "UPDATE item SET wrapped_key = ?1, payload = ?2, secrets = ?3 WHERE item_id = ?4",
                params![rewrapped, new_payload, new_secrets, id_blob],
            )?;
        }
        // App data (e.g. the team-sync identity).
        let values: Vec<(String, Vec<u8>)> = {
            let mut stmt = tx.prepare("SELECT name, value FROM app_data")?;
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?
        };
        for (name, sealed) in values {
            let ad = app_data_ad(&self.vault_id, &name);
            let plain = open(&self.key, &ad, &sealed).map_err(tamper)?;
            let resealed = seal(&new_key, &ad, plain.expose())?;
            tx.execute(
                "UPDATE app_data SET value = ?1 WHERE name = ?2",
                params![resealed, name],
            )?;
        }
        replace_slot(
            &tx,
            SlotKind::Password,
            Some(store::encode_kdf(&salt, &params)),
            wrap_vault_key(&kek, &self.vault_id, SlotKind::Password, &new_key)?,
        )?;
        replace_slot(
            &tx,
            SlotKind::Recovery,
            None,
            wrap_vault_key(
                &recovery.kek(),
                &self.vault_id,
                SlotKind::Recovery,
                &new_key,
            )?,
        )?;
        tx.execute(
            "DELETE FROM unlock_slot WHERE kind = ?1",
            params![SlotKind::Hello as u8],
        )?;
        tx.commit()?;
        self.key = new_key;
        Ok(recovery)
    }

    /// Run `f` in one SQLite transaction: every change it makes is committed together, or
    /// none is if it fails. Nested calls join the outer transaction.
    pub fn atomically<T, E: From<VaultError>>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<T, E> {
        if !self.conn.is_autocommit() {
            return f(self);
        }
        self.conn
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| E::from(e.into()))?;
        match f(self) {
            Ok(value) => {
                if let Err(e) = self.conn.execute_batch("COMMIT") {
                    let _ = self.conn.execute_batch("ROLLBACK");
                    return Err(E::from(e.into()));
                }
                Ok(value)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    // ------------------------------------------------------------------ items

    /// Add an item. Returns its id.
    pub fn insert(&mut self, meta: ItemMeta, secrets: Secrets) -> Result<Id, VaultError> {
        self.insert_as(Id::generate()?, meta, secrets)
    }

    /// Whether any item (live or deleted) uses `id`.
    pub fn contains(&self, id: &Id) -> Result<bool, VaultError> {
        Ok(store::load_row(&self.conn, id)?.is_some())
    }

    /// Add an item under a given id, e.g. one carried by a share package so that a later
    /// import of the same package updates it instead of duplicating it (ADR 0014).
    /// Fails with [`VaultError::IdInUse`] if the id is taken, even by a deleted item.
    pub fn insert_with_id(
        &mut self,
        id: Id,
        meta: ItemMeta,
        secrets: Secrets,
    ) -> Result<Id, VaultError> {
        if self.contains(&id)? {
            return Err(VaultError::IdInUse);
        }
        self.insert_as(id, meta, secrets)
    }

    fn insert_as(
        &mut self,
        id: Id,
        mut meta: ItemMeta,
        secrets: Secrets,
    ) -> Result<Id, VaultError> {
        check_policy(&meta, &secrets)?;
        self.check_parent(meta.parent, None)?;
        let item_key = SecretKey::generate()?;
        meta.secret_keys = secrets.keys().map(str::to_owned).collect();
        let row = Row {
            id,
            revision: 1,
            wrapped_key: wrap_item_key(&self.key, &self.vault_id, &id, &item_key)?,
            payload: self.seal_meta(&item_key, &id, 1, &meta)?,
            secrets: self.seal_secrets(&item_key, &id, 1, &secrets)?,
            updated_at: now(),
            deleted: false,
        };
        store::upsert_row(&self.conn, &row)?;
        Ok(id)
    }

    /// Update an item. `secrets: None` keeps the stored secrets (unless the policy is now
    /// [`SecretPolicy::Never`], which removes them).
    pub fn update(
        &mut self,
        id: &Id,
        mut meta: ItemMeta,
        secrets: Option<Secrets>,
    ) -> Result<(), VaultError> {
        let row = self.live_row(id)?;
        let item_key = self.item_key(&row)?;
        let current = self.decrypt_meta(&item_key, &row)?;
        if current.kind != meta.kind {
            return Err(VaultError::KindMismatch);
        }
        let secrets = match (secrets, meta.secret_policy) {
            (_, SecretPolicy::Never) => Secrets::new(),
            (Some(s), SecretPolicy::Store) => s,
            (None, SecretPolicy::Store) => self.decrypt_secrets(&item_key, &row, &current)?,
        };
        check_policy(&meta, &secrets)?;
        self.check_parent(meta.parent, Some(*id))?;

        let revision = row.revision + 1;
        meta.secret_keys = secrets.keys().map(str::to_owned).collect();
        let updated = Row {
            revision,
            payload: self.seal_meta(&item_key, id, revision, &meta)?,
            secrets: self.seal_secrets(&item_key, id, revision, &secrets)?,
            updated_at: now(),
            ..row
        };
        store::upsert_row(&self.conn, &updated)
    }

    /// Delete an item (tombstone kept for sync). Folders must be empty.
    pub fn delete(&mut self, id: &Id) -> Result<(), VaultError> {
        let row = self.live_row(id)?;
        let item_key = self.item_key(&row)?;
        let meta = self.decrypt_meta(&item_key, &row)?;
        if meta.kind == ItemKind::Folder && self.list()?.iter().any(|i| i.meta.parent == Some(*id))
        {
            return Err(VaultError::FolderNotEmpty);
        }
        let revision = row.revision + 1;
        let tombstone = Row {
            revision,
            payload: seal(
                &item_key,
                &ad::item_payload(&self.vault_id, id, revision),
                b"",
            )?,
            secrets: None,
            updated_at: now(),
            deleted: true,
            ..row
        };
        store::upsert_row(&self.conn, &tombstone)
    }

    /// Get one live item's metadata.
    pub fn get(&self, id: &Id) -> Result<Item, VaultError> {
        let row = self.live_row(id)?;
        let item_key = self.item_key(&row)?;
        let meta = self.decrypt_meta(&item_key, &row)?;
        Ok(Item {
            id: row.id,
            revision: row.revision,
            updated_at: row.updated_at,
            meta,
        })
    }

    /// All live items (metadata only): folders first, then by folded name.
    pub fn list(&self) -> Result<Vec<Item>, VaultError> {
        let mut items = Vec::new();
        for row in store::load_live_rows(&self.conn)? {
            let item_key = self.item_key(&row)?;
            let Some(meta) = self.decrypt_meta_opt(&item_key, &row)? else {
                continue;
            };
            items.push(Item {
                id: row.id,
                revision: row.revision,
                updated_at: row.updated_at,
                meta,
            });
        }
        items.sort_by_cached_key(|i| (i.meta.kind != ItemKind::Folder, search::fold(&i.meta.name)));
        Ok(items)
    }

    /// Decrypt an item's secrets. Call only when the user acts on them.
    pub fn reveal_secrets(&self, id: &Id) -> Result<Secrets, VaultError> {
        let row = self.live_row(id)?;
        let item_key = self.item_key(&row)?;
        let meta = self.decrypt_meta(&item_key, &row)?;
        self.decrypt_secrets(&item_key, &row, &meta)
    }

    /// Delete several items in one transaction, in the given order (children before
    /// their folders). Either all are deleted or none is.
    pub fn delete_all(&mut self, ids: &[Id]) -> Result<(), VaultError> {
        self.atomically(|v| ids.iter().try_for_each(|id| v.delete(id)))
    }

    /// Folder path of an item, e.g. `["SAP", "ACME"]`.
    pub fn path_of(&self, item: &Item, all: &[Item]) -> Vec<String> {
        let by_id: HashMap<Id, &Item> = all.iter().map(|i| (i.id, i)).collect();
        folder_path(item, &by_id)
    }

    /// Search entries by name, folder path, template and non-secret field values.
    /// All tokens must match (`acme dev`); results are ranked.
    pub fn search(&self, query: &str) -> Result<Vec<Item>, VaultError> {
        let tokens = search::tokens(query);
        let all = self.list()?;
        let by_id: HashMap<Id, &Item> = all.iter().map(|i| (i.id, i)).collect();
        let mut hits: Vec<(u32, String, &Item)> = Vec::new();
        for item in all.iter().filter(|i| i.meta.kind == ItemKind::Entry) {
            let name = search::fold(&item.meta.name);
            let mut haystack = folder_path(item, &by_id).join(" ");
            haystack.push(' ');
            haystack.push_str(&item.meta.name);
            if let Some(t) = &item.meta.template {
                haystack.push(' ');
                haystack.push_str(t);
            }
            for f in &item.meta.fields {
                // User-defined labels are searchable; built-in keys are not.
                if !BUILT_IN_FIELD_KEYS.contains(&f.key.as_str()) {
                    haystack.push(' ');
                    haystack.push_str(&f.key);
                }
                haystack.push(' ');
                haystack.push_str(&f.value);
            }
            if let Some(score) = search::score(&tokens, &name, &search::fold(&haystack)) {
                hits.push((score, name, item));
            }
        }
        hits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        Ok(hits.into_iter().map(|(_, _, item)| item.clone()).collect())
    }

    /// Entries whose window rules match the window `process` / `title` (ADR 0016),
    /// most specific first, then by name.
    pub fn match_window(&self, process: &str, title: &str) -> Result<Vec<Item>, VaultError> {
        let mut hits: Vec<(u32, String, Item)> = self
            .list()?
            .into_iter()
            .filter(|i| i.meta.kind == ItemKind::Entry)
            .filter_map(|i| {
                crate::window::best_score(&i.meta.window_rules, process, title)
                    .map(|score| (score, search::fold(&i.meta.name), i))
            })
            .collect();
        hits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        Ok(hits.into_iter().map(|(_, _, item)| item).collect())
    }

    // ------------------------------------------------------------------ internals

    fn live_row(&self, id: &Id) -> Result<Row, VaultError> {
        match store::load_row(&self.conn, id)? {
            Some(row) if !row.deleted => Ok(row),
            _ => Err(VaultError::ItemNotFound),
        }
    }

    fn item_key(&self, row: &Row) -> Result<SecretKey, VaultError> {
        unwrap_item_key(&self.key, &self.vault_id, &row.id, &row.wrapped_key).map_err(tamper)
    }

    fn seal_meta(
        &self,
        key: &SecretKey,
        id: &Id,
        revision: u64,
        meta: &ItemMeta,
    ) -> Result<Vec<u8>, VaultError> {
        let json = Zeroizing::new(serde_json::to_vec(meta)?);
        Ok(seal(
            key,
            &ad::item_payload(&self.vault_id, id, revision),
            &json,
        )?)
    }

    fn seal_secrets(
        &self,
        key: &SecretKey,
        id: &Id,
        revision: u64,
        secrets: &Secrets,
    ) -> Result<Option<Vec<u8>>, VaultError> {
        if secrets.is_empty() {
            return Ok(None);
        }
        let json = Zeroizing::new(serde_json::to_vec(secrets)?);
        Ok(Some(seal(
            key,
            &ad::item_secrets(&self.vault_id, id, revision),
            &json,
        )?))
    }

    fn decrypt_meta(&self, key: &SecretKey, row: &Row) -> Result<ItemMeta, VaultError> {
        self.decrypt_meta_opt(key, row)?
            .ok_or(VaultError::ItemNotFound)
    }

    /// The item's metadata, or `None` for an authenticated tombstone payload (empty).
    /// The `deleted` column is not authenticated; a tombstone whose flag was flipped back
    /// is still recognized by its payload and never breaks listing the vault (audit A-8).
    fn decrypt_meta_opt(&self, key: &SecretKey, row: &Row) -> Result<Option<ItemMeta>, VaultError> {
        let plain = open(
            key,
            &ad::item_payload(&self.vault_id, &row.id, row.revision),
            &row.payload,
        )
        .map_err(tamper)?;
        if plain.expose().is_empty() {
            return Ok(None);
        }
        serde_json::from_slice(plain.expose())
            .map(Some)
            .map_err(|_| VaultError::Corrupt("item payload is not valid"))
    }

    /// Secrets of a row. `meta` is the row's authenticated metadata: when it names stored
    /// secrets, a missing envelope is tampering, not "no secrets" (audit A-8).
    fn decrypt_secrets(
        &self,
        key: &SecretKey,
        row: &Row,
        meta: &ItemMeta,
    ) -> Result<Secrets, VaultError> {
        let Some(envelope) = &row.secrets else {
            if meta.secret_keys.is_empty() {
                return Ok(Secrets::new());
            }
            return Err(VaultError::Corrupt("item secrets are missing"));
        };
        let plain = open(
            key,
            &ad::item_secrets(&self.vault_id, &row.id, row.revision),
            envelope,
        )
        .map_err(tamper)?;
        serde_json::from_slice(plain.expose())
            .map_err(|_| VaultError::Corrupt("item secrets are not valid"))
    }

    fn check_parent(&self, parent: Option<Id>, moving: Option<Id>) -> Result<(), VaultError> {
        let mut cursor = parent;
        let mut depth = 0;
        while let Some(pid) = cursor {
            if Some(pid) == moving || depth > MAX_DEPTH {
                return Err(VaultError::InvalidParent);
            }
            let folder = self.get(&pid).map_err(|e| match e {
                VaultError::ItemNotFound => VaultError::InvalidParent,
                other => other,
            })?;
            if folder.meta.kind != ItemKind::Folder {
                return Err(VaultError::InvalidParent);
            }
            cursor = folder.meta.parent;
            depth += 1;
        }
        Ok(())
    }
}

fn tamper(e: CryptoError) -> VaultError {
    match e {
        CryptoError::Decrypt | CryptoError::Envelope(_) | CryptoError::KeyLength => {
            VaultError::Corrupt("authentication failed (damaged or tampered data)")
        }
        other => VaultError::Crypto(other),
    }
}

fn check_policy(meta: &ItemMeta, secrets: &Secrets) -> Result<(), VaultError> {
    if meta.kind == ItemKind::Folder && !secrets.is_empty() {
        return Err(VaultError::SecretPolicyViolation);
    }
    if meta.secret_policy == SecretPolicy::Never && !secrets.is_empty() {
        return Err(VaultError::SecretPolicyViolation);
    }
    Ok(())
}

fn folder_path(item: &Item, by_id: &HashMap<Id, &Item>) -> Vec<String> {
    let mut path = Vec::new();
    let mut cursor = item.meta.parent;
    while let Some(pid) = cursor {
        let Some(parent) = by_id.get(&pid) else { break };
        if path.len() >= MAX_DEPTH {
            break;
        }
        path.push(parent.meta.name.clone());
        cursor = parent.meta.parent;
    }
    path.reverse();
    path
}

fn app_data_ad(vault_id: &Id, name: &str) -> kw_crypto::ad::AssociatedData {
    kw_crypto::ad::AssociatedData::new("keyway/v1/app-data")
        .with(vault_id.as_bytes())
        .with(name.as_bytes())
}

fn open_file(path: &Path) -> Result<(Connection, Id), VaultError> {
    if !path.is_file() {
        return Err(VaultError::NotFound);
    }
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(map_open_error)?;
    let app_id: i64 = conn
        .query_row("PRAGMA application_id", [], |r| r.get(0))
        .map_err(map_open_error)?;
    if app_id != APPLICATION_ID {
        return Err(VaultError::NotAVault);
    }
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version != SCHEMA_VERSION {
        return Err(VaultError::UnsupportedSchema(version));
    }
    let suite: i64 = conn
        .query_row(
            "SELECT value FROM meta WHERE key = ?1",
            params![store::META_SUITE],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(VaultError::Corrupt("missing suite"))?;
    if suite != i64::from(kw_crypto::SUITE) {
        return Err(VaultError::Corrupt("unsupported crypto suite"));
    }
    let id_blob: Vec<u8> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = ?1",
            params![store::META_VAULT_ID],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(VaultError::Corrupt("missing vault id"))?;
    Ok((conn, store::id_from_blob(&id_blob)?))
}

fn load_slot(conn: &Connection, kind: SlotKind) -> Result<(Option<Vec<u8>>, Vec<u8>), VaultError> {
    conn.query_row(
        "SELECT kdf, wrapped_key FROM unlock_slot WHERE kind = ?1",
        params![kind as u8],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()?
    .ok_or(VaultError::Corrupt("missing unlock slot"))
}

fn insert_slot(
    conn: &Connection,
    kind: SlotKind,
    kdf: Option<Vec<u8>>,
    wrapped: Vec<u8>,
) -> Result<(), VaultError> {
    let slot_id = Id::generate()?;
    conn.execute(
        "INSERT INTO unlock_slot (slot_id, kind, kdf, wrapped_key) VALUES (?1, ?2, ?3, ?4)",
        params![slot_id.as_bytes().as_slice(), kind as u8, kdf, wrapped],
    )?;
    Ok(())
}

fn replace_slot(
    conn: &Connection,
    kind: SlotKind,
    kdf: Option<Vec<u8>>,
    wrapped: Vec<u8>,
) -> Result<(), VaultError> {
    let changed = conn.execute(
        "UPDATE unlock_slot SET kdf = ?1, wrapped_key = ?2 WHERE kind = ?3",
        params![kdf, wrapped, kind as u8],
    )?;
    if changed == 1 {
        Ok(())
    } else {
        Err(VaultError::Corrupt("missing unlock slot"))
    }
}
