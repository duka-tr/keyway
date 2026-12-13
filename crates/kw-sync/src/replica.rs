//! The local copy of a shared vault (design §6.1): one SQLite file holding what the server
//! sent, exactly as received (signed log, encrypted records), the sync cursors, and the
//! unit keys wrapped with a local replica key. Nothing in it is readable without that key
//! (which the app derives from the unlocked personal vault).

use std::path::{Path, PathBuf};

use kw_crypto::ad::AssociatedData;
use kw_crypto::envelope;
use kw_crypto::keys::SecretKey;
use kw_protocol::Id;
use kw_protocol::log::Entry;
use kw_protocol::record::ItemRecord;
use rusqlite::{Connection, OptionalExtension, params};

use crate::SyncError;

const SCHEMA: &str = "1";
const KEY_AD: &str = "keyway/v1/replica/unit-key";

/// A shared vault replica file.
pub struct Replica {
    conn: Connection,
    path: PathBuf,
    key: SecretKey,
    vault: Id,
}

impl std::fmt::Debug for Replica {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Replica({})", self.vault)
    }
}

fn key_ad(vault: &Id, unit: &Id, epoch: u32) -> AssociatedData {
    AssociatedData::new(KEY_AD)
        .with(vault.as_bytes())
        .with(unit.as_bytes())
        .with(&epoch.to_le_bytes())
}

impl Replica {
    fn connect(path: &Path) -> Result<Connection, SyncError> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS log (seq INTEGER PRIMARY KEY, entry TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS keys (unit TEXT NOT NULL, epoch INTEGER NOT NULL, wrapped BLOB NOT NULL, PRIMARY KEY (unit, epoch));
             CREATE TABLE IF NOT EXISTS items (item TEXT PRIMARY KEY, unit TEXT NOT NULL, revision INTEGER NOT NULL, record TEXT NOT NULL);",
        )?;
        Ok(conn)
    }

    /// Create a new replica file (fails if one exists).
    pub fn create(path: &Path, key: SecretKey, vault: Id, server: &str) -> Result<Self, SyncError> {
        if path.exists() {
            return Err(SyncError::Storage);
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|_| SyncError::Storage)?;
        }
        let conn = Self::connect(path)?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('schema', ?1)",
            [SCHEMA],
        )?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('vault', ?1)",
            [vault.to_string()],
        )?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('server', ?1)",
            [server],
        )?;
        Ok(Self {
            conn,
            path: path.to_owned(),
            key,
            vault,
        })
    }

    /// Open an existing replica.
    pub fn open(path: &Path, key: SecretKey) -> Result<Self, SyncError> {
        if !path.exists() {
            return Err(SyncError::NotFound);
        }
        let conn = Self::connect(path)?;
        let get = |k: &str| -> Result<Option<String>, SyncError> {
            Ok(conn
                .query_row("SELECT value FROM meta WHERE key = ?1", [k], |r| r.get(0))
                .optional()?)
        };
        if get("schema")?.as_deref() != Some(SCHEMA) {
            return Err(SyncError::Storage);
        }
        let vault = get("vault")?
            .and_then(|v| kw_protocol::wire::parse_id(&v))
            .ok_or(SyncError::Storage)?;
        Ok(Self {
            conn,
            path: path.to_owned(),
            key,
            vault,
        })
    }

    /// Delete a replica file and its journal files.
    pub fn destroy(self) -> Result<(), SyncError> {
        let path = self.path.clone();
        drop(self);
        for suffix in ["", "-wal", "-shm"] {
            let mut file = path.clone().into_os_string();
            file.push(suffix);
            match std::fs::remove_file(&file) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(SyncError::Storage),
            }
        }
        Ok(())
    }

    /// Vault id.
    pub fn vault(&self) -> Id {
        self.vault
    }

    /// A meta value.
    pub fn meta(&self, key: &str) -> Result<Option<String>, SyncError> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    /// Set a meta value.
    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), SyncError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
        Ok(())
    }

    /// A cursor stored in meta (0 if absent).
    pub fn cursor(&self, name: &str) -> Result<i64, SyncError> {
        Ok(self.meta(name)?.and_then(|v| v.parse().ok()).unwrap_or(0))
    }

    /// All log entries, in order.
    pub fn log(&self) -> Result<Vec<Entry>, SyncError> {
        let mut stmt = self.conn.prepare("SELECT entry FROM log ORDER BY seq")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.map(|r| Ok(serde_json::from_str(&r?)?)).collect()
    }

    /// Append accepted entries.
    pub fn push_log(&self, entries: &[Entry]) -> Result<(), SyncError> {
        for e in entries {
            self.conn.execute(
                "INSERT INTO log (seq, entry) VALUES (?1, ?2)",
                params![
                    i64::try_from(e.seq).map_err(|_| SyncError::Storage)?,
                    serde_json::to_string(e)?
                ],
            )?;
        }
        Ok(())
    }

    /// Store a unit key (wrapped with the replica key).
    pub fn put_key(&self, unit: &Id, epoch: u32, key: &SecretKey) -> Result<(), SyncError> {
        let wrapped = envelope::seal(&self.key, &key_ad(&self.vault, unit, epoch), key.expose())?;
        self.conn.execute(
            "INSERT OR REPLACE INTO keys (unit, epoch, wrapped) VALUES (?1, ?2, ?3)",
            params![unit.to_string(), epoch, wrapped],
        )?;
        Ok(())
    }

    /// All unit keys held.
    pub fn keys(&self) -> Result<Vec<(Id, u32, SecretKey)>, SyncError> {
        let mut stmt = self.conn.prepare("SELECT unit, epoch, wrapped FROM keys")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (unit, epoch, wrapped) = row?;
            let unit = kw_protocol::wire::parse_id(&unit).ok_or(SyncError::Storage)?;
            let plain = envelope::open(&self.key, &key_ad(&self.vault, &unit, epoch), &wrapped)?;
            out.push((unit, epoch, SecretKey::from_slice(plain.expose())?));
        }
        Ok(out)
    }

    /// Store a record if it is newer than the one held.
    pub fn put_record(&self, record: &ItemRecord) -> Result<bool, SyncError> {
        let current: Option<i64> = self
            .conn
            .query_row(
                "SELECT revision FROM items WHERE item = ?1",
                [record.item.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        let revision = i64::try_from(record.revision).map_err(|_| SyncError::Storage)?;
        if current.is_some_and(|c| c >= revision) {
            return Ok(false);
        }
        self.conn.execute(
            "INSERT OR REPLACE INTO items (item, unit, revision, record) VALUES (?1, ?2, ?3, ?4)",
            params![
                record.item.to_string(),
                record.unit.to_string(),
                revision,
                serde_json::to_string(record)?
            ],
        )?;
        Ok(true)
    }

    /// Drop records of a unit (retired unit or lost access).
    pub fn drop_unit(&self, unit: &Id) -> Result<(), SyncError> {
        self.conn
            .execute("DELETE FROM items WHERE unit = ?1", [unit.to_string()])?;
        self.conn
            .execute("DELETE FROM keys WHERE unit = ?1", [unit.to_string()])?;
        Ok(())
    }

    /// All records held.
    pub fn records(&self) -> Result<Vec<ItemRecord>, SyncError> {
        let mut stmt = self.conn.prepare("SELECT record FROM items")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.map(|r| Ok(serde_json::from_str(&r?)?)).collect()
    }

    /// One record.
    pub fn record(&self, item: &Id) -> Result<Option<ItemRecord>, SyncError> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT record FROM items WHERE item = ?1",
                [item.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        json.map(|j| Ok(serde_json::from_str(&j)?)).transpose()
    }
}
