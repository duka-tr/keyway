//! SQLite layout for schema 1 and low-level row access.

use kw_crypto::ids::Id;
use kw_crypto::kdf::{KdfParams, SALT_LEN, Salt};
use rusqlite::{Connection, OptionalExtension, params};

use crate::VaultError;

/// `PRAGMA application_id` — "KWK1".
pub const APPLICATION_ID: i64 = 0x4B57_4B31;

pub const SCHEMA_SQL: &str = "
CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value ANY NOT NULL
) STRICT;

CREATE TABLE unlock_slot (
  slot_id      BLOB PRIMARY KEY,
  kind         INTEGER NOT NULL UNIQUE,
  kdf          BLOB,
  wrapped_key  BLOB NOT NULL
) STRICT;

CREATE TABLE item (
  item_id      BLOB PRIMARY KEY,
  revision     INTEGER NOT NULL,
  wrapped_key  BLOB NOT NULL,
  payload      BLOB NOT NULL,
  secrets      BLOB,
  updated_at   INTEGER NOT NULL,
  deleted      INTEGER NOT NULL DEFAULT 0
) STRICT;
";

pub const META_VAULT_ID: &str = "vault_id";
pub const META_SUITE: &str = "suite";
pub const META_CREATED_AT: &str = "created_at";

const KDF_ENCODING_V1: u8 = 0x01;
const KDF_BLOB_LEN: usize = 1 + SALT_LEN + 12;

/// Encode password-slot KDF settings: `0x01 | salt (16) | m | t | p` (u32 LE each).
pub fn encode_kdf(salt: &Salt, params: &KdfParams) -> Vec<u8> {
    let mut out = Vec::with_capacity(KDF_BLOB_LEN);
    out.push(KDF_ENCODING_V1);
    out.extend_from_slice(&salt.0);
    out.extend_from_slice(&params.memory_kib.to_le_bytes());
    out.extend_from_slice(&params.iterations.to_le_bytes());
    out.extend_from_slice(&params.parallelism.to_le_bytes());
    out
}

/// Decode KDF settings. Bounds are checked later by `kw-crypto` before any work.
pub fn decode_kdf(blob: &[u8]) -> Result<(Salt, KdfParams), VaultError> {
    if blob.len() != KDF_BLOB_LEN || blob[0] != KDF_ENCODING_V1 {
        return Err(VaultError::Corrupt("unknown KDF encoding"));
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&blob[1..=SALT_LEN]);
    let u32_at = |offset: usize| {
        let mut b = [0u8; 4];
        b.copy_from_slice(&blob[offset..offset + 4]);
        u32::from_le_bytes(b)
    };
    let base = 1 + SALT_LEN;
    Ok((
        Salt(salt),
        KdfParams {
            memory_kib: u32_at(base),
            iterations: u32_at(base + 4),
            parallelism: u32_at(base + 8),
        },
    ))
}

pub fn id_from_blob(blob: &[u8]) -> Result<Id, VaultError> {
    let bytes: [u8; 16] = blob
        .try_into()
        .map_err(|_| VaultError::Corrupt("bad identifier"))?;
    Ok(Id::from_bytes(bytes))
}

/// A raw item row (still encrypted).
pub struct Row {
    pub id: Id,
    pub revision: u64,
    pub wrapped_key: Vec<u8>,
    pub payload: Vec<u8>,
    pub secrets: Option<Vec<u8>>,
    pub updated_at: i64,
    pub deleted: bool,
}

/// Raw column tuple in `ROW_COLUMNS` order.
type RawRow = (Vec<u8>, i64, Vec<u8>, Vec<u8>, Option<Vec<u8>>, i64, i64);

const ROW_COLUMNS: &str = "item_id, revision, wrapped_key, payload, secrets, updated_at, deleted";

fn map_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
    ))
}

fn to_row(raw: RawRow) -> Result<Row, VaultError> {
    let (id, revision, wrapped_key, payload, secrets, updated_at, deleted) = raw;
    Ok(Row {
        id: id_from_blob(&id)?,
        revision: u64::try_from(revision).map_err(|_| VaultError::Corrupt("negative revision"))?,
        wrapped_key,
        payload,
        secrets,
        updated_at,
        deleted: deleted != 0,
    })
}

pub fn load_row(conn: &Connection, id: &Id) -> Result<Option<Row>, VaultError> {
    let sql = format!("SELECT {ROW_COLUMNS} FROM item WHERE item_id = ?1");
    conn.query_row(&sql, params![id.as_bytes().as_slice()], map_row)
        .optional()?
        .map(to_row)
        .transpose()
}

pub fn load_live_rows(conn: &Connection) -> Result<Vec<Row>, VaultError> {
    let sql = format!("SELECT {ROW_COLUMNS} FROM item WHERE deleted = 0");
    let mut stmt = conn.prepare(&sql)?;
    let raw = stmt
        .query_map([], map_row)?
        .collect::<Result<Vec<_>, _>>()?;
    raw.into_iter().map(to_row).collect()
}

pub fn upsert_row(conn: &Connection, row: &Row) -> Result<(), VaultError> {
    let revision =
        i64::try_from(row.revision).map_err(|_| VaultError::Corrupt("revision overflow"))?;
    conn.execute(
        "INSERT INTO item (item_id, revision, wrapped_key, payload, secrets, updated_at, deleted)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(item_id) DO UPDATE SET
           revision = excluded.revision, wrapped_key = excluded.wrapped_key,
           payload = excluded.payload, secrets = excluded.secrets,
           updated_at = excluded.updated_at, deleted = excluded.deleted",
        params![
            row.id.as_bytes().as_slice(),
            revision,
            row.wrapped_key,
            row.payload,
            row.secrets,
            row.updated_at,
            i64::from(row.deleted),
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_blob_roundtrip() {
        let salt = Salt([7; SALT_LEN]);
        let blob = encode_kdf(&salt, &KdfParams::DEFAULT);
        assert_eq!(blob.len(), KDF_BLOB_LEN);
        let (s, p) = decode_kdf(&blob).unwrap();
        assert_eq!(s, salt);
        assert_eq!(p, KdfParams::DEFAULT);
    }

    #[test]
    fn kdf_blob_rejects_garbage() {
        assert!(decode_kdf(&[]).is_err());
        assert!(decode_kdf(&[0x02; KDF_BLOB_LEN]).is_err());
    }
}
