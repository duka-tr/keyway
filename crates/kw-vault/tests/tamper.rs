//! Tampering with the vault file must be detected, never silently accepted.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use kw_vault::{ItemMeta, KdfParams, Secrets, Vault, VaultError, templates};
use rusqlite::{Connection, params};

const PASSWORD: &str = "tamper-test";

fn setup() -> (
    tempfile::TempDir,
    std::path::PathBuf,
    kw_vault::ItemId,
    kw_vault::ItemId,
) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.kwvault");
    let (mut v, _) = Vault::create(&path, PASSWORD, KdfParams::MINIMUM).unwrap();
    let a = v
        .insert(
            ItemMeta::entry("A", None, templates::GENERIC),
            Secrets::new().with("password", "aaa"),
        )
        .unwrap();
    let b = v
        .insert(
            ItemMeta::entry("B", None, templates::GENERIC),
            Secrets::new().with("password", "bbb"),
        )
        .unwrap();
    drop(v);
    (dir, path, a, b)
}

fn raw(path: &std::path::Path) -> Connection {
    Connection::open(path).unwrap()
}

fn column(conn: &Connection, id: &kw_vault::ItemId, col: &str) -> Vec<u8> {
    conn.query_row(
        &format!("SELECT {col} FROM item WHERE item_id = ?1"),
        params![id.as_bytes().as_slice()],
        |r| r.get(0),
    )
    .unwrap()
}

fn set_column(conn: &Connection, id: &kw_vault::ItemId, col: &str, value: &[u8]) {
    conn.execute(
        &format!("UPDATE item SET {col} = ?1 WHERE item_id = ?2"),
        params![value, id.as_bytes().as_slice()],
    )
    .unwrap();
}

#[test]
fn smoke_vault_tamper_swapped_secrets_detected() {
    let (_dir, path, a, b) = setup();
    {
        let conn = raw(&path);
        // Move B's (validly encrypted) secrets onto A: AD binding must reject it.
        let b_secrets = column(&conn, &b, "secrets");
        set_column(&conn, &a, "secrets", &b_secrets);
    }
    let v = Vault::open_with_password(&path, PASSWORD).unwrap();
    assert!(matches!(v.reveal_secrets(&a), Err(VaultError::Corrupt(_))));
    assert_eq!(v.reveal_secrets(&b).unwrap().get("password"), Some("bbb"));
}

#[test]
fn smoke_vault_tamper_revision_and_bits_detected() {
    let (_dir, path, a, b) = setup();
    {
        let conn = raw(&path);
        conn.execute(
            "UPDATE item SET revision = 5 WHERE item_id = ?1",
            params![a.as_bytes().as_slice()],
        )
        .unwrap();
        let mut payload = column(&conn, &b, "payload");
        let mid = payload.len() / 2;
        payload[mid] ^= 0x40;
        set_column(&conn, &b, "payload", &payload);
    }
    let v = Vault::open_with_password(&path, PASSWORD).unwrap();
    assert!(matches!(v.get(&a), Err(VaultError::Corrupt(_))));
    assert!(matches!(v.get(&b), Err(VaultError::Corrupt(_))));
    assert!(matches!(v.list(), Err(VaultError::Corrupt(_))));
}

#[test]
fn hostile_kdf_params_rejected_before_work() {
    let (_dir, path, _, _) = setup();
    {
        let conn = raw(&path);
        let mut kdf: Vec<u8> = conn
            .query_row("SELECT kdf FROM unlock_slot WHERE kind = 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        // memory_kib = u32::MAX
        kdf[17..21].copy_from_slice(&u32::MAX.to_le_bytes());
        conn.execute(
            "UPDATE unlock_slot SET kdf = ?1 WHERE kind = 1",
            params![kdf],
        )
        .unwrap();
    }
    assert!(matches!(
        Vault::open_with_password(&path, PASSWORD),
        Err(VaultError::Corrupt(_))
    ));
}

#[test]
fn newer_schema_refused() {
    let (_dir, path, _, _) = setup();
    raw(&path).pragma_update(None, "user_version", 2).unwrap();
    assert!(matches!(
        Vault::open_with_password(&path, PASSWORD),
        Err(VaultError::UnsupportedSchema(2))
    ));
}

/// Audit A-8: a stripped `secrets` column is reported, not read as "no secrets"; a
/// tombstone whose (unauthenticated) `deleted` flag is flipped back stays deleted and
/// does not break listing the rest of the vault.
#[test]
fn smoke_vault_tamper_dropped_secrets_and_revived_tombstone() {
    let (_dir, path, a, b) = setup();
    {
        let mut v = Vault::open_with_password(&path, PASSWORD).unwrap();
        v.delete(&b).unwrap();
    }
    {
        let conn = raw(&path);
        conn.execute(
            "UPDATE item SET secrets = NULL WHERE item_id = ?1",
            params![a.as_bytes().as_slice()],
        )
        .unwrap();
        conn.execute(
            "UPDATE item SET deleted = 0 WHERE item_id = ?1",
            params![b.as_bytes().as_slice()],
        )
        .unwrap();
    }
    let v = Vault::open_with_password(&path, PASSWORD).unwrap();
    assert!(matches!(v.reveal_secrets(&a), Err(VaultError::Corrupt(_))));
    let names: Vec<String> = v.list().unwrap().into_iter().map(|i| i.meta.name).collect();
    assert_eq!(names, vec!["A".to_owned()]);
    assert!(matches!(v.get(&b), Err(VaultError::ItemNotFound)));
}
