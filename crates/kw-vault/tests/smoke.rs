//! Smoke tests for kw-vault. Registered in `smoke/registry.toml`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use kw_vault::{
    ItemKind, ItemMeta, KdfParams, RecoveryKey, SecretPolicy, Secrets, Vault, VaultError, templates,
};

const PASSWORD: &str = "Doğru-At-Pil-Zımba-42";

fn vault_path(dir: &tempfile::TempDir) -> PathBuf {
    dir.path().join("test.kwvault")
}

fn create(path: &Path) -> (Vault, RecoveryKey) {
    Vault::create(path, PASSWORD, KdfParams::MINIMUM).unwrap()
}

/// SAP > ACME > DEV-100 (with password) and a VPN entry.
fn populate(vault: &mut Vault) -> kw_vault::ItemId {
    let sap = vault
        .insert(ItemMeta::folder("SAP", None), Secrets::new())
        .unwrap();
    let acme = vault
        .insert(ItemMeta::folder("ACME Holding", Some(sap)), Secrets::new())
        .unwrap();
    let dev = vault
        .insert(
            ItemMeta::entry("DEV 100", Some(acme), templates::SAP_SYSTEM)
                .with_field("username", "DEVELOPER")
                .with_field("sid", "D01")
                .with_field("client", "100"),
            Secrets::new().with("password", "Sup3r-Gizli-Şifre!"),
        )
        .unwrap();
    vault
        .insert(
            ItemMeta::entry("ACME VPN", Some(acme), templates::VPN)
                .with_field("vpnClient", "forticlient"),
            Secrets::new().with("password", "vpn-pass-123"),
        )
        .unwrap();
    dev
}

#[test]
fn smoke_vault_window_rules_match() {
    use kw_vault::WindowRule;
    let dir = tempfile::tempdir().unwrap();
    let path = vault_path(&dir);
    let (mut vault, _) = create(&path);
    let rule = |process: Option<&str>, title: Option<&str>| WindowRule {
        process: process.map(str::to_owned),
        title: title.map(str::to_owned),
    };
    let mut abd = ItemMeta::entry("ABD 100", None, templates::SAP_SYSTEM);
    abd.window_rules = vec![rule(Some("saplogon.exe"), Some("ABD*"))];
    let mut any_sap = ItemMeta::entry("Genel SAP", None, templates::SAP_SYSTEM);
    any_sap.window_rules = vec![rule(Some("saplogon"), None)];
    let mut portal = ItemMeta::entry("Müşteri Portalı", None, templates::WEB);
    portal.window_rules = vec![rule(None, Some("portal"))];
    for meta in [abd, any_sap, portal] {
        vault.insert(meta, Secrets::new()).unwrap();
    }
    vault
        .insert(
            ItemMeta::entry("Kuralsız", None, templates::GENERIC),
            Secrets::new(),
        )
        .unwrap();
    drop(vault);

    // Rules survive encryption and reopening.
    let vault = Vault::open_with_password(&path, PASSWORD).unwrap();
    let names = |process: &str, title: &str| -> Vec<String> {
        vault
            .match_window(process, title)
            .unwrap()
            .into_iter()
            .map(|i| i.meta.name)
            .collect()
    };
    assert_eq!(
        names("SAPLOGON.EXE", "ABD (1) 100"),
        ["ABD 100", "Genel SAP"]
    );
    assert_eq!(names("saplogon.exe", "QAS"), ["Genel SAP"]);
    assert_eq!(names("msedge.exe", "Giriş · PORTAL"), ["Müşteri Portalı"]);
    assert!(names("notepad.exe", "Untitled").is_empty());
}

#[test]
fn smoke_vault_create_and_reopen_with_password() {
    let dir = tempfile::tempdir().unwrap();
    let path = vault_path(&dir);
    let (mut vault, _rk) = create(&path);
    let dev = populate(&mut vault);
    drop(vault); // lock

    let vault = Vault::open_with_password(&path, PASSWORD).unwrap();
    let item = vault.get(&dev).unwrap();
    assert_eq!(item.meta.name, "DEV 100");
    assert_eq!(item.meta.field("client"), Some("100"));
    assert_eq!(item.meta.secret_keys, vec!["password".to_owned()]);
    assert_eq!(vault.list().unwrap().len(), 4);
    // Locked vault is a single file: no WAL left behind.
    drop(vault);
    assert!(!dir.path().join("test.kwvault-wal").exists());
}

#[test]
fn smoke_vault_wrong_password_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = vault_path(&dir);
    drop(create(&path));
    assert!(matches!(
        Vault::open_with_password(&path, "doğru-at-pil-zımba-42"),
        Err(VaultError::WrongPassword)
    ));
}

#[test]
fn smoke_vault_recovery_key_unlocks() {
    let dir = tempfile::tempdir().unwrap();
    let path = vault_path(&dir);
    let (mut vault, rk) = create(&path);
    let dev = populate(&mut vault);
    let text = rk.to_text().to_string();
    drop(vault);

    let mut vault = Vault::open_with_recovery(&path, &RecoveryKey::parse(&text).unwrap()).unwrap();
    assert_eq!(
        vault.reveal_secrets(&dev).unwrap().get("password"),
        Some("Sup3r-Gizli-Şifre!")
    );

    // Recover: set a new password, rotate the recovery key (and the vault key).
    let new_rk = vault.rekey("yeni-parola", KdfParams::MINIMUM).unwrap();
    assert_eq!(
        vault.reveal_secrets(&dev).unwrap().get("password"),
        Some("Sup3r-Gizli-Şifre!"),
        "items stay readable after the re-key"
    );
    drop(vault);
    assert!(Vault::open_with_password(&path, "yeni-parola").is_ok());
    assert!(matches!(
        Vault::open_with_password(&path, PASSWORD),
        Err(VaultError::WrongPassword)
    ));
    assert!(matches!(
        Vault::open_with_recovery(&path, &RecoveryKey::parse(&text).unwrap()),
        Err(VaultError::WrongRecoveryKey)
    ));
    assert!(Vault::open_with_recovery(&path, &new_rk).is_ok());
}

#[test]
fn smoke_vault_item_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let (mut vault, _) = create(&vault_path(&dir));
    let dev = populate(&mut vault);

    // Update metadata only: secrets are kept across the revision change.
    let mut meta = vault.get(&dev).unwrap().meta;
    meta.name = "DEV 200".into();
    vault.update(&dev, meta.clone(), None).unwrap();
    let item = vault.get(&dev).unwrap();
    assert_eq!((item.meta.name.as_str(), item.revision), ("DEV 200", 2));
    assert_eq!(
        vault.reveal_secrets(&dev).unwrap().get("password"),
        Some("Sup3r-Gizli-Şifre!")
    );

    // Replace secrets.
    vault
        .update(&dev, meta, Some(Secrets::new().with("password", "rotated")))
        .unwrap();
    assert_eq!(
        vault.reveal_secrets(&dev).unwrap().get("password"),
        Some("rotated")
    );

    // Delete.
    vault.delete(&dev).unwrap();
    assert!(matches!(vault.get(&dev), Err(VaultError::ItemNotFound)));
    assert!(matches!(
        vault.reveal_secrets(&dev),
        Err(VaultError::ItemNotFound)
    ));
    assert_eq!(vault.list().unwrap().len(), 3);
}

#[test]
fn smoke_vault_never_store_policy() {
    let dir = tempfile::tempdir().unwrap();
    let (mut vault, _) = create(&vault_path(&dir));
    let mut meta = ItemMeta::entry("PRD (customer policy)", None, templates::SAP_SYSTEM);
    meta.secret_policy = SecretPolicy::Never;
    assert!(matches!(
        vault.insert(meta.clone(), Secrets::new().with("password", "x")),
        Err(VaultError::SecretPolicyViolation)
    ));
    let id = vault.insert(meta, Secrets::new()).unwrap();
    assert!(vault.reveal_secrets(&id).unwrap().is_empty());
}

#[test]
fn smoke_vault_folder_rules() {
    let dir = tempfile::tempdir().unwrap();
    let (mut vault, _) = create(&vault_path(&dir));
    let a = vault
        .insert(ItemMeta::folder("A", None), Secrets::new())
        .unwrap();
    let b = vault
        .insert(ItemMeta::folder("B", Some(a)), Secrets::new())
        .unwrap();
    let e = vault
        .insert(
            ItemMeta::entry("E", Some(b), templates::GENERIC),
            Secrets::new(),
        )
        .unwrap();

    // Cannot nest under an entry, cannot create cycles, cannot delete non-empty folders.
    assert!(matches!(
        vault.insert(ItemMeta::folder("X", Some(e)), Secrets::new()),
        Err(VaultError::InvalidParent)
    ));
    let mut a_meta = vault.get(&a).unwrap().meta;
    a_meta.parent = Some(b);
    assert!(matches!(
        vault.update(&a, a_meta, None),
        Err(VaultError::InvalidParent)
    ));
    assert!(matches!(vault.delete(&a), Err(VaultError::FolderNotEmpty)));
    assert_eq!(vault.get(&a).unwrap().meta.kind, ItemKind::Folder);
}

#[test]
fn smoke_vault_search_turkish_and_paths() {
    let dir = tempfile::tempdir().unwrap();
    let (mut vault, _) = create(&vault_path(&dir));
    populate(&mut vault);
    let ist = vault
        .insert(ItemMeta::folder("İSTANBUL Ofis", None), Secrets::new())
        .unwrap();
    vault
        .insert(
            ItemMeta::entry("Şirket Portalı", Some(ist), templates::WEB),
            Secrets::new(),
        )
        .unwrap();

    let names = |q: &str| -> Vec<String> {
        vault
            .search(q)
            .unwrap()
            .into_iter()
            .map(|i| i.meta.name)
            .collect()
    };
    assert_eq!(names("acme dev"), vec!["DEV 100"]); // folder path + name
    assert_eq!(names("d01"), vec!["DEV 100"]); // field value (SID)
    assert_eq!(names("istanbul sirket"), vec!["Şirket Portalı"]); // Turkish folding
    assert_eq!(names("acme"), vec!["ACME VPN", "DEV 100"]); // name match ranks first
    assert!(
        names("Sup3r").is_empty(),
        "secrets must never be searchable"
    );
}

/// The vault file must not contain any plaintext: names, fields or secrets.
#[test]
fn smoke_vault_no_plaintext_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let path = vault_path(&dir);
    let (mut vault, _) = create(&path);
    populate(&mut vault);
    drop(vault);

    let bytes = std::fs::read(&path).unwrap();
    for needle in [
        "ACME",
        "Holding",
        "DEV 100",
        "DEVELOPER",
        "D01",
        "Sup3r-Gizli",
        "vpn-pass",
        "forticlient",
        "sap-system",
    ] {
        assert!(
            !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
            "plaintext `{needle}` found in vault file"
        );
    }
}

#[test]
fn smoke_vault_rejects_foreign_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("notes.txt");
    std::fs::write(
        &path,
        "not a vault at all, just some text that is long enough",
    )
    .unwrap();
    assert!(matches!(
        Vault::open_with_password(&path, "x"),
        Err(VaultError::NotAVault)
    ));
    assert!(matches!(
        Vault::open_with_password(&dir.path().join("missing.kwvault"), "x"),
        Err(VaultError::NotFound)
    ));
    let existing = vault_path(&dir);
    drop(create(&existing));
    assert!(matches!(
        Vault::create(&existing, "x", KdfParams::MINIMUM),
        Err(VaultError::AlreadyExists)
    ));
}

#[test]
fn smoke_vault_app_data_encrypted() {
    let dir = tempfile::tempdir().unwrap();
    let path = vault_path(&dir);
    let (mut vault, _) = create(&path);
    assert!(vault.app_data("identity").unwrap().is_none());
    vault
        .put_app_data("identity", b"secret-identity-bytes")
        .unwrap();
    vault.put_app_data("identity", b"replaced").unwrap();
    drop(vault);
    let raw = std::fs::read(&path).unwrap();
    assert!(
        !raw.windows(8).any(|w| w == b"replaced"),
        "app data is encrypted at rest"
    );
    let vault = Vault::open_with_password(&path, PASSWORD).unwrap();
    assert_eq!(
        vault.app_data("identity").unwrap().unwrap().expose(),
        b"replaced"
    );
}

/// Audit A-2: a re-key (password change, recovery) gives the vault a new key, so a
/// retired recovery key plus an old copy of the file cannot open the current file, not
/// even when the old slot is transplanted into it.
#[test]
fn smoke_vault_rekey_revokes_retired_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let path = vault_path(&dir);
    let backup = dir.path().join("backup.kwvault");
    let (mut vault, old_rk) = create(&path);
    let dev = populate(&mut vault);
    vault.put_app_data("identity", b"team-identity").unwrap();
    drop(vault);
    std::fs::copy(&path, &backup).unwrap();

    let mut vault = Vault::open_with_password(&path, PASSWORD).unwrap();
    let new_rk = vault.rekey("Yeni-Parola-2026", KdfParams::MINIMUM).unwrap();
    let later = vault
        .insert(
            ItemMeta::entry("Added later", None, templates::GENERIC),
            Secrets::new().with("password", "after-rotation"),
        )
        .unwrap();
    drop(vault);

    // The current file opens with the new credentials and keeps everything.
    let vault = Vault::open_with_recovery(&path, &new_rk).unwrap();
    assert_eq!(
        vault.reveal_secrets(&dev).unwrap().get("password"),
        Some("Sup3r-Gizli-Şifre!")
    );
    assert_eq!(
        vault.app_data("identity").unwrap().unwrap().expose(),
        b"team-identity"
    );
    drop(vault);
    assert!(Vault::open_with_password(&path, "Yeni-Parola-2026").is_ok());

    // Transplant the retired recovery slot from the backup into a copy of the current file.
    let stolen = dir.path().join("stolen.kwvault");
    std::fs::copy(&path, &stolen).unwrap();
    let old_slot: Vec<u8> = rusqlite::Connection::open(&backup)
        .unwrap()
        .query_row(
            "SELECT wrapped_key FROM unlock_slot WHERE kind = 2",
            [],
            |r| r.get(0),
        )
        .unwrap();
    rusqlite::Connection::open(&stolen)
        .unwrap()
        .execute(
            "UPDATE unlock_slot SET wrapped_key = ?1 WHERE kind = 2",
            rusqlite::params![old_slot],
        )
        .unwrap();
    // The old slot unwraps only the *old* vault key, which opens nothing any more.
    if let Ok(v) = Vault::open_with_recovery(&stolen, &old_rk) {
        assert!(v.reveal_secrets(&later).is_err());
        assert!(v.list().is_err());
    }

    // Also with the old wrapped item keys transplanted: items that existed before the
    // re-key have fresh item keys, so the old ones open nothing current (audit R2-1).
    let old_rows: Vec<(Vec<u8>, Vec<u8>)> = {
        let c = rusqlite::Connection::open(&backup).unwrap();
        let mut stmt = c.prepare("SELECT item_id, wrapped_key FROM item").unwrap();
        stmt.query_map([], |r| Ok((r.get(0).unwrap(), r.get(1).unwrap())))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let c = rusqlite::Connection::open(&stolen).unwrap();
    for (id, wrapped) in old_rows {
        c.execute(
            "UPDATE item SET wrapped_key = ?1 WHERE item_id = ?2",
            rusqlite::params![wrapped, id],
        )
        .unwrap();
    }
    drop(c);
    let v = Vault::open_with_recovery(&stolen, &old_rk).unwrap();
    assert!(v.reveal_secrets(&dev).is_err());
}

/// Audit A-11: creating a vault never leaves a half-written file behind, and
/// `atomically` rolls back every change of a failed batch.
#[test]
fn smoke_vault_create_and_batches_are_atomic() {
    let dir = tempfile::tempdir().unwrap();
    let path = vault_path(&dir);
    let (mut vault, _) = create(&path);
    let leftovers = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".creating-"))
        .count();
    assert_eq!(leftovers, 0, "no temporary file left");

    let folder = vault
        .insert(ItemMeta::folder("F", None), Secrets::new())
        .unwrap();
    let result: Result<(), VaultError> = vault.atomically(|v| {
        v.insert(
            ItemMeta::entry("in batch", Some(folder), templates::GENERIC),
            Secrets::new(),
        )?;
        v.delete(&folder) // fails: the folder is not empty
    });
    assert!(matches!(result, Err(VaultError::FolderNotEmpty)));
    assert_eq!(vault.list().unwrap().len(), 1, "the insert was rolled back");
}

/// Audit R2-4: one damaged row must not make re-keying (password change, recovery)
/// impossible; the readable items are re-keyed, the damaged row stays unreadable.
#[test]
fn smoke_vault_rekey_survives_a_damaged_row() {
    let dir = tempfile::tempdir().unwrap();
    let path = vault_path(&dir);
    let (mut vault, rk) = create(&path);
    let dev = populate(&mut vault);
    let broken = vault
        .insert(
            ItemMeta::entry("Broken", None, templates::GENERIC),
            Secrets::new().with("password", "x"),
        )
        .unwrap();
    drop(vault);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE item SET payload = zeroblob(64) WHERE item_id = ?1",
            rusqlite::params![broken.as_bytes().to_vec()],
        )
        .unwrap();

    let mut vault = Vault::open_with_recovery(&path, &rk).unwrap();
    vault.rekey("Yeni-Parola-2026", KdfParams::MINIMUM).unwrap();
    drop(vault);
    let vault = Vault::open_with_password(&path, "Yeni-Parola-2026").unwrap();
    assert_eq!(
        vault.reveal_secrets(&dev).unwrap().get("password"),
        Some("Sup3r-Gizli-Şifre!")
    );
}
