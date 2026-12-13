//! Golden vault files (docs/testing.md).
//!
//! `tests/golden/kw-vault/schema1-draft.kwvault` was written by this crate. Schema 1 is
//! still a **draft** (unreleased): per the testing policy, draft golden files may be
//! regenerated with reviewer approval until the first Phase 1 release freezes them.
//! After that, they are never edited and every future version must open them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use kw_vault::{KdfParams, RecoveryKey, Vault};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct Expect {
    status: String,
    password: String,
    recovery_text: String,
    entry_name: String,
    entry_path: Vec<String>,
    entry_field_sid: String,
    entry_secret: String,
    item_count: usize,
}

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden/kw-vault")
}

fn copy_to_temp(tmp: &tempfile::TempDir) -> PathBuf {
    // Never open golden files in place: opening switches journal modes and may write.
    let target = tmp.path().join("golden.kwvault");
    std::fs::copy(dir().join("schema1-draft.kwvault"), &target).unwrap();
    target
}

fn expect() -> Expect {
    serde_json::from_str(&std::fs::read_to_string(dir().join("schema1-draft.json")).unwrap())
        .unwrap()
}

#[test]
fn smoke_vault_golden_schema1_opens() {
    let e = expect();
    let tmp = tempfile::tempdir().unwrap();
    let path = copy_to_temp(&tmp);

    for vault in [
        Vault::open_with_password(&path, &e.password).unwrap(),
        Vault::open_with_recovery(&path, &RecoveryKey::parse(&e.recovery_text).unwrap()).unwrap(),
    ] {
        let all = vault.list().unwrap();
        assert_eq!(all.len(), e.item_count);
        let hit = vault.search(&e.entry_name).unwrap().remove(0);
        assert_eq!(hit.meta.name, e.entry_name);
        assert_eq!(vault.path_of(&hit, &all), e.entry_path);
        assert_eq!(hit.meta.field("sid"), Some(e.entry_field_sid.as_str()));
        assert_eq!(
            vault.reveal_secrets(&hit.id).unwrap().get("password"),
            Some(e.entry_secret.as_str())
        );
    }
}

/// `cargo test -p kw-vault --test golden -- --ignored generate_golden_schema1_draft`
#[test]
#[ignore = "generator: run explicitly, only when the golden file does not exist"]
fn generate_golden_schema1_draft() {
    use kw_vault::{ItemMeta, Secrets, templates};

    let target = dir().join("schema1-draft.kwvault");
    assert!(
        !target.exists(),
        "golden files are never overwritten: {}",
        target.display()
    );
    std::fs::create_dir_all(dir()).unwrap();

    let e = Expect {
        status: "unreleased-draft: may be regenerated with reviewer approval until the first Phase 1 release".into(),
        password: "Golden-Şifre-2026".into(),
        recovery_text: String::new(),
        entry_name: "PRD 300".into(),
        entry_path: vec!["SAP".into(), "Örnek A.Ş.".into()],
        entry_field_sid: "P01".into(),
        entry_secret: "Pr0d-Parola!".into(),
        item_count: 4,
    };
    let (mut v, rk) = Vault::create(&target, &e.password, KdfParams::MINIMUM).unwrap();
    let sap = v
        .insert(ItemMeta::folder("SAP", None), Secrets::new())
        .unwrap();
    let cust = v
        .insert(ItemMeta::folder("Örnek A.Ş.", Some(sap)), Secrets::new())
        .unwrap();
    v.insert(
        ItemMeta::entry("PRD 300", Some(cust), templates::SAP_SYSTEM)
            .with_field("username", "SUPPORT")
            .with_field("sid", "P01")
            .with_field("client", "300"),
        Secrets::new().with("password", "Pr0d-Parola!"),
    )
    .unwrap();
    v.insert(
        ItemMeta::entry("Örnek VPN", Some(cust), templates::VPN)
            .with_field("vpnClient", "globalprotect"),
        Secrets::new().with("password", "vpn"),
    )
    .unwrap();
    drop(v);

    let e = Expect {
        recovery_text: rk.to_text().to_string(),
        ..e
    };
    std::fs::write(
        dir().join("schema1-draft.json"),
        serde_json::to_string_pretty(&e).unwrap() + "\n",
    )
    .unwrap();
}
