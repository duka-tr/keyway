//! Golden vectors for crypto suite 1 (ADR 0004, docs/testing.md).
//!
//! `tests/golden/kw-crypto/suite1.json` freezes the exact composition of the key
//! hierarchy. These tests only *read* it. The generator below is `#[ignore]`d and refuses
//! to overwrite an existing file: golden files are never edited.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use kw_crypto::ad::{self, SlotKind};
use kw_crypto::envelope::{open, seal_with_nonce};
use kw_crypto::ids::Id;
use kw_crypto::kdf::{INFO_KEK_PASSWORD, KdfParams, Salt, derive_master_key, hkdf_derive};
use kw_crypto::keys::SecretKey;
use kw_crypto::recovery::RecoveryKey;
use kw_crypto::wrap::{unwrap_item_key, unwrap_vault_key, wrap_key};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct Vectors {
    comment: String,
    suite: u8,
    // KDF — the password is stored in NFD form to also freeze NFC normalization.
    password_nfd: String,
    salt: String,
    kdf_memory_kib: u32,
    kdf_iterations: u32,
    kdf_parallelism: u32,
    master_key: String,
    password_kek: String,
    // Recovery
    recovery_key: String,
    recovery_text: String,
    recovery_kek: String,
    // Hierarchy
    vault_id: String,
    item_id: String,
    revision: u64,
    vault_key: String,
    item_key: String,
    password_slot: String,
    recovery_slot: String,
    wrapped_item_key: String,
    payload: String,
    payload_plaintext: String,
}

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden/kw-crypto/suite1.json")
}

fn load() -> Vectors {
    let text = std::fs::read_to_string(path())
        .expect("golden file tests/golden/kw-crypto/suite1.json missing");
    serde_json::from_str(&text).expect("golden file is not valid JSON")
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("invalid hex in golden file")
}

fn key(s: &str) -> SecretKey {
    SecretKey::from_slice(&h(s)).unwrap()
}

fn id(s: &str) -> Id {
    Id::from_bytes(h(s).try_into().unwrap())
}

#[test]
fn smoke_golden_suite1_vectors() {
    let v = load();
    assert_eq!(v.suite, kw_crypto::SUITE);

    let salt = Salt(h(&v.salt).try_into().unwrap());
    let params = KdfParams {
        memory_kib: v.kdf_memory_kib,
        iterations: v.kdf_iterations,
        parallelism: v.kdf_parallelism,
    };
    let master = derive_master_key(&v.password_nfd, &salt, &params).unwrap();
    assert_eq!(
        hex::encode(master.expose()),
        v.master_key,
        "Argon2id composition changed"
    );
    let pw_kek = hkdf_derive(&master, INFO_KEK_PASSWORD);
    assert_eq!(
        hex::encode(pw_kek.expose()),
        v.password_kek,
        "HKDF composition changed"
    );

    let rk = RecoveryKey::from_key(key(&v.recovery_key));
    assert_eq!(
        rk.to_text().as_str(),
        v.recovery_text,
        "recovery text format changed"
    );
    assert_eq!(hex::encode(rk.kek().expose()), v.recovery_kek);

    let vault_id = id(&v.vault_id);
    let item_id = id(&v.item_id);
    let vk =
        unwrap_vault_key(&pw_kek, &vault_id, SlotKind::Password, &h(&v.password_slot)).unwrap();
    assert_eq!(hex::encode(vk.expose()), v.vault_key);
    let vk2 = unwrap_vault_key(
        &rk.kek(),
        &vault_id,
        SlotKind::Recovery,
        &h(&v.recovery_slot),
    )
    .unwrap();
    assert_eq!(vk2, vk);
    let ik = unwrap_item_key(&vk, &vault_id, &item_id, &h(&v.wrapped_item_key)).unwrap();
    assert_eq!(hex::encode(ik.expose()), v.item_key);
    let plain = open(
        &ik,
        &ad::item_payload(&vault_id, &item_id, v.revision),
        &h(&v.payload),
    )
    .unwrap();
    assert_eq!(plain.expose(), v.payload_plaintext.as_bytes());
}

/// Generates the golden file once. Run explicitly:
/// `cargo test -p kw-crypto --test golden -- --ignored generate_golden_suite1`
#[test]
#[ignore = "generator: run explicitly, only when the golden file does not exist"]
fn generate_golden_suite1() {
    let target = path();
    assert!(
        !target.exists(),
        "golden files are never overwritten: {}",
        target.display()
    );

    let password_nfd = "Ac\u{0327}ik-s\u{0327}ifre-2026"; // "Açık-şifre" with decomposed cedillas
    let salt = Salt([0x11; 16]);
    let params = KdfParams::MINIMUM;
    let master = derive_master_key(password_nfd, &salt, &params).unwrap();
    let pw_kek = hkdf_derive(&master, INFO_KEK_PASSWORD);

    let rk_raw: [u8; 32] = core::array::from_fn(|i| i as u8);
    let rk = RecoveryKey::from_key(SecretKey::from_bytes(rk_raw));
    let vault_id = Id::from_bytes([0xA1; 16]);
    let item_id = Id::from_bytes([0xB2; 16]);
    let revision = 7;
    let vault_key = SecretKey::from_bytes([0xC3; 32]);
    let item_key = SecretKey::from_bytes([0xD4; 32]);
    let plaintext = r#"{"type":"entry","name":"ACME DEV","user":"DEVELOPER"}"#;

    let password_slot = seal_with_nonce(
        &pw_kek,
        &ad::vault_key_wrap(&vault_id, SlotKind::Password),
        vault_key.expose(),
        &[0x01; 24],
    )
    .unwrap();
    let recovery_slot = seal_with_nonce(
        &rk.kek(),
        &ad::vault_key_wrap(&vault_id, SlotKind::Recovery),
        vault_key.expose(),
        &[0x02; 24],
    )
    .unwrap();
    let wrapped_item_key = seal_with_nonce(
        &vault_key,
        &ad::item_key_wrap(&vault_id, &item_id),
        item_key.expose(),
        &[0x03; 24],
    )
    .unwrap();
    let payload = seal_with_nonce(
        &item_key,
        &ad::item_payload(&vault_id, &item_id, revision),
        plaintext.as_bytes(),
        &[0x04; 24],
    )
    .unwrap();
    // Sanity: the random-nonce wrap API is compatible with these vectors.
    let _ = wrap_key(
        &pw_kek,
        &ad::vault_key_wrap(&vault_id, SlotKind::Password),
        &vault_key,
    )
    .unwrap();

    let v = Vectors {
        comment:
            "kw-crypto suite 1 golden vectors. FROZEN: never edit; add a new file for a new suite."
                .into(),
        suite: kw_crypto::SUITE,
        password_nfd: password_nfd.into(),
        salt: hex::encode(salt.0),
        kdf_memory_kib: params.memory_kib,
        kdf_iterations: params.iterations,
        kdf_parallelism: params.parallelism,
        master_key: hex::encode(master.expose()),
        password_kek: hex::encode(pw_kek.expose()),
        recovery_key: hex::encode(rk_raw),
        recovery_text: rk.to_text().to_string(),
        recovery_kek: hex::encode(rk.kek().expose()),
        vault_id: vault_id.to_string(),
        item_id: item_id.to_string(),
        revision,
        vault_key: hex::encode(vault_key.expose()),
        item_key: hex::encode(item_key.expose()),
        password_slot: hex::encode(password_slot),
        recovery_slot: hex::encode(recovery_slot),
        wrapped_item_key: hex::encode(wrapped_item_key),
        payload: hex::encode(payload),
        payload_plaintext: plaintext.into(),
    };
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::write(&target, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}
