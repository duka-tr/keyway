//! Smoke tests for kw-crypto. Registered in `smoke/registry.toml`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use kw_crypto::CryptoError;
use kw_crypto::ad::{self, AssociatedData, SlotKind};
use kw_crypto::envelope::{open, seal};
use kw_crypto::ids::Id;
use kw_crypto::kdf::{KdfParams, Salt, derive_master_key, password_kek};
use kw_crypto::keys::SecretKey;
use kw_crypto::recovery::RecoveryKey;
use kw_crypto::wrap::{unwrap_item_key, unwrap_vault_key, wrap_item_key, wrap_vault_key};

#[test]
fn smoke_envelope_roundtrip() {
    let key = SecretKey::generate().unwrap();
    let ad = AssociatedData::new("smoke").with(b"ctx");
    let env = seal(&key, &ad, b"SAP*/Passw0rd!").unwrap();
    assert_eq!(open(&key, &ad, &env).unwrap().expose(), b"SAP*/Passw0rd!");
}

#[test]
fn smoke_envelope_tamper_rejected() {
    let key = SecretKey::generate().unwrap();
    let ad = AssociatedData::new("smoke");
    let mut env = seal(&key, &ad, b"secret").unwrap();
    let last = env.len() - 1;
    env[last] ^= 0x01;
    assert_eq!(open(&key, &ad, &env), Err(CryptoError::Decrypt));
}

#[test]
fn smoke_kdf_derives_stable_master_key() {
    let salt = Salt::generate().unwrap();
    let a = derive_master_key("correct horse", &salt, &KdfParams::MINIMUM).unwrap();
    let b = derive_master_key("correct horse", &salt, &KdfParams::MINIMUM).unwrap();
    let c = derive_master_key("correct horsf", &salt, &KdfParams::MINIMUM).unwrap();
    assert_eq!(a, b);
    assert_ne!(a, c);
}

#[test]
fn smoke_kdf_rejects_hostile_params() {
    let salt = Salt::generate().unwrap();
    let hostile = KdfParams {
        memory_kib: u32::MAX,
        iterations: u32::MAX,
        parallelism: 1,
    };
    assert!(matches!(
        derive_master_key("pw", &salt, &hostile),
        Err(CryptoError::KdfParams(_))
    ));
}

/// Audit A-3: a share package may only ask for about what KeyWay itself writes, so a
/// hostile `.kwx` cannot force a 4 GiB x 64-pass derivation per import attempt.
#[test]
fn smoke_kdf_package_bounds_cap_hostile_packages() {
    KdfParams::DEFAULT.validate_package().unwrap();
    for hostile in [
        KdfParams {
            memory_kib: KdfParams::MAX_MEMORY_KIB,
            ..KdfParams::DEFAULT
        },
        KdfParams {
            iterations: KdfParams::MAX_ITERATIONS,
            ..KdfParams::DEFAULT
        },
        KdfParams {
            parallelism: KdfParams::MAX_PARALLELISM,
            memory_kib: KdfParams::DEFAULT.memory_kib,
            ..KdfParams::DEFAULT
        },
    ] {
        assert!(
            hostile.validate().is_ok(),
            "still a valid vault parameter set"
        );
        assert!(matches!(
            hostile.validate_package(),
            Err(CryptoError::KdfParams(_))
        ));
    }
}

/// Full hierarchy: create a vault with password + recovery slots, store an item,
/// then unlock through each slot and read the item back.
#[test]
fn smoke_key_hierarchy_unlock_paths() {
    let vault_id = Id::generate().unwrap();
    let item_id = Id::generate().unwrap();
    let vault_key = SecretKey::generate().unwrap();
    let salt = Salt::generate().unwrap();
    let params = KdfParams::MINIMUM;

    // Create
    let pw_kek = password_kek("Master-Şifre-1", &salt, &params).unwrap();
    let pw_slot = wrap_vault_key(&pw_kek, &vault_id, SlotKind::Password, &vault_key).unwrap();
    let recovery = RecoveryKey::generate().unwrap();
    let rk_slot =
        wrap_vault_key(&recovery.kek(), &vault_id, SlotKind::Recovery, &vault_key).unwrap();
    let item_key = SecretKey::generate().unwrap();
    let wrapped_item_key = wrap_item_key(&vault_key, &vault_id, &item_id, &item_key).unwrap();
    let payload = seal(
        &item_key,
        &ad::item_payload(&vault_id, &item_id, 1),
        b"{\"user\":\"DEVELOPER\"}",
    )
    .unwrap();

    // Unlock via password
    let kek = password_kek("Master-Şifre-1", &salt, &params).unwrap();
    let vk = unwrap_vault_key(&kek, &vault_id, SlotKind::Password, &pw_slot).unwrap();
    let ik = unwrap_item_key(&vk, &vault_id, &item_id, &wrapped_item_key).unwrap();
    let plain = open(&ik, &ad::item_payload(&vault_id, &item_id, 1), &payload).unwrap();
    assert_eq!(plain.expose(), b"{\"user\":\"DEVELOPER\"}");

    // Unlock via recovery key text
    let parsed = RecoveryKey::parse(&recovery.to_text()).unwrap();
    let vk2 = unwrap_vault_key(&parsed.kek(), &vault_id, SlotKind::Recovery, &rk_slot).unwrap();
    assert_eq!(vk2, vault_key);

    // Wrong password fails
    let bad = password_kek("master-şifre-1", &salt, &params).unwrap();
    assert_eq!(
        unwrap_vault_key(&bad, &vault_id, SlotKind::Password, &pw_slot),
        Err(CryptoError::Decrypt)
    );
}

#[test]
fn smoke_recovery_key_text_roundtrip() {
    let rk = RecoveryKey::generate().unwrap();
    let text = rk.to_text();
    assert!(text.starts_with("KW1-"));
    assert_eq!(RecoveryKey::parse(&text).unwrap(), rk);
}
