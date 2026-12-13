//! Property tests: invariants over generated inputs.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use kw_crypto::ad::AssociatedData;
use kw_crypto::envelope::{Envelope, open, seal};
use kw_crypto::keys::SecretKey;
use kw_crypto::recovery::RecoveryKey;
use proptest::prelude::*;

fn key_from(bytes: [u8; 32]) -> SecretKey {
    SecretKey::from_bytes(bytes)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn seal_open_roundtrip(key in any::<[u8; 32]>(), ad in proptest::collection::vec(any::<u8>(), 0..64),
                           msg in proptest::collection::vec(any::<u8>(), 0..512)) {
        let key = key_from(key);
        let ad = AssociatedData::new("prop").with(&ad);
        let env = seal(&key, &ad, &msg).unwrap();
        let plain = open(&key, &ad, &env).unwrap();
        prop_assert_eq!(plain.expose(), msg.as_slice());
    }

    #[test]
    fn any_single_bit_flip_is_rejected(key in any::<[u8; 32]>(), msg in proptest::collection::vec(any::<u8>(), 0..128),
                                       pos in any::<prop::sample::Index>(), bit in 0u8..8) {
        let key = key_from(key);
        let ad = AssociatedData::new("prop");
        let mut env = seal(&key, &ad, &msg).unwrap();
        let i = pos.index(env.len());
        env[i] ^= 1 << bit;
        prop_assert!(open(&key, &ad, &env).is_err());
    }

    #[test]
    fn wrong_ad_is_rejected(key in any::<[u8; 32]>(), a in proptest::collection::vec(any::<u8>(), 0..32),
                            b in proptest::collection::vec(any::<u8>(), 0..32)) {
        prop_assume!(a != b);
        let key = key_from(key);
        let env = seal(&key, &AssociatedData::new("prop").with(&a), b"x").unwrap();
        prop_assert!(open(&key, &AssociatedData::new("prop").with(&b), &env).is_err());
    }

    #[test]
    fn envelope_parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..128)) {
        let _ = Envelope::parse(&bytes);
        let _ = open(&key_from([0; 32]), &AssociatedData::new("prop"), &bytes);
    }

    #[test]
    fn recovery_text_roundtrip(key in any::<[u8; 32]>()) {
        let rk = RecoveryKey::from_key(SecretKey::from_bytes(key));
        prop_assert_eq!(RecoveryKey::parse(&rk.to_text()).unwrap(), rk);
    }

    #[test]
    fn recovery_parser_never_panics(text in "\\PC{0,80}") {
        let _ = RecoveryKey::parse(&text);
        let _ = RecoveryKey::parse(&format!("KW1-{text}"));
    }
}
