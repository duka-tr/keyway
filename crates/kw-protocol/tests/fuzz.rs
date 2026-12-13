//! Hostile input never panics (design §9): random text and JSON thrown at every parser
//! and validator a server or client exposes. Registered in `smoke/registry.toml`.

#![allow(clippy::unwrap_used)]

use kw_protocol::Id;
use kw_protocol::code::{Code, CodeKind};
use kw_protocol::grant::{Grant, LogHistory};
use kw_protocol::identity::Identity;
use kw_protocol::log::{Entry, LogState, Op};
use kw_protocol::record::ItemRecord;
use proptest::prelude::*;

fn json_value() -> impl Strategy<Value = serde_json::Value> {
    let leaf = prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::from),
        any::<i64>().prop_map(serde_json::Value::from),
        "[a-f0-9]{0,140}".prop_map(serde_json::Value::from),
        ".{0,40}".prop_map(serde_json::Value::from),
    ];
    leaf.prop_recursive(4, 64, 8, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(serde_json::Value::Array),
            prop::collection::btree_map(
                prop_oneof![
                    Just("op".to_owned()),
                    Just("seq".to_owned()),
                    Just("prev".to_owned()),
                    Just("author".to_owned()),
                    Just("signature".to_owned()),
                    Just("creator".to_owned()),
                    Just("unit".to_owned()),
                    Just("sealed".to_owned()),
                    Just("payload".to_owned()),
                    "[a-zA-Z]{1,8}"
                ],
                inner,
                0..8,
            )
            .prop_map(|m| serde_json::Value::Object(m.into_iter().collect())),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 400, ..ProptestConfig::default() })]

    #[test]
    fn smoke_protocol_fuzz_codes(text in ".{0,300}") {
        let _ = Code::parse(&text, CodeKind::Invite);
        let _ = Code::parse(&text, CodeKind::Device);
        let prefixed = format!("KWI2-{text}");
        let _ = Code::parse(&prefixed, CodeKind::Invite);
    }

    #[test]
    fn smoke_protocol_fuzz_objects(value in json_value(), bytes in prop::collection::vec(any::<u8>(), 0..400)) {
        let vault = Id::from_bytes([7; 16]);
        let _ = serde_json::from_value::<Entry>(value.clone());
        let _ = serde_json::from_value::<Grant>(value.clone());
        let _ = serde_json::from_value::<ItemRecord>(value);
        let _ = serde_json::from_slice::<Vec<Entry>>(&bytes);
        let _ = Identity::from_secret_bytes(&bytes);
        let _ = LogHistory::new(vault, Vec::new());
    }

    #[test]
    fn smoke_protocol_fuzz_log_mutations(byte in any::<u8>(), position in 0usize..2000, seq_shift in 0u64..4) {
        // A valid two-entry log with one byte of its JSON changed, or a sequence shifted:
        // replay must reject or accept, never panic, and never accept a changed signature.
        let admin = Identity::from_seeds([1; 32], [2; 32]);
        let vault = Id::from_bytes([3; 16]);
        let mut genesis = Entry::new(&vault, 0, [0; 32], Op::Genesis { creator: admin.public(), commitment: [0; 32], }, &admin);
        genesis.time = 10;
        let state = LogState::genesis(vault, &genesis).unwrap();
        let mut second = Entry::new(&vault, 1 + seq_shift, state.head, Op::AddUnit { unit: Id::from_bytes([4; 16]), commitment: [0; 32], }, &admin);
        second.time = 20;
        let originals = vec![genesis, second];
        let mut json = serde_json::to_vec(&originals).unwrap();
        let i = position % json.len();
        json[i] = byte;
        if let Ok(entries) = serde_json::from_slice::<Vec<Entry>>(&json)
            && LogState::replay(vault, &entries).is_ok()
        {
            // Accepted only if the change did not alter any value (e.g. hex case). The one
            // exception is by design: `time` is set by the server and not signed; the
            // next entry's hash covers it, so only the head's time can differ.
            let mut accepted = entries;
            if let (Some(head), Some(original)) = (accepted.last_mut(), originals.last()) {
                prop_assert!(head.time >= 10, "time cannot go backwards");
                head.time = original.time;
            }
            prop_assert_eq!(accepted, originals);
        }
    }
}
