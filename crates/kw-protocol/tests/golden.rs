//! Golden vectors for the team sync protocol (design §8, docs/testing.md).
//!
//! * `tests/golden/kw-protocol/v1.json` (protocol 1): identities, the membership log's
//!   canonical encoding and hash chain. Protocol 2 changed grants, records and invite
//!   codes and tightened the invite rules (security audit 2026-11); the v1 grant,
//!   record and code are no longer accepted, but every encoding protocol 2 kept is
//!   still checked against this file.
//! * `tests/golden/kw-protocol/v2.json` (protocol 2): the same scenario in the current
//!   formats (grant and record with log head, `KWI2` code with genesis anchor, key
//!   commitments in `genesis`, `addUnit` and `rotate`; regenerated in R1 before
//!   protocol 2 was released).
//!
//! These tests only *read* the files. The generator is `#[ignore]`d and refuses to
//! overwrite an existing file. The files are checked by an independent Python
//! implementation (tools/crosscheck).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use kw_crypto::keys::SecretKey;
use kw_protocol::code::{Code, CodeKind, anchor_of};
use kw_protocol::grant::{Grant, LogHistory, Recipient};
use kw_protocol::identity::Identity;
use kw_protocol::log::{Entry, INVITE_KEY_PURPOSE, Op, Role, Scope};
use kw_protocol::record::ItemRecord;
use kw_protocol::{Id, PROTOCOL_VERSION};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdentityVector {
    sign_seed: String,
    enc_seed: String,
    sign_pk: String,
    enc_pk: String,
    user_id: String,
}

/// The common shape of both files; grant and record stay JSON for v1 (old formats).
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vectors<E, G, R> {
    comment: String,
    protocol: u32,
    admin: IdentityVector,
    member: IdentityVector,
    invite_secret: String,
    invite_keys: IdentityVector,
    vault: String,
    entries: Vec<E>,
    entry_signed_bytes: Vec<String>,
    entry_hashes: Vec<String>,
    unit_key: String,
    /// v2: the General key of epoch 0 (its commitment is in the genesis entry).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    general_key: String,
    grant: G,
    record: R,
    record_payload: String,
    record_secrets: String,
    code_text: String,
    code_server: String,
}

fn path(version: u32) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../tests/golden/kw-protocol/v{version}.json"))
}

fn identity_vector(sign: [u8; 32], enc: [u8; 32]) -> (Identity, IdentityVector) {
    let id = Identity::from_seeds(sign, enc);
    let public = id.public();
    let v = IdentityVector {
        sign_seed: hex::encode(sign),
        enc_seed: hex::encode(enc),
        sign_pk: hex::encode(public.sign),
        enc_pk: hex::encode(public.enc),
        user_id: public.user_id().to_string(),
    };
    (id, v)
}

fn seed(hex_text: &str) -> [u8; 32] {
    hex::decode(hex_text).unwrap().try_into().unwrap()
}

#[test]
#[ignore = "generator: run once with --ignored when a new protocol version is frozen"]
fn generate_golden_v2() {
    let target = path(2);
    assert!(!target.exists(), "golden files are never overwritten");

    let vault = Id::from_bytes([0xAA; 16]);
    let unit = Id::from_bytes([0xBB; 16]);
    let excluded = Id::from_bytes([0xDD; 16]);
    let invite = Id::from_bytes([0xCC; 16]);
    let item = Id::from_bytes([0xEE; 16]);
    let (admin, admin_v) = identity_vector([1; 32], [2; 32]);
    let (member, member_v) = identity_vector([4; 32], [5; 32]);
    let secret = [3u8; 32];
    let invite_id = Identity::derive(&secret, INVITE_KEY_PURPOSE);
    let invite_public = invite_id.public();
    let invite_v = IdentityVector {
        sign_seed: String::new(),
        enc_seed: String::new(),
        sign_pk: hex::encode(invite_public.sign),
        enc_pk: hex::encode(invite_public.enc),
        user_id: invite_public.user_id().to_string(),
    };

    let general_key = SecretKey::from_bytes([8; 32]);
    let unit_key = SecretKey::from_bytes([9; 32]);
    let mut entries = Vec::new();
    let push = |history: Option<&mut LogHistory>,
                mut entry: Entry,
                time: i64,
                entries: &mut Vec<Entry>| {
        entry.time = time;
        if let Some(h) = history {
            h.push(entry.clone()).unwrap();
        }
        entries.push(entry);
    };
    let genesis = Entry::new(
        &vault,
        0,
        [0; 32],
        Op::Genesis {
            creator: admin.public(),
            commitment: kw_protocol::key_commitment(
                &vault,
                &kw_protocol::GENERAL_UNIT,
                0,
                &general_key,
            ),
        },
        &admin,
    );
    push(None, genesis, 1000, &mut entries);
    let mut history = LogHistory::new(vault, entries.clone()).unwrap();
    let head = |h: &LogHistory| (h.current().seq + 1, h.current().head);

    let (s, p) = head(&history);
    push(
        Some(&mut history),
        Entry::new(
            &vault,
            s,
            p,
            Op::AddUnit {
                unit,
                commitment: kw_protocol::key_commitment(&vault, &unit, 0, &unit_key),
            },
            &admin,
        ),
        1010,
        &mut entries,
    );
    let (s, p) = head(&history);
    let invite_op = Op::Invite {
        invite,
        keys: invite_public,
        label: b"sealed-name".to_vec(),
        role: Role::Editor,
        scope: Scope::AllExcept {
            units: BTreeSet::from([excluded]),
        },
        expires: 1020 + 7 * 86_400,
    };
    push(
        Some(&mut history),
        Entry::new(&vault, s, p, invite_op, &admin),
        1020,
        &mut entries,
    );
    let (s, p) = head(&history);
    push(
        Some(&mut history),
        Entry::join(&vault, s, p, invite, &member, &invite_id),
        1030,
        &mut entries,
    );

    let grant = Grant::create(
        history.current(),
        unit,
        Recipient::User {
            id: member.user_id(),
        },
        &unit_key,
        &admin,
    )
    .unwrap();
    let payload = br#"{"name":"ESD"}"#;
    let secrets = br#"{"password":"x"}"#;
    let record = ItemRecord::seal(
        history.current(),
        item,
        unit,
        1,
        &unit_key,
        Some((payload, Some(secrets))),
        &member,
    )
    .unwrap();

    let server = "https://kw.example.com";
    let code = Code {
        kind: CodeKind::Invite,
        server: server.into(),
        first: vault,
        second: invite,
        secret: Zeroizing::new(secret),
        anchor: anchor_of(&history.genesis_hash()),
    };

    let vectors = Vectors {
        comment: "Keyway protocol v2 golden vectors. Never edit; see docs/testing.md.".into(),
        protocol: PROTOCOL_VERSION,
        admin: admin_v,
        member: member_v,
        invite_secret: hex::encode(secret),
        invite_keys: invite_v,
        vault: vault.to_string(),
        entry_signed_bytes: entries
            .iter()
            .map(|e| {
                hex::encode(Entry::signed_bytes(
                    &vault, e.seq, &e.prev, &e.author, &e.op,
                ))
            })
            .collect(),
        entry_hashes: entries
            .iter()
            .map(|e| hex::encode(e.hash(&vault)))
            .collect(),
        entries,
        unit_key: hex::encode(unit_key.expose()),
        general_key: hex::encode(general_key.expose()),
        grant,
        record,
        record_payload: String::from_utf8(payload.to_vec()).unwrap(),
        record_secrets: String::from_utf8(secrets.to_vec()).unwrap(),
        code_text: code.to_text().to_string(),
        code_server: server.into(),
    };
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::write(
        &target,
        serde_json::to_string_pretty(&vectors).unwrap() + "\n",
    )
    .unwrap();
}

/// Identities, invite keys and the log's canonical encoding and hash chain.
fn check_common<E, G, R>(v: &Vectors<E, G, R>, mut entry: impl FnMut(&E) -> Option<Entry>) -> Id {
    for iv in [&v.admin, &v.member] {
        let (_, again) = identity_vector(seed(&iv.sign_seed), seed(&iv.enc_seed));
        assert_eq!(
            (&again.sign_pk, &again.enc_pk, &again.user_id),
            (&iv.sign_pk, &iv.enc_pk, &iv.user_id)
        );
    }
    let invite_keys = Identity::derive(&seed(&v.invite_secret), INVITE_KEY_PURPOSE).public();
    assert_eq!(hex::encode(invite_keys.sign), v.invite_keys.sign_pk);
    assert_eq!(hex::encode(invite_keys.enc), v.invite_keys.enc_pk);

    let vault = kw_protocol::wire::parse_id(&v.vault).unwrap();
    for (i, e) in v.entries.iter().enumerate() {
        // Encodings protocol 2 changed are skipped (see the callers).
        let Some(e) = entry(e) else { continue };
        let e = &e;
        assert_eq!(
            hex::encode(Entry::signed_bytes(
                &vault, e.seq, &e.prev, &e.author, &e.op
            )),
            v.entry_signed_bytes[i]
        );
        assert_eq!(hex::encode(e.hash(&vault)), v.entry_hashes[i]);
    }
    vault
}

#[test]
fn smoke_protocol_golden_v1() {
    let v: Vectors<serde_json::Value, serde_json::Value, serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(path(1)).expect("golden file")).unwrap();
    assert_eq!(v.protocol, 1);
    // R1-3 added key commitments to `genesis` and `addUnit`: those two encodings
    // changed; every other entry is still checked byte for byte.
    let mut changed = 0;
    check_common(&v, |e| {
        let parsed = serde_json::from_value::<Entry>(e.clone()).ok();
        if parsed.is_none() {
            assert!(matches!(
                e["op"]["op"].as_str(),
                Some("genesis" | "addUnit")
            ));
            changed += 1;
        }
        parsed
    });
    assert_eq!(changed, 2);
    // Protocol 2 deliberately refuses what changed: a genesis without key commitment,
    // a v1 invite valid for 63 years, a grant and a record without a log head, and a
    // `KWI1` code without anchor.
    assert!(serde_json::from_value::<Entry>(v.entries[0].clone()).is_err());
    assert!(serde_json::from_value::<Grant>(v.grant.clone()).is_err());
    assert!(serde_json::from_value::<ItemRecord>(v.record.clone()).is_err());
    assert!(Code::parse(&v.code_text, CodeKind::Invite).is_err());
}

#[test]
fn smoke_protocol_golden_v2() {
    let v: Vectors<Entry, Grant, ItemRecord> =
        serde_json::from_str(&std::fs::read_to_string(path(2)).expect("golden file")).unwrap();
    assert_eq!(v.protocol, PROTOCOL_VERSION);
    let vault = check_common(&v, |e| Some(e.clone()));
    let history = LogHistory::new(vault, v.entries.clone()).unwrap();

    // The grant verifies and opens with the member's identity.
    let member = Identity::from_seeds(seed(&v.member.sign_seed), seed(&v.member.enc_seed));
    v.grant.verify(&history).unwrap();
    assert_eq!(
        hex::encode(v.grant.open_verified(&history, &member).unwrap().expose()),
        v.unit_key
    );

    // The genesis entry commits to the General key of epoch 0.
    assert_eq!(
        history.commitment(&kw_protocol::GENERAL_UNIT, 0),
        Some(kw_protocol::key_commitment(
            &vault,
            &kw_protocol::GENERAL_UNIT,
            0,
            &SecretKey::from_bytes(seed(&v.general_key))
        ))
    );

    // The record verifies and opens with the unit key.
    v.record.verify(&history).unwrap();
    let opened = v
        .record
        .open(&vault, &SecretKey::from_bytes(seed(&v.unit_key)))
        .unwrap();
    assert_eq!(opened.payload.expose(), v.record_payload.as_bytes());
    assert_eq!(
        opened.secrets.unwrap().expose(),
        v.record_secrets.as_bytes()
    );

    // The code text is unchanged and anchored to the genesis entry.
    let code = Code::parse(&v.code_text, CodeKind::Invite).unwrap();
    assert_eq!(code.server, v.code_server);
    assert_eq!(code.first, vault);
    assert_eq!(hex::encode(code.secret.as_ref()), v.invite_secret);
    assert_eq!(code.anchor, anchor_of(&history.genesis_hash()));
    assert_eq!(code.to_text().as_str(), v.code_text);
}
