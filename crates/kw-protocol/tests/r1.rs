//! Regression tests for the verification round R1 of the 2026-11 security audit
//! (protocol level: R1-1, R1-2, R1-3, R1-11, R1-12). Registered in `smoke/registry.toml`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use kw_crypto::keys::SecretKey;
use kw_protocol::code::canonical_server;
use kw_protocol::grant::{Grant, LogHistory, Recipient};
use kw_protocol::identity::Identity;
use kw_protocol::log::{Entry, INVITE_KEY_PURPOSE, Op, Role, Scope};
use kw_protocol::record::ItemRecord;
use kw_protocol::{GENERAL_UNIT, Id, key_commitment};

struct V {
    id: Id,
    h: LogHistory,
    clock: i64,
}

impl V {
    fn new(admin: &Identity, general: &SecretKey) -> Self {
        let id = Id::generate().unwrap();
        let mut g = Entry::new(
            &id,
            0,
            [0; 32],
            Op::Genesis {
                creator: admin.public(),
                commitment: key_commitment(&id, &GENERAL_UNIT, 0, general),
            },
            admin,
        );
        g.time = 1000;
        Self {
            id,
            h: LogHistory::new(id, vec![g]).unwrap(),
            clock: 1000,
        }
    }

    fn op(&mut self, a: &Identity, op: Op) {
        let s = self.h.current();
        let mut e = Entry::new(&self.id, s.seq + 1, s.head, op, a);
        self.clock += 10;
        e.time = self.clock;
        self.h.push(e).unwrap();
    }

    fn join(&mut self, admin: &Identity, joiner: &Identity, role: Role) -> Id {
        let invite = Id::generate().unwrap();
        let ik = Identity::derive(&[7u8; 32], INVITE_KEY_PURPOSE);
        self.op(
            admin,
            Op::Invite {
                invite,
                keys: ik.public(),
                label: vec![],
                role,
                scope: Scope::All,
                expires: self.clock + 86_400,
            },
        );
        let s = self.h.current();
        let mut e = Entry::join(&self.id, s.seq + 1, s.head, invite, joiner, &ik);
        self.clock += 10;
        e.time = self.clock;
        self.h.push(e).unwrap();
        invite
    }
}

/// R1-1, R1-2: a record and a grant made before their author left stay valid, judged by
/// the rights at the position they name.
#[test]
fn smoke_protocol_r1_rights_at_the_records_position() {
    let admin = Identity::generate().unwrap();
    let bob = Identity::generate().unwrap();
    let general = SecretKey::generate().unwrap();
    let mut v = V::new(&admin, &general);
    let before_join = v.h.current().clone();
    v.join(&admin, &bob, Role::Editor);
    let record = ItemRecord::seal(
        v.h.current(),
        Id::generate().unwrap(),
        GENERAL_UNIT,
        1,
        &general,
        Some((b"{}", None)),
        &bob,
    )
    .unwrap();
    let carol = Identity::generate().unwrap();
    let grant_to_admin = Grant::create(
        v.h.current(),
        GENERAL_UNIT,
        Recipient::User {
            id: admin.user_id(),
        },
        &general,
        &bob,
    )
    .unwrap();
    v.op(
        &bob,
        Op::Remove {
            user: bob.user_id(),
        },
    );
    v.join(&admin, &carol, Role::Viewer);
    record.verify_update(&v.h, None).unwrap();
    grant_to_admin.verify(&v.h).unwrap();
    assert!(grant_to_admin.open_verified(&v.h, &admin).is_ok());
    // The position is part of what the author signed: it cannot be moved elsewhere.
    let mut early = record.clone();
    early.at_seq = before_join.seq;
    early.head = before_join.head;
    assert!(early.verify(&v.h).is_err());
}

/// R1-3: a grant carrying any key other than the one the log commits to is refused,
/// whoever signed it.
#[test]
fn smoke_protocol_r1_grants_checked_against_commitment() {
    let admin = Identity::generate().unwrap();
    let eve = Identity::generate().unwrap();
    let general = SecretKey::generate().unwrap();
    let mut v = V::new(&admin, &general);
    v.join(&admin, &eve, Role::Editor);
    let new_key = SecretKey::generate().unwrap();
    v.op(
        &admin,
        Op::Rotate {
            unit: GENERAL_UNIT,
            epoch: 1,
            commitment: key_commitment(&v.id, &GENERAL_UNIT, 1, &new_key),
        },
    );
    let to_admin = Recipient::User {
        id: admin.user_id(),
    };
    let fake = SecretKey::generate().unwrap();
    let bad = Grant::create(v.h.current(), GENERAL_UNIT, to_admin, &fake, &eve).unwrap();
    bad.verify(&v.h).unwrap();
    assert!(bad.open_verified(&v.h, &admin).is_err());
    let good = Grant::create(v.h.current(), GENERAL_UNIT, to_admin, &new_key, &eve).unwrap();
    assert_eq!(
        good.open_verified(&v.h, &admin).unwrap().expose(),
        new_key.expose()
    );
    assert_eq!(v.h.key_origin(&GENERAL_UNIT, 1), Some(admin.user_id()));
}

/// R1-11: server addresses are compared in one canonical form.
#[test]
fn smoke_protocol_r1_canonical_server() {
    for (given, canonical) in [
        ("https://KW.Example.com", "https://kw.example.com"),
        ("HTTPS://kw.example.com:443/", "https://kw.example.com"),
        (
            "https://kw.example.com:8443/Keyway/",
            "https://kw.example.com:8443/Keyway",
        ),
        ("http://LOCALHOST:80", "http://localhost"),
        ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
    ] {
        assert_eq!(canonical_server(given).unwrap(), canonical);
    }
    for bad in ["http://kw.example.com", "https://user@kw.example.com", "kw"] {
        assert!(canonical_server(bad).is_err(), "{bad}");
    }
}

/// R1-12: replaying a large log is linear (it used to copy the whole state per entry:
/// 2,000 invites with 1 KiB labels and 3,000 renames took seconds).
#[test]
fn smoke_protocol_r1_replay_is_linear() {
    let admin = Identity::generate().unwrap();
    let general = SecretKey::generate().unwrap();
    let mut v = V::new(&admin, &general);
    let keys = Identity::generate().unwrap().public();
    let mut entries = v.h.entries().to_vec();
    let mut state = v.h.current().clone();
    for i in 0..5_000u64 {
        let op = if i < 2_000 {
            Op::Invite {
                invite: Id::generate().unwrap(),
                keys,
                label: vec![7; 1024],
                role: Role::Viewer,
                scope: Scope::All,
                expires: 1000 + 86_400,
            }
        } else {
            Op::Name {
                subject: v.id,
                name: vec![1; 1024],
                epoch: 0,
            }
        };
        let mut e = Entry::new(&v.id, state.seq + 1, state.head, op, &admin);
        e.time = 1000;
        state.apply(&e).unwrap();
        entries.push(e);
    }
    let started = std::time::Instant::now();
    v.h = LogHistory::new(v.id, entries).unwrap();
    assert_eq!(v.h.current().seq, 5_000);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
}
