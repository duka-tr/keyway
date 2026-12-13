//! Regression tests for the 2026-11 security audit of the team sync protocol (findings
//! B-1…B-10, C-1, C-3). Each test is an auditor's proof of concept turned around: the
//! attack must now fail. Registered in `smoke/registry.toml`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use kw_crypto::keys::SecretKey;
use kw_protocol::code::{Code, CodeKind, anchor_of, check_server};
use kw_protocol::grant::{Grant, LogHistory, Recipient};
use kw_protocol::identity::Identity;
use kw_protocol::limits::{MAX_INVITE_SECONDS, MAX_LABEL, MAX_SCOPE_UNITS};
use kw_protocol::log::{Entry, INVITE_KEY_PURPOSE, InviteStatus, LogState, Op, Role, Scope};
use kw_protocol::record::ItemRecord;
use kw_protocol::{GENERAL_UNIT, Id, ProtocolError};

struct V {
    id: Id,
    h: LogHistory,
    clock: i64,
}

impl V {
    fn new(admin: &Identity) -> Self {
        let id = Id::generate().unwrap();
        let mut g = Entry::new(
            &id,
            0,
            [0; 32],
            Op::Genesis {
                creator: admin.public(),
                commitment: [0; 32],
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

    fn try_op(&mut self, a: &Identity, op: Op) -> Result<(), ProtocolError> {
        let s = self.h.current();
        let mut e = Entry::new(&self.id, s.seq + 1, s.head, op, a);
        self.clock += 10;
        e.time = self.clock;
        self.h.push(e)
    }

    fn op(&mut self, a: &Identity, op: Op) {
        self.try_op(a, op).unwrap();
    }

    fn invite_op(&self, invite: Id, keys: &Identity, role: Role, scope: Scope) -> Op {
        Op::Invite {
            invite,
            keys: keys.public(),
            label: vec![],
            role,
            scope,
            expires: self.clock + 10 + 86_400,
        }
    }

    fn invite_join(&mut self, admin: &Identity, joiner: &Identity, role: Role, scope: Scope) {
        let invite = Id::generate().unwrap();
        let ik = Identity::derive(&[9u8; 32], INVITE_KEY_PURPOSE);
        let op = self.invite_op(invite, &ik, role, scope);
        self.op(admin, op);
        let s = self.h.current();
        let mut e = Entry::join(&self.id, s.seq + 1, s.head, invite, joiner, &ik);
        self.clock += 10;
        e.time = self.clock;
        self.h.push(e).unwrap();
    }

    /// The state at `seq`, as a removed member could rebuild it from the old log.
    fn state_at(&self, seq: u64) -> LogState {
        LogState::at(self.id, self.h.entries(), seq).unwrap()
    }
}

/// B-1 (as refined in R1-1): records are judged by the rights their author had at the
/// position they name. A removed member's edit made *before* the removal stays valid;
/// what she signs at an old position afterwards is refused once an admin has rotated
/// the unit (new items) or re-encrypted the item (newer position held); and the keys
/// she delivers are checked against the log's commitment.
#[test]
fn smoke_protocol_audit_removed_member_writes_refused() {
    let admin = Identity::generate().unwrap();
    let mallory = Identity::generate().unwrap();
    let mut v = V::new(&admin);
    v.invite_join(&admin, &mallory, Role::Editor, Scope::All);
    let old_seq = v.h.current().seq;
    let old_key = SecretKey::generate().unwrap();
    let item = Id::generate().unwrap();
    // An edit she made while still a member, not yet fetched by anyone.
    let before = ItemRecord::seal(
        &v.state_at(old_seq),
        item,
        GENERAL_UNIT,
        1,
        &old_key,
        Some((br#"{"name":"VPN"}"#, None)),
        &mallory,
    )
    .unwrap();
    v.op(
        &admin,
        Op::Remove {
            user: mallory.user_id(),
        },
    );
    // Until the unit is rotated the edit is accepted, even by a newcomer (R1-1).
    before.verify_update(&v.h, None).unwrap();
    let new_key = SecretKey::generate().unwrap();
    v.op(
        &admin,
        Op::Rotate {
            unit: GENERAL_UNIT,
            epoch: 1,
            commitment: kw_protocol::key_commitment(&v.id, &GENERAL_UNIT, 1, &new_key),
        },
    );
    // Whoever held it keeps accepting it (the admin then re-encrypts it).
    before.verify(&v.h).unwrap();

    // After the rotation, a new item signed at her old position is refused…
    let old_state = v.state_at(old_seq);
    let forged = ItemRecord::seal(
        &old_state,
        Id::generate().unwrap(),
        GENERAL_UNIT,
        99,
        &old_key,
        Some((
            br#"{"name":"VPN","url":"https://evil"}"#,
            Some(br#"{"password":"x"}"#),
        )),
        &mallory,
    )
    .unwrap();
    assert_eq!(
        forged.verify_update(&v.h, None).unwrap_err(),
        ProtocolError::Forbidden("not a member")
    );
    // …and so is a tombstone of an item an admin has re-encrypted since.
    let reencrypted = ItemRecord::seal(
        v.h.current(),
        item,
        GENERAL_UNIT,
        2,
        &new_key,
        Some((br#"{"name":"VPN"}"#, None)),
        &admin,
    )
    .unwrap();
    reencrypted.verify_update(&v.h, Some(&before)).unwrap();
    let tomb =
        ItemRecord::seal(&old_state, item, GENERAL_UNIT, 3, &old_key, None, &mallory).unwrap();
    assert!(tomb.verify_update(&v.h, Some(&reencrypted)).is_err());

    // A key she delivers must match the log's commitment: her own key is refused.
    let grant = Grant::create(
        &old_state,
        GENERAL_UNIT,
        Recipient::User {
            id: admin.user_id(),
        },
        &old_key,
        &mallory,
    )
    .unwrap();
    assert!(grant.open_verified(&v.h, &admin).is_err());
}

/// B-1b (as refined in R1-1): demoting an editor makes the units she could write stale;
/// once an admin rotated them, nothing new signed with her former rights is accepted.
#[test]
fn smoke_protocol_audit_demoted_editor_writes_refused() {
    let admin = Identity::generate().unwrap();
    let eve = Identity::generate().unwrap();
    let mut v = V::new(&admin);
    v.invite_join(&admin, &eve, Role::Editor, Scope::All);
    let old_seq = v.h.current().seq;
    let key = SecretKey::generate().unwrap();
    // Before the demotion her write is fine…
    let before = ItemRecord::seal(
        &v.state_at(old_seq),
        Id::generate().unwrap(),
        GENERAL_UNIT,
        1,
        &key,
        Some((b"{}", None)),
        &eve,
    )
    .unwrap();
    before.verify(&v.h).unwrap();
    v.op(
        &admin,
        Op::SetRole {
            user: eve.user_id(),
            role: Role::Viewer,
        },
    );
    assert!(v.h.current().stale_units.contains(&GENERAL_UNIT));
    v.op(
        &admin,
        Op::Rotate {
            unit: GENERAL_UNIT,
            epoch: 1,
            commitment: [0; 32],
        },
    );
    // …after the demotion and rotation, the same position no longer helps.
    let r = ItemRecord::seal(
        &v.state_at(old_seq),
        Id::generate().unwrap(),
        GENERAL_UNIT,
        1,
        &key,
        Some((b"{}", None)),
        &eve,
    )
    .unwrap();
    assert_eq!(
        r.verify_update(&v.h, None).unwrap_err(),
        ProtocolError::Forbidden("role too low")
    );
}

/// B-2: an editor scoped to General cannot overwrite (or delete) an item of a unit
/// outside her scope by re-labelling it as General; old revisions cannot come back.
#[test]
fn smoke_protocol_audit_unit_moves_need_both_units() {
    let admin = Identity::generate().unwrap();
    let eve = Identity::generate().unwrap();
    let mut v = V::new(&admin);
    let secret_unit = Id::generate().unwrap();
    v.op(
        &admin,
        Op::AddUnit {
            unit: secret_unit,
            commitment: [0; 32],
        },
    );
    v.invite_join(
        &admin,
        &eve,
        Role::Editor,
        Scope::Only {
            units: BTreeSet::new(),
        },
    );
    let key = SecretKey::generate().unwrap();
    let victim_item = Id::generate().unwrap();
    let held = ItemRecord::seal(
        v.h.current(),
        victim_item,
        secret_unit,
        5,
        &key,
        Some((b"{}", None)),
        &admin,
    )
    .unwrap();
    held.verify_update(&v.h, None).unwrap();

    let r = ItemRecord::seal(
        v.h.current(),
        victim_item,
        GENERAL_UNIT,
        50,
        &key,
        None,
        &eve,
    )
    .unwrap();
    // On its own the record is a valid General tombstone…
    r.verify(&v.h).unwrap();
    // …but as the next revision of the Finance item it is refused.
    assert_eq!(
        r.verify_update(&v.h, Some(&held)).unwrap_err(),
        ProtocolError::Forbidden("unit outside scope")
    );
    // An admin may move it; an older revision cannot replace a newer one.
    let older = ItemRecord::seal(
        v.h.current(),
        victim_item,
        secret_unit,
        4,
        &key,
        Some((b"{}", None)),
        &admin,
    )
    .unwrap();
    assert!(older.verify_update(&v.h, Some(&held)).is_err());
    let moved = ItemRecord::seal(
        v.h.current(),
        victim_item,
        GENERAL_UNIT,
        6,
        &key,
        Some((b"{}", None)),
        &admin,
    )
    .unwrap();
    moved.verify_update(&v.h, Some(&held)).unwrap();
}

/// B-3: a server that builds its own log around a real invite (copied public invite
/// keys) no longer passes: the code carries the real genesis anchor.
#[test]
fn smoke_protocol_audit_invite_code_binds_vault() {
    let real_admin = Identity::generate().unwrap();
    let mut real = V::new(&real_admin);
    let code = Code::generate(
        CodeKind::Invite,
        "https://kw.example.com",
        real.id,
        Id::generate().unwrap(),
    )
    .unwrap()
    .with_anchor(anchor_of(&real.h.genesis_hash()));
    let ik = Identity::derive(&code.secret, INVITE_KEY_PURPOSE);
    let op = real.invite_op(code.second, &ik, Role::Editor, Scope::All);
    real.op(&real_admin, op);
    let text = code.to_text();

    // The server forges a log for the same vault id with its own admin.
    let server_admin = Identity::generate().unwrap();
    let mut g = Entry::new(
        &code.first,
        0,
        [0; 32],
        Op::Genesis {
            creator: server_admin.public(),
            commitment: [0; 32],
        },
        &server_admin,
    );
    g.time = 1;
    let fake = LogHistory::new(code.first, vec![g]).unwrap();

    let parsed = Code::parse(&text, CodeKind::Invite).unwrap();
    assert_eq!(parsed.anchor, anchor_of(&real.h.genesis_hash()));
    assert_ne!(parsed.anchor, anchor_of(&fake.genesis_hash()));
}

/// B-4: a record made on a different history (same position, other head) is detected.
#[test]
fn smoke_protocol_audit_fork_detected() {
    let admin = Identity::generate().unwrap();
    let mut a = V::new(&admin);
    // Two continuations of the same log, one shown to each member.
    let mut b = V {
        id: a.id,
        h: a.h.clone(),
        clock: a.clock,
    };
    a.op(
        &admin,
        Op::AddUnit {
            unit: Id::generate().unwrap(),
            commitment: [0; 32],
        },
    );
    b.op(
        &admin,
        Op::AddUnit {
            unit: Id::generate().unwrap(),
            commitment: [0; 32],
        },
    );
    let key = SecretKey::generate().unwrap();
    let r = ItemRecord::seal(
        b.h.current(),
        Id::generate().unwrap(),
        GENERAL_UNIT,
        1,
        &key,
        Some((b"{}", None)),
        &admin,
    )
    .unwrap();
    r.verify(&b.h).unwrap();
    assert_eq!(r.verify(&a.h).unwrap_err(), ProtocolError::Fork);
    let g = Grant::create(
        b.h.current(),
        GENERAL_UNIT,
        Recipient::User {
            id: admin.user_id(),
        },
        &key,
        &admin,
    )
    .unwrap();
    assert_eq!(g.verify(&a.h).unwrap_err(), ProtocolError::Fork);
    // A record from a position not reached yet is refused (fetched again later).
    b.op(
        &admin,
        Op::AddUnit {
            unit: Id::generate().unwrap(),
            commitment: [0; 32],
        },
    );
    let ahead = ItemRecord::seal(
        b.h.current(),
        Id::generate().unwrap(),
        GENERAL_UNIT,
        1,
        &key,
        Some((b"{}", None)),
        &admin,
    )
    .unwrap();
    assert_eq!(
        ahead.verify(&a.h).unwrap_err(),
        ProtocolError::Unknown("sequence")
    );
}

/// B-9: plain HTTP is only allowed to exactly localhost.
#[test]
fn smoke_protocol_audit_server_urls_checked() {
    for bad in [
        "http://localhost.attacker.example",
        "http://127.0.0.1.attacker.example",
        "http://localhost@attacker.example",
        "https://user@kw.example.com",
        "https://kw.example.com?x=1",
        "https://kw.example.com#x",
        "https://:443",
        "http://kw.example.com",
    ] {
        assert!(check_server(bad).is_err(), "{bad}");
    }
    for good in [
        "https://kw.example.com",
        "https://kw.example.com:8443/keyway",
        "http://localhost:8080",
        "http://127.0.0.1:1234",
        "http://[::1]:80",
    ] {
        assert!(check_server(good).is_ok(), "{good}");
    }
}

/// C-1: log entries are bounded (label, scope, invite validity), so a vault admin can
/// no longer blow up the replayed state.
#[test]
fn smoke_protocol_audit_entry_limits() {
    let admin = Identity::generate().unwrap();
    let mut v = V::new(&admin);
    let ik = Identity::generate().unwrap();
    let mut op = v.invite_op(Id::generate().unwrap(), &ik, Role::Viewer, Scope::All);
    if let Op::Invite { label, .. } = &mut op {
        *label = vec![0; MAX_LABEL + 1];
    }
    assert_eq!(
        v.try_op(&admin, op).unwrap_err(),
        ProtocolError::Log("label too large")
    );
    let many: BTreeSet<Id> = (0..=MAX_SCOPE_UNITS)
        .map(|_| Id::generate().unwrap())
        .collect();
    let op = v.invite_op(
        Id::generate().unwrap(),
        &ik,
        Role::Viewer,
        Scope::Only { units: many },
    );
    assert_eq!(
        v.try_op(&admin, op).unwrap_err(),
        ProtocolError::Log("scope too large")
    );
    let mut op = v.invite_op(Id::generate().unwrap(), &ik, Role::Viewer, Scope::All);
    if let Op::Invite { expires, .. } = &mut op {
        *expires = v.clock + 10 + MAX_INVITE_SECONDS + 1;
    }
    assert_eq!(
        v.try_op(&admin, op).unwrap_err(),
        ProtocolError::Log("invite validity")
    );
    let op = v.invite_op(Id::generate().unwrap(), &ik, Role::Viewer, Scope::All);
    v.try_op(&admin, op).unwrap();
}

/// B-7: a departing admin's pending invites lapse, so they receive no new keys.
#[test]
fn smoke_protocol_audit_admin_invites_lapse() {
    let admin = Identity::generate().unwrap();
    let other = Identity::generate().unwrap();
    let mut v = V::new(&admin);
    v.invite_join(&admin, &other, Role::Admin, Scope::All);
    let backdoor = Id::generate().unwrap();
    let ik = Identity::generate().unwrap();
    let op = v.invite_op(backdoor, &ik, Role::Admin, Scope::All);
    v.op(&other, op);
    let key = SecretKey::generate().unwrap();
    let to_invite = Recipient::Invite { id: backdoor };
    Grant::create(v.h.current(), GENERAL_UNIT, to_invite, &key, &admin).unwrap();
    v.op(
        &admin,
        Op::Remove {
            user: other.user_id(),
        },
    );
    assert_eq!(
        v.h.current().invites[&backdoor].status,
        InviteStatus::Revoked
    );
    assert!(Grant::create(v.h.current(), GENERAL_UNIT, to_invite, &key, &admin).is_err());
}

/// B-10: units a removed member could read stay marked until they are rotated, so any
/// admin device can finish an interrupted removal.
#[test]
fn smoke_protocol_audit_stale_units_need_rotation() {
    let admin = Identity::generate().unwrap();
    let bob = Identity::generate().unwrap();
    let mut v = V::new(&admin);
    let acme = Id::generate().unwrap();
    let beta = Id::generate().unwrap();
    v.op(
        &admin,
        Op::AddUnit {
            unit: acme,
            commitment: [0; 32],
        },
    );
    v.op(
        &admin,
        Op::AddUnit {
            unit: beta,
            commitment: [0; 32],
        },
    );
    v.invite_join(
        &admin,
        &bob,
        Role::Editor,
        Scope::AllExcept {
            units: BTreeSet::from([beta]),
        },
    );
    assert!(v.h.current().stale_units.is_empty());
    v.op(
        &admin,
        Op::SetScope {
            user: bob.user_id(),
            scope: Scope::Only {
                units: BTreeSet::new(),
            },
        },
    );
    assert_eq!(v.h.current().stale_units, BTreeSet::from([acme]));
    v.op(
        &admin,
        Op::Remove {
            user: bob.user_id(),
        },
    );
    assert_eq!(
        v.h.current().stale_units,
        BTreeSet::from([acme, GENERAL_UNIT])
    );
    v.op(
        &admin,
        Op::Rotate {
            unit: acme,
            epoch: 1,
            commitment: [0; 32],
        },
    );
    v.op(
        &admin,
        Op::Rotate {
            unit: GENERAL_UNIT,
            epoch: 1,
            commitment: [0; 32],
        },
    );
    assert!(v.h.current().stale_units.is_empty());
}

/// C-3: deleting a vault is a signed admin operation that ends the log.
#[test]
fn smoke_protocol_audit_vault_deletion_is_signed() {
    let admin = Identity::generate().unwrap();
    let eve = Identity::generate().unwrap();
    let mut v = V::new(&admin);
    v.invite_join(&admin, &eve, Role::Organiser, Scope::All);
    assert_eq!(
        v.try_op(&eve, Op::DeleteVault).unwrap_err(),
        ProtocolError::Forbidden("role too low")
    );
    v.op(&admin, Op::DeleteVault);
    assert!(v.h.current().deleted);
    assert_eq!(
        v.try_op(
            &admin,
            Op::AddUnit {
                unit: Id::generate().unwrap(),
                commitment: [0; 32],
            }
        )
        .unwrap_err(),
        ProtocolError::Log("vault deleted")
    );
}
