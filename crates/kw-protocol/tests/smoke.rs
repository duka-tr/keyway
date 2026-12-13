//! Smoke tests for kw-protocol (design §9). Registered in `smoke/registry.toml`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use kw_crypto::keys::SecretKey;
use kw_protocol::code::{Code, CodeKind};
use kw_protocol::grant::{Grant, LogHistory, Recipient};
use kw_protocol::identity::Identity;
use kw_protocol::log::{Entry, INVITE_KEY_PURPOSE, LogState, Op, Role, Scope};
use kw_protocol::record::ItemRecord;
use kw_protocol::{GENERAL_UNIT, Id, ProtocolError};

const SERVER: &str = "https://kw.example.com";

/// A shared vault as the server would hold it: the log and the grants.
struct Vault {
    id: Id,
    history: LogHistory,
    grants: Vec<Grant>,
    clock: i64,
}

impl Vault {
    fn create(admin: &Identity) -> Self {
        let id = Id::generate().unwrap();
        let mut genesis = Entry::new(
            &id,
            0,
            [0; 32],
            Op::Genesis {
                creator: admin.public(),
                commitment: [0; 32],
            },
            admin,
        );
        genesis.time = 1_000;
        let history = LogHistory::new(id, vec![genesis]).unwrap();
        Self {
            id,
            history,
            grants: Vec::new(),
            clock: 1_000,
        }
    }

    fn state(&self) -> &LogState {
        self.history.current()
    }

    fn next(&self) -> (u64, [u8; 32]) {
        (self.state().seq + 1, self.state().head)
    }

    /// Append like the server: stamp the time, validate, keep.
    fn append(&mut self, mut entry: Entry) -> Result<(), ProtocolError> {
        self.clock += 10;
        entry.time = self.clock;
        self.history.push(entry)
    }

    fn op(&mut self, author: &Identity, op: Op) -> Result<(), ProtocolError> {
        let (seq, prev) = self.next();
        let entry = Entry::new(&self.id, seq, prev, op, author);
        self.append(entry)
    }

    fn grant(
        &mut self,
        unit: Id,
        to: Recipient,
        key: &SecretKey,
        granter: &Identity,
    ) -> Result<(), ProtocolError> {
        let grant = Grant::create(self.state(), unit, to, key, granter)?;
        grant.verify(&self.history)?;
        self.grants.push(grant);
        Ok(())
    }

    /// Unit keys a recipient can open from the grants addressed to it.
    fn keys_for(&self, recipient: Recipient, identity: &Identity) -> Vec<(Id, SecretKey)> {
        self.grants
            .iter()
            .filter(|g| g.recipient == recipient)
            .map(|g| {
                g.verify(&self.history).unwrap();
                (g.unit, g.open(&self.id, identity).unwrap())
            })
            .collect()
    }

    /// Prepare an invite like the admin's app: op + grants for every unit in scope.
    fn invite(
        &mut self,
        admin: &Identity,
        role: Role,
        scope: Scope,
        keys: &[(Id, SecretKey)],
    ) -> Code {
        let invite = Id::generate().unwrap();
        let code = Code::generate(CodeKind::Invite, SERVER, self.id, invite).unwrap();
        let invite_keys = Identity::derive(&code.secret, INVITE_KEY_PURPOSE);
        let expires = self.clock + 7 * 24 * 3600;
        self.op(
            admin,
            Op::Invite {
                invite,
                keys: invite_keys.public(),
                label: b"sealed name".to_vec(),
                role,
                scope,
                expires,
            },
        )
        .unwrap();
        for (unit, key) in keys {
            if self.state().invite_can_access(&invite, unit) {
                self.grant(*unit, Recipient::Invite { id: invite }, key, admin)
                    .unwrap();
            }
        }
        code
    }

    /// Redeem a code like the invitee's app (no admin involved).
    fn join(
        &mut self,
        code_text: &str,
        joiner: &Identity,
    ) -> Result<Vec<(Id, SecretKey)>, ProtocolError> {
        let code = Code::parse(code_text, CodeKind::Invite)?;
        assert_eq!(code.first, self.id);
        let invite_keys = Identity::derive(&code.secret, INVITE_KEY_PURPOSE);
        // Like the app: open the invite's grants while the invite is pending, then join.
        let pending = self
            .state()
            .invites
            .get(&code.second)
            .is_some_and(|i| i.status == kw_protocol::log::InviteStatus::Pending);
        let keys = if pending {
            self.keys_for(Recipient::Invite { id: code.second }, &invite_keys)
        } else {
            Vec::new()
        };
        let (seq, prev) = self.next();
        self.append(Entry::join(
            &self.id,
            seq,
            prev,
            code.second,
            joiner,
            &invite_keys,
        ))?;
        Ok(keys)
    }
}

fn units(ids: &[Id]) -> BTreeSet<Id> {
    ids.iter().copied().collect()
}

#[test]
fn smoke_protocol_invite_join_without_admin_online() {
    let admin = Identity::generate().unwrap();
    let mut vault = Vault::create(&admin);
    let acme = Id::generate().unwrap();
    let beta = Id::generate().unwrap();
    vault
        .op(
            &admin,
            Op::AddUnit {
                unit: acme,
                commitment: [0; 32],
            },
        )
        .unwrap();
    vault
        .op(
            &admin,
            Op::AddUnit {
                unit: beta,
                commitment: [0; 32],
            },
        )
        .unwrap();
    let keys = vec![
        (GENERAL_UNIT, SecretKey::generate().unwrap()),
        (acme, SecretKey::generate().unwrap()),
        (beta, SecretKey::generate().unwrap()),
    ];

    // The admin prepares Dursun (viewer, BETA excluded) and goes offline.
    let code = vault.invite(
        &admin,
        Role::Viewer,
        Scope::AllExcept {
            units: units(&[beta]),
        },
        &keys,
    );
    let text = code.to_text();

    // Dursun enters the code later: he is a member at once, with the invited role and
    // exactly the keys of his scope.
    let dursun = Identity::generate().unwrap();
    let received = vault.join(&text, &dursun).unwrap();
    let got: BTreeSet<Id> = received.iter().map(|(u, _)| *u).collect();
    assert_eq!(got, units(&[GENERAL_UNIT, acme]));
    assert_eq!(vault.state().role(&dursun.user_id()), Some(Role::Viewer));
    for (unit, key) in &received {
        let original = &keys.iter().find(|(u, _)| u == unit).unwrap().1;
        assert_eq!(key, original);
    }

    // The code works once.
    let eve = Identity::generate().unwrap();
    assert_eq!(
        vault.join(&text, &eve).unwrap_err(),
        ProtocolError::Log("invite already used or revoked")
    );
}

#[test]
fn smoke_protocol_excluded_units_stay_sealed() {
    let admin = Identity::generate().unwrap();
    let mut vault = Vault::create(&admin);
    let secret_unit = Id::generate().unwrap();
    vault
        .op(
            &admin,
            Op::AddUnit {
                unit: secret_unit,
                commitment: [0; 32],
            },
        )
        .unwrap();
    let key = SecretKey::generate().unwrap();
    let code = vault.invite(
        &admin,
        Role::Editor,
        Scope::AllExcept {
            units: units(&[secret_unit]),
        },
        &[],
    );
    let member = Identity::generate().unwrap();
    vault.join(&code.to_text(), &member).unwrap();
    let member_id = member.user_id();

    // Nobody can grant the excluded unit to the member, not even an admin.
    let refused = Grant::create(
        vault.state(),
        secret_unit,
        Recipient::User { id: member_id },
        &key,
        &admin,
    );
    assert_eq!(
        refused.unwrap_err(),
        ProtocolError::Forbidden("recipient outside scope")
    );

    // A grant forged for them (e.g. by a malicious server re-labelling) fails verification.
    vault
        .grant(
            secret_unit,
            Recipient::User {
                id: admin.user_id(),
            },
            &key,
            &admin,
        )
        .unwrap();
    let mut forged = vault.grants.last().unwrap().clone();
    forged.recipient = Recipient::User { id: member_id };
    assert!(forged.verify(&vault.history).is_err());

    // A record of the excluded unit cannot be opened without its key.
    let record = ItemRecord::seal(
        vault.state(),
        Id::generate().unwrap(),
        secret_unit,
        1,
        &key,
        Some((b"{}", Some(b"pw"))),
        &admin,
    )
    .unwrap();
    record.verify(&vault.history).unwrap();
    assert!(
        record
            .open(&vault.id, &SecretKey::generate().unwrap())
            .is_err()
    );
}

#[test]
fn smoke_protocol_roles_enforced_on_writes() {
    let admin = Identity::generate().unwrap();
    let mut vault = Vault::create(&admin);
    let unit = Id::generate().unwrap();
    vault
        .op(
            &admin,
            Op::AddUnit {
                unit,
                commitment: [0; 32],
            },
        )
        .unwrap();
    let key = SecretKey::generate().unwrap();
    let viewer_code = vault.invite(&admin, Role::Viewer, Scope::All, &[]);
    let viewer = Identity::generate().unwrap();
    vault.join(&viewer_code.to_text(), &viewer).unwrap();
    let editor_code = vault.invite(&admin, Role::Editor, Scope::All, &[]);
    let editor = Identity::generate().unwrap();
    vault.join(&editor_code.to_text(), &editor).unwrap();

    // Viewers cannot write, editors can write entries but not unit folders.
    let item = Id::generate().unwrap();
    let seal = |who: &Identity, item: Id| {
        ItemRecord::seal(vault.state(), item, unit, 1, &key, Some((b"{}", None)), who)
    };
    assert_eq!(
        seal(&viewer, item).unwrap_err(),
        ProtocolError::Forbidden("role too low")
    );
    let record = seal(&editor, item).unwrap();
    record.verify(&vault.history).unwrap();
    assert_eq!(
        seal(&editor, unit).unwrap_err(),
        ProtocolError::Forbidden("role too low")
    );

    // A viewer's record re-signed as if by them is still refused on verification.
    let mut forged = record.clone();
    forged.author = viewer.user_id();
    assert!(forged.verify(&vault.history).is_err());

    // A tampered payload breaks the signature.
    let mut tampered = record;
    tampered.payload[10] ^= 1;
    assert_eq!(
        tampered.verify(&vault.history).unwrap_err(),
        ProtocolError::Signature
    );

    // Non-admins cannot change membership.
    assert_eq!(
        vault
            .op(
                &editor,
                Op::SetRole {
                    user: editor.user_id(),
                    role: Role::Admin
                }
            )
            .unwrap_err(),
        ProtocolError::Forbidden("role too low")
    );
}

#[test]
fn smoke_protocol_log_rejects_forgery() {
    let admin = Identity::generate().unwrap();
    let mut vault = Vault::create(&admin);
    let stranger = Identity::generate().unwrap();

    // A non-member (e.g. the server itself) cannot append anything.
    assert_eq!(
        vault
            .op(
                &stranger,
                Op::AddUnit {
                    unit: Id::generate().unwrap(),
                    commitment: [0; 32],
                }
            )
            .unwrap_err(),
        ProtocolError::Forbidden("not a member")
    );
    // An entry claiming the admin as author but signed by someone else is rejected.
    let (seq, prev) = vault.next();
    let mut fake = Entry::new(
        &vault.id,
        seq,
        prev,
        Op::AddUnit {
            unit: Id::generate().unwrap(),
            commitment: [0; 32],
        },
        &stranger,
    );
    fake.author = admin.user_id();
    assert_eq!(vault.append(fake).unwrap_err(), ProtocolError::Signature);
    // A join without the invite key's co-signature is rejected.
    let code = vault.invite(&admin, Role::Viewer, Scope::All, &[]);
    let (seq, prev) = vault.next();
    let wrong_keys = Identity::generate().unwrap();
    let joiner = Identity::generate().unwrap();
    let bad_join = Entry::join(&vault.id, seq, prev, code.second, &joiner, &wrong_keys);
    assert_eq!(
        vault.append(bad_join).unwrap_err(),
        ProtocolError::Signature
    );
    // A replayed or reordered entry breaks the chain.
    let old = vault.history.entries()[1].clone();
    assert_eq!(
        vault.append(old).unwrap_err(),
        ProtocolError::Log("broken chain")
    );

    // A whole log with one altered entry does not replay.
    let mut entries = vault.history.entries().to_vec();
    if let Op::Invite { role, .. } = &mut entries[1].op {
        *role = Role::Admin;
    }
    assert!(LogState::replay(vault.id, &entries).is_err());
}

#[test]
fn smoke_protocol_last_admin_and_removal() {
    let admin = Identity::generate().unwrap();
    let mut vault = Vault::create(&admin);
    let a = admin.user_id();
    assert_eq!(
        vault.op(&admin, Op::Remove { user: a }).unwrap_err(),
        ProtocolError::Log("the last admin cannot be removed")
    );
    assert_eq!(
        vault
            .op(
                &admin,
                Op::SetRole {
                    user: a,
                    role: Role::Viewer
                }
            )
            .unwrap_err(),
        ProtocolError::Log("the last admin cannot be demoted")
    );

    // A second admin can remove the creator; admins are equal.
    let code = vault.invite(&admin, Role::Admin, Scope::All, &[]);
    let second = Identity::generate().unwrap();
    vault.join(&code.to_text(), &second).unwrap();
    vault.op(&second, Op::Remove { user: a }).unwrap();
    assert!(vault.state().role(&a).is_none());

    // A removed member can no longer act or receive keys; rotation moves the epoch on.
    assert_eq!(
        vault
            .op(
                &admin,
                Op::AddUnit {
                    unit: Id::generate().unwrap(),
                    commitment: [0; 32],
                }
            )
            .unwrap_err(),
        ProtocolError::Forbidden("not a member")
    );
    let key = SecretKey::generate().unwrap();
    assert!(
        Grant::create(
            vault.state(),
            GENERAL_UNIT,
            Recipient::User { id: a },
            &key,
            &second
        )
        .is_err()
    );
    vault
        .op(
            &second,
            Op::Rotate {
                unit: GENERAL_UNIT,
                epoch: 1,
                commitment: [0; 32],
            },
        )
        .unwrap();
    assert_eq!(vault.state().epoch(&GENERAL_UNIT), 1);
    assert!(
        vault
            .op(
                &second,
                Op::Rotate {
                    unit: GENERAL_UNIT,
                    epoch: 3,
                    commitment: [0; 32],
                }
            )
            .is_err()
    );

    // Members may leave on their own.
    let code = vault.invite(&second, Role::Viewer, Scope::All, &[]);
    let leaver = Identity::generate().unwrap();
    vault.join(&code.to_text(), &leaver).unwrap();
    vault
        .op(
            &leaver,
            Op::Remove {
                user: leaver.user_id(),
            },
        )
        .unwrap();
}

#[test]
fn smoke_protocol_invite_expiry_and_revocation() {
    let admin = Identity::generate().unwrap();
    let mut vault = Vault::create(&admin);
    let code = vault.invite(&admin, Role::Viewer, Scope::All, &[]);
    vault
        .op(
            &admin,
            Op::RevokeInvite {
                invite: code.second,
            },
        )
        .unwrap();
    assert!(
        vault
            .join(&code.to_text(), &Identity::generate().unwrap())
            .is_err()
    );

    let code = vault.invite(&admin, Role::Viewer, Scope::All, &[]);
    vault.clock += 8 * 24 * 3600;
    assert_eq!(
        vault
            .join(&code.to_text(), &Identity::generate().unwrap())
            .unwrap_err(),
        ProtocolError::Log("invite expired")
    );
}

#[test]
fn smoke_protocol_codes_roundtrip_and_detect_typos() {
    let code = Code::generate(
        CodeKind::Device,
        "https://kw.example.com",
        Id::generate().unwrap(),
        Id::generate().unwrap(),
    )
    .unwrap();
    let text = code.to_text();
    assert!(text.starts_with("KWD1-"));
    assert_eq!(
        Code::parse(&text.replace('-', " ").to_lowercase(), CodeKind::Device).unwrap(),
        code
    );
    let mut broken: Vec<char> = text.chars().collect();
    let i = broken.len() / 2;
    broken[i] = if broken[i] == 'A' { 'B' } else { 'A' };
    let broken: String = broken.into_iter().collect();
    assert!(Code::parse(&broken, CodeKind::Device).is_err());
}

#[test]
fn smoke_protocol_records_roundtrip() {
    let admin = Identity::generate().unwrap();
    let vault = Vault::create(&admin);
    let key = SecretKey::generate().unwrap();
    let item = Id::generate().unwrap();
    let record = ItemRecord::seal(
        vault.state(),
        item,
        GENERAL_UNIT,
        1,
        &key,
        Some((br#"{"name":"TST"}"#, Some(br#"{"password":"x"}"#))),
        &admin,
    )
    .unwrap();
    record.verify(&vault.history).unwrap();
    let opened = record.open(&vault.id, &key).unwrap();
    assert_eq!(opened.payload.expose(), br#"{"name":"TST"}"#);
    assert_eq!(opened.secrets.unwrap().expose(), br#"{"password":"x"}"#);

    // Moving a record to another item or revision breaks decryption and the signature.
    let mut moved = record.clone();
    moved.revision = 2;
    assert!(moved.open(&vault.id, &key).is_err());
    assert!(moved.verify(&vault.history).is_err());

    // Transport form is stable JSON.
    let json = serde_json::to_string(&record).unwrap();
    let back: ItemRecord = serde_json::from_str(&json).unwrap();
    assert_eq!(back, record);
}

#[test]
fn smoke_protocol_display_names() {
    let admin = Identity::generate().unwrap();
    let mut vault = Vault::create(&admin);
    let vault_id = vault.id;
    vault
        .op(
            &admin,
            Op::Name {
                subject: vault_id,
                name: b"sealed".to_vec(),
                epoch: 0,
            },
        )
        .unwrap();
    let code = vault.invite(&admin, Role::Viewer, Scope::All, &[]);
    let member = Identity::generate().unwrap();
    vault.join(&code.to_text(), &member).unwrap();
    let m = member.user_id();
    // Members may set their own name, not the vault's or someone else's.
    vault
        .op(
            &member,
            Op::Name {
                subject: m,
                name: b"me".to_vec(),
                epoch: 0,
            },
        )
        .unwrap();
    assert!(
        vault
            .op(
                &member,
                Op::Name {
                    subject: vault_id,
                    name: b"x".to_vec(),
                    epoch: 0
                }
            )
            .is_err()
    );
    assert!(
        vault
            .op(
                &member,
                Op::Name {
                    subject: admin.user_id(),
                    name: b"x".to_vec(),
                    epoch: 0
                }
            )
            .is_err()
    );
    // Names refer to an existing General epoch and a known subject.
    assert!(
        vault
            .op(
                &admin,
                Op::Name {
                    subject: vault_id,
                    name: b"x".to_vec(),
                    epoch: 5
                }
            )
            .is_err()
    );
    assert!(
        vault
            .op(
                &admin,
                Op::Name {
                    subject: Id::generate().unwrap(),
                    name: b"x".to_vec(),
                    epoch: 0
                }
            )
            .is_err()
    );
    assert_eq!(
        vault.state().names.get(&m).map(|(n, _)| n.as_slice()),
        Some(&b"me"[..])
    );
}
