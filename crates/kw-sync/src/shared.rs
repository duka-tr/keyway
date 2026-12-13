//! A shared vault on this device (design §4, §6): create, join, sync, read and write
//! entries, manage units, invites and members, rotate keys after a removal.
//!
//! Every operation that changes the vault first brings the local copy up to date, then
//! sends a signed change; nothing the server returns is used before it passed the same
//! validation the server applies.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use kw_crypto::ad::AssociatedData;
use kw_crypto::envelope;
use kw_crypto::keys::SecretKey;
use kw_protocol::code::{Code, CodeKind, anchor_of};
use kw_protocol::grant::{Grant, LogHistory, Recipient};
use kw_protocol::identity::{Identity, UserId};
use kw_protocol::log::{Entry, INVITE_KEY_PURPOSE, InviteStatus, LogState, Op, Role, Scope};
use kw_protocol::record::{ItemRecord, may_write};
use kw_protocol::{GENERAL_UNIT, Id, ProtocolError, key_commitment};
use kw_vault::{ItemKind, ItemMeta, Secrets};
use serde::Serialize;

use crate::SyncError;
use crate::client::{Change, IndexEntry, InviteProof, Server};
use crate::replica::Replica;

const NAME_AD: &str = "keyway/v1/shared/name";
const LABEL_AD: &str = "keyway/v1/shared/invite-label";
const MAX_RETRIES: usize = 3;
/// How far above the revision held a refused record may move this device's next
/// revision (R3-6).
const MAX_REVISION_STEP: u64 = 1 << 32;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// What a sync did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncReport {
    /// New log entries.
    pub log: usize,
    /// New keys received.
    pub keys: usize,
    /// Keys delivered to other members or invites.
    pub delivered: usize,
    /// New or changed records.
    pub items: usize,
    /// Repairs done by this admin device (rotations, re-encrypted or re-signed
    /// records, re-sealed names).
    pub repaired: usize,
    /// Repairs that failed this time (someone else changed the record meanwhile, a
    /// write was refused); they are retried on the next sync, and the others went
    /// ahead regardless (R1-1).
    pub repair_failed: usize,
}

/// An entry or folder of a shared vault, decrypted (no secrets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedItem {
    /// Item id.
    pub id: Id,
    /// Unit (top-level folder) it belongs to; General for top-level items.
    pub unit: Id,
    /// Revision.
    pub revision: u64,
    /// Last author.
    pub author: UserId,
    /// Metadata.
    pub meta: ItemMeta,
}

/// A member as shown in the sharing window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberView {
    /// User id.
    pub user: UserId,
    /// Display name (if readable).
    pub name: Option<String>,
    /// Role.
    pub role: Role,
    /// Scope.
    pub scope: Scope,
    /// This device's user.
    pub me: bool,
}

/// An invite as shown in the sharing window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteView {
    /// Invite id.
    pub id: Id,
    /// Name the admin entered.
    pub name: Option<String>,
    /// Role on joining.
    pub role: Role,
    /// Scope on joining.
    pub scope: Scope,
    /// Expiry (unix seconds).
    pub expires: i64,
    /// Status.
    pub status: InviteStatus,
}

/// A change in the admins' report, with names decrypted where possible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportLine {
    /// Unix seconds.
    pub time: i64,
    /// Author's display name (or id).
    pub author: String,
    /// Folder path and item name, if still readable.
    pub item: Option<String>,
    /// `created`, `updated`, `deleted`.
    pub action: String,
    /// The line is the latest change of its item and its author matches the signed
    /// record this device holds. Every other line is only as reported by the server
    /// (security audit B-11).
    pub verified: bool,
}

/// A shared vault on this device.
pub struct SharedVault {
    replica: Replica,
    history: LogHistory,
    keys: HashMap<(Id, u32), SecretKey>,
    me: Identity,
    server: String,
    repairing: bool,
    /// Revisions the server holds that this device refused (per item): a write goes
    /// on top of them instead of failing with a conflict for ever (R1-1).
    refused: HashMap<Id, u64>,
}

impl std::fmt::Debug for SharedVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SharedVault({})", self.id())
    }
}

fn name_ad(vault: &Id, subject: &Id, epoch: u32) -> AssociatedData {
    AssociatedData::new(NAME_AD)
        .with(vault.as_bytes())
        .with(subject.as_bytes())
        .with(&epoch.to_le_bytes())
}

fn label_ad(vault: &Id, invite: &Id) -> AssociatedData {
    AssociatedData::new(LABEL_AD)
        .with(vault.as_bytes())
        .with(invite.as_bytes())
}

impl SharedVault {
    // ------------------------------------------------------------------ lifecycle

    /// Create a new shared vault on `server`, stored locally at `path`.
    pub fn create(
        path: &Path,
        replica_key: SecretKey,
        server: &Server,
        me: Identity,
        name: &str,
        creation_token: Option<&str>,
    ) -> Result<Self, SyncError> {
        server.health()?;
        server.admit_with_token(creation_token);
        let vault = Id::generate()?;
        let general = SecretKey::generate()?;
        let genesis = Entry::new(
            &vault,
            0,
            [0; 32],
            Op::Genesis {
                creator: me.public(),
                commitment: key_commitment(&vault, &GENERAL_UNIT, 0, &general),
            },
            &me,
        );
        let stamped = server
            .create_vault(&vault, &genesis, creation_token)
            .map_err(|e| match e {
                SyncError::NotAdmitted => SyncError::CreationToken,
                other => other,
            })?;
        let history = LogHistory::new(vault, vec![stamped.clone()])?;
        let replica = Replica::create(path, replica_key, vault, server.base())?;
        replica.push_log(&[stamped])?;
        let mut shared = Self {
            replica,
            history,
            keys: HashMap::new(),
            me,
            server: server.base().to_owned(),
            repairing: false,
            refused: HashMap::new(),
        };
        shared.store_key(GENERAL_UNIT, 0, general)?;
        // The vault exists on the server now: a failure from here on must not lose it
        // on this device (R1-13). The next sync delivers the key; the name can be set
        // again from the sharing window.
        let _ = shared.deliver(server);
        let _ = shared.rename(server, name);
        Ok(shared)
    }

    /// Join with an invite code. The vault is usable immediately.
    pub fn join(
        path: &Path,
        replica_key: SecretKey,
        me: Identity,
        device: Identity,
        code_text: &str,
    ) -> Result<(Self, Server), SyncError> {
        let code = Code::parse(code_text, CodeKind::Invite).map_err(|_| SyncError::InvalidCode)?;
        let server = Server::new(&code.server, me.clone(), device)?;
        server.health()?;
        let vault = code.first;
        let invite = code.second;
        let invite_keys = Identity::derive(&code.secret, INVITE_KEY_PURPOSE);
        let proof = InviteProof::new(&vault, invite, &me.user_id(), &invite_keys);
        server.admit_with_invite(&vault, &proof);

        let entries = server
            .read_log(&vault, None, Some(&proof))
            .map_err(|e| match e {
                // A used, revoked or expired invite does not admit a new identity either.
                SyncError::NotMember | SyncError::Unauthorized | SyncError::NotAdmitted => {
                    SyncError::InviteUnusable
                }
                other => other,
            })?;
        let mut history = LogHistory::new(vault, entries)?;
        // The code names the vault by its genesis entry: a log the server made up (its own
        // genesis around a copy of the real invite) is refused (security audit B-3).
        if anchor_of(&history.genesis_hash()) != code.anchor {
            return Err(SyncError::Fork);
        }
        let invite_state = history
            .current()
            .invites
            .get(&invite)
            .ok_or(SyncError::InviteUnusable)?;
        if invite_state.status != InviteStatus::Pending || invite_state.keys != invite_keys.public()
        {
            return Err(SyncError::InviteUnusable);
        }
        // Grants that do not verify or open are skipped, as in `sync`: one grant from a
        // granter who has left, or made at a position not fetched yet, must not make the
        // code useless (R1-2). Members deliver the current keys to the new member anyway.
        let grants = server.read_grants(&vault, 0, Some(&proof))?;
        let mut keys = Vec::new();
        for (_, grant) in &grants {
            match grant.verify(&history) {
                Err(ProtocolError::Fork) => return Err(SyncError::Fork),
                Err(_) => continue,
                Ok(()) => {}
            }
            if let Ok(key) = grant.open_verified(&history, &invite_keys) {
                keys.push((grant.unit, grant.epoch, key));
            }
        }

        // Join (retry if the log moves on meanwhile).
        let mut joined = None;
        for _ in 0..MAX_RETRIES {
            let state = history.current();
            let entry = Entry::join(&vault, state.seq + 1, state.head, invite, &me, &invite_keys);
            match server.append_log(&vault, &entry, Some(&proof)) {
                Ok(stamped) => {
                    joined = Some(stamped);
                    break;
                }
                Err(SyncError::Server(code)) if code == "log_conflict" => {
                    let more =
                        server.read_log(&vault, Some(history.current().seq), Some(&proof))?;
                    for e in more {
                        history.push(e)?;
                    }
                }
                Err(SyncError::Server(code)) if code == "log_rule" => {
                    return Err(SyncError::InviteUnusable);
                }
                Err(e) => return Err(e),
            }
        }
        history.push(joined.ok_or(SyncError::InviteUnusable)?)?;

        let replica = Replica::create(path, replica_key, vault, server.base())?;
        replica.push_log(history.entries())?;
        let mut shared = Self {
            replica,
            history,
            keys: HashMap::new(),
            me,
            server: server.base().to_owned(),
            repairing: false,
            refused: HashMap::new(),
        };
        for (unit, epoch, key) in keys {
            shared.store_key(unit, epoch, key)?;
        }
        shared.sync(&server)?;
        // The name the admin typed in the invite becomes this member's own name entry,
        // sealed with the General key of now: it is re-sealed after every General
        // rotation, so members who join later can read it too (the invite label stays
        // sealed with the key of its time: R3-4). Someone invited again takes the name
        // of the new invite. Joining succeeded regardless.
        if let Some(name) = shared.invite_label(&invite) {
            let subject = shared.me.user_id();
            if shared.open_name(&subject).as_deref() != Some(name.trim()) {
                let _ = shared.set_my_name(&server, &name);
            }
        }
        Ok((shared, server))
    }

    /// Re-create the local copy of a vault this user already belongs to (new device).
    pub fn restore(
        path: &Path,
        replica_key: SecretKey,
        server: &Server,
        me: Identity,
        vault: Id,
    ) -> Result<Self, SyncError> {
        let entries = server.read_log(&vault, None, None)?;
        let history = LogHistory::new(vault, entries)?;
        let replica = Replica::create(path, replica_key, vault, server.base())?;
        replica.push_log(history.entries())?;
        let mut shared = Self {
            replica,
            history,
            keys: HashMap::new(),
            me,
            server: server.base().to_owned(),
            repairing: false,
            refused: HashMap::new(),
        };
        shared.sync(server)?;
        Ok(shared)
    }

    /// Open the local copy (works offline).
    pub fn open(path: &Path, replica_key: SecretKey, me: Identity) -> Result<Self, SyncError> {
        let replica = Replica::open(path, replica_key)?;
        let vault = replica.vault();
        let history = LogHistory::new(vault, replica.log()?)?;
        let server = replica.meta("server")?.ok_or(SyncError::Storage)?;
        let mut keys = HashMap::new();
        for (unit, epoch, key) in replica.keys()? {
            keys.insert((unit, epoch), key);
        }
        Ok(Self {
            replica,
            history,
            keys,
            me,
            server,
            repairing: false,
            refused: HashMap::new(),
        })
    }

    /// Vault id.
    pub fn id(&self) -> Id {
        self.replica.vault()
    }

    /// Server base URL.
    pub fn server_url(&self) -> &str {
        &self.server
    }

    /// The current membership state.
    pub fn state(&self) -> &LogState {
        self.history.current()
    }

    /// This user's role (`None` if no longer a member).
    pub fn my_role(&self) -> Option<Role> {
        self.state().role(&self.me.user_id())
    }

    fn store_key(&mut self, unit: Id, epoch: u32, key: SecretKey) -> Result<bool, SyncError> {
        if self.keys.contains_key(&(unit, epoch)) {
            return Ok(false);
        }
        self.replica.put_key(&unit, epoch, &key)?;
        self.keys.insert((unit, epoch), key);
        Ok(true)
    }

    fn current_key(&self, unit: &Id) -> Result<&SecretKey, SyncError> {
        self.keys
            .get(&(*unit, self.state().epoch(unit)))
            .ok_or(SyncError::KeyMissing)
    }

    /// Delete the local copy (after removal, leaving or deleting the vault).
    fn wipe(self) -> Result<(), SyncError> {
        self.replica.destroy()
    }

    // ------------------------------------------------------------------ sync

    /// Bring the local copy up to date and deliver keys others are waiting for, then (on
    /// an admin's device) finish any interrupted re-keying.
    ///
    /// `Removed` is returned only when the log itself shows this user's signed removal
    /// or the vault's signed deletion; the caller then deletes the local copy. A server
    /// that merely *says* we have no access gets `NotMember`, and the copy is kept
    /// (security audit B-5).
    pub fn sync(&mut self, server: &Server) -> Result<SyncReport, SyncError> {
        let mut report = SyncReport::default();
        let vault = self.id();

        // 1. Log.
        let me = self.me.user_id();
        let reachable_before = self.state().accessible_units(&me);
        let entries = server.read_log(&vault, Some(self.state().seq), None)?;
        let mut accepted = Vec::new();
        for entry in entries {
            if entry.seq <= self.state().seq {
                continue;
            }
            match self.history.push(entry.clone()) {
                Ok(()) => accepted.push(entry),
                Err(e) => {
                    // Keep what was valid; a rewritten history is reported.
                    self.replica.push_log(&accepted)?;
                    self.refetch_if_access_grew(&accepted, &reachable_before)?;
                    return Err(match e {
                        ProtocolError::Log("broken chain") => SyncError::Fork,
                        other => other.into(),
                    });
                }
            }
        }
        self.replica.push_log(&accepted)?;
        report.log = accepted.len();
        if self.my_role().is_none() || self.state().deleted {
            return Err(SyncError::Removed);
        }
        self.refetch_if_access_grew(&accepted, &reachable_before)?;
        // Units retired or no longer in scope: forget their records and keys.
        for unit in self
            .replica
            .records()?
            .iter()
            .map(|r| r.unit)
            .collect::<BTreeSet<_>>()
        {
            if !self.state().can_access(&me, &unit) {
                self.replica.drop_unit(&unit)?;
                self.keys.retain(|(u, _), _| *u != unit);
            }
        }

        // 2. Keys addressed to this user. Each key must match the commitment in the log
        // (R1-3); a bad grant is skipped and the good one, from another granter, used.
        // A refused grant holds the cursor (it is fetched again, B-4) only while its key
        // is still missing and it was not refused by a membership rule: once the key
        // arrived from another grant, a bad one is skipped and no longer downloaded.
        let after = self.replica.cursor("grants")?;
        let mut newest = after;
        let mut first_pending: Option<i64> = None;
        for (cursor, grant) in server.read_grants(&vault, after, None)? {
            newest = newest.max(cursor);
            if self.keys.contains_key(&(grant.unit, grant.epoch)) {
                continue;
            }
            let pending = match grant.verify(&self.history) {
                Err(ProtocolError::Fork) => return Err(SyncError::Fork),
                // Not entitled (any more): final.
                Err(ProtocolError::Forbidden(_)) => false,
                Err(_) => true,
                Ok(()) => match grant.open_verified(&self.history, &self.me) {
                    Ok(key) => {
                        if self.store_key(grant.unit, grant.epoch, key)? {
                            report.keys += 1;
                        }
                        false
                    }
                    Err(_) => true,
                },
            };
            if pending {
                first_pending = Some(first_pending.map_or(cursor, |c| c.min(cursor)));
            }
        }
        let keep = first_pending.map_or(newest, |c| c.saturating_sub(1));
        self.replica.set_meta("grants", &keep.to_string())?;

        // 3. Deliver keys to members and invites that lack them.
        report.delivered = self.deliver(server)?;

        // 4. Records.
        report.items = self.pull_items(server)?;

        // 5. Admins finish interrupted work (B-10).
        if !self.repairing {
            let (done, failed) = self.repair(server)?;
            report.repaired = done;
            report.repair_failed = failed;
        }
        Ok(report)
    }

    /// When `accepted` (log entries just taken in) widened this user's access (scope
    /// widened, promoted to admin): the server only ever served records of the units
    /// reachable at the time, so the records the newly reachable units already held
    /// were skipped. Records and grants are then fetched from the start again; what is
    /// held already is skipped cheaply (R3-1). The cursors are stored at once, so an
    /// interrupted sync still fetches them next time.
    fn refetch_if_access_grew(
        &mut self,
        accepted: &[Entry],
        before: &BTreeSet<Id>,
    ) -> Result<(), SyncError> {
        let me = self.me.user_id();
        let changed_for_me = accepted.iter().any(|e| {
            matches!(&e.op, Op::SetScope { user, .. } | Op::SetRole { user, .. } if *user == me)
        });
        if changed_for_me
            && self
                .state()
                .accessible_units(&me)
                .iter()
                .any(|u| !before.contains(u))
        {
            self.replica.set_meta("items", "0")?;
            self.replica.set_meta("grants", "0")?;
        }
        Ok(())
    }

    /// Fetch and check new records: the same rule as the server (the author's rights at
    /// the record's position, both units for a move, newer than the revision held, made
    /// on our history: B-1, B-2, B-4, R1-1). Returns how many were stored.
    fn pull_items(&mut self, server: &Server) -> Result<usize, SyncError> {
        let vault = self.id();
        let after = self.replica.cursor("items")?;
        let (records, cursor) = server.read_items(&vault, after)?;
        let mut stored = 0;
        let mut first_pending: Option<i64> = None;
        for (position, record) in records {
            let held = self.replica.record(&record.item)?;
            // What this device already has (its own writes echoed back, a record seen
            // before) is not a refusal and does not hold the cursor (R1-5).
            if held.as_ref().is_some_and(|h| h.revision >= record.revision) {
                continue;
            }
            let (valid, by_rule) = match record.verify_update(&self.history, held.as_ref()) {
                Err(ProtocolError::Fork) => return Err(SyncError::Fork),
                // Made at a log position not fetched yet: fetch it again next time.
                Err(ProtocolError::Unknown("sequence")) => {
                    first_pending = Some(first_pending.map_or(position, |c| c.min(position)));
                    continue;
                }
                // Refused by a membership rule: final.
                Err(ProtocolError::Forbidden(_)) => (false, true),
                other => (other.is_ok(), false),
            };
            // Readable records must also decrypt; unreadable units are skipped silently.
            let decrypts = self
                .keys
                .get(&(record.unit, record.epoch))
                .is_none_or(|key| record.deleted || record.open(&vault, key).is_ok());
            if valid && decrypts {
                if self.replica.put_record(&record)? {
                    stored += 1;
                }
                self.refused.remove(&record.item);
            } else {
                // Remember its revision, so that writing this item goes on top of it
                // instead of failing with a conflict for ever. Only a record its author
                // really signed counts, and never far above the revision held: a server
                // cannot push this device's next revision out of range (R3-6).
                if record.signed_by_author(self.state()) {
                    let base = held.as_ref().map_or(0, |h| h.revision);
                    let r = self.refused.entry(record.item).or_insert(0);
                    *r = (*r)
                        .max(record.revision)
                        .min(base.saturating_add(MAX_REVISION_STEP));
                }
                // Damaged or altered (bad signature, does not decrypt): the cursor stays
                // before it, so the good copy is fetched once the server serves it
                // again (B-4). A refusal by a membership rule is final and is not
                // fetched again.
                if !by_rule && (held.is_some() || !record.deleted) {
                    first_pending = Some(first_pending.map_or(position, |c| c.min(position)));
                }
            }
        }
        let keep = first_pending.map_or(cursor, |c| c.saturating_sub(1));
        self.replica.set_meta("items", &keep.to_string())?;
        Ok(stored)
    }

    /// On an admin's device: rotate units someone lost access or rights to (or whose
    /// current key is lost), re-encrypt records still at an old epoch, re-sign records
    /// whose author may no longer write them, and re-seal names after a General
    /// rotation. Every step is idempotent, so any admin device can finish what another
    /// one started, and two admins doing it at once both succeed (R1-4). One record that
    /// cannot be written (changed meanwhile, refused) is skipped and counted; the rest
    /// goes ahead (R1-1). Returns (done, failed).
    fn repair(&mut self, server: &Server) -> Result<(usize, usize), SyncError> {
        if self.my_role() != Some(Role::Admin) {
            return Ok((0, 0));
        }
        self.repairing = true;
        let result = self.repair_inner(server);
        self.repairing = false;
        result
    }

    fn repair_inner(&mut self, server: &Server) -> Result<(usize, usize), SyncError> {
        let mut done = 0;
        let mut failed = 0;
        let state = self.state().clone();
        let mut units: Vec<Id> = state.units.iter().copied().collect();
        units.push(GENERAL_UNIT);

        // a. Units to rotate: someone lost access, or nobody holds the current key.
        let mut rotate: Vec<(Id, u32)> = units
            .iter()
            .filter(|u| state.stale_units.contains(u))
            .map(|u| (*u, state.epoch(u)))
            .collect();
        let missing: Vec<Id> = units
            .iter()
            .copied()
            .filter(|u| {
                !state.stale_units.contains(u) && !self.keys.contains_key(&(*u, state.epoch(u)))
            })
            .collect();
        if !missing.is_empty() {
            let index = server.grant_index(&self.id())?;
            for unit in missing {
                let epoch = state.epoch(&unit);
                if !index.iter().any(|g| g.unit == unit && g.epoch == epoch) {
                    rotate.push((unit, epoch));
                }
            }
        }
        if !rotate.is_empty() {
            // Every record written before the removal is on the server now (it refuses
            // the member's writes after it): take them in before the rotation, so that
            // an edit made just before leaving is re-encrypted, not lost (R1-1).
            self.pull_items(server)?;
        }
        let mut rotated = false;
        for (unit, seen) in rotate {
            let key = SecretKey::generate()?;
            let vault = self.id();
            // Recomputed on every attempt: if another admin rotated meanwhile, there is
            // nothing left to do (R1-4).
            let appended = self.append_with(server, |state| {
                let current = state.epoch(&unit);
                let still = state.unit_exists(&unit) && current == seen;
                still.then(|| Op::Rotate {
                    unit,
                    epoch: current + 1,
                    commitment: key_commitment(&vault, &unit, current + 1, &key),
                })
            })?;
            if appended {
                self.store_key(unit, seen + 1, key)?;
                done += 1;
                rotated = true;
            }
        }
        if rotated {
            self.deliver(server)?;
        }

        // b. Records at an old epoch, or written by someone who may no longer write them.
        let vault = self.id();
        for record in self.replica.records()? {
            let state = self.state();
            if !state.unit_exists(&record.unit) {
                continue;
            }
            let stale_epoch = !record.deleted && record.epoch < state.epoch(&record.unit);
            let unauthorized =
                may_write(state, &record.author, &record.item, &record.unit).is_err();
            if !(stale_epoch || unauthorized)
                || !self
                    .keys
                    .contains_key(&(record.unit, state.epoch(&record.unit)))
            {
                continue;
            }
            let result = if record.deleted {
                self.write(server, record.item, record.unit, None)
            } else {
                let Some(key) = self.keys.get(&(record.unit, record.epoch)) else {
                    continue;
                };
                let Ok(opened) = record.open(&vault, key) else {
                    continue;
                };
                let meta: ItemMeta = serde_json::from_slice(opened.payload.expose())?;
                let secrets: Secrets = match &opened.secrets {
                    Some(s) => serde_json::from_slice(s.expose())?,
                    None => Secrets::new(),
                };
                self.write(server, record.item, record.unit, Some((&meta, &secrets)))
            };
            match result {
                Ok(()) => done += 1,
                // The server is gone or this user lost access: stop, the next sync
                // tells which.
                Err(e @ (SyncError::Offline | SyncError::NotMember | SyncError::Removed)) => {
                    return Err(e);
                }
                // Changed meanwhile (another admin did it, someone edited it), refused:
                // skip this one, go on with the others; the next sync retries.
                Err(_) => failed += 1,
            }
        }

        // c. Names sealed with an old General key.
        let stale_names: Vec<Id> = {
            let state = self.state();
            let general = state.epoch(&GENERAL_UNIT);
            state
                .names
                .iter()
                .filter(|(subject, (_, epoch))| {
                    *epoch < general && (**subject == vault || state.members.contains_key(*subject))
                })
                .map(|(subject, _)| *subject)
                .collect()
        };
        for subject in stale_names {
            let Some(name) = self.open_name(&subject) else {
                continue;
            };
            let Ok((sealed, epoch)) = self.seal_name(&subject, &name) else {
                continue;
            };
            let appended = self.append_with(server, |state| {
                let stale = state.names.get(&subject).is_some_and(|(_, e)| *e < epoch)
                    && state.epoch(&GENERAL_UNIT) == epoch;
                stale.then(|| Op::Name {
                    subject,
                    name: sealed.clone(),
                    epoch,
                })
            });
            match appended {
                Ok(true) => done += 1,
                Ok(false) => {}
                Err(SyncError::Offline) => return Err(SyncError::Offline),
                Err(_) => failed += 1,
            }
        }

        // d. Members known only by their invite label (joined before names were set on
        // joining): the label stays sealed with the General key of its time, which a
        // later member never gets, so the name becomes a name entry (R3-4).
        let unnamed: Vec<(UserId, String)> = {
            let state = self.state();
            state
                .members
                .iter()
                .filter(|(user, _)| !state.names.contains_key(*user))
                .filter_map(|(user, m)| Some((*user, self.invite_label(&m.invite?)?)))
                .collect()
        };
        for (subject, name) in unnamed {
            match self.name_unnamed(server, subject, &name) {
                Ok(true) => done += 1,
                Ok(false) => {}
                Err(SyncError::Offline) => return Err(SyncError::Offline),
                Err(_) => failed += 1,
            }
        }
        Ok((done, failed))
    }

    /// Deliver current unit keys this device holds to every entitled member or pending
    /// invite that has no grant for them yet. Returns how many were delivered.
    ///
    /// A grant counts as delivered only when it comes from this user or from a current
    /// admin. A grant from anyone else may carry a wrong key (the recipient refuses it
    /// against the log's commitment, and nobody else can check it: it is sealed to the
    /// recipient), so this device delivers its own too; the server keeps one grant per
    /// granter (R1-3). That includes the organizer who created a unit: a key that does
    /// not match the commitment from them must not keep everyone else from delivering
    /// the real one (R3-7).
    fn deliver(&mut self, server: &Server) -> Result<usize, SyncError> {
        let state = self.state().clone();
        let me = self.me.user_id();
        let trusted =
            |g: &IndexEntry| g.granter == me || state.role(&g.granter) == Some(Role::Admin);
        let index: BTreeSet<(Id, u32, Recipient)> = server
            .grant_index(&self.id())?
            .into_iter()
            .filter(|g| trusted(g))
            .map(|g| (g.unit, g.epoch, g.recipient))
            .collect();
        let mut units: Vec<Id> = state.units.iter().copied().collect();
        units.push(GENERAL_UNIT);
        let mut recipients: Vec<Recipient> = state
            .members
            .keys()
            .map(|id| Recipient::User { id: *id })
            .collect();
        recipients.extend(
            state
                .invites
                .iter()
                .filter(|(_, i)| i.status == InviteStatus::Pending && i.expires > now())
                .map(|(id, _)| Recipient::Invite { id: *id }),
        );
        let mut grants = Vec::new();
        for unit in units {
            let epoch = state.epoch(&unit);
            let Some(key) = self.keys.get(&(unit, epoch)) else {
                continue;
            };
            for recipient in &recipients {
                if index.contains(&(unit, epoch, *recipient)) {
                    continue;
                }
                // Not entitled (scope) is simply skipped.
                if let Ok(grant) = Grant::create(&state, unit, *recipient, key, &self.me) {
                    grants.push(grant);
                }
            }
        }
        server.put_grants(&self.id(), &grants)?;
        Ok(grants.len())
    }

    /// Append a membership operation (retrying when the log moved on).
    fn append(&mut self, server: &Server, op: Op) -> Result<(), SyncError> {
        self.append_with(server, |_| Some(op.clone())).map(drop)
    }

    /// Append the operation `make` builds from the current state; it is built again
    /// after the log moved on, and `None` means there is nothing left to do (another
    /// device did it). Returns whether an entry was appended.
    fn append_with(
        &mut self,
        server: &Server,
        mut make: impl FnMut(&LogState) -> Option<Op>,
    ) -> Result<bool, SyncError> {
        for _ in 0..MAX_RETRIES {
            let state = self.state();
            let Some(op) = make(state) else {
                return Ok(false);
            };
            let entry = Entry::new(&self.id(), state.seq + 1, state.head, op, &self.me);
            // Validate locally first: a rule violation is reported without a round trip.
            let mut check = state.clone();
            let mut probe = entry.clone();
            // The server stamps its own time; an old head time would misjudge expiries.
            probe.time = state.time.max(now());
            check.apply(&probe)?;
            match server.append_log(&self.id(), &entry, None) {
                Ok(stamped) => {
                    self.history.push(stamped.clone())?;
                    self.replica.push_log(&[stamped])?;
                    return Ok(true);
                }
                Err(SyncError::Server(code)) if code == "log_conflict" => match self.sync(server) {
                    // A closed organization's server still sends the log (read first),
                    // so a member can leave; the next try says whether `op` is allowed.
                    Ok(_) | Err(SyncError::AccountExpired | SyncError::AccountSuspended) => {}
                    Err(e) => return Err(e),
                },
                Err(e) => return Err(e),
            }
        }
        Err(SyncError::Server("log_conflict".into()))
    }

    /// The current key of `unit`; if it has not arrived yet, sync once and look again
    /// (another admin may just have rotated it: R1-4).
    fn key_for(&mut self, server: &Server, unit: &Id) -> Result<SecretKey, SyncError> {
        if let Ok(key) = self.current_key(unit) {
            return Ok(key.clone());
        }
        if !self.repairing {
            self.sync(server)?;
        }
        self.current_key(unit).cloned()
    }

    // ------------------------------------------------------------------ names

    fn seal_name(&self, subject: &Id, name: &str) -> Result<(Vec<u8>, u32), SyncError> {
        let epoch = self.state().epoch(&GENERAL_UNIT);
        let key = self.current_key(&GENERAL_UNIT)?;
        Ok((
            envelope::seal(key, &name_ad(&self.id(), subject, epoch), name.as_bytes())?,
            epoch,
        ))
    }

    fn open_name(&self, subject: &Id) -> Option<String> {
        let (ct, epoch) = self.state().names.get(subject)?;
        let key = self.keys.get(&(GENERAL_UNIT, *epoch))?;
        let plain = envelope::open(key, &name_ad(&self.id(), subject, *epoch), ct).ok()?;
        String::from_utf8(plain.expose().to_vec()).ok()
    }

    /// The vault's display name.
    pub fn name(&self) -> Option<String> {
        self.open_name(&self.id())
    }

    /// Rename the vault (admins).
    pub fn rename(&mut self, server: &Server, name: &str) -> Result<(), SyncError> {
        let subject = self.id();
        self.key_for(server, &GENERAL_UNIT)?;
        let (sealed, epoch) = self.seal_name(&subject, name.trim())?;
        self.append(
            server,
            Op::Name {
                subject,
                name: sealed,
                epoch,
            },
        )
    }

    /// Give `subject` (this user, or any member on an admin's device) the name `name`
    /// if the log holds no name for them yet. Returns whether an entry was appended.
    fn name_unnamed(
        &mut self,
        server: &Server,
        subject: UserId,
        name: &str,
    ) -> Result<bool, SyncError> {
        if self.state().names.contains_key(&subject) {
            return Ok(false);
        }
        self.key_for(server, &GENERAL_UNIT)?;
        let (sealed, epoch) = self.seal_name(&subject, name.trim())?;
        self.append_with(server, |state| {
            (!state.names.contains_key(&subject) && state.epoch(&GENERAL_UNIT) == epoch).then(
                || Op::Name {
                    subject,
                    name: sealed.clone(),
                    epoch,
                },
            )
        })
    }

    /// Set this user's own display name.
    pub fn set_my_name(&mut self, server: &Server, name: &str) -> Result<(), SyncError> {
        let subject = self.me.user_id();
        self.key_for(server, &GENERAL_UNIT)?;
        let (sealed, epoch) = self.seal_name(&subject, name.trim())?;
        self.append(
            server,
            Op::Name {
                subject,
                name: sealed,
                epoch,
            },
        )
    }

    // ------------------------------------------------------------------ items

    /// All readable items (entries, folders and unit folders), without secrets.
    pub fn items(&self) -> Result<Vec<SharedItem>, SyncError> {
        let vault = self.id();
        let mut out = Vec::new();
        for record in self.replica.records()? {
            if record.deleted {
                continue;
            }
            let Some(key) = self.keys.get(&(record.unit, record.epoch)) else {
                continue;
            };
            let Ok(opened) = record.open(&vault, key) else {
                continue;
            };
            let Ok(meta) = serde_json::from_slice::<ItemMeta>(opened.payload.expose()) else {
                continue;
            };
            out.push(SharedItem {
                id: record.item,
                unit: record.unit,
                revision: record.revision,
                author: record.author,
                meta,
            });
        }
        Ok(out)
    }

    /// The secrets of an entry.
    pub fn secrets(&self, item: &Id) -> Result<Secrets, SyncError> {
        let record = self
            .replica
            .record(item)?
            .filter(|r| !r.deleted)
            .ok_or(SyncError::NotFound)?;
        let key = self
            .keys
            .get(&(record.unit, record.epoch))
            .ok_or(SyncError::KeyMissing)?;
        let opened = record.open(&self.id(), key)?;
        match opened.secrets {
            Some(s) => Ok(serde_json::from_slice(s.expose())?),
            None => Ok(Secrets::new()),
        }
    }

    fn write(
        &mut self,
        server: &Server,
        item: Id,
        unit: Id,
        content: Option<(&ItemMeta, &Secrets)>,
    ) -> Result<(), SyncError> {
        for _ in 0..MAX_RETRIES {
            // On top of the newest revision held or refused (R1-1).
            let held = self.replica.record(&item)?.map_or(0, |r| r.revision);
            let revision = held
                .max(self.refused.get(&item).copied().unwrap_or(0))
                .checked_add(1)
                .ok_or_else(|| SyncError::Server("revision".into()))?;
            let key = self.key_for(server, &unit)?;
            let payload;
            let secrets_json;
            let sealed_content = match content {
                Some((meta, secrets)) => {
                    let mut meta = meta.clone();
                    meta.secret_keys = secrets.keys().map(str::to_owned).collect();
                    payload = serde_json::to_vec(&meta)?;
                    secrets_json = if secrets.is_empty() {
                        None
                    } else {
                        Some(serde_json::to_vec(secrets)?)
                    };
                    Some((payload.as_slice(), secrets_json.as_deref()))
                }
                None => None,
            };
            let record = ItemRecord::seal(
                self.state(),
                item,
                unit,
                revision,
                &key,
                sealed_content,
                &self.me,
            )?;
            match server.put_items(&self.id(), std::slice::from_ref(&record)) {
                Ok(()) => {
                    self.replica.put_record(&record)?;
                    self.refused.remove(&item);
                    return Ok(());
                }
                Err(SyncError::Server(code)) if code == "stale_epoch" => {
                    self.sync(server)?;
                }
                Err(SyncError::Server(code)) if code == "revision_conflict" => {
                    // Someone else changed it: get their version, then the caller decides.
                    self.sync(server)?;
                    return Err(SyncError::Server(code));
                }
                Err(e) => return Err(e),
            }
        }
        Err(SyncError::Server("stale_epoch".into()))
    }

    /// Create (`item: None`) or update an entry or sub-folder in `unit`. Returns its id.
    pub fn put(
        &mut self,
        server: &Server,
        item: Option<Id>,
        unit: Id,
        meta: &ItemMeta,
        secrets: &Secrets,
    ) -> Result<Id, SyncError> {
        let id = match item {
            Some(id) => id,
            None => Id::generate()?,
        };
        self.write(server, id, unit, Some((meta, secrets)))?;
        Ok(id)
    }

    /// Delete an entry or sub-folder.
    pub fn delete(&mut self, server: &Server, item: &Id) -> Result<(), SyncError> {
        let record = self.replica.record(item)?.ok_or(SyncError::NotFound)?;
        self.write(server, *item, record.unit, None)
    }

    // ------------------------------------------------------------------ units

    /// Create a unit (top-level folder) with a fresh key; it is delivered to every member
    /// whose scope includes it.
    pub fn add_unit(&mut self, server: &Server, name: &str) -> Result<Id, SyncError> {
        let unit = Id::generate()?;
        let key = SecretKey::generate()?;
        let commitment = key_commitment(&self.id(), &unit, 0, &key);
        self.append(server, Op::AddUnit { unit, commitment })?;
        self.store_key(unit, 0, key)?;
        self.deliver(server)?;
        let meta = ItemMeta::folder(name.trim(), None);
        self.write(server, unit, unit, Some((&meta, &Secrets::new())))?;
        Ok(unit)
    }

    /// Rename a unit.
    pub fn rename_unit(&mut self, server: &Server, unit: &Id, name: &str) -> Result<(), SyncError> {
        let meta = ItemMeta::folder(name.trim(), None);
        self.write(server, *unit, *unit, Some((&meta, &Secrets::new())))
    }

    /// Retire a unit (its records are deleted on the server and on every device).
    pub fn remove_unit(&mut self, server: &Server, unit: &Id) -> Result<(), SyncError> {
        self.append(server, Op::RemoveUnit { unit: *unit })?;
        self.replica.drop_unit(unit)?;
        self.keys.retain(|(u, _), _| u != unit);
        Ok(())
    }

    // ------------------------------------------------------------------ invites and members

    /// Prepare a person and return the code to send them (admins).
    pub fn invite(
        &mut self,
        server: &Server,
        name: &str,
        role: Role,
        scope: Scope,
        days: i64,
    ) -> Result<String, SyncError> {
        let invite = Id::generate()?;
        let code = Code::generate(CodeKind::Invite, &self.server, self.id(), invite)
            .map_err(|_| SyncError::InvalidCode)?
            .with_anchor(anchor_of(&self.history.genesis_hash()));
        let invite_keys = Identity::derive(&code.secret, INVITE_KEY_PURPOSE);
        let general = self.key_for(server, &GENERAL_UNIT)?;
        let label = envelope::seal(
            &general,
            &label_ad(&self.id(), &invite),
            name.trim().as_bytes(),
        )?;
        let expires = now() + days.clamp(1, 30) * 86_400;
        // Admins and organizers see every folder: organizers create folders and would
        // not see the ones they create under a narrower scope (decided 2026-12-12).
        let scope = if role >= Role::Organiser {
            Scope::All
        } else {
            scope
        };
        self.append(
            server,
            Op::Invite {
                invite,
                keys: invite_keys.public(),
                label,
                role,
                scope,
                expires,
            },
        )?;
        self.deliver(server)?;
        Ok(code.to_text().to_string())
    }

    /// Cancel a pending invite (admins).
    pub fn revoke_invite(&mut self, server: &Server, invite: &Id) -> Result<(), SyncError> {
        self.append(server, Op::RevokeInvite { invite: *invite })
    }

    fn invite_label(&self, invite: &Id) -> Option<String> {
        let state = self.state();
        let i = state.invites.get(invite)?;
        // The label was sealed with the General key current when the invite was made;
        // try every General epoch held.
        self.keys
            .iter()
            .filter(|((u, _), _)| *u == GENERAL_UNIT)
            .find_map(|(_, key)| envelope::open(key, &label_ad(&self.id(), invite), &i.label).ok())
            .and_then(|p| String::from_utf8(p.expose().to_vec()).ok())
    }

    /// Members, with names where readable.
    pub fn members(&self) -> Vec<MemberView> {
        let me = self.me.user_id();
        self.state()
            .members
            .iter()
            .map(|(user, m)| MemberView {
                user: *user,
                name: self
                    .open_name(user)
                    .or_else(|| m.invite.and_then(|i| self.invite_label(&i))),
                role: m.role,
                scope: m.scope.clone(),
                me: *user == me,
            })
            .collect()
    }

    /// Invites, newest last.
    pub fn invites(&self) -> Vec<InviteView> {
        self.state()
            .invites
            .iter()
            .map(|(id, i)| InviteView {
                id: *id,
                name: self.invite_label(id),
                role: i.role,
                scope: i.scope.clone(),
                expires: i.expires,
                status: i.status,
            })
            .collect()
    }

    /// Change a member's role (admins). Records the member may no longer write are
    /// re-signed by this admin, so that every device keeps accepting them.
    pub fn set_role(
        &mut self,
        server: &Server,
        user: &UserId,
        role: Role,
    ) -> Result<(), SyncError> {
        // Taking rights away: fetch what they wrote while they still could. Giving more
        // needs no such care (and a log that moved on is caught up with by `append`), so
        // it is spared the round trips.
        if self.state().role(user).is_none_or(|now| role < now) {
            self.sync(server)?;
        }
        self.append(server, Op::SetRole { user: *user, role })?;
        // An organizer sees every folder, like an admin (the log makes admins `All`
        // itself; for organizers the app sends the scope, so older apps stay in step).
        if role == Role::Organiser
            && self
                .state()
                .members
                .get(user)
                .is_some_and(|m| m.scope != Scope::All)
        {
            self.append(
                server,
                Op::SetScope {
                    user: *user,
                    scope: Scope::All,
                },
            )?;
        }
        // Sync, not only repair: records written just before are taken in first.
        self.sync(server).map(drop)
    }

    /// Change a member's scope (admins). Units the member loses are re-keyed.
    pub fn set_scope(
        &mut self,
        server: &Server,
        user: &UserId,
        scope: Scope,
    ) -> Result<(), SyncError> {
        self.sync(server)?;
        self.append(server, Op::SetScope { user: *user, scope })?;
        // Sync, not only repair: records written just before are taken in first.
        self.sync(server).map(drop)
    }

    /// Remove a member (admins). Every unit they could read is re-keyed and re-encrypted
    /// (and their pending invites lapse). Returns the ids of entries with secrets they
    /// could read (to be changed). If this is interrupted, the next sync of any admin
    /// device finishes it.
    pub fn remove_member(&mut self, server: &Server, user: &UserId) -> Result<Vec<Id>, SyncError> {
        self.sync(server)?;
        let units = self.state().accessible_units(user);
        let exposed: Vec<Id> = self
            .items()?
            .into_iter()
            .filter(|i| {
                units.contains(&i.unit)
                    && i.meta.kind == ItemKind::Entry
                    && !i.meta.secret_keys.is_empty()
            })
            .map(|i| i.id)
            .collect();
        self.append(server, Op::Remove { user: *user })?;
        self.sync(server)?;
        Ok(exposed)
    }

    /// Leave the vault (a signed `Remove` of this user). Admins re-key what this user could
    /// read on their next sync.
    ///
    /// The local copy is kept: call [`SharedVault::forget`] once this succeeded, so a
    /// failed request (offline) leaves the vault in place (security audit D-10).
    pub fn leave(&mut self, server: &Server) -> Result<(), SyncError> {
        let me = self.me.user_id();
        self.append(server, Op::Remove { user: me })
    }

    /// Delete the vault for everyone (admins): a signed `DeleteVault` entry, which every
    /// member's device verifies before it deletes its copy. Like [`SharedVault::leave`],
    /// the local copy is deleted by [`SharedVault::forget`] after success.
    pub fn delete_vault(&mut self, server: &Server) -> Result<(), SyncError> {
        self.append(server, Op::DeleteVault)
    }

    /// Delete the local copy only (after `Removed`).
    pub fn forget(self) -> Result<(), SyncError> {
        self.wipe()
    }

    /// Change history with names decrypted (admins).
    pub fn report(&self, server: &Server) -> Result<Vec<ReportLine>, SyncError> {
        let changes: Vec<Change> = server.changes(&self.id(), 0)?;
        let items = self.items()?;
        let by_id: HashMap<Id, &SharedItem> = items.iter().map(|i| (i.id, i)).collect();
        let path = |item: &Id| -> Option<String> {
            let mut parts = Vec::new();
            let mut current = by_id.get(item).copied();
            let mut guard = 0;
            while let Some(i) = current {
                parts.push(i.meta.name.clone());
                current = i
                    .meta
                    .parent
                    .and_then(|p| by_id.get(&p).copied())
                    // A parent counts only within the same unit (security audit B-2).
                    .filter(|p| p.unit == i.unit && p.id != i.id)
                    .or_else(|| {
                        (i.unit != GENERAL_UNIT && i.id != i.unit)
                            .then(|| by_id.get(&i.unit).copied())
                            .flatten()
                    });
                guard += 1;
                if guard > 32 {
                    break;
                }
            }
            (!parts.is_empty()).then(|| {
                parts
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join(" \u{203a} ")
            })
        };
        let members = self.members();
        let mut latest: HashMap<Id, i64> = HashMap::new();
        for c in &changes {
            let e = latest.entry(c.item).or_insert(c.cursor);
            *e = (*e).max(c.cursor);
        }
        let held: HashMap<Id, UserId> = self
            .replica
            .records()?
            .into_iter()
            .map(|r| (r.item, r.author))
            .collect();
        Ok(changes
            .into_iter()
            .map(|c| ReportLine {
                verified: latest.get(&c.item) == Some(&c.cursor)
                    && held.get(&c.item) == Some(&c.author),
                time: c.time,
                author: members
                    .iter()
                    .find(|m| m.user == c.author)
                    .and_then(|m| m.name.clone())
                    .unwrap_or_else(|| c.author.to_string()),
                item: path(&c.item),
                action: c.action,
            })
            .collect())
    }
}

/// What a `KWD1-` code delivers to the new device.
#[derive(Debug)]
pub struct DeviceTransfer {
    /// The server the code was parked on.
    pub server: String,
    /// Other servers where this identity has vaults (to restore those too).
    pub servers: Vec<String>,
    /// The identity.
    pub identity: Identity,
}

/// Most other servers one transfer names, and the longest address it carries.
const MAX_TRANSFER_SERVERS: usize = 20;
const MAX_SERVER_URL: usize = 200;

/// Whose identity a `KWD1-` code carries, read from the code alone (no network): a
/// device can refuse a code it must not adopt before the one-time code is spent.
pub fn device_code_user(code_text: &str) -> Result<UserId, SyncError> {
    Ok(Code::parse(code_text, CodeKind::Device)
        .map_err(|_| SyncError::InvalidCode)?
        .second)
}

/// Encrypt this user's identity for a new device and park it on the server. `servers`
/// are the other servers where the identity has vaults; they travel inside the sealed
/// blob, so the new device restores vaults from every server and nobody else learns
/// them. Returns the `KWD1-` code to type on the new device (valid 15 minutes).
pub fn start_device_transfer(
    server: &Server,
    me: &Identity,
    servers: &[String],
) -> Result<String, SyncError> {
    let transfer = Id::generate()?;
    let code = Code::generate(CodeKind::Device, server.base(), transfer, me.user_id())
        .map_err(|_| SyncError::InvalidCode)?;
    let keys = Identity::derive(&code.secret, TRANSFER_PURPOSE);
    let blob_key = kw_crypto::kdf::hkdf_derive(&SecretKey::from_bytes(*code.secret), TRANSFER_BLOB);
    // The identity (64 bytes), then the other servers as a JSON list when there are any.
    // Apps before 0.11 send the identity alone.
    let others: Vec<&str> = servers
        .iter()
        .map(String::as_str)
        .filter(|s| *s != server.base() && s.len() <= MAX_SERVER_URL)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(MAX_TRANSFER_SERVERS)
        .collect();
    let mut plain = zeroize::Zeroizing::new(me.to_secret_bytes().to_vec());
    if !others.is_empty() {
        plain.extend_from_slice(
            serde_json::to_string(&others)
                .map_err(|_| SyncError::Storage)?
                .as_bytes(),
        );
    }
    let sealed = envelope::seal(
        &blob_key,
        &AssociatedData::new(TRANSFER_BLOB).with(transfer.as_bytes()),
        &plain,
    )?;
    server.put_transfer(
        &transfer,
        keys.public().sign,
        &hex::encode(sealed),
        now() + 14 * 60,
    )?;
    Ok(code.to_text().to_string())
}

/// On the new device: fetch and decrypt the identity behind a `KWD1-` code. The code
/// works once: check [`device_code_user`] first.
pub fn finish_device_transfer(code_text: &str) -> Result<DeviceTransfer, SyncError> {
    let code = Code::parse(code_text, CodeKind::Device).map_err(|_| SyncError::InvalidCode)?;
    let keys = Identity::derive(&code.secret, TRANSFER_PURPOSE);
    let message =
        AssociatedData::new(crate::client::TRANSFER_PROOF_DOMAIN).with(code.first.as_bytes());
    let blob = Server::take_transfer(&code.server, &code.first, &keys.sign(message.as_bytes()))?;
    let sealed = hex::decode(blob).map_err(|_| SyncError::InvalidCode)?;
    let blob_key = kw_crypto::kdf::hkdf_derive(&SecretKey::from_bytes(*code.secret), TRANSFER_BLOB);
    let plain = envelope::open(
        &blob_key,
        &AssociatedData::new(TRANSFER_BLOB).with(code.first.as_bytes()),
        &sealed,
    )?;
    let plain = plain.expose();
    if plain.len() < 64 {
        return Err(SyncError::InvalidCode);
    }
    let identity = Identity::from_secret_bytes(&plain[..64])?;
    if identity.user_id() != code.second {
        return Err(SyncError::InvalidCode);
    }
    let servers = if plain.len() == 64 {
        Vec::new()
    } else {
        let list: Vec<String> =
            serde_json::from_slice(&plain[64..]).map_err(|_| SyncError::InvalidCode)?;
        list.into_iter()
            .filter(|s| s.len() <= MAX_SERVER_URL && *s != code.server)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(MAX_TRANSFER_SERVERS)
            .collect()
    };
    Ok(DeviceTransfer {
        server: code.server.clone(),
        servers,
        identity,
    })
}

const TRANSFER_PURPOSE: &str = "keyway/v1/transfer";
const TRANSFER_BLOB: &str = "keyway/v1/transfer/blob";
