//! Key grants (design §4.4): a unit key sealed with HPKE to one recipient, signed by the
//! member who delivered it.
//!
//! Any member who holds a unit key may deliver it to any recipient whose scope includes
//! the unit. This is what lets new units, rotations and late joiners work without an
//! admin online. Because the granter signs the grant and the recipient checks
//! entitlement against the log, a server cannot slip a member a key of its own choosing,
//! and a member cannot receive a unit outside their scope.
//!
//! Protocol 2: the grant names the log head it was made at, so a grant made on a
//! different history is detected as a fork. The granter must have been entitled at that
//! position and the recipient must be entitled now. The key itself is checked against
//! the commitment the log carries for that unit epoch, so a grant can only ever deliver
//! the real key (security audit R1-2, R1-3).

use std::collections::BTreeMap;

use kw_crypto::ad::AssociatedData;
use kw_crypto::keys::SecretKey;
use serde::{Deserialize, Serialize};

use crate::identity::{Identity, PublicIdentity, Sig, UserId};
use crate::log::{Entry, LogState, Op, Role, Scope};
use crate::{Id, ProtocolError, wire};

const GRANT_INFO: &str = "keyway/v1/grant";
const GRANT_SIGNED: &str = "keyway/v2/grant/signed";

/// Who a grant is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum Recipient {
    /// A member.
    User {
        /// User id.
        #[serde(with = "wire::id")]
        id: UserId,
    },
    /// A pending invite (opened with the keys derived from the code).
    Invite {
        /// Invite id.
        #[serde(with = "wire::id")]
        id: Id,
    },
}

impl Recipient {
    fn canon(&self) -> Vec<u8> {
        let (tag, id) = match self {
            Self::User { id } => (1u8, id),
            Self::Invite { id } => (2, id),
        };
        let mut out = vec![tag];
        out.extend_from_slice(id.as_bytes());
        out
    }

    /// The recipient's public keys and whether it may receive `unit`, per `state`.
    fn resolve(&self, state: &LogState, unit: &Id) -> Result<PublicIdentity, ProtocolError> {
        match self {
            Self::User { id } => {
                if !state.can_access(id, unit) {
                    return Err(ProtocolError::Forbidden("recipient outside scope"));
                }
                state
                    .members
                    .get(id)
                    .map(|m| m.keys)
                    .ok_or(ProtocolError::Unknown("member"))
            }
            Self::Invite { id } => {
                if !state.invite_can_access(id, unit) {
                    return Err(ProtocolError::Forbidden("invite outside scope"));
                }
                state
                    .invites
                    .get(id)
                    .map(|i| i.keys)
                    .ok_or(ProtocolError::Unknown("invite"))
            }
        }
    }
}

/// A unit key delivered to one recipient.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Grant {
    /// Unit.
    #[serde(with = "wire::id")]
    pub unit: Id,
    /// Key epoch.
    pub epoch: u32,
    /// Log position the grant was made at.
    pub at_seq: u64,
    /// Log head (hash of entry `at_seq`) the granter saw.
    #[serde(with = "wire::hex_array")]
    pub head: [u8; 32],
    /// Recipient.
    pub recipient: Recipient,
    /// Member who delivered the key.
    #[serde(with = "wire::id")]
    pub granter: UserId,
    /// HPKE box with the 32-byte unit key.
    #[serde(with = "wire::b64")]
    pub sealed: Vec<u8>,
    /// Granter's signature.
    #[serde(with = "wire::hex_array")]
    pub signature: Sig,
}

fn info(vault: &Id, unit: &Id, epoch: u32, recipient: &Recipient) -> Vec<u8> {
    AssociatedData::new(GRANT_INFO)
        .with(vault.as_bytes())
        .with(unit.as_bytes())
        .with(&epoch.to_le_bytes())
        .with(&recipient.canon())
        .as_bytes()
        .to_vec()
}

impl Grant {
    fn signed_bytes(&self, vault: &Id) -> Vec<u8> {
        AssociatedData::new(GRANT_SIGNED)
            .with(vault.as_bytes())
            .with(self.unit.as_bytes())
            .with(&self.epoch.to_le_bytes())
            .with(&self.at_seq.to_le_bytes())
            .with(&self.head)
            .with(&self.recipient.canon())
            .with(self.granter.as_bytes())
            .with(&self.sealed)
            .as_bytes()
            .to_vec()
    }

    /// Deliver `key` (the unit's key at its current epoch in `state`) to `recipient`.
    /// Fails if the granter or the recipient is not entitled to the unit.
    pub fn create(
        state: &LogState,
        unit: Id,
        recipient: Recipient,
        key: &SecretKey,
        granter: &Identity,
    ) -> Result<Self, ProtocolError> {
        let granter_id = granter.user_id();
        if !state.can_access(&granter_id, &unit) {
            return Err(ProtocolError::Forbidden("granter outside scope"));
        }
        let to = recipient.resolve(state, &unit)?;
        let epoch = state.epoch(&unit);
        let sealed = to.seal(
            &info(&state.vault, &unit, epoch, &recipient),
            granter_id.as_bytes(),
            key.expose(),
        )?;
        let mut grant = Self {
            unit,
            epoch,
            at_seq: state.seq,
            head: state.head,
            recipient,
            granter: granter_id,
            sealed,
            signature: [0; 64],
        };
        grant.signature = granter.sign(&grant.signed_bytes(&state.vault));
        Ok(grant)
    }

    /// Check the grant: made on our history (`head` at `at_seq`), epoch as of `at_seq`,
    /// the granter entitled to the unit at `at_seq` (a grant made before its granter
    /// left stays valid: R1-2), and the recipient entitled *now*. What the grant carries
    /// is checked when it is opened ([`Grant::open_verified`]).
    pub fn verify(&self, history: &LogHistory) -> Result<(), ProtocolError> {
        history.check_position(self.at_seq, &self.head)?;
        let state = history.current();
        if self.epoch != history.epoch_at(self.at_seq, &self.unit)? {
            return Err(ProtocolError::Log("grant epoch"));
        }
        if !history.can_access_at(&self.granter, &self.unit, self.at_seq) {
            return Err(ProtocolError::Forbidden("granter outside scope"));
        }
        self.recipient.resolve(state, &self.unit)?;
        let granter = state
            .known
            .get(&self.granter)
            .ok_or(ProtocolError::Unknown("member"))?;
        granter.verify(&self.signed_bytes(&state.vault), &self.signature)
    }

    /// Open the grant with the recipient's identity (or invite keys). The key is not
    /// checked: use [`Grant::open_verified`] for anything received.
    pub fn open(&self, vault: &Id, recipient: &Identity) -> Result<SecretKey, ProtocolError> {
        let plain = recipient.open(
            &self.sealed,
            &info(vault, &self.unit, self.epoch, &self.recipient),
            self.granter.as_bytes(),
        )?;
        Ok(SecretKey::from_slice(&plain)?)
    }

    /// Open the grant and check the key against the commitment in the log entry that
    /// created this unit epoch: a grant carrying any other key is refused, whoever
    /// signed it (security audit R1-3).
    pub fn open_verified(
        &self,
        history: &LogHistory,
        recipient: &Identity,
    ) -> Result<SecretKey, ProtocolError> {
        let vault = history.current().vault;
        let key = self.open(&vault, recipient)?;
        let expected = history
            .commitment(&self.unit, self.epoch)
            .ok_or(ProtocolError::Unknown("unit key"))?;
        if crate::key_commitment(&vault, &self.unit, self.epoch, &key) != expected {
            return Err(ProtocolError::Log("key does not match its commitment"));
        }
        Ok(key)
    }
}

/// One change of a member's rights: from `seq` on, the role and scope (`None`: not a
/// member).
type RightsChange = (u64, Option<(Role, Scope)>);

/// A validated log with what grants and records need to be checked: the current state,
/// the head after every entry and every unit's epoch changes. Memory is linear in the
/// log (protocol 1 kept a full state copy per entry, which was quadratic).
#[derive(Debug, Clone)]
pub struct LogHistory {
    entries: Vec<Entry>,
    current: LogState,
    heads: Vec<[u8; 32]>,
    /// Per unit: `(seq, epoch)` of every rotation, in order.
    rotations: BTreeMap<Id, Vec<(u64, u32)>>,
    /// Per user: every change of their rights, in order (to judge a record or grant by
    /// the rights its author had at the position it names).
    rights: BTreeMap<UserId, Vec<RightsChange>>,
    /// Per unit (General excluded): `(seq, live)` every time it was added or retired.
    lifetimes: BTreeMap<Id, Vec<(u64, bool)>>,
    /// Per unit epoch: the key commitment and the member whose entry created it.
    commitments: BTreeMap<(Id, u32), ([u8; 32], UserId)>,
}

/// An entry that passed validation against a history, ready to be appended with
/// [`LogHistory::push_checked`] (lets the server validate before it writes to disk).
#[derive(Debug, Clone)]
pub struct Checked {
    entry: Entry,
    state: LogState,
}

impl Checked {
    /// The state after the entry.
    pub fn state(&self) -> &LogState {
        &self.state
    }

    /// The entry.
    pub fn entry(&self) -> &Entry {
        &self.entry
    }
}

impl LogHistory {
    /// Validate a whole log. Entries are applied to one state in place (an invalid log
    /// is dropped as a whole), so replay time is linear in the log (R1-12).
    pub fn new(vault: Id, entries: Vec<Entry>) -> Result<Self, ProtocolError> {
        let mut entries = entries.into_iter();
        let first = entries.next().ok_or(ProtocolError::Log("empty log"))?;
        let state = LogState::genesis(vault, &first)?;
        let mut history = Self {
            heads: vec![state.head],
            current: state,
            entries: Vec::new(),
            rotations: BTreeMap::new(),
            rights: BTreeMap::new(),
            lifetimes: BTreeMap::new(),
            commitments: BTreeMap::new(),
        };
        history.note(&first);
        history.entries.push(first);
        for entry in entries {
            history.current.apply(&entry)?;
            history.note(&entry);
            history.heads.push(history.current.head);
            history.entries.push(entry);
        }
        Ok(history)
    }

    /// Record what an entry just applied to `current` changed for later lookups.
    fn note(&mut self, entry: &Entry) {
        let seq = entry.seq;
        let rights_of = |state: &LogState, user: &UserId| {
            state.members.get(user).map(|m| (m.role, m.scope.clone()))
        };
        match &entry.op {
            Op::Genesis { commitment, .. } => {
                let now = rights_of(&self.current, &entry.author);
                self.rights
                    .entry(entry.author)
                    .or_default()
                    .push((seq, now));
                self.commitments
                    .insert((crate::GENERAL_UNIT, 0), (*commitment, entry.author));
            }
            Op::Join { .. } => {
                let now = rights_of(&self.current, &entry.author);
                self.rights
                    .entry(entry.author)
                    .or_default()
                    .push((seq, now));
            }
            Op::SetRole { user, .. } | Op::SetScope { user, .. } | Op::Remove { user } => {
                let now = rights_of(&self.current, user);
                self.rights.entry(*user).or_default().push((seq, now));
            }
            Op::AddUnit { unit, commitment } => {
                self.lifetimes.entry(*unit).or_default().push((seq, true));
                self.commitments
                    .insert((*unit, 0), (*commitment, entry.author));
            }
            Op::RemoveUnit { unit } => {
                self.lifetimes.entry(*unit).or_default().push((seq, false));
            }
            Op::Rotate {
                unit,
                epoch,
                commitment,
            } => {
                self.rotations.entry(*unit).or_default().push((seq, *epoch));
                self.commitments
                    .insert((*unit, *epoch), (*commitment, entry.author));
            }
            Op::Invite { .. } | Op::RevokeInvite { .. } | Op::Name { .. } | Op::DeleteVault => {}
        }
    }

    /// Validate `entry` as the next one without appending it.
    pub fn check(&self, entry: Entry) -> Result<Checked, ProtocolError> {
        let mut state = self.current.clone();
        state.apply(&entry)?;
        Ok(Checked { entry, state })
    }

    /// Append an entry validated with [`LogHistory::check`] on this same history.
    pub fn push_checked(&mut self, checked: Checked) -> Result<(), ProtocolError> {
        if checked.state.seq != self.current.seq + 1 || checked.entry.prev != self.current.head {
            return Err(ProtocolError::Log("broken chain"));
        }
        self.heads.push(checked.state.head);
        self.current = checked.state;
        self.note(&checked.entry);
        self.entries.push(checked.entry);
        Ok(())
    }

    /// Validate and append one entry.
    pub fn push(&mut self, entry: Entry) -> Result<(), ProtocolError> {
        let checked = self.check(entry)?;
        self.push_checked(checked)
    }

    /// The head after entry `seq`.
    pub fn head_at(&self, seq: u64) -> Result<[u8; 32], ProtocolError> {
        usize::try_from(seq)
            .ok()
            .and_then(|i| self.heads.get(i))
            .copied()
            .ok_or(ProtocolError::Unknown("sequence"))
    }

    /// `Unknown` if `seq` is beyond this history, `Fork` if our head at `seq` differs.
    pub fn check_position(&self, seq: u64, head: &[u8; 32]) -> Result<(), ProtocolError> {
        if self.head_at(seq)? == *head {
            Ok(())
        } else {
            Err(ProtocolError::Fork)
        }
    }

    /// A unit's key epoch after entry `seq`.
    pub fn epoch_at(&self, seq: u64, unit: &Id) -> Result<u32, ProtocolError> {
        self.head_at(seq)?;
        Ok(self
            .rotations
            .get(unit)
            .and_then(|r| r.iter().rev().find(|(at, _)| *at <= seq))
            .map_or(0, |(_, epoch)| *epoch))
    }

    /// A user's role and scope after entry `seq` (`None`: not a member then).
    pub fn rights_at(&self, user: &UserId, seq: u64) -> Option<(Role, &Scope)> {
        self.rights
            .get(user)?
            .iter()
            .rev()
            .find(|(at, _)| *at <= seq)
            .and_then(|(_, r)| r.as_ref())
            .map(|(role, scope)| (*role, scope))
    }

    /// Whether `unit` (General always) was live after entry `seq`.
    pub fn unit_live_at(&self, unit: &Id, seq: u64) -> bool {
        *unit == crate::GENERAL_UNIT
            || self.lifetimes.get(unit).is_some_and(|l| {
                l.iter()
                    .rev()
                    .find(|(at, _)| *at <= seq)
                    .is_some_and(|(_, live)| *live)
            })
    }

    /// Whether `user` could access `unit` after entry `seq`.
    pub fn can_access_at(&self, user: &UserId, unit: &Id, seq: u64) -> bool {
        self.unit_live_at(unit, seq)
            && self
                .rights_at(user, seq)
                .is_some_and(|(_, scope)| scope.includes(unit))
    }

    /// The key commitment of a unit epoch, from the entry that created it.
    pub fn commitment(&self, unit: &Id, epoch: u32) -> Option<[u8; 32]> {
        self.commitments.get(&(*unit, epoch)).map(|(c, _)| *c)
    }

    /// Who created a unit epoch's key (the author of its `Genesis`, `AddUnit` or
    /// `Rotate` entry): the member expected to deliver it first.
    pub fn key_origin(&self, unit: &Id, epoch: u32) -> Option<UserId> {
        self.commitments.get(&(*unit, epoch)).map(|(_, u)| *u)
    }

    /// The latest state.
    pub fn current(&self) -> &LogState {
        &self.current
    }

    /// The entries.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The hash of the genesis entry (what invite codes are anchored to).
    pub fn genesis_hash(&self) -> [u8; 32] {
        self.heads[0]
    }
}
