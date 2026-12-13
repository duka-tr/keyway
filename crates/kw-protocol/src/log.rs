//! The membership log (design §4.3): an append-only, hash-chained list of signed
//! operations that decides who belongs to a shared vault and what they may do.
//!
//! The server and every client replay the log from genesis with [`LogState`]; any entry
//! that breaks a rule rejects the whole log. Nothing here trusts the server: the only
//! server-chosen field, `time`, is informational except for invite expiry.

use std::collections::{BTreeMap, BTreeSet};

use kw_crypto::ad::AssociatedData;
use serde::{Deserialize, Serialize};

use crate::identity::{Identity, PublicIdentity, Sig, UserId};
use crate::limits::{MAX_INVITE_SECONDS, MAX_INVITES, MAX_LABEL, MAX_SCOPE_UNITS, MAX_UNITS};
use crate::{GENERAL_UNIT, Id, ProtocolError, hash, wire};

const ENTRY_DOMAIN: &str = "keyway/v1/log/entry";
const HASH_DOMAIN: &str = "keyway/v1/log/hash";
/// Purpose for invite key pairs derived from an invite code secret.
pub const INVITE_KEY_PURPOSE: &str = "keyway/v1/invite";

/// A member's role in a shared vault (design §3). Ordered by power.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Role {
    /// Fill in and copy entries in scope.
    Viewer,
    /// Viewer + create, change and delete entries and sub-folders.
    Editor,
    /// Editor + create, rename and delete units (top-level folders).
    Organiser,
    /// Everything, including members and settings.
    Admin,
}

impl Role {
    fn code(self) -> u8 {
        match self {
            Self::Viewer => 1,
            Self::Editor => 2,
            Self::Organiser => 3,
            Self::Admin => 4,
        }
    }
}

/// Which units a member can access (General is always included).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum Scope {
    /// Every unit, including future ones.
    All,
    /// Every unit except these; future units included.
    AllExcept {
        /// Excluded units.
        #[serde(with = "wire::id_set")]
        units: BTreeSet<Id>,
    },
    /// Only these units; future units excluded.
    Only {
        /// Included units.
        #[serde(with = "wire::id_set")]
        units: BTreeSet<Id>,
    },
}

impl Scope {
    /// Whether the scope includes `unit`.
    pub fn includes(&self, unit: &Id) -> bool {
        if *unit == GENERAL_UNIT {
            return true;
        }
        match self {
            Self::All => true,
            Self::AllExcept { units } => !units.contains(unit),
            Self::Only { units } => units.contains(unit),
        }
    }

    /// How many units the scope names.
    pub fn named_units(&self) -> usize {
        match self {
            Self::All => 0,
            Self::AllExcept { units } | Self::Only { units } => units.len(),
        }
    }

    fn canon(&self) -> Vec<u8> {
        let (tag, units) = match self {
            Self::All => (1u8, None),
            Self::AllExcept { units } => (2, Some(units)),
            Self::Only { units } => (3, Some(units)),
        };
        let mut out = vec![tag];
        for unit in units.into_iter().flatten() {
            out.extend_from_slice(unit.as_bytes());
        }
        out
    }
}

/// A membership operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "op")]
pub enum Op {
    /// Creates the vault; the creator becomes the first admin.
    Genesis {
        /// The creator's public identity.
        creator: PublicIdentity,
        /// Commitment to the General unit key of epoch 0 ([`crate::key_commitment`]).
        #[serde(with = "wire::hex_array")]
        commitment: [u8; 32],
    },
    /// Prepares a person who will join with a code.
    Invite {
        /// Invite id.
        #[serde(with = "wire::id")]
        invite: Id,
        /// Public keys derived from the code's secret.
        keys: PublicIdentity,
        /// The person's name, encrypted with the General unit key.
        #[serde(with = "wire::b64")]
        label: Vec<u8>,
        /// Role on joining.
        role: Role,
        /// Scope on joining.
        scope: Scope,
        /// Unix seconds after which the code no longer works.
        expires: i64,
    },
    /// Redeems an invite (signed by the invite key and the joiner's identity).
    Join {
        /// The invite being redeemed.
        #[serde(with = "wire::id")]
        invite: Id,
        /// The joiner's public identity.
        member: PublicIdentity,
    },
    /// Cancels a pending invite.
    RevokeInvite {
        /// Invite id.
        #[serde(with = "wire::id")]
        invite: Id,
    },
    /// Changes a member's role.
    SetRole {
        /// Member.
        #[serde(with = "wire::id")]
        user: UserId,
        /// New role.
        role: Role,
    },
    /// Changes a member's scope.
    SetScope {
        /// Member.
        #[serde(with = "wire::id")]
        user: UserId,
        /// New scope.
        scope: Scope,
    },
    /// Removes a member (by an admin, or the member leaving).
    Remove {
        /// Member.
        #[serde(with = "wire::id")]
        user: UserId,
    },
    /// Declares a unit (top-level folder).
    AddUnit {
        /// Unit id.
        #[serde(with = "wire::id")]
        unit: Id,
        /// Commitment to the unit's key of epoch 0 ([`crate::key_commitment`]).
        #[serde(with = "wire::hex_array")]
        commitment: [u8; 32],
    },
    /// Retires a unit.
    RemoveUnit {
        /// Unit id.
        #[serde(with = "wire::id")]
        unit: Id,
    },
    /// Announces a new key epoch for a unit.
    Rotate {
        /// Unit id (or General).
        #[serde(with = "wire::id")]
        unit: Id,
        /// The new epoch (previous + 1).
        epoch: u32,
        /// Commitment to the new key ([`crate::key_commitment`]): a grant is accepted only
        /// if the key it carries matches, so no member can deliver a key of their own
        /// (security audit R1-3).
        #[serde(with = "wire::hex_array")]
        commitment: [u8; 32],
    },
    /// Sets a display name: of the vault (`subject` = vault id) or of a member
    /// (`subject` = user id). Encrypted with the General unit key of `epoch`.
    Name {
        /// Vault id or user id.
        #[serde(with = "wire::id")]
        subject: Id,
        /// The encrypted name.
        #[serde(with = "wire::b64")]
        name: Vec<u8>,
        /// General key epoch used.
        epoch: u32,
    },
    /// Deletes the vault for everyone (admins). Nothing can follow it; the server drops
    /// the content and keeps the log so that members see the signed deletion.
    DeleteVault,
}

impl Op {
    /// Canonical bytes of the operation.
    pub fn canon(&self) -> Vec<u8> {
        let ad = match self {
            Self::Genesis {
                creator,
                commitment,
            } => AssociatedData::new("genesis")
                .with(&creator.canon())
                .with(commitment),
            Self::Invite {
                invite,
                keys,
                label,
                role,
                scope,
                expires,
            } => AssociatedData::new("invite")
                .with(invite.as_bytes())
                .with(&keys.canon())
                .with(label)
                .with(&[role.code()])
                .with(&scope.canon())
                .with(&expires.to_le_bytes()),
            Self::Join { invite, member } => AssociatedData::new("join")
                .with(invite.as_bytes())
                .with(&member.canon()),
            Self::RevokeInvite { invite } => {
                AssociatedData::new("revoke-invite").with(invite.as_bytes())
            }
            Self::SetRole { user, role } => AssociatedData::new("set-role")
                .with(user.as_bytes())
                .with(&[role.code()]),
            Self::SetScope { user, scope } => AssociatedData::new("set-scope")
                .with(user.as_bytes())
                .with(&scope.canon()),
            Self::Remove { user } => AssociatedData::new("remove").with(user.as_bytes()),
            Self::AddUnit { unit, commitment } => AssociatedData::new("add-unit")
                .with(unit.as_bytes())
                .with(commitment),
            Self::RemoveUnit { unit } => AssociatedData::new("remove-unit").with(unit.as_bytes()),
            Self::Rotate {
                unit,
                epoch,
                commitment,
            } => AssociatedData::new("rotate")
                .with(unit.as_bytes())
                .with(&epoch.to_le_bytes())
                .with(commitment),
            Self::Name {
                subject,
                name,
                epoch,
            } => AssociatedData::new("name")
                .with(subject.as_bytes())
                .with(name)
                .with(&epoch.to_le_bytes()),
            Self::DeleteVault => AssociatedData::new("delete-vault"),
        };
        ad.as_bytes().to_vec()
    }
}

/// One log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    /// Position, starting at 0 (genesis).
    pub seq: u64,
    /// Hash of the previous entry (zeros for genesis).
    #[serde(with = "wire::hex_array")]
    pub prev: [u8; 32],
    /// Unix seconds, assigned by the server when it accepts the entry.
    pub time: i64,
    /// Author (for `Join`: the joiner).
    #[serde(with = "wire::id")]
    pub author: UserId,
    /// The operation.
    pub op: Op,
    /// Author's signature over [`Entry::signed_bytes`].
    #[serde(with = "wire::hex_array")]
    pub signature: Sig,
    /// For `Join` only: the invite key's signature over the same bytes.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_sig")]
    pub co_signature: Option<Sig>,
}

mod opt_sig {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<[u8; 64]>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(sig) => s.serialize_str(&hex::encode(sig)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 64]>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|t| {
                hex::decode(t)
                    .map_err(serde::de::Error::custom)?
                    .try_into()
                    .map_err(|_| serde::de::Error::custom("wrong length"))
            })
            .transpose()
    }
}

impl Entry {
    /// The bytes every signature covers (all fields except `time` and the signatures).
    pub fn signed_bytes(
        vault: &Id,
        seq: u64,
        prev: &[u8; 32],
        author: &UserId,
        op: &Op,
    ) -> Vec<u8> {
        AssociatedData::new(ENTRY_DOMAIN)
            .with(vault.as_bytes())
            .with(&seq.to_le_bytes())
            .with(prev)
            .with(author.as_bytes())
            .with(&op.canon())
            .as_bytes()
            .to_vec()
    }

    /// Hash linking the next entry to this one (covers `time` and the signatures too).
    pub fn hash(&self, vault: &Id) -> [u8; 32] {
        let signed = Self::signed_bytes(vault, self.seq, &self.prev, &self.author, &self.op);
        let co = self.co_signature.map(|s| s.to_vec()).unwrap_or_default();
        hash(
            HASH_DOMAIN,
            &[&signed, &self.time.to_le_bytes(), &self.signature, &co],
        )
    }

    /// A new entry signed by `author`. `time` is set by the server; 0 until then.
    pub fn new(vault: &Id, seq: u64, prev: [u8; 32], op: Op, author: &Identity) -> Self {
        let author_id = author.user_id();
        let signature = author.sign(&Self::signed_bytes(vault, seq, &prev, &author_id, &op));
        Self {
            seq,
            prev,
            time: 0,
            author: author_id,
            op,
            signature,
            co_signature: None,
        }
    }

    /// A `Join` entry: signed by the joiner and by the invite key derived from the code.
    pub fn join(
        vault: &Id,
        seq: u64,
        prev: [u8; 32],
        invite: Id,
        joiner: &Identity,
        invite_keys: &Identity,
    ) -> Self {
        let op = Op::Join {
            invite,
            member: joiner.public(),
        };
        let author = joiner.user_id();
        let bytes = Self::signed_bytes(vault, seq, &prev, &author, &op);
        Self {
            seq,
            prev,
            time: 0,
            author,
            signature: joiner.sign(&bytes),
            co_signature: Some(invite_keys.sign(&bytes)),
            op,
        }
    }
}

/// Status of an invite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum InviteStatus {
    /// Waiting for the code to be used.
    Pending,
    /// Used: the person joined.
    Consumed,
    /// Cancelled by an admin.
    Revoked,
}

/// An invite as known from the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteState {
    /// Keys derived from the code.
    pub keys: PublicIdentity,
    /// Encrypted name.
    pub label: Vec<u8>,
    /// Role on joining.
    pub role: Role,
    /// Scope on joining.
    pub scope: Scope,
    /// Expiry (unix seconds).
    pub expires: i64,
    /// Status.
    pub status: InviteStatus,
    /// Who prepared it.
    pub created_by: UserId,
    /// Who joined with it, once consumed.
    pub joined_by: Option<UserId>,
}

/// A current member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberState {
    /// Public identity.
    pub keys: PublicIdentity,
    /// Role.
    pub role: Role,
    /// Scope (admins: always `All`).
    pub scope: Scope,
    /// The invite the member joined with (`None` for the creator).
    pub invite: Option<Id>,
}

/// The state obtained by replaying a valid log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogState {
    /// Vault id.
    pub vault: Id,
    /// Sequence of the last applied entry.
    pub seq: u64,
    /// Hash of the last applied entry.
    pub head: [u8; 32],
    /// Time of the last applied entry.
    pub time: i64,
    /// Current members.
    pub members: BTreeMap<UserId, MemberState>,
    /// Everyone who was ever a member, with their keys (to verify old signatures).
    pub known: BTreeMap<UserId, PublicIdentity>,
    /// Invites.
    pub invites: BTreeMap<Id, InviteState>,
    /// Live units (General not included).
    pub units: BTreeSet<Id>,
    /// Current key epoch per unit (General included; absent means 0).
    pub epochs: BTreeMap<Id, u32>,
    /// Latest encrypted display names by subject (vault id or user id), with the General
    /// epoch they are encrypted for.
    pub names: BTreeMap<Id, (Vec<u8>, u32)>,
    /// Units (General included) that someone lost access or rights to since their last
    /// rotation (removal, leaving, smaller scope, lower role): an admin must rotate them.
    pub stale_units: BTreeSet<Id>,
    /// The vault was deleted (`DeleteVault`); no entry can follow.
    pub deleted: bool,
}

impl LogState {
    /// Validate a genesis entry and start the state.
    pub fn genesis(vault: Id, entry: &Entry) -> Result<Self, ProtocolError> {
        let Op::Genesis { creator, .. } = &entry.op else {
            return Err(ProtocolError::Log("first entry must be genesis"));
        };
        if entry.seq != 0 || entry.prev != [0; 32] {
            return Err(ProtocolError::Log("genesis must be entry 0"));
        }
        if creator.user_id() != entry.author || entry.co_signature.is_some() {
            return Err(ProtocolError::Log("genesis author"));
        }
        creator.verify(
            &Entry::signed_bytes(&vault, 0, &entry.prev, &entry.author, &entry.op),
            &entry.signature,
        )?;
        let mut members = BTreeMap::new();
        members.insert(
            entry.author,
            MemberState {
                keys: *creator,
                role: Role::Admin,
                scope: Scope::All,
                invite: None,
            },
        );
        Ok(Self {
            vault,
            seq: 0,
            head: entry.hash(&vault),
            time: entry.time,
            members,
            known: BTreeMap::from([(entry.author, *creator)]),
            invites: BTreeMap::new(),
            units: BTreeSet::new(),
            epochs: BTreeMap::new(),
            names: BTreeMap::new(),
            stale_units: BTreeSet::new(),
            deleted: false,
        })
    }

    /// Replay a whole log from genesis.
    pub fn replay(vault: Id, entries: &[Entry]) -> Result<Self, ProtocolError> {
        let (first, rest) = entries
            .split_first()
            .ok_or(ProtocolError::Log("empty log"))?;
        let mut state = Self::genesis(vault, first)?;
        for entry in rest {
            state.apply(entry)?;
        }
        Ok(state)
    }

    /// Replay the log up to and including `seq` (state as it was at that point).
    pub fn at(vault: Id, entries: &[Entry], seq: u64) -> Result<Self, ProtocolError> {
        let end = usize::try_from(seq).map_err(|_| ProtocolError::Unknown("sequence"))?;
        let slice = entries
            .get(..=end)
            .ok_or(ProtocolError::Unknown("sequence"))?;
        Self::replay(vault, slice)
    }

    /// Role of a current member.
    pub fn role(&self, user: &UserId) -> Option<Role> {
        self.members.get(user).map(|m| m.role)
    }

    /// Whether a current member can access `unit`.
    pub fn can_access(&self, user: &UserId, unit: &Id) -> bool {
        self.unit_exists(unit)
            && self
                .members
                .get(user)
                .is_some_and(|m| m.scope.includes(unit))
    }

    /// Whether a pending invite's scope includes `unit`.
    pub fn invite_can_access(&self, invite: &Id, unit: &Id) -> bool {
        self.unit_exists(unit)
            && self
                .invites
                .get(invite)
                .is_some_and(|i| i.status == InviteStatus::Pending && i.scope.includes(unit))
    }

    /// Whether `unit` is General or a live unit.
    pub fn unit_exists(&self, unit: &Id) -> bool {
        *unit == GENERAL_UNIT || self.units.contains(unit)
    }

    /// Current key epoch of a unit.
    pub fn epoch(&self, unit: &Id) -> u32 {
        self.epochs.get(unit).copied().unwrap_or(0)
    }

    fn admins(&self) -> usize {
        self.members
            .values()
            .filter(|m| m.role == Role::Admin)
            .count()
    }

    fn require_role(&self, author: &UserId, minimum: Role) -> Result<(), ProtocolError> {
        match self.role(author) {
            Some(role) if role >= minimum => Ok(()),
            Some(_) => Err(ProtocolError::Forbidden("role too low")),
            None => Err(ProtocolError::Forbidden("not a member")),
        }
    }

    /// Validate `entry` against the current state and apply it.
    pub fn apply(&mut self, entry: &Entry) -> Result<(), ProtocolError> {
        if entry.seq != self.seq + 1 || entry.prev != self.head {
            return Err(ProtocolError::Log("broken chain"));
        }
        if self.deleted {
            return Err(ProtocolError::Log("vault deleted"));
        }
        if entry.time < self.time {
            return Err(ProtocolError::Log("time went backwards"));
        }
        let signed = Entry::signed_bytes(
            &self.vault,
            entry.seq,
            &entry.prev,
            &entry.author,
            &entry.op,
        );

        if let Op::Join { invite, member } = &entry.op {
            self.apply_join(entry, &signed, *invite, member)?;
        } else {
            if entry.co_signature.is_some() {
                return Err(ProtocolError::Log("unexpected co-signature"));
            }
            let author = self
                .members
                .get(&entry.author)
                .ok_or(ProtocolError::Forbidden("not a member"))?;
            author.keys.verify(&signed, &entry.signature)?;
            self.apply_op(&entry.author, &entry.op, entry.time)?;
        }
        self.seq = entry.seq;
        self.head = entry.hash(&self.vault);
        self.time = entry.time;
        Ok(())
    }

    fn apply_join(
        &mut self,
        entry: &Entry,
        signed: &[u8],
        invite: Id,
        member: &PublicIdentity,
    ) -> Result<(), ProtocolError> {
        let state = self
            .invites
            .get(&invite)
            .ok_or(ProtocolError::Unknown("invite"))?;
        if state.status != InviteStatus::Pending {
            return Err(ProtocolError::Log("invite already used or revoked"));
        }
        if entry.time > state.expires {
            return Err(ProtocolError::Log("invite expired"));
        }
        if member.user_id() != entry.author {
            return Err(ProtocolError::Log("join author"));
        }
        if self.members.contains_key(&entry.author) {
            return Err(ProtocolError::Log("already a member"));
        }
        member.verify(signed, &entry.signature)?;
        let co = entry.co_signature.ok_or(ProtocolError::Signature)?;
        state.keys.verify(signed, &co)?;

        let (role, scope) = (state.role, state.scope.clone());
        if let Some(i) = self.invites.get_mut(&invite) {
            i.status = InviteStatus::Consumed;
            i.joined_by = Some(entry.author);
        }
        self.members.insert(
            entry.author,
            MemberState {
                keys: *member,
                role,
                scope,
                invite: Some(invite),
            },
        );
        self.known.insert(entry.author, *member);
        Ok(())
    }

    /// Units (General included) a current member can access.
    pub fn accessible_units(&self, user: &UserId) -> BTreeSet<Id> {
        let mut out: BTreeSet<Id> = self
            .units
            .iter()
            .copied()
            .filter(|u| self.can_access(user, u))
            .collect();
        if self.members.contains_key(user) {
            out.insert(GENERAL_UNIT);
        }
        out
    }

    /// Pending invites prepared by `admin` lapse when they stop being an admin, so a
    /// departing admin cannot keep a backdoor code that still receives new keys.
    fn lapse_invites_of(&mut self, admin: &UserId) {
        for invite in self.invites.values_mut() {
            if invite.created_by == *admin && invite.status == InviteStatus::Pending {
                invite.status = InviteStatus::Revoked;
            }
        }
    }

    fn check_scope(scope: &Scope) -> Result<(), ProtocolError> {
        if scope.named_units() > MAX_SCOPE_UNITS {
            return Err(ProtocolError::Log("scope too large"));
        }
        Ok(())
    }

    fn apply_op(&mut self, author: &UserId, op: &Op, time: i64) -> Result<(), ProtocolError> {
        match op {
            Op::Genesis { .. } | Op::Join { .. } => {
                return Err(ProtocolError::Log("misplaced operation"));
            }
            Op::Invite {
                invite,
                keys,
                label,
                role,
                scope,
                expires,
            } => {
                self.require_role(author, Role::Admin)?;
                if self.invites.contains_key(invite) {
                    return Err(ProtocolError::Log("duplicate invite"));
                }
                if self.invites.len() >= MAX_INVITES {
                    return Err(ProtocolError::Log("too many invites"));
                }
                if *role == Role::Admin && *scope != Scope::All {
                    return Err(ProtocolError::Log("admins have full scope"));
                }
                if label.len() > MAX_LABEL {
                    return Err(ProtocolError::Log("label too large"));
                }
                Self::check_scope(scope)?;
                if *expires <= time || *expires > time.saturating_add(MAX_INVITE_SECONDS) {
                    return Err(ProtocolError::Log("invite validity"));
                }
                self.invites.insert(
                    *invite,
                    InviteState {
                        keys: *keys,
                        label: label.clone(),
                        role: *role,
                        scope: scope.clone(),
                        expires: *expires,
                        status: InviteStatus::Pending,
                        created_by: *author,
                        joined_by: None,
                    },
                );
            }
            Op::RevokeInvite { invite } => {
                self.require_role(author, Role::Admin)?;
                let state = self
                    .invites
                    .get_mut(invite)
                    .ok_or(ProtocolError::Unknown("invite"))?;
                if state.status != InviteStatus::Pending {
                    return Err(ProtocolError::Log("invite not pending"));
                }
                state.status = InviteStatus::Revoked;
            }
            Op::SetRole { user, role } => {
                self.require_role(author, Role::Admin)?;
                let admins = self.admins();
                let member = self
                    .members
                    .get_mut(user)
                    .ok_or(ProtocolError::Unknown("member"))?;
                let was_admin = member.role == Role::Admin;
                if was_admin && *role != Role::Admin && admins == 1 {
                    return Err(ProtocolError::Log("the last admin cannot be demoted"));
                }
                let demoted = *role < member.role;
                member.role = *role;
                if *role == Role::Admin {
                    member.scope = Scope::All;
                }
                if was_admin && *role != Role::Admin {
                    self.lapse_invites_of(user);
                }
                if demoted {
                    // The rotation that follows has an admin re-sign every record of
                    // these units at a newer position, which closes the units to
                    // records signed with the member's former rights (R1-1).
                    let reach = self.accessible_units(user);
                    self.stale_units.extend(reach);
                }
            }
            Op::SetScope { user, scope } => {
                self.require_role(author, Role::Admin)?;
                Self::check_scope(scope)?;
                let before = self.accessible_units(user);
                let member = self
                    .members
                    .get_mut(user)
                    .ok_or(ProtocolError::Unknown("member"))?;
                if member.role == Role::Admin && *scope != Scope::All {
                    return Err(ProtocolError::Log("admins have full scope"));
                }
                member.scope = scope.clone();
                let after = self.accessible_units(user);
                self.stale_units.extend(before.difference(&after).copied());
            }
            Op::Remove { user } => {
                if user != author {
                    self.require_role(author, Role::Admin)?;
                }
                let member = self
                    .members
                    .get(user)
                    .ok_or(ProtocolError::Unknown("member"))?;
                let was_admin = member.role == Role::Admin;
                if was_admin && self.admins() == 1 {
                    return Err(ProtocolError::Log("the last admin cannot be removed"));
                }
                let lost = self.accessible_units(user);
                self.members.remove(user);
                self.stale_units.extend(lost);
                if was_admin {
                    self.lapse_invites_of(user);
                }
            }
            Op::AddUnit { unit, .. } => {
                self.require_role(author, Role::Organiser)?;
                if *unit == GENERAL_UNIT
                    || self.units.contains(unit)
                    || self.epochs.contains_key(unit)
                {
                    return Err(ProtocolError::Log("unit exists"));
                }
                if self.units.len() >= MAX_UNITS {
                    return Err(ProtocolError::Log("too many units"));
                }
                self.units.insert(*unit);
            }
            Op::RemoveUnit { unit } => {
                self.require_role(author, Role::Organiser)?;
                if !self.units.remove(unit) {
                    return Err(ProtocolError::Unknown("unit"));
                }
                self.stale_units.remove(unit);
            }
            Op::Rotate { unit, epoch, .. } => {
                self.require_role(author, Role::Admin)?;
                if !self.unit_exists(unit) {
                    return Err(ProtocolError::Unknown("unit"));
                }
                if *epoch != self.epoch(unit) + 1 {
                    return Err(ProtocolError::Log("epoch must increase by one"));
                }
                self.epochs.insert(*unit, *epoch);
                self.stale_units.remove(unit);
            }
            Op::Name {
                subject,
                name,
                epoch,
            } => {
                // Admins name the vault and anyone; members may name themselves.
                if subject != author {
                    self.require_role(author, Role::Admin)?;
                }
                let is_vault = *subject == self.vault;
                if !is_vault && !self.known.contains_key(subject) {
                    return Err(ProtocolError::Unknown("subject"));
                }
                if *epoch > self.epoch(&GENERAL_UNIT) || name.len() > MAX_LABEL {
                    return Err(ProtocolError::Log("name"));
                }
                self.names.insert(*subject, (name.clone(), *epoch));
            }
            Op::DeleteVault => {
                self.require_role(author, Role::Admin)?;
                self.deleted = true;
            }
        }
        Ok(())
    }
}
