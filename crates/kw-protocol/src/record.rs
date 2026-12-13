//! Item records of a shared vault (design §4.7).
//!
//! A record is one revision of an entry or folder: a fresh item key wrapped by the unit
//! key, the payload and secrets envelopes (suite 1), and the author's signature. The unit
//! folder itself is the record whose item id equals the unit id.

use kw_crypto::ad::AssociatedData;
use kw_crypto::envelope;
use kw_crypto::keys::{SecretBytes, SecretKey};
use serde::{Deserialize, Serialize};

use crate::grant::LogHistory;
use crate::identity::{Identity, Sig, UserId};
use crate::log::{LogState, Role};
use crate::{GENERAL_UNIT, Id, ProtocolError, wire};

const ITEM_KEY: &str = "keyway/v1/shared/item-key";
const PAYLOAD: &str = "keyway/v1/shared/payload";
const SECRETS: &str = "keyway/v1/shared/secrets";
const SIGNED: &str = "keyway/v2/shared/record";

/// One revision of an item in a shared vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemRecord {
    /// Item id.
    #[serde(with = "wire::id")]
    pub item: Id,
    /// Unit the item belongs to.
    #[serde(with = "wire::id")]
    pub unit: Id,
    /// Revision, starting at 1.
    pub revision: u64,
    /// Key epoch of the unit key used.
    pub epoch: u32,
    /// Log position the record was made at (its epoch is the unit epoch there).
    pub at_seq: u64,
    /// Log head (hash of entry `at_seq`) the author saw.
    #[serde(with = "wire::hex_array")]
    pub head: [u8; 32],
    /// Item key wrapped by the unit key (empty for deletions).
    #[serde(with = "wire::b64")]
    pub wrapped_key: Vec<u8>,
    /// Metadata envelope (empty for deletions).
    #[serde(with = "wire::b64")]
    pub payload: Vec<u8>,
    /// Secrets envelope.
    #[serde(
        default,
        with = "wire::b64_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub secrets: Option<Vec<u8>>,
    /// Tombstone.
    #[serde(default)]
    pub deleted: bool,
    /// Author.
    #[serde(with = "wire::id")]
    pub author: UserId,
    /// Author's signature.
    #[serde(with = "wire::hex_array")]
    pub signature: Sig,
}

/// Decrypted content of a record.
#[derive(Debug)]
pub struct Opened {
    /// Metadata (JSON of the item).
    pub payload: SecretBytes,
    /// Secrets (JSON), if any.
    pub secrets: Option<SecretBytes>,
}

fn context(
    purpose: &str,
    vault: &Id,
    item: &Id,
    unit: &Id,
    revision: u64,
    epoch: u32,
) -> AssociatedData {
    AssociatedData::new(purpose)
        .with(vault.as_bytes())
        .with(item.as_bytes())
        .with(unit.as_bytes())
        .with(&revision.to_le_bytes())
        .with(&epoch.to_le_bytes())
}

/// The role needed to write `item` in `unit`: unit folders need an organizer.
fn required_role(item: &Id, unit: &Id) -> Role {
    if item == unit && *unit != GENERAL_UNIT {
        Role::Organiser
    } else {
        Role::Editor
    }
}

/// Whether `author` may write `item` in `unit` according to `state`.
pub fn may_write(
    state: &LogState,
    author: &UserId,
    item: &Id,
    unit: &Id,
) -> Result<(), ProtocolError> {
    match state.role(author) {
        None => return Err(ProtocolError::Forbidden("not a member")),
        Some(role) if role < required_role(item, unit) => {
            return Err(ProtocolError::Forbidden("role too low"));
        }
        Some(_) => {}
    }
    if !state.can_access(author, unit) {
        return Err(ProtocolError::Forbidden("unit outside scope"));
    }
    Ok(())
}

/// Whether `author` was allowed to write `item` in `unit` after entry `seq` of
/// `history`, and the unit still exists. This is how a record is judged: by the rights
/// its author had at the position it names. A position where the author had no right
/// (before joining, after leaving, removal or demotion) is refused, while an edit made
/// before the author left stays valid for everyone (security audit R1-1).
pub fn may_write_at(
    history: &LogHistory,
    author: &UserId,
    item: &Id,
    unit: &Id,
    seq: u64,
) -> Result<(), ProtocolError> {
    match history.rights_at(author, seq) {
        None => return Err(ProtocolError::Forbidden("not a member")),
        Some((role, _)) if role < required_role(item, unit) => {
            return Err(ProtocolError::Forbidden("role too low"));
        }
        Some(_) => {}
    }
    if !history.can_access_at(author, unit, seq) || !history.current().unit_exists(unit) {
        return Err(ProtocolError::Forbidden("unit outside scope"));
    }
    Ok(())
}

impl ItemRecord {
    fn signed_bytes(&self, vault: &Id) -> Vec<u8> {
        AssociatedData::new(SIGNED)
            .with(vault.as_bytes())
            .with(self.item.as_bytes())
            .with(self.unit.as_bytes())
            .with(&self.revision.to_le_bytes())
            .with(&self.epoch.to_le_bytes())
            .with(&self.at_seq.to_le_bytes())
            .with(&self.head)
            .with(&self.wrapped_key)
            .with(&self.payload)
            .with(self.secrets.as_deref().unwrap_or_default())
            .with(&[u8::from(self.deleted)])
            .with(self.author.as_bytes())
            .as_bytes()
            .to_vec()
    }

    /// Encrypt and sign a revision with a fresh item key (`None` payload = deletion).
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        state: &LogState,
        item: Id,
        unit: Id,
        revision: u64,
        unit_key: &SecretKey,
        content: Option<(&[u8], Option<&[u8]>)>,
        author: &Identity,
    ) -> Result<Self, ProtocolError> {
        let author_id = author.user_id();
        may_write(state, &author_id, &item, &unit)?;
        let vault = state.vault;
        let epoch = state.epoch(&unit);
        let (wrapped_key, payload, secrets, deleted) = match content {
            None => (Vec::new(), Vec::new(), None, true),
            Some((payload, secrets)) => {
                let item_key = SecretKey::generate()?;
                let wrapped = envelope::seal(
                    unit_key,
                    &context(ITEM_KEY, &vault, &item, &unit, revision, epoch),
                    item_key.expose(),
                )?;
                let payload = envelope::seal(
                    &item_key,
                    &context(PAYLOAD, &vault, &item, &unit, revision, epoch),
                    payload,
                )?;
                let secrets = secrets
                    .map(|s| {
                        envelope::seal(
                            &item_key,
                            &context(SECRETS, &vault, &item, &unit, revision, epoch),
                            s,
                        )
                    })
                    .transpose()?;
                (wrapped, payload, secrets, false)
            }
        };
        let mut record = Self {
            item,
            unit,
            revision,
            epoch,
            at_seq: state.seq,
            head: state.head,
            wrapped_key,
            payload,
            secrets,
            deleted,
            author: author_id,
            signature: [0; 64],
        };
        record.signature = author.sign(&record.signed_bytes(&vault));
        Ok(record)
    }

    /// Check the record on its own: made on our history (`head` at `at_seq`), sealed
    /// with the unit epoch current at `at_seq`, the author allowed to write it at
    /// `at_seq` ([`may_write_at`]), and the signature.
    ///
    /// A member who has since left can therefore not lose an edit they made while
    /// they still could (R1-1). What stops a removed member from signing *new* records
    /// at an old position: the server accepts a write only from a member who may write
    /// it now, an admin re-encrypts (and so re-signs at a newer position) every record
    /// of the units the member could reach right after the removal, and a revision
    /// signed at a position older than the one held is refused ([`ItemRecord::verify_update`]).
    pub fn verify(&self, history: &LogHistory) -> Result<(), ProtocolError> {
        history.check_position(self.at_seq, &self.head)?;
        let state = history.current();
        if self.revision == 0
            || self.deleted != self.payload.is_empty()
            || (self.deleted && (!self.wrapped_key.is_empty() || self.secrets.is_some()))
        {
            return Err(ProtocolError::Malformed("record"));
        }
        if self.epoch != history.epoch_at(self.at_seq, &self.unit)? {
            return Err(ProtocolError::Log("record epoch"));
        }
        may_write_at(history, &self.author, &self.item, &self.unit, self.at_seq)?;
        let author = state
            .known
            .get(&self.author)
            .ok_or(ProtocolError::Unknown("member"))?;
        author.verify(&self.signed_bytes(&state.vault), &self.signature)
    }

    /// Whether the record carries a valid signature of its author (a member known to
    /// the log), regardless of every other rule. Used to decide whether a refused record
    /// may still be trusted for its revision number (R3-6).
    pub fn signed_by_author(&self, state: &LogState) -> bool {
        state.known.get(&self.author).is_some_and(|author| {
            author
                .verify(&self.signed_bytes(&state.vault), &self.signature)
                .is_ok()
        })
    }

    /// Check the record as the next revision of `previous` (the revision held, if any):
    /// [`ItemRecord::verify`], plus newer revision, position not older than the
    /// previous one, and moving an item between units needs write access to both. The
    /// server and every client apply this same rule.
    pub fn verify_update(
        &self,
        history: &LogHistory,
        previous: Option<&ItemRecord>,
    ) -> Result<(), ProtocolError> {
        self.verify(history)?;
        // From an author who may no longer write the item: accepted only while the unit's
        // key has not been rotated since. After a removal (or demotion) an admin rotates
        // the unit and re-encrypts, and so re-signs, every record of it, so nothing
        // legitimate from that author is left behind (the admin takes in what the member
        // wrote before the rotation: R1-1). This holds whether or not this device already
        // has the item: a removed member cannot plant new items, nor revisions of items
        // held, through a server that withholds the admin's re-encryption (R1-1, R3-2).
        let state = history.current();
        if may_write(state, &self.author, &self.item, &self.unit).is_err()
            && self.epoch < state.epoch(&self.unit)
        {
            return may_write(state, &self.author, &self.item, &self.unit);
        }
        let Some(previous) = previous else {
            return Ok(());
        };
        if previous.item != self.item {
            return Err(ProtocolError::Malformed("record"));
        }
        if self.revision <= previous.revision || self.at_seq < previous.at_seq {
            return Err(ProtocolError::Log("record older than the one held"));
        }
        if previous.unit != self.unit {
            may_write_at(
                history,
                &self.author,
                &self.item,
                &previous.unit,
                self.at_seq,
            )?;
        }
        Ok(())
    }

    /// Decrypt with the unit key of the record's epoch.
    pub fn open(&self, vault: &Id, unit_key: &SecretKey) -> Result<Opened, ProtocolError> {
        if self.deleted {
            return Err(ProtocolError::Malformed("deleted record"));
        }
        let ctx = |purpose| {
            context(
                purpose,
                vault,
                &self.item,
                &self.unit,
                self.revision,
                self.epoch,
            )
        };
        let item_key = SecretKey::from_slice(
            envelope::open(unit_key, &ctx(ITEM_KEY), &self.wrapped_key)?.expose(),
        )?;
        let payload = envelope::open(&item_key, &ctx(PAYLOAD), &self.payload)?;
        let secrets = self
            .secrets
            .as_ref()
            .map(|s| envelope::open(&item_key, &ctx(SECRETS), s))
            .transpose()?;
        Ok(Opened { payload, secrets })
    }
}
