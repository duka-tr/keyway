//! Blocking HTTPS client for the sync server API v1 (design §5).
//!
//! TLS uses the operating system's trust store (corporate TLS inspection works), and the
//! system/ environment proxy settings. The device logs in by signing a challenge; the
//! session token is renewed transparently.

use std::sync::Mutex;
use std::time::Duration;

use kw_protocol::grant::{Grant, Recipient};
use kw_protocol::identity::{
    DeviceCert, Identity, Sig, device_auth_message, device_possession_message,
};
use kw_protocol::log::Entry;
use kw_protocol::record::ItemRecord;
use kw_protocol::{Id, PROTOCOL_VERSION};
use serde::Deserialize;
use serde_json::{Value, json};
use ureq::Agent;

use crate::SyncError;

/// Invite holders sign this to read before joining (must match the server).
pub(crate) const INVITE_PROOF_DOMAIN: &str = "keyway/v1/invite-access";
/// The transfer key signs this to take a device transfer (must match the server).
pub(crate) const TRANSFER_PROOF_DOMAIN: &str = "keyway/v1/transfer-take";
/// Most rows one paged read follows before it gives up (a broken or hostile server).
const MAX_ROWS: usize = 1_000_000;
/// Most pages one paged read follows. An honest server's record pages are full (1,000
/// rows, 4 MiB, or 4,000 rows scanned for an empty page), so a vault at the record
/// quota takes well under a hundred; a server that keeps answering "more" is not
/// followed for ever while the team lock is held (R3-5).
const MAX_PAGES: usize = 5_000;

/// Proof of an invite code, sent with reads and the join.
#[derive(Debug, Clone, Copy)]
pub struct InviteProof {
    /// Invite id.
    pub invite: Id,
    /// Signature by the invite key.
    pub signature: Sig,
}

impl InviteProof {
    /// Sign the proof for `user` with the invite keys.
    pub fn new(vault: &Id, invite: Id, user: &Id, invite_keys: &Identity) -> Self {
        let message = kw_crypto::ad::AssociatedData::new(INVITE_PROOF_DOMAIN)
            .with(vault.as_bytes())
            .with(invite.as_bytes())
            .with(user.as_bytes());
        Self {
            invite,
            signature: invite_keys.sign(message.as_bytes()),
        }
    }

    /// JSON form (also used as the registration admission).
    pub(crate) fn json_value(&self) -> Value {
        self.json()
    }

    fn json(&self) -> Value {
        json!({ "invite": self.invite.to_string(), "signature": hex::encode(self.signature) })
    }

    fn query(&self) -> String {
        format!(
            "invite={}&proof={}",
            self.invite,
            hex::encode(self.signature)
        )
    }
}

/// A connection to one sync server, for one device of one user.
pub struct Server {
    base: String,
    agent: Agent,
    identity: Identity,
    device: Identity,
    token: Mutex<Option<String>>,
    admission: Mutex<Option<Value>>,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Server({})", self.base)
    }
}

enum Method {
    Get,
    Post,
}

fn map_code(status: u16, code: &str) -> SyncError {
    match (status, code) {
        (401, _) => SyncError::Unauthorized,
        // The server says we have no access. That is not proof of a removal: only a
        // signed `Remove` (or `DeleteVault`) in the log is (security audit B-5).
        (_, "removed" | "not_member" | "deleted") | (404 | 410, _) => SyncError::NotMember,
        // A new identity needs the creation token (or an invite) to register.
        (_, "admission") => SyncError::NotAdmitted,
        // Reserved for servers with managed accounts (docs/design/server-accounts.md).
        (_, "account_suspended") => SyncError::AccountSuspended,
        (_, "account_expired") => SyncError::AccountExpired,
        (_, "forbidden") => SyncError::Forbidden,
        (_, "creation_token") => SyncError::CreationToken,
        (_, "device_limit") => SyncError::DeviceLimit,
        _ => SyncError::Server(code.to_owned()),
    }
}

impl Server {
    /// A client for `base` (e.g. `https://keyway.example.com`) acting as `device` of the
    /// user `identity`. The key the server sees is derived from `device` for this server
    /// and this user, so a login signed for one server is worthless at another and a
    /// malicious server cannot replay it elsewhere (security audit C-3).
    pub fn new(base: &str, identity: Identity, device: Identity) -> Result<Self, SyncError> {
        // The canonical form (lower case, no default port): logins are signed for it
        // and the device key is derived from it (R1-11).
        let base = kw_protocol::code::canonical_server(base).map_err(|_| SyncError::InvalidCode)?;
        let mut config = Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(30)))
            .timeout_connect(Some(Duration::from_secs(5)))
            .user_agent(concat!("KeyWay/", env!("CARGO_PKG_VERSION")));
        if base.starts_with("https://") {
            config = config.tls_config(
                ureq::tls::TlsConfig::builder()
                    .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                    .build(),
            );
        }
        let device =
            device.derive_child(&format!("keyway/v2/device/{base}/{}", identity.user_id()));
        Ok(Self {
            base,
            agent: config.build().new_agent(),
            identity,
            device,
            token: Mutex::new(None),
            admission: Mutex::new(None),
        })
    }

    /// Base URL.
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Why this identity may register here if it is not a member of a vault on this
    /// server yet: the creation token (creating a vault).
    pub fn admit_with_token(&self, token: Option<&str>) {
        self.set_admission(json!({ "kind": "token", "token": token.unwrap_or_default() }));
    }

    /// …or an invite (joining a vault).
    pub fn admit_with_invite(&self, vault: &Id, proof: &InviteProof) {
        self.set_admission(
            json!({ "kind": "invite", "vault": vault.to_string(), "proof": proof.json_value() }),
        );
    }

    fn set_admission(&self, value: Value) {
        if let Ok(mut a) = self.admission.lock() {
            *a = Some(value);
        }
    }

    fn send(
        &self,
        method: &Method,
        path: &str,
        body: Option<&Value>,
        token: Option<&str>,
    ) -> Result<(u16, Value), SyncError> {
        let url = format!("{}{path}", self.base);
        let auth = token.map(|t| format!("Bearer {t}"));
        let result = match method {
            Method::Get => {
                let mut req = self.agent.get(&url);
                if let Some(a) = &auth {
                    req = req.header("Authorization", a);
                }
                req.call()
            }
            Method::Post => {
                let mut req = self.agent.post(&url);
                if let Some(a) = &auth {
                    req = req.header("Authorization", a);
                }
                req.send_json(body.cloned().unwrap_or(Value::Null))
            }
        };
        let mut response = result.map_err(|_| SyncError::Offline)?;
        let status = response.status().as_u16();
        let value = if status == 204 {
            Value::Null
        } else {
            response
                .body_mut()
                .read_json::<Value>()
                .unwrap_or(Value::Null)
        };
        Ok((status, value))
    }

    fn check(status: u16, value: Value) -> Result<Value, SyncError> {
        if (200..300).contains(&status) {
            Ok(value)
        } else {
            Err(map_code(status, value["error"].as_str().unwrap_or("")))
        }
    }

    /// An unauthenticated call.
    fn public(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value, SyncError> {
        let (status, value) = self.send(&method, path, body.as_ref(), None)?;
        Self::check(status, value)
    }

    /// An authenticated call; logs in (again) when needed.
    fn call(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value, SyncError> {
        for attempt in 0..2 {
            // Copy the token out first: the lock must not be held while logging in.
            let cached = self.token.lock().map_err(|_| SyncError::Storage)?.clone();
            let token = match cached {
                Some(t) if attempt == 0 => t,
                _ => self.login()?,
            };
            let (status, value) = self.send(&method, path, body.as_ref(), Some(&token))?;
            if status == 401 && attempt == 0 {
                continue;
            }
            return Self::check(status, value);
        }
        Err(SyncError::Unauthorized)
    }

    /// Check the server and its protocol version.
    pub fn health(&self) -> Result<u32, SyncError> {
        let v = self.public(Method::Get, "/v1/health", None)?;
        let protocol = v["protocol"]
            .as_u64()
            .and_then(|p| u32::try_from(p).ok())
            .unwrap_or(0);
        if protocol != PROTOCOL_VERSION {
            return Err(SyncError::IncompatibleServer);
        }
        Ok(protocol)
    }

    /// Register this device (idempotent) and log in.
    fn login(&self) -> Result<String, SyncError> {
        let cert = DeviceCert::issue(&self.identity, &self.device);
        let possession = self
            .device
            .sign(&device_possession_message(&cert.user, &cert.device_key));
        let admission = self
            .admission
            .lock()
            .map_err(|_| SyncError::Storage)?
            .clone();
        self.public(
            Method::Post,
            "/v1/devices",
            Some(json!({
                "identity": self.identity.public(),
                "cert": cert,
                "possession": hex::encode(possession),
                "admission": admission,
            })),
        )?;
        let key = self.device.public().sign;
        let c = self.public(
            Method::Post,
            "/v1/auth/challenge",
            Some(json!({ "deviceKey": hex::encode(key) })),
        )?;
        let challenge: [u8; 32] = c["challenge"]
            .as_str()
            .and_then(|t| hex::decode(t).ok())
            .and_then(|b| b.try_into().ok())
            .ok_or(SyncError::Unauthorized)?;
        let message = device_auth_message(&challenge, &key, &self.base);
        let s = self.public(
            Method::Post,
            "/v1/auth/session",
            Some(json!({
                "deviceKey": hex::encode(key),
                "challenge": hex::encode(challenge),
                "signature": hex::encode(self.device.sign(&message)),
                "origin": self.base,
            })),
        )?;
        let token = s["token"]
            .as_str()
            .ok_or(SyncError::Unauthorized)?
            .to_owned();
        *self.token.lock().map_err(|_| SyncError::Storage)? = Some(token.clone());
        Ok(token)
    }

    /// Vaults this user belongs to on this server.
    pub fn my_vaults(&self) -> Result<Vec<Id>, SyncError> {
        let v = self.call(Method::Get, "/v1/vaults", None)?;
        Ok(v["vaults"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().and_then(kw_protocol::wire::parse_id))
            .collect())
    }

    /// Create a vault.
    pub fn create_vault(
        &self,
        vault: &Id,
        genesis: &Entry,
        creation_token: Option<&str>,
    ) -> Result<Entry, SyncError> {
        let v = self.call(
            Method::Post,
            "/v1/vaults",
            Some(json!({ "vault": vault.to_string(), "genesis": genesis, "creationToken": creation_token })),
        )?;
        Ok(serde_json::from_value(v)?)
    }

    /// Log entries after `after` (every page).
    pub fn read_log(
        &self,
        vault: &Id,
        after: Option<u64>,
        proof: Option<&InviteProof>,
    ) -> Result<Vec<Entry>, SyncError> {
        let mut out: Vec<Entry> = Vec::new();
        loop {
            let from = out.last().map(|e| e.seq).or(after);
            let mut query = from.map(|a| format!("after={a}")).unwrap_or_default();
            if let Some(p) = proof {
                if !query.is_empty() {
                    query.push('&');
                }
                query.push_str(&p.query());
            }
            let v = self.call(
                Method::Get,
                &format!("/v1/vaults/{vault}/log?{query}"),
                None,
            )?;
            let page: Vec<Entry> = serde_json::from_value(v["entries"].clone())?;
            // A page must continue where the last one ended; a server repeating or
            // rewinding pages is not followed forever (R1-10).
            let next = match from {
                None => 0,
                Some(f) => f
                    .checked_add(1)
                    .ok_or_else(|| SyncError::Server("paging".into()))?,
            };
            if page.first().is_some_and(|e| e.seq != next) {
                return Err(SyncError::Server("paging".into()));
            }
            let empty = page.is_empty();
            out.extend(page);
            if empty || !v["more"].as_bool().unwrap_or(false) {
                return Ok(out);
            }
            if out.len() > MAX_ROWS {
                return Err(SyncError::Server("paging".into()));
            }
        }
    }

    /// Append an entry; `Server("log_conflict")` when the head moved on.
    pub fn append_log(
        &self,
        vault: &Id,
        entry: &Entry,
        proof: Option<&InviteProof>,
    ) -> Result<Entry, SyncError> {
        let v = self.call(
            Method::Post,
            &format!("/v1/vaults/{vault}/log"),
            Some(json!({ "entry": entry, "inviteProof": proof.map(InviteProof::json) })),
        )?;
        Ok(serde_json::from_value(v)?)
    }

    /// Grants for this user (or an invite) after a cursor (every page).
    pub fn read_grants(
        &self,
        vault: &Id,
        after: i64,
        proof: Option<&InviteProof>,
    ) -> Result<Vec<(i64, Grant)>, SyncError> {
        #[derive(Deserialize)]
        struct Row {
            cursor: i64,
            grant: Grant,
        }
        let mut out: Vec<(i64, Grant)> = Vec::new();
        loop {
            let from = out.last().map_or(after, |(c, _)| *c);
            let mut query = format!("after={from}");
            if let Some(p) = proof {
                query.push('&');
                query.push_str(&p.query());
            }
            let v = self.call(
                Method::Get,
                &format!("/v1/vaults/{vault}/grants?{query}"),
                None,
            )?;
            let rows: Vec<Row> = serde_json::from_value(v["grants"].clone())?;
            // Cursors must move forward (R1-10).
            if rows.first().is_some_and(|r| r.cursor <= from) {
                return Err(SyncError::Server("paging".into()));
            }
            let empty = rows.is_empty();
            out.extend(rows.into_iter().map(|r| (r.cursor, r.grant)));
            if empty || !v["more"].as_bool().unwrap_or(false) {
                return Ok(out);
            }
            if out.len() > MAX_ROWS {
                return Err(SyncError::Server("paging".into()));
            }
        }
    }

    /// Which grants of the current epochs exist, with who delivered them (every page).
    pub fn grant_index(&self, vault: &Id) -> Result<Vec<IndexEntry>, SyncError> {
        #[derive(Deserialize)]
        struct Row {
            cursor: i64,
            #[serde(with = "kw_protocol::wire::id")]
            unit: Id,
            epoch: u32,
            recipient: Recipient,
            #[serde(with = "kw_protocol::wire::id")]
            granter: Id,
        }
        let mut out = Vec::new();
        let mut after = 0;
        loop {
            let v = self.call(
                Method::Get,
                &format!("/v1/vaults/{vault}/grant-index?after={after}"),
                None,
            )?;
            let rows: Vec<Row> = serde_json::from_value(v["index"].clone())?;
            let last = rows.last().map_or(after, |r| r.cursor);
            let moved = last > after && rows.iter().all(|r| r.cursor > after);
            out.extend(rows.into_iter().map(|r| IndexEntry {
                unit: r.unit,
                epoch: r.epoch,
                recipient: r.recipient,
                granter: r.granter,
            }));
            if !v["more"].as_bool().unwrap_or(false) {
                return Ok(out);
            }
            if !moved || out.len() > MAX_ROWS {
                return Err(SyncError::Server("paging".into()));
            }
            after = last;
        }
    }

    /// Store grants.
    pub fn put_grants(&self, vault: &Id, grants: &[Grant]) -> Result<(), SyncError> {
        for chunk in grants.chunks(400) {
            self.call(
                Method::Post,
                &format!("/v1/vaults/{vault}/grants"),
                Some(json!({ "grants": chunk })),
            )?;
        }
        Ok(())
    }

    /// Records after a cursor (each with its cursor), and the newest cursor (every page).
    pub fn read_items(
        &self,
        vault: &Id,
        after: i64,
    ) -> Result<(Vec<(i64, ItemRecord)>, i64), SyncError> {
        #[derive(Deserialize)]
        struct Row {
            cursor: i64,
            record: ItemRecord,
        }
        let mut out = Vec::new();
        let mut cursor = after;
        for _ in 0..MAX_PAGES {
            let v = self.call(
                Method::Get,
                &format!("/v1/vaults/{vault}/items?after={cursor}"),
                None,
            )?;
            let rows: Vec<Row> = serde_json::from_value(v["items"].clone())?;
            let next = v["cursor"].as_i64().unwrap_or(cursor);
            out.extend(rows.into_iter().map(|r| (r.cursor, r.record)));
            // Rows and pages are capped like every other paged read (R3-5).
            if out.len() > MAX_ROWS {
                return Err(SyncError::Server("paging".into()));
            }
            // Stop on a page that does not move the cursor (a broken server).
            let moved = next > cursor;
            cursor = cursor.max(next);
            if !moved || !v["more"].as_bool().unwrap_or(false) {
                return Ok((out, cursor));
            }
        }
        Err(SyncError::Server("paging".into()))
    }

    /// Store records (all or nothing).
    pub fn put_items(&self, vault: &Id, records: &[ItemRecord]) -> Result<(), SyncError> {
        for chunk in records.chunks(400) {
            self.call(
                Method::Post,
                &format!("/v1/vaults/{vault}/items"),
                Some(json!({ "records": chunk })),
            )?;
        }
        Ok(())
    }

    /// Change history (admins, every page).
    pub fn changes(&self, vault: &Id, after: i64) -> Result<Vec<Change>, SyncError> {
        let mut out: Vec<Change> = Vec::new();
        for _ in 0..MAX_PAGES {
            let from = out.last().map_or(after, |c| c.cursor);
            let v = self.call(
                Method::Get,
                &format!("/v1/vaults/{vault}/changes?after={from}"),
                None,
            )?;
            let page: Vec<Change> = serde_json::from_value(v["changes"].clone())?;
            // Cursors must move forward, within the page and from one page to the next;
            // a server repeating or rewinding pages is not followed (R3-5).
            let mut last = from;
            for change in &page {
                if change.cursor <= last {
                    return Err(SyncError::Server("paging".into()));
                }
                last = change.cursor;
            }
            let empty = page.is_empty();
            out.extend(page);
            if empty || !v["more"].as_bool().unwrap_or(false) {
                return Ok(out);
            }
            if out.len() > MAX_ROWS {
                return Err(SyncError::Server("paging".into()));
            }
        }
        Err(SyncError::Server("paging".into()))
    }

    /// Park an encrypted identity for a new device.
    pub fn put_transfer(
        &self,
        id: &Id,
        key: [u8; 32],
        blob: &str,
        expires: i64,
    ) -> Result<(), SyncError> {
        self.call(
            Method::Post,
            "/v1/transfers",
            Some(json!({ "id": id.to_string(), "key": hex::encode(key), "blob": blob, "expires": expires })),
        )
        .map(drop)
    }

    /// Take a parked identity (no session: the new device has no identity yet).
    pub fn take_transfer(base: &str, id: &Id, signature: &Sig) -> Result<String, SyncError> {
        let anonymous = Self::new(base, Identity::generate()?, Identity::generate()?)?;
        let v = anonymous
            .public(
                Method::Post,
                &format!("/v1/transfers/{id}/take"),
                Some(json!({ "signature": hex::encode(signature) })),
            )
            .map_err(|e| match e {
                // Taken already, expired, or never parked: not an access question.
                SyncError::NotMember => SyncError::TransferUnusable,
                // The code's key does not match the parked transfer: a mistyped code.
                SyncError::Unauthorized => SyncError::InvalidCode,
                other => other,
            })?;
        v["blob"]
            .as_str()
            .map(str::to_owned)
            .ok_or(SyncError::NotFound)
    }
}

/// One grant that exists on the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexEntry {
    /// Unit.
    pub unit: Id,
    /// Epoch.
    pub epoch: u32,
    /// Recipient.
    pub recipient: Recipient,
    /// Who delivered it.
    pub granter: Id,
}

/// A change in the admins' report (names still encrypted).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Change {
    /// Cursor.
    pub cursor: i64,
    /// Unix seconds.
    pub time: i64,
    /// Author.
    #[serde(with = "kw_protocol::wire::id")]
    pub author: Id,
    /// Item.
    #[serde(with = "kw_protocol::wire::id")]
    pub item: Id,
    /// Unit.
    #[serde(with = "kw_protocol::wire::id")]
    pub unit: Id,
    /// `created`, `updated` or `deleted`.
    pub action: String,
}
