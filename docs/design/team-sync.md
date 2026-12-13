# Design: shared vaults and team sync

- Status: Accepted (2026-11-28), implementation in progress
- Decision record: [ADR 0017](../adr/0017-shared-vaults.md)
- Supersedes the Phase 3 sketch in the roadmap (central server with a web admin panel)

This document is the reference for Phase 3. It describes what users can do, the
cryptographic protocol, the server API, the client changes and the implementation plan.
The sync server itself is a separate product (KeyWay Server, not open source); this
document describes only what the client in this repository expects from it.
Wire formats are fixed in `crates/kw-protocol` and frozen by golden vectors once released.

## 1. Goals and non-goals

**Goals**

1. Any user can create a *shared vault* on a server of their choice, invite people and
   manage them entirely from inside KeyWay. There is no web panel.
2. The server never sees secrets, names or keys. A stolen or malicious server can deny
   service and see metadata (sizes, timings, who is a member of which vault id), but it
   cannot read or forge content, and it cannot add itself or anyone else to a vault.
3. Joining is one step: the admin prepares the person (name, role, folders) and sends a
   code; entering the code activates the membership immediately, even when no admin is
   online.
4. Roles per vault, with per-member folder exclusions that are enforced by cryptography,
   not only by the server.
5. Removing a member cuts access at once, removes the local copy when their client next
   connects, rotates the affected keys without disturbing the others, and lists the
   secrets that should be changed.
6. Works offline: every device keeps an encrypted replica; edits made offline are synced
   later. Conflicts never lose data.
7. Professional quality: written protocol, golden vectors, independent crypto
   implementation in tests, smoke tests for every feature, a threat model.

**Non-goals (for now)**

- Mobile clients and a browser extension.
- A central organization console (company-wide view across vaults). The protocol leaves
  room for a metadata-only console later (section 11).
- Peer-to-peer sync without a server.

## 2. Concepts and vocabulary

| Term | Meaning |
|---|---|
| **Personal vault** | The existing local vault. Never leaves the device. |
| **Shared vault** | A vault stored (encrypted) on a server and replicated to its members. UI: a tab next to "Personal". |
| **Server** | A KeyWay sync server: the one run by duka.tr, or one an organization runs on its own machine. It is untrusted by design. |
| **User** | A person, identified by an identity key pair. The same identity is used on all their devices and all servers. |
| **Device** | One installation of KeyWay, with its own device key, certified by the user's identity. |
| **Member** | A user in a shared vault, with a role and a folder scope. |
| **Unit** | A top-level folder of a shared vault (for example a team, a project or a group of systems). Units are the granularity of access. Each unit has its own key. Sub-folders and entries belong to the unit of their top-level folder. |
| **General** | The implicit unit for entries and folders at the top level of the shared vault (not inside a unit folder). Every member can access it. Its key also encrypts vault-wide settings (the vault name). |
| **Membership log** | An append-only, hash-chained, signed list of membership operations. The source of truth for who may do what. |

## 3. Roles and scope

| Role (TR / EN) | May |
|---|---|
| Görüntüleyici / Viewer | Use entries in scope: fill in, copy. |
| Düzenleyici / Editor | Viewer + create, change and delete entries and sub-folders inside units in scope. |
| Yapılandırıcı / Organizer | Editor + create, rename and delete units (top-level folders). |
| Yönetici / Admin | Everything: members, invites, roles, scopes, vault settings, reports. All admins are equal; an admin may remove any member, including the creator. |

**Scope** of a member: `All`, `AllExcept(units)` or `Only(units)`. Admins always have
`All`. Defaults: an invite starts with `All`; the admin may exclude units. New units are
delivered automatically to members whose scope includes them (`All` and `AllExcept`), not
to `Only` members.

**Protocol rule:** the last admin cannot be removed or demoted. (The UI also warns when a
vault has a single admin; the team decides whether to add more.)

## 4. Cryptography

### 4.1 Primitives

| Purpose | Primitive |
|---|---|
| Signatures | Ed25519 (`ed25519-dalek`), strict verification |
| Public-key encryption (key delivery) | HPKE base mode, RFC 9180: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305 (`hpke` crate) |
| Symmetric content encryption | The existing suite 1 envelope (XChaCha20-Poly1305, ADR 0004) |
| Hashes / KDF | SHA-256, HKDF-SHA256 (existing) |
| Codes | Crockford Base32 with checksum (as the recovery key) |

All signed and encrypted structures use **domain-separated, length-prefixed canonical
encodings** (the same scheme as the associated data in `kw-crypto::ad`), never JSON text,
so signatures do not depend on serialization details. JSON is only the transport.

### 4.2 Keys

```
User identity  (in the personal vault, encrypted by the personal vault key)
 ├─ identity signing key      Ed25519   -> user id = SHA-256(signing public key)[..16]
 └─ identity encryption key   X25519    (HPKE recipient)

Device key     Ed25519, per installation; certified: Sign_identity("device", user, device pk)

Shared vault
 ├─ unit key  K(unit, epoch)  32 bytes, one per unit and key epoch (General included)
 │    └─ item key  (random per item revision), wrapped by K(unit, epoch)
 │         └─ item payload / secrets envelopes (suite 1)
 └─ vault settings (name, ...) encrypted with K(General, epoch)
```

Unit keys are **never** stored on the server in the clear. They reach members only as
**key grants** (4.4).

### 4.3 Membership log

Each entry: `seq`, `prev` (SHA-256 of the previous entry), `time` (assigned by the
server, informational), `author` (user id), `op`, `signatures`.

| Op | Signed by | Effect |
|---|---|---|
| `Genesis { vault, creator, commitment }` | creator | Creates the vault; creator is admin with `All`. `commitment` commits to the General key of epoch 0. |
| `Invite { invite_id, invite_sign_pk, invite_enc_pk, label_ct, role, scope, expires }` | admin | Prepares a person; `label_ct` = their name, encrypted with the General key. |
| `Join { invite_id, member }` | invite key **and** the joiner's identity key | Turns the invite into a member with the invite's role and scope. One join per invite, before `expires`. |
| `RevokeInvite { invite_id }` | admin | |
| `SetRole { user, role }`, `SetScope { user, scope }` | admin | |
| `Remove { user }` | admin (or the user themselves: "leave vault") | |
| `AddUnit { unit, commitment }`, `RemoveUnit { unit }` | organizer or admin | Declares units so that scopes can name them; `commitment` commits to the unit's first key. |
| `Rotate { unit, epoch, commitment }` | admin | Announces a new key epoch for a unit (after a removal, a smaller scope or a demotion) and commits to the new key. |
| `Name { subject, name, epoch }` | admin (or the member for their own name) | Display name of the vault (`subject` = vault id) or of a member, encrypted with the General key of `epoch`. Re-issued after a General rotation. |
| `DeleteVault` | admin | Deletes the vault for everyone. Nothing can follow it; members' devices verify it before deleting their copy (protocol 2). |

Validation (done by the server **and** by every client, from genesis): hash chain intact,
signatures valid, author held the required role at that point, last admin rule, invite
not expired/consumed/revoked. Protocol 2 adds: bounded entries (labels and names 1 KiB,
scopes 512 units, 2000 units, 2000 invites), invites valid at most 31 days after their
entry, pending invites lapse when their creator stops being an admin (removed or
demoted), and the replayed state tracks *stale units*: every unit someone lost access
or rights to (removal, leaving, smaller scope, lower role) until it is rotated. The key
commitment is `SHA-256(canon("keyway/v2/unit-key-commitment", vault, unit, epoch, K))`;
unit keys are 256-bit random, so it reveals nothing (verification round R1). A client that sees an invalid chain stops syncing that
vault and shows an error; it never "repairs" silently.

### 4.4 Key grants

A grant delivers `K(unit, epoch)` to one recipient:

```
grant = { unit, epoch, recipient (user id | invite id), granter, sealed, signature }
sealed = HPKE.Seal(recipient enc pk, info = canon("grant", vault, unit, epoch, recipient),
                   aad = canon(granter), plaintext = K)
signature = Sign_granter(canon(all fields))
```

Valid when the grant was made on this log (`head` = hash of entry `at_seq`), its epoch is
the unit's epoch at `at_seq`, the granter had access to the unit at `at_seq` (a grant
made before its granter left stays valid), and the recipient is entitled *now* (a grant
to an invite only while the invite is pending). The recipient accepts the key only if it
matches the commitment in the log entry that created that epoch, so a grant can only
ever deliver the real key, whoever signed it (R1-3). The server keeps one grant per
(unit, epoch, recipient, granter): a bad grant never hides a good one. A client counts a
recipient as served only by a grant from itself or from a current admin; otherwise it
delivers its own as well. Nobody but the recipient can check a grant (it is sealed to
them), so not even the member who created the key counts: an organizer who created a unit
and delivered a wrong key must not keep the others from delivering the real one (R3-7). **Any member who has a key may deliver it to
any entitled recipient.** This is what makes new units, rotations and late joiners work
without an admin being online: whichever entitled device is online first delivers.

### 4.5 Invites ("join code")

1. The admin enters the person's name, role and excluded units. The client generates a
   random 32-byte invite secret `S` and derives the invite key pairs from it
   (`HKDF(S, "keyway/v1/invite/sign" | "…/enc")`).
2. The client appends an `Invite` op and creates grants for every unit in the invite's
   scope, addressed to the invite.
3. The code shown to the admin is `KWI2-…` (Crockford Base32 with checksum) and carries:
   server URL, vault id, invite id, `S` and the first 16 bytes of the vault's genesis
   entry hash. The joiner refuses a log that does not start with that entry, so a
   server cannot build a vault of its own around a copied invite (protocol 2). It is sent out of band (Teams, e-mail).
4. The invitee enters the code: their client fetches the invite op and the grants, derives
   the keys from `S`, opens the grants, appends `Join` (signed with the invite key and
   their identity key) and the vault appears immediately. The name the admin typed for
   the invite becomes the member's own `Name` entry, sealed with the current General key,
   so it is re-sealed after General rotations and members who join later can read it (the
   invite label stays sealed with the key of its time; an admin device also turns a
   readable label of a member without a name into a `Name` entry, R3-4).
5. The server marks the invite consumed. Default validity: 7 days (1, 7 or 30 days).

Whoever holds the code can join: the code is a bearer secret, as agreed. The admin sees
"X joined" in the sharing window and can remove the member at any time.

### 4.6 Adding a device ("Cihaz ekle")

On the first device: **Settings → Add a device** shows a one-time code `KWD1-…` (server,
transfer id, secret `T`), valid 15 minutes. The first device uploads the identity keys
encrypted with a key derived from `T`. The new device enters the code, downloads and
decrypts them, certifies its own device key and downloads the replicas. The server only
stores ciphertext and deletes it after use or expiry.

The code moves the *person*, so it always brings every shared vault of the identity; the
button lives in **Settings → Sharing → Connect another computer of mine**, not in one
vault's settings (field test 2026-12-12). Since app 0.11 the sealed blob is the identity
(64 bytes) followed, when there are any, by a JSON list of the identity's other servers
(at most 20), so vaults on every server come back; the new device reads the 64-byte form
of older apps too. A computer that already holds shared vaults as *another* identity
refuses the code before taking it (the code names its identity), so the one-time code is
not spent; merging two identities is deliberately not offered (vaults the identity does
not administer, member limits, other devices of that identity). Instead, the create and
join forms of a computer without shared vaults ask to connect it first.

### 4.7 Entries and changes

Each item record: `item_id`, `unit`, `revision`, `epoch`, `wrapped_item_key`, `payload`,
`secrets`, `deleted`, `author`, `signature`. The associated data binds vault, item, unit,
revision and epoch (as in the personal vault). **Every change uses a fresh item key**, so a
removed member who kept old item keys cannot read later revisions.

The author signs the record, including the log position `at_seq` and its hash `head`. The
server and every client apply the same rule (`ItemRecord::verify_update`): the record was
made on this log (`head` matches, otherwise a *fork* is reported), its epoch is the
unit's epoch at `at_seq`, the author was allowed to write the item in its unit **at
`at_seq`** (so an edit made just before its author left or was demoted stays valid for
everyone, R1-1), it is newer than the revision held and not from an older position, and
moving an item to another unit needs write access to both. A record from an author who
may no longer write it is accepted only while the unit has not been rotated since its
epoch, whether or not the device already holds the item (R3-2: otherwise a server that
withholds the admin's re-encryption from one member could serve that member a revision
the former writer signed at an old position, and it would shadow the genuine ones). The server additionally requires that the
uploader may write the item **now**, the next revision and the current epoch.

What stops a removed or demoted member from signing new records at an old position: the
server refuses their writes; demotion, removal and smaller scopes make the units stale,
so an admin rotates them and re-encrypts (re-signs, at a newer position) every record;
after that a backdated revision is older than the one held and a backdated new item has
an old epoch, so both are refused. The remaining window is the time until an admin
device has run that repair, and only with a server that colludes (threat model T22).

### 4.8 Removal and rotation

1. An admin appends `Remove { user }`. The server immediately rejects that user's devices
   (HTTP 403 `removed`).
2. The removed client deletes its replica of the vault when it next reaches the server,
   and only after verifying the signed `Remove` itself: the server serves a removed
   member the log up to and including their removal. A server that merely answers
   "removed" or 404 makes the client mark the vault "access lost" and keep its copy.
   The server keeps a list of former members, so this also works for a device it forgot
   while its owner was away (ADR 0017, amendment 2026-12).
3. The admin's client, in the same action, rotates every unit the user could access:
   new `K(unit, epoch+1)`, `Rotate` op, grants to the remaining entitled members, and
   re-encryption of the unit's items with fresh item keys under the new epoch. The server
   keeps only the latest revision of each item, so old ciphertext disappears.
4. Other members notice nothing: their clients receive the new grants and records on the
   next sync. A write made with the previous epoch during the change is refused
   (`409 stale_epoch`); the client syncs, receives the new key and writes again.
5. The admin sees "Secrets that should be changed": every secret the user could read.
6. Rotation is resumable: the log's stale units, records still at an old epoch and
   names sealed with an old General key are finished by the next sync of any admin
   device (also after a member leaves). A unit whose current key nobody received is
   rotated again. Before rotating, the admin device fetches the records written up to the
   removal, so an edit made just before leaving is re-encrypted, not lost. One record that
   cannot be written (changed meanwhile) is skipped and counted (`repair_failed`); the
   others go ahead and the next sync retries it. Two admins repairing at once both
   succeed: each rotation is rebuilt from the newest log and dropped if another device
   already did it (R1-1, R1-4).

Honest limit (documented in the UI): a removed person keeps what they saw, and a device
that never reconnects keeps its (password-protected) replica.

## 5. Server

The server is a separate product and is not part of this repository. The client
treats it as untrusted (section 7) and speaks this API to it.

**HTTP API v1** (JSON over HTTPS):

| Endpoint | Purpose |
|---|---|
| `POST /v1/auth/challenge`, `POST /v1/auth/session` | Device signs a challenge; short-lived bearer token. |
| `POST /v1/devices` | Register a device certificate (identity-signed). |
| `POST /v1/vaults` | Create a vault (genesis). The server decides who may create one (the app sends the code the user enters). |
| `GET /v1/vaults/{id}/log?after=seq`, `POST /v1/vaults/{id}/log` | Read / append membership ops (validated). |
| `GET /v1/vaults/{id}/grants?after=cursor`, `POST …/grants` | Key grants (each member only receives grants addressed to them or to invites they redeem). |
| `GET /v1/vaults/{id}/items?after=cursor`, `POST …/items` | Changed records since a cursor; batched writes with optimiztic concurrency. |
| `GET /v1/invites/{id}` | Invite op and grants for a code holder (proof: signature with the invite key). |
| `POST/GET /v1/device-transfers/{id}` | One-time encrypted identity transfer. |
| `GET /v1/events` (WebSocket) | "Something changed in vault X" notifications. |
| `GET /v1/health` | For monitoring. |

**Change history** for reports: the server keeps, per vault, `time, author, item id,
unit, action` for 365 days (configurable). Names are encrypted; the client decrypts them
for the report ("Ayşe · Infrastructure › Backup console · edited").

## 6. Client

### 6.1 Storage

- The identity and the device key live in the personal vault (new encrypted slot), so
  unlocking KeyWay unlocks shared vaults too.
- One replica file per shared vault (`shared/<vault id>.kwshared`, SQLite) holding the
  records exactly as received (ciphertext), the membership log, grants, a sync cursor and
  a queue of local changes not yet sent. Unit keys are cached encrypted with the personal
  vault key.

### 6.2 Sync engine (`crates/kw-sync`)

Pull (log → grants → deliver missing grants → items) since cursors, validate, apply;
react to WebSocket notifications; back off when offline. Writes are online-first: the
replica is updated only after the server accepted the change. Conflicts: if the server
rejects a write because the revision moved on (`409 revision_conflict`), nothing is
overwritten; the client syncs, shows the other person's version and the user applies
their change again. This is not retried automatically: re-applying the user's save on
top of the other version would silently discard the other person's change (R3-8).

When this user's access grows (a wider scope, or promotion to admin), the records and
grant cursors start from zero again: the server only ever served records of the units
reachable at the time, so the existing folders and entries of a newly reachable unit
would otherwise appear only when someone edits them. Records already held are skipped
without being stored again (R3-1). Paged reads stop after 5 000 pages or a million rows,
and change history pages must move forward (R3-5); revisions from the server are
checked before arithmetic, and a refused record moves this device's next revision only
if its author really signed it, and by at most 2^32 (R3-6). (Queued offline edits with automatic conflict copies are a later
step.)

### 6.3 User interface

- **Tabs** at the top of the panel: `All | Personal | <shared vault names>`. Search and
  "For this window" always cover all vaults and show a small vault badge.
- Entries of a shared vault show only the actions the role allows.
- **Settings → Create shared vault** (name, server URL, the code from the server's owner; the
  connection is tested first), **Join with a code**, **Add a device**.
- Folder menu: **Move / copy to a shared vault**.
- **Sharing settings** (admins; a separate, larger window, not a web page):
  members (role, excluded units, devices, last sync), invites (create, copy code, revoke),
  units, report (changes, secrets to change after a removal), vault settings (name,
  delete vault), leave vault.

## 7. Threat model additions

| # | Threat | Mitigation |
|---|---|---|
| T19 | Server adds a fake member or changes roles | Membership ops are signed by admins and validated by every client from genesis. |
| T20 | Server swaps a member's public key | Keys enter the log only through a `Join` signed with the invite secret, or a device certificate signed by the identity key. |
| T21 | Server serves stale or forked state | Hash chain + per-item revisions; a client refuses to go back to an older log head it has already seen; records and grants name the log head they were made at, so a fork is detected as soon as objects cross between members. Limit: fork *consistency*, not prevention (section 12). |
| T22 | Viewer or former member forges entries | Server: the uploader may write it now. Server and clients: the author's role and scope at the record's log position, both units for a move, newer revision and position, signature; after a removal or demotion the admin rotation re-signs every record, closing old positions (section 4.7). |
| T22a | Member delivers a wrong key | Unit keys are committed in the log; a key that does not match is refused (section 4.4). |
| T23 | Leaked invite code | One-time, expiring; join is visible to admins; removal + rotation. |
| T24 | Removed member reads new content | Rotation to a new epoch, fresh item keys on every change, server drops old revisions. |
| T25 | Server operator reads data | Only ciphertext and metadata on the server; names encrypted. Metadata visible: vault ids, member counts, sizes, timings. |

## 8. Compatibility and versioning

- `kw-protocol` defines `PROTOCOL_VERSION = 2` (protocol 1 was replaced after the
  security audit of 2026-11, section 12; shared vaults had to be recreated). The server advertises supported versions
  in `/v1/health`; clients refuse servers that are too old and explain why.
- Golden vectors (`tests/golden/kw-protocol/`) freeze canonical encodings, signatures,
  grants and the invite code format; an independent Python implementation checks them,
  as for `kw-crypto`.

## 9. Testing

Every phase adds smoke tests to `smoke/registry.toml`. Key scenarios: invite/join with no
admin online; excluded units are undecryptable; viewer write rejected by server and by
client; removal + rotation with an offline member who returns later; offline edits and
conflict copies; a malicious server (test double) that forges ops, swaps keys or replays
old state is detected. These end-to-end tests run the real server and several clients in
one process; they live in the server repository, which builds against the crates here.

## 10. Implementation plan

| Phase | Content | Done when |
|---|---|---|
| P1 | `kw-protocol`: identities, canonical encoding, membership log + validation, grants (HPKE), invite and device codes, item record crypto; golden vectors | Unit + smoke tests, golden vectors, Python cross-check |
| P2 | The sync server (separate repository): storage, auth, all endpoints, validation, WebSocket, limits | Integration tests in the server repository |
| P3 | `kw-sync`: replica, pull/push, conflicts, rotation, removal wipe | Multi-client tests against the real server (run in the server repository) |
| P4 | Desktop: tabs, create/join/add device, sharing window, move to shared vault, report | UI review + smoke tests |
| P5 | Hardening: fuzzing of parsers, malicious-server tests, deployment guide, threat model and spec updates | Release candidate for the team pilot |

## 11. Later

- Organization console with metadata only (vault names chosen to be public, members,
  "remove this person everywhere").
- Sign-in with Microsoft Entra ID to map users to company accounts.
- PostgreSQL storage, multiple server instances.
- Peer-to-peer or LAN-only transport using the same protocol.
- Log compaction or admin-signed checkpoints (the log is capped; see section 12).
- Cross-member head comparison in the UI ("last synced with Ayşe at entry N").

## 12. Security audit 2026-11: protocol 2

An internal audit (findings B-1…B-12 for the protocol and client, C-1…C-17 for the
server and deployment) led to protocol 2. Protocol 1 vaults had to be recreated. The
server findings are documented with the server.

**Protocol and client**

- *Writes* (B-1, B-2): records and grants were checked against the author's or granter's
  rights in the **current** log state (refined by R1-1 below: rights at the position,
  plus re-signing after a rights reduction); unit
  moves need both units; an older revision or position never replaces a held one. The
  `LogHistory` keeps only the current state, the head after each entry and each unit's
  rotations, so memory grows linearly with the log (C-1).
- *Forks* (B-4): records and grants carry `head`, the hash of entry `at_seq`. A client
  that holds a different entry at that position reports a fork and stops syncing the
  vault. This gives fork *consistency*: a server can still show two members different
  histories as long as nothing they write crosses over, and it can withhold entries
  (freeze). Writers always use the newest epoch they know.
- *Invites* (B-3, B-7): codes are `KWI2-` with the genesis anchor; an invite is valid
  at most 31 days; pending invites lapse when their creator is removed or demoted.
- *Removal* (B-5, B-10): local copies are deleted only after a verified signed
  `Remove` or `DeleteVault`; otherwise the vault is marked "access lost". Admin devices
  finish interrupted rotations, re-encrypt records left at old epochs, re-sign records
  of demoted members and re-seal names (`SharedVault::sync` → repair).
- *Server address* (B-9): plain `http://` only to exactly `localhost`, `127.0.0.1` or
  `[::1]`; no user info, query or fragment.
- *Report* (B-11): a change line is marked verified only when it is the item's latest
  change and its author matches the signed record held; other lines are as reported by
  the server.
- *Admin-only export* (B-12) is UX policy, not a security boundary: every member holds
  the keys of their scope and can read and copy what they can see.
- *Item ids* (B-8): the app refuses an id found in more than one vault (personal
  included) instead of picking one.

**Client side of the server findings**

- Login signs the server address, and clients use a different device key per server and
  identity, so a login relayed by another server is useless (C-3). Deleting a vault is
  the signed `DeleteVault` entry, never a bare request.

## 13. Verification round R1 (before protocol 2 was released)

A verification of the protocol 2 fixes (findings R1-1…R1-13) found that the "current
rights" rule and the admin-only repair broke normal team use. Protocol 2 was changed
before release; vaults made with the earlier protocol 2 test builds had to be recreated.

- *Rights at the record's position* (R1-1, R1-2): records and grants are judged by the
  rights their author had at `at_seq`; the server still requires current rights for new
  writes. Demotions now make units stale too, so the admin rotation re-signs everything a
  former writer could touch, after which backdated records are refused (section 4.7).
  `join` skips grants that do not verify instead of failing.
- *Key commitments* (R1-3): `Genesis`, `AddUnit` and `Rotate` commit to the unit key;
  delivered keys are checked; the server keeps one grant per granter; clients deliver
  their own grant unless the key's creator or an admin already did (section 4.4).
- *Repair* (R1-1, R1-4): fetches records before rotating, skips and counts a record it
  cannot write, rebuilds rotations and names from the newest log after a conflict, and
  a write whose key has not arrived yet syncs once first.
- *Sync* (R1-5, R1-10): records already held never hold the items cursor (no
  re-download on idle syncs); a write goes on top of a revision this device refused;
  paged reads must make progress. A refused object holds its cursor only when it may be
  served correctly later (altered data, a position not fetched yet), never when a
  membership rule refused it.
- *Server* (R1-6…R1-9, R1-11, R1-13, C-8): fixed in the server; on the client side, "Add
  a device" goes on past a vault it cannot restore, and login origins are compared in
  canonical form (lower case, no default port, no trailing slash).
- *App* (E-3): a shared vault copy that cannot be opened is listed with an error and can
  be removed from the device, instead of disappearing silently.
- *Replay* (R1-12): a whole log is applied to one state, so replay is linear.

## 14. Final verification round R3 (2026-11)

A final verification of protocol 2 (findings R3-1…R3-8) ran full team life cycles
through the app and re-attacked the High findings. No wire or file format changed.

- *Access growth* (R3-1): a member whose scope widens or who is promoted fetches records
  and grants from the start again, so the unit's existing items appear at once (§6.2).
- *Backdated revisions* (R3-2): the "rotated since" rule applies to items already held
  too (§4.7).
- *Registration* (R3-3): fixed in the server.
- *Names* (R3-4): joining sets the member's own name from the invite (§4.5).
- *Paging and revisions* (R3-5, R3-6): page caps on records and change history,
  checked arithmetic on server values (§6.2).
- *Grant delivery* (R3-7): only this user's and admins' grants count as delivered
  (§4.4).
- *Conflicts* (R3-8): kept as an error the user resolves (§6.2); the message tells them
  to make the change again and save.
