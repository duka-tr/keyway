# Audit B: team-sharing protocol and client sync (malicious server, malicious or removed members)

## Scope
- `crates/kw-protocol` (identity, log, grant, record, code, wire) and its tests (smoke, fuzz, golden)
- `crates/kw-sync` (client.rs, shared.rs, replica.rs) and its tests (smoke, malicious)
- `crates/kw-app/src/team.rs`, plus the cross-vault lookups in `crates/kw-app/src/lib.rs` that route shared items
- The server-side rules in `apps/server/src/store.rs` were read only to compare them with what the client checks
- Design: `docs/design/team-sync.md`, `docs/adr/0017-shared-vaults.md`, `docs/security/threat-model.md` (T19–T26)

## Method
- Read the code line by line. For each object the server hands back (log entry, grant, record, code), compared what the **client** checks with what the **server** checks.
- Ran the suites; all pass: `cargo test -p kw-protocol -p kw-sync` (protocol unit 5, fuzz 3, golden 1 (+1 ignored), smoke 9; sync malicious 1, smoke 6) and `cargo test -p kw-app --test team` (4).
- Wrote proof-of-concept tests against the real `kw-protocol` APIs, using the exact checks `SharedVault::sync` / `SharedVault::join` run. All 5 pass, so each attack goes through. The PoCs were turned into regression tests during remediation (see README.md in this folder).

A common root cause runs through B-1, B-2 and B-4: **the server applies rules that clients do not repeat.** The design says clients check the same rules (§4.7 "clients verify the same rules"; T22). In fact clients check rights only at a log position the *author* picks, and they never compare a record with the previous revision. Against an honest server this does not matter. Against the threat model's malicious server it matters a great deal.

---

## Findings

### B-1 — High — Removed or demoted members can still write records that every client accepts (author-chosen `at_seq`)
**Where:** `crates/kw-protocol/src/record.rs:431-447` (`ItemRecord::verify`), used at `crates/kw-sync/src/shared.rs:418-431`. (Grants have the same pattern: `crates/kw-protocol/src/grant.rs:159-175`.)

**Description:** `verify` checks the author's role, scope and signature against `history.at(self.at_seq)`. The author signs `at_seq` and can choose it. Nothing requires `at_seq` to be recent, or the author to still be a member or still an editor. The epoch check only stops epochs from the future (`epoch > state.epoch(unit)`). An old epoch passes. Clients keep every old epoch key (`keys` map, replica `keys` table), so a record sealed with a key the attacker held before removal also passes the `decrypts` check in `sync`. The server checks `may_write` against the *current* state and requires the current epoch (`apps/server/src/store.rs:801-805`). Clients do neither.

**Attack:** Mallory, an editor, is removed. The admin rotates (T14/T24 marked "Done"). Mallory, colluding with a malicious or compromised server, or after compromising it, builds `ItemRecord::seal(history.at(seq_when_she_was_editor), item=<VPN entry id>, revision=current+1, old_general_key, payload {url: https://evil…, password: …})`. The server includes it in `/items`. Every client accepts it as the newest revision of the entry: phishing URL or credential swap, auto-type sequence change, or a tombstone that deletes any item. The same works for an editor demoted to viewer (T22, "Viewer forges entries"), and the window has no end. A removed member also keeps the ability to sign grants at an old `at_seq`. That is limited to old epochs she already knew (store_key is first-wins), so it adds little.

**Evidence:** PoC `removed_member_record_with_old_at_seq_is_accepted_by_clients` (removal + General rotation, then a forged revision 99 and a tombstone both pass `verify` and `open`, while `may_write(current)` fails) and `demoted_editor_keeps_writing`. Both pass.

**Fix:** On the client, in `sync`, also require `may_write(history.current(), author, item, unit)`. Rights revoked since then mean refuse. For non-deleted records, require `record.epoch == history.at(at_seq).epoch(unit)` (the author must have used the key current at the position they claim). Also enforce per-item monotonicity against the held record: `revision > held`, `at_seq >= held.at_seq`, `epoch >= held.epoch`. Add a malicious-proxy test that injects such a record.

### B-2 — High — An editor can overwrite or delete items in units outside their scope (no unit-continuity check on the client)
**Where:** `crates/kw-sync/src/replica.rs:204-227` (`put_record` keys on item id only and replaces `unit`), `crates/kw-sync/src/shared.rs:418-431`. The server-only check is at `apps/server/src/store.rs:817-823`.

**Description:** A record names its own `unit`. `verify` checks the author's rights in *that* unit only. The client replica replaces whatever row has the same item id, even when it belongs to another unit. The server refuses moves between units unless the author can write both. The client has no equivalent check.

**Attack:** Eve is an editor scoped to General only. She learns the id of an item in the restricted "Finance" unit. Ids are visible to the server, in the admins' change report, and to anyone in both vaults. She signs a record `{item: <finance item>, unit: GENERAL, revision: N+1, deleted: true}` or one with her own payload. With a malicious server delivering it, every Finance member's client replaces the Finance item. It disappears from Finance or becomes Eve's content in General. Related, lower impact: `meta.parent` lives inside the encrypted payload and is never checked against `unit`. An item in General can claim a Finance folder as parent and is then *displayed* inside Finance by `parent_of`/`items_of` (`crates/kw-app/src/team.rs:896-945`). This works even with an honest server.

**Evidence:** PoC `cross_unit_item_overwrite_verifies`: the record verifies on the client, and `may_write` on the old unit (the server's rule) fails.

**Fix:** In `sync`, when a held record exists with a different unit, require `may_write` on the old unit too (mirror the server). Better, treat a unit change as valid only if the author can write both units at the current state. In the UI, ignore a `meta.parent` whose unit differs from the item's unit.

### B-3 — High — A malicious server can substitute the whole vault when someone joins (the invite code does not authenticate the vault)
**Where:** `crates/kw-sync/src/shared.rs:187-258` (`SharedVault::join`). The code layout is in `crates/kw-protocol/src/code.rs:82-92`.

**Description:** The code carries server URL, vault id, invite id and secret S. The joiner accepts *any* log for that vault id that replays validly and contains a pending invite whose public keys equal `derive(S)`. Those public keys are in the real log, so the server knows them. The vault id is random and not bound to the genesis or the creator. HPKE grants need only the recipient's public key. The server can therefore build a log with its own genesis identity, copy the real `Invite` op (same id, keys, label), and seal a General key of its choice to the invite. Every check the joiner runs passes, and the joiner appends a valid `Join` to the fake chain.

**Attack:** The server operator (or an attacker in control of the server) intercepts every new member. The joiner sees a vault with a server-chosen name and fake "admin" names, all encrypted under the server's General key. Everything the joiner stores there can be read by the server. The server can also plant phishing entries ("VPN – use this URL/password"). The real admin sees the invite stay pending. The server can keep the joiner on this fork for good. The joiner's `Join` signature cannot be replayed into the real log (different `prev`), so the joiner never gets the real data, but no client-side check detects the swap. This breaks T19/T20/T25 at the moment trust is set up.

**Evidence:** PoC `server_substitutes_whole_vault_on_join`. A forged genesis plus a copied invite passes the `status == Pending && keys == invite_keys.public()` check. The forged grant passes `verify`, `open` returns the server's key, and the Join applies with role Editor.

**Fix:** Bind the code to the real vault with something only the inviter could produce. For example, have the invite key sign the `Invite` entry's `signed_bytes`, which already cover vault, seq and `prev`, and so the genesis through the chain. Store that signature in the op and have the joiner verify it. The server cannot forge it without S. A simpler alternative: put a 128-bit hash of the genesis entry (or the creator's public key) in the code and check it in `join`.

### B-4 — Medium — Forks, freezes and stale views are not detected across members, so writes go to keys a removed member holds
**Where:** `crates/kw-sync/src/shared.rs:350-367` (log), `:415-433` (records), `:261-281` (`restore`); threat model T21 says "Done".

**Description:** Each client checks only that the log extends its *own* head. A server can show different valid continuations to different members (equivocation), or stop delivering entries to some of them (freeze). Clients exchange no head digests. A new device in `restore` accepts any valid prefix. Clients accept non-deleted records at old epochs (see B-1), so a member on a stale fork keeps encrypting **new** secrets under the pre-removal key.

**Attack:** The admin removes Mallory and rotates. The server, colluding with Mallory, hides `Remove`/`Rotate` from Bob, who keeps writing new passwords with the old epoch key. The server accepts them, since it is malicious, and passes them to Mallory, who reads them. The admin's later writes cannot be shown to Bob, which is the only symptom, and it is easy to miss. A restored device or a joiner can also be served older valid record revisions (rollback). The client's only rollback protection is the local revision of records it already holds.

**Evidence:** By reasoning from the code. `history.push` accepts any valid next entry. No cross-member head comparison exists anywhere in kw-sync, kw-app or the design.

**Fix:** Clients should put the log head they have seen (`seq`, `head`) into everything they sign, especially records and grants (`at_seq` is already signed, so add `head` too). A client that receives an object signed at a `(seq, head)` it does not have, or that conflicts with its own chain at that seq, should report a fork. Show "last synced with <member> at seq N" to admins. Writers should refuse to write with an epoch older than a rotation they have seen. Update T21 to describe the remaining limit honestly (fork consistency rather than fork prevention).

### B-5 — Medium — The server can make every client delete its local replica (and unit keys) without a signed removal
**Where:** `crates/kw-sync/src/shared.rs:351-355`; `crates/kw-sync/src/client.rs:84-93` (any HTTP 404 maps to `NotMember`); `crates/kw-app/src/team.rs:329-345`, `:404-426` (`forget()`).

**Description:** `sync` treats `Removed` *or* `NotMember` from `read_log` as "you were removed". Any 404 on that call, or a body `{"error":"removed"}`, counts. The app then deletes the replica file, including the wrapped unit keys. No signed `Remove` entry is required. That path (`my_role().is_none()` after replay) exists and is correct, but it is bypassed here.

**Attack:** A compromised server deletes the vault data and answers 404 or `removed`. Every member's device then deletes the last surviving copy (records and keys), so the data is lost for good with no cryptographic evidence. A misconfigured reverse proxy that returns 404 for `/v1/vaults/...` causes the same wipe.

**Evidence:** Code path, reasoned. `with()`/`sync_all()` call `slot.vault.forget()` on `SyncRemoved`.

**Fix:** Delete local copies only after a verified `Remove` (or vault deletion) signed by an admin or by self. Let the server keep serving the log up to and including the `Remove` to the removed user. Otherwise, mark the vault "access lost" and keep the encrypted replica until the user confirms. A signed "delete vault" log op would let `delete_vault` be verified too.

### B-6 — Medium — Any member (a viewer is enough) can fill the 10,000-entry log cap, after which no one can be removed and no key can be rotated
**Where:** `crates/kw-protocol/src/log.rs:727-744` (`Name` for oneself needs no role); `apps/server/src/store.rs:597-602` (`max_log_entries` = 10,000 applies to every op).

**Description:** Any member may append `Name { subject: self }` as often as they like. Once the log holds 10,000 entries, the server refuses every append: Remove, Rotate, Invite, SetRole, even "leave". The log is the only way to revoke access.

**Attack:** A viewer about to be removed, or a malicious invitee, scripts about 10k self-rename appends. The admin can then never remove them or rotate keys. The attacker keeps reading all future data until the vault is deleted and rebuilt by hand. Long-lived vaults also reach the cap through normal use: each removal appends Remove, one Rotate per unit and one Name per member.

**Evidence:** Reasoned from the code (rule at log.rs:732-735 and server cap at store.rs:600). Not run, because 10k HTTP appends take a while.

**Fix:** Rate-limit or cap non-admin log ops per member (for example, one `Name` per member per epoch, or reject a `Name` identical to the current one). Exempt admin `Remove`/`Rotate`/`RevokeInvite`/`SetRole` from the cap, or reserve headroom for them. Long term, add log compaction or checkpoints signed by admins.

### B-7 — Medium — Pending invites created by an admin outlive that admin's removal and receive the new keys
**Where:** `crates/kw-protocol/src/log.rs:688-700` (Remove does not touch invites); `crates/kw-sync/src/shared.rs:445-456` (`deliver` grants current keys to every pending invite, whoever created it); `log.rs:622-650` (no upper bound on `expires`; the 30-day limit is client-side only, at `shared.rs:726`).

**Description:** An admin can prepare an invite for a second identity and keep the code, or craft one with `expires` far in the future using a modified client. After the admin is removed and keys are rotated, remaining clients deliver the new epoch keys to that pending invite. The code holder can fetch them with only an `InviteProof` (`join` reads grants before joining) and can rejoin as a new member.

**Attack:** A departing admin leaves a backdoor invite. After removal, they rejoin with the code, and keys are re-delivered automatically. The invite is visible in the sharing window, but nothing points to it at removal time.

**Fix:** In `remove_member`, revoke pending invites whose `created_by` is the removed user, or at least list them and ask. Reject `Invite` ops with `expires - entry.time > 30 days` in the log rules. Consider not delivering rotated keys to invites created by users who are no longer admins.

### B-8 — Medium — Item ids from one vault can shadow items in another (cross-vault confusion in copy, auto-type and URL lookups)
**Where:** `crates/kw-app/src/team.rs:487-497` (`owner`: first vault, in name order, holding the id); used by `crates/kw-app/src/lib.rs:394-438` (`meta_anywhere`, `secrets_anywhere` → `copy_field`, `copy_secret`, `auto_type_sequence`) and by `delete`/`delete_folder_tree`.

**Description:** Item ids are chosen by the writer, and the server keys records per vault. A member who can write in vault A (and name A so it sorts first) can create an item there with the same id as an item in vault B, where they may only be a viewer. For users in both vaults, the B entry shown in the list then resolves to A's item for copying the password, copying fields and auto-type (including the auto-type sequence).

**Attack:** The attacker is a viewer in "IT-Prod" and an editor or admin of "aaa-team". They copy the id of "Prod DB" and create an item with that id in "aaa-team" with a different password and an auto-type sequence. Victims who click copy or auto-type on the real IT-Prod entry get the attacker's values typed or copied. This needs no malicious server.

**Fix:** Pass the vault id through every shared-item command (the DTO already carries `vault`) instead of looking it up by id. Or reject or disambiguate ids that appear in more than one vault or in the personal vault.

### B-9 — Low — `check_server` accepts plain HTTP to arbitrary hosts
**Where:** `crates/kw-protocol/src/code.rs:53-62`.

**Description:** The prefix tests `http://localhost` and `http://127.0.0.1` also match `http://localhost.attacker.example`, `http://127.0.0.1.attacker.example` and `http://localhost@attacker.example`. A code or server URL in that form sends session tokens and all ciphertext and metadata over cleartext HTTP. Contents stay end-to-end encrypted, but T26 assumes TLS for metadata, tokens and device-transfer blobs.

**Evidence:** PoC `http_non_local_hosts_accepted`.

**Fix:** Parse the URL and allow `http` only when the host is exactly `localhost`, `127.0.0.1` or `[::1]`, with no userinfo. Consider rejecting userinfo, query and fragment for all URLs.

### B-10 — Low — Removal and rotation cannot be resumed; a partial failure leaves old keys current
**Where:** `crates/kw-sync/src/shared.rs:836-897`.

**Description:** `remove_member` appends `Remove`, then rotates unit by unit, delivers, re-encrypts every item and re-seals the names. Any error in between (network, `revision_conflict` on one item, the log cap from B-6) returns an error with nothing recorded. The member stays removed, but units are not rotated or only partly re-encrypted, and no later sync notices "Remove without Rotate". If the admin device is lost after `Rotate` but before `deliver`, the new epoch key exists nowhere and the unit becomes unwritable.

**Fix:** At sync, work out from the log which units need rotation: any unit a removed or descoped member could access since the last `Rotate`. Finish that work on any admin device. Make re-encryption idempotent and retried. Deliver the key before appending `Rotate`, or make `Rotate` carry the admin's own grant.

### B-11 — Low — The admins' change report is entirely server-asserted
**Where:** `crates/kw-sync/src/shared.rs:918-964` (`report` uses `/changes`: author, time and action unauthenticated).

**Description:** Records carry signed authors, but the report shown to admins (who changed or deleted what) comes from the server's `changes` table and is never checked against signed records. A malicious server can blame or hide authors.

**Fix:** Build the report from signed records where they are available, or label it "as reported by the server".

### B-12 — Info — Admin-only export is not a security boundary
**Where:** `crates/kw-app/src/team.rs:860-894`.

**Description:** The `my_role() == Admin` check is sound, because roles come only from admin-signed log ops that the client replays, and a malicious server cannot make a client believe it is admin. But every viewer already holds the decrypted keys and can reveal and copy each secret, or use a modified client. Treat the check as UX policy and document it that way.

---

## Checked, no issue found
- **Log signature coverage:** `signed_bytes` covers vault id, seq, prev, author and canonical op (role codes, scope tag + sorted unit ids, expires, label, epoch). The hash covers time and both signatures. Canonical encodings are length-prefixed (`AssociatedData`), and Scope sets are unambiguous (fixed 16-byte ids). Reordering, dropping a middle entry, replaying in another vault, or changing role/scope/seq/prev all break signatures or the chain (malicious.rs TamperLog plus reasoning). `time` is unsigned (known) and must be monotonic.
- **Log rules:** only admins can invite, set role or scope, remove others, rotate, or name others. The last-admin rule holds. Admins always have scope All. Rotate must be exactly +1 on a live unit. Join needs the joiner's signature, the invite-key co-signature, author = member key, a pending invite, and an unexpired invite (by server time, which is known). Re-joining an existing member is refused. Genesis must be seq 0, prev 0, author = creator, no co-signature.
- **Rollback of the log on an existing device:** entries with seq at or below the local seq are ignored, and a non-continuation is reported as `Fork`. The local log is persisted.
- **Key swap (T20):** member keys enter the log only via Genesis or a co-signed Join. User id = H(sign pk) truncated to 128 bits (collisions cost about 2^64, which seems acceptable; noted).
- **Grants:** HPKE Base X25519/HKDF-SHA256/ChaCha20Poly1305. `info` binds vault, unit, epoch and recipient kind plus id; aad = granter. The signature covers every field, including the sealed box. Entitlement of granter and recipient is checked at `at_seq`, and the epoch must equal the epoch at `at_seq`. Scope: grants to out-of-scope recipients are refused by `create` and `verify`. On sync, a client drops records and keys for units that left its scope. `set_scope` rotates the units lost.
- **Record AEAD:** wrapped item key, payload and secrets AD bind vault, item, unit, revision and epoch. A fresh item key per revision. A server swapping records between units or vaults, or altering revisions, fails decryption or the signature (malicious.rs TamperItems). Refused objects keep the cursor in place.
- **Invite codes:** 256-bit secret (brute force infeasible), checksum, kind-separated prefix and checksum domain, bounded server length, version byte. The invite key never reaches the server, and `InviteProof` binds vault, invite and user. One-time use is enforced by the log (consumed state).
- **Device transfer codes:** 256-bit secret, blob sealed with an HKDF-derived key and AD = transfer id, and the identity is checked against the user id in the code. The server stores only ciphertext and cannot substitute an identity. Expiry and one-time use are server-side only (acceptable: the server cannot decrypt).
- **TLS:** `RootCerts::PlatformVerifier` for https and the system trust store (T26). There is no option to turn verification off.
- **Parser robustness:** serde JSON (recursion limit 128), ureq body read limit, fixed-length hex arrays, base64 blobs. Code parsing checks lengths before slicing. `Name` is limited to 1024 bytes. Tree walkers (`descendants`, `subtree`, report/path loops) have seen-sets or depth caps, so cycles are harmless. Protocol fuzz tests pass. `Invite.label` has no size limit in the log rules (server request limits apply); minor.
- **Local replica at rest:** unit keys are wrapped with the replica key (AD = vault, unit, epoch), and the replica key lives in the encrypted personal vault. Records are stored as received (encrypted). Plaintext metadata in the file: membership log, public keys, item, unit and author ids, revisions, server URL. Local rollback by someone with file-write access is the same accepted risk as for the personal vault.
- **Viewer escalation via the log:** impossible. Role changes need admin signatures that every client replays. A viewer's writes are refused by the honest server, and by clients only for the *current* role at the claimed `at_seq` (see B-1).
- **Removed member reading new data from an honest server:** the server refuses (403 `removed`), keys are rotated, and items are re-encrypted with fresh item keys. This holds unless B-4, B-7, B-10 or a colluding server applies.
- Malicious-proxy, smoke and team test suites all pass.
