# R1: Verification of the protocol, sync and server fixes (audits B, C, E-3, E-7)

## Scope and method

- Code: `main` at `0b0c173`. The remediation is the diff `de6e335..HEAD` over `crates/kw-protocol`, `crates/kw-sync`, `apps/server`, `deploy`, `.dockerignore`, `crates/kw-app/src/{team,lib}.rs`, `crates/kw-app/tests` and the design, deploy and threat-model docs. Note: the worktree started at `de6e335`, so it was reset to `main` before the review.
- I read every changed file in the protocol, sync, server and team code line by line, and the deploy kit.
- I ran `cargo test -p kw-protocol -p kw-sync -p keyway-server -p kw-app`. All suites pass: protocol 5+10+3+2+9, sync 6+1+6, server 8+9, app 4+19+7+11+1.
- I wrote proof-of-concept tests against the real in-process server:
  - kw-sync level: 3–4 members, concurrent admins, removal, leaving, demotion, re-invite, device restore.
  - kw-app level: `Session` with 4 people.
  - Server level: `Store` API.
  - Protocol level: replay timing.
- The PoCs (one per level: protocol, sync, app, server) failed on `main` at the time and were turned into regression tests during remediation.

Summary:
- The security fixes hold against the original attacks and the variants I tried.
- The new "current rights" rule, together with the admin-only re-sign and repair, has introduced **availability and data-loss bugs in normal team use**. The worst is R1-1: an edit made just before its author leaves strands that item, and it blocks the repair loop for good. After that, new members see an empty vault.

---

## Part 1: Verdict per original finding

| ID | Verdict | Evidence / notes |
|---|---|---|
| B-1 | **Verified fixed** (but see R1-1) | `ItemRecord::verify` (record.rs:201-218) and `Grant::verify` (grant.rs) check `may_write` / `can_access` against `history.current()`. The epoch must equal `epoch_at(at_seq)`. Variants tried: a removed member signing at an old `at_seq` (record and tombstone), a demoted editor, grants from a removed member, re-using an old epoch key. All are refused. `smoke_protocol_audit_removed_member_writes_refused` and `smoke_sync_audit_forged_records_refused` assert refusal, so they would fail on the old code. Side effect: a legitimate record whose author lost rights before others fetched it is also refused (R1-1). Re-inviting a removed identity re-validates anything it signed while removed (only matters with a colluding server; info). |
| B-2 | **Verified fixed** | `verify_update` requires `may_write` on `previous.unit`, on server and clients alike. `parent_of` ignores a `meta.parent` from another unit. A held record makes the move check apply. A new joiner who holds nothing can still be served only the forged "General" revision if the server withholds the real one. That is withholding (B-4 rest). Cosmetic remnant: `SharedVault::report` (shared.rs:1043-1051) still follows the unchecked `meta.parent` when it builds report paths. |
| B-3 | **Verified fixed** | `KWI2` carries 16 bytes of the genesis hash, checked in `join` (shared.rs:219). Test `smoke_sync_audit_invite_bound_to_vault` flips one anchor bit and gets `Fork`. Second preimage on a 128-bit prefix is infeasible. `restore` (new device) has no anchor, but a fake log cannot contain the user's own Join, so it ends in `Removed` on a fresh replica (harmless). |
| B-4 | **Partially fixed (documented rest)** | Records and grants sign `(at_seq, head)`, and `check_position` raises `Fork` on a different head. A freeze (server withholds new entries from one member) is still undetected: that member's records name a real prefix and are accepted by everyone. Objects beyond the local log are only refused (cursor held), not reported. The threat model now says "consistency, not prevention", which is accurate. No false positives were seen with 2 admins syncing concurrently over 6 rounds. |
| B-5 | **Verified fixed** | `map_code` maps 404/410/`removed`/`not_member`/`deleted` to `NotMember` → `SyncAccessLost`, and the copy is kept (team.rs `with`). `Removed` only comes after the replayed signed log shows the user's removal or `DeleteVault`. The server serves a removed user the log up to their `Remove`. Variants tried: truncated log, 403 `removed`, 410. No wipe. |
| B-6 / C-4 | **Fixed, with residuals** | Members: 20 entries per day. Organizers: 500 per day. The last tenth of entries and bytes is reserved for admins. Residuals: (a) an organizer can still add 500 entries per day (AddUnit/RemoveUnit cycling), so 9,000 entries in about 18 days. (b) The quota and the reserve also block a member's own leave (R1-8). (c) There is no compaction, so the admin cap of 10,000 is still a hard end of life for the vault. |
| B-7 | **Verified fixed** | `lapse_invites_of` runs on demotion and on removal of an admin (log.rs:654-662,741-743,775-777). `expires` is at most 31 days after the server time. Lapsed invites fail `invite_can_access`, server `access()` and `admitted()`. |
| B-8 | **Verified fixed** (DoS rest) | `locate`/`owner` refuse ids held in more than one place (`ItemAmbiguous`). Rest: a co-member of another vault can plant a twin id and block copy or auto-type of the victim item (availability only). Every lookup also decrypts every record of every shared vault (perf, info). |
| B-9 | **Verified fixed** | `check_server` parses the authority. It rejects `@ ? # \`, empty or invalid labels, and bad ports, and allows `http` only for `localhost`, `127.0.0.1` and `[::1]`. Variants rejected: `localhost.evil`, `127.0.0.1.evil`, `localhost@evil`, a trailing dot, `0x7f.0.0.1`. |
| B-10 | **Partially fixed** | `stale_units` plus `repair()` resume rotation and re-encryption on any admin device (`smoke_sync_audit_rotation_resumes`). But one record that keeps conflicting makes `repair()` stop at that record on every sync, so the rest is never re-encrypted (R1-1c). Concurrent admins make the repair fail (R1-4). |
| B-11 | **Partially fixed (accepted)** | `ReportLine.verified` is computed (latest line only, and the author must match the held record). The README says the UI does not show it yet. |
| B-12 | Accepted (documented as policy) | n/a |
| C-1 | **Verified fixed (memory)**; CPU rest is info | `LogHistory` is linear (heads plus rotations), with caps on label, scope, units, invites and entry size (32 KiB). The cache is LRU, bounded at 64 MiB. Validation clones only `current`. Rest: replay is O(n·\|state\|) in time (R1-13). |
| C-2 | **Partially fixed** | Anonymous registration is closed (admission plus proof of possession), and there are 3 challenges and 5 sessions per device. But a known identity can register **unlimited device keys** without admission or cap. One member filled the global 10,000-challenge table with 3,334 devices, and the next login got `429 busy` (R1-7). |
| C-3 | **Verified fixed** | The device key is derived per (server base, user) (`Server::new`, client.rs:123). The login signs the origin, which is checked against `KW_PUBLIC_URL` when set. `DELETE /v1/vaults` is gone, and deletion is a signed `DeleteVault`. Test `smoke_sync_audit_device_keys_per_server`. Note R1-12 (exact string compare). |
| C-5 | **Fixed, one gap** | Record and byte quotas (count and replacement accounted), 50 vaults per creator, paged log/grants/items/changes, and a client that loops with a progress guard on items. The gap: `grant-index` is unpaged and grants are outside every quota (R1-9). Tombstones count against the record quota forever (info). |
| C-6 | **Verified fixed** | A device key bound to another user gets `EXISTS`, and the possession signature is required (store.rs:540-570). |
| C-7 | **Verified fixed** | `Access::Member` reads only its own grants (store.rs:1113-1117). |
| C-8 | **Partially fixed** | There is a 60 s idle timer per connection, a 60 s request timeout, WebSocket message and frame size 4 KiB, 4 sockets per user and 1,000 in total, and a membership refresh only on `log` events. Rest: the idle timer resets on every byte, so a client trickling one header byte every 59 s holds a connection forever. There is no absolute header-read deadline. |
| C-9 | **Verified fixed** | `.dockerignore` is an allowlist (`*` plus `!Cargo.*`, `!crates`, `!apps/server`, `!apps/desktop/src-tauri`, `!xtask`) and re-excludes `.env*`, `*.sqlite3*` and `volumes`. The server does not depend on `kw-i18n`/`kw-branding` (whose `include_str!` would need excluded files), so the build context is enough. Docker was not available to run a build. |
| C-10 | **Verified fixed** | `prepare` sets 700 on data and backups, the image sets `/data` to 700, and the database and `VACUUM INTO` copies get 0600 (`restrict`). |
| C-11 | **Verified fixed** | The first run is delayed 1 h. The purge refuses when the clock is earlier than the newest activity minus a day, or when more than half of the vaults would go. Ids are logged, and an operator `--purge-abandoned` exists. `KW_*_DAYS` must parse and be in range. Info: a server with one vault never auto-purges it (n·2 > live always holds). |
| C-12 | Accepted (pinnable by build arg) | n/a |
| C-13 | **Verified fixed** | `/v1/events` takes the bearer header only. No client uses it yet. |
| C-14 | **Verified fixed** | `lock().unwrap_or_else(PoisonError::into_inner)`, `saturating_mul`/`saturating_sub` with validated days, a negative `after` handled, and `Closed` breaks the feed. |
| C-15 | Accepted | n/a |
| C-16 | **Verified fixed** | `/v1/health` has no version. `Body`/`Q` wrappers answer `{error: malformed}`. |
| C-17 | **Verified fixed** | `env_value` reads keys with grep (no `source`), and `need_env` warns on mode and owner. |
| E-3 | **Verified fixed** (rest) | `load` separates `Ok(None)` from unreadable, and `ensure_identity` refuses (`Corrupt`). Test `smoke_team_audit_unreadable_identity_kept`. Rest: replicas that fail `SharedVault::open` are still silently skipped (team.rs:279-285), which was the report's third recommendation. |
| E-7 | **Verified fixed** | Poison recovery, `KW_HISTORY_DAYS` in 1…36500, saturating arithmetic. |

---

## Part 2: New findings

### R1-1 — High — An edit made just before its author leaves strands the item for everyone else, and blocks the admin repair for good (newcomers see an empty vault)

**Where:**
- `crates/kw-protocol/src/record.rs:201-218`: `verify` requires the author's *current* rights.
- `crates/kw-sync/src/shared.rs:449-470`: the record is refused and the cursor is pinned.
- `shared.rs:483-495` and `533-567`: `repair` returns `Ok(0)` on the first `revision_conflict` and drops all remaining work.
- `shared.rs:807-811`: the write conflict.

**Scenario (normal use):**
1. Bob, an editor, changes the VPN password (rev 2).
2. Bob leaves the vault (`Remove` of himself), or is removed or descoped by an action that does not first sync his write. `remove_member`/`set_role`/`set_scope` sync first, but the window between that sync and the append remains.
3. Every device that had not fetched rev 2 yet (admin and Carol) now refuses it, because Bob is no longer a member. The server keeps rev 2 as the latest revision.
4. Consequences:
   - (a) Those devices keep the old password, and **nobody can edit the item any more**. Their write uses rev 2, the server expects rev 3, so they get `revision_conflict` → `SyncConflict` in the app, every time.
   - (b) New members never receive the item.
   - (c) Bob's leaving makes General stale. The admin's `repair` rotates General, then re-encrypts records in replica order, hits the stranded item first, gets `revision_conflict`, and returns `Ok(0)`. This happens again on every sync. **No other record is ever re-encrypted to the new epoch, and names are not re-sealed.** New joiners receive only current-epoch keys, so they see **0 of 6** entries.
   - (d) The items cursor stays pinned before the stranded record for good.

**Evidence:**
- kw-sync PoC `r1_edit_then_leave_strands_item`: the admin's 3 syncs return `repaired: 0`. Carol and the admin still see "old". Carol's and the admin's edits get `Server("revision_conflict")`. "dave readable 0 of 6; has x: false".
- kw-app PoC `r1_app_edit_then_leave`: `carol edit -> Err(SyncConflict)`, "dave sees 0 shared items (expected 5 entries)".

**Fix:**
1. In `repair_inner`, never abort the whole pass on one item. Catch `revision_conflict` (and other per-record errors) per record, continue, and count failures.
2. Let a client that holds an older revision write over a server revision it refuses. Use `revision = max(held, refused_server_revision) + 1`, taking the server's revision number from the refused record. Edits then still work. The server already validates rights, so the newer refused record cannot block anyone.
3. Recover legitimate last edits. On an admin device, offer to re-sign a server-held record that is refused **only** because its author lost rights, when the author had the right at `at_seq` and `at_seq` lies at or before the author's rights-reducing entry. Show it as "unconfirmed, from <author>" first: a colluding server could inject one, which is the B-1 window, so it needs an admin decision. As an alternative, have the leaving client sync and wait for an admin re-sign before `Remove`. That does not help for removals.
4. Add regression tests: edit then leave with 3 members, and a newcomer reads everything.

### R1-2 — Medium — Joining fails for good when any grant to the invite was delivered by someone who later left or lost scope

**Where:** `crates/kw-sync/src/shared.rs:231-236` (`grant.verify(&history)?` and `grant.open(..)?` abort `join`).

**Scenario:**
1. Admin A1 invites Dave.
2. Admin A2 removes a member. The rotation delivers new keys to every pending invite, Dave's included.
3. A2 then leaves the vault.
4. A2's grants to Dave's invite now fail `verify` (granter not a member). Dave's join returns `Forbidden` on every attempt until an admin revokes the invite and sends a new code.

The same happens when an organizer adds a unit while an invite is pending and is later removed or descoped. A grant created at an `at_seq` beyond the log the joiner fetched, after a rotation between `read_log` and `read_grants`, also aborts the join (transient).

**Evidence:** PoC `r1_join_fails_on_grant_from_departed_admin` → "dave join -> Err(Forbidden)".

**Fix:** Treat grants in `join` like `sync` does: skip ones that do not verify or open. After joining, other members deliver the current keys to the new member anyway. Optionally, the server can stop serving grants whose granter is no longer entitled.

### R1-3 — Medium — Any member can poison key delivery to another member or invite (first grant wins, contents unverifiable)

**Where:**
- `apps/server/src/store.rs:413` (`UNIQUE (vault, unit, epoch, rkind, rid)`) and `:1186` (`INSERT OR IGNORE`).
- `crates/kw-sync/src/shared.rs:601-637` (`deliver` skips anything already in the index).
- `shared.rs:344-351` (`store_key` first wins).
- `shared.rs:523-531` (repair appends every `Rotate` before it delivers once).

**Scenario:**
1. After a rotation, Eve, an ordinary editor with access to the unit, calls `Grant::create(state, GENERAL, User{bob}, &her_own_key, eve)` before the admin's deliver runs. The event feed announces the `Rotate` immediately, and the admin first appends a `Rotate` for every stale unit.
2. The grant verifies, because the granter, recipient and epoch are all valid. The server stores it, and the admin's real grant for the same triple is skipped by both the client and the server.
3. Bob stores Eve's key as General@new and cannot read any new or re-encrypted record. Records that fail to decrypt are refused silently and the cursor stays pinned.
4. Bob's own writes are encrypted with a key nobody else has.
5. Nothing repairs this, because the index says the grant was delivered. The same works against pending invites.

This is pre-existing, not introduced by protocol 2, and it was not in audit B.

**Evidence:** PoC `r1_editor_poisons_grant_after_rotation` → "bob x=true y=false": the new entry is unreadable for Bob, and his sync reports `Ok`.

**Fix:**
- Commit to each new unit key in the signed log. Add `key_commitment = H(vault, unit, epoch, key)` to `Rotate` and `AddUnit`, and to Genesis for General@0.
- Recipients accept a grant only if the opened key matches the commitment.
- Key the server table by granter as well, so a bad grant cannot shadow a good one, and let `deliver` ignore index entries from other granters until the recipient confirms.

### R1-4 — Medium — Two admins (or two devices of one admin) syncing at the same time after a removal or leave make one sync fail; that device then lacks the new key

**Where:** `crates/kw-sync/src/shared.rs:523-527` (rotate list computed from a snapshot) and `640-663` (`append` re-syncs on `log_conflict`, then retries the *same* `Rotate{epoch}`, which the local check refuses).

**Scenario:** A member leaves. Both admins' clients get the `log` event and sync. Both compute "General is stale" and append `Rotate{n+1}`. The loser gets `log_conflict`, pulls the winner's rotation, and retries with the old epoch. It gets `Protocol(Log("epoch must increase by one"))`, and the whole `sync()` errors. The losing device then lacks the current General key until its next successful sync, so `invite()` gives `KeyMissing`. `remove_member` on the losing admin reports failure although the removal succeeded.

**Evidence:** PoC `r1_concurrent_admin_repair`: 3 of 3 completed rounds had one side fail with `Err(Protocol(Log("epoch must increase by one")))`, and the next `invite` gave `KeyMissing`.

**Fix:**
- In `repair_inner`, append each `Rotate` with an op recomputed from the current state after a conflict, and skip it if the unit is no longer stale.
- Or treat `Log("epoch must increase by one")` and `log_conflict` during repair as "another admin did it", resync, and continue.
- Have `invite` and the other writes call `sync` when `KeyMissing` occurs.

### R1-5 — Medium — Every own write (and every record already held) pins the items cursor, so each sync re-downloads the vault from the first own write

**Where:** `crates/kw-sync/src/shared.rs:449-470`. `verify_update` refuses `revision <= held.revision`, which is always the case for the device's own echoed write. `held.is_some()`, so it counts as refused, and `keep = position - 1`.

**Scenario:** Any device that wrote anything re-fetches every record from its first write onward on every sync. Sync is triggered on every event. In a large vault (quota 50,000 records / 256 MiB) that is the whole vault each time, for every member, under the server's global mutex.

**Evidence:** PoC `r1_own_write_pins_cursor`: a 20-entry vault re-downloaded **100 rows in 5 idle syncs**.

**Fix:** Before verifying, if `held` has the same or a higher revision and the same signature or bytes, count the record as "already have" and let the cursor advance. Pin only for records that are newer than held and refused.

### R1-6 — Medium — "Add a device" fails for every member of any vault deleted in the last 30 days

**Where:**
- `apps/server/src/store.rs:917-926`: `my_vaults` reads `members`, which keeps the members of a deleted vault until the purge 30 days later.
- `crates/kw-app/src/team.rs:499-512`: `finish_device_transfer` aborts on the first `restore` error.
- `crates/kw-sync/src/shared.rs:281-302`: `restore` → `sync` → `Removed`.

**Scenario:** An admin deletes vault B. Within 30 days, any former member of B adds a new computer. The transfer code is consumed, the identity is adopted, and the restore stops at B with `SyncRemoved`. The other vaults are not restored (0 vaults in the PoC), and a replica file for B is left in the shared folder. Generating a new code fails the same way until the server purges B.

**Evidence:**
- kw-app PoC `r1_app_device_add_after_deletion`: "device add -> Err(SyncRemoved)", "new device has 0 shared vaults".
- kw-sync PoC `r1_restore_after_deleted_vault`: `my_vaults` includes the deleted vault, and `restore` gives `Removed`.

**Fix:**
- Exclude `deleted > 0` vaults from `my_vaults`.
- In `finish_device_transfer`, skip a vault whose restore fails with `Removed`/`NotMember` (and delete its new replica), keep going, and report the failures.

### R1-7 — Medium/Low — C-2 bypass: a known identity registers unlimited device keys and exhausts the global challenge or session tables

**Where:** `apps/server/src/store.rs:580-600`. `known_user` skips admission. The orphan cap applies only to non-members. There is no per-user device limit.

**Scenario:** Any member, a viewer of any vault on the server is enough, or anyone who once got in with the token, registers 3,334 device keys and requests 3 challenges each. The global 10,000-challenge cap is hit, and every other login gets `429 busy`. Challenges last 120 s, so about 83 requests/s keep it full. Sessions work the same way (10,000 devices × 5). The devices table also grows without bound.

**Evidence:** Server PoC `r1_member_devices_exhaust_challenges`: "devices registered by one member without admission: 3334", "victim challenge: Err(... 429 busy)".

**Fix:**
- Cap devices per user (for example 10, refusing or evicting the oldest unused one) and new devices per user per day.
- Count challenges and sessions per user as well as per device.
- Keep the global caps only as a backstop.

### R1-8 — Low — The daily member quota and the admin reserve also block leaving

**Where:** `apps/server/src/store.rs:1020-1045`.

**Scenario:** A member who made 20 log entries in the last 24 hours (self-renames) cannot leave that day (`quota`). Once the log is 90% full, no non-admin can leave at all. "Leave" with `force` only removes the local copy, and the membership and key access stay.

**Evidence:** PoC `r1_member_quota_blocks_leave`: 20 renames accepted, then `leave -> Err(Server("quota"))`.

**Fix:** Exempt `Op::Remove { user == author }` from the per-day quota and from the reserve.

### R1-9 — Low — `grant-index` is unpaged and grants are outside every quota

**Where:** `apps/server/src/store.rs:1140-1156` (all grants of the vault, every epoch, deserialized and returned), called by every member's `deliver` on each sync (`shared.rs:601-603`) and again in `repair`.

**Scenario:** The number of grants is (members + invites) × units × epochs. An organizer can add 500 units per day, and each member's next sync writes grants for all of them. After a few months of rotations, every sync of every member downloads and parses tens of thousands of rows, and the server holds the global mutex while it serializes them.

**Fix:**
- Return only `(unit, current epoch, recipient)` for live units, paged.
- Count grant bytes in `max_vault_bytes`.
- Drop grants of superseded epochs once records are re-encrypted, or keep only those of the latest N epochs.

### R1-10 — Low — The client's paging loops for log and grants have no progress guard

**Where:** `crates/kw-sync/src/client.rs:327-347` (`read_log`) and `378-396` (`read_grants`).

**Scenario:** A malicious or broken server answers `more: true` with the same page again and again. The client loops forever and grows memory while it holds the team mutex. `read_items` already has a `moved` guard.

**Fix:** Stop when the last seq or cursor did not advance, and cap the total number of pages or bytes per call.

### R1-11 — Low — The login origin is compared as an exact string

**Where:** `apps/server/src/store.rs:681-685` and `crates/kw-sync/src/client.rs:274-283`.

**Scenario:** With `KW_PUBLIC_URL=https://kw.example.com`, a vault created with `https://KW.example.com`, `https://kw.example.com:443` or a different path makes every login of every member fail with `401`. The app shows only "unauthorized". Invite codes copy the creator's spelling, so the whole team is affected.

**Fix:** Normalize scheme and host to lowercase, drop the default port and trailing slash on both sides, or store the canonical URL from `/v1/health` (returned by the server) in the replica.

### R1-12 — Info — Log replay time is O(entries × state size)

**Where:** `crates/kw-protocol/src/grant.rs:253-257`. `check` clones the full `LogState` (invites with labels, names, members, units) for every entry.

**Evidence:** PoC `r1_log_replay_time` (release build): 2,000 invites with 1 KiB labels plus 8,000 renames take 2.0 s in `LogHistory::new`. That replay runs under the server's global mutex on every cache miss, and on clients at every unlock (`SharedVault::open`), join and restore. The 8 MiB log byte cap keeps the realistic worst case around 1 s.

**Fix:** Apply entries to one mutable state (`LogState::apply` on `current` directly, with rollback on error), not a clone per entry, in `LogHistory::new`. Keep `check` (clone) only for single appends.

### R1-13 — Info — Smaller notes

- Tombstones never leave the `items` table and count against `max_vault_records`, so a long-lived vault with heavy churn eventually cannot add items (`store.rs:1276-1316`).
- `release_all(force)` calls `leave(.., force = false)`. A vault that could not be left stays in the slots until `delete_replicas`. This is harmless, because the files are deleted after the lock.
- In debug builds, `c - 1` on a server-supplied cursor (`shared.rs:438,469`) panics for `i64::MIN`. Release builds wrap (no overflow checks), and the client then skips everything, which a malicious server could do anyway.
- `Team::create` sets the creator's name after the vault exists. If that call fails, the vault exists on the server, is counted in the creator quota and is not on the device (pre-existing).

---

## Regression tests: do they exercise the attack?

- **Protocol audit tests:** B-1, B-1b, B-2, B-3, B-4, B-7, B-9, B-10, C-1 and C-3 build the original malicious objects with the public API and assert refusal. Every one of them would fail on the `de6e335` rules.
- **Sync audit tests:** they inject through a proxy (B-1/B-2), flip the anchor (B-3), deny with 404/403/410 (B-5), fail item writes mid-removal (B-10), and compare device keys seen by two proxies (C-3). All are genuine.
- **Server audit tests:** they cover admission and possession, per-device auth caps, quotas and the reserve, paging, invite grants, purge safety and signed deletion. **Gaps:**
  - No test registers many devices for one *known* identity (R1-7).
  - No test covers `grant-index` size (R1-9).
- **Missing scenario tests, which would have caught R1-1, R1-2, R1-4, R1-5 and R1-6:**
  - edit then leave
  - join after the granter left
  - two admins syncing at once
  - row counts on idle syncs
  - device add after a vault deletion
