# R3: final verification of shared-vault protocol 2 (2026-11-29)

Tested commit: `main` at `ba3da0e` (merge of 8ad2613, 109b8c7, 7f708fb). The worktree was reset to it.
Method: end-to-end scenarios at the `kw_app::Session` level against an in-process `keyway-server`, using the pattern from `crates/kw-app/tests/team.rs`. A counting middleware recorded rows and bytes per request. Proxy PoCs at the `kw-sync` level followed `crates/kw-sync/tests/audit.rs`. Server PoCs used the `Store` API.

The PoC tests became the regression tests `crates/kw-app/tests/r3.rs`, `crates/kw-sync/tests/r3.rs` and `apps/server/tests/r3.rs` during remediation.


All existing suites pass on main: `kw-protocol`, `kw-sync`, `kw-app` and `keyway-server`, including audit, R1, smoke and fuzz.

## Summary

| ID | Severity | Title |
|---|---|---|
| R3-1 | **High (functional)** | Widening a member's scope (or promoting a scoped member to admin) never shows the unit's existing items |
| R3-2 | **High** | B-1 variant: a removed or demoted member's forged revision is accepted when the server withholds the admin's re-encryption, and it then sticks |
| R3-3 | Medium | C-2 rest: one pending invite code admits unlimited identities, so its holder can block every new registration server-wide |
| R3-4 | Low | Members who join after a General rotation cannot read the names of members who joined earlier |
| R3-5 | Low | `/items` paging has no row or page cap, and `/changes` paging has no progress guard at all (endless loop while holding the team mutex) |
| R3-6 | Low/Info | Revision arithmetic on server-supplied values (`refused` map, `read_log`) overflows: it panics in debug builds and wraps in release |
| R3-7 | Low/Info | An organizer can lock members out of a unit they created (a bad grant from the key origin counts as delivered) |
| R3-8 | Info | A stale same-item edit returns `SyncConflict`; the second attempt succeeds |

## Part 1: Normal use (Session level)

Scenario `r3_team_lifecycle` passed except where noted. The model checks, for every member after every step, the exact set of visible item names in the vault, each entry's password, and that `shared_vaults()[..].error` is `None`.

| # | Step | Result |
|---|---|---|
| 1 | The admin (Ali) creates a vault with units Finance and Ops, a sub-folder FSub, and entries in General, Finance, FSub and Ops | PASS |
| 2 | Invites: Bob (Editor, All), Carol (Editor, Only{Ops}) and Dave (Viewer, AllExcept{Finance}). Everyone joins and syncs. | PASS. Scope is exact: Carol and Dave see G1, Ops and O1 only. |
| 3 | Concurrent edits without syncing. Different items: both succeed. Same item: the stale writer gets `SyncConflict` and the retry succeeds (R3-8). Two threads saving different items at the same time: both succeed. | PASS |
| – | Lock and unlock between steps (Dave, Ali) | PASS |
| 4 | Bob edits F1 and G1, then leaves without anyone syncing in between. Everyone syncs, and Carol edits the item Bob changed last. | PASS. Bob's edits survive, and Bob sees nothing afterwards. |
| 5 | Demote Carol to Viewer (her write is refused with `SyncForbidden`), then promote her back to Editor (writes work) | PASS |
| 6 | Remove Dave (his next sync reports removal and his items are gone), then re-invite the same identity with scope All | PASS. Dave sees all units. |
| 7 | Carol adds a second device by device transfer. Device 2 sees device 1's edit and the reverse. | PASS |
| 8 | Erin joins as a second admin and Frank as an editor. Frank edits, then leaves. Both admins sync at the same time (threads). Erin removes Dave while Ali syncs concurrently, then both sync concurrently again. Everyone then writes after the rotations. | PASS. No vault errors, and Dave's removal is reported. |
| 9 | Vault rename | PASS. All members see the new name. |
| 10 | Copy and move personal folders into the shared vault (by the second admin). Move removes the source. | PASS |
| 11 | Delete a sub-folder tree, and delete a whole unit tree | PASS |
| 12 | Admin export, then import into the personal vault | PASS. 5 entries, all passwords correct. |
| 13 | Member reset (Carol, device 1). Device 2 is removed on its next sync. A late joiner (Gina, Only{Ops}) sees the correct items. | PASS. Name issue: see R3-4. |
| 14 | 20 idle sync rounds (3 members) | PASS. Every round: 0 item rows, 0 grant rows, 0 log rows, 0 POSTs, a constant 6,789 bytes and 12 requests (only `grant-index`, 36 rows). No growth. |

Scenario `r3_team_extra_flows`:

| Step | Result |
|---|---|
| An organizer creates a unit with an entry; members in scope see it, and the AllExcept viewer sees it too (future units) | PASS |
| Widen a viewer's scope from AllExcept{Finance} to All | **FAIL**: R3-1 |
| Narrow to Only{Lab} | PASS |
| An invite created before a removal and rotation, used afterwards | PASS |
| An editor offline across a removal and rotation edits an existing item, then creates a new one, without syncing first | PASS. `stale_epoch`, then sync, then retry works. |
| Promote an editor to admin; he invites; he is demoted again; his pending invite no longer works; he can still write as an editor | PASS |

### R3-1 — High (functional) — Widening a member's scope never shows the unit's existing items

- **Where:**
  - `apps/server/src/store.rs:1373`: `read_items` returns only rows the user can access *now*, but advances `page.cursor` over all rows.
  - `crates/kw-sync/src/shared.rs:493-541`: `pull_items` stores that cursor.
  - Nothing resets the cursor when access grows. The only related code is `shared.rs:425`, which drops units on *loss* of access.
- **Repro:** `r3_scope_widening_minimal`.
  1. The admin creates Finance with F1.
  2. Vic is invited as Viewer with scope Only{} and syncs.
  3. `set_member_scope(Vic, all)`. Both sync three times.
  4. Vic sees `{}`.
  5. The admin edits F1: Vic sees `{"F1"}`, but without the Finance folder (the unit-folder record never comes).
  6. Lock and unlock do not help.
- **Impact:** "Give Carol access to Finance" is a core admin action and it silently does nothing for existing data. Each item appears only when someone edits it, and the unit folder appears only when it is renamed.
  - The same root cause applies to `SetRole Admin` on a scoped member (scope becomes All). This was inferred from the code, not run separately.
  - The same applies to narrowing and then re-widening.
  - Removing and re-inviting, or adding a new device, works around it, because the new replica starts at cursor 0.
- **Fix:** On the client, after replaying new log entries in `sync`, compare `accessible_units(me)` before and after. If any unit was added, set the `items` cursor to 0 (records already held are skipped cheaply by the `held.revision >= record.revision` check). Alternatively, store the accessible set in replica meta and reset whenever it grows. Add a regression test with exactly the repro above.

## Part 2: Re-attack of the High findings

| ID | Verdict | Notes |
|---|---|---|
| B-1 | **Not fully fixed: R3-2** | The audit regression only injects after the victim already holds the admin's re-signed revision. Variant below. |
| B-2 | Verified fixed | `verify_update` checks `may_write_at` on `previous.unit`, and `parent_of` ignores a cross-unit parent. A new joiner who holds nothing can still be served a forged "General" revision if the server withholds the real one (documented withholding residual). |
| B-3 | Verified fixed | Anchor check in `join` (`shared.rs:219`). `smoke_sync_audit_invite_bound_to_vault` passes. `restore` has no anchor, but a forged log cannot contain the user's own Join (harmless). |
| C-1 | Verified fixed (memory) | 32 KiB per entry, 8 MiB log bytes per vault, LRU cache of 64 MiB, linear `LogHistory`. Info rest: the client's `sync` pushes each new entry with `check()`, which clones `LogState` (`grant.rs:338`). That is O(new entries × state) and only matters for a member who is far behind on a vault an admin filled to 8 MiB. |
| C-2 | **Partially fixed: R3-3** | Per-device caps of 3 challenges and 5 sessions, and 10 devices per identity, hold. The orphan-registration cap is still global, and one pending invite admits any number of identities. |
| C-3 | Verified fixed | `smoke_sync_audit_device_keys_per_server` passes: the device key is derived per server, and the origin is canonical. |
| R1-3 | Verified fixed | A grant opens only if the key matches the commitment, the server keeps one grant per granter, and `deliver` ignores untrusted granters (`shared.rs:715-723`). Variants tried: a poisoned grant to a member, a poisoned grant to a pending invite (`join` skips grants that fail `open_verified`), and a bad grant seen before the good one (the cursor is held only while the key is missing). Rest: R3-7. |

### R3-2 — High — B-1 variant: a forged revision from a removed (or demoted) member is accepted when the server withholds the admin's re-encryption, and it then shadows genuine revisions

- **Where:** `crates/kw-protocol/src/record.rs:256-292`, `verify_update`. The rule "an author who may no longer write is accepted only while the unit has not been rotated since" (lines 262-273) is applied only when `previous` is `None`. For an item the device already holds, a record signed at an old `at_seq` (where the author still had rights), sealed with the old epoch key, and with `revision > held` and `at_seq >= held.at_seq`, passes. This holds even though the device's own log already shows the `Remove` and the `Rotate`.
- **Threat model:** the same as B-1, a removed member colluding with a malicious or compromised server. The server only has to serve the forgery and withhold the admin's re-encrypted revision of that item from the victim. Every item the victim held before the removal qualifies.
- **Repro** (`r3_removed_member_forgery_with_withholding_server`, `kw-sync`):
  1. The admin has Finance with X = "real". Bob (Viewer, via a proxy) and Mallory (Editor) join, and Bob syncs.
  2. Mallory keeps `old_seq` and the Finance key of epoch 0 from her replica.
  3. The admin removes Mallory, and the rotation and re-encryption complete.
  4. The proxy withholds X's rows and injects `ItemRecord::seal(LogState::at(old_seq), X, finance, held+1000, finance_key_e0, payload "EVIL", mallory)`.
  5. Bob's sync returns `Ok` (`log: 4, keys: 2`), and X = **"EVIL"**.
  6. The proxy behaves honestly again, and the admin edits X to "real-2". Bob still shows **"EVIL"**: the genuine revisions are below 1000. Bob also cannot write X, because his revision does not match the server's.
- **Impact:** credential or URL substitution on every member's device, or a tombstone that deletes any item, chosen per victim and persistent. It works the same way for an editor demoted to viewer, who is still a member and need not be removed.
- **Suggested fix:** apply the epoch rule regardless of `previous`, before `let Some(previous) = previous else`:
  ```rust
  if may_write(history.current(), &self.author, &self.item, &self.unit).is_err()
      && self.epoch < history.current().epoch(&self.unit)
  {
      return may_write(history.current(), &self.author, &self.item, &self.unit);
  }
  ```
  I applied this locally and ran everything. It closes the PoC (Bob keeps "real" and then gets "real-2"), and **every existing test still passes**: protocol, sync, app and server suites, including R1-1 edit-then-leave, the concurrent admins and demote/re-invite tests, and both R3 Session scenarios. R1-1 stays intact because the admin pulls the leaving member's records *before* appending the `Rotate` (`repair_inner` calls `pull_items` first). The candidate fix was reverted afterwards. Consider also capping how far `revision` may jump in one step on the client, so that a single accepted record cannot shadow genuine ones for long.

### R3-3 — Medium — One pending invite code admits unlimited identities, so its holder can block all new registrations on the server

- **Where:** `apps/server/src/store.rs:522-556` (`admitted`, which accepts an invite proof for *any* user id, because the holder signs the proof with keys derived from the code) and `:612-629` (`MAX_NEW_ORPHAN_DEVICES_PER_HOUR = 300`, counted server-wide).
- **Repro** (`r3_invite_holder_blocks_all_joins`, server): with one pending invite, 400 registration attempts with fresh identities produce 300 accepted. A real invitee of another invite then gets `429 busy`. Repeating this every hour keeps every joiner, and every new vault creator with the token, out of the server for up to 30 days (the invite's validity) without ever joining. With a creation token configured (the compose default), the same works for any token holder. A token holder can also create fake members through their own vault (334 identities, each with 10 devices × 3 challenges) and fill the 10,000-entry global challenge table. I did not run that one, but it is the R1-7 attack scaled by the cap.
- **Fix:**
  - Limit identities per admission: at most 1 or 2 orphan identities per invite id, and per token use per hour.
  - Count orphan registrations per invite and per token, not only server-wide.
  - Let a pending invite whose holder has already registered an identity refuse further identities.

## Part 3: Robustness (server responses and log content)

### R3-5 — Low — `/items` and `/changes` paging can be made endless

- **Where:** `crates/kw-sync/src/client.rs:470-500` (`read_items`, guard `moved = next > cursor` only, no `MAX_ROWS` or page cap) and `:513-529` (`changes`, no guard at all).
- **Repro** (`r3_endless_paging`): a proxy answers `/items` with an empty page, a cursor that grows by one and `more: true`. One `sync` made **3,000 requests** and ended only because the proxy stopped. A `/changes` page repeated with `more: true` gave `report()` **3,000 pages** and 3,000 duplicate rows. Both run while the session's team mutex is held, so every shared-vault action in the app hangs, and the rows accumulate in memory (bounded only by ureq's per-response body limit times the number of pages).
- **Fix:** apply the R1-10 treatment.
  - In `read_items`, count rows and pages, and stop with `Server("paging")` above `MAX_ROWS` or a page cap.
  - In `changes`, require the first cursor of each page to be greater than the last one seen, and cap the total.

### R3-6 — Low/Info — Overflow on server-supplied numbers

- **Where:**
  - `crates/kw-sync/src/shared.rs:926`: `held.max(refused) + 1`. The `refused` map takes `max(record.revision)` from *any* record that fails verification, including a bad signature, so a server can set it to `u64::MAX`.
  - `crates/kw-sync/src/client.rs:347`: `f + 1` on an unvalidated `seq` from the page.
- **Effect:**
  - Debug builds panic (`attempt to add with overflow`).
  - Release builds have no `overflow-checks`, so the value wraps. The write then uses revision 0 and fails for good on that item while the junk is served.
  - Separately, a junk revision of N makes the next local write use N+1, which an honest server refuses with `revision_conflict`.
- **Fix:**
  - Use `checked_add` and treat overflow as `Server("revision")`.
  - Store into `refused` only revisions of records refused by a membership rule or with a valid signature.
  - Cap `refused` to `held + some bound`.

### R3-4 — Low — Members who join after a General rotation cannot read earlier members' names

- **Where:**
  - `crates/kw-sync/src/shared.rs:1074-1104`: a member's name falls back to the invite label, which is sealed with the General key current at invite time.
  - `kw-app` `Team::join` never calls `set_my_name`.
  - The repair step c (`shared.rs` names) re-seals only `Op::Name` subjects.
- **Repro** (`r3_member_names_after_rotation`): Bob joins, then Carl joins and leaves (General is rotated), then Dan joins. Dan sees `[None, Some("Ali"), Some("Dan")]`, with Bob unnamed. The lifecycle run shows the same: Gina sees Erin, a second admin, as `None`.
- **Fix:** in `join`, after success, append `Op::Name { subject: me }` with the invite label's text, which is the name the admin typed. Alternatively, have the admin's repair turn readable invite labels of current members into `Op::Name` entries at the current General epoch.

### R3-7 — Low/Info — An organizer can deny a unit they created to members

- **Where:** `crates/kw-sync/src/shared.rs:718-722`. A grant from the key origin counts as delivered.
- **Scenario (from reading the code, not run):** an organizer runs `AddUnit` with commitment C(K) and delivers K′ ≠ K to Bob. Bob refuses it against the commitment, which is correct. But every other device's `deliver` sees the origin's grant in the index and skips Bob, so Bob never gets the unit until a rotation for some other reason.
- **Fix:** have `deliver` trust only this user's own grants and the current admins' grants. Alternatively, let a recipient that holds a refused grant post a "key missing" marker that makes others deliver again.

### R3-8 — Info — Same-item edit conflict

Two members editing the same item without an intervening sync: the second gets `SyncConflict`, and the app has synced by then, so a retry succeeds. This is by design (optimiztic concurrency), but the UI should make the retry obvious. A threaded save of two *different* items at the same time never conflicted.

### Other robustness checks with no issue found

- Code parsing (`code.rs:229-281`) is bounds-checked, and the fuzz tests exist.
- `read_log` and `read_grants` have progress guards and `MAX_ROWS`.
- `grant_index` has guard and cap.
- Parent cycles in shared items: `items_of` stops at a depth of 32. `transfer::subtree` from the root cannot reach a cycle, so cycle members are left out of the export. `descendants` keeps a seen-set.
- The `report()` path walk is guarded at 32.
- `LogState::apply` uses `seq + 1` on validated chains only.
