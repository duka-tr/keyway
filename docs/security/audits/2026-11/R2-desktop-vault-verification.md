# R2: verification of the A / D / E remediation (desktop, vault, crypto)

Reviewer: second-pass adversarial review (Claude), authorized internal audit
Date: 2026-11-29
Code reviewed: `main` at `0b0c173` (remediation = `de6e335..0b0c173`)
(the worktree branch was fast-forwarded to `main`; nothing committed).

## Test runs

| Command | Result |
|---|---|
| `cargo test -p kw-crypto -p kw-vault -p kw-platform -p kw-app` | all pass (0 failures; ignored = desktop/golden-generator tests) |
| `cargo test -p keyway-desktop` (static capability / env / size-check tests) | 6/6 pass |
| `pnpm install --frozen-lockfile && pnpm typecheck && pnpm test` (apps/desktop) | clean; vitest 4.1.12, 20/20 pass |
| `cargo audit --no-fetch` | no vulnerabilities (local advisory DB) |
| `pnpm audit` | "No known vulnerabilities found" |

PoC tests written for this review (deleted afterwards, not committed):
`crates/kw-vault/tests/r2_poc.rs`, `crates/kw-app/tests/r2_poc.rs`, `crates/kw-app/tests/r2_team_poc.rs`.

---

## Part 1: verdict per original finding

Legend: **Verified** = fixed as claimed, bypass attempts failed. **Partially** = the
claimed fix is in, but the original attack still works in a material case, or a
documented residual remains. **Not fixed** = the original attack works unchanged in the
normal flow.

### Audit A (crypto, vault)

| ID | Verdict | Evidence |
|---|---|---|
| A-1 package overwrites items outside target | **Not fixed (default flow)** | `in_target` returns `true` for every item when the target is `None` (`crates/kw-app/src/lib.rs:652`), and `None` ("top level") is the **default** in the import view (`apps/desktop/src/components/TransferViews.tsx:117`, `:168`). PoC `r2_poc_default_top_level_import_overwrites_any_item` reproduces the original attack unchanged: `ImportSummary { updated: 1 }`, victim renamed, URL repointed to `https://acme.evil.example`, `secret_keys=[]` (stored password destroyed). The regression test only covers an explicit sub-folder target, and the updated `smoke_transfer_reimport_updates_by_id` even documents "the top level covers the whole vault". ADR 0014 and threat-model T16b claim confinement. Also not done: no merge-instead-of-replace for secrets (`secretPolicy: never` still wipes secrets of items inside the target). See R2-2. |
| A-2 retired credential + old copy reads current data | **Partially** | `Vault::rekey` generates a new vault key, re-wraps item keys and app data, replaces both slots, drops Hello, all in one transaction. But the **item keys themselves are kept** (`crates/kw-vault/src/vault.rs:337-345`), and item keys never change across revisions. A retired recovery key/password + any old backup unwraps the old vault key, then every old item key, which decrypts the *current* payload and secrets of every item that existed before the re-key, including values changed after it. PoC `r2_poc_retired_recovery_key_reads_items_changed_after_rekey`: `current secret read with retired recovery key: Some("changed-after-rekey")`. The regression test only checks an item *added* after the re-key. See R2-1. Positive checks: atomic (single tx; a failing row rolls back and `self.key` is unchanged), app_data/team identity re-sealed (PoC `r2_rekey_keeps_shared_vaults`: password change, lock, unlock, recovery, lock, unlock, then copy and a signed shared write all work), golden schema-1 file re-keys and re-opens (PoC `r2_rekey_golden_file`), upgrade-from-0.8.1 test passes. |
| A-3 hostile `.kwx` KDF cost | **Verified** | `validate_package()` (256 MiB, t≤10, p≤8) used in `decode_package`; Argon2 memory allocated with `try_reserve_exact`; test refuses 4 GiB in < 2 s. |
| A-4 CSV memory amplification | **Verified** | Streaming `CsvRows`, ≤256 columns, cell ≤256 KiB, 16 MiB cap, item budget. Bypass attempt: one folder cell `a/a/a/…` (≈120k path segments per row, each becomes a folder item not charged to the budget) at the full 16 MiB: refused after the first row by the per-row `MAX_IMPORT_ITEMS` check; measured peak private memory **31 MiB**, 42 ms (PoC `r2_poc_csv_folder_segments_amplify`, release). |
| A-5 Argon2 state not zeroized | **Verified** | `argon2` `zeroize` feature on; caller-owned `blocks` wiped after `hash_password_into_with_memory`; this is the only Argon2 call site. |
| A-6 recovery key / EntryInput not zeroized, Debug | **Verified** (residual) | `Zeroizing<String>` returns, `EntryInput` `Drop` + redacting `Debug`, `TransferItem` redacting `Debug`, clones removed. Residual (inherent): Tauri's JSON (de)serialization buffers are not wiped. |
| A-7 CSV guard round trip | **Verified** | `'` added to the guarded set on both sides; round-trip test for `'=Pw1`, `''`, `'`. Side effect (Info): a third-party CSV cell starting `''…` or `'=`… now loses one leading `'`; acceptable. |
| A-8 unauthenticated row fields | **Verified** (documented residual) | NULL secrets with non-empty `secret_keys` -> `Corrupt`; empty authenticated payload treated as tombstone in `list()`. Not done (documented): a genuinely damaged row still fails the whole `list()`. |
| A-9 Hello static unlock secret | **Partially (accepted)** | Documented as accepted risk in ADR 0015 / threat model; Hello slot dropped on re-key; prompts only on user openings. `AllowSetForegroundWindow(ASFW_ANY)` unchanged (`crates/kw-platform/src/hello.rs:144`). The NGC credential is not removed on re-key (R2-7), and because of R2-1 an old Hello signature + old file still reads pre-existing items. |
| A-10 import not transactional | **Verified** | `Vault::atomically` (BEGIN IMMEDIATE / ROLLBACK) around the whole import; depth checked in `check_structure`; test with a failing nested package leaves nothing. |
| A-11 non-atomic create/recover, data-dir ACL | **Partially** | Create via temp file + rename; recover is one transaction. ACL not set (documented residual; `KW_DATA_DIR` now ignored in release, which removes most of the exposure). A crash during create leaves a `*.creating-<id>` file that is never cleaned up (cosmetic). |
| A-12 package import skips validation | **Verified** | Reserved / duplicate / empty field names dropped, rule length checked, empty secret keys/values dropped. |

### Audit D (desktop)

| ID | Verdict | Evidence |
|---|---|---|
| D-1 idle lock never fires | **Verified** | `items`, `search`, `window_context` use `read_vault` (no touch); `shared_vaults`, `shared_detail`, `sync_shared` never touch; `with_vault`/`with_team` (user actions) still touch. UI reports activity only on `keydown`/`pointerdown` (throttled to 5 s, `activityReporter`), in both windows; panel opening by hotkey/tray touches in the core. Sync-tick reload (`kw-shared`) in the panel and in the sharing window (`sharedDetail`) does not touch. Typing in search or in an editor keeps it open; an idle sharing window does not (and is closed on lock). Test `smoke_app_background_reads_do_not_prevent_idle_lock` exercises exactly the old PoC pattern. Residual (Info): reading/scrolling with the wheel only does not count as activity. |
| D-2 WebView2/KW_* env overrides | **Verified** | `harden_environment()` is the first statement of `main()` (before settings, branding, Tauri); removes every `WEBVIEW2_*` (case-insensitive) plus `KW_DATA_DIR`/`KW_BRANDING_DIR` in release only; nothing KeyWay needs in release is removed (`KW_LANG` kept; README documents the debug-only overrides). `additionalBrowserArgs` not set explicitly (not needed once the env is stripped). WebView2 registry policy overrides need admin (HKCU\Software\Policies), out of scope. |
| D-3 package export without master password | **Partially** | `export_package` and `export_shared_package` now re-check the master password in the core; UI asks for it. But the same bulk exfiltration remains possible from an unattended panel through *copy/move folder to shared vault* + *invite member*, neither of which needs the master password. See R2-3. |
| D-4 background refresh moves the selection | **Verified** (minor residual) | Selection kept by row key; reload no longer calls `refreshContext`; search re-run keeps the key. Residual: if the chosen row disappears, `chosen` stays `true` and the index falls back to row 0 (R2-6). |
| D-5 stale/wrong auto-type target | **Verified** (residual) | Target reset on every opening, taskbar/desktop classes excluded, 10-minute age limit. Tray opening -> no target -> `autoTypeTargetLost` before the panel hides; message is understandable but says "no longer active" (R2-9). Residual: a failed auto-type calls `show_panel(&app, true)` and re-captures whatever window is now in front, e.g. the pop-up that stole focus (R2-10). Title re-check before typing not done (optional in the original). |
| D-6 / E-6 text without per-character focus check | **Verified** | `type_units` checks foreground before every UTF-16 unit; unit test with focus loss after 3 chars. |
| D-7 lock only after resume | **Verified** (documented residual) | `PowerRegisterSuspendResumeNotification` -> `Watchdog::suspending` -> non-blocking `request_lock`. Residuals (documented): Modern Standby; if an operation holds the vault at suspend time the key is dropped only when it finishes. |
| D-8 clipboard clearing | **Verified** | Keyed hash of the copied text; cleared if the text is still ours regardless of sequence number; lock clears only our own content. Info: the keyed digest of the last copied secret and its key stay in memory until lock/timer (R2-11). |
| D-9 sharing window has full capability | **Verified** | `sharing.json` (window `sharing` only) lists 16 commands; panel no longer lists member/admin commands. Cross-checked every `api.*` call in `SharingWindow.tsx` and the `App.tsx` paths active in the sharing window (`appInfo`, `status`, `noteActivity`; `hidePanel`/`setCompact` are guarded by the hash) — all permitted; no panel component calls a removed command. `auto_type` / `hide_panel` refuse non-panel labels. Info: `core:event:default` still lets the sharing window *emit* app events (R2-8). |
| D-10 leave/delete error handling | **Verified** | `attempt` resolves success/failure; core closes the window on success; `Team::leave` removes the slot only after the server call (or with explicit `force`, offered only on `syncOffline`). |
| D-11 open_sharing close/re-create race | **Verified** | Existing window gets a hash change via `eval` (id validated as 32 hex) and focus; `App` follows `hashchange`. |
| D-12 stale toast timeout | **Verified** | `reloadInfo` also refreshes `status`. |
| D-13 Enter without a match | **Verified** | `enterTarget` needs an explicit choice when there are no matches and no query; first ArrowDown picks the top row; toast `panel-choose-first` (en + tr). |
| D-14 `explorer` by bare name | **Verified** | Full path from `GetSystemWindowsDirectoryW`. |
| D-15 / E-14 import read before size check | **Verified** | `read_limited` checks metadata and reads through `take(limit+1)`; desktop unit test. |
| D-16 small UI bugs | **Verified** | `folderDescendants` excluded from the parent list; `confirm` cleared on format switch. |
| D-17 Hello prompts on second start | **Partially (accepted)** | No prompt on second-instance openings (`byUser: false`). Credential name and `ASFW_ANY` unchanged; documented as accepted risk. |

### Audit E (quality, supply chain)

| ID | Verdict | Evidence |
|---|---|---|
| E-1 libsqlite3-sys advisory | **Verified** | rusqlite 0.43.0 / libsqlite3-sys 0.40.0 in `Cargo.lock`; `cargo audit` clean; golden + upgrade tests pass. |
| E-4 sync commands block the UI thread | **Verified** (residual) | All session commands are `#[tauri::command(async)]` (remaining sync ones: `app_info`, `open_link`, `set_compact`, `set_hotkey`, `get_settings`, `save_settings`, `hide_panel` — none take a session mutex). Watchdog and suspend use non-blocking `request_lock`; test shows the watchdog returns in < 300 ms while an operation holds the vault. Residual: `with_team` still holds vault + team mutexes across network I/O, so panel commands queue (but no longer freeze the event loop). |
| E-5 poisoned mutex keeps the vault | **Verified** | All guards recovered with `PoisonError::into_inner`; `install(None)` always drops the vault; test with a panicking operation. |
| E-6 | **Verified** | See D-6. |
| E-8 Debug on secret types | **Verified** | `EntryInput`, `TransferItem`, `autotype::Key` redact; test for `Key`. |
| E-9 front-end dev advisories | **Verified** | vitest ^4.1.12; `pnpm audit` clean. |
| E-12 tree delete / move not atomic | **Verified** | `Vault::delete_all` in one transaction; move copies first, then deletes atomically. |
| E-13 `read_for_test` unbounded reads | **Verified** | `#[cfg(test)]`; reads bounded by `GlobalSize` and a byte limit. |
| E-14 | **Verified** | See D-15. |

Other requested checks (no issue found):
- Streaming CSV: Turkish Excel CSV with UTF-8 BOM, `;`, CRLF, quoted cells containing `;`, `""` and line breaks, a blank `;;;;` row, a `'=` value, and the same file in Windows-1254 all import correctly (PoC `r2_turkish_excel_csv_imports`).
- Re-import of an updated package into the same target (or top level) still updates in place; a folder the user moved out of the target is re-added instead (documented).
- Insert-with-package-id never collides with tombstones (`contains` includes deleted rows).
- Hello after re-key: slot removed, `status.helloEnabled` false, re-enrolment uses `ReplaceExisting` (works, test passes).
- `request_lock` / `finish_pending_lock` / concurrent `unlock` interleavings: no path found that keeps the key after the operation ends or loses a requested lock except the case where `unlock` is already installing a vault (negligible).

---

## Part 2: new findings

### R2-1: Re-key keeps item keys: a retired password / recovery key / Hello signature plus an old backup still reads the current content of every pre-existing item (A-2 bypass)

- **Severity:** Medium
- **Location:** `crates/kw-vault/src/vault.rs:323-345` (`rekey`: `unwrap_item_key` -> `wrap_item_key(&new_key, …, &item_key)`); spec/ADR 0004 amendment and threat model T16a ("retired credentials only open copies made before it").
- **Scenario:** The user loses a printed recovery kit, or suspects the master password leaked, and changes the password (re-key). The attacker has the retired credential and any older copy of the vault (OneDrive version history, backup). From the old copy they unwrap the old vault key and every item key. Item keys are unchanged by the re-key and stay the same across revisions, so they decrypt the payload and secrets of those items in the **current** file, including passwords the user changed after the re-key. Only items created after the re-key are protected. In a mature vault that is almost nothing.
- **Evidence:** PoC `r2_poc_retired_recovery_key_reads_items_changed_after_rekey`: backup taken, `rekey`, the entry's password changed to `changed-after-rekey`, then the old recovery slot and old `wrapped_key` column copied into a copy of the current file: `open_with_recovery(old_rk)` -> `reveal_secrets` = `Some("changed-after-rekey")`. (The transplant is only a convenience; the attacker can do the same derivation offline.)
- **Fix:** In `rekey`, give every item (live and tombstones) a **new item key** and re-encrypt its payload and secrets envelope under it (same revision and AD), in the same transaction. This is still O(n) and cheap. Also remove the Windows Hello credential (`auth.remove`) on re-key at the session level (R2-7). Extend the regression test to update a pre-existing item after the re-key and check that the old credential and backup cannot read it.

### R2-2: A-1 is not fixed for top-level imports, which are the default

- **Severity:** Medium (the original A-1 attack, unchanged, in the default flow)
- **Location:** `crates/kw-app/src/lib.rs:651-653` (`None => true`); `apps/desktop/src/components/TransferViews.tsx:117,168` (target defaults to `""` -> `null`); `crates/kw-app/tests/transfer.rs` (`smoke_transfer_reimport_updates_by_id` now relies on "the top level covers the whole vault"); ADR 0014 and T16b claim confinement.
- **Scenario:** Same as A-1. Mallory sends "ACME-update.kwx" carrying the id of Bob's "ACME PROD" entry. Bob picks the file, types the share password and clicks Import without changing the "(none)" target. Bob's entry in "Customers" is renamed and repointed, and its stored password is destroyed (`secretPolicy: never`).
- **Evidence:** PoC `r2_poc_default_top_level_import_overwrites_any_item`: `ImportSummary { folders: 0, entries: 0, updated: 1 }`; victim `name=Harmless new entry`, `url=https://acme.evil.example`, `secret_keys=[]`.
- **Fix:** For a top-level import, only update items that are at the top level or were created by an earlier import, never the whole vault. Better: record provenance (`origin` package id, or a per-sender namespace) and update only items whose provenance matches. Also show a per-item preview and confirmation before any update, and never delete stored secrets on update without confirmation (both from the original recommendation). Fix ADR 0014 and T16b. Add the PoC as a regression test.

### R2-3: An unattended unlocked panel can still bulk-exfiltrate the vault without the master password: copy/move to a shared vault, then invite yourself (D-3 bypass)

- **Severity:** Medium (same impact as D-3; needs a reachable server the attacker controls)
- **Location:** `crates/kw-app/src/lib.rs:811` (`create_shared_vault`), `:933` (`copy_folder_to_shared`), `:781` (`move_folder_to_shared`), `:854` (`invite_member`); none re-checks the master password.
- **Scenario:** A colleague at an unlocked, unattended PC opens Shared, creates a shared vault on a server they run (any address the client accepts), copies each personal folder into it, opens the sharing window, creates an Admin/Viewer invite and copies the code. From their own machine they join with the code and read every password. No master password is asked at any step, which is exactly what D-3's fix was meant to prevent for package export.
- **Fix:** Require the master password, or a Hello re-prompt, for: creating or joining a shared vault, copying or moving personal folders into a shared vault, and creating invites (at least for admins of vaults that hold copied personal data). At minimum, require it for `copy_folder_to_shared`/`move_folder_to_shared`, which move personal secrets off the machine. Document the residual one-by-one `copy_secret` path in T8.

### R2-4: One damaged item or app-data row makes recovery (and password change) impossible

- **Severity:** Low (availability; a lock-out risk for users who forgot their password)
- **Location:** `crates/kw-vault/src/vault.rs:337-358` (`rekey` fails on the first `unwrap_item_key`/`open` error); `crates/kw-app/src/lib.rs` `recover` -> `rekey`.
- **Scenario:** A single row is damaged (disk error, a sync tool, a partial restore). Before the remediation, recovery only re-wrapped two slots and succeeded. Now `recover` returns "corrupt" and sets no new password. A user who forgot the password cannot get back into the vault, even though the recovery key opens it.
- **Evidence:** PoC `r2_poc_one_damaged_row_blocks_recovery`: one byte of one `wrapped_key` flipped; `open_with_recovery` succeeds; `rekey` -> `Corrupt("authentication failed (damaged or tampered data)")`.
- **Fix:** When recovering, if the re-key fails on individual rows, still let the user in: either re-key with the damaged rows skipped and reported (they are unreadable anyway), or fall back to opening the vault with the recovery key and showing a clear "damaged entries" message. Add a test.

### R2-5: A password change now silently retires the recovery key; the new one is lost if the vault locks while it is displayed

- **Severity:** Low
- **Location:** `crates/kw-app/src/lib.rs:335-344` (`change_password` -> `rekey` commits the new recovery key); `apps/desktop/src/App.tsx:105-108` (`kw://locked` -> `refresh()` replaces the `recovery-key` view with the unlock view).
- **Scenario:** The user changes the password, and the panel shows the new recovery key. While they write the 56 characters on paper (no key presses or clicks, so no activity is reported), the idle timer (as short as 1 minute) or Win+L locks the vault. The view switches to sign-in and the key is gone. The old printed kit no longer works either, so the user has a password but no working recovery key and is not warned again. Setup and recover already had this exposure; password change is new and is more frequent.
- **Fix:** Keep the recovery-key view (and the key text) across a lock until the user confirms it: the key is no secret worth more than the vault itself, but show it only after an unlock. Or postpone the idle lock while that view is open. Or store a "recovery key not yet confirmed" flag and offer "show a new recovery key" (an explicit re-key) in Settings.

### R2-6: A chosen row that disappears hands Enter to row 0

- **Severity:** Info/Low
- **Location:** `apps/desktop/src/model.ts:167-171` (`selectedIndex` falls back to 0), `:185` (`chosen` still true); `MainView.tsx` (the `chosen` flag is not reset when the key is gone).
- **Scenario:** The user arrows to entry X. A background sync removes X, for example because an admin deleted it in the shared vault. The highlight jumps to row 0, `chosen` is still true, and Enter types row 0's credentials into the target window. This is the D-4 effect, in a rarer case.
- **Fix:** When `selectedKey` is not found, reset `chosen` to false, so Enter needs a new choice; or refuse Enter for that frame.

### R2-7: Re-key leaves the Windows Hello credential in place

- **Severity:** Info (amplifies R2-1)
- **Location:** `crates/kw-vault/src/vault.rs:379-382` (only the file slot is deleted); `crates/kw-app/src/lib.rs` `change_password`/`recover` do not call `auth.remove`.
- **Scenario:** After a password change, the NGC key `keyway-vault-<id>` still exists until Hello is enabled again. Any signature obtained from it (A-9), together with an old backup, still opens the old vault key. Because of R2-1, that key reads all pre-existing items.
- **Fix:** Call `auth.remove(&hello_credential_name(id))` after a successful re-key.

### R2-8: The sharing capability can emit app events to the panel

- **Severity:** Info (defence in depth; needs an XSS in the sharing window)
- **Location:** `apps/desktop/src-tauri/capabilities/sharing.json:9` (`core:event:default` includes `allow-emit`/`allow-emit-to`).
- **Scenario:** Injected script in the sharing window, which shows text written by other people, emits `kw://shown` with `{byUser: true}` to the panel. That raises a Windows Hello prompt, which D-17 was meant to avoid. It can also emit `kw://locked` or `kw://shared` to make the panel refresh.
- **Fix:** Grant only `core:event:allow-listen` and `core:event:allow-unlisten` to both windows, unless one of them really emits. A grep found no front-end `emit`.

### R2-9: Tray opening: the auto-type messages are misleading

- **Severity:** Info (UX)
- **Location:** `apps/desktop/src-tauri/src/commands.rs:351-357`; `i18n/locales/*/panel.ftl` (`panel-choose-first`, `error-auto-type-target-lost`).
- **Scenario:** The user opens the panel from the tray, so there is no target. Enter first says "No entry matches this window" (there is no window). After a choice it says "The window to fill in is no longer active", although there never was one. The behavior is safe. The wording should say "Opened from the tray: open the panel with the shortcut from the login window, or copy the values."
- **Fix:** Add a separate error code or message for "no target" (`target` is `None`), as opposed to "target lost", and hide or disable the fill-in hint when `windowContext` is null.

### R2-10: A failed auto-type re-targets the panel to whatever window is now in front

- **Severity:** Low (residual of D-5/D-6)
- **Location:** `apps/desktop/src-tauri/src/commands.rs:366-368` (`crate::show_panel(&app, true)` on error).
- **Scenario:** A pop-up steals focus mid-password. Typing stops (good), and the panel re-opens with that pop-up as the new target. The `kw-focus` handler resets the choice, but with a search query typed, Enter fills the first hit straight into the pop-up.
- **Fix:** On an auto-type error, show the panel without capturing a new target: keep the old target, or clear it so the user must re-open the panel from the intended window.

### R2-11: Clipboard digest and its key stay resident

- **Severity:** Info
- **Location:** `crates/kw-platform/src/clipboard.rs` (`key` lives for the process; `last` is kept until lock or timer and is not zeroized on `take()`).
- **Scenario:** A memory dump taken after lock can contain `SHA-256(key || secret)` and the key. That allows offline guessing of the last copied secret (a weak password is cheap to brute-force with SHA-256).
- **Fix:** Zeroize `last` on take and on drop. Re-generate `key` on lock. Optionally use a slow keyed hash, or compare against the length plus a truncated keyed BLAKE2 MAC.

---

## Summary of non-verified items and new findings

| Item | Status / Severity | One line |
|---|---|---|
| A-1 | Not fixed (default flow) | Top-level import (default target) can still update any item by id (R2-2) |
| A-2 | Partially | Item keys not rotated; retired credential + backup reads current content of pre-existing items (R2-1) |
| A-9 | Partially (accepted) | Documented; `ASFW_ANY` kept; Hello credential not removed on re-key (R2-7) |
| A-11 | Partially | ACL not set (documented); stray `.creating-*` after a crash |
| D-3 | Partially | Export needs the master password, but copy-to-shared + invite does not (R2-3) |
| D-17 | Partially (accepted) | Second-start prompt removed; credential name / `ASFW_ANY` unchanged (documented) |
| R2-1 | Medium | `rekey` keeps item keys |
| R2-2 | Medium | Import confinement bypassed at the top level |
| R2-3 | Medium | Master-password-free bulk exfiltration via shared vault + invite |
| R2-4 | Low | One damaged row blocks recovery |
| R2-5 | Low | New recovery key lost if the vault locks while it is displayed after a password change |
| R2-6 | Info/Low | Vanished chosen row -> Enter fills row 0 |
| R2-7 | Info | Hello credential kept after re-key |
| R2-8 | Info | Sharing window may emit app events |
| R2-9 | Info | Tray-open auto-type messages misleading |
| R2-10 | Low | Failed auto-type re-targets to the focus thief |
| R2-11 | Info | Clipboard digest/key resident |
