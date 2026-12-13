# Audit E: code quality, robustness and supply chain

Repository: KeyWay at `de6e335`. Date: 2026-11-29.
Auditor scope: the cross-cutting view. Crypto, protocol, server endpoints and desktop IPC are covered in depth by other auditors and are touched here only where they cross into robustness or supply chain.

## Scope

1. Supply chain: `Cargo.toml`/`Cargo.lock`, `rust-toolchain.toml`, `apps/desktop/package.json` + `pnpm-lock.yaml`, `.github/workflows/ci.yml`, `xtask/src/main.rs` (server-bundle), `apps/server/Dockerfile`, `deploy/server/*`.
2. Robustness: every `unsafe` block, panic and indexing paths, integer casts, unbounded allocations, blocking in async code, lock ordering, errors that are swallowed silently.
3. Structure and tests: module boundaries, duplicated logic, the smoke registry compared with the real tests, missing tests, docs that contradict the code, and `kw-cli`.

## Method

- `cargo audit`, `cargo tree -i <crate> --target {x86_64-pc-windows-msvc, x86_64-unknown-linux-gnu, all} -e {normal,build,features}` to find out which crates are actually compiled where.
- Read the crates.io index cache to map rusqlite versions to libsqlite3-sys versions.
- A trial upgrade in the worktree: bump, `cargo update`, `cargo test` + `cargo clippy -D warnings` for kw-vault, kw-sync, kw-app and keyway-server, then `cargo xtask smoke` (Rust part), then `cargo audit`. The same for vitest in the front end (`pnpm add -D`, `pnpm test`, `pnpm typecheck`, `pnpm audit`). Everything was reverted afterwards and nothing was committed.
- Manual review: all `unsafe` blocks; a grep for `unwrap/expect/panic!/[..]/as` casts outside tests; the Session lock graph in `kw-app/src/lib.rs` and `team.rs`; the threading of Tauri commands; the server store and runner; the xtask, Docker and CI files; README and docs compared with the code.

---

## Findings

### E-1: libsqlite3-sys 0.30.1 is vulnerable (RUSTSEC-2026-0459) and ships in both the desktop app and the server (Medium)

- **Location:** `Cargo.toml:63` (`rusqlite = { version = "0.32", features = ["bundled"] }`); `Cargo.lock` libsqlite3-sys 0.30.1.
- **Description:** rusqlite 0.32.1 pulls libsqlite3-sys 0.30.1, which bundles SQLite **3.46.0**. The advisory is fixed in libsqlite3-sys >= 0.39.
- **Where it is compiled:**
  - The desktop app (Windows) via `keyway-desktop → kw-app → kw-vault / kw-sync → rusqlite`.
  - The server (Linux Docker image) via `keyway-server → rusqlite`.
  - The SQLite is the `bundled` build in both, so the vulnerable C code is linked into both shipped binaries.
- **Upgrade path:** taken from the crates.io index.
  - The first rusqlite that depends on libsqlite3-sys ^0.39 is **0.41.0**. 0.41.x uses libsqlite3-sys ^0.39; 0.42.0 and 0.43.0 use ^0.40.0.
  - rusqlite 0.41+ needs rust-version 1.89, and the pinned toolchain is 1.100, so that is fine.
  - libsqlite3-sys 0.40.0 bundles SQLite **3.54.1**.
- **Tested fix** (worktree, reverted afterwards):
  ```diff
  --- a/Cargo.toml
  +++ b/Cargo.toml
  -rusqlite = { version = "0.32", features = ["bundled"] }
  +rusqlite = { version = "0.43", features = ["bundled"] }
  ```
  Then `cargo update -p rusqlite`. The lockfile changes:
  - rusqlite 0.32.1 → 0.43.0
  - libsqlite3-sys 0.30.1 → 0.40.0
  - hashlink 0.9.1 → 0.12.2
  - removed: ahash 0.8.14, hashbrown 0.14.5
  - added: `rsqlite-vfs 0.2.0` and `sqlite-wasm-rs 0.6.3`, which are wasm32-only and not compiled for Windows or Linux (checked with `cargo tree -i sqlite-wasm-rs --target …`).
- **No source changes are needed.** Results with the bump in place:
  - `cargo test -p kw-vault -p kw-sync -p keyway-server -p kw-app`: all pass, including the kw-vault golden file `tests/golden/kw-vault/schema1-draft.kwvault` (written by the older SQLite), the tamper tests, the malicious-server tests and the server smoke tests.
  - `cargo clippy … --all-targets -D warnings`: clean.
  - `cargo xtask smoke`: the registry is consistent (67 features, 110 tests) and all Rust smoke tests pass. Only the front-end step failed, because pnpm was not on the PATH of that shell; that is an environment problem, not the upgrade.
  - `cargo audit` afterwards: **0 vulnerabilities**; only the "unmaintained/unsound" warnings below remain.
- **Behavior notes for the commit:**
  - Newer rusqlite versions removed the ToSql/FromSql impls for `u64`/`usize` by default and added a multiple-statement check in `execute`. The code compiled and the tests passed, so neither is used.
  - Existing user vault and server files open unchanged, because the SQLite file format is backward compatible. The golden test proves this for kw-vault.
- **Confidence:** high.

### E-2: The remaining `cargo audit` warnings are not compiled into Windows or Linux builds (Info)

Each crate was checked with `cargo tree -i <crate> --target x86_64-pc-windows-msvc` (nothing printed for any of them) and `-p keyway-server --target x86_64-unknown-linux-gnu` (not in the package graph for any of them).

| Advisory | Crate | Pulled in by | Windows desktop | Linux server | Action |
|---|---|---|---|---|---|
| RUSTSEC-2026-0543 (unmaintained) | chrono 0.4.45 | listed in the lockfile as an optional dependency of `serde_with 3.25` (via tauri-utils). The `chrono_0_4` feature is **not enabled**: `cargo tree -i chrono --target all -e all` prints nothing | no | no | none. It is a lockfile-only false positive; add an `ignore` with a reason in `.cargo/audit.toml` |
| RUSTSEC-2024-0370 (unmaintained) | proc-macro-error 1.0.4 | `glib-macros 0.18 → glib → gtk → tray-icon/tauri` (Linux GTK stack) | no (`cfg(linux)` only) | no | none until Tauri moves to gtk-rs 0.20+ |
| RUSTSEC-2024-0429 (unsound) | glib 0.18.5 | `gtk 0.18 → tray-icon / tauri / tauri-plugin-dialog` (Linux) | no | no | same as above; it only matters if a Linux desktop build is ever made |
| RUSTSEC-2026-0370/0371/0372 (unmaintained) | zvariant, zbus_names, zvariant_derive 5.x | `zbus 5.19 → tauri-plugin-single-instance` (Linux D-Bus) | no | no | none |

**Recommendation:** add `.cargo/audit.toml` with `[advisories] ignore = [...]` and a comment saying "Linux-only Tauri GTK/D-Bus deps, not built for windows-msvc". Then run `cargo audit` as a CI gate (see E-11), so new advisories fail the build instead of being lost in the noise. Confidence: high.

### E-3: Team identity and replica key are silently regenerated and overwritten when they cannot be loaded (Medium)

- **Location:** `crates/kw-app/src/team.rs:235-256` (`Team::load`), `team.rs:273-290` (`ensure_identity`), `crates/kw-app/src/lib.rs:342-356` (`with_team`).
- **Description:**
  - `load` turns every failure into `None`: `personal.app_data(name).ok().flatten()`, `Identity::from_secret_bytes(..).ok()`, `SecretKey::from_slice(..).ok()`. Replica files that fail to open are skipped the same way (`if let Ok(vault) = SharedVault::open(..)`).
  - The next `with_team` call runs `ensure_identity`. Every shared-vault write goes through `with_team`: save shared entry or folder, create, join, invite, copy or move a folder, delete a shared item.
  - `ensure_identity` sees `identity == None`, **generates a new identity, device key and replica key, and writes them over the stored ones with `put_app_data` (INSERT OR REPLACE)**.
- **Impact:**
  - A transient read error (SQLITE_BUSY after rusqlite's 5 s busy timeout, an AV or backup tool holding the file, a profile on a synced/roaming folder) permanently replaces the user's team identity on this device.
  - So does a single damaged or tampered `app_data` row.
  - After that, the device can no longer authenticate as the member. The existing replicas (encrypted with the old replica key) stay on disk but can never be opened, and are skipped silently on every unlock.
  - The user sees their shared vaults "disappear" with no error. Recovery needs another device or a re-invite.
- **Evidence:** `team.rs:238-240` (`.ok()` chain) and `team.rs:274-287` (generate and `put_app_data` with no check that a stored value exists).
- **Recommended fix:**
  - In `load`, tell `Ok(None)` (never created) apart from `Err(_)` (read or decrypt failure), and keep a `load_error: Option<AppError>`.
  - `ensure_identity` must only generate when the stored value is absent (`Ok(None)`). On a load error it must return an error such as `AppError::SharedUnavailable`.
  - Report replicas that fail to open (keep them as error slots, like `Slot.error`) instead of dropping them.
  - Add a regression test: corrupt the `app_data` row for IDENTITY, unlock, call `save_shared_entry`, and assert that the stored identity bytes did not change.
- **Confidence:** medium-high. The code path is certain; how likely the trigger is depends on the environment.

### E-4: Synchronous Tauri commands block the UI thread on Session mutexes that are held during network I/O (Medium)

- **Location:**
  - `apps/desktop/src-tauri/src/commands.rs:241-306, 347` and `team.rs:18, 49, 131`: commands declared with plain `#[tauri::command]`, which in Tauri 2 run on the main (event-loop) thread. They include `status, unlock, create_vault, recover, change_password, items, search, copy_field, copy_secret, save_entry, save_folder, delete_item, window_context, shared_vaults, shared_detail, shared_reset_plan`.
  - `crates/kw-app/src/lib.rs:342-356` (`with_team` holds the **vault** mutex and the team mutex across `f`, which does HTTPS requests) and `lib.rs:705-711` (`sync_shared` holds the **team** mutex across `sync_all`, which does network I/O for every shared vault).
- **Description:**
  - ureq timeouts are 5 s to connect and 30 s overall per request (`kw-sync/src/client.rs:101-104`).
  - While an async team command (for example `invite_member`) or the 60 s background sync (`main.rs:463-475`) is talking to a slow or unreachable server, any sync command that needs the same mutex blocks the Windows UI thread. `items`/`search` need the team mutex; `status`/`items`/`copy_*` need the vault mutex.
  - `delete_item` on a shared item even does the network push itself on the UI thread (`lib.rs:625-634 → with_team → t.delete`).
  - `unlock`, `create_vault`, `recover` and `change_password` also run Argon2 on the UI thread.
- **Impact:**
  - The panel, tray, hotkey and window events can freeze for tens of seconds, or minutes with several vaults on a slow or hostile server.
  - The auto-lock watchdog (`main.rs:441-460`) calls `session.status()` → `vault.lock()` and then `set_vault` → vault + team locks, so it also waits. A Windows lock-screen or sleep event during a long sync or team operation is acted on only after the network call returns. The vault key stays in memory past the lock event.
- **Recommended fix:**
  - Make every command that touches `Session` `#[tauri::command(async)]`.
  - Restructure `with_team` and `sync_all`: snapshot what is needed under the lock, release it, do the network I/O, then re-lock to apply the results. Or use a dedicated sync worker that owns the network.
  - Have the watchdog use `try_lock` together with a "lock requested" flag that the next lock holder honors.
  - Add a test that holds the team lock in another thread while `status()` and `tick()` run with a timeout.
- **Confidence:** high for the blocking; medium for how bad it gets in practice.

### E-5: A poisoned mutex leaves the vault unlocked in memory while the UI reports "locked" (Low)

- **Location:** `crates/kw-app/src/lib.rs:118-121` (`status` uses `.unwrap_or(false)` on a poisoned lock), `lib.rs:259-261, 842-860` (`lock` → `set_vault` returns `Err(Internal)` on poison and never drops the vault), `crates/kw-app/src/watchdog.rs:51-63`.
- **Description:**
  - If any closure panics while it holds `vault` or `team` (inside `with_vault`/`with_team`, from a dependency panic or a future bug), the mutex is poisoned.
  - After that, `status().unlocked` is `false`, so the watchdog returns early and the UI shows the locked screen.
  - But `lock()` fails, so the `Vault` (key material) stays in memory until the process exits.
  - The release profile has no `panic = "abort"` (`Cargo.toml:93-96`).
- **Impact:** a fail-open state that contradicts the auto-lock guarantee in the threat model. Exploiting it needs a panic first; clippy denies unwrap/expect/panic in product code, so the likelihood is low.
- **Recommended fix:** in `set_vault(None)`, recover poisoned guards with `lock().unwrap_or_else(PoisonError::into_inner)` and always drop the vault and clear the team. Or set `panic = "abort"` in `[profile.release]` for the desktop app, so a panic ends the process and wipes the key. Add a test that poisons the mutex and asserts that `lock()` drops the vault.
- **Confidence:** high (code path); low (likelihood).

### E-6: Auto-type re-checks the focused window only between keys, not between characters (Low-Medium)

- **Location:** `crates/kw-platform/src/autotype.rs:94-110` (check before each `Key`) and `autotype.rs:291-297` (`Key::Text` sends one `SendInput` per UTF-16 unit with a 4 ms sleep and no foreground check).
- **Description:**
  - The module promises "if the user clicks away, stop typing at once" (`autotype.rs:96`, ADR 0013).
  - A password is one `Key::Text`, typed in about `n × (4 ms + SendInput)`.
  - If focus changes during that time (the user alt-tabs, or a pop-up or toast steals focus, or a malicious same-desktop process calls `SetForegroundWindow` at the right moment), the rest of the password is typed into the new window.
- **Recommended fix:** check `foreground() == Some(target)` before every character (it is cheap), or send the whole text in one `SendInput` batch. A batch is atomic with respect to other input, but not to focus changes, so per-character checks are better. Add a desktop test (ignored by default).
- **Confidence:** high.

### E-7: Server: one Store mutex, poisoned on any panic, and an unchecked `history_days * 86_400` (Low)

- **Location:** `apps/server/src/api.rs:50-60` (`store.lock().map_err(|_| INTERNAL)`), `apps/server/src/store.rs:843` (`now - self.config.history_days * 86_400`), `apps/server/src/main.rs:33-35`.
- **Description:**
  - Every request is serialized through one `Arc<Mutex<Store>>` inside `spawn_blocking`. That is correct for SQLite, and it avoids blocking the async runtime.
  - But a panic in any store call poisons the mutex, and every later request returns 500 until the server restarts. The Docker health check (`/v1/health` → store) then fails, and `restart: unless-stopped` does **not** restart unhealthy containers.
  - Separately, `KW_HISTORY_DAYS` is parsed as any `i64`:
    - A very large value overflows `history_days * 86_400`. That panics in debug builds and so poisons the mutex; in release it wraps and deletes the whole change history.
    - A negative value deletes all history on every write.
  - `abandoned_days` already uses `saturating_mul` (`store.rs:979`), so this is inconsistent.
- **Recommended fix:** recover from poison (`into_inner`, or rebuild the Store), or exit the process on panic so Docker restarts it (`panic = "abort"`). Clamp the `KW_*_DAYS` values to `0..=36500` when parsing them, and use `saturating_mul`/`saturating_sub`.
- **Confidence:** high.

### E-8: Debug impls on types that carry secrets contradict CONTRIBUTING rule 8 (Low)

- **Location:** `crates/kw-app/src/dto.rs:81` (`EntryInput` derives `Debug` and holds `secrets: Option<BTreeMap<String,String>>`), `crates/kw-app/src/transfer.rs:37` (`TransferItem` derives `Debug` and holds `secrets: BTreeMap<String, Zeroizing<String>>`; the Debug of `Zeroizing` prints its contents), `crates/kw-platform/src/autotype.rs:17` (`Key::Text(Zeroizing<String>)` derives `Debug`).
- **Description:** CONTRIBUTING.md rule 8 says secret types do not implement Debug. `kw_vault::Secrets` follows it with a hand-written redacting Debug (`model.rs:223`). These three types do not. `EntryInput.secrets` is also a plain `String` map, so it is never zeroized.
- **Impact:** no current print or log of these types was found. The risk is a future `{:?}` (`log_hello` already Debug-formats results) or a Tauri debug trace.
- **Recommended fix:** write redacting `Debug` impls, use `Zeroizing<String>` in `EntryInput`, and add a unit test that `format!("{:?}")` does not contain the secret.
- **Confidence:** high.

### E-9: Front-end dev dependencies have 2 critical and 3 moderate advisories (Low; dev and test only)

- **Location:** `apps/desktop/package.json:28` (`"vitest": "^3.0.0"`, locked at 3.2.7).
- **Description:** `pnpm audit` reports:
  - tinypool <= 2.1.1 (GHSA-5gmw-xhrv-c9v3, GHSA-85c8-ppgw-ccpr; critical, prototype pollution leading to RCE)
  - @vitest/mocker < 4.1.12 (GHSA-82fw-gwwq-j7x9, GHSA-qxg6-89mg-rqv8; moderate)
  
  All come in through `vitest`. None of it ships in the app; only developer and CI machines run vitest.
- **Tested fix** (reverted afterwards): `pnpm add -D vitest@^4.1.12`, which changes package.json to `"vitest": "^4.1.12"` and moves the lock to vitest 4.1.12 without tinypool 1.x. Then `pnpm test` gave 16/16 passing, `pnpm typecheck` was clean, and `pnpm audit` reported "No known vulnerabilities found". No test code changes were needed.
- **Confidence:** high.

### E-10: CI and build supply-chain hardening (Low)

- **Location:** `.github/workflows/ci.yml:28,34,36,40,42,53`; `apps/server/Dockerfile:5,11`; `.dockerignore`.
- **Details:**
  - Actions are pinned to moving tags (`actions/checkout@v4`, `actions/setup-node@v4`, and the third-party `Swatinem/rust-cache@v2` and `pnpm/action-setup@v4`), not to commit SHAs. `permissions: contents: read` and the absence of secrets keep the blast radius small. Still, a compromised third-party action runs `cargo xtask ci`, and therefore build scripts, on the tag build of a release commit.
  - `node-version: lts/*` floats.
  - The crypto cross-check runs `pip install argon2-cffi cryptography pynacl` with no pinned versions or hashes.
  - The Docker base images `rust:1-slim-trixie` and `debian:trixie-slim` are not pinned to a digest.
  - In repo mode (`KW_SOURCE=../..`), `COPY . .` sends the whole repo root, including `deploy/server/.env` (`KW_CREATION_TOKEN`) and `deploy/server/volumes/data` (the live server database and backups), into the build context and the build-stage layer. `.dockerignore` excludes only `target`, `node_modules`, `apps/desktop/dist` and `.git`. The bundle mode (`./source` from `git archive`) is not affected.
  - The server bundle (`xtask server-bundle`) has no checksum or signature file.
- **Recommended fix:**
  - Pin actions by SHA (Dependabot can keep them updated).
  - Pin the Node major version.
  - Use `pip install --require-hashes -r tools/crosscheck/requirements.txt`.
  - Pin base images by `@sha256:`.
  - Add `deploy/**/.env`, `deploy/**/volumes` and `**/*.kwvault` to `.dockerignore`.
  - Have `server-bundle` write a `SHA256SUMS` file.
- **Confidence:** high.

### E-11: No dependency-audit gate (Low)

- **Location:** `xtask/src/main.rs:48-78` (`ci`), `.github/workflows/ci.yml`.
- **Description:** Neither `cargo xtask ci` nor the workflow runs `cargo audit`/`cargo deny` or `pnpm audit`. E-1 and E-9 were found only by a manual run. ADR 0011 says security-relevant crates are "upgraded deliberately", but nothing tells the team when an upgrade is needed.
- **Recommended fix:**
  - Add a `cargo xtask audit` step: `cargo audit` with `.cargo/audit.toml` ignores for E-2, and `pnpm audit --prod --audit-level=high`.
  - Run it in CI and in a weekly scheduled workflow, so advisories show up without a PR.
  - Consider `cargo deny` with `[bans]` against duplicate crypto crates and `[sources]` that allow only crates.io.
- **Confidence:** high.

### E-12: Personal folder-tree delete and move-to-shared are not atomic (Low)

- **Location:** `crates/kw-app/src/lib.rs:1033-1054` (`delete_personal_tree` deletes children one by one), `lib.rs:651-660` (`move_folder_to_shared`: network copy first, then the personal delete).
- **Description:** A failure halfway (I/O, SQLITE_BUSY) leaves a partly deleted tree. For a move it can leave entries in both places. The order (copy first, delete last) avoids data loss, but there is no transaction around the personal deletes.
- **Recommended fix:** add a kw-vault `delete_many` (or a transaction API) and use it for both; add a test with an injected failure.
- **Confidence:** medium.

### E-13: `WindowsClipboard::read_for_test` is public production code with unbounded raw reads (Low)

- **Location:** `crates/kw-platform/src/clipboard.rs:352-393`.
- **Description:**
  - The function is `pub` and compiled into release builds, not `#[cfg(test)]`.
  - For CF_UNICODETEXT it walks `p.add(i)` until it finds a UTF-16 NUL, with no `GlobalSize` bound.
  - For the history marker format it reads exactly 4 bytes, whatever the block size. Any process can put data under the registered name `CanIncludeInClipboardHistory` with fewer than 4 bytes, or non-terminated text, and get an out-of-bounds read.
  - Today only the ignored desktop test calls it. Every other `unsafe` block has an accurate SAFETY comment.
- **Recommended fix:** gate it behind `#[cfg(any(test, feature = "desktop-tests"))]` and bound the reads with `GlobalSize(h)`.
- **Confidence:** high.

### E-14: Import reads the whole file before the size check (Low)

- **Location:** `apps/desktop/src-tauri/src/transfer.rs:242-243`.
- **Description:** It runs `std::fs::read(&path)` and only then checks `MAX_IMPORT_BYTES` (64 MiB). Choosing a huge file (by mistake or by social engineering) loads it fully into memory first.
- **Recommended fix:** check `std::fs::metadata(&path)?.len()` first, or read through `.take(MAX+1)`.
- **Confidence:** high.

### E-15: kw-app `lib.rs` is a 1075-line god object, with duplicated logic (Info, maintainability)

- **Location:** `crates/kw-app/src/lib.rs`.
- **Description:**
  - `Session` has about 65 public methods. They cover the personal vault, Hello, recovery and reset, clipboard, auto-type planning, export and import orchestration, and all shared-vault operations.
  - The lock discipline ("vault then team") is documented only on `with_team`, while about 15 call sites take `self.team()` or `self.team.lock()` directly.
  - The same "try the personal vault, then find the shared owner" fallback is repeated in `meta_anywhere`, `secrets_anywhere`, `delete` and `delete_folder_tree` (`lib.rs:394-418, 625-649`).
  - The secret-merge loop is duplicated between `save_entry` (`lib.rs:583-604`) and `save_shared_entry` (`lib.rs:800-825`).
- **Recommended fix:**
  - Split it into `session/personal.rs`, `session/shared.rs`, `session/transfer.rs` and `session/hello.rs`.
  - Put the lock order in one private `Locks` helper (`fn vault_then_team()`) and make the raw mutex fields reachable only through it.
  - Factor out `merge_secrets(existing, provided, removed)` and `resolve_owner(id)`.
- **Checked:** no lock-order inversion exists today. Every path that takes both locks takes vault first (`with_team`, `set_vault`, `window_context`). Temporary team guards, as in `lib.rs:190`, are dropped before `with_team` re-locks. There is no re-entrant locking inside closures.

### E-16: Docs contradict the code (Info)

- **README.md "Repository layout"** omits `crates/kw-protocol`, `crates/kw-sync`, `apps/server` and `deploy/`. It describes kw-platform as "secure clipboard, lock-screen detection" when it also holds auto-type, Windows Hello and window info.
- **README "Status: Phase 1 in progress"** vs. version 0.8.1 with Phase 2 and 3 features shipped. `docs/roadmap.md:40` still lists "Freeze vault schema 1 … at the first Phase 1 release" as not done, yet test builds ship and create vault files. If schema 1 changes, those users have no migration path.
- **CONTRIBUTING rule 8 / ADR 0011** ("secret types do not implement Debug") is broken; see E-8.
- **ADR 0011:21** says `#![forbid(unsafe_code)]` in every crate. Enforcement is actually through `[workspace.lints] unsafe_code = "forbid"`, with kw-platform lowered to `deny` plus `undocumented_unsafe_blocks = "deny"`. That matches the intent; only the wording is outdated.
- **autotype.rs:96** promises to "stop typing at once"; see E-6.

### E-17: Important behaviors without tests (Info; concrete list)

1. Team load-failure handling and the protection against identity overwrite (E-3). There is no test for a corrupt or unreadable `app_data` row, or for a replica that fails to open.
2. Session concurrency: no test drives `items`/`status`/`tick` from one thread while `with_team` or `sync_shared` holds a lock in another (E-4). No test covers lock behavior after a poisoned mutex (E-5).
3. `kw_platform::autotype::type_into`: no test at all, not even an ignored desktop test. That includes the "own process is never a target" rule and stopping when focus is lost (E-6). Only `plan_auto_type` is covered (`smoke_app_auto_type_plan`).
4. Watchdog under contention: `smoke_app_watchdog_locks_on_screen_lock_and_sleep` covers only the uncontended case.
5. Server robustness: no test for a panic or poisoned store, for `KW_*_DAYS` edge values, or for WebSocket feed back-pressure (many sockets × events each cause a `spawn_blocking` store query in `api.rs:500-531`).
6. Partial failure in `delete_personal_tree` and `move_folder_to_shared` (E-12).
7. The desktop Rust command layer: only `smoke_desktop_ipc_allowlist_consistent` and `smoke_desktop_panel_window_hardened`. The front end has 16 tests (i18n, tree), and none for the App.tsx flows (unlock, lock-on-event, clearing the error display).
8. `xtask server-bundle`: no test that the archive contains the rewritten compose file and no `.env`.
9. A redaction test for the Debug output of secret-bearing types (E-8).

---

## Checked, no issue

- **Git dependencies, path overrides, `[patch]`:** none. All 623 lockfile packages come from crates.io.
- **Build scripts:** only `apps/desktop/src-tauri/build.rs`, which is the tauri-build command manifest. It is kept in sync with commands by `smoke_desktop_ipc_allowlist_consistent`.
- **Duplicate crypto crates in the shipped binaries:**
  - sha2/digest 0.11, block-buffer 0.12 and crypto-common 0.2 come only from `tauri-codegen`, which is build-time.
  - getrandom 0.3 and 0.4 and rand_core 0.9 come from tauri, tungstenite and uuid (non-secret uses).
  - All application crypto uses one RustCrypto generation: argon2 0.5, chacha20poly1305 0.10, sha2 0.10, hkdf 0.12, ed25519-dalek 2, hpke 0.12. hpke also brings aes-gcm 0.10, which is unused.
  - TLS is rustls 0.23 with ring 0.17 (no OpenSSL, no aws-lc-sys).
- **Crypto versions** are pinned to minor versions as ADR 0004/0011 require. `Cargo.lock` is committed, and the Dockerfile uses `--locked`.
- **`rust-toolchain.toml`:** exact 1.100.0, minimal profile. The Dockerfile honors it.
- **pnpm:**
  - `--frozen-lockfile` is used in CI.
  - The lockfile has integrity hashes, and there are no git or tarball dependencies.
  - `onlyBuiltDependencies: ["esbuild"]` blocks other install scripts.
  - Runtime dependencies are minimal: react, react-dom, @tauri-apps/api, @fluent/bundle.
- **CI:** `permissions: contents: read`, no secrets, no `pull_request_target`, `concurrency` cancels stale runs.
- **`xtask server-bundle`:**
  - It runs `git archive HEAD`, so uncommitted files and secrets never enter the bundle.
  - It fails if the compose marker is missing.
  - Arguments are passed as an argv list (no shell).
- **`unsafe` blocks (kw-platform only, all with SAFETY comments).**
  - clipboard.rs:
    - Alloc/lock/copy/free ownership on `SetClipboardData` failure is correct.
    - The `u16→u8` slice reinterpretation is sound.
    - The `Open` RAII guard closes the clipboard.
  - autotype.rs:
    - Window-title buffer bounds clamped.
    - `QueryFullProcessImageNameW` size in/out handled.
    - The handle is closed once.
    - `SendInput` count and size are checked.
  - hello.rs:
    - Uses `FindWindowW`/`SetForegroundWindow` on a constant class.
    - Note: `AllowSetForegroundWindow(ASFW_ANY)` briefly lets any process take the foreground during a Hello prompt. Using the Hello host's PID would be tighter; Info.
  - session.rs: `OpenInputDesktop`/`CloseDesktop` are paired.
  - The only unsound spot is E-13.
- **Panics, indexing and casts in product code** (outside tests):
  - Every `[..]` slice is preceded by a length or boundary check (`code.rs:123-134`, `window.rs:34-46`, `hotkey.rs:70`, `store.rs:56-63`, `vault.rs:177`).
  - All `as` casts are masked indices (`& 0x1F`), enum discriminants, or a bounded `f64→u32` for monitor scaling.
  - The `expect`s are on compiled-in assets only (default branding and locales).
  - The workspace lints deny `unwrap`/`expect`/`panic` through clippy `-D warnings`.
- **Unbounded allocations:**
  - Import has a 64 MiB and 100k-item cap, and checks KDF parameters before running Argon2.
  - The CSV parser is linear.
  - ureq 3 `read_json` has a default 10 MiB body limit.
  - The server has `DefaultBodyLimit` 8 MiB, plus caps on records, batches, log entries, challenges, sessions and transfers.
  - `descendants` uses a `seen` set; kw-vault `check_parent` blocks cycles and has a depth limit.
- **Blocking in async server code:** every store access goes through `spawn_blocking`. `health_check` uses blocking std I/O, but only in the `--health` CLI path before the runtime does any work.
- **Lock ordering:** no inversion (see E-15).
- **kw-cli:**
  - It only offers `about`/`version`/`--lang` and touches no vault.
  - `KW_BRANDING_DIR` is validated: asset path traversal and absolute paths are rejected and tested.
  - It is a negligible attack surface today.
- **Smoke registry:** `cargo xtask smoke` reports "67 features, 110 tests, 12 crates — consistent". The checker enforces both directions (every registered test exists, and every `smoke_*` test is registered).
