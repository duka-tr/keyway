# Audit D: desktop app (Tauri shell, React UI, kw-platform, kw-app session)

## Scope

- `apps/desktop/src-tauri`: `main.rs`, `commands.rs`, `team.rs`, `transfer.rs`, `build.rs`, `capabilities/panel.json`, `tauri.conf.json` (including the CSP)
- `apps/desktop/src`: `App.tsx`, `api.ts`, `i18n.ts`, `model.ts`, `components/*`
- `crates/kw-platform`: auto-type, clipboard, Hello, workstation lock, data directory
- `crates/kw-app`: `lib.rs` session logic, `watchdog.rs`, `dto.rs`, `settings.rs`, `hotkey.rs`, `placement.rs`, and the relevant parts of `team.rs`
- ADR 0013, 0014, 0015 and 0016; `docs/security/threat-model.md`

Commit audited: `de6e335`.

## Method

- Read all of the code above. I traced every IPC command from the capability to `Session`, and every UI flow to the IPC calls it makes.
- Ran `cargo test -p kw-platform -p kw-app`: all passed (`#[ignore]` desktop tests excluded). Ran `pnpm test` (16/16 passed) and `pnpm typecheck` (clean).
- Wrote a PoC test for D-1: `crates/kw-app/tests/poc_audit_d.rs` (not committed). Both of its tests pass, which confirms the finding.
- Ran an i18n key check: every literal `t("…")` id exists in both `en` and `tr`, and the two locales have identical key sets.
- I did not launch the app.

---

## Findings

### D-1: Idle auto-lock never fires while the panel is unlocked (background sync resets the idle timer)

- **Severity:** High
- **Confidence:** High (PoC)
- **Files:**
  - `apps/desktop/src-tauri/src/main.rs:462-475` (sync thread)
  - `apps/desktop/src/App.tsx:91-92`
  - `apps/desktop/src/components/MainView.tsx:239-248` and `221-229`
  - `crates/kw-app/src/lib.rs:862-871` (`with_vault` calls `touch()`) and `310-320`, `358-377`

**Description.** While the vault is unlocked, the `kw-sync` thread emits `kw://shared` every 60 s. It does this unconditionally, even with no shared vaults, because `sync_shared()` just returns an empty `Vec`. `App.tsx` turns the event into the DOM event `kw-shared`. `MainView` listens for it and calls `reload()`, which runs `api.items()`, `api.sharedVaults()` and `refreshContext()` (`window_context`). `Session::items()` and `Session::window_context()` both go through `with_vault()`, and `with_vault()` ends with `self.touch()`. So a timer that involves no user activity resets `last_activity` every 60 s.

`MainView` stays mounted whenever the view is `main`, including while the panel is hidden (hidden webviews keep running), and all sub-editors render inside it. With the default 5-minute timeout, and any timeout of 2 minutes or more, `idle_expired()` can never become true. With a 1-minute timeout it is a race.

The idle half of threat model T5 ("lock on idle") is therefore not met. Only screen lock and resume-from-sleep still lock the vault.

**Scenario.** The user unlocks, uses the panel and walks away without locking Windows (or with a long screen-lock delay). The vault stays unlocked indefinitely. Anyone at the machine can press the hotkey and copy or auto-type every secret. Same-user malware also has an unlimited window for IPC abuse (see D-2).

**Evidence.**
- `poc_background_reload_prevents_idle_lock`: idle timeout of 0.4 s; `items()` and `window_context()` are called every 0.3 s to simulate the sync tick. The `Watchdog` never locks over 3 s.
- Control test `poc_idle_locks_without_background_calls`: without those calls the vault locks.

**Fix.**
- Count only user-initiated actions as activity. Either:
  - remove `touch()` from the read paths (`items`, `search`, `window_context`, `shared_vaults`) and add an explicit `touch` for user actions (copy, auto-type, save, unlock, panel shown by hotkey or tray), or
  - give `with_vault` a variant that does not touch, used for refreshes.
- Also emit `kw://shared` only when a sync actually changed something.
- Add a regression test along the lines of the PoC.

---

### D-2: WebView2 and KW_* environment overrides are honored in release builds, so any same-user process can drive the IPC (T8 bypass)

- **Severity:** Medium
- **Confidence:** Medium-High
- **Files:**
  - `apps/desktop/src-tauri/src/main.rs:226-248` (nothing sanitises the environment before the webview is created)
  - `crates/kw-platform/src/lib.rs:23-26` (`KW_DATA_DIR`)
  - `crates/kw-branding/src/lib.rs:135-142` (`KW_BRANDING_DIR`, unsigned packs accepted)
  - `tools/ui-review/cdp.py:9-12` (shows the mechanism working for this app)

**Description.** `KW_DEV_UI_REVIEW` and `KW_DEV_FAKE_WINDOW` are correctly compiled out (`cfg!(debug_assertions)` is false in `[profile.release]`). However, the actual remote-control channel used by the UI-review tooling is `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=N`, and WebView2 honors that variable in release builds. Tauri's release setting (`AreDevToolsEnabled = false`) hides only the DevTools UI, not the CDP port. Microsoft documents this route for automating production WebView2 apps. `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER` and `WEBVIEW2_USER_DATA_FOLDER` are also honored.

A same-user process (threat model adversary 2; T8 claims "Same-user malware drives the UI or IPC" is mitigated) can set the variable in `HKCU\Environment`. At the next KeyWay start, a CDP port opens on 127.0.0.1. Through it, the process can call `window.__TAURI_INTERNALS__.invoke('copy_secret', …)` for every entry and read the clipboard, because the exclusion flags do not stop a direct `GetClipboardData`. Alternatively it can call `export_package` with its own share password. No dialog or master password is needed for `copy_secret`.

On multi-user hosts (RDS), other users can also reach the loopback port.

`KW_DATA_DIR` (vault and settings redirection) and `KW_BRANDING_DIR` (unsigned branding: product name, website; T10 is still open) are likewise unrestricted in release builds.

**Caveat.** Same-user code can also inject into the process. This finding removes the trivial, supported path and keeps T8 honest.

**Fix.**
- In release builds, at the top of `main()` and before the Tauri builder runs, `std::env::remove_var` every `WEBVIEW2_*` variable: `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`, `WEBVIEW2_USER_DATA_FOLDER`, `WEBVIEW2_RELEASE_CHANNEL_PREFERENCE`, `WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER`.
- Set Tauri's `additionalBrowserArgs` explicitly.
- Ignore `KW_DATA_DIR` and `KW_BRANDING_DIR` unless the build is debug or the pack is signed (ADR 0007).
- Update T8 in the threat model to state the residual risk.

---

### D-3: Encrypted package export needs no master password, defeating the CSV re-authentication rationale

- **Severity:** Medium
- **Confidence:** High
- **Files:**
  - `crates/kw-app/src/lib.rs:444-464` vs `466-479`
  - `apps/desktop/src-tauri/src/transfer.rs:109-170`
  - `apps/desktop/src/components/TransferViews.tsx:27-30`

**Description.** `export_csv` re-checks the master password "so an unattended unlocked panel cannot dump the vault". `export_package(None, share_password)` exports the whole personal vault, secrets included. It only requires a share password of 10 or more characters, and the person at the keyboard chooses that password. The resulting `.kwx` file decrypts with that attacker-chosen password, so it is a full dump.

`export_shared_package` behaves the same way for a whole shared vault (admins).

**Scenario.** A colleague walks up to an unlocked, unattended PC. The idle lock is not working (D-1). They open Settings › Export all, type any 10-character password and save the package to a USB stick or a network share. They now hold every password.

**Fix.** Require the master password, or a Windows Hello re-prompt, for every export that contains secrets, as T8 already promises ("Hello re-prompt for sensitive actions"). Re-check it in the core inside `export_package` and `export_shared_package`.

---

### D-4: The background refresh resets the selected row every 60 s, so Enter can auto-type a different entry than the one chosen

- **Severity:** Low
- **Confidence:** High
- **Files:**
  - `apps/desktop/src/components/MainView.tsx:199-204` (`refreshContext` calls `setSelected(0)` and `setTreeOpen`)
  - `MainView.tsx:221-229` and `239-248` (reload on every `kw-shared`)
  - `MainView.tsx:279-292` (search effect depends on `items` and calls `setSelected(0)`)

**Description.** Every sync tick (D-1) runs `reload()`, and `reload()` replaces `items`. That triggers:
- `refreshContext()`: `setSelected(0)`, and "All entries" is re-folded when there are window matches;
- re-running the active search: `setSelected(0)`.

If the user has arrowed down to entry #3 and the tick lands just before they press Enter, `fill(entries[0])` types the credentials of entry #1 into the target window. The password for system A goes to system B and is submitted, because the sequence ends with Enter. Expanded details and the tree state also jump.

**Fix.**
- On a background reload, keep the selection by entry id, not by index.
- Do not call `refreshContext()` from the `kw-shared` handler; the window context only changes when the panel is shown.

---

### D-5: The auto-type target can be stale or not the window the user is looking at

- **Severity:** Low
- **Confidence:** Medium
- **Files:**
  - `apps/desktop/src-tauri/src/main.rs:177-186`
  - `apps/desktop/src-tauri/src/commands.rs:327-333`
  - `crates/kw-platform/src/autotype.rs:310-333`

**Description.**
- `show_panel` updates `target` and `target_info` only when `foreground_window()` returns `Some`. When the panel is opened while one of KeyWay's own windows is in front (the sharing window), or when the foreground is null (desktop transitions), the target from an earlier opening is kept. That could be hours old: a Teams chat, a terminal.
- `type_into` then calls `SetForegroundWindow` on that window and types into it. ADR 0013's verification only proves that the window we activated is in front, not that it is the window the user meant.
- Opening from the tray makes the taskbar (`Shell_TrayWnd`, `explorer.exe`) the target, although `window_context` is documented as `None` for tray openings.
- `target_info` is read once at opening time. A browser tab switch between opening and Enter (same HWND, different site) is not detected; no title re-check is done before typing.

**Fix.**
- Clear `target` and `target_info` on every `show_panel` and set them only from the current foreground window. Show no auto-type target, or ask, when there is none.
- Refuse to type unless the target was the foreground window when the panel opened, and the opening was recent (for example, under N minutes).
- Optionally re-read the title before typing and abort if it no longer matches the entry's rule.
- Treat `Shell_TrayWnd` and the desktop as "no target".

---

### D-6: Auto-type text is sent one character at a time without re-checking the foreground window

- **Severity:** Low
- **Confidence:** High
- **Files:** `crates/kw-platform/src/autotype.rs:196-213` and `392-400`

**Description.** The foreground check runs before each `Key` step, but a `Key::Text` (the whole password) is sent as one `SendInput` call per UTF-16 unit, with a 4 ms sleep between units and no foreground check. A typical 20-character password takes more than 80 ms plus scheduling time. If focus changes in the middle (a toast or chat pop-up taking focus, an app's own dialog, the user clicking), the rest of the password goes to the new window.

**Fix.** Re-check `foreground() == Some(target)` before every unit. Better, send the whole text in a single `SendInput` call: injected input in one call is not interleaved with other input, and you can still check before and after the call.

---

### D-7: Sleep and hibernation lock only after resume; keys stay in memory while asleep and can reach hiberfil.sys

- **Severity:** Low
- **Confidence:** High
- **Files:**
  - `crates/kw-app/src/watchdog.rs:406-418`
  - `apps/desktop/src-tauri/src/main.rs:440-460`

**Description.** Sleep is detected after the fact, as a wall-clock gap of 30 s or more between two polls. The vault key, item caches and shared-vault keys stay in RAM through S3 sleep and are written to `hiberfil.sys` on hibernation, which is unencrypted unless BitLocker is on.

On Modern Standby (S0ix) the poller can keep running without a gap. If the user turned off "require sign-in on wake", the vault never locks.

A forward clock jump (NTP or a manual change) of 30 s or more causes a spurious lock (harmless).

**Fix.** Lock on suspend: handle `WM_POWERBROADCAST`/`PBT_APMSUSPEND` (or `RegisterSuspendResumeNotification`) and Modern Standby (`GUID_CONSOLE_DISPLAY_STATE` / `GUID_MONITOR_POWER_ON` off). Keep the gap detector as a fallback.

---

### D-8: Clipboard clearing is skipped when the sequence number changed, even if the secret is still there; locking clears unrelated clipboard content

- **Severity:** Low
- **Confidence:** Medium
- **Files:**
  - `crates/kw-platform/src/clipboard.rs:64-85` and `310-332`
  - `crates/kw-app/src/lib.rs:854-857`

**Description.**
- The delayed clear compares `GetClipboardSequenceNumber()` with the value read after `CloseClipboard`. Any writer that re-publishes or augments the clipboard counts as "superseded", and the secret is then never cleared. Examples: clipboard managers that ignore the exclusion format and re-own the data, Office's clipboard, RDP/VM clipboard sync (`rdpclip`), or anything that adds a format.
- In the other direction, `set_vault(None)` (lock and quit) calls `backend().clear()` unconditionally, wiping whatever the user copied after the secret (functional).

**Fix.**
- Keep a hash (for example, keyed BLAKE2) of the copied text. On timeout and on lock, clear only if `CF_UNICODETEXT` still hashes to it, whatever the sequence number says.
- Keep the sequence check only as a fast path.

---

### D-9: The sharing window has the panel's full capability

- **Severity:** Low (defence in depth)
- **Confidence:** High
- **Files:**
  - `apps/desktop/src-tauri/capabilities/panel.json:5-8`
  - `apps/desktop/src-tauri/src/commands.rs:319-341` and `357-360`

**Description.** The single capability lists `["panel", "sharing"]`, so the sharing window can call all 55 commands: `auto_type`, `copy_secret`, `export_csv`, `export_package`, `reset_vault`, `set_hotkey`, `change_password` and so on. Yet the sharing window renders the least-trusted data in the app: member names, report authors and item names written by other users, and vault names.

Rendering is React-escaped today and the CSP blocks inline scripts, so there is no exploit now. Any future XSS there would, however, have full vault power.

`auto_type` and `hide_panel` also act on the *calling* window. Called from the sharing window, they would hide the sharing window, not the panel, and on failure show the panel.

**Fix.**
- Split the capability: give `sharing` only the `shared_*`, member, invite and report commands, plus `rename`, `leave`, `export_shared_package`, `start_device_transfer`, `copy_code`, `status`, `app_info`, `sync_shared` and `core:event:default`.
- Make `auto_type` and `hide_panel` refuse labels other than `panel`.

---

### D-10: Leave/Delete shared vault: the error is hidden or the window is stale, and an offline failure drops the vault from the session

- **Severity:** Low (functional)
- **Confidence:** Medium
- **Files:**
  - `apps/desktop/src/components/SharingWindow.tsx:341-342` and `373-383`
  - `crates/kw-app/src/team.rs:747-759`

**Description.**
- `attempt()` swallows errors (`.catch(setError)`), so the chained `.then(() => window.close())` also runs after a failure.
- DOM `window.close()` on a Tauri top-level window is most likely a no-op: wry does not handle WebView2's `WindowCloseRequested`, and no `core:window:allow-close` permission is granted. So on success the window stays open with stale data. Its reload fails, but `detail` is still set, so the stale UI stays usable.
- `Team::leave` runs `slots.remove(i)` *before* the server call. A `syncOffline` failure leaves the vault missing from the session until the next unlock, while the replica stays on disk.

**Fix.**
- Make `attempt` return success or failure, and close only on success.
- Close the window through a core command or `getCurrentWindow().close()` with a permission.
- In `leave`, remove the slot only after the server call succeeds.

---

### D-11: `open_sharing` closes and immediately re-creates a window with the same label

- **Severity:** Low (functional)
- **Confidence:** Medium-Low
- **File:** `apps/desktop/src-tauri/src/team.rs:487-507`

**Description.** `existing.close()` is asynchronous: it sends a close request, and the window is destroyed later on the event loop. `WebviewWindowBuilder::new(&app, "sharing", …).build()` runs right after it. Tauri rejects duplicate labels while the old webview is still registered. Clicking "Manage" for a second vault while the sharing window is open is therefore likely to return `internal`.

**Fix.** If the window exists, navigate it (`eval` of `location.hash` or `navigate`) and focus it. Otherwise `destroy()` it and wait for `Destroyed`, or use a per-vault label.

---

### D-12: The "copied" toast shows a stale clipboard timeout after a settings change

- **Severity:** Info (functional)
- **Confidence:** High
- **Files:**
  - `apps/desktop/src/components/MainView.tsx:380` and `433`
  - `apps/desktop/src/App.tsx:61-66`

**Description.** `toast-copied` uses `status.clipboardClearSeconds` from the context. After the user saves new settings, `onSaved` triggers `reloadInfo()` (`app_info` only); `status` is not refreshed. The toast keeps announcing the old number of seconds until the next lock or unlock.

**Fix.** Call `api.status()` (`refresh`) after `save_settings`.

---

### D-13: With no window match, Enter auto-types the first tree entry into whatever window the panel came from

- **Severity:** Info (UX/safety, per ADR design)
- **Confidence:** High
- **File:** `apps/desktop/src/components/MainView.tsx:394-404`

**Description.** When there is no match and no query, `entries[0]` is the first entry of the tree. Pressing Enter out of habit right after the hotkey types username, Tab, password, Enter into, for example, a chat window, and sends it.

**Fix.** When there are no matches and no query, require an explicit selection (arrow key or click) before Enter fills anything in, or show a confirmation for non-matching targets.

---

### D-14: `open_link` launches `explorer` by bare name; per-user installs are user-writable

- **Severity:** Info
- **Confidence:** Medium
- **Files:**
  - `apps/desktop/src-tauri/src/commands.rs:63-66`
  - `tauri.conf.json` bundle section (NSIS default `currentUser`)

**Description.** Rust's Windows `Command` looks in the application directory before the system directories. A planted `explorer.exe` next to `keyway.exe` would run when the user clicks the website or support link. With a per-user NSIS install (`%LOCALAPPDATA%\…`) the whole install directory is writable by same-user code, which can also simply replace the binary. That matters for T8 and T11.

The website and e-mail values themselves are validated (`https://`, no whitespace, plain e-mail), and the UI cannot pass arbitrary URLs. Good.

**Fix.** Use `ShellExecuteW` (or `%SystemRoot%\explorer.exe`). Consider a `perMachine` installer for enterprise rollout.

---

### D-15: `import_file` reads the whole file before checking its size

- **Severity:** Info
- **Confidence:** High
- **File:** `apps/desktop/src-tauri/src/transfer.rs:242-245`

**Description.** `std::fs::read` loads the whole file and only then compares its length with `MAX_IMPORT_BYTES`. Picking a multi-GB file exhausts memory.

**Fix.** Check `metadata().len()` first, or read through `take(MAX + 1)`.

---

### D-16: Small UI bugs

- **Severity:** Info (functional)
- **Confidence:** High
- **Files:**
  - `apps/desktop/src/components/Editors.tsx:534`
  - `apps/desktop/src/components/TransferViews.tsx:53` and `58`

**Description.**
- In `FolderEditor`, the parent list excludes only the folder itself, not its descendants. Choosing a descendant fails in the core with `invalidParent`; `check_parent` correctly refuses cycles.
- In `ExportView`, switching the format radio clears `password` but not `confirm`.

---

### D-17: Windows Hello credential name is predictable and prompts are easy to trigger

- **Severity:** Info
- **Confidence:** Low (needs verification on Windows)
- **Files:**
  - `crates/kw-app/src/lib.rs:953-956`
  - `crates/kw-platform/src/hello.rs:142-165` and `225-246`
  - `apps/desktop/src/components/AuthViews.tsx:141-151`
  - `apps/desktop/src-tauri/src/main.rs:250-252`

**Description.**
- The credential is named `keyway-vault-<vault id>`, and the vault id is readable from the vault file. For unpackaged Win32 apps, `KeyCredentialManager` credentials do not appear to be isolated per application. If they are not, any same-user process could `OpenAsync` the credential and `RequestSignAsync`. A user who approves that Hello prompt hands over the KEK, which opens the vault file (T17 only covers *copied* vaults). This needs to be verified.
- Any process can launch `keyway.exe` a second time. Single-instance hand-over shows the panel, and the locked view auto-prompts Hello on every `kw://shown`. A prompt can therefore be raised at any time.
- `AllowSetForegroundWindow(ASFW_ANY)` grants every process foreground rights.

**Fix.**
- Verify credential isolation. If credentials are shared, bind the credential name to a per-install secret stored in DPAPI.
- Prompt Hello only on hotkey or tray openings, not on second-instance launches.
- Use `AllowSetForegroundWindow(<pid of the credential UI host>)` where possible.

---

## Checked, no issue

- **IPC surface.** Each of the 55 commands is listed in `build.rs`, the capability and `generate_handler!`. Commands that touch vault data go through `with_vault` or `with_team` (`Locked` when locked). `shared_vaults` checks `unlocked`. `shared_detail`, `shared_reset_plan` and `sync_shared` see a cleared `Team` when locked. Pre-unlock commands (`status`, `app_info`, settings, hotkey, `open_link`, `set_compact`, `hello_available`, `copy_code` restricted to `KWI1-`/`KWD1-`, `reset_vault` and `change_password` behind the master password) leak nothing.
- **No secret values in DTOs.** `ItemDto` carries only `secret_keys`. Copy and auto-type keep secrets in the core. `EntryInput` and `FolderInput` use `deny_unknown_fields`. Reserved and duplicate field keys are refused. Window rules are limited to 20 × 260 characters.
- **Plugin permissions.** The webview holds no dialog, global-shortcut or opener permissions. File paths are chosen by native dialogs in the core; the UI never supplies a path. Export file names are sanitised.
- **`set_compact`.** Limited to the `panel` label.
- **`open_sharing`.** The vault id is validated (32 hex) before it is put into the URL.
- **CSP.** `default-src 'self'`, no `unsafe-inline` or `unsafe-eval` for scripts, `connect-src` IPC only, no remote URLs or capabilities, `withGlobalTauri: false`.
- **XSS sinks.** No `dangerouslySetInnerHTML`, `innerHTML`, `eval` or `window.open` anywhere. All user data (entry, vault and member names, report authors, notes, window titles) renders as React text or attribute values.
- **Fluent.** User data is passed only as Fluent *arguments*, never parsed as Fluent syntax. Brand terms are escaped as string literals (`\`, `"`, control characters dropped) and validated in `kw-branding`. The `en` and `tr` key sets are complete and identical, including dynamic ids (checked by script and by `i18n.test.ts`).
- **Content protection.** On for the panel (`tauri.conf.json`) and the sharing window (`content_protected(true)`). Secrets are masked; no reveal exists.
- **Clipboard exclusion.** All three exclusion formats are set: `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0` and `CanUploadToCloudClipboard = 0` (DWORDs). Text and buffers are zeroized.
- **Lock.** Drops the `Vault`; `SecretKey` and `Secrets` are `ZeroizeOnDrop`/`Zeroizing`. `Team::clear()` drops the identity, device and replica keys. The sharing window is closed on manual, tray and watchdog locks. Workstation-lock detection via `OpenInputDesktop` works, and is conservative on UAC and RDP disconnect.
- **Dev switches.** `KW_DEV_UI_REVIEW` and `KW_DEV_FAKE_WINDOW` sit behind `cfg!(debug_assertions)`; `[profile.release]` does not enable debug assertions, so they are constant-folded away. The `tauri` crate has no `devtools` feature, so DevTools are off in release. See D-2 for the remaining WebView2 remote-debug path.
- **`settings.json` tampering.** Language, timeouts and hotkey are validated on load; an invalid file yields defaults. Panel position must be reachable on a monitor (`is_reachable`) and size is clamped (`fit_size`). There is no injection path. Same-user code could only weaken timeouts within the allowed ranges.
- **`diagnostics.log`.** Contains the operation, `AppError` and the Hello step or status; no secrets. The file is deleted once it exceeds 64 KiB.
- **`localStorage`.** Holds only `kw.tab` (`all`, `personal` or a vault id) and `kw.collapsedFolders` (item ids). Both are non-sensitive.
- **Single instance.** The hand-over ignores args and cwd and only toggles the panel (see D-17).
- **Auto-type basics.** Own process excluded; `IsWindow` plus HWND+PID comparison guards against handle reuse; modifiers (and Enter) are awaited before typing; UIPI failures map to `autoTypeBlocked`.
- **Window matching.** A title or name spoof only selects an entry; typing still needs Enter (T18 accepted).
- **Re-import updates existing ids.** Documented and accepted in ADR 0014; the summary shows the "updated" count.
- **Newest features.** I found no security issues in:
  - `set_compact`: size and position are not remembered while compact; `Resized` and `Moved` are ignored while compact;
  - `leaveOnReturn`: leaves only settings, export and import, so editors keep unsaved work;
  - the About section: only branding-validated links;
  - the admin export in `SharingWindow`: core-side admin check; encrypted (but see D-3);
  - folder move and tree delete: core checks parent and policy, children are deleted before parents, and the shared path goes through `with_team`.
- **Tests.** `cargo test -p kw-platform -p kw-app` passes. `pnpm test` passes (16 tests). `pnpm typecheck` is clean.

PoC file left uncommitted: `crates/kw-app/tests/poc_audit_d.rs`.
