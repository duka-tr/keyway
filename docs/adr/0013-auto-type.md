# 0013. Auto-type

- Status: Accepted
- Date: 2026-11-26

## Context

Users need username *and* password entered together. The clipboard holds one value at a
time, so copy/paste needs two round trips. Auto-type (moved forward from Phase 2 at the
product owner's request) solves this, but typing synthetic keys is dangerous: keys sent
to the wrong window can leak a password into a chat, a terminal or a browser address bar
(threat model T9).

## Decision

- **Target capture.** When the panel opens, the window that is in the foreground at that
  moment is recorded as the target, replacing any earlier one. Our own windows, the
  taskbar, the tray overflow and the desktop are never targets (opening from the tray
  gives no target). A target older than 10 minutes is not used (security audit D-5).
- **Verification.** Before typing, the target is brought to the foreground and must be
  confirmed as the foreground window; it is re-checked before *every* step and before
  every character of a text, so a focus change in the middle of a password stops typing
  before the next character (audit D-6). If the check fails, typing stops and the panel
  reports "target lost". A closed target is detected (`IsWindow`).
- **Sequence.** `username, Tab, password, Enter`; parts the entry lacks are omitted
  (username only stops after Tab so the user can type the password). Sequences are built
  in `kw-app` (`plan_auto_type`) and never leave the core process.
- **Modes per entry** (added in 0.7): *standard* as above; *two-step* for logins that ask
  for the password on a second page (Microsoft, Google): username, Enter, a 2 s pause
  during which the target is still watched, password, Enter; *password only*: password,
  Enter. Stored as `autoType` in the item metadata and share packages.
- **Input method.** `SendInput` with `KEYEVENTF_UNICODE` per UTF-16 unit: independent of
  the keyboard layout (Turkish Q/F) and never via the clipboard. A short delay between
  steps keeps slow targets (SAP GUI) reliable. Held modifiers (from Ctrl/Shift+Enter in
  the panel) are awaited first so characters are not turned into shortcuts.
- **Keys in the panel.** Enter = fill in, Esc = close. Without window matches and without
  a search, the top row is only the start of the tree, so Enter needs an explicit choice
  (arrow keys or a click) first (audit D-13). Background reloads keep the selected entry. Copying uses the buttons on each
  entry (Ctrl+Enter / Shift+Enter were dropped in 0.4.0 at the product owner's request:
  confusing, and they could clash with other shortcuts).

## Consequences

- The title is not re-read before typing: titles change legitimately (counters, clocks,
  SAP screen names), and the target was chosen by the user a moment earlier. A browser
  tab switch inside the same window between opening the panel and pressing Enter is
  therefore not detected (accepted, audit D-5).

- Elevated (administrator) target windows reject input from a non-elevated KeyWay
  (UIPI). This is reported as "blocked"; copying still works.
- Custom sequences and per-window rules (Phase 2) build on the same planner.
- Tested end to end against `tools/ui-review/dummy-login.ps1` (a two-field login
  window), including Turkish characters and the closed-target refusal.

## Alternatives considered

- **Sequential clipboard** (username, then password after the first paste): needs paste
  detection via delayed clipboard rendering, still two pastes, and leaves secrets on the
  clipboard longer.
- **UI Automation value setting**: precise, but many targets (SAP GUI, VPN clients)
  expose no settable fields; kept for the "login detected" feature in Phase 2.
