# Roadmap

Each phase ends with all quality gates green, the smoke registry updated, golden artifacts
frozen if a format changed, and ADRs written for every decision taken.

Legend: ✅ done · 🚧 in progress · ⏳ not started

## Phase 0 — Foundation ✅

- ✅ Repository, conventions, CI, quality gates (`cargo xtask ci`)
- ✅ Test infrastructure: smoke registry, golden artifacts, i18n checks
- ✅ ADRs, threat model, vault format specification
- ✅ `kw-crypto`: key hierarchy with golden vectors, cross-checked by an independent
  implementation (`tools/crosscheck`)
- ✅ `kw-i18n` (Fluent, `en` + `tr`, pseudo-locale), `kw-branding` (the built-in brand)
- ✅ `kw` CLI skeleton

## Phase 1 — Quick-access vault ✅

- ✅ Vault storage (SQLite, per-item encryption, encrypted names) — `kw-vault`
- ✅ Unlock with master password; auto-lock on idle, Windows lock screen and sleep
- ✅ Windows Hello unlock (off by default; ADR 0015)
- ✅ Recovery key generated at vault creation; recovery flow
- ✅ Desktop app (Tauri 2 + React/TS): always-on-top panel on a global hotkey
  (`Ctrl+Alt+K`) and tray icon, search-first + folder tree
- ✅ Simple entries: name, user name, password, notes and user-defined fields
- ✅ Copy to clipboard: excluded from clipboard history and cloud, cleared after a while
- ✅ Panel excluded from screen capture
- ✅ Export a folder (or everything) as an encrypted share package or CSV; import packages
  and CSV from Excel, Turkish headers and encodings (ADR 0014)
- ✅ "Never store the secret" entries
- ✅ Settings, configurable hotkey, change master password
- ✅ Password, PIN and key generator
- ✅ Microsoft Store package
- ⏳ KeePass import

## Phase 2 — Login assistance

- ✅ Auto-type: user name → Tab → password → Enter, and two-step sign-ins (ADR 0013)
- ✅ Window matching rules (process, title): matching entries first in the panel; SAP GUI
  windows recognized from their title (ADR 0016)
- ⏳ Configurable sequences
- ⏳ "Sign-in detected" button via UI Automation password-field detection
- ⏳ TOTP

## Phase 3 — Shared vaults ✅

Design: [docs/design/team-sync.md](design/team-sync.md), [ADR 0017](adr/0017-shared-vaults.md).

- ✅ `kw-protocol`: identities, signed membership log, key grants, records, invite and
  device codes; golden vectors cross-checked by an independent Python implementation
- ✅ `kw-sync`: encrypted replicas, sync, conflicts, key rotation, removal, more devices
- ✅ Desktop: vault tabs, shared entries everywhere (search, window matching, copy,
  auto-type), sharing window (members, roles, folders, invites, change report)
- ✅ Internal security audit 2026-11 ([report](security/audits/2026-11/README.md)): protocol 2
- ⏳ Instant sync over the server's event feed
- ⏳ Shorter invite codes and links that open the app and ask before joining
- ⏳ Queued offline edits
- ⏳ Independent security review

## Distribution

- ✅ Microsoft Store (signed and updated by the Store)
- ✅ Source code published (ADR 0021)
- ⏳ Signed installers on GitHub releases
- ⏳ winget

## Phase 4 — Launchers

- SAP GUI, Eclipse, remote desktop, web, custom command

## Phase 5 — VPN orchestration

- Tiered connectors: assisted (all clients), UI automation, command line / API
- One VPN at a time, prerequisites chaining

## Later

- macOS, Linux; browser extension
