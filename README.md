**English** · [Türkçe](README.tr.md)

<p align="center">
  <img src="branding/default/icon.svg" alt="KeyWay logo" width="96" height="96">
</p>

<h1 align="center">KeyWay</h1>

**Fast, encrypted password vault for Windows: one shortcut finds the sign-in for the window in front and types it
for you. No account, no telemetry.**

One shortcut opens KeyWay from anywhere. The entry for the window in front comes first, and Enter types your sign-in
into it. It is made for people who sign in to many systems every day, alone or in a team with shared vaults.

**Download:** [Microsoft Store](https://apps.microsoft.com/detail/9nq839hbsm7l) · **Website:** [duka.tr/keyway](https://duka.tr/keyway/) · **Privacy:** [policy](https://duka.tr/keyway/privacy/)

[![CI](https://github.com/duka-tr/keyway/actions/workflows/ci.yml/badge.svg)](https://github.com/duka-tr/keyway/actions/workflows/ci.yml)

<p align="center">
  <img src="docs/images/panel.png" width="330" alt="The KeyWay panel: the entry for the window in front first, then all entries by folder">
  &nbsp;&nbsp;
  <img src="docs/images/sign-in.png" width="285" alt="The KeyWay sign-in window">
</p>

## Features

- **Quick-access panel** — a global shortcut (default `Ctrl+Alt+K`) opens it from anywhere, always on top and hidden
  from screen capture and screen sharing.
- **Window matching** — entries linked to the window in front, by process and title rules, come first; SAP GUI
  windows are recognized from their title.
- **Auto-type** — user name, Tab, password and Enter are typed into the window you came from, also in two steps for
  sign-ins that ask for the password on a second page.
- **Clipboard that cleans up** — copied values stay out of the clipboard history and are cleared after a while.
- **Encrypted local vault** — every entry, names included, is encrypted with keys derived from your master password
  (Argon2id, XChaCha20-Poly1305).
- **Recovery and unlock** — a recovery key, Windows Hello unlock, and auto-lock when idle, on Windows lock and before
  sleep.
- **Shared vaults for teams** — end-to-end encrypted on a KeyWay server, with roles, folder access, one-time invite
  codes and key rotation when someone leaves.
- **Password generator** — passwords, PINs and keys made on your computer and never stored unless you save them.
- **Your own order** — folders, extra fields, entries that never store the password, encrypted share packages and CSV
  import.
- **Two languages** — Turkish and English interface.

## Privacy

KeyWay runs entirely on your computer. It does not collect or send your vault, personal data or analytics.
No account, no ads, no telemetry.

KeyWay connects to the internet only for shared vaults, and only to the servers you add. It has no update check of its
own: the Microsoft Store installs updates.

Shared vaults are optional. Their contents are end-to-end encrypted, so the server cannot read them. The privacy
policy lists what the server keeps: [duka.tr/keyway/privacy](https://duka.tr/keyway/privacy/).

## Install

Install KeyWay from the [Microsoft Store](https://apps.microsoft.com/detail/9nq839hbsm7l) (Windows 10 version 2004 or
later, Windows 11; x64). The Store keeps it up to date. The vault lives in `%APPDATA%\KeyWay` and stays there when
the app is uninstalled.

Shared vaults need a KeyWay server. The server is a separate product and is not open source; ask
[support@duka.tr](mailto:support@duka.tr) about using it. Everything else works without one.

## How it works

- **Zero knowledge** — names, entries and keys are encrypted on your computer; nothing readable leaves it
  ([vault format](docs/spec/vault-format.md), [ADR 0004](docs/adr/0004-cryptography-and-key-hierarchy.md)).
- **Against a malicious server** — the design assumes a malicious sync server and malicious or removed members: a
  signed membership log verified by every device, per-folder keys, and invite codes bound to the vault
  ([design](docs/design/team-sync.md), [threat model](docs/security/threat-model.md)).
- **Audited** — an internal security audit, with three verification rounds and a regression test for every finding:
  [audit 2026-11](docs/security/audits/2026-11/README.md). It was done within the project, not by an independent
  third party.
- **Tested on every change** — formatting, `clippy -D warnings`, unit, property, golden-file and smoke tests,
  localization checks, `cargo audit`, `cargo deny` (licenses), and an independent Python cross-check of the
  cryptography and protocol test vectors. Tests that need the real sync server run in the server's repository
  ([testing policy](docs/testing.md)).
- **Apps and servers** work together when they speak the same protocol version
  ([versions and releases](docs/release/versions.md)).

## Building

Prerequisites (Windows): Rust via `rustup` (the toolchain is pinned in `rust-toolchain.toml`), Visual Studio Build
Tools with the C++ workload, Node.js LTS and pnpm. The Windows SDK is needed for the Store package.

```sh
cargo xtask ci              # the full gate (what CI runs)
cargo xtask smoke           # smoke tests only (Rust and front-end)
cargo xtask licenses        # regenerate the third-party license notices (cargo-about, pnpm)
cargo xtask msix            # Microsoft Store package: target/msix/
cargo xtask desktop-tests   # tests that need a real Windows desktop (they use the clipboard)
```

Desktop app:

```sh
cd apps/desktop
pnpm install
pnpm tauri dev                     # development
pnpm tauri build --no-bundle       # executable only; the Store package: cargo xtask msix
```

In debug builds, `KW_DATA_DIR` points the vault at another folder and `KW_LANG=tr|en|en-XA` forces the language
(`en-XA`: pseudo-locale). Release builds ignore these overrides and any `WEBVIEW2_*` settings. Use a debug build
with its own `KW_DATA_DIR` for development, never the vault you use every day.

## Project structure

| Path | Contents |
| --- | --- |
| `crates/kw-crypto` | Cryptographic primitives and the key hierarchy (no I/O) |
| `crates/kw-vault` | Encrypted vault file (SQLite, per-item keys, search) |
| `crates/kw-app` | Application session: unlock, auto-lock, copy-only secrets, import/export, team logic |
| `crates/kw-platform` | Windows integrations (clipboard, auto-type, Hello, lock detection); the only `unsafe` code |
| `crates/kw-protocol` | Shared-vault protocol: identities, signed membership log, key grants, records, codes |
| `crates/kw-sync` | Sync client: server API, encrypted local replicas, sync, key rotation |
| `crates/kw-i18n`, `crates/kw-branding` | Localization runtime (Mozilla Fluent), the built-in brand |
| `crates/kw-cli` | The `kw` command-line tool |
| `apps/desktop` | Desktop app: React/TypeScript panel and Tauri 2 shell (`src-tauri`) |
| `packaging/msix` | Microsoft Store package manifest |
| `i18n/locales` | Fluent translations (`en`, `tr`) |
| `branding/default` | Name, links, colors and logo (not covered by the license, see [TRADEMARKS.md](TRADEMARKS.md)) |
| `smoke/registry.toml` | Every feature and the smoke tests that guard it |
| `tests/golden` | Frozen artifacts of released formats (backward compatibility) |
| `tools/` | Crypto cross-check, UI review driver, Store screenshot tooling |
| `xtask` | Repository automation (`cargo xtask …`) |
| `docs/` | Vision, roadmap, ADRs, specifications, security, release process |

## Documentation

- [Vision](docs/vision.md) · [Roadmap](docs/roadmap.md) · [Architecture decisions](docs/adr/README.md)
- [Vault format](docs/spec/vault-format.md) · [Shared vaults design](docs/design/team-sync.md)
- [Threat model](docs/security/threat-model.md) · [Security audits](docs/security/audits/2026-11/README.md)
- [Testing policy](docs/testing.md) · [Localization](docs/i18n.md) · [Brand](docs/branding.md)
- [Changelog](CHANGELOG.md) · [Versions and releases](docs/release/versions.md) · [Microsoft Store](docs/release/store.md)

## Support and contact

- Report problems and ideas in [Issues](https://github.com/duka-tr/keyway/issues).
- Contact: [support@duka.tr](mailto:support@duka.tr) · Website: [duka.tr](https://duka.tr)

## Contributing

Pull requests are welcome, including translations. Please read the duka.tr
[contributing guide](https://github.com/duka-tr/.github/blob/main/CONTRIBUTING.md) first, and report security
problems privately as described in the [security policy](SECURITY.md).

Specific to this project:

- Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [testing policy](docs/testing.md): `cargo xtask ci` must be green.
- Every feature has smoke tests registered in `smoke/registry.toml`; every bug fix has a regression test.
- User-visible text lives in Fluent files, in English and Turkish.
- Changes to the protocol or sync client are also tested against the server before a release.

## License

Copyright 2026 duka.tr. KeyWay is licensed under the [Apache License 2.0](LICENSE).
The KeyWay name and logo are not covered by the license; see [NOTICE](NOTICE) and [TRADEMARKS.md](TRADEMARKS.md).
