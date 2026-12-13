# 0014. Export and import

- Status: Accepted
- Date: 2026-11-26

## Context

Users organize folders by project or team and want to hand a folder of credentials to
somebody else ("export this folder and share it"). Existing credentials
are scattered, so bulk import matters less than a simple path from spreadsheets.

## Decision

- **Scope:** any folder with all its sub-folders, or the whole vault.
- **Re-import updates (added in 0.7, confined in 0.9.0):** packages carry each item's
  stable id. On import, an item whose id already exists **inside the chosen target
  folder** (anywhere for a top-level import) with the same kind is updated in place
  (name, fields, notes, secrets, rules) and keeps the receiver's folder placement; any
  other item is added as a new item, under its package id when that id is unused so the
  next import of an updated package updates it again. A package therefore cannot reach
  items elsewhere in the vault just because it knows their ids (ids appear in clear in
  earlier packages and in the vault file; security audit A-1). The summary reports new
  and updated items. Whoever can send a package for an item they received can still
  update it when it is imported into the same place. CSV has no ids and always adds.
- **Share package (`.kwx`, recommended):** JSON container with Argon2id parameters, a
  salt and one XChaCha20-Poly1305 envelope (`docs/spec/vault-format.md` section 6). The
  share password is chosen per export (minimum length as for master passwords) and must
  be sent through a different channel than the file. The master password is asked
  again before export (like CSV): the share password is chosen by whoever sits at the
  panel, so without it an unattended, unlocked panel could export the whole vault
  (audit D-3). This applies to the admin export of a shared vault too. Importing
  re-creates the folder tree under a target folder with fresh item keys (ids as
  described above) in one transaction; nothing from the package is trusted before
  authentication, KDF bounds (tighter than for vault files) are checked before any
  work, and imported items meet the editor's validation rules.
- **CSV (unencrypted):** for spreadsheets. The master password is asked again before
  export so an unattended, unlocked panel cannot be used to dump the vault. Output is
  Excel-friendly (UTF-8 BOM, `sep=,` line) and guarded against formula injection
  (cells starting with `= + - @`, tab, CR or `'` get a leading `'`; exactly that one is
  removed again on import, so values that really start with `'` survive the round trip).
- **CSV import:** header synonyms in English and Turkish (`Ad`, `Kullanıcı Adı`,
  `Şifre`, `Klasör`, …), `,` or `;` separators, UTF-8 or Windows-1254. Unknown columns
  become visible custom fields; `A / B` in the folder column becomes nested folders.
  CSV files are limited to 16 MiB and parsed as a stream with bounded rows, cells and
  total memory; the file size is checked before the file is read.
- **File access:** native dialogs run in the core; the webview never passes file paths.
- KeePass import is deferred until there is demand.

## Consequences

- CSV exports and imports cannot express hidden fields; they come back visible.
- Shared packages are copies, not live shares; live team sharing is Phase 3.

## Amendment (2026-12, desktop 0.10)

- **CSV for shared vaults, admins only.** At the end of a project its systems are often
  handed over, usually as a spreadsheet. An admin may export a whole shared vault
  (sharing window) or one shared folder (panel) as CSV, after the master password and a
  warning that the file is not encrypted. Other roles see neither form. This is a guard
  in the app: whoever can read entries can always copy them by hand.
- **Password lengths differ.** A master password needs 8 characters and must not be a
  common one; the vault file stays on the user's computer. A share package travels
  through mail and chat, so its password still needs 10.
