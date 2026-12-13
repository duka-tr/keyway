# 0005. Vault storage: SQLite with per-item encryption

- Status: Accepted
- Date: 2026-11-25

## Context

Vaults hold hundreds to a few thousand entries, must survive crashes, support per-entry
sync (Phase 3) and be safe to place in a synced folder as an interim team-sharing
mechanism.

## Decision

- A vault is a single SQLite database file (`.kwvault`), accessed through `rusqlite` with
  the bundled SQLite build, in WAL mode while open and checkpointed on lock.
- Rows store **only** opaque identifiers, revision counters, timestamps needed for sync,
  and encrypted envelopes. Entry names, folder names, URLs, usernames and tags are all
  inside encrypted payloads; nothing identifying a system or a person is stored in plaintext.
- Search runs in memory over decrypted metadata after unlock; no plaintext index is
  written to disk.
- Schema changes are versioned migrations; each released schema gets a golden vault file.
- Writes that touch several rows (re-key, imports, deleting a folder tree) run in one
  SQLite transaction; a new vault file is built under a temporary name and renamed into
  place when complete (security audit A-10, A-11, E-12).
- Unauthenticated row columns are checked against authenticated data: a payload that
  decrypts to nothing is a tombstone whatever the `deleted` flag says, and a missing
  `secrets` envelope for an item whose metadata lists secrets is corruption (audit A-8).

## Consequences

- Opening a vault decrypts the metadata of all entries (fast for thousands of entries);
  secrets are decrypted only when used.
- File-level sync (OneDrive, git) works at whole-file granularity until Phase 3.

## Alternatives considered

- **Single encrypted blob (KeePass style):** simple, but whole-file rewrite on every change
  and no per-entry sync.
- **SQLCipher:** encrypts pages with a single key; does not give per-item keys for
  sharing, and adds a C build dependency.
