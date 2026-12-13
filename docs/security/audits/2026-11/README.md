# Security audit, November 2026

The first full security audit of KeyWay, done before the team test of 0.9.0. It covers
every component: the cryptography and personal vault, the team-sharing protocol and
sync engine, the sync server and its deployment kit, the desktop application (IPC,
UI, Windows integrations) and code quality and supply chain.

This is an **internal** audit: done within the project, not by an independent third
party. Public material must not call KeyWay "independently audited" until an external
review has been done (planned before selling).

## Plan and method

| Phase | What | How |
|---|---|---|
| 0 | Dependency scan | `cargo audit`, `pnpm audit` |
| 1 | Five internal reviews (A–E), one area each, in separate sessions (not an external, third-party audit) | Code reading against the threat model and ADRs; existing tests; proof-of-concept tests for every finding that could be reproduced; for the server also live probing of a local instance with curl and raw sockets |
| 2 | Remediation in two parallel branches (protocol/sync/server; desktop/vault/crypto), then merge | Every fix with a regression test registered in `smoke/registry.toml`; the auditors' PoCs became regression tests |
| 3 | Integration on `main` | Full gate `cargo xtask ci`; dependency upgrades; upgrade test from real 0.8.1 data; manual UI check of the debug build over the WebView2 DevTools protocol |
| 4 | Second-pass verification (R1, R2), separate sessions | Each fix re-attacked; new bugs introduced by the changes looked for; multi-member scenarios end to end |
| 5 | Fixes for R1/R2, then a final verification (R3) of protocol 2 and its fixes | Full team lifecycle at session level (invites, roles, scopes, edits, leave, re-invite, device add, two admins, export/import, reset, 20 idle syncs) plus re-attacks of every High finding |
| 6 | Independent cross-check | `tools/crosscheck` (Python) re-verifies the crypto and protocol golden vectors, now also in CI |

Threat model assumptions: a malicious or compromised sync server, malicious or removed
members, hostile import files, other programs running as the same Windows user (within
the limits stated in [the threat model](../../threat-model.md)). Out of scope: an
attacker with administrator rights on the user's PC, physical memory attacks while
unlocked.

## Reports

| Report | Area | Findings |
|---|---|---|
| [A](A-crypto-vault.md) | Cryptography, personal vault, import/export | 2 Medium, 6 Low, 4 Info |
| [B](B-protocol-sync.md) | Team protocol and sync (malicious server/members) | 3 High, 5 Medium, 3 Low, 1 Info |
| C | Sync server and deployment kit (kept with the server, ADR 0021) | 2 High, 4 Medium, 6 Low, 5 Info |
| [D](D-desktop.md) | Desktop app: IPC, UI, auto-type, clipboard, Hello | 1 High, 2 Medium, 8 Low, 6 Info |
| [E](E-quality-supply-chain.md) | Code quality, robustness, supply chain | 3 Medium, 9 Low, 5 Info |
| [R1](R1-protocol-server-verification.md) | Verification of the B/C fixes | 1 High, 6 Medium, 4 Low, 2 Info (regressions in normal team use) |
| [R2](R2-desktop-vault-verification.md) | Verification of the A/D/E fixes | A-1, A-2 incomplete; 2 Medium, 3 Low, 6 Info |
| [R3](R3-final-verification.md) | Final verification of protocol 2 | 2 High, 1 Medium, 4 Low, 1 Info |

No Critical findings. The core cryptography (nonces, AEAD binding, key separation, KDF
bounds, recovery key) was sound.

## Resolution

Status after remediation (0.9.0). "Accepted" items are documented residual risks in the
threat model.

### High

| ID | Problem | Resolution |
|---|---|---|
| B-1 | Removed/demoted members could still write records clients accepted | Clients check records and grants against the author's current role and scope and the current epoch (shared rule with the server) |
| B-2 | Scoped editors could overwrite items in other units | Unit moves need write access to both units, enforced on clients |
| B-3 | A malicious server could hand a joiner a fake vault | `KWI2` invite codes carry the vault's genesis anchor, checked on join |
| C-1 | Quadratic memory in log replay (server OOM by one admin) | Linear log history, size caps on entries, labels and scopes, bounded cache |
| C-2 | Global abuse limits let one anonymous actor lock everyone out | Registration needs an admission and proof of key possession; per-device limits |
| D-1 | Idle auto-lock never fired (background sync counted as activity) | Only user actions reset the idle timer |

### Medium

| ID | Problem | Resolution |
|---|---|---|
| A-1 | A package could overwrite any item whose id it knew | Updates by id only inside the chosen import folder |
| A-2 | Old password/recovery key + old file copy still opened the current vault | Password change and recovery re-key the whole vault |
| B-4 | Forks/rollbacks not detected across members | Records sign the log head; forks detected (consistency, not prevention: accepted rest) |
| B-5 | Unauthenticated 404 deleted local copies | Local copy deleted only after a signed removal |
| B-6 / C-4 | Any member could fill the log and block admins | Per-role daily quotas, last tenth reserved for admins |
| B-7 | Invites survived their creator's removal | Invites lapse with their creator; at most 31 days |
| B-8 | Item ids colliding across vaults redirected copy/auto-type | Ambiguous ids refused; restored shared items get fresh ids |
| C-3 | Login signature not bound to a server; deletion by session only | Device key per server; login signs the server origin; deletion is a signed log entry |
| C-5 | No vault quotas or paging | Record/byte quotas, 50 vaults per creator, paged reads |
| C-8 | No timeouts; unlimited WebSockets | Idle and request timeouts, socket count and message caps |
| D-2 | Release builds honored WebView2 remote-debugging and data-dir overrides | Removed in release builds |
| D-3 | Encrypted export did not ask for the master password | Master password required for every export |
| E-1 | Bundled SQLite with a known vulnerability | rusqlite 0.43 (SQLite 3.54.1) |
| E-3 | A read error regenerated the team identity | Unreadable keys are never regenerated |
| E-4 | Commands blocked on network-held locks | Async commands; non-blocking lock request (key dropped when the network call returns: accepted rest) |

### Low and Info

All fixed except: A-9 / D-17 (Windows Hello credential scope for unpackaged apps:
accepted, Hello off by default), B-11 (change report verification not yet shown in the
UI), B-12 (admin-only export is policy, not a boundary), C-12 (base images pinnable by
build argument, floating by default), C-15 (scoped members see vault-wide metadata),
E-15/E-16 (structure and documentation follow-ups). Details and tests: see each report
and `smoke/registry.toml`.

### Second pass (R1: protocol, sync, server)

The first protocol-2 rules judged records by the author's *current* rights, which broke
normal use (an edit made just before its author left bricked the item; the admin repair
stopped at it; newcomers saw an empty vault). Fixed in protocol 2 before release:

| ID | Resolution |
|---|---|
| R1-1 | Records judged by the author's rights at the record's signed log position (rights timeline); repair skips and reports a record it cannot fix |
| R1-2 | Join skips grants that do not verify |
| R1-3 | New unit keys are committed in the signed log; grants checked against the commitment |
| R1-4 | Concurrent admin repairs rebuild their op from the newest log |
| R1-5 | Records already held never hold the sync cursor (no re-download loops) |
| R1-6 | Deleted vaults leave the server's vault list; device add continues past a failed restore |
| R1-7 | At most 10 devices per identity |
| R1-8 | Leaving is exempt from log quotas |
| R1-9 .. R1-13 | Grant index paged and pruned; paging must progress; canonical server origin; linear log replay; tombstones not counted |

### Final verification (R3)

| ID | Problem | Resolution |
|---|---|---|
| R3-1 (High) | Widening a member's scope (or promoting them) never showed the existing items of the new folders | Sync restarts record and grant downloads when access grows |
| R3-2 (High) | A removed member with a colluding server could still plant a revision of an item the device held | The "author lost the right and the unit was rotated since" check runs for held items too |
| R3-3 | One invite code could register many identities and exhaust the new-registration budget | An invite admits one identity; token admissions get at most half of the hourly budget |
| R3-4 .. R3-7 | Member names after rotation; endless paging; revision overflow; a unit creator's bad grant locking members out | Fixed (names set on join; page/row caps; checked arithmetic; only own or admin grants count as delivered) |
| R3-8 | Editing from a stale copy gives a conflict | By design (no silent overwrite); the message tells the user to repeat the change |

Remaining documented risk (T22): until an admin device has run the repair after a
removal or demotion, a former member colluding with the server can inject a record
signed at a position where they still had the right.

### Second pass (R2: desktop, vault, crypto)

| ID | Problem | Resolution |
|---|---|---|
| R2-1 (A-2 rest) | Re-key kept item keys: a retired credential plus an old file still read items that existed before | Every item gets a fresh item key; payload and secrets re-encrypted in the same transaction |
| R2-2 (A-1 rest) | Top-level import (the default) still updated any item by id | At the top level only the package's own existing top-level folders are the target; updates merge secrets, never drop them |
| R2-3 | An unattended unlocked panel can still move data out via a shared vault and an invite | Accepted: an unlocked, unattended vault is equivalent to access (entries can be copied one by one); the defence is the idle lock, which now works (D-1) |
| R2-4 | One damaged row made recovery impossible | Re-key leaves unreadable rows untouched |
| R2-5 | Locking while a new recovery key was on screen lost it | The recovery-key screen stays until confirmed |
| R2-6 | A chosen row removed by a sync made Enter fill the first row | A vanished choice is no choice |
| R2-7 | Re-key keeps the Windows Hello credential | Accepted: its unlock slot is deleted, so the credential opens nothing |
| R2-8 | The sharing window could emit events to the panel | Listen/unlisten only |
| R2-9 | Misleading message when the panel was opened from the tray | Accepted (safe; message wording) |
| R2-10 | A failed auto-type re-targeted the window that stole the focus | The panel comes back without a target |
| R2-11 | Keyed hash of the last copied secret stays in memory | Accepted (not the secret; key is random per process) |

### Found during integration

- Restoring an admin's shared-vault package into the personal vault would have kept the
  shared ids and tripped the B-8 guard: such items now get fresh ids.
- After the protocol change an old shared vault could not be removed (its server gone
  or upgraded): leaving now removes vaults the server no longer has for the user, and
  the sharing window offers to remove an unreachable one from this computer only.
- Regression data written by 0.8.1 checks the upgrade path (kept with the server's
  end-to-end tests).

## Compatibility

Protocol 2 is not compatible with 0.8.x: shared vaults must be exported (admin export)
before the server upgrade and recreated afterwards. The server's upgrade notes describe
the steps.

## Next audit

Repeat before the company-wide rollout and after any protocol change; add an external
review before selling. Keep `cargo audit --deny warnings` and `pnpm audit` green in CI.
