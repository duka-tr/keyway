# Threat model

Living document. Reviewed at the end of every phase and whenever a trust boundary
changes. Method: assets → adversaries → trust boundaries → STRIDE per boundary.

## Assets

| Asset | Sensitivity |
|---|---|
| Secrets (passwords, TOTP seeds, keys) | Critical |
| Vault key, item keys, master password, recovery key | Critical |
| Entry metadata (system names, hosts, system ids, usernames) | High — reveals who the user works with |
| Usage patterns (when which system was accessed) | Medium |
| Binaries (integrity) | High — phishing / supply chain |

## Adversaries

1. **Thief of the device or vault file** (stolen laptop, leaked backup, synced folder).
2. **Malware running as the same user** without admin rights.
3. **Shoulder surfer / screen-share audience** (video calls with other people).
4. **Malicious vault or import file** handed to the user.
5. **Compromised sync server or network** (Phase 3).
6. **Former team member** retaining old keys (Phase 3).
7. **Supply-chain attacker** (dependency, build pipeline, update channel).

## Out of scope

Malware with administrator/kernel rights or a hardware keylogger can capture the master
password and memory; no user-space password manager can defend against it. We still
minimize exposure time (lock, zeroize).

## Trust boundaries

```
[user] --keyboard--> [desktop UI (webview)] --IPC--> [Rust core] --> [vault file on disk]
                                                         |--> [OS: clipboard, input, Hello/TPM]
                                                         |--> [sync server]        (Phase 3)
                                                         |--> [VPN / launchers]    (Phase 4-5)
```

## STRIDE analysis

| # | Threat | Boundary | Mitigation | Status |
|---|---|---|---|---|
| T1 | Offline brute force of a stolen vault | disk | Argon2id with strong defaults, enforced minimums; recovery key is 256-bit random | Phase 0 design, Phase 1 impl |
| T2 | System names leaked from vault file | disk | All names/fields encrypted; only counts, sizes, revisions, timestamps in plaintext | Phase 1 |
| T3 | Ciphertext swapped between items/slots | disk | AEAD associated data binds vault id, item id, revision, slot kind | Phase 0 (`kw-crypto`) |
| T4 | Malicious vault file, share package or CSV exhausts memory/CPU | disk | KDF parameter upper bounds checked before Argon2 (tighter for share packages: 256 MiB, 10 passes, 8 lanes); Argon2 memory allocated fallibly; CSV capped at 16 MiB, parsed as a bounded stream with a memory budget; file size checked before reading; strict envelope parser; fuzzing | Phase 0 bounds, Phase 1 fuzz, audit A-3/A-4/D-15 done |
| T5 | Secrets linger in memory | core | Zeroizing types (Argon2 working memory, recovery key text and editor input included); decrypt secrets only on use; lock on idle (user actions only: background reloads never reset the timer), screen lock, before sleep/hibernation and on wake; a lock never waits for a busy operation and survives a poisoned mutex. Options (0.10): count any use of the computer as activity (off by default), do not lock with Windows (locks by default); sleep always locks | Phase 0 types, Phase 1 lock, audit D-1/D-7/A-5/A-6/E-4/E-5 done |
| T6 | Clipboard snooping / history | OS | Exclude from clipboard history and cloud clipboard; auto-clear, also when another program re-published our text; locking clears only our own content | Phase 1, audit D-8 done |
| T7 | Panel visible during screen sharing | OS | `WDA_EXCLUDEFROMCAPTURE`; secrets masked by default. The user may allow capture for a presentation: shown in the panel, never stored, off again at the next start, and never for the recovery key | Phase 1 |
| T8 | Same-user malware drives the UI or IPC | UI/IPC | Webview never holds vault key; IPC commands allow-listed per window (the sharing window has its own, smaller capability); release builds drop `WEBVIEW2_*` overrides (no remote-debugging port) and the `KW_DATA_DIR`/`KW_BRANDING_DIR` overrides; every export that contains secrets (CSV and encrypted packages) asks for the master password again; system programs started by full path. Residual: same-user code can still inject into the process or replace a per-user install | Phase 1, audit D-2/D-3/D-9/D-14 done |
| T9 | Auto-type into the wrong window | OS | Target is the window in front when the panel opens (never a leftover; not the taskbar or desktop; at most 10 minutes old), verified as foreground before every step and every character, own process excluded; Enter needs an explicit choice when no entry matches the window (ADR 0013) | Done, audit D-5/D-6/D-13 |
| T10 | Phishing via a fake branding pack | branding | The brand is built in; nothing is loaded at run time (ADR 0020) | Done |
| T11 | Malicious update | update | Authenticode + independent Ed25519 update signature | Before first release |
| T12 | Dependency compromise | supply chain | Minimal deps, `Cargo.lock`, pinned security crates, `cargo audit`/`cargo deny` in CI | Phase 1 CI |
| T13 | Server reads or alters data | sync | E2E encryption; server stores envelopes only; revisions and authors signed (see T19–T25) | Done |
| T14 | Departed member keeps access | sync | Key rotation, re-encryption, "secrets to change" report (T24) | Done |
| T15 | Command-line exposure of passwords to other processes | launchers | Avoid passwords in arguments (`sapshcut -pw`); prefer scripting/credential APIs | Phase 4 |
| T16 | Lost master password | user | Recovery key (ADR 0009); clear warnings | Done |
| T16a | Retired password or recovery key used with an old copy of the file | disk | Password change and recovery re-key the vault (new vault key, items re-wrapped, new recovery key, Hello slot removed) in one transaction (ADR 0004 amendment) | Done (audit A-2) |
| T16b | Share package overwrites items it should not reach | import | Package updates by id are confined to the chosen import target; imports are one transaction and validated like editor input (ADR 0014) | Done (audit A-1, A-10, A-12) |
| T17 | Hello slot abused on a copied vault | disk | TPM-bound, non-exportable Hello key; signature never stored; slot useless elsewhere; prompts only on user openings; a password change removes the slot (ADR 0015) | Done; same-user residual risk accepted (see below) |
| T18 | A window imitates a matched login window (title or name) | OS | Window matching only selects an entry; typing still needs the user's Enter; rules are hints, never authorization (ADR 0016) | Done |
| T19 | Server adds a fake member or changes roles, or builds its own vault around a real invite | sync | Membership ops signed by admins, replayed and validated by every client from genesis; invite codes carry the vault's genesis anchor (ADR 0017, audit B-3) | Done |
| T20 | Server swaps a member's public key | sync | Keys enter the log only through a `Join` co-signed with the invite secret, or a device certificate signed by the identity | Done |
| T21 | Server serves forged, stale or forked state | sync | Hash chain, per-item revisions and author signatures; records and grants name their log head, so a fork is detected once objects cross between members (fork consistency; a server can still freeze or split members who never exchange objects, accepted); refused objects keep the last good state | Done (limit documented) |
| T22 | Viewer, demoted or removed member forges entries | sync | The server accepts a write only from a member who may write it *now*; server and clients judge every record by the author's role and scope at the log position it names (so an edit made just before leaving is kept), both units for a move, newer revision and position, signature; demotion, removal and smaller scopes make the units stale, and the admin rotation re-signs every record at a newer position, after which backdated records are refused, also as a new revision of an item the device already holds (audit B-1, B-2, R1-1, R3-2). Residual: until that repair ran, a former member colluding with the server can inject records signed at a position where they still had the right | Done (residual documented) |
| T22a | Member delivers a key of their own to another member or invite | sync | Every unit key is committed in the signed log (`Genesis`, `AddUnit`, `Rotate`); a delivered key that does not match is refused, and the server keeps one grant per granter so a bad grant cannot hide the real one; only a user's own and current admins' grants count as delivered, so a unit creator's bad grant does not stop others from delivering (audit R1-3, R3-7) | Done |
| T23 | Leaked invite code | sync | One-time, expiring codes; joins visible to admins; removal with re-keying | Done |
| T24 | Removed member reads new content | sync | New unit key epoch, every record re-encrypted with fresh item keys, server keeps only the latest revision; interrupted rotations finished by any admin device; a departing admin's pending invites lapse; removed device wipes its copy after verifying the signed removal (audit B-7, B-10) | Done |
| T25 | Server operator reads data | sync | Only ciphertext on the server; vault, unit, entry and member names encrypted; visible metadata: vault ids, member public keys, sizes, timings | Done |
| T26 | Corporate TLS inspection or proxy | sync | OS trust store and system proxy are honored; content is end-to-end encrypted regardless of TLS | Done |
| T27 | Server deletes local copies by claiming a removal | sync | Copies are deleted only after a verified signed `Remove` or `DeleteVault`; otherwise "access lost" and the copy is kept (audit B-5) | Done |
| T28 | Malicious server relays a login to another server, or deletes vaults with a session | sync | Device key per server and identity, login signs the server address , vault deletion only as a signed log entry (audit C-3) | Done |
| T29 | Anonymous or member denial of service on the server | sync | The server limits registration, logins, devices, quotas and request times (documented with the server); the client caps paged reads, checks progress and uses checked arithmetic on server-supplied revisions (R1-10, R3-5, R3-6) | Done |
| T30 | Item planted with another vault's item id | sync | Ids found in more than one vault are refused for copy, auto-type and delete (audit B-8) | Done |

## Accepted risks

- Plaintext metadata listed in T2 (needed for sync and integrity).
- An attacker who can write the vault file can delete items or roll an item back to an
  older, previously valid row (revision + envelopes together). Mixing parts of rows,
  altering revisions or flipping bits is detected (smoke tests `vault.integrity`).
  Phase 3 adds signed vault-level manifests to detect rollback and deletion.
- TOTP stored next to the password weakens 2FA to one factor for that system; the UI
  warns and lets the user choose (Phase 2).
- Unauthenticated row columns: a file writer can still delete rows or roll whole rows
  back; a revived tombstone is recognized and a stripped secrets column is reported
  (audit A-8). A row whose payload is genuinely damaged still makes listing fail, so
  tampering is never silently hidden.
- Windows Hello (ADR 0015): if unpackaged apps share a credential scope, same-user code
  could request the signature and the user might approve the prompt; one approval yields
  an unlock secret until Hello is re-enrolled or the password changes. Hello is off by
  default (audit A-9, D-17).
- Modern Standby: the suspend notification may arrive late or not at all on some S0ix
  systems; the screen-lock and wake-gap checks remain as fallbacks (audit D-7).
- A custom data directory (`KW_DATA_DIR`, development and CLI only since 0.9.0) inherits
  its folder's permissions; no owner-only ACL is set (audit A-11).
- Debug builds keep the development overrides (`KW_DATA_DIR`,
  WebView2 remote debugging for `tools/ui-review`); only release builds are shipped.
- Shared vaults (audit 2026-11): the admins' change report is server-reported except for
  lines marked verified (B-11); admin-only export of a shared vault is UX policy, since
  every member can read what their scope holds (B-12); scoped members see the vault-wide
  record cursor and the grant index (C-15); a member can tell when a unit they cannot
  read changes. The server sees member public keys, sizes and timings (T25).
- Shared vaults (verification R1): the R1-1 rule is a deliberate trade-off between not
  losing a departing member's last edits and the B-1 attack; with an honest server the
  attack is impossible, with a colluding server it is limited to the window before an
  admin device repairs the units (T22). The daily member quota and the admins' reserve
  never block leaving (R1-8). Key commitments are SHA-256 of 256-bit random keys and
  reveal nothing.
