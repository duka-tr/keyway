# Audit A: cryptography and personal vault

Auditor: automated security review (Claude), authorized internal audit
Date: 2026-11-29
Commit: `de6e335`

## Scope covered

- `crates/kw-crypto`: all modules (`ad`, `envelope`, `kdf`, `keys`, `ids`, `recovery`, `wrap`, `lib`)
- `crates/kw-vault`: `vault.rs`, `store.rs`, `model.rs`, `error.rs`; `window.rs` (only the matcher's complexity); existing tests `golden`, `smoke`, `tamper`
- `crates/kw-app/src/transfer.rs` (`.kwx` package, CSV export/import)
- `crates/kw-app/src/lib.rs`: create, unlock, Hello enable/unlock/disable, recover, reset_vault, change_password, export/import, `dto.rs` for secret-bearing DTOs
- `crates/kw-platform/src/hello.rs`, `kw-platform/src/lib.rs` (data dir)
- `apps/desktop/src-tauri/src/transfer.rs` and the vault commands in `commands.rs` (only how they call the session)
- Specs: `docs/spec/vault-format.md`, ADR 0004, 0005, 0009, 0014, 0015, `docs/security/threat-model.md`
- Dependency source checked: `argon2 0.5.3` (zeroization behavior)

Out of scope: team/sync (`team.rs`, `kw-sync`, `kw-protocol`), clipboard, auto-type, webview.

## Method

1. Read every line of the listed code, checking it against the spec and the threat model.
2. Ran the existing tests: `cargo test -p kw-crypto -p kw-vault -p kw-app`. All passed (kw-crypto 33, kw-vault 32, kw-app 30; 2 ignored golden-regeneration tests).
3. Wrote proof-of-concept tests, not committed:
   - `crates/kw-app/tests/audit_poc.rs`: `poc_package_overwrites_unrelated_item_by_id`, `poc_csv_unguard_corrupts_quote_prefixed_values`, `poc_csv_memory_amplification`, `poc_kwx_kdf_cost` (ignored, slow)
   - `crates/kw-vault/tests/audit_poc.rs`: `poc_rotated_recovery_key_still_decrypts_current_vault`, `poc_secrets_column_drop_is_silent`, `poc_tombstone_flip_breaks_whole_listing`
   - Peak memory was measured by polling the test process's `PrivateMemorySize64` from PowerShell. The workspace forbids `unsafe`, so a counting allocator could not be used.

## Summary

| ID | Severity | Title |
|---|---|---|
| A-1 | Medium | A share package can overwrite or destroy any existing item whose id it knows, outside the import target |
| A-2 | Medium | Rotating the recovery key or password never rotates the vault key: a retired credential plus any old file copy still decrypts current data |
| A-3 | Low | `.kwx` KDF bounds let a hostile package force 4 GiB × 64 passes (about 5–6 min, may abort the process) |
| A-4 | Low | CSV import uses about 190× its input size in memory (16 MiB → about 3 GiB); the 64 MiB cap allows about 12 GiB |
| A-5 | Low | Argon2 working state (H0, final block, 64 MiB of blocks) is never zeroized: the `zeroize` feature is off |
| A-6 | Low | Zeroization and `Debug` gaps for secrets in the app layer (recovery key `String`, `EntryInput.secrets`, `TransferItem` Debug) |
| A-7 | Low | CSV formula guard does not round-trip: a value beginning `'=`, `'+`, `'-` or `'@` loses its quote on re-import |
| A-8 | Low | Some row fields are not authenticated: a dropped `secrets` column goes undetected, and one flipped tombstone breaks `list()` for the whole vault |
| A-9 | Low/Info | Windows Hello: the deterministic signature is a permanent unlock secret that any same-user process can request; `AllowSetForegroundWindow(ASFW_ANY)` |
| A-10 | Info | Import is not transactional: a mid-way failure (for example nesting > 64) leaves a partial import or partial updates |
| A-11 | Info | Non-atomic create and recover; no ACL hardening for a custom `KW_DATA_DIR` |
| A-12 | Info | Package import skips the `EntryInput` validation (rule length, reserved keys, sizes) |

---

## Findings

### A-1: A share package can overwrite or destroy unrelated existing items by id

- **Severity:** Medium (confidence: high, PoC)
- **Location:** `crates/kw-app/src/lib.rs:548-565` (`import_items`), `crates/kw-app/src/transfer.rs:43-46` (`TransferItem.id`), `crates/kw-app/src/transfer.rs:259-288` (`from_transfer`)

**Description.** For each package item with an `id`, `import_items` runs `v.get(&id)`. If an item with that id and the same kind exists anywhere in the receiver's vault, it calls `v.update()` with the package's name, fields, notes, window rules, policy and secrets. The parent is kept, so the change lands outside the import target the user picked. `from_transfer` always returns `Some(secrets)` for entries, so the stored secrets are replaced wholesale. With `secretPolicy: "never"` or an empty `secrets` map, they are deleted. `secure_delete=ON` then makes the old envelope unrecoverable. The import summary only shows the count `updated: N`.

ADR 0014 accepts that "whoever can send a package for an item they received can also update it". The attack is broader than that:
- The attacker only needs the **id**, not the item. Ids leak in clear inside every package the victim ever exported (`id` field), and as plaintext `item_id` in the vault file and its backups.
- The attacker can target items the victim created and never shared, as long as the id is known. An exported folder reveals the ids of every item in it, and those items are the victim's own originals.
- A stale package re-sent later rolls items back to old values, including old passwords.
- ADR 0014 still says "Importing re-creates the folder tree under a target folder with fresh item ids", which contradicts the 0.7 behavior.

**Attack scenario.** Bob exports customer folder "ACME" to Mallory, a former colleague or any recipient. Later Mallory sends Bob "ACME-update.kwx" with the same ids, a changed `url` field (`https://acme.evil.example`), changed window rules and `secretPolicy: never`. Bob imports into "Inbox". His original "ACME PROD" entry in "Customers" is silently renamed and repointed, and its stored password is destroyed. Bob may then follow the phishing URL and type the password from memory or from another source.

**Evidence.** `poc_package_overwrites_unrelated_item_by_id`:
```
summary: ImportSummary { folders: 0, entries: 0, updated: 1 }
victim after import: name=Harmless new entry parent=Some("<Customers id>") fields=[username=bob, url=https://acme.evil.example] secret_keys=[]
```

**Recommended fix.**
- Only let a package update items that were **created by importing** a package. Record the provenance in the payload, for example `origin: {package_item_id, sender_fingerprint}`. Never use a raw package id as a local id; derive the local id as `H(origin-namespace || package id)` so a package cannot address local items.
- Show a per-item preview (old → new, with secret changes highlighted) and ask for confirmation before any update.
- Never delete stored secrets on an update unless the user confirms. Merge them instead of replacing.
- Optionally limit updates to the chosen target subtree.
- Fix ADR 0014's contradictory sentence.

### A-2: Rotating the recovery key or password does not revoke a retired credential

- **Severity:** Medium (confidence: high, PoC; a design limitation, but the UI and docs promise revocation)
- **Location:** `crates/kw-vault/src/vault.rs:291-319` (`change_password`, `regenerate_recovery_key`), `crates/kw-app/src/lib.rs:204-213` (`recover`: "the used one is retired")

**Description.** Both operations only re-wrap the same vault key. Anyone who holds an old credential and a file copy from before the rotation can unwrap the vault key offline. The vault key never changes, so that key decrypts every later version of the vault, including items added after the rotation.

Old copies are common in the threat model's own adversary 1: OneDrive or SharePoint version history, backups, synced folders. The doc comment "the previous one stops working" only holds for the current file.

**Attack scenario.** A printed emergency kit (recovery key) is lost or stolen. The user regenerates the recovery key and believes the old one is dead. The finder obtains any old backup of the vault and the current file, for example from the same OneDrive account. Every current secret is exposed. A leaked master password followed by a password change works the same way.

**Evidence.** `poc_rotated_recovery_key_still_decrypts_current_vault`. The old recovery slot, read from a backup, is transplanted into a copy of the current file. The retired key then opens it and reveals a secret added after the rotation:
```
secret added after rotation, read with the retired recovery key: Some("after-rotation")
```

**Recommended fix.** When the user regenerates the recovery key, recovers, or changes the password after a suspected compromise (at least as an option), **rotate the vault key** in a single SQLite transaction:
1. Generate a new vault key.
2. Re-wrap every item key: these are small envelopes, so this is O(n) and cheap.
3. Re-seal `app_data`.
4. Re-wrap the password and recovery slots.
5. Drop the Hello slot, or require re-enrolment.

Document the residual risk if rotation stays optional.

### A-3: Hostile `.kwx` KDF parameters allow a long CPU and memory DoS, possibly a process abort

- **Severity:** Low (confidence: high, measured)
- **Location:** `crates/kw-crypto/src/kdf.rs:436-444` (bounds), `crates/kw-app/src/transfer.rs:153-164` (`decode_package`), `apps/desktop/src-tauri/src/transfer.rs:231-258`

**Description.** Threat-model item T4 says the bounds stop a hostile file from exhausting memory or CPU, but the accepted maximum is `m = 4 GiB, t = 64, p = 64`. Argon2 always runs before authentication, which is unavoidable. `argon2 0.5.3` allocates `vec![Block; m]` infallibly, so on a machine whose commit limit is below 4 GiB the allocation aborts the whole process. Lanes are computed sequentially (no `parallel` feature), so `p = 64` gives no speed-up.

**Evidence.** `poc_kwx_kdf_cost`:

| Parameters | Time | Peak private memory |
|---|---|---|
| 256 MiB, t=2 | 0.52 s | |
| 1 GiB, t=2 | 2.63 s | about 1 GiB |

Extrapolated to 4 GiB with t=64: about 2.63 s × 4 × 32 ≈ 335 s per attempt, holding 4 GiB. Each retry with another password repeats it, and several concurrent attempts (async commands) multiply the memory.

**Scenario.** An attacker emails a `.kwx`. Each import attempt freezes the import for minutes and commits 4 GiB; on smaller machines the app may abort.

**Recommended fix.**
- Use separate, tighter bounds for untrusted packages, for example `m ≤ 1 GiB`, `t ≤ 10`, `p ≤ 8`, or at most 4× the DEFAULT cost.
- Allocate the Argon2 memory fallibly (`Vec::try_reserve_exact`, then `hash_password_into_with_memory`).
- Consider the same cap for vault files: there the attacker already has write access, so this is low priority.

### A-4: CSV import memory amplification

- **Severity:** Low (confidence: high, measured)
- **Location:** `crates/kw-app/src/transfer.rs:477-522` (`parse_rows`), `transfer.rs:526-543`; `apps/desktop/src-tauri/src/transfer.rs:242-245`

**Description.** `parse_rows` builds the complete `Vec<Vec<String>>` before any limit is applied:
- Every separator allocates a `String` header of 24 bytes.
- Every newline allocates a row `Vec` and a `String`.
- Vector doubling adds up to 2× transient memory.

`MAX_IMPORT_ITEMS` is checked only after parsing, and the blank-row `retain` runs only after the whole structure exists. Separately, the desktop command calls `std::fs::read` on the whole picked file **before** comparing its length to `MAX_IMPORT_BYTES`.

**Evidence.** `poc_csv_memory_amplification`: a 16 MiB CSV of `,` and a 16 MiB CSV of `\n` gave a peak private memory of **3049 MiB**. At the allowed 64 MiB, that extrapolates to about 12 GiB, which means an OOM abort on typical laptops.

**Scenario.** A malicious CSV, handed over as "customer password list" (adversary 4), crashes the app on import.

**Recommended fix.**
- Parse while streaming and enforce limits as you go: rows ≤ `MAX_IMPORT_ITEMS + 1`, columns per row ≤ 256 (for example), cell length ≤ 64 KiB.
- Drop empty rows at once instead of storing them.
- Check `fs::metadata(path).len()` before reading, or read through `take(MAX + 1)`.
- Consider a lower byte cap for CSV.

### A-5: Argon2 internal state is not zeroized

- **Severity:** Low (confidence: high for the stack residue; medium for the heap residue, because Windows likely decommits large frees)
- **Location:** `Cargo.toml:24` (`argon2 = { default-features = false, features = ["alloc"] }`, without `zeroize`), `crates/kw-crypto/src/kdf.rs:519-523`

**Description.** In `argon2 0.5.3`, `initial_hash` (H0) and the final `blockhash`/`blockhash_bytes` are zeroized only under `#[cfg(feature = "zeroize")]` (`argon2/src/lib.rs:322`, `:501`). The 64 MiB `blocks` vector allocated by `hash_password_into` is dropped without wiping in every configuration. Either H0 or the final block is enough to recompute the master key, then the password KEK, then the vault key (from the file). The residue survives `lock()`. This weakens T5 ("secrets linger in memory") against crash dumps, hiberfil and pagefile.

**Recommended fix.**
- Enable `features = ["alloc", "zeroize"]`.
- Call `hash_password_into_with_memory` with a caller-owned block buffer that is zeroized after use (`Block` implements `Zeroize` with the feature).
- Do the same in `derive_master_key` for the share key.

### A-6: Zeroization and Debug gaps for secrets in the app layer

- **Severity:** Low (confidence: high)
- **Location:**
  - `crates/kw-app/src/lib.rs:142`, `:212`: the recovery key text is returned as a plain `String` (`to_text().to_string()` throws away the `Zeroizing`) and then serialized over IPC.
  - `crates/kw-app/src/dto.rs:104`: `EntryInput.secrets: Option<BTreeMap<String, String>>`, cloned at `lib.rs:587` and `:805`, never wiped.
  - `dto.rs:81` (`EntryInput`) and `transfer.rs:37` (`TransferItem`) both `#[derive(Debug)]`. `Zeroizing<String>`'s Debug prints the value, so any future `{:?}` log or error context prints passwords.

**Recommended fix.**
- Use `Zeroizing<String>` (serde is supported with the `zeroize/serde` feature already enabled) for `EntryInput.secrets` and for the returned recovery text. Tauri's `String` return can be wrapped in a newtype that zeroizes after serialization.
- Give both types a custom `Debug` that redacts values.
- Avoid the `.clone()` calls.

### A-7: CSV formula guard does not round-trip values that begin with an apostrophe

- **Severity:** Low (confidence: high, PoC)
- **Location:** `crates/kw-app/src/transfer.rs:369-382` (`guard` / `unguard`)

**Description.** `guard` adds `'` only when a value starts with `= + - @ \t \r`. `unguard` removes a leading `'` whenever the next character is in that set. A genuine value `'=Pw1` is exported unchanged, because it starts with `'`, and then imported as `=Pw1`. Passwords, usernames and notes are silently changed during a CSV migration, and the user only notices at login time.

**Evidence.** `poc_csv_unguard_corrupts_quote_prefixed_values`:
```
exported cell -> imported password: "=Pw1"
```

**Recommended fix.** Treat `'` as a guarded leading character too: if the value starts with any of `= + - @ \t \r '`, prefix one `'`. On import, strip exactly one leading `'` only if the next character is in that same set, including `'`. Also apply the guard to header cells consistently, or skip unguard for headers.

### A-8: Unauthenticated row fields: silent secret loss and whole-vault breakage from one bit

- **Severity:** Low (confidence: high, PoC; partly inside the accepted deletion and rollback risk, but contradicts the "never silently accepted" claim in the tamper tests)
- **Location:** `crates/kw-vault/src/vault.rs:579-582` (`decrypt_secrets` accepts NULL), `vault.rs:444-458` (`list` fails as a whole), `store.rs:121` (`deleted` unauthenticated)

**Description.**
1. Setting `item.secrets = NULL` returns empty secrets with no error, although the authenticated payload still lists `secretKeys: ["password"]`. A file writer can strip secrets selectively without touching any envelope, which the AEAD design would otherwise detect.
2. `deleted` is not in any AD. Flipping one tombstone to `deleted = 0` makes its empty payload fail JSON parsing, and `list()` then returns `Corrupt` for the **entire** vault. Items, search and window matching are all unusable from the UI until the file is hand-repaired.

**Evidence.** `poc_secrets_column_drop_is_silent`:
```
secret_keys in payload: ["password"]; revealed secrets empty: true
```
`poc_tombstone_flip_breaks_whole_listing`:
```
list() after flipping one tombstone: Some(Corrupt("item payload is not valid"))
```

**Recommended fix.**
- In `decrypt_secrets`, return `Corrupt` if `meta.secret_keys` is non-empty and the envelope is missing. This needs the decrypted meta, which callers already have.
- Recognize an authenticated empty payload as a tombstone (skip it), or bind the deleted state into the payload AD.
- Make `list()` resilient: skip and report individually corrupt rows instead of failing all of them.

### A-9: Windows Hello: a static unlock secret obtainable by same-user code

- **Severity:** Low/Info (confidence: medium. Whether unpackaged Win32 apps share one `KeyCredentialManager` scope was not verified on a device.)
- **Location:** `crates/kw-platform/src/hello.rs:225-246` (`sign`), `hello.rs:142-145` (`AllowSetForegroundWindow(ASFW_ANY)`), `crates/kw-app/src/lib.rs:953-956` (credential name)

**Description.**
- What is stored where: the TPM-bound RSA key is in the user's NGC container, named `keyway-vault-<vault id hex>`. The vault file stores `0x02 || salt` and the wrapped vault key. The signature is not stored. Another Windows user cannot use the credential, and a copied file is useless elsewhere (T17 holds).
- Same-user malware (adversary 2) can read the vault id and salt in plaintext, call `KeyCredentialManager.OpenAsync(name)` and `RequestSignAsync(challenge)`, and trigger a Windows Security prompt that does not name the requesting app. If the user approves, for example because it appears just as they open the panel, the malware gets the deterministic signature. That signature is a **permanent** offline unlock secret for every present and future copy of this vault until Hello is re-enrolled, and A-2 makes this worse. ADR 0015's "cannot complete it without the user" holds, but one approval is enough forever.
- `AllowSetForegroundWindow(ASFW_ANY)` lets any process steal the foreground during the prompt window, which helps spoofed dialogs.

**Recommended fix.**
- Document this in ADR 0015 and in the threat model.
- After each successful Hello unlock, re-enrol with a fresh salt. This costs a second prompt, so it could be done on a schedule.
- Call `AllowSetForegroundWindow` with the credential host's PID, found through `FindWindowW` and then `GetWindowThreadProcessId`, instead of `ASFW_ANY`.
- Keep Hello off by default, as it is now.

### A-10: Import is not transactional

- **Severity:** Info (confidence: high, by reasoning)
- **Location:** `crates/kw-app/src/lib.rs:533-580`; `crates/kw-vault/src/vault.rs:593-611` (`MAX_DEPTH`)

**Description.** Every insert and update is a separate autocommit. A package nested more than 64 folders deep (accepted by `check_structure`), a disk error, or a policy error part-way through returns an error after earlier items were already inserted or **updated**, as in A-1. Importing 100k items also means 100k fsyncs.

**Fix.** Expose a transaction on `Vault` (`conn.transaction()`) and run the whole import in it. Also check depth in `check_structure`.

### A-11: Non-atomic create and recover; data-dir ACL

- **Severity:** Info
- **Location:** `crates/kw-vault/src/vault.rs:98-104`, `crates/kw-app/src/lib.rs:204-213`, `crates/kw-platform/src/lib.rs:23-36`

**Description.**
- `Vault::create` sets the pragmas and creates the file before the schema transaction. A crash in between leaves a file that cannot be opened, and `create_vault` then refuses with `VaultExists`, so the user must delete it by hand.
- `recover` performs `change_password` and `regenerate_recovery_key` as two commits, and the new recovery key is committed before it reaches the user. If the IPC or UI fails, the new key is lost; the user still has the new password, so there is no lockout.
- `KW_DATA_DIR` (portable installs) can point to a directory such as `C:\Keyway`, which inherits `Authenticated Users: Modify` from the default ACL. Other local users could then copy the vault (offline brute force), delete it or roll it back. No explicit ACL is set.

**Fix.**
- Create the vault at a temporary path and rename it, or wrap the pragmas in the transaction.
- Run the two recover writes in one transaction.
- Optionally set an owner-only DACL on the data directory.

### A-12: Package import skips DTO validation

- **Severity:** Info
- **Location:** `crates/kw-app/src/transfer.rs:259-288`

**Description.** `from_transfer` filters window rules by `is_usable` and count, but not by `MAX_WINDOW_RULE_CHARS`; the CSV path checks it at `transfer.rs:341`. Names, fields, notes and reserved keys (`password` and `name` as visible fields, `dto.rs:122`) are unbounded or unchecked. The window matcher is linear, so this is not a security issue, but invariants differ between the UI path and the import path.

**Fix.** Route imported items through the same validator as `EntryInput`.

---

## Checked, no issue

- **Nonces.** Every production `seal` uses 24 random bytes from `getrandom` (OS CSPRNG). XChaCha's 192-bit nonce makes collisions negligible. `seal_with_nonce` is `#[doc(hidden)]` and used only by golden tests.
- **Envelope.** The header (version, suite) is authenticated as an AD prefix. The parser rejects length < 42 and unknown version or suite, and cannot panic: `plaintext_len` is safe because of the MIN_LEN check. The tag is verified before decryption, in constant time, by the `chacha20poly1305` crate.
- **AD binding.**
  - Length-prefixed, so encodings are unambiguous.
  - Slots bind (vault id, kind).
  - Item keys bind (vault id, item id).
  - Payload and secrets bind (vault id, item id, revision) under different purposes, so they cannot be swapped with each other, across items, across revisions or across vaults (`tamper.rs` plus my reading).
  - `app_data` binds (vault id, name).
  - Whole-row rollback is an accepted risk in the threat model.
- **HKDF separation.** The labels `kek/password`, `kek/recovery`, `kek/hello` and `key/share` are distinct. Argon2 output is never used directly as a key. The share key uses a fresh salt per package.
- **KDF validation order.** `validate()` runs before Argon2 for vault slots, `.kwx` and create/change. The per-lane memory check is present, and the `decode_kdf` blob length is checked exactly.
- **Recovery key.**
  - 256-bit CSPRNG key, with a domain-separated 24-bit SHA-256 checksum.
  - Crockford Base32 encodes 35 bytes as exactly 56 characters.
  - The parser maps O/I/L, rejects U and non-ASCII, and checks the exact length.
  - The checksum is compared in non-constant time, but it is a public function of the key the user already typed, so nothing leaks.
- **`SecretKey`, `SecretBytes`, `Secrets`, `RecoveryKey`.** They are zeroized on drop, and their Debug output is redacted.
- **Item keys.** The item key stays the same across revisions, and the random nonce makes that safe.
- **Password change atomicity.** `replace_slot` is a single `UPDATE` (atomic under WAL). A crash leaves either the old or the new slot. `set_hello_slot` (DELETE then INSERT) can at worst lose the Hello slot, and the password still works.
- **SQL injection.** All values are bound parameters. The only `format!` interpolates the constant `ROW_COLUMNS`.
- **Plaintext on disk.** Only envelopes, ids, revisions, timestamps and the flag are written. WAL, journal and temp files therefore hold only ciphertext (`smoke_vault_no_plaintext_on_disk`). `secure_delete=ON` is set on every connection, and the vault returns to DELETE journal mode on lock. `reset_vault` removes `-wal`, `-shm` and `-journal`.
- **Unlock paths.** Password, recovery and Hello each map AEAD failure to a typed error without telling a wrong key apart from tampering. The `.kwx` decrypt maps every failure to `WrongSharePassword` or `InvalidImport`.
- **`.kwx` structure.**
  - Outer JSON uses `deny_unknown_fields`.
  - Only version 1 is accepted, so there is no downgrade path.
  - The salt must be exactly 16 bytes.
  - The AD includes the version.
  - `check_structure` enforces unique refs, parents before children, folder-only parents, non-empty names and ≤ 100k items.
  - `id` strings are parsed strictly (32 hex characters).
  - A package item can never change an existing item's kind.
- **CSV export guard** covers `= + - @ \t \r` for every cell, including folder paths and custom headers. Quotes are doubled, and every cell is quoted. (See A-7 for the round-trip gap.)
- **CSV parser robustness.** It never panics on malformed quotes: an unterminated quote swallows the rest of the file, with no crash. The fallback decoding is Windows-1254.
- **Master-password re-check for CSV export, change_password and reset_vault** opens a second connection. Its `Drop` tries `journal_mode=DELETE`, which fails silently while the main connection is open. This is harmless.
- **Hello enrolment** signs twice and refuses if the signatures differ. The signature is hashed and run through HKDF, never stored. `disable_hello` deletes both the slot and the credential.
- **Hello key isolation.** Credentials are per user and TPM-bound, so another local Windows user cannot use them.

## Artifacts (not committed)

- `crates/kw-app/tests/audit_poc.rs`
- `crates/kw-vault/tests/audit_poc.rs`
