# Vault format specification

- Crypto suite: **1** — **Frozen** (implemented in `kw-crypto`, golden vectors in
  `tests/golden/kw-crypto/`)
- Vault schema: **1** — **Draft** (implemented in Phase 1 by `kw-vault`; frozen at the
  first Phase 1 release)

Implements [ADR 0004](../adr/0004-cryptography-and-key-hierarchy.md) and
[ADR 0005](../adr/0005-vault-storage.md). Byte order is little-endian unless stated.

## 1. Primitives (suite 1)

| Name | Definition |
|---|---|
| `Argon2id(pw, salt, m, t, p)` | RFC 9106, version 0x13, output 32 bytes, no secret, no associated data |
| `HKDF(ikm, info)` | RFC 5869 HKDF-SHA-256, empty salt, output 32 bytes |
| `AEAD` | XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha), 32-byte key, 24-byte nonce, 16-byte tag |
| `random(n)` | `n` bytes from the OS CSPRNG |

## 2. Associated data encoding

Associated data (AD) is built from an ASCII *purpose* string and zero or more binary
components, each length-prefixed so that no two different inputs encode equally:

```
AD = len32(purpose) || purpose || len32(c1) || c1 || ... || len32(cn) || cn
len32(x) = byte length of x as u32 little-endian
```

Purposes defined by suite 1:

| Purpose | Components | Used for |
|---|---|---|
| `keyway/v1/wrap/vault-key` | vault id (16 B), slot kind (1 B) | Unlock slots wrapping the vault key |
| `keyway/v1/wrap/item-key` | vault id, item id (16 B) | Item key wrapped by the vault key |
| `keyway/v1/item/payload` | vault id, item id, revision (u64) | Item payloads (non-secret metadata) |
| `keyway/v1/item/secrets` | vault id, item id, revision (u64) | Item secrets (decrypted only on use) |

`keyway/v1/item/secrets` was added during Phase 1 while schema 1 was still a draft. It is
additive: no existing suite-1 output changed, and the suite-1 golden vectors are untouched.

## 3. Envelope

```
offset  size  field
0       1     version   = 0x01
1       1     suite     = 0x01
2       24    nonce     = random(24)
26      n     ciphertext
26+n    16    tag
```

- Total length is at least 42 bytes (empty plaintext).
- The AEAD associated data is `envelope[0..2] || AD`, so the header is authenticated.
- Parsers reject: unknown version, unknown suite, length < 42.

## 4. Key derivation

### 4.1 Master password

```
pw_bytes     = UTF-8( NFC( master password ) )
master_key   = Argon2id(pw_bytes, salt, m, t, p)        # salt = random(16), stored per vault
password_kek = HKDF(master_key, "keyway/v1/kek/password")
```

Unicode NFC normalization makes the same password typed through different input methods
(e.g. composed vs decomposed Turkish/accented characters) derive the same key.

Parameter bounds — default `m = 65536 KiB, t = 3, p = 4`; accepted
`19456 <= m <= 4194304`, `2 <= t <= 64`, `1 <= p <= 64`. Values outside the bounds are
rejected *before* running Argon2 so a hostile vault file cannot exhaust memory.
Share packages (section 6) come from other people and get tighter bounds: at most
`m = 262144 KiB` (256 MiB, four times the default), `t = 10`, `p = 8`. KeyWay only ever
writes the default. Argon2's working memory is allocated fallibly and wiped after use.

### 4.2 Recovery key

```
recovery_key = random(32)
recovery_kek = HKDF(recovery_key, "keyway/v1/kek/recovery")
```

Text form (ADR 0009):

```
data     = recovery_key || SHA-256("keyway/v1/recovery-checksum" || recovery_key)[0..3]
text     = "KW1-" || groups of 7 characters of CrockfordBase32(data) joined by "-"
         # 35 bytes = 280 bits = 56 characters = 8 groups
```

Decoding is case-insensitive, ignores spaces and hyphens, maps `O→0`, `I→1`, `L→1`,
and verifies the checksum before any decryption attempt.

### 4.3 Wrapping

```
wrapped_vault_key = Envelope( AEAD(kek, vault_key, AD("keyway/v1/wrap/vault-key", vault_id, slot_kind)) )
wrapped_item_key  = Envelope( AEAD(vault_key, item_key, AD("keyway/v1/wrap/item-key", vault_id, item_id)) )
payload           = Envelope( AEAD(item_key, item_json, AD("keyway/v1/item/payload", vault_id, item_id, revision)) )
```

Slot kinds: `0x01` password, `0x02` recovery, `0x03` Windows Hello (Phase 1),
`0x10..` reserved for team keys (Phase 3).

**Re-keying.** Changing the master password and recovering with the recovery key both
generate a **new vault key** in one SQLite transaction: every `wrapped_item_key`
(tombstones included) and every app-data value (5.4) is re-wrapped under it, the password
slot gets a new salt and the new password, the recovery slot a new recovery key, and the
Hello slot is deleted (it can only be re-created with a new Hello signature). Item keys,
payloads, secrets and revisions are unchanged. Re-wrapping only the vault key would let a
retired password or recovery key, together with any older copy of the file (backups,
sync history), unwrap the unchanged vault key and read every later version of the vault.
After a re-key a retired credential opens only copies made before it. The file format
is unchanged; files written before this rule still open.

### 4.4 Windows Hello slot (kind `0x03`)

```
challenge = "keyway/v1/hello-challenge" || vault_id (16) || salt (32)
signature = WindowsHello.Sign(credential "keyway-vault-<vault id hex>", challenge)   # RSA PKCS#1 v1.5
hello_kek = HKDF( SHA-256(signature), "keyway/v1/kek/hello" )
```

The slot's `kdf` column holds `0x02 || salt (32)`; `wrapped_key` wraps the vault key under
`hello_kek` with the usual slot AD. See ADR 0015.

## 5. Vault file (schema 1 — draft)

SQLite database, extension `.kwvault`, `application_id = 0x4B574B31` ("KWK1"),
`user_version = 1`.

```sql
CREATE TABLE meta (
  key   TEXT PRIMARY KEY,   -- 'vault_id' (16-byte blob), 'suite' (integer), 'created_at' (unix s)
  value ANY NOT NULL
) STRICT;

CREATE TABLE unlock_slot (
  slot_id      BLOB PRIMARY KEY,         -- 16 random bytes
  kind         INTEGER NOT NULL UNIQUE,  -- slot kind (4.3); one slot per kind in schema 1
  kdf          BLOB,                     -- password slot only, see 5.1
  wrapped_key  BLOB NOT NULL             -- envelope (vault key)
) STRICT;

CREATE TABLE item (
  item_id      BLOB PRIMARY KEY,         -- 16 random bytes
  revision     INTEGER NOT NULL,         -- starts at 1, +1 on every change (bound into AD)
  wrapped_key  BLOB NOT NULL,            -- envelope (item key)
  payload      BLOB NOT NULL,            -- envelope (metadata JSON, 5.2); envelope of an empty plaintext for tombstones
  secrets      BLOB,                     -- envelope (secrets JSON, 5.3) or NULL
  updated_at   INTEGER NOT NULL,         -- unix seconds; needed for sync, see threat model
  deleted      INTEGER NOT NULL DEFAULT 0
) STRICT;
```

Pragmas: `secure_delete = ON` always; `journal_mode = WAL` while unlocked, switched back to
`DELETE` on lock so a locked vault is a single self-contained file.

Folders and entries are both items; their kind lives *inside* the encrypted payload. The
only plaintext metadata is: item count, revisions, modification times, approximate
payload sizes. This is accepted and documented in the threat model.

The `deleted` flag and the presence of `secrets` are not authenticated by themselves, so
readers check them against authenticated data: a payload that decrypts to an empty
plaintext is a tombstone whatever `deleted` says (it is skipped, never an error), and an
item whose metadata lists `secretKeys` but has no `secrets` envelope is reported as
corrupt instead of "no secrets".

A new vault is written under a temporary name next to the target and renamed into place
when complete, so an interrupted creation never leaves a half-written file behind.
Multi-item changes (imports, deleting a folder tree) run in one SQLite transaction.

### 5.1 KDF settings blob

`0x01 | salt (16) | memory_kib (u32) | iterations (u32) | parallelism (u32)` — 29 bytes.
Bounds (4.1) are enforced before Argon2 runs; out-of-bounds values mean a corrupt file.

### 5.2 Metadata payload (JSON)

```json
{
  "kind": "folder" | "entry",
  "name": "DEV 100",
  "parent": "<32 hex chars>" | null,
  "template": "generic" | "sap-system" | "vpn" | "web" | "rdp",   // entries
  "fields": [{ "key": "sid", "value": "D01" }, ...],                // non-secret
  "notes": "...",
  "secretPolicy": "store" | "never",
  "secretKeys": ["password", ...],                                   // names only
  "windowRules": [{ "process": "saplogon.exe", "title": "ABD*" }, ...], // optional (ADR 0016)
  "autoType": "twoStep" | "passwordOnly"                             // optional, default standard
}
```

Unknown fields are ignored on read (forward compatibility). `windowRules` is omitted when
empty; each rule sets `process`, `title` or both (at most 20 rules, 260 characters each). Folder rules: a parent must be
a live folder; cycles are rejected; only empty folders can be deleted.

### 5.3 Secrets payload (JSON)

A flat object `{ "<key>": "<value>" }`, e.g. `{ "password": "..." }`. Present only when the
item has secrets and its policy is `store`. Decrypted only when the user acts on a secret;
listing and search never decrypt it.

### 5.4 App data (table `app_data`)

Named application values encrypted with the vault key:
`value = Envelope( AEAD(vault key, bytes, AD("keyway/v1/app-data", vault id, name)) )`.
Used for the team-sync identity (`team.identity`, 64 bytes), this device's key
(`team.device`) and the key wrapping shared-vault replicas (`team.replica-key`).
The table is created on open when missing (older files).

## 6. Share package (`.kwx`, version 1)

UTF-8 JSON:

```json
{
  "format": "keyway-share",
  "version": 1,
  "kdf": { "salt": "<32 hex>", "memoryKib": 65536, "iterations": 3, "parallelism": 4 },
  "payload": "<hex envelope>"
}
```

```
key     = HKDF( Argon2id( UTF-8(NFC(share password)), salt, params ), "keyway/v1/key/share" )
payload = Envelope( AEAD(key, body_json, AD("keyway/v1/share/package", u32 version)) )
```

`body_json` = `{ "exportedAt": <unix s>, "items": [ { "ref", "id"?, "parent", "kind", "name",
"template", "fields", "notes", "secretPolicy", "windowRules"?, "autoType"?, "secrets": { key: value } } ] }`. `ref` and
`parent` are package-local numbers; parents precede children; folders nest at most 64
deep. The package KDF bounds (4.1) are checked before Argon2 runs. Unknown top-level
fields are rejected.

On import, an item whose `id` names an existing item of the same kind **inside the chosen
target folder** (anywhere when importing at the top level) updates it; every other item
is added as a new item (with the package id if that id is unused here, else a fresh one).
Imported fields, secrets and window rules meet the editor's rules (reserved or duplicate
field names, nameless secrets and oversized rules are dropped). The whole import is one
transaction.

