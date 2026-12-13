# 0004. Cryptography and key hierarchy

- Status: Accepted
- Date: 2026-11-25

## Context

KeyWay stores credentials for many systems. Phase 3 adds team sharing and an end-to-end
encrypted sync server, so the key hierarchy must support sharing and rotation from day 1.
We never invent cryptographic primitives or constructions where a standard one exists.

## Decision

### Primitives (algorithm suite 1)

| Purpose | Algorithm | Crate |
|---|---|---|
| Password-based KDF | Argon2id (v0x13) | `argon2` |
| Key derivation / domain separation | HKDF-SHA-256 | `hkdf`, `sha2` |
| Authenticated encryption | XChaCha20-Poly1305 (192-bit random nonces) | `chacha20poly1305` |
| Randomness | OS CSPRNG | `getrandom` |
| Key agreement (Phase 3) | X25519 | `x25519-dalek` |
| Signatures (branding packs, updates) | Ed25519 | `ed25519-dalek` |

All secrets in memory are held in types that zeroize on drop and never print their
content through `Debug`/`Display`.

### Key hierarchy

```
master password --Argon2id(salt, params)--> master key
                                              | HKDF(info = "keyway/v1/kek/password")
                                              v
                                       password KEK --wraps--> VAULT KEY (random 256-bit)
recovery key (random 256-bit) --HKDF--> recovery KEK --wraps--^        |
Windows Hello / TPM key (Phase 1) -------------------wraps-----^        | wraps
                                                                        v
                                                      ITEM KEY (random 256-bit, per entry)
                                                                        | encrypts
                                                                        v
                                        entry payload (name, fields, secrets, metadata)
```

- The vault key is never derived from the password, so several unlock methods can
  coexist and items never need re-encrypting. Changing the password or recovering still
  replaces the vault key (re-wrapping the item keys, not the items; see the amendment
  below), so a retired credential plus an old copy of the file cannot read newer data.
- Every entry has its own item key. Sharing an entry or a collection (Phase 3) means
  re-wrapping item keys or a collection key to a recipient's X25519 public key, without
  touching other entries.
- Every encryption binds its context through AEAD associated data (vault id, item id,
  key purpose, format version), so ciphertexts cannot be swapped between slots.

### Envelope

Every ciphertext is stored as a self-describing envelope:
`version (1 byte) | suite (1 byte) | nonce (24 bytes) | ciphertext | tag (16 bytes)`.
See `docs/spec/vault-format.md`.

### KDF parameters

Default: m = 64 MiB, t = 3, p = 4. Minimum accepted: m = 19 MiB, t = 2, p = 1 (OWASP
recommendation). Maximum accepted: m = 4 GiB, t = 64, p = 64 (prevents a malicious vault
file from exhausting memory). Parameters are stored per vault and can be raised later
(re-wrap only). Share packages from other people are capped tighter: m <= 256 MiB,
t <= 10, p <= 8. Argon2 runs with the `zeroize` feature in a caller-owned, fallibly
allocated block buffer that is wiped after use.

### Amendment (0.9.0, security audit A-2, A-3, A-5)

A password change or a recovery **re-keys** the vault: a new vault key, every item key
and app-data value re-wrapped under it, new password and recovery slots, Hello slot
removed, all in one SQLite transaction. Re-wrapping only the vault key (the original
design) left the vault key unchanged forever, so a retired password or recovery key plus
any older copy of the file (backups, OneDrive history) could unwrap it and read every
later version of the vault. The cost is O(number of items) small envelopes. Because the
recovery key itself is never stored, a password change also issues a new recovery key,
shown once like at setup.

## Consequences

- Golden vectors (`tests/golden/kw-crypto/`) freeze the exact composition; any change to
  derivation or envelope layout fails CI unless a new suite/version is introduced.
- Algorithm agility is explicit: a new suite id, never a silent change.
- Losing the master password *and* the recovery key makes the data unrecoverable
  (ADR 0009).

## Alternatives considered

- **AES-256-GCM:** fine with hardware support, but 96-bit nonces make random nonces risky
  at scale; XChaCha20-Poly1305 removes nonce-management concerns.
- **KeePass KDBX as native format:** good interoperability but no per-item keys or sharing
  model. Supported as import/export only.
- **libsodium bindings:** solid, but adds a C dependency; the RustCrypto crates are
  audited and pure Rust.
