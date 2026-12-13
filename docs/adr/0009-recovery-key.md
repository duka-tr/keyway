# 0009. Recovery key, no backdoor

- Status: Accepted
- Date: 2026-11-25

## Context

Zero-knowledge encryption means a forgotten master password cannot be reset by us.

## Decision

- At vault creation the user receives a random 256-bit **recovery key**, shown once and
  offered as a printable "emergency kit". It wraps the vault key independently (ADR 0004).
- Text format: `KW1-` followed by Crockford Base32 groups, with a checksum so typing
  errors are detected before any decryption attempt (see `docs/spec/vault-format.md`).
- Recovering (recovery key + new master password) and changing the master password
  re-key the vault (ADR 0004 amendment) and issue a **new** recovery key, shown once. The
  previous recovery key stops working, also against older copies of the file, which is
  what users expect after "my emergency kit was lost". The new key is committed before
  it reaches the screen; if the UI fails at that moment the user still knows the new
  password, so this cannot lock anyone out.
- There is no vendor backdoor and no escrow. In Phase 3, organizations may opt into
  administrator recovery, which is an explicit, auditable additional wrap.

## Consequences

- Losing both the master password and the recovery key loses the vault. The UI must say
  so plainly, in every locale.
