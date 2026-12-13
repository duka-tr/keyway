# 0002. Naming: `keyway`, `kw`, brand separation

- Status: Accepted
- Date: 2026-11-25

## Context

Technical identifiers (crate names, data directories, registry keys, file extensions,
CLI names, API paths) are effectively permanent: changing them means migrating user data.
Brand names change with marketing, resellers and enterprise white-labelling.

## Decision

- Technical name: `keyway`. Abbreviation and crate prefix: `kw` (`kw-crypto`, …).
- CLI binary: `kw`.
- Vault file extension: `.kwvault`.
- Per-user data directory: `%APPDATA%\Keyway` on Windows (derived from the technical
  name, *not* from the branding pack, so that rebranding never moves data).
- Default brand: **Keyway**. Every user-visible product name, tagline, vendor name, logo
  and color comes from the active branding pack (ADR 0007), never from code.

## Consequences

- Code must never contain the literal brand name in user-visible strings; it uses the
  `-product-name` Fluent term (ADR 0006).
- Before any public release a trademark search for "Keyway" is required. Changing the
  default brand later costs one branding pack, not a migration.
- `kw` collides with the Linux tool *kworkflow*; revisit when Linux support starts.
