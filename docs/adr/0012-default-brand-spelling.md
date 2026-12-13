# 0012. Default brand spelled "KeyWay"

- Status: Accepted
- Date: 2026-11-26
- Amends: [0002](0002-naming.md) (default brand only)

## Context

The product owner prefers the camel-case spelling for the default brand.

## Decision

- The default branding pack uses `KeyWay` as product and vendor name, and the installer
  product name is `KeyWay`.
- Technical identifiers are unchanged: `keyway`, `kw`, `.kwvault`, `%APPDATA%\Keyway`
  (Windows paths are case-insensitive; the data directory never follows branding).

## Consequences

- Only the branding pack, `tauri.conf.json` and tests asserting the default brand change.
