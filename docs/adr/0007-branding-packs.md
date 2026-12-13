# 0007. Branding packs (white-label)

- Status: Superseded by [0020](0020-built-in-brand.md)
- Date: 2026-11-25

## Context

The product may be sold to enterprises under their own name. Product name, tagline,
vendor, logo and colors must be replaceable without a code change.

## Decision

- A branding pack is a directory with `branding.json` (schema-versioned) and assets.
- The default pack (`branding/default`, brand **Keyway**) is compiled into the binary.
- An override pack can be supplied by enterprise policy (Phase 1: a machine-wide policy
  path; development: the `KW_BRANDING_DIR` environment variable).
- Branding affects presentation only. It never changes data paths, file formats,
  protocol identifiers or security behavior (ADR 0002).
- Because a password manager's UI is a phishing target, non-default packs must be
  **signed** (Ed25519) by a key trusted through policy before release builds accept them.
  The schema reserves this now; enforcement lands before the first enterprise release.

## Consequences

- Validation is strict: unknown fields rejected, lengths limited, colors validated,
  control characters forbidden, an English tagline required as the fallback.
