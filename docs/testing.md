# Testing policy

> Rule zero: **nothing reaches `main` unless `cargo xtask ci` is green.**

This document is normative. It implements [ADR 0008](adr/0008-testing-policy.md).

## Test layers

| Layer | Purpose | Where | Tooling |
|---|---|---|---|
| Unit | One function or type in isolation | `#[cfg(test)] mod tests` in the crate | `cargo test` |
| Property | Invariants over generated inputs (round-trips, tamper detection, "never panics") | crate `tests/` | `proptest` |
| Golden | Frozen artifacts from released formats must keep working | `tests/golden/<crate>/` | `cargo test` |
| Integration | Several modules together with real I/O (SQLite file, CLI binary) | crate `tests/` | `cargo test` |
| **Smoke** | "Does the feature basically work?" — fast, end-to-end within its scope | crate `tests/smoke.rs` | `cargo xtask smoke` |
| E2E (Phase 1+) | The installed desktop app driven from outside | `e2e/` | WebDriver (`tauri-driver`) |
| Fuzz (Phase 1+) | Parsers of untrusted input (vault files, imports, envelopes) | `fuzz/` | `cargo-fuzz` |

## Smoke tests

A smoke test answers one question for one feature: *if this fails, the feature is broken
for users*. Smoke tests are:

- **named `smoke_<feature>_<what>`** — the `smoke_` prefix is how tooling finds them;
- **fast** (target: under 2 s each, whole suite under 60 s);
- **deterministic** — no network, no wall-clock dependence, no shared global state;
- **registered** in [`smoke/registry.toml`](../smoke/registry.toml).

### The registry

```toml
[[feature]]
id = "crypto.envelope"           # stable, dotted, lowercase
crate = "kw-crypto"              # owning crate
phase = 0
description = "Authenticated encryption envelopes: seal, open, tamper detection"
tests = ["smoke_envelope_roundtrip", "smoke_envelope_tamper_rejected"]
```

`cargo xtask smoke` fails when:

1. a registered test does not exist (renamed or deleted);
2. a `smoke_*` test exists but is not registered;
3. a feature has no tests;
4. a product crate in the workspace owns no feature;
5. any smoke test fails.

**Adding a feature = adding a registry entry + its smoke tests in the same commit.**

## Golden artifacts

`tests/golden/` holds artifacts produced by released (or frozen pre-release) versions:
crypto test vectors, vault files per schema version, exported files. Tests load them and
assert exact results.

- Golden files are **never edited**. A format change adds a *new* file next to the old
  one; the old one must still load.
- Regeneration is only allowed for formats that are explicitly marked unreleased in the
  file header, and needs the reviewer to approve it.
- Cryptographic vectors are also checked by **independent Python implementations** built
  from the specs with different libraries (`tools/crosscheck/`):
  `verify_crypto_golden.py` (suite 1) and `verify_protocol_golden.py` (team sync
  protocols v1 and v2, including a from-scratch RFC 9180 HPKE; pass `1` for v1). Run them in a throwaway
  virtualenv with `cryptography`, `pynacl` (and `argon2-cffi` for suite 1).

## Regression tests

Every bug fix includes a test that fails without the fix. Its name or a comment
references the issue.

## Hardware and OS integrations

Windows Hello, TPM, clipboard, screen-capture exclusion and input injection sit behind
traits. Unit and smoke tests use fakes. Each real implementation gets:

- an integration test marked `#[ignore = "requires interactive Windows desktop"]`, run
  by `cargo xtask desktop-tests` on a developer machine before release, and
- a line in the manual release checklist (`docs/release/checklist.md`, Phase 1).

Auto-type is tested against `tools/ui-review/dummy-login.ps1`, a two-field login window
that records what it receives (see ADR 0013).

## Localization checks

Part of `cargo xtask ci`:

- every locale defines exactly the messages and terms of `en`;
- no message is empty;
- locale files never contain the brand literal (it comes from `-product-name`);
- CLI output code contains no user-visible string literals;
- the pseudo-locale renders every message without errors.

## The gate

```
cargo xtask ci
  ├─ hygiene                           (no private addresses, paths or words in published files)
  ├─ front-end: install, typecheck, test, build
  ├─ cargo fmt --all --check
  ├─ cargo clippy --workspace --all-targets -- -D warnings
  ├─ cargo test --workspace            (unit, property, golden, integration, smoke)
  ├─ smoke registry check
  ├─ i18n checks
  └─ third-party license notices match the dependencies
```

The repository is public. `cargo xtask hygiene` fails on e-mail addresses outside the
project's own and reserved example domains, on paths from a developer machine, and on a
short list of private words (stored as hashes in `xtask/src/hygiene.rs`). Test data uses
`example` domains and made-up system ids.

Run it before every commit. CI runs the same command on `windows-latest`.

## CI

`.github/workflows/ci.yml` (`name: CI`) runs `cargo xtask ci`, `cargo audit`,
`cargo deny` and the Python cross-check on `windows-latest` for pull requests and pushes
to `main` (docs-only changes skipped), and on demand. `release.yml` builds the Store
package for `v*` tags. Never push a release tag before CI has passed on its commit.

## Tests against the sync server

The sync server is not part of this repository (ADR 0021). The end-to-end tests that need
it (sharing, roles and scopes, removal and rotation, a malicious server between client
and server, upgrades of shared data) run in the server's repository, which builds against
the `kw-protocol`, `kw-sync` and `kw-app` crates of this repository. Here, the protocol is
covered by unit, property, fuzz and golden tests, and `kw-sync` by tests that need no
server. A change to the protocol or the sync client is released only after the server
repository's tests pass against it.

## Release gate (from the first release)

1. `cargo xtask ci` green on the release commit.
2. Desktop tests (`cargo xtask desktop-tests`) green on a real Windows machine.
3. Store package (`cargo xtask msix`) registered on a clean Windows Sandbox / VM; smoke
   suite run against the installed build.
4. Golden artifacts for any new format version committed.
