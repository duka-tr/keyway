# 0008. Testing policy and quality gates

- Status: Accepted
- Date: 2026-11-25

## Context

The product owner's top process requirement: no change may break the product. Every
feature needs smoke tests, and the full smoke suite must pass before any change lands.

## Decision

The full policy lives in `docs/testing.md`. In short:

1. **Smoke registry.** Every feature is listed in `smoke/registry.toml` with at least one
   smoke test. Every test named `smoke_*` must be registered, and every registered test
   must exist. Every product crate must own at least one feature. Enforced by
   `cargo xtask smoke`.
2. **Golden artifacts.** Outputs of released formats (crypto vectors, vault files) are
   frozen under `tests/golden/` and must keep loading forever.
3. **Regression tests.** Every bug fix comes with a test that fails before the fix.
4. **Single gate.** `cargo xtask ci` runs formatting, lints (warnings are errors), all
   tests, the smoke registry check and the i18n checks. Nothing merges to `main` red.
5. **Release gate.** Installers are installed on a clean Windows environment and the
   smoke suite runs against the installed build before publishing.

## Consequences

- Adding a feature costs a smoke test and a registry line, by design.
- Format changes require an ADR, a migration, and a new golden artifact together.
