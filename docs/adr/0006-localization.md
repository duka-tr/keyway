# 0006. Localization with Mozilla Fluent

- Status: Accepted
- Date: 2026-11-25

## Context

The product must follow localization standards from the first commit: plurals,
case-rich languages (Turkish attaches suffixes to nouns, including product names),
number/date formatting, and a future right-to-left locale.

## Decision

- All user-visible text lives in Fluent (`.ftl`) files under `i18n/locales/<locale>/`.
  The Rust core uses `fluent-bundle` through `kw-i18n`; the UI (Phase 1) uses the same
  files.
- Source locale: `en`. Shipped locales: `en`, `tr`. A pseudo-locale (`en-XA`) accents
  and expands strings to reveal hard-coded text and truncation.
- The brand is a Fluent **term** (`-product-name`, `-product-tagline`, `-vendor-name`)
  injected at runtime from the branding pack (ADR 0007). Locale files never contain the
  brand name literally.
- Locale resolution: explicit setting, then `KW_LANG`, then the OS UI language, then `en`.
- CI enforces: identical message sets in all locales, no empty messages, no brand literal
  in locale files, no user-visible string literals in CLI output code.

## Consequences

- Adding a string means adding it to every shipped locale in the same commit.
- Translators get context via Fluent comments above each message.
- Messages must not attach grammatical suffixes to the brand term (see `docs/i18n.md`),
  because the correct suffix depends on a brand name we do not control.

## Alternatives considered

- **ICU MessageFormat:** comparable power, weaker Rust tooling.
- **gettext:** poor support for grammatical case and terms.
