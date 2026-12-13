# Contributing

Thank you for helping. These rules are strict on purpose: KeyWay guards other people's
credentials.

The duka.tr [contributing guide](https://github.com/duka-tr/.github/blob/main/CONTRIBUTING.md)
applies to every duka.tr project; this file adds what is specific to KeyWay. Report security
problems privately, as described in [SECURITY.md](SECURITY.md), never in a public issue.

Contributions are accepted under the [Apache License 2.0](LICENSE), like the rest of the
code. Pull requests that change the user-visible text add both English and Turkish; if you
know only one of them, say so and we add the other.

## Before you start

- Read the [testing policy](docs/testing.md), the [ADRs](docs/adr/README.md) and the
  [localization guide](docs/i18n.md).
- Expensive-to-reverse decisions need an ADR first.

## The rules

1. `cargo xtask ci` must be green before you commit. CI runs the same command.
2. Every feature gets a registry entry in `smoke/registry.toml` and smoke tests
   (`smoke_*`) in the same change.
3. Every bug fix gets a regression test that fails without the fix.
4. Golden files under `tests/golden/` are never edited; format changes add new ones,
   together with an ADR and a migration.
5. No user-visible string literals in code; add Fluent messages to **every** locale.
6. No brand names in code or locale files; use the brand terms (`{ -product-name }`).
7. `#![forbid(unsafe_code)]` everywhere except the platform layer; there, each `unsafe`
   block has a `// SAFETY:` comment.
8. Never log, print, or `Debug`-format secrets. Secret types do not implement them.
9. New dependencies need a reason in the commit message; crypto dependencies need an ADR.

## Commits

[Conventional Commits](https://www.conventionalcommits.org/):
`<type>(<scope>): <summary>` — types `feat`, `fix`, `docs`, `test`, `refactor`, `perf`,
`build`, `ci`, `chore`. Scope is the crate or area (`kw-crypto`, `i18n`, `docs`).
Imperative mood, no trailing period, summary ≤ 72 characters.

## Useful commands

```sh
cargo xtask ci        # the full gate
cargo xtask smoke     # registry check + smoke tests only
cargo xtask i18n      # localization checks only
cargo test -p kw-crypto
```

## Shared vaults and the server

The sync server is not part of this repository. Changes to `kw-protocol` or `kw-sync` are
also tested against the real server in its own repository before a release
([testing policy](docs/testing.md#tests-against-the-sync-server)); a maintainer runs those
tests for your pull request.
