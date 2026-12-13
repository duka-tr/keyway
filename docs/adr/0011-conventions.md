# 0011. Language, commits, versioning, dependencies

- Status: Accepted
- Date: 2026-11-25

## Decision

- **Language:** code, comments, commit messages and repository documentation are in
  English so the project can be opened to an international audience. User-facing text is
  localized (ADR 0006).
- **Commits:** Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`,
  `build:`, `ci:`, `chore:`); scope = crate or area (`feat(kw-crypto): ...`).
- **Versioning:** Semantic Versioning for the product; the vault format and the crypto
  suite carry their own integer versions (ADR 0004, 0005).
- **Branching:** `main` is always releasable; work happens on short-lived branches once a
  remote exists.
- **Toolchain:** pinned in `rust-toolchain.toml`; upgrades are their own commit with a
  green CI.
- **Dependencies:** minimal; security-relevant crates are pinned to a minor version and
  upgraded deliberately. `Cargo.lock` is committed.
- **Unsafe code:** forbidden (`#![forbid(unsafe_code)]`) in every crate except the future
  platform layer, where each block needs a `// SAFETY:` comment.
- **Lints:** `rustfmt` default style; `clippy` with warnings as errors.
