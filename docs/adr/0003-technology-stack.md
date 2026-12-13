# 0003. Technology stack

- Status: Accepted
- Date: 2026-11-25

## Context

Windows first, other platforms later. The product handles secrets, so memory safety and
a small trusted computing base matter. We need deep Windows integration (Windows Hello,
TPM, UI Automation, SendInput, screen-capture exclusion, clipboard formats) and a modern,
localizable UI.

## Decision

- **Core:** Rust (stable, pinned in `rust-toolchain.toml`, edition 2024). All security
  logic — cryptography, vault, search, auto-type engine, sync client — lives in
  platform-independent crates.
- **Platform layer:** Rust crates using the `windows` crate, behind traits so other
  platforms can be added and so tests can mock hardware (e.g. Windows Hello).
- **Desktop UI:** Tauri 2 + React + TypeScript (Phase 1). The webview never holds the
  vault key; it receives only what it must display, on demand.
- **CLI:** `kw`, a first-class client of the same core.
- **Sync server (Phase 3):** Rust (axum) + PostgreSQL, self-hostable, distributed as a
  container image.
- **Cryptography:** audited RustCrypto implementations only (ADR 0004).
- **Repository automation:** `cargo xtask` (Rust), so quality gates run identically on
  every machine without shell-specific scripts.

## Consequences

- Contributors need Rust and the MSVC Build Tools; Node.js LTS + pnpm from Phase 1.
- Development and testing happen on Windows hosts, not in containers: the UI, Windows
  Hello, auto-type and E2E tests need a real Windows desktop. Containers are used for the
  server and its database.

## Alternatives considered

- **.NET 8 + WinUI/Avalonia:** easiest Windows integration, but weaker memory-hygiene
  guarantees for secrets and a heavier cross-platform story.
- **Electron:** larger attack surface and footprint than Tauri.
- **C++/Qt:** memory-safety risk unacceptable for a password manager.
