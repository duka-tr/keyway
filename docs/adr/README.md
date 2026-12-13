# Architecture Decision Records

Every decision that is expensive to reverse, or that a future contributor would ask
"why?" about, gets an ADR. ADRs are immutable once **Accepted**; to change a decision,
write a new ADR that supersedes the old one and update the old one's status line only.

| # | Title | Status |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-naming.md) | Naming: `keyway`, `kw`, brand separation | Accepted |
| [0003](0003-technology-stack.md) | Technology stack | Accepted |
| [0004](0004-cryptography-and-key-hierarchy.md) | Cryptography and key hierarchy | Accepted |
| [0005](0005-vault-storage.md) | Vault storage: SQLite with per-item encryption | Accepted |
| [0006](0006-localization.md) | Localization with Mozilla Fluent | Accepted |
| [0007](0007-branding-packs.md) | Branding packs (white-label) | Superseded by 0020 |
| [0008](0008-testing-policy.md) | Testing policy and quality gates | Accepted |
| [0009](0009-recovery-key.md) | Recovery key, no backdoor | Accepted |
| [0010](0010-code-signing.md) | Code signing and distribution | Accepted (amended: Store only) |
| [0011](0011-conventions.md) | Language, commits, versioning, dependencies | Accepted |
| [0012](0012-default-brand-spelling.md) | Default brand spelled "KeyWay" | Accepted |
| [0013](0013-auto-type.md) | Auto-type | Accepted |
| [0014](0014-export-import.md) | Export and import | Accepted |
| [0015](0015-windows-hello.md) | Windows Hello unlock | Accepted (experimental) |
| [0016](0016-window-matching.md) | Window matching | Accepted |
| [0017](0017-shared-vaults.md) | Shared vaults managed from the app | Accepted |
| 0018, 0019 | Decisions about the sync server | Kept with the server (ADR 0021) |
| [0020](0020-built-in-brand.md) | The brand is built in | Accepted |
| [0021](0021-open-source-app-closed-server.md) | Open-source app, closed sync server | Accepted |

Use [0000-template.md](0000-template.md) for new records.
