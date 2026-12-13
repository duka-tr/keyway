# Versions and releases

| What | Version in | Git tag | Published as |
| --- | --- | --- | --- |
| Desktop app | `Cargo.toml` `[workspace.package]`, `apps/desktop/package.json`, `tauri.conf.json` | `v<version>` | Microsoft Store update; notes in `CHANGELOG.md` |

The Microsoft Store signs the package and keeps the app up to date ([store.md](store.md)).
Unsigned packages are never published. Installers on GitHub releases come back once they
can be signed (ADR 0010, ADR 0021); until then a `v*` tag marks the source of the package
submitted to the Store, and there is no GitHub release for it.

The sync server for shared vaults is a separate product with its own versions and release
notes (ADR 0021).

## Compatibility: the protocol number

Apps and servers talk if they speak the same **protocol** (`kw_protocol::PROTOCOL_VERSION`,
reported by the server's `/v1/health`). An app refuses a server with another protocol
("The server runs a different version of KeyWay"). So:

- A desktop release that keeps the protocol needs **no server update**.
- A protocol change needs a new server and a new app, and both release notes say so.

| Protocol | KeyWay Server | Desktop app |
| --- | --- | --- |
| 1 | 0.8.x | 0.8.x |
| 2 | 0.9.0 and later | 0.9.0 and later |

## Rules for every release

- **Before tagging:** `cargo xtask ci`, `cargo audit --deny warnings` and
  `cargo deny check licenses sources`; CI runs them too, and a new advisory stops the
  release. A change to `kw-protocol` or `kw-sync` also needs the server repository's
  end-to-end tests to pass against it (docs/testing.md).
- **Notes:** move the `## Unreleased` notes in `CHANGELOG.md` under
  `## <version> — <YYYY-MM-DD>` ([Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
  English, headings Added / Changed / Fixed / Security / Removed only), and update the
  "What's new" text in `store-listing.txt`.
- **Compatibility line:** every release starts with one line about the server:
  `**Compatibility:** Server: no update needed` / `… update recommended (KeyWay Server X)` /
  `… update required, protocol N (KeyWay Server X)`.
- **Tag:** commit, tag `v<version>`, push the tag. `release.yml` builds the Store package
  as a workflow artifact, which is uploaded to Partner Center by hand.
- **GitHub releases** (once installers are signed): title `KeyWay <version>`, English notes
  followed by the Turkish version in `<details><summary>Türkçe</summary> … </details>`
  (Yenilikler / Değişenler / Düzeltmeler / Güvenlik / Kurulum ve güncelleme), files
  `keyway-<version>-windows-x64-setup.exe` and `SHA256SUMS.txt`. Pre-release only for
  `-alpha`, `-beta` and `-rc` versions.
