# Microsoft Store

KeyWay is published in the Microsoft Store as an **MSIX app** (Partner Center product
type "MSIX or PWA app"): the Store signs the package, so no code-signing certificate is
needed. Account: individual developer, publisher display name `duka.tr`. The product
name "KeyWay" was reserved on 2026-11-29 (a reservation lasts three months; the first
submission must follow within that time or the name is reserved again).

## Product identity (from Partner Center → Product identity)

These values go into the MSIX manifest; the Store accepts only packages that carry
them. They are not secret.

| Manifest field | Value |
|---|---|
| `Package/Identity/Name` | `duka.tr.KeyWay` |
| `Package/Identity/Publisher` | `CN=FEA46D97-7F1D-475B-B0E0-E998F9706628` |
| `Package/Properties/PublisherDisplayName` | `duka.tr` |

## The package

`cargo xtask msix` builds the release executable and packs
`target/msix/KeyWay_<version>_x64.msix` from `packaging/msix/AppxManifest.xml` (version
filled in, `x.y.z.0`) with the Windows SDK's `makeappx`, which also validates the
manifest. CI does the same for every `v*` tag and keeps the package as a workflow artifact for 14
days. The package is **unsigned** (Partner Center signs it after certification), so it
is never attached to a GitHub release.

- **Full trust desktop app** (`runFullTrust`): tray, global shortcut, auto-type.
- **Vault location unchanged** (`unvirtualizedResources`, file-system and registry
  write virtualization disabled): data stays in `%APPDATA%\KeyWay`, shared with the
  installer version; uninstalling the package does not delete the vault.
- **Windows Hello**: the packaged app has its own identity, so Hello is enabled again
  once in the packaged app (Settings).
- **Start with Windows**: a startup task (`KeyWayStartup`), off until the user turns it on
  in Settings → General. If it is turned off in Windows itself, only Windows can turn it
  on again; the app says so.
- The Store is the only way the app is published (since 0.10.0). An installer version
  (NSIS) from before uses the same data folder, and only one of them runs at a time
  (single instance).

## Testing a package locally

Needs Developer Mode (Settings → System → For developers). Quit the installed KeyWay
first (tray → Quit): both use the same vault.

```powershell
cargo xtask msix
Add-AppxPackage -Register target\msix\layout\AppxManifest.xml   # start "KeyWay" from Start
Get-AppxPackage duka.tr.KeyWay | Remove-AppxPackage               # remove it again (the vault stays)
```

## Partner Center submission

| Field | Value |
|---|---|
| Packages | `KeyWay_<version>_x64.msix` from `cargo xtask msix` or the CI artifact |
| Pricing | Free |
| Privacy policy URL | https://duka.tr/keyway/privacy/ |
| Website | https://duka.tr/keyway/ |
| Support contact | support@duka.tr |
| Additional license terms (optional) | https://duka.tr/keyway/terms/ |
| Category | Security (or Productivity) |
| Languages | Turkish, English |

**Restricted capabilities: justification** (Partner Center asks for it):

> **runFullTrust:** KeyWay is a Win32 desktop application (Tauri / WebView2). It runs in
> the notification area, registers a global keyboard shortcut chosen by the user to open
> its panel, and, on the user's explicit request, types the user's own credentials into
> the window the user was working in (auto-type).
>
> **unvirtualizedResources:** KeyWay is a password vault. Its encrypted vault file is
> stored in %APPDATA%\KeyWay so that it is shared with the installer version of the
> application and is never deleted when the package is uninstalled; losing a user's
> vault on uninstall would destroy their passwords. The app writes only to its own
> folder.

For a first submission: Visibility → **private audience** (the team's Microsoft
accounts), so only they can find and install it; open it to everyone once tested.

## Plan

See [roadmap](../roadmap.md), "Distribution".
