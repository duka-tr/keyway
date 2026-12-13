# 0010. Code signing and distribution

- Status: Accepted, amended 2026-12 (Store only; see also [0021](0021-open-source-app-closed-server.md))
- Date: 2026-11-25

## Context

Unsigned Windows binaries trigger SmartScreen warnings. KeyWay also uses behaviors that
antivirus heuristics associate with keyloggers (global hotkeys, synthetic keyboard input,
UI Automation), so unsigned builds are likely to be flagged.

## Decision

- During private development, builds are unsigned.
- Before the first external user, every binary and installer is Authenticode-signed with
  RFC 3161 timestamps, in CI, using either Microsoft Artifact Signing (if the company is
  eligible) or an OV certificate held in a cloud HSM. EV certificates are not worth the
  premium since they no longer grant immediate SmartScreen reputation.
- Distribution: MSI + winget first, Microsoft Store (MSIX) later.
- The in-app updater verifies an Ed25519 signature on update packages with a key
  independent from the Authenticode certificate.
- False-positive submissions to Microsoft Defender are part of the release checklist.

## Amendment (2026-12): the Microsoft Store signs

The app is published in the Microsoft Store only, which signs the package and updates it.
There is no certificate, no MSI, NSIS or winget build and no in-app updater, and unsigned
packages are not published anywhere. If the app is ever distributed outside the Store
(e.g. company deployment), the decision above applies again: Authenticode signing in CI,
with keys only in a signing service or HSM.
