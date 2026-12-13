# 0020. The brand is built in

- Status: Accepted
- Date: 2026-12-14
- Supersedes: [0007](0007-branding-packs.md)

## Context

ADR 0007 made the brand a replaceable pack (`KW_BRANDING_DIR`) so that the app could be
sold under another name. With the source code published under the Apache License 2.0
(ADR 0021), a ready-made switch to rebrand the app would mainly help others pass a copy
off as their own. The name and logo of KeyWay are not covered by the license.

## Decision

- The brand (name, vendor, tagline, colors, links, icon) is compiled into the binary from
  `branding/default/branding.json`. Nothing at run time replaces it; `KW_BRANDING_DIR`
  is gone.
- The manifest keeps its schema and validation: it is the one place where the brand is
  written, and tests keep it valid.
- `TRADEMARKS.md` says how the name and logo may be used: a modified version that is
  distributed must use another name and logo.

## Consequences

- A fork has to change the code to change the brand. This does not stop anybody, but it
  removes the shortcut and makes the intent clear.
- White-label sales would need a build with another manifest; that is a code change, as it
  should be.
- The About screen gains a "Source code" link (`sourceUrl`).

## Alternatives considered

- **Keep branding packs:** simplest, but a one-setting rebrand of an open-source app.
- **Obfuscation or checks of the brand at run time:** does not work against anybody who
  can build from source, and does not fit an open-source project.
