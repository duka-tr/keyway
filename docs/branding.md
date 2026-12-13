# Brand

Implements [ADR 0020](adr/0020-built-in-brand.md). The name and logo are not covered by the
code's license: see [TRADEMARKS.md](../TRADEMARKS.md).

## Layout

```
branding/default/
  branding.json   # compiled into the app and the CLI
  icon.svg
```

## `branding.json` (schema 1)

```json
{
  "schema": 1,
  "productName": "KeyWay",
  "vendorName": "duka.tr",
  "tagline": { "en": "Every system, one key.", "tr": "Tüm sistemler, tek anahtar." },
  "website": "https://duka.tr",
  "supportEmail": "support@duka.tr",
  "privacyUrl": "https://duka.tr/keyway/privacy/",
  "termsUrl": "https://duka.tr/keyway/terms/",
  "sourceUrl": "https://github.com/duka-tr/keyway",
  "colors": { "primary": "#2F5BEA", "accent": "#14B8A6" },
  "assets": { "icon": "icon.svg" },
  "signature": null
}
```

| Field | Rules |
|---|---|
| `schema` | Must be `1`. |
| `productName` | 1–40 characters, no control characters. Shown everywhere the product is named. |
| `vendorName` | 1–80 characters, no control characters. |
| `tagline` | Map of locale to text (1–120 chars). `en` is required and used as fallback. |
| `website` | `null` or an `https://` URL. Shown in Settings > About. |
| `privacyUrl`, `termsUrl`, `sourceUrl` | Optional `https://` URLs of the privacy policy, the terms of use and the source code. Shown in Settings > About. |
| `supportEmail` | Optional; `null`, absent or a plain `name@domain.tld` address. Shown in Settings > About. |
| `colors.primary`, `colors.accent` | `#RRGGBB`. The UI derives light/dark variants and checks contrast. |
| `assets.icon` | Relative path inside `branding/default`; no `..`, no absolute paths. |
| `signature` | Unused; must be `null`. |

Unknown fields are rejected, so typos fail the build's tests.

The file is read at compile time (`include_str!`); nothing at run time replaces it.

## What the brand can never change

Data directory, vault file extension, CLI name, protocol identifiers, security settings.
See [ADR 0002](adr/0002-naming.md).
