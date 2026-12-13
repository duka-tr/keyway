# Legal pages

The public pages about KeyWay live in the website repository
[duka-tr/duka-tr.github.io](https://github.com/duka-tr/duka-tr.github.io) (the single
source; not copied here):

| Page | URL |
|---|---|
| Product page | https://duka.tr/keyway/ |
| Privacy policy (TR + EN) | https://duka.tr/keyway/privacy/ |
| Terms of use (TR + EN) | https://duka.tr/keyway/terms/ |
| Server (TR + EN) | https://duka.tr/keyway/server/ |

The app links to the privacy policy and the terms (`branding/default/branding.json`:
`privacyUrl`, `termsUrl`); the Microsoft Store listing uses the privacy policy URL.

**Rule:** the privacy policy describes what the app does today: it collects nothing,
has no telemetry and connects only to the shared-vault servers the user adds. Any
change to what the app sends or stores (for example an update check) updates the
privacy policy on the website **before** the release that ships it. Claims on these
pages (security, what the server can see) must stay true to the code; check them when
the protocol or the server changes.
