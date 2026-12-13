# Vision

## Problem

Many people sign in to dozens or hundreds of systems every day: administrators, developers,
consultants and support teams. Each system has its own credentials, often several
environments (development, test, production) and sometimes a VPN that must be connected
first. This lives in notes, spreadsheets, memory, or a general-purpose password manager
that knows nothing about how the sign-in actually happens.

## Product

KeyWay is a quick-access vault for these sign-ins, growing into an **access
orchestrator**. Its model is generic:

```
Vault
 └─ Folder(s) (e.g. Servers > Production)
     └─ Entry (web sign-in, desktop application, remote desktop, VPN, generic, …)
          ├─ Fields         → user name, secret, custom fields
          ├─ Window rules   → which windows the entry belongs to
          ├─ Prerequisites  → other entries that must be connected first (VPN)   [Phase 5]
          └─ Launcher       → how to open the target                              [Phase 4]
```

Some applications get special support where it helps, for example SAP GUI windows, which
are recognized from their title. The same model serves everyone.

## Principles

1. **Simple surface, complete core.** The UI only solves today's problem; the vault
   format, cryptography, data model and i18n are designed for the long run.
2. **Zero knowledge.** Nobody but the user — not a sync server, not us — can read vault
   contents, including entry and folder *names*.
3. **Honest automation.** Every automation (auto-type, launchers, VPN) declares what it
   can really do; assisted fallbacks always exist.
4. **Nothing breaks silently.** Every feature is guarded by smoke tests; every released
   vault format stays readable forever (golden tests).
5. **Localized from day one.** No user-visible string is hard-coded.
6. **Respect the organization's policy.** An entry can be configured to never store its
   secret.

## Non-goals (for now)

- Browser-first password management for consumer websites.
- Replacing VPN clients or identity providers.
- Bypassing MFA. Push-based MFA is never automated.
