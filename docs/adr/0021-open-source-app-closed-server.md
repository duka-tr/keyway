# 0021. Open-source app, closed sync server

- Status: Accepted
- Date: 2026-12-14

## Context

KeyWay is free to use. A password vault asks for trust, and published source code lets
anybody check what it does with their data. The sync server, on the other hand, is run
as a service and is not meant to be published. Until now both lived in one private
repository (ADR 0017).

## Decision

- **The desktop app is open source** under the Apache License 2.0, in the public
  repository `duka-tr/keyway`. The name and logo are not covered (`NOTICE`,
  `TRADEMARKS.md`, ADR 0020).
- **The sync server is closed source,** in its own private repository. It builds against
  the protocol and client crates published here. Its decisions, documents, release notes
  and tests live there.
- **The protocol stays open:** `kw-protocol`, `kw-sync` and the design in
  `docs/design/team-sync.md`. The client treats the server as untrusted, so its security
  does not depend on the server's code.
- **Tests:** end-to-end tests that need the real server (sharing, roles, removal, the
  malicious-server proxy) run in the server repository against every change of these
  crates. This repository keeps the protocol tests, the golden vectors and the client
  tests that need no server.
- **History:** the public repository starts from a clean first commit. The earlier
  history stays in the private repository.

## Consequences

- Shared vaults need a KeyWay server, which is available from duka.tr; the app is fully
  usable without one.
- A change to the protocol or the client must be checked against the server repository
  before release.
- Contributions are accepted under the Apache License 2.0, without a separate agreement.

## Alternatives considered

- **Everything closed:** less work, but no way for users to check the app.
- **Everything open, server under a copyleft license:** possible later; the server holds
  the service's own business logic, which stays private for now.
- **Rewriting the old history:** risky to get right across every past version of every
  file; a clean start is simpler and safe.
