# Security policy

## Reporting a vulnerability

Please **do not** report security problems in public issues, pull requests or discussions.

Report them privately by email to [support@duka.tr](mailto:support@duka.tr). English or Turkish is fine.

Please include:

- the app or server version,
- what the problem is and what an attacker could do with it,
- steps to reproduce it, or a proof of concept.

We aim to acknowledge reports within 3 working days. Once a fix is released, the problem is described in the
release notes. You will be credited there unless you ask not to be.

## Scope

The vault format, cryptography, desktop app, CLI, shared-vault protocol and sync client
in this repository, and the KeyWay sync server (closed source; report problems with it the
same way). See the [threat model](docs/security/threat-model.md) for what we defend
against and what is out of scope.

## Our commitments

- No vendor backdoor or key escrow ([ADR 0009](docs/adr/0009-recovery-key.md)).
- Audited cryptographic libraries only ([ADR 0004](docs/adr/0004-cryptography-and-key-hierarchy.md)).
- Signed app packages, through the Microsoft Store ([ADR 0010](docs/adr/0010-code-signing.md)).
