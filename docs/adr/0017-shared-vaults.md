# 0017. Shared vaults managed from the app

- Status: Accepted
- Date: 2026-11-28

## Context

Phase 3 brings team sharing: small teams first, whole organizations later. Several models
were discussed: exchanging packages (exists), a shared cloud folder, peer-to-peer,
a central server with a web admin panel run by IT, and finally self-managed shared vaults.

A web panel that grants access must either hold vault keys (a compromised server can then
steal them through the panel's code) or rely on an admin's device to complete grants
later. Peer-to-peer needs a relay anyway across home, office and company networks.

## Decision

- **Shared vaults, managed inside KeyWay.** Any user can create a shared vault on a server
  of their choice, invite people with a role and excluded folders, and manage members in
  a separate "Sharing settings" window of the desktop app. There is no web panel.
- **End-to-end encryption with a signed membership log.** The server stores ciphertext and
  validates rules, but cannot read content or change membership. Clients validate
  everything themselves (design: `docs/design/team-sync.md`).
- **Bearer invite codes** that carry the keys for the invited scope, so joining works
  without an admin online and takes effect immediately.
- **Roles per vault** (viewer, editor, organizer, admin) and **per-member excluded units**
  (top-level folders), enforced with per-unit keys.
- **A small sync server** that shares the protocol crate with the client and is released
  separately. (Since 2026-12 the server lives in its own, closed repository: ADR 0021.)

## Consequences

- The server is small and stores only ciphertext and the metadata listed in the design.
- All admin work needs the desktop app; there is no phone or browser management.
- There is no company-wide view until a metadata-only console is added (design §11).
- The protocol must be specified and frozen with golden vectors before the first pilot,
  and independently reviewed before selling.

## Alternatives considered

- **Web admin panel run by IT**: central control, but either keys in the browser or a
  two-step approval through an admin's app; heavier to build and operate.
- **Shared cloud folder** (OneDrive/SharePoint): no server, but slow, no enforced roles and
  fragile sync clients.
- **Peer-to-peer**: no server to run, but unreachable peers and corporate firewalls make it
  unreliable; updates stall when the last editor is offline.
- **Bitwarden/Vaultwarden as backend**: mature, but ties KeyWay to an undocumented protocol
  and dilutes its own model.

## Amendment (2026-11): protocol 2 after the security audit

The first protocol let clients check write rights only at a log position the author
chose, did not bind invite codes to the vault, deleted local copies on an unsigned
"removed" answer and let one anonymous caller exhaust server-wide limits. Protocol 2
(design §12) fixes this. Decisions:

- **Breaking change accepted.** KeyWay is alpha with a handful of test users, so the
  sound fix was preferred to compatibility: `PROTOCOL_VERSION = 2`, `KWI2-` invite
  codes. Shared vaults were exported and recreated. Protocol 1 golden vectors stay in the
  repository and are still checked for what did not change.
- **Current rights decide.** Records and grants are valid only while their author may
  still write or deliver them; admins' devices re-sign the records of demoted members.
  A legitimate record by a removed member is re-encrypted by the rotation anyway.
- **Signed removals only.** A device deletes its copy only after verifying a signed
  `Remove` or `DeleteVault`; vault deletion is a log entry, not an HTTP call.
- **No open registration.** A new identity needs a code from the server owner or an invite to
  register a device; the server cannot otherwise tell abusers from joiners.

## Amendment (2026-12): former members, after the first field test

A member was removed while their app had been closed for days. The server had forgotten
their device, and registering again needs a membership, invite or token, which they no
longer had: the app could not log in, so it never saw the signed removal, kept the copy,
and "Leave" failed the same way. A new invite then showed the vault twice.

- The server remembers **former members** of the vaults it keeps and lets their devices
  register. They can read the log up to their removal and nothing else. The table is
  filled once from existing logs; schema and protocol are unchanged.
- "Leave" always works: without access on the server the local copy is removed.
- A device keeps **one copy per vault**; joining again replaces the old one.
- Deleting still needs a signed `Remove` or `DeleteVault`; that rule did not change.
- The outcome of syncs goes to `diagnostics.log` (error codes only, no names).
