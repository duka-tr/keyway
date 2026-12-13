# Changelog

All notable changes to the KeyWay desktop app are documented here. The app is distributed through the Microsoft Store.
The sync server is a separate product with its own release notes. The notes for 0.1.0 to 0.10.0 were taken from the old
release pages; the installers of that time are no longer published.

## Unreleased

### Added

- The source code is published under the Apache License 2.0. The KeyWay name and logo are not covered by the license.
- Settings → About links to the source code.

### Changed

- The About screen calls the list of components "Open-source licenses".
- English texts use American spelling: "Organizer", "canceled".

### Removed

- Loading another branding pack at run time (`KW_BRANDING_DIR`): the brand is built in.

## 0.11.0 — 2026-12-12

**Compatibility:** Server: no update needed (0.9.0 and later, protocol 2; 0.10.0 and later for the organization limit
messages).

### Added

- Password generator: opened with the "Generate password" link at the bottom of the panel or with Ctrl+G, and with
  the button next to the password field in the entry editor. It makes passwords (length, character types, look-alike
  characters, excluded characters), PINs or keys (16/32/64 bytes; hex, Base64). The value is made on this computer and
  stored nowhere; a copied value is cleared when the clipboard time runs out. "Save as new entry" moves the password
  into a new entry. The last options are remembered.

### Changed

- "Show code for another computer" moved from the vault settings to Settings > Sharing > "Connect another computer of
  mine". The code carries your identity, so all your shared vaults come along; the screen lists which ones, and the
  other computer shows the names of the vaults it receives.
- Folder access is chosen explicitly: "All folders" (including those added later) or "Only the ones I choose" (new
  folders are not given automatically). Before, a person with a few folders excluded also saw every folder added
  later. New invites start with no folder selected.
- Organizers see every folder, like admins, so they also see the folders they create.
- In the sharing window the admin's member list is aligned; members who are not admins see only the names of the
  members (other people's roles and folders are not shown to them; "All folders" was misleading).
- A computer that creates its first shared vault or joins one reminds you to connect it first if shared vaults are
  already used on another computer.

### Fixed

- Connecting another computer: a computer already connected to shared vaults as another person now refuses the code
  without spending it and says why (before, it said "the code is not valid" and spent the code).
- A used or expired device code shows the right message (before, it said "you have no access").
- When the organization's computer limit is reached, a message of its own is shown.
- A device code now brings the shared vaults on every server; before, only those on the server the code came from
  arrived. Both computers must run this version.

## 0.10.0 — 2026-12-11

**Compatibility:** Server: update recommended (KeyWay Server 0.9.2,
protocol 2). Update the server first; the app also works with 0.9.0 and 0.9.1 servers.

The app is now distributed only through the Microsoft Store; it is installed and updated there.

### Added

- Settings are split into tabs, and changes are saved at once.
- New options: start with Windows, count any use of the computer as activity, lock when Windows locks, show in screen
  sharing (until the app is closed).
- The recovery key is copied with one button.
- Admins can export a shared vault or a single folder as CSV.

### Changed

- The master password needs at least 8 characters; easily guessed passwords are refused.
- Role and folder changes sync less and show their progress.

### Fixed

- Deleting, removing a member, leaving a vault and deleting a vault now wait for your confirmation.
- The copy of a member removed from a shared vault is deleted the first time the app reaches the server, even if it
  was closed for days (needs server 0.9.2).
- Leaving a vault is always possible. A member invited again sees the vault once.
- Password errors: the length is checked first, then the match; the message updates as you type.

## 0.9.2 — 2026-11-29

**Compatibility:** Server: no update needed (protocol 2; works with
KeyWay Server 0.9.1).

Test release. Installs over 0.9.x; your vault is kept.

### Changed

- Interface texts were reworded for general use: the search box reads "Search entries, systems, users…", the password
  option "Never store the password (typed in every time)".
- Microsoft Store package: `KeyWay_0.9.2_x64.msix` (attached by CI to this release).

## 0.9.1 — 2026-11-29

**Compatibility:** Server: no update needed (protocol 2; works with
KeyWay Server 0.9.1).

Test release. Installs over 0.9.0; your vault is kept.

### Added

- **Settings → About:** Privacy policy, Terms of use and **Third-party licenses** (the open-source components used and
  their license texts).
- **Microsoft Store package** (`KeyWay_0.9.1_x64.msix`): the package to upload to Partner Center. The Store version
  keeps the vault in the same place as this version (`%APPDATA%\KeyWay`); the vault is not deleted when the Store
  version is uninstalled. This package is not installed directly; the Store signs it.

## 0.9.0 — 2026-11-29

**Compatibility:** Server: update required, protocol 2
(KeyWay Server 0.9.0).

**Test release — the security audit release.** Installs over 0.8.x; your personal vault is kept.

> **Shared vaults are incompatible.** The sharing protocol moved to version 2. 0.8.x apps do not work with the new
> server, and the 0.9.0 app does not work with the old one. On its first start the server backs up the old database
> and resets the shared vault data. Export shared vaults as an admin **before updating the server**, then create them
> again.

The server is now released separately: **KeyWay Server 0.9.0**
(a package without sources). The 0.9.0 app needs a server that speaks protocol 2.

### Added

- The sign-in screen is small and fixed in size; after unlocking, the panel returns to your size.
- The program logo on the sign-in screen and in a thin strip at the top.
- **Settings → About:** developer, website, support address.
- Admins can export a whole shared vault as an **encrypted backup** (Sharing window → Vault).
- If the panel was not used for more than a minute, it opens on the list instead of Settings.
- A shared vault whose server cannot be reached can be removed from this computer only.

### Changed

- With no window match and no search, Enter first waits for you to choose an entry with the arrow keys.
- When the panel was opened from the tray icon, nothing is typed (there is no target window); open it with the
  shortcut.
- **When the master password changes,** the vault is re-encrypted with entirely new keys and a **new recovery key** is
  shown (the old one no longer works). If you use Windows Hello, turn it on again in Settings.
- **Exporting** (the encrypted package included) now asks for the master password.

### Fixed

- After a changed shortcut, the value on the screen updates at once.
- **Auto-lock** now really works (background sync kept resetting the idle time).

### Security

The whole project was audited in separate sessions: cryptography and vault, sharing protocol, server and deployment,
desktop app, code quality and dependencies. The fixes were then verified independently in two more rounds. There was
no critical finding. All high and medium findings were closed, each with a regression test. Reports:
`docs/security/audits/2026-11/`.

- **Sharing protocol 2:** a malicious server or a removed member can no longer change entries, serve a fake vault or
  make local copies be deleted. Invite codes start with `KWI2-` and are bound to the real vault.
- **Server:** limits, quotas, paging and timeouts against memory exhaustion and lock-everyone-out attacks.
- An imported package cannot touch entries outside the folder you chose.
- SQLite security update; developer settings are off in release builds.

## 0.8.1 — 2026-11-28

Test release. Installs over 0.8.0; your personal vault is kept.

### Changed

- **Folder editor:** Save is only for the name and the parent folder. Export, copy to a shared vault and move are
  under "Folder actions", each a separate step with its own button.
- **Move to a shared vault:** the folder is copied to the shared vault, then deleted from the personal vault.
- **Deleting a folder that is not empty:** the folder is deleted with its subfolders and entries after one
  confirmation (in personal and shared vaults).
- **Tabs:** the "Personal" tab is hidden when the personal vault is empty. When only one vault is left, the tab bar
  goes too.
- **Reset vault:** your shared vaults are listed with what happens to each:
  - If you are the only member, the vault is deleted from the server.
  - If other members stay, you leave the vault.
  - If you are the only admin while there are other members, the reset is blocked.
  - If the server cannot be reached, an extra confirmation is asked.
- **Only-admin warning:** the sharing window warns you when you are the only admin.
- Server: vaults not used for a year are deleted, and new limits protect a server open to the internet.

## 0.8.0 — 2026-11-28

**Shared vaults (team sync).** Installs over earlier versions; your personal vault is kept.

### Added

- **Shared vault:** Settings → Shared vaults → "Create shared vault" (vault name, your name, server address). You
  become the vault's admin.
- **Invite:** "Members and settings" window → Invite. Choose a name, a role (Viewer / Editor / Organizer / Admin) and
  the folders to exclude, and create a code. The person has access as soon as they enter the `KWI1-` code; you need
  not be online. The code works once.
- **Panel:** with a shared vault, "All / Personal / vault names" tabs appear at the top. Search and "For this window"
  matches look in all vaults. Edit buttons show according to your role.
- **Member management:** change roles and folders, remove from the vault. For a removed person the keys are renewed,
  entries are re-encrypted and "passwords you should change" are listed. The copy on the removed person's computer is
  deleted at its next connection.
- **Change report:** entries such as "Ayşe · Team A › Web server · Changed" (for admins).
- **Share a personal folder:** Folder editor → "Copy to shared vault".
- **Second computer:** in the window, "Show code for another computer" → on the other computer, Settings → "Add this
  computer".
- Sync runs every minute and when the panel opens. If the server cannot be reached, the local copy keeps working.
- A KeyWay server is needed for sharing.

### Security

- End-to-end encryption: the server never sees names, entries or passwords. Membership changes are signed by an admin;
  the server cannot add anyone, change roles or forge data. All of this was tested against a simulated malicious
  server.

## 0.7.1 — 2026-11-28

A small fix. Installs over earlier versions; your vault is kept. This is the last single-user release before the team
sharing work.

### Changed

- The "Expand / collapse all" buttons moved to the left, in line with the folder arrows.

## 0.7.0 — 2026-11-27

Two-step sign-in, updating from packages and keyboard fixes. Installs over earlier versions; your vault is kept.

### Added

- **Auto-type mode (per entry):**
  - Standard: user name, Tab, password, Enter.
  - **Two steps:** user name, Enter, a 2-second wait, password, Enter. For Microsoft and Google sign-ins.
  - Password and Enter only.
- **Updating from packages:** .kwx packages now carry the entries' ids. Importing the same folder again creates no
  copies; existing entries are updated in place, and folders you moved keep their place. The result reads "x new, y
  updated". Packages made before this release carry no ids and are still added as new entries.
- **Expand / collapse all:** two small buttons above the folder tree.

### Fixed

- **Esc works everywhere.** In Settings and other screens it goes back to the main list. In the list it first clears
  the search, then closes the panel.
- **Enter after a mouse click:** after clicking an entry to see its details, Enter fills in that entry; the arrow keys
  keep working too.

## 0.6.0 — 2026-11-27

Resetting the vault and window rules in CSV. Installs over earlier versions; your vault is kept.

### Added

- **Settings → Reset vault.** Asks for your master password and an "I understand everything will be deleted"
  confirmation, then deletes all entries, folders and the Windows Hello link and returns to the setup screen. Your
  settings (language, shortcut, panel size) are kept.
- **A "window" column in CSV.** Window rules are now part of the CSV export: `saplogon.exe | TST*`. Several rules are
  separated by `;`. The column is read on import; the Turkish header "Pencere" is recognized too. The column is only
  added when an entry has a rule.

## 0.5.0 — 2026-11-27

A larger panel and collapsible folders. Installs over earlier versions; your vault is kept.

### Added

- **A taller, resizable panel.** The panel now opens taller. Drag its edges or corners to make it larger or smaller.
  The size is remembered; on a smaller screen it shrinks to fit.
- **Collapsible folders.** Clicking a folder name closes it and shows the number of entries in it (subfolders
  included). Clicking again opens it. Which folders are closed is remembered on this computer.
- **"All entries" starts collapsed.** When you open the panel from a window with matching entries, only the matches
  show. Clicking "All entries" opens the list.

## 0.4.0 — 2026-11-27

SAP recognition and simplifications. Installs over earlier versions; your vault is kept.

### Added

- **SAP systems are recognized.** "Link to this window" from an SAP window titled `TST(1)/000` adds the rule
  `SAP · TST`. It matches all sessions and clients of that system. When the same system id exists in several
  folders, all are listed with their folders.
- **"No entry for TST — add".** When you open the panel from an SAP screen and that system has no entry, this line
  appears at the top. It opens a new entry with the name and rule filled in.
- **A simple rule screen.** Rules show as short labels. The program and title boxes moved under **Advanced**.
- **A new folder from inside an entry.** The folder list has a **New folder…** option. It opens a name box; the folder
  is created when the entry is saved. The separate folder button in the top bar was removed.

### Changed

- The shortcuts were simplified to Enter (fill in) and Esc (close). Use the buttons on entries to copy.

### Fixed

- The Lock button closes the panel. The fingerprint is only asked the next time you open the panel.

## 0.3.0 — 2026-11-27

Window matching. Installs over 0.2.x; your vault is kept.

### Added

- The panel looks at the window it was opened from. Entries that match that window are listed first, under **"For
  this window"**. The best match is selected: **Enter** fills in the sign-in.
- The entry editor has a new **Window matching** section. Each rule can have a program name (for example
  `saplogon.exe`), a window title, or both.
- **Add the window you came from** fills the rule with the program name and title of the window the panel was opened
  from; you can shorten it.
- In a title, `*` means any text: `SAP*`, `*Portal*`. Without a star, the title only has to contain the text. Case and
  Turkish characters are ignored.
- Rules are stored encrypted in the vault and shared with folder packages (.kwx).
- A match never types anything by itself; you still press Enter.

## 0.2.1 — 2026-11-26

A Windows Hello fix. Installs over 0.2.0; your vault is kept. The file is not code-signed: if Windows warns, choose
**More info → Run anyway**.

### Added

- Every Hello attempt writes a **one-line diagnostic entry** to `%APPDATA%\Keyway\diagnostics.log`. It holds only the
  step and the status Windows returned; no password or key.

### Fixed

- The Windows Hello prompt is now **brought to the front** when unlocking. In the previous version it could stay
  behind other windows and close by itself.
- When the Hello prompt is canceled or does not appear, this is now **shown on the screen**. In the previous version
  it was silently ignored.

## 0.2.0 — 2026-11-26

The second test release (alpha). **Use it with test data only**; there has been no security review yet. The file is
not code-signed: if Windows warns, choose **More info → Run anyway**. Installs over the previous version; your vault
(`%APPDATA%\Keyway`) is kept.

### Added

- **User name and password together:** on a sign-in screen, open the panel, choose the entry and press **Enter**.
  `user name → Tab → password → Enter` is typed into the previous window; the target window is checked at every step.
  **Ctrl+Enter** copies the password, **Shift+Enter** the user name.
- **Simple entries:** name, user name, password, notes and your own fields with **+ Add field** (hidden if you like).
- **Panel:** can be dragged and remembers its place; it opens at the top right the first time.
- **Settings:** interface language, auto-lock and clipboard clearing times, **changing the shortcut**, changing the
  master password.
- **Exporting a folder:** edit the folder → **Export this folder**.
  - **Encrypted share package (.kwx):** opened with a password you choose.
  - **CSV:** not encrypted; the master password is asked again before exporting.
- **Import:** `.kwx` packages and CSV saved from Excel (Turkish column names and Turkish characters are supported).
- **Windows Hello (experimental):** Settings → Windows Hello → **Turn on**. The panel then asks for your fingerprint
  each time it opens; the master password always keeps working.
- The brand name is **KeyWay**.

Note: Windows blocks typing into windows that run as administrator; copy the values in that case.

## 0.1.0 — 2026-11-25

The first test release (alpha). **Use it with test data only**; there has been no security review yet.

### Added

- A vault encrypted with the master password, and a one-time recovery key.
- A panel that is always on top: can be dragged, remembers its place, hidden in screen sharing.
- Entries: name, user name, password, notes and fields you define (which can be hidden).
- **Enter:** types user name → Tab → password → Enter into the previous window.
- **Ctrl+Enter / Shift+Enter:** copy the password / the user name. A copied value stays out of the clipboard history
  and is cleared after 30 seconds.
- Auto-lock: when idle, when Windows locks and on return from sleep.
- Turkish and English interface, settings, changing the master password.

Known limits: Windows Hello unlock and import/export are not there yet. Windows blocks typing into windows that run as
administrator; copy the values in that case. Vault file: `%APPDATA%\Keyway\default.kwvault`.
