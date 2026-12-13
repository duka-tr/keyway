# Desktop quick-access panel. Brand terms come from the branding pack.

## Setup

setup-title = Create your vault
setup-intro = Your vault is encrypted with a master password. Without it or your recovery key, nobody can open the vault, not even { -vendor-name }.
setup-password = Master password
setup-confirm = Repeat master password
# $min is the minimum number of characters.
setup-hint = At least { $min } characters. A long passphrase is best.
setup-create = Create vault
setup-mismatch = The passwords do not match.
password-too-short = The password is too short: at least { $min } characters are needed, it has { $count } now.
setup-working = Creating the vault…

## Recovery key (shown once after creation or recovery)

recovery-title = Your recovery key
recovery-intro = This key is the only way back into your vault if you forget the master password. Write it down or print it and keep it somewhere safe. It is shown only once.
recovery-print = Print
recovery-copy = Copy
recovery-confirm = I have stored my recovery key safely
recovery-continue = Continue

## Unlock and recover

unlock-title = Unlock your vault
unlock-password = Master password
unlock-submit = Unlock
unlock-working = Unlocking…
unlock-forgot = Forgot your master password?
recover-title = Recover with your recovery key
recover-key = Recovery key
recover-new-password = New master password
recover-submit = Recover vault
recover-back = Back to unlock

## Main panel

panel-search-placeholder = Search entries, systems, users…
panel-search-label = Search
panel-empty = No entries yet. Add your first system.
panel-no-results = No matches.
panel-add-entry = New entry
panel-lock = Lock
# $shortcut is a key combination such as Ctrl+Alt+K.
panel-shortcut-hint = { $shortcut } opens this panel from anywhere
panel-keys-hint = Enter: fill in · Esc: close
panel-choose-first = No entry matches this window. Choose one with the arrow keys or the mouse first, then press Enter.
entry-copy-username = Copy username
entry-copy-password = Copy password
entry-edit = Edit
entry-password-not-stored = Password not stored (policy)
folder-edit = Edit folder
panel-capture-allowed = Visible in screen sharing

## Feedback

# $seconds is the time until the clipboard is cleared.
toast-copied = Copied. Clears in { $seconds } s.
toast-saved = Saved.
toast-deleted = Deleted.
toast-auto-locked = Locked after inactivity.
toast-locked-screen = Locked because Windows was locked.
toast-locked-sleep = Locked after the computer woke from sleep.

## Editors

editor-new-entry = New entry
editor-edit-entry = Edit entry
editor-new-folder = New folder
editor-edit-folder = Edit folder
editor-name = Name
editor-folder = Folder
editor-folder-none = No folder
editor-password = Password
editor-password-keep = Leave empty to keep the current password
editor-show-password = Show password
editor-never-store = Never store the password (typed in by hand each time)
editor-notes = Notes
editor-save = Save
editor-cancel = Cancel
editor-delete = Delete
# $name is the item being deleted.
editor-confirm-delete = “{ $name }” will be deleted for good. Do you want to go on?
entry-delete-title = Delete entry
folder-delete-title = Delete folder


## Fields

field-username = Username
field-url = Address (URL)
field-sid = System ID (SID)
field-client = Client
field-language = Logon language
field-app-server = Application server
field-instance = Instance number
field-router = SAP router string
field-vpn-client = VPN client
field-gateway = Gateway
field-group = Group / realm
field-host = Host
field-port = Port
field-domain = Domain

## Errors (one per application error code)

error-no-vault = No vault found.
error-vault-exists = A vault already exists.
error-not-a-vault = This file is not a vault.
error-locked = The vault is locked.
error-wrong-password = Wrong master password.
error-invalid-recovery-key = The recovery key is not valid. Check it for typos.
error-wrong-recovery-key = This recovery key does not belong to this vault.
# $min is the minimum number of characters.
error-weak-password = The master password must have at least { $min } characters.
error-weak-share-password = The share password needs at least { $minShare } characters.
error-common-password = This password is very easy to guess. Use a phrase of a few words instead of common words, neighbouring keys or numbers.
error-corrupt = The vault is damaged or was changed outside the app.
error-not-found = This item no longer exists.
error-field-not-found = This entry has no such value.
error-name-required = Please enter a name.
error-policy-violation = This entry is set to never store passwords.
error-invalid-parent = This folder cannot be used here.
error-folder-not-empty = Only empty folders can be deleted.
error-clipboard = The clipboard is busy. Please try again.
error-io = The vault file could not be written.
error-internal = Something went wrong.

## Simple entries: username, password, notes and user-defined fields

editor-username = Username
editor-add-field = Add field
editor-field-label = Field name
editor-field-value = Value
editor-field-hidden = Hidden
editor-field-remove = Remove field
editor-hidden-keep = Unchanged (type to replace)
entry-details = Show details
# $field is the user's own field name, e.g. "Login URL".
entry-copy-value = Copy { $field }

## Settings

settings-open = Settings
settings-title = Settings
settings-tab-general = General
settings-tab-security = Security
settings-tab-sharing = Sharing
settings-tab-data = Data
settings-tab-about = About
settings-number-range = Enter a number from { $min } to { $max }.
settings-startup = Start with Windows
settings-startup-hint = Starts in the notification area, locked, when you sign in.
settings-startup-blocked = Turned off in Windows. To turn it on, use Windows Settings > Apps > Startup.
settings-lock-title = Automatic lock
settings-system-activity = Count any use of the computer as activity
settings-system-activity-off = The time starts again only when you do something in { -product-name }.
settings-system-activity-on = The time starts again whenever you use the keyboard or mouse in any program. Do not leave the computer with the vault open.
settings-lock-with-windows = Lock the vault together with Windows
settings-lock-with-windows-hint = Recommended. When off, the time above applies. The vault always locks when the computer goes to sleep.
settings-capture-title = Screen sharing
settings-capture = Show in screen sharing and screenshots
settings-capture-hint = Turn this on for a presentation. It turns itself off when { -product-name } quits. The recovery key is never visible.
settings-language = Interface language
settings-language-system = System language
# Language names are written in their own language.
language-en = English
language-tr = Türkçe
settings-auto-lock = Lock when idle (minutes, at most 240)
settings-clipboard = Clear copied values after (seconds)
settings-tray-hint = The tray menu switches language after a restart.
settings-password-title = Change master password
settings-password-current = Current master password
settings-password-new = New master password
settings-password-confirm = Repeat new master password
settings-password-submit = Change password
toast-password-changed = Master password changed.
settings-password-hint = Changing the password re-encrypts the vault with a new key and gives you a new recovery key; the old recovery key stops working. Windows Hello must be turned on again.
recovery-replaced = Your master password was changed and the vault was re-encrypted with a new key. This is your new recovery key: the old one no longer works. If you used Windows Hello, turn it on again in Settings.
# $version is a semantic version such as 0.1.0.
settings-version = Version { $version }
settings-about-title = About
settings-about-developer = Developer
settings-about-website = Website
settings-about-support = Support
settings-about-privacy = Privacy policy
settings-about-terms = Terms of use
settings-about-source = Source code
settings-about-licenses = Open-source licenses
settings-about-licenses-hint = { -product-name } uses the open-source components below. Each is distributed under its own license; the license texts follow.
error-invalid-field = Field names must be filled in and unique (“password” and “name” are reserved).
error-invalid-settings = A setting is outside the allowed range.

## Auto-type (fill in username and password)

entry-autotype = Fill in username and password
error-nothing-to-type = This entry has no username or password to fill in.
error-auto-type-target-lost = The window to fill in is no longer active, so nothing was typed. Click into the login form and open the panel again.
error-auto-type-blocked = Windows blocked typing into this window (it may run as administrator). Copy the values instead.

## Panel shortcut

settings-hotkey = Shortcut to open the panel
settings-hotkey-change = Change
settings-hotkey-press = Press the new shortcut… (Esc: cancel)
settings-hotkey-hint = Combine Ctrl, Alt or Win with a letter, digit, function key or Space. Ctrl+Alt shortcuts can clash with AltGr characters on some keyboards (on Turkish Q, Ctrl+Alt+Q types @).
# $shortcut is a key combination such as Ctrl+Alt+K.
toast-hotkey-saved = Shortcut set to { $shortcut }.
error-invalid-hotkey = This shortcut cannot be used. Combine Ctrl, Alt or Win with a letter, digit, function key or Space.
error-hotkey-unavailable = Another application already uses this shortcut. The previous shortcut is still active.

## Export and import

# $name is the folder being exported.
transfer-export-title = Export: { $name }
transfer-export-all-title = Export the whole vault
transfer-format = Format
transfer-format-package = Encrypted share package (.kwx), recommended
transfer-format-csv = CSV, unencrypted
transfer-share-password = Share password
transfer-share-confirm = Repeat the share password
transfer-share-hint = The recipient opens the package with this password. Send it through a different channel than the file, for example by phone.
transfer-csv-warning = A CSV file is not encrypted: anyone who opens it can read every password in it. Enter your master password to confirm.
transfer-master-password = Master password
transfer-package-master-hint = Enter your master password to confirm: the package holds every password in it.
transfer-export-submit = Export…
transfer-import-title = Import
transfer-import-choose = Choose file…
transfer-import-hint = Share packages (.kwx) and CSV files are supported. From Excel, save as “CSV UTF-8” or “CSV (comma delimited)”.
transfer-import-target = Target folder
transfer-import-submit = Import
toast-exported = Exported.
# $entries and $folders are counts.
toast-imported = Imported { $entries ->
    [one] 1 entry
   *[other] { $entries } entries
} and { $folders ->
    [one] 1 folder
   *[other] { $folders } folders
}.
settings-transfer-title = Export and import
settings-export-all = Export the whole vault
settings-import = Import
error-invalid-import = The file could not be read: it is not a valid share package or CSV.
error-wrong-share-password = Wrong share password, or the package was altered.

## Windows Hello

unlock-hello = Unlock with Windows Hello
unlock-hello-working = Waiting for Windows Hello…
settings-hello-title = Windows Hello (experimental)
settings-hello-hint = Unlock with fingerprint, face or PIN. The master password always keeps working. Windows Hello may ask twice while it is being turned on.
settings-hello-enable = Turn on
settings-hello-disable = Turn off
settings-hello-on = On for this vault.
settings-hello-unavailable = Windows Hello is not set up on this computer.
toast-hello-enabled = Windows Hello is on.
toast-hello-disabled = Windows Hello is off.
error-hello-unavailable = Windows Hello is not set up on this computer.
error-hello-cancelled = Windows Hello was canceled.
error-hello-not-enabled = Windows Hello is not set up for this vault. Unlock with your master password and turn it on again in Settings.
error-hello-failed = Windows Hello did not work. Unlock with your master password.

## Window matching (ADR 0016)

panel-for-window = For this window · { $window }
panel-all-entries = All entries
editor-window-rules = Window matching
editor-window-process = Program (e.g. saplogon.exe)
editor-window-title = Window title
editor-window-add = Add rule
editor-window-remove = Remove rule
error-invalid-window-rule = A window rule needs a program or a title (at most 260 characters each, 20 rules per entry).
editor-window-none = Not linked to a window yet. Open the panel from the login window, then choose “Link to this window”.
editor-window-link = Link to this window
editor-window-advanced = Advanced
editor-window-pattern-hint = Every part that is filled in must match. In the title, * stands for any text.
editor-window-sap = SAP · { $sid }
panel-sap-missing = No entry for { $sid } yet — add one
editor-folder-new = New folder…
editor-folder-new-name = Name of the new folder

## Reset the vault

settings-reset-title = Reset vault
settings-reset-hint = Deletes every entry and folder and starts over with a new, empty vault. The key to your shared vaults is kept in this vault too, so you leave them. Your settings are kept.
settings-reset-open = Reset vault…
settings-reset-warning = All entries, folders and passwords in this vault will be deleted for good, and Windows Hello will be turned off. This cannot be undone. Export what you want to keep first.
settings-reset-confirm = I understand that everything in this vault will be deleted.
settings-reset-submit = Delete everything
settings-reset-shared-title = Shared vaults
settings-reset-shared-delete = You are its only member: it is deleted on the server too.
settings-reset-shared-leave = You leave this vault; the other members keep using it.
settings-reset-shared-blocked = You are its only admin. Make another member an admin first, or delete the vault for everyone.
settings-reset-offline = The server cannot be reached. If you reset anyway, the shared vault stays on the server and you can never open it again.
settings-reset-force = Reset anyway

## Auto-type modes

editor-autotype = Auto-type
editor-autotype-standard = Username, Tab, password, Enter
editor-autotype-two-step = Two steps: username, Enter, then password (Microsoft, Google)
editor-autotype-password-only = Password and Enter only

## Expand / collapse all, re-import

panel-expand-all = Expand all folders
panel-collapse-all = Collapse all folders
# $entries, $folders and $updated are counts.
toast-imported-updated = Added { $entries ->
    [one] 1 entry
   *[other] { $entries } entries
} and { $folders ->
    [one] 1 folder
   *[other] { $folders } folders
}; updated { $updated ->
    [one] 1 existing item
   *[other] { $updated } existing items
}.

## Shared vaults: errors

error-sync-offline = The server cannot be reached. Your local copy still works; changes need a connection.
error-sync-removed = You are no longer a member of this shared vault. Its copy on this computer was deleted.
error-sync-access-lost = The server says you no longer have access to this shared vault, but sent no signed proof. The copy on this computer is kept. Ask an admin of the vault.
error-item-ambiguous = This entry exists in more than one shared vault with the same identity, so { -product-name } does not use it. Ask the vaults' admins to check it.
error-sync-forbidden = Your role in this shared vault does not allow this.
error-invite-unusable = This invite code was already used, canceled or has expired. Ask for a new one.
error-invalid-code = This code is not valid. Check for a typing error.
error-device-code-unusable = This device code was already used or its 15 minutes are over. Show a new code on your other computer.
error-other-identity = This computer is connected to the shared vaults above as another person; the code was not used and still works. To add this computer, first leave those vaults. To keep what is in them, first invite your identity from your other computer to those vaults.
error-device-limit = The organization of this vault allows no more computers per person. Ask the server's owner to remove a computer you no longer use or to raise the limit.
error-creation-token = This server needs a vault creation token (ask the server's owner).
error-account-suspended = The owner of the server has paused the account of this vault. The copy on this computer keeps working; changes are not synced.
error-account-expired = The subscription of this vault on the server has ended. The copy on this computer keeps working; changes are not synced.
error-sync-conflict = Someone else changed this entry meanwhile. Their version is shown now: make your change again and save.
error-key-missing = The key for this part of the shared vault has not arrived yet. Try again in a moment.
error-incompatible-server = The server runs a different version of { -product-name }. Update the app or the server.
error-sync-failed = The server refused the change or sent data that failed the security checks.
error-reset-blocked = You are the only admin of a shared vault other people use. Make another member an admin first, or delete the vault.

## Shared vaults (ADR 0017)

vault-tabs = Vaults
vault-all = All
vault-personal = Personal
editor-vault = Vault
role-viewer = Viewer
role-editor = Editor
role-organiser = Organizer
role-admin = Admin
role-viewer-hint = Can fill in and copy entries in the folders they see.
role-editor-hint = Viewer, plus adding, changing and deleting entries and sub-folders.
role-organiser-hint = Editor, plus creating, renaming and deleting top-level folders. Sees every folder.
role-admin-hint = Everything, including members, invites and the vault itself. Admins see every folder.
report-created = Created: { $item }
report-updated = Changed: { $item }
report-deleted = Deleted: { $item }
shared-title = Shared vaults
shared-hint = Share folders with your team. Everything is end-to-end encrypted: the server never sees names or passwords.
shared-manage = Members and settings
# $role is a role name, $count the number of members.
shared-vault-line = { $role } · { $count ->
    [one] 1 member
   *[other] { $count } members
}
shared-create = Create a shared vault
shared-join = Join with a code
shared-device = Add this computer (code from another computer)
shared-name = Name of the shared vault
shared-server = Server address
shared-token = Creation token (if the server needs one)
shared-create-hint = The server stores only encrypted data. You become the vault's first admin.
shared-join-code = Invite code
shared-join-hint = Paste the KWI2- code you received. It works once.
shared-device-code = Device code
shared-device-hint = On your other computer, choose Settings > Sharing > "Connect another computer of mine" and paste the KWD1- code here within 15 minutes. All shared vaults of that computer come to this one.
shared-link = Connect another computer of mine
shared-link-hint = The code moves your identity to the other computer. Because that computer then works as you, all the shared vaults below come to it; a single vault cannot be chosen. On the other computer, go to Settings > Sharing > "Add this computer". The code works once, for 15 minutes. To share a vault with another person, do not use this: invite them under the vault's "Members and settings".
shared-link-vaults = Vaults to connect: { $names }
shared-link-start = Show the code
shared-link-done = Close
shared-first-hint = If you already use shared vaults in { -product-name } on another computer, first get a code there and connect this computer with "Add this computer". Otherwise this computer registers you as a separate person, and the two identities cannot be merged later.
shared-create-submit = Create
shared-join-submit = Join
shared-device-submit = Add this computer
shared-working = Working…
sharing-subtitle = Your role: { $role } · { $count ->
    [one] 1 member
   *[other] { $count } members
}
sharing-tab-members = Members
sharing-tab-invites = Invite
sharing-tab-report = Changes
sharing-tab-vault = Vault
sharing-you = you
sharing-unnamed = (no name)
sharing-role = Role
sharing-scope-all = All folders
sharing-scope-excluded = { $count ->
    [one] 1 folder excluded, new ones included
   *[other] { $count } folders excluded, new ones included
}
sharing-scope-only = { $count ->
    [0] No folders
    [one] 1 folder
   *[other] { $count } folders
}
sharing-scope-mode-all = All folders: including those added later
sharing-scope-mode-only = Only the ones I choose: new folders are not given automatically
sharing-scope-none = No folder chosen: the person sees only entries outside any folder.
sharing-scope-legacy = New folders currently reach this person automatically (earlier setting). When you save, only the folders you choose remain.
sharing-scope-role-all = Organizers and admins see every folder, including those added later.
sharing-remove = Remove from the vault
sharing-remove-confirm = { $name } will be removed from this vault. Their access ends at once and the keys are replaced. The copy on their computer is deleted the next time { -product-name } there reaches the server. Changing the passwords they could see is recommended too.
sharing-remove-submit = Remove member
sharing-make-admin-title = Make admin
sharing-make-admin-confirm = { $name } will see every folder, manage members, be able to remove you and delete the vault. Do you want to go on?
sharing-make-admin-submit = Make admin
sharing-working = Applying the change, re-encrypting folders if needed…
sharing-gone = This shared vault is no longer on this computer.
sharing-exposed-title = These passwords were visible to the removed person; consider changing them:
sharing-dismiss = Got it
sharing-folders = Folders
sharing-no-folders = This vault has no top-level folders yet.
sharing-invite-title = Invite a person
sharing-invite-hint = Choose a role and the folders they will see. They get access as soon as they enter the code; you do not need to be online.
sharing-invite-name = Name
sharing-invite-days = Code valid for
sharing-days = { $count ->
    [one] 1 day
   *[other] { $count } days
}
sharing-invite-create = Create the code
sharing-code-hint = Send this code to the person through a trusted channel (e.g. Teams or e-mail). Anyone who has it can join once, until it expires.
sharing-copy-code = Copy the code
sharing-pending-title = Open invites
sharing-pending-none = No open invites.
sharing-invite-line = { $name } · { $role } · valid until { $date }
sharing-revoke = Cancel
sharing-loading = Loading…
sharing-report-empty = No changes yet.
sharing-report-time = When
sharing-report-who = Who
sharing-report-what = What
sharing-report-unknown = (deleted or not visible)
sharing-vault-title = This vault
sharing-server = Server: { $server }
sharing-vault-name = Vault name
sharing-rename = Rename
sharing-export-title = Backup and export
sharing-export-hint = As an admin you can export the whole vault with its passwords, as an encrypted package or, for example to hand it over at the end of a project, as an unencrypted CSV file. For a single folder, edit that folder in the panel.
sharing-export-open = Export…
sharing-danger-title = Leave or delete
sharing-leave = Leave this vault
sharing-leave-local-title = Remove from this computer only
sharing-leave-local = Remove { $name } from this computer only? Your membership on the server stays.
sharing-leave-local-submit = Remove from this computer
sharing-leave-confirm = You will leave { $name }. The copy on this computer is deleted; to come back, an admin has to invite you again.
sharing-leave-submit = Leave
sharing-delete = Delete for everyone
sharing-delete-title = Delete the vault for everyone
sharing-delete-confirm = { $name } and everything in it will be deleted for all members. This cannot be undone.
sharing-sole-admin = You are the only admin of this vault. If you lose this computer or reset { -product-name }, nobody can manage it. Make a trusted member an admin, and connect a second computer under Settings > Sharing > "Connect another computer of mine".
sharing-viewer-hint = Only admins can invite people and change roles.
folder-parent = Parent folder
folder-actions = Folder actions
folder-action-export = Export…
folder-action-export-hint = Save to a file, as a backup or to share with someone
folder-action-copy = Copy to a shared vault…
folder-action-copy-hint = The folder stays here too
folder-action-move = Move to a shared vault…
folder-action-move-hint = It is deleted from your personal vault
folder-copy-title = Copy to a shared vault
folder-move-title = Move to a shared vault
folder-copy-explain = “{ $name }”, its sub-folders and { $count ->
        [one] its entry
       *[other] { $count } entries
    } (with passwords) are copied into the vault you choose, as a new top-level folder. The folder stays here too.
folder-move-explain = “{ $name }”, its sub-folders and { $count ->
        [one] its entry
       *[other] { $count } entries
    } (with passwords) are moved into the vault you choose, as a new top-level folder, and deleted from your personal vault.
folder-target = Target vault
editor-back = Back
folder-copy-submit = Copy
folder-move-submit = Move
folder-delete-tree-confirm = “{ $name }”, its sub-folders and { $count ->
        [one] its entry
       *[other] { $count } entries
    } will be deleted for good. Do you want to go on?
toast-shared-created = Shared vault created.
toast-shared-joined = You joined the shared vault.
toast-shared-removed = You were removed from { $name }; its copy on this computer was deleted.
toast-device-added = { $count ->
    [one] This computer is connected; 1 shared vault came: { $names }
   *[other] This computer is connected; { $count } shared vaults came: { $names }
}
toast-invite-created = Invite code created.
toast-invite-revoked = Invite canceled.
toast-member-removed = Member removed; keys changed.
toast-left = You left the vault.
toast-folder-copied = { $count ->
    [one] 1 entry copied.
   *[other] { $count } entries copied.
}
toast-folder-moved = { $count ->
    [one] 1 entry moved.
   *[other] { $count } entries moved.
}
toast-folder-deleted = { $count ->
    [one] Folder and 1 entry deleted.
   *[other] Folder and { $count } entries deleted.
}
shared-my-name = Your name (shown to members)

## Password generator

generator-title = Generate password
generator-open = Generate password
generator-shortcut = Generate password (Ctrl+G)
generator-hint = The value is made on this computer with a secure random source; it is never stored or sent anywhere.
generator-kind = Kind
generator-kind-password = Password
generator-kind-pin = PIN
generator-kind-key = Key
generator-length = Length: { $count }
generator-upper = Upper case (A-Z)
generator-lower = Lower case (a-z)
generator-digits = Digits (0-9)
generator-symbols = Special characters (!#$%…)
generator-avoid-ambiguous = Avoid characters that look alike (0 O 1 l I)
generator-exclude = Do not use these characters
generator-key-size = Size
generator-bytes = { $count } bytes ({ $bits } bits)
generator-key-format = Format
generator-format-hex = Hexadecimal
generator-format-base64 = Base64
generator-format-base64-url = Base64 (safe in addresses)
generator-again = Generate again
generator-strength = About { $bits } bits · { $word }
generator-weak = weak
generator-fair = fair
generator-strong = strong
generator-very-strong = very strong
generator-copy = Copy
generator-new-entry = Save as a new entry
generator-use = Use
error-invalid-generator = These options leave nothing to choose from: pick at least one kind of character, or exclude fewer characters.
