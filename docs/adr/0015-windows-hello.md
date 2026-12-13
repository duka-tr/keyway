# 0015. Windows Hello unlock

- Status: Accepted (experimental; off by default)
- Date: 2026-11-26

## Context

The product owner signs in to Windows with a fingerprint and wants the vault to open the
same way. ADR 0004 reserved an unlock slot kind for Windows Hello. The design must not
weaken the vault file at rest and must never lock the user out.

## Decision

- **Mechanism:** `Windows.Security.Credentials.KeyCredentialManager`. A per-vault Hello
  credential (`keyway-vault-<vault id>`) holds a TPM-backed, non-exportable RSA key that
  can only be used after Hello verification. It signs a challenge
  `"keyway/v1/hello-challenge" || vault id || salt(32)`; the salt is random per enrolment
  and stored in the slot. The signature (RSA PKCS#1 v1.5, deterministic) is hashed and
  run through HKDF (`keyway/v1/kek/hello`) to a key-encryption key that wraps the vault key
  in slot kind `0x03`. The signature is never stored.
- **Enrolment** happens while unlocked. The challenge is signed twice; if the two
  signatures differ, enrolment is refused, so a non-deterministic signer can never strand
  the user with an unusable slot.
- **Unlock:** the panel asks for Hello when the user opens it (never from a background
  auto-lock). Cancelling falls back to the master password, which always works.
- **Disable** removes the slot and deletes the credential. Changing the master password
  or recovering re-keys the vault (ADR 0004 amendment) and removes the Hello slot; the
  user turns Hello on again (re-enrolment replaces the credential).
- **Prompts** are raised only when the user opens the panel with the hotkey or the tray,
  never when the program is started a second time (any process can do that; audit D-17).
- The prompt can open behind the always-on-top panel; the panel leaves always-on-top
  while a Hello request runs and the prompt window is brought to the front.

## Consequences

- A copied vault file cannot be opened with Hello on another machine or account.
- Same-user malware can trigger a Hello prompt but cannot complete it without the user.
  **Residual risk (accepted, audit A-9/D-17):** the credential name is derived from the
  vault id, which is readable in the file, and unpackaged Win32 apps may share one
  `KeyCredentialManager` scope (not verified on a device). Same-user code could then
  request a signature itself; the Windows Security prompt does not name the requesting
  app. One approval yields a permanent unlock secret for that vault until Hello is
  re-enrolled or the password changes (which now re-keys the vault). Mitigations: Hello
  stays off by default, prompts appear only on user openings, and a password change
  invalidates the Hello slot. Re-enrolling after every unlock (a second prompt each time)
  and binding the name to a DPAPI secret are possible follow-ups. The panel also calls
  `AllowSetForegroundWindow(ASFW_ANY)` during a prompt so the system dialog can come to
  the front; the host process of that dialog is not known in advance, so this stays.
- If Windows Hello is reset (new fingerprint enrolment, TPM cleared), the slot stops
  working; the UI says so and the user re-enables it after a password unlock.
- Real-device verification is manual (`cargo xtask desktop-tests` covers availability
  only); the logic is smoke-tested with a deterministic fake authenticator.

## Alternatives considered

- **DPAPI-protected vault key + `UserConsentVerifier`:** the consent prompt is only a UI
  gate; any same-user process could unprotect the key without it. Rejected.
