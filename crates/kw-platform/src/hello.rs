//! Windows Hello (ADR 0015): sign a per-vault challenge with a TPM-backed key that only
//! Windows Hello (fingerprint, face, PIN) can use. The signature is deterministic
//! (RSA PKCS#1 v1.5), so the same challenge always yields the same key material.
//!
//! All calls block on the Hello prompt: call them from a worker thread, never the UI
//! thread.

use zeroize::Zeroizing;

/// Why a Hello operation did not produce a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloError {
    /// Windows Hello is not set up on this device / account.
    Unavailable,
    /// The user dismissed the prompt or chose the password instead.
    Cancelled,
    /// No credential with that name (Hello was reset, or another device).
    NotFound,
    /// Any other failure (TPM locked, unexpected status).
    Failed,
}

/// Last Windows Hello step and the status Windows returned (no secrets), for the
/// diagnostics log. Empty on other platforms.
pub fn last_diagnostic() -> String {
    #[cfg(windows)]
    {
        windows::last_diagnostic()
    }
    #[cfg(not(windows))]
    {
        String::new()
    }
}

/// Abstraction so the app logic can be tested without a real Hello prompt.
pub trait Authenticator: Send + Sync {
    /// Whether Hello can be used right now.
    fn is_available(&self) -> bool;
    /// Create (or replace) the credential `name` and sign `challenge` with it.
    fn enroll(&self, name: &str, challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>, HelloError>;
    /// Sign `challenge` with the existing credential `name`.
    fn sign(&self, name: &str, challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>, HelloError>;
    /// Delete the credential `name` (best effort).
    fn remove(&self, name: &str);
}

/// The real Windows Hello.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsHello;

impl Authenticator for WindowsHello {
    fn is_available(&self) -> bool {
        #[cfg(windows)]
        {
            windows::is_supported()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    fn enroll(&self, name: &str, challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>, HelloError> {
        #[cfg(windows)]
        {
            windows::enroll(name, challenge)
        }
        #[cfg(not(windows))]
        {
            let _ = (name, challenge);
            Err(HelloError::Unavailable)
        }
    }

    fn sign(&self, name: &str, challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>, HelloError> {
        #[cfg(windows)]
        {
            windows::sign(name, challenge)
        }
        #[cfg(not(windows))]
        {
            let _ = (name, challenge);
            Err(HelloError::Unavailable)
        }
    }

    fn remove(&self, name: &str) {
        #[cfg(windows)]
        windows::remove(name);
        #[cfg(not(windows))]
        let _ = name;
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use std::time::{Duration, Instant};

    use ::windows::Security::Credentials::{
        KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
    };
    use ::windows::Security::Cryptography::CryptographicBuffer;
    use ::windows::core::{Array, HSTRING};
    use std::sync::Mutex;

    use windows_sys::Win32::UI::WindowsAndMessaging::{
        ASFW_ANY, AllowSetForegroundWindow, BringWindowToTop, FindWindowW, GetForegroundWindow,
        SetForegroundWindow,
    };
    use zeroize::Zeroizing;

    use super::HelloError;

    static LAST: Mutex<String> = Mutex::new(String::new());

    fn note(step: &str, detail: impl std::fmt::Debug) {
        if let Ok(mut last) = LAST.lock() {
            *last = format!("{step}: {detail:?}");
        }
    }

    pub fn last_diagnostic() -> String {
        LAST.lock().map(|s| s.clone()).unwrap_or_default()
    }

    fn map_status(status: KeyCredentialStatus) -> HelloError {
        match status {
            KeyCredentialStatus::UserCanceled | KeyCredentialStatus::UserPrefersPassword => {
                HelloError::Cancelled
            }
            KeyCredentialStatus::NotFound => HelloError::NotFound,
            _ => HelloError::Failed,
        }
    }

    /// The Hello prompt is shown by a separate system process. Windows only lets it take
    /// the foreground if the current foreground process (us) allows it; without that the
    /// prompt can sit unnoticed behind other windows. Allow it, then keep bringing the
    /// prompt forward until it is in front (up to ten seconds).
    fn raise_prompt() {
        // SAFETY: plain Win32 call; ASFW_ANY lets any process set the foreground window.
        unsafe { AllowSetForegroundWindow(ASFW_ANY) };
        std::thread::spawn(|| {
            let class: Vec<u16> = "Credential Dialog Xaml Host\0".encode_utf16().collect();
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(10) {
                // SAFETY: `class` is a valid NUL-terminated UTF-16 string; a null title is allowed.
                let hwnd = unsafe { FindWindowW(class.as_ptr(), std::ptr::null()) };
                if !hwnd.is_null() {
                    // SAFETY: `hwnd` is a live window handle just returned by FindWindowW.
                    unsafe {
                        BringWindowToTop(hwnd);
                        SetForegroundWindow(hwnd);
                    }
                    // SAFETY: no preconditions.
                    if unsafe { GetForegroundWindow() } == hwnd {
                        return;
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
    }

    /// Raw result of the availability query, for diagnostics.
    pub fn is_supported_raw() -> ::windows::core::Result<bool> {
        KeyCredentialManager::IsSupportedAsync().and_then(|op| op.join())
    }

    pub fn is_supported() -> bool {
        is_supported_raw().unwrap_or(false)
    }

    fn sign_with(
        credential: &KeyCredential,
        challenge: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, HelloError> {
        let buffer =
            CryptographicBuffer::CreateFromByteArray(challenge).map_err(|_| HelloError::Failed)?;
        raise_prompt();
        let result = credential
            .RequestSignAsync(&buffer)
            .and_then(|op| op.join())
            .map_err(|e| {
                note("sign request", &e);
                HelloError::Failed
            })?;
        let status = result.Status().map_err(|_| HelloError::Failed)?;
        note("sign", status);
        if status != KeyCredentialStatus::Success {
            return Err(map_status(status));
        }
        let signature = result.Result().map_err(|_| HelloError::Failed)?;
        let mut bytes = Array::<u8>::new();
        CryptographicBuffer::CopyToByteArray(&signature, &mut bytes)
            .map_err(|_| HelloError::Failed)?;
        Ok(Zeroizing::new(bytes.to_vec()))
    }

    pub fn enroll(name: &str, challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>, HelloError> {
        if !is_supported() {
            return Err(HelloError::Unavailable);
        }
        raise_prompt();
        let created = KeyCredentialManager::RequestCreateAsync(
            &HSTRING::from(name),
            KeyCredentialCreationOption::ReplaceExisting,
        )
        .and_then(|op| op.join())
        .map_err(|e| {
            note("create request", &e);
            HelloError::Failed
        })?;
        let status = created.Status().map_err(|_| HelloError::Failed)?;
        note("create", status);
        if status != KeyCredentialStatus::Success {
            return Err(map_status(status));
        }
        let credential = created.Credential().map_err(|_| HelloError::Failed)?;
        sign_with(&credential, challenge)
    }

    pub fn sign(name: &str, challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>, HelloError> {
        match is_supported_raw() {
            Ok(true) => {}
            other => {
                note("availability", other);
                return Err(HelloError::Unavailable);
            }
        }
        let opened = KeyCredentialManager::OpenAsync(&HSTRING::from(name))
            .and_then(|op| op.join())
            .map_err(|e| {
                note("open request", &e);
                HelloError::Failed
            })?;
        let status = opened.Status().map_err(|_| HelloError::Failed)?;
        note("open", status);
        if status != KeyCredentialStatus::Success {
            return Err(map_status(status));
        }
        let credential = opened.Credential().map_err(|_| HelloError::Failed)?;
        sign_with(&credential, challenge)
    }

    pub fn remove(name: &str) {
        let _ = KeyCredentialManager::DeleteAsync(&HSTRING::from(name)).and_then(|op| op.join());
    }
}

#[cfg(test)]
mod tests {
    use super::{Authenticator, WindowsHello};

    /// Queries Hello availability (no prompt). Run via `cargo xtask desktop-tests`.
    #[cfg(windows)]
    #[test]
    #[ignore = "requires interactive Windows desktop"]
    fn desktop_hello_availability_query() {
        // Must not panic or hang; the answer depends on the machine.
        let available = WindowsHello.is_available();
        println!("Windows Hello available: {available}");
        println!("raw query: {:?}", super::windows::is_supported_raw());
    }
}
