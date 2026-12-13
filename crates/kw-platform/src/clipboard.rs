//! Secure clipboard (threat model T6).
//!
//! Secrets are written with the formats Windows uses to keep data out of clipboard
//! history and cloud clipboard, and are cleared after a timeout — but only if the
//! clipboard still holds *our* content (the user may have copied something else since).

use std::sync::Arc;
use std::time::Duration;

use crate::PlatformError;

/// Default time after which a copied secret is cleared.
pub const DEFAULT_CLEAR_AFTER: Duration = Duration::from_secs(30);

/// Operating-system clipboard access.
pub trait ClipboardBackend: Send + Sync + 'static {
    /// Write sensitive text, excluded from history/cloud sync where the OS supports it.
    /// Returns the clipboard sequence number identifying this content.
    fn write_sensitive(&self, text: &str) -> Result<u64, PlatformError>;
    /// Current clipboard sequence number (changes whenever anyone writes).
    fn sequence(&self) -> u64;
    /// Empty the clipboard.
    fn clear(&self) -> Result<(), PlatformError>;
    /// The current plain text on the clipboard, if it can be read. Used to recognize our
    /// own secret after another program re-published it (new sequence number, same text).
    fn text(&self) -> Option<zeroize::Zeroizing<String>> {
        None
    }
}

/// What we last copied: its sequence number and a keyed hash of its text (the text itself
/// is not kept).
type Copied = (u64, [u8; 32]);

/// Keyed SHA-256 of clipboard text (the key is random per clipboard and never stored).
fn digest(key: &[u8; 32], text: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(key);
    h.update(text.as_bytes());
    h.finalize().into()
}

/// Whether the clipboard still holds what we copied: the same sequence number (fast
/// path), or the same text after another program re-published it (clipboard managers,
/// remote-desktop clipboard sync; audit D-8).
fn still_ours<B: ClipboardBackend + ?Sized>(backend: &B, key: &[u8; 32], copied: Copied) -> bool {
    backend.sequence() == copied.0
        || backend
            .text()
            .is_some_and(|t| digest(key, t.as_str()) == copied.1)
}

/// Outcome of the delayed clear, for diagnostics and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClearOutcome {
    /// Our content was still there and has been removed.
    Cleared,
    /// Someone copied something else; left untouched.
    Superseded,
    /// Clearing failed (e.g. clipboard busy).
    Failed,
}

/// Handle to the background clear of one copy operation.
#[derive(Debug)]
pub struct ClearHandle(std::thread::JoinHandle<ClearOutcome>);

impl ClearHandle {
    /// Wait for the clear to happen (tests, shutdown).
    pub fn wait(self) -> ClearOutcome {
        self.0.join().unwrap_or(ClearOutcome::Failed)
    }
}

/// Copies secrets and clears them after a timeout.
pub struct SecureClipboard<B: ClipboardBackend> {
    backend: Arc<B>,
    clear_after_ms: std::sync::atomic::AtomicU64,
    key: [u8; 32],
    last: Arc<std::sync::Mutex<Option<Copied>>>,
}

impl<B: ClipboardBackend> SecureClipboard<B> {
    /// Create with a backend and a clear timeout.
    pub fn new(backend: B, clear_after: Duration) -> Self {
        let mut key = [0u8; 32];
        // Without OS randomness the hash is merely unkeyed; it still only compares texts.
        let _ = getrandom::getrandom(&mut key);
        Self {
            backend: Arc::new(backend),
            clear_after_ms: std::sync::atomic::AtomicU64::new(duration_ms(clear_after)),
            key,
            last: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    /// Clear the clipboard now if it still holds the last secret we copied (locking).
    /// Content the user copied since then is left alone.
    pub fn clear_if_ours(&self) -> ClearOutcome {
        let copied = self
            .last
            .lock()
            .map(|mut l| l.take())
            .unwrap_or_else(|p| p.into_inner().take());
        match copied {
            Some(c) if still_ours(&*self.backend, &self.key, c) => match self.backend.clear() {
                Ok(()) => ClearOutcome::Cleared,
                Err(_) => ClearOutcome::Failed,
            },
            _ => ClearOutcome::Superseded,
        }
    }

    /// Copy `text`; it is cleared after the timeout unless replaced in the meantime.
    pub fn copy(&self, text: &str) -> Result<ClearHandle, PlatformError> {
        let ours = self.backend.write_sensitive(text)?;
        let copied = (ours, digest(&self.key, text));
        if let Ok(mut last) = self.last.lock() {
            *last = Some(copied);
        }
        let backend = Arc::clone(&self.backend);
        let last = Arc::clone(&self.last);
        let key = self.key;
        let delay = self.clear_after();
        let handle = std::thread::Builder::new()
            .name("kw-clipboard-clear".into())
            .spawn(move || {
                std::thread::sleep(delay);
                if !still_ours(&*backend, &key, copied) {
                    return ClearOutcome::Superseded;
                }
                if let Ok(mut l) = last.lock()
                    && *l == Some(copied)
                {
                    *l = None;
                }
                match backend.clear() {
                    Ok(()) => ClearOutcome::Cleared,
                    Err(_) => ClearOutcome::Failed,
                }
            })
            .map_err(|_| PlatformError::Os {
                call: "spawn",
                code: 0,
            })?;
        Ok(ClearHandle(handle))
    }

    /// Current clear timeout.
    pub fn clear_after(&self) -> Duration {
        Duration::from_millis(
            self.clear_after_ms
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// Change the clear timeout for future copies.
    pub fn set_clear_after(&self, clear_after: Duration) {
        self.clear_after_ms.store(
            duration_ms(clear_after),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// The clipboard backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }
}

fn duration_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// The real clipboard of the current platform.
pub fn system_clipboard() -> SystemClipboard {
    #[cfg(windows)]
    {
        windows::WindowsClipboard
    }
    #[cfg(not(windows))]
    {
        UnsupportedClipboard
    }
}

/// In-memory clipboard for tests and headless use. Never touches the OS.
#[derive(Debug, Default)]
pub struct MemoryClipboard {
    seq: std::sync::atomic::AtomicU64,
    content: std::sync::Mutex<Option<zeroize::Zeroizing<String>>>,
}

impl MemoryClipboard {
    /// Current content.
    pub fn content(&self) -> Option<String> {
        self.content
            .lock()
            .ok()
            .and_then(|c| c.as_ref().map(|s| s.to_string()))
    }

    /// Simulate the user copying something else.
    pub fn user_copies(&self, text: &str) {
        if let Ok(mut c) = self.content.lock() {
            *c = Some(zeroize::Zeroizing::new(text.to_owned()));
        }
        self.seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// Simulate a clipboard manager re-publishing the current content (the sequence
    /// number changes, the text does not).
    pub fn republish(&self) {
        self.seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl ClipboardBackend for MemoryClipboard {
    fn text(&self) -> Option<zeroize::Zeroizing<String>> {
        self.content.lock().ok().and_then(|c| c.clone())
    }
    fn write_sensitive(&self, text: &str) -> Result<u64, PlatformError> {
        if let Ok(mut c) = self.content.lock() {
            *c = Some(zeroize::Zeroizing::new(text.to_owned()));
        }
        Ok(self.seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1)
    }
    fn sequence(&self) -> u64 {
        self.seq.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn clear(&self) -> Result<(), PlatformError> {
        if let Ok(mut c) = self.content.lock() {
            *c = None;
        }
        self.seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

impl<B: ClipboardBackend> ClipboardBackend for Arc<B> {
    fn write_sensitive(&self, text: &str) -> Result<u64, PlatformError> {
        (**self).write_sensitive(text)
    }
    fn sequence(&self) -> u64 {
        (**self).sequence()
    }
    fn clear(&self) -> Result<(), PlatformError> {
        (**self).clear()
    }
    fn text(&self) -> Option<zeroize::Zeroizing<String>> {
        (**self).text()
    }
}

/// Concrete clipboard type of the current platform.
#[cfg(windows)]
pub type SystemClipboard = windows::WindowsClipboard;
/// Concrete clipboard type of the current platform.
#[cfg(not(windows))]
pub type SystemClipboard = UnsupportedClipboard;

/// Clipboard for platforms without an implementation yet.
#[cfg(not(windows))]
pub struct UnsupportedClipboard;

#[cfg(not(windows))]
impl ClipboardBackend for UnsupportedClipboard {
    fn write_sensitive(&self, _: &str) -> Result<u64, PlatformError> {
        Err(PlatformError::Unsupported)
    }
    fn sequence(&self) -> u64 {
        0
    }
    fn clear(&self) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported)
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod windows {
    //! Win32 clipboard implementation.

    use std::time::Duration;

    use windows_sys::Win32::Foundation::{GetLastError, GlobalFree, HANDLE, HGLOBAL};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber,
        OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
    };
    use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
    use zeroize::Zeroizing;

    use super::ClipboardBackend;
    use crate::PlatformError;

    /// Formats that keep content out of clipboard managers, history and cloud sync.
    const EXCLUDE_FROM_MONITORING: &str = "ExcludeClipboardContentFromMonitorProcessing";
    const CAN_INCLUDE_IN_HISTORY: &str = "CanIncludeInClipboardHistory";
    const CAN_UPLOAD_TO_CLOUD: &str = "CanUploadToCloudClipboard";

    /// The Win32 clipboard.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WindowsClipboard;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn register(name: &str) -> Result<u32, PlatformError> {
        let w = wide(name);
        // SAFETY: `w` is a valid NUL-terminated UTF-16 string that outlives the call.
        let id = unsafe { RegisterClipboardFormatW(w.as_ptr()) };
        if id == 0 {
            Err(last_error("RegisterClipboardFormatW"))
        } else {
            Ok(id)
        }
    }

    fn last_error(call: &'static str) -> PlatformError {
        // SAFETY: GetLastError has no preconditions.
        let code = unsafe { GetLastError() };
        PlatformError::Os { call, code }
    }

    /// RAII guard: the clipboard is closed when dropped.
    struct Open;

    impl Open {
        fn acquire() -> Result<Self, PlatformError> {
            for _ in 0..20 {
                // SAFETY: a null owner window is allowed; we close in Drop.
                if unsafe { OpenClipboard(std::ptr::null_mut()) } != 0 {
                    return Ok(Self);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(PlatformError::ClipboardBusy)
        }
    }

    impl Drop for Open {
        fn drop(&mut self) {
            // SAFETY: we own the open clipboard (constructed only after OpenClipboard succeeded).
            unsafe { CloseClipboard() };
        }
    }

    /// Copy `bytes` into a movable global memory block and hand it to the clipboard.
    fn set_data(format: u32, bytes: &[u8]) -> Result<(), PlatformError> {
        // SAFETY: allocation size is non-zero (at least 1 byte); handle checked below.
        let mem: HGLOBAL = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1)) };
        if mem.is_null() {
            return Err(last_error("GlobalAlloc"));
        }
        // SAFETY: `mem` is a valid movable block we just allocated.
        let ptr = unsafe { GlobalLock(mem) }.cast::<u8>();
        if ptr.is_null() {
            // SAFETY: `mem` is ours and was not handed to the clipboard.
            unsafe { GlobalFree(mem) };
            return Err(last_error("GlobalLock"));
        }
        // SAFETY: `ptr` points to at least `bytes.len()` writable bytes; regions don't overlap.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
            GlobalUnlock(mem);
        }
        // SAFETY: the clipboard is open (caller holds `Open`); on success the system owns `mem`.
        let result: HANDLE = unsafe { SetClipboardData(format, mem) };
        if result.is_null() {
            let err = last_error("SetClipboardData");
            // SAFETY: ownership was not transferred, so we free it.
            unsafe { GlobalFree(mem) };
            return Err(err);
        }
        Ok(())
    }

    impl ClipboardBackend for WindowsClipboard {
        fn write_sensitive(&self, text: &str) -> Result<u64, PlatformError> {
            let exclude = register(EXCLUDE_FROM_MONITORING)?;
            let history = register(CAN_INCLUDE_IN_HISTORY)?;
            let cloud = register(CAN_UPLOAD_TO_CLOUD)?;

            let utf16 = Zeroizing::new(wide(text));
            // SAFETY: reinterpreting a u16 slice as bytes is always valid (alignment 1 for u8).
            let bytes =
                unsafe { std::slice::from_raw_parts(utf16.as_ptr().cast::<u8>(), utf16.len() * 2) };

            let _open = Open::acquire()?;
            // SAFETY: the clipboard is open.
            if unsafe { EmptyClipboard() } == 0 {
                return Err(last_error("EmptyClipboard"));
            }
            // Exclusion markers first, so monitors see them as early as possible.
            set_data(exclude, &[0])?;
            set_data(history, &0u32.to_le_bytes())?;
            set_data(cloud, &0u32.to_le_bytes())?;
            set_data(u32::from(CF_UNICODETEXT), bytes)?;
            drop(_open);
            Ok(self.sequence())
        }

        fn sequence(&self) -> u64 {
            // SAFETY: no preconditions.
            u64::from(unsafe { GetClipboardSequenceNumber() })
        }

        fn clear(&self) -> Result<(), PlatformError> {
            let _open = Open::acquire()?;
            // SAFETY: the clipboard is open.
            if unsafe { EmptyClipboard() } == 0 {
                return Err(last_error("EmptyClipboard"));
            }
            Ok(())
        }

        fn text(&self) -> Option<Zeroizing<String>> {
            let _open = Open::acquire().ok()?;
            let bytes = read_data(u32::from(CF_UNICODETEXT), MAX_TEXT_BYTES)?;
            Some(utf16_text(&bytes))
        }
    }

    /// Longest clipboard text we read back (secrets are short; larger content is not ours).
    const MAX_TEXT_BYTES: usize = 64 * 1024;

    /// Copy out the clipboard data of `format`, at most `limit` bytes and never beyond the
    /// size of the memory block (other programs control its content). The clipboard must
    /// be open. `None` if the format is absent or larger than `limit`.
    fn read_data(format: u32, limit: usize) -> Option<Zeroizing<Vec<u8>>> {
        // SAFETY: the caller holds the clipboard open; the handle is system-owned, only read.
        let h = unsafe { GetClipboardData(format) };
        if h.is_null() {
            return None;
        }
        // SAFETY: `h` is a global memory handle from the clipboard.
        let size = unsafe { GlobalSize(h) };
        if size == 0 || size > limit {
            return None;
        }
        // SAFETY: `h` is a valid global memory handle; locking it yields its base address.
        let p = unsafe { GlobalLock(h) }.cast::<u8>();
        if p.is_null() {
            return None;
        }
        // SAFETY: `p` points to the locked block of exactly `size` readable bytes.
        let out = Zeroizing::new(unsafe { std::slice::from_raw_parts(p, size) }.to_vec());
        // SAFETY: balances the GlobalLock above.
        unsafe { GlobalUnlock(h) };
        Some(out)
    }

    /// UTF-16LE bytes up to the first NUL as text (secrets are zeroized when dropped).
    fn utf16_text(bytes: &[u8]) -> Zeroizing<String> {
        let units: Zeroizing<Vec<u16>> = Zeroizing::new(
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .take_while(|u| *u != 0)
                .collect(),
        );
        Zeroizing::new(String::from_utf16_lossy(&units))
    }

    #[cfg(test)]
    impl WindowsClipboard {
        /// Read the current text and whether the history/cloud exclusion markers are set.
        /// Test-only: used by desktop tests to verify behavior on a real system.
        pub fn read_for_test(&self) -> Result<(Option<String>, bool), PlatformError> {
            let history = register(CAN_INCLUDE_IN_HISTORY)?;
            let _open = Open::acquire()?;
            let text = read_data(u32::from(CF_UNICODETEXT), MAX_TEXT_BYTES)
                .map(|b| utf16_text(&b).to_string());
            let excluded = read_data(history, 64).is_some_and(|b| b.get(..4) == Some(&[0; 4]));
            Ok((text, excluded))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type FakeClipboard = MemoryClipboard;

    #[test]
    fn smoke_clipboard_secret_cleared_after_timeout() {
        let cb = SecureClipboard::new(FakeClipboard::default(), Duration::from_millis(30));
        let handle = cb.copy("s3cret").unwrap();
        assert_eq!(cb.backend().content().as_deref(), Some("s3cret"));
        assert_eq!(handle.wait(), ClearOutcome::Cleared);
        assert_eq!(cb.backend().content(), None);
    }

    #[test]
    fn smoke_clipboard_user_content_not_cleared() {
        let cb = SecureClipboard::new(FakeClipboard::default(), Duration::from_millis(50));
        let handle = cb.copy("s3cret").unwrap();
        cb.backend().user_copies("meeting notes");
        assert_eq!(handle.wait(), ClearOutcome::Superseded);
        assert_eq!(cb.backend().content().as_deref(), Some("meeting notes"));
    }

    /// Audit D-8: a program that re-publishes the clipboard (new sequence number, same
    /// text) does not keep our secret there; clearing on lock leaves the user's own later
    /// copy alone.
    #[test]
    fn smoke_clipboard_republished_secret_still_cleared() {
        let cb = SecureClipboard::new(FakeClipboard::default(), Duration::from_millis(30));
        let handle = cb.copy("s3cret").unwrap();
        cb.backend().republish();
        assert_eq!(handle.wait(), ClearOutcome::Cleared);
        assert_eq!(cb.backend().content(), None);

        let cb = SecureClipboard::new(FakeClipboard::default(), Duration::from_secs(60));
        cb.copy("s3cret").unwrap();
        cb.backend().republish();
        assert_eq!(cb.clear_if_ours(), ClearOutcome::Cleared, "lock clears it");
        cb.copy("s3cret").unwrap();
        cb.backend().user_copies("meeting notes");
        assert_eq!(cb.clear_if_ours(), ClearOutcome::Superseded);
        assert_eq!(cb.backend().content().as_deref(), Some("meeting notes"));
    }

    /// Real Win32 clipboard. Overwrites the user's clipboard: run only via
    /// `cargo xtask desktop-tests`.
    #[cfg(windows)]
    #[test]
    #[ignore = "requires interactive Windows desktop; overwrites the clipboard"]
    fn desktop_windows_clipboard_excluded_and_cleared() {
        let cb = SecureClipboard::new(windows::WindowsClipboard, Duration::from_millis(300));
        let handle = cb.copy("Keyway desktop test şifre").unwrap();
        let (text, excluded) = cb.backend().read_for_test().unwrap();
        assert_eq!(text.as_deref(), Some("Keyway desktop test şifre"));
        assert!(excluded, "CanIncludeInClipboardHistory=0 marker missing");
        assert_eq!(handle.wait(), ClearOutcome::Cleared);
        let (text, _) = cb.backend().read_for_test().unwrap();
        assert_eq!(text, None);
    }
}
