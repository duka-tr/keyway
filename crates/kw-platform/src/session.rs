//! Workstation session state (threat model T5: lock the vault when the OS locks).

/// Whether the interactive desktop is currently locked (lock screen / secure desktop).
///
/// On Windows the input desktop cannot be opened while the workstation is locked; this
/// is the documented, polling-friendly way to detect it without a message window.
pub fn is_workstation_locked() -> bool {
    #[cfg(windows)]
    {
        windows::is_locked()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use windows_sys::Win32::System::StationsAndDesktops::{
        CloseDesktop, DESKTOP_SWITCHDESKTOP, OpenInputDesktop,
    };

    pub fn is_locked() -> bool {
        // SAFETY: plain Win32 call with constant arguments; a null result means the input
        // desktop (Winlogon while locked) is not accessible to us.
        let desktop = unsafe { OpenInputDesktop(0, 0, DESKTOP_SWITCHDESKTOP) };
        if desktop.is_null() {
            return true;
        }
        // SAFETY: `desktop` is a valid handle returned above and closed exactly once.
        unsafe { CloseDesktop(desktop) };
        false
    }
}

#[cfg(test)]
mod tests {
    /// Run on an unlocked desktop via `cargo xtask desktop-tests`.
    #[cfg(windows)]
    #[test]
    #[ignore = "requires interactive Windows desktop"]
    fn desktop_unlocked_session_detected() {
        assert!(!super::is_workstation_locked());
    }
}
