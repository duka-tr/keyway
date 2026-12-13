//! Launching system programs by full path (audit D-14).
//!
//! `Command::new("explorer")` searches the application's own directory first; a per-user
//! install directory is writable by same-user code, so a planted `explorer.exe` would run.

use std::path::PathBuf;

/// Full path of Windows Explorer (`%WINDIR%\explorer.exe`, read from the system, not
/// from the environment).
pub fn explorer() -> PathBuf {
    windows_dir().join("explorer.exe")
}

fn windows_dir() -> PathBuf {
    #[cfg(windows)]
    {
        windows::windows_dir().unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/usr/bin")
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use std::path::PathBuf;

    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

    pub fn windows_dir() -> Option<PathBuf> {
        let mut buf = [0u16; 260];
        let capacity = u32::try_from(buf.len()).unwrap_or(0);
        // SAFETY: `buf` is a writable buffer of `capacity` UTF-16 units.
        let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), capacity) };
        let len = usize::try_from(len)
            .ok()
            .filter(|l| *l > 0 && *l < buf.len())?;
        Some(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    #[test]
    fn explorer_is_an_absolute_system_path() {
        let path = super::explorer();
        assert!(path.is_absolute());
        assert!(path.ends_with("explorer.exe"));
    }
}
