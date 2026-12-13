//! How long the user has not touched keyboard or mouse anywhere in this Windows session.

use std::time::Duration;

/// Time since the last keyboard or mouse input in the session; `None` if unknown.
pub fn system_idle() -> Option<Duration> {
    #[cfg(windows)]
    {
        windows::system_idle()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use std::time::Duration;

    use windows_sys::Win32::System::SystemInformation::GetTickCount;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

    pub fn system_idle() -> Option<Duration> {
        let mut info = LASTINPUTINFO {
            cbSize: u32::try_from(size_of::<LASTINPUTINFO>()).ok()?,
            dwTime: 0,
        };
        // SAFETY: `info` is a valid, writable LASTINPUTINFO with `cbSize` set.
        if unsafe { GetLastInputInfo(&raw mut info) } == 0 {
            return None;
        }
        // SAFETY: no preconditions.
        let now = unsafe { GetTickCount() };
        // Both are 32-bit millisecond counters that wrap together every 49.7 days.
        Some(Duration::from_millis(u64::from(
            now.wrapping_sub(info.dwTime),
        )))
    }
}
