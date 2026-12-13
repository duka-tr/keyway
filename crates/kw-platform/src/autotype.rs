//! Auto-type (threat model T9, ADR 0013): type a key sequence into the window the user
//! was working in before opening the panel.
//!
//! Safety rules enforced here:
//! * the target is captured when the panel opens and must be re-verified as the
//!   foreground window immediately before typing — otherwise nothing is typed;
//! * our own process is never a target;
//! * text is sent as Unicode characters (layout independent, never via the clipboard).

use std::time::Duration;

use zeroize::Zeroizing;

use crate::PlatformError;

/// One step of an auto-type sequence. `Debug` never prints the text (audit E-8).
#[derive(Clone, PartialEq, Eq)]
pub enum Key {
    /// Literal text (zeroized on drop).
    Text(Zeroizing<String>),
    /// The Tab key.
    Tab,
    /// The Enter key.
    Enter,
    /// Pause, e.g. while a two-step login page loads its password field. The target is
    /// still watched: if the user switches away, typing stops.
    Wait(Duration),
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text(_) => f.write_str("Text(<redacted>)"),
            Self::Tab => f.write_str("Tab"),
            Self::Enter => f.write_str("Enter"),
            Self::Wait(d) => f.debug_tuple("Wait").field(d).finish(),
        }
    }
}

/// Window classes of the Windows shell (taskbar, desktop, tray overflow). When the panel
/// is opened from the tray or the desktop, there is no window to type into (audit D-5).
const SHELL_CLASSES: &[&str] = &[
    "Shell_TrayWnd",
    "Shell_SecondaryTrayWnd",
    "NotifyIconOverflowWindow",
    "TopLevelWindowForOverflowXamlIsland",
    "Progman",
    "WorkerW",
];

/// Whether a window class belongs to the shell (never an auto-type target).
pub fn is_shell_class(class: &str) -> bool {
    SHELL_CLASSES.contains(&class)
}

/// Type `text` one UTF-16 unit at a time, checking before **every** unit that the target
/// is still in front: if focus moves part-way, the rest of the secret is not sent to the
/// new window (audit D-6, E-6).
pub fn type_units(
    text: &str,
    mut in_front: impl FnMut() -> bool,
    mut send_unit: impl FnMut(u16) -> Result<(), PlatformError>,
) -> Result<(), AutoTypeError> {
    for unit in text.encode_utf16() {
        if !in_front() {
            return Err(AutoTypeError::TargetLost);
        }
        send_unit(unit).map_err(AutoTypeError::Platform)?;
    }
    Ok(())
}

/// A top-level window captured as an auto-type target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowRef {
    /// Native handle value.
    pub handle: isize,
    /// Owning process id.
    pub pid: u32,
}

/// What window matching needs to know about a window (ADR 0016).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WindowInfo {
    /// Executable file name, e.g. `saplogon.exe` (empty if it cannot be read, e.g. an
    /// elevated process).
    pub process: String,
    /// Window title.
    pub title: String,
}

/// Title and process name of `target`, or `None` if the window is gone.
pub fn window_info(target: WindowRef) -> Option<WindowInfo> {
    #[cfg(windows)]
    {
        windows::info(target)
    }
    #[cfg(not(windows))]
    {
        let _ = target;
        None
    }
}

/// Errors specific to auto-type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoTypeError {
    /// The target window is gone or could not be brought to the foreground.
    TargetLost,
    /// Typing failed at the OS level.
    Platform(PlatformError),
}

/// The current foreground window, unless it belongs to this process or to the shell
/// (taskbar, desktop).
pub fn foreground_window() -> Option<WindowRef> {
    #[cfg(windows)]
    {
        windows::foreground()
            .filter(|w| w.pid != std::process::id())
            .filter(|w| !windows::class_name(*w).is_some_and(|c| is_shell_class(&c)))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Bring `target` to the foreground, verify it, then type `keys`.
pub fn type_into(target: WindowRef, keys: &[Key]) -> Result<(), AutoTypeError> {
    #[cfg(windows)]
    {
        if target.pid == std::process::id() {
            return Err(AutoTypeError::TargetLost);
        }
        windows::wait_modifiers_released(Duration::from_millis(1500));
        if !windows::activate(target, Duration::from_millis(800)) {
            return Err(AutoTypeError::TargetLost);
        }
        for key in keys {
            // Re-check before every step: if the user clicks away, stop typing at once.
            if windows::foreground() != Some(target) {
                return Err(AutoTypeError::TargetLost);
            }
            if let Key::Wait(pause) = key {
                let start = std::time::Instant::now();
                while start.elapsed() < *pause {
                    std::thread::sleep(Duration::from_millis(50));
                    if windows::foreground() != Some(target) {
                        return Err(AutoTypeError::TargetLost);
                    }
                }
                continue;
            }
            if let Key::Text(text) = key {
                type_units(
                    text,
                    || windows::foreground() == Some(target),
                    |unit| {
                        windows::send_unit(unit)?;
                        std::thread::sleep(Duration::from_millis(4));
                        Ok(())
                    },
                )?;
            } else {
                windows::send(key).map_err(AutoTypeError::Platform)?;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (target, keys, Duration::ZERO);
        Err(AutoTypeError::Platform(PlatformError::Unsupported))
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{CloseHandle, HWND};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP,
        KEYEVENTF_UNICODE, SendInput, VIRTUAL_KEY, VK_CONTROL, VK_LWIN, VK_MENU, VK_RETURN,
        VK_RWIN, VK_SHIFT, VK_TAB,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetClassNameW, GetForegroundWindow, GetWindowTextLengthW, GetWindowTextW,
        GetWindowThreadProcessId, IsIconic, IsWindow, SW_RESTORE, SetForegroundWindow, ShowWindow,
    };

    use super::{Key, WindowRef};
    use crate::PlatformError;

    fn to_hwnd(handle: isize) -> HWND {
        handle as HWND
    }

    pub fn foreground() -> Option<WindowRef> {
        // SAFETY: no preconditions; may return null.
        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.is_null() {
            return None;
        }
        let mut pid = 0u32;
        // SAFETY: `hwnd` is a window handle just returned by the OS; `pid` is a valid out pointer.
        unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        Some(WindowRef {
            handle: hwnd as isize,
            pid,
        })
    }

    /// Longest title we read (titles beyond this are cut).
    const MAX_TITLE: i32 = 1024;

    pub fn info(target: WindowRef) -> Option<super::WindowInfo> {
        let hwnd = to_hwnd(target.handle);
        // SAFETY: IsWindow accepts any value and reports whether it is a live window.
        if unsafe { IsWindow(hwnd) } == 0 {
            return None;
        }
        // SAFETY: `hwnd` is a live window (checked above).
        let len = unsafe { GetWindowTextLengthW(hwnd) }.clamp(0, MAX_TITLE);
        let mut buf = vec![0u16; usize::try_from(len).unwrap_or(0) + 1];
        let capacity = i32::try_from(buf.len()).unwrap_or(MAX_TITLE);
        // SAFETY: `buf` is a writable buffer of `capacity` UTF-16 units.
        let copied = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), capacity) };
        buf.truncate(usize::try_from(copied).unwrap_or(0));
        Some(super::WindowInfo {
            process: process_name(target.pid).unwrap_or_default(),
            title: String::from_utf16_lossy(&buf),
        })
    }

    /// Executable file name of a process (no path).
    fn process_name(pid: u32) -> Option<String> {
        // SAFETY: plain Win32 call; returns null on failure.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut size = u32::try_from(buf.len()).unwrap_or(0);
        // SAFETY: `process` is an open handle; `buf` holds `size` UTF-16 units.
        let ok = unsafe {
            QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut size)
        };
        // SAFETY: `process` was opened above and is closed exactly once.
        unsafe { CloseHandle(process) };
        if ok == 0 {
            return None;
        }
        buf.truncate(usize::try_from(size).unwrap_or(0));
        let path = String::from_utf16_lossy(&buf);
        path.rsplit(['\\', '/']).next().map(str::to_owned)
    }

    pub fn activate(target: WindowRef, timeout: Duration) -> bool {
        let hwnd = to_hwnd(target.handle);
        // SAFETY: IsWindow accepts any value and reports whether it is a live window.
        if unsafe { IsWindow(hwnd) } == 0 {
            return false;
        }
        // SAFETY: `hwnd` is a live window (checked above); these calls only change its state.
        unsafe {
            if IsIconic(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            }
            SetForegroundWindow(hwnd);
        }
        let start = Instant::now();
        while start.elapsed() < timeout {
            if foreground() == Some(target) {
                // Give the target a moment to restore its focused control.
                std::thread::sleep(Duration::from_millis(120));
                return foreground() == Some(target);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// Wait until the user has released Shift/Ctrl/Alt/Win (e.g. from Ctrl+Enter in the
    /// panel), so typed characters are not turned into shortcuts.
    pub fn wait_modifiers_released(timeout: Duration) {
        let start = Instant::now();
        let held = || {
            [VK_SHIFT, VK_CONTROL, VK_MENU, VK_LWIN, VK_RWIN, VK_RETURN]
                .iter()
                // SAFETY: GetAsyncKeyState takes any virtual-key code.
                .any(|&vk| unsafe { GetAsyncKeyState(i32::from(vk)) } < 0)
        };
        while held() && start.elapsed() < timeout {
            std::thread::sleep(Duration::from_millis(15));
        }
    }

    fn input(vk: VIRTUAL_KEY, scan: u16, flags: u32) -> INPUT {
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: scan,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    fn send_inputs(inputs: &[INPUT]) -> Result<(), PlatformError> {
        let count = u32::try_from(inputs.len()).map_err(|_| PlatformError::Os {
            call: "SendInput",
            code: 0,
        })?;
        let size = i32::try_from(std::mem::size_of::<INPUT>()).unwrap_or(i32::MAX);
        // SAFETY: `inputs` is a valid slice of initialized INPUT structures of `count` items.
        let sent = unsafe { SendInput(count, inputs.as_ptr(), size) };
        if sent == count {
            Ok(())
        } else {
            // Typically UIPI: the target runs elevated and we do not.
            Err(PlatformError::Os {
                call: "SendInput",
                code: sent,
            })
        }
    }

    pub fn send(key: &Key) -> Result<(), PlatformError> {
        match key {
            Key::Tab => send_inputs(&[input(VK_TAB, 0, 0), input(VK_TAB, 0, KEYEVENTF_KEYUP)]),
            Key::Enter => {
                send_inputs(&[input(VK_RETURN, 0, 0), input(VK_RETURN, 0, KEYEVENTF_KEYUP)])
            }
            // Handled by the caller (`Text` unit by unit with a focus check each time).
            Key::Wait(_) | Key::Text(_) => Ok(()),
        }
    }

    /// Type one UTF-16 unit (layout independent).
    pub fn send_unit(unit: u16) -> Result<(), PlatformError> {
        send_inputs(&[
            input(0, unit, KEYEVENTF_UNICODE),
            input(0, unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP),
        ])
    }

    /// Window class name, e.g. `Shell_TrayWnd`.
    pub fn class_name(target: WindowRef) -> Option<String> {
        let mut buf = [0u16; 256];
        let capacity = i32::try_from(buf.len()).unwrap_or(0);
        // SAFETY: `buf` is a writable buffer of `capacity` UTF-16 units; any handle value
        // is accepted (an invalid one makes the call fail and return 0).
        let len = unsafe { GetClassNameW(to_hwnd(target.handle), buf.as_mut_ptr(), capacity) };
        let len = usize::try_from(len).ok().filter(|l| *l > 0)?;
        Some(String::from_utf16_lossy(&buf[..len.min(buf.len())]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Audit D-6/E-6: focus moving away in the middle of a password stops typing before
    /// the next character; nothing more is sent.
    #[test]
    fn smoke_autotype_stops_mid_text_when_focus_moves() {
        let mut checks = 0;
        let mut sent = Vec::new();
        let result = type_units(
            "Sifre-123",
            || {
                checks += 1;
                checks <= 3
            },
            |unit| {
                sent.push(unit);
                Ok(())
            },
        );
        assert_eq!(result, Err(AutoTypeError::TargetLost));
        assert_eq!(String::from_utf16_lossy(&sent), "Sif");

        let mut all = Vec::new();
        type_units(
            "şifre",
            || true,
            |u| {
                all.push(u);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(String::from_utf16_lossy(&all), "şifre");
    }

    /// Audit D-5/E-8: the taskbar and the desktop are never auto-type targets; key
    /// sequences never print their text.
    #[test]
    fn smoke_autotype_no_shell_target_and_redacted_debug() {
        for class in [
            "Shell_TrayWnd",
            "Progman",
            "WorkerW",
            "Shell_SecondaryTrayWnd",
        ] {
            assert!(is_shell_class(class));
        }
        assert!(!is_shell_class("SAP_FRONTEND_SESSION"));
        let keys = [
            Key::Text(Zeroizing::new("gizli".into())),
            Key::Tab,
            Key::Enter,
        ];
        assert!(!format!("{keys:?}").contains("gizli"));
    }

    /// Reads the foreground window's title and process. Run via `cargo xtask desktop-tests`.
    #[cfg(windows)]
    #[test]
    #[ignore = "requires interactive Windows desktop"]
    fn desktop_window_info_of_foreground() {
        let Some(target) = super::windows::foreground() else {
            return;
        };
        let info = super::window_info(target);
        println!("foreground window: {info:?}");
        assert!(info.is_some_and(|i| !i.process.is_empty()));
    }
}
