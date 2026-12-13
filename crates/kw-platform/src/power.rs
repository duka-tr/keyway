//! Sleep and hibernation notifications (threat model T5, audit D-7).
//!
//! Detecting sleep only after waking (a gap in the watchdog's clock) leaves the vault key
//! in memory through sleep and lets it reach `hiberfil.sys`. The system tells registered
//! programs *before* it suspends; the callback runs on a system thread and must return
//! quickly, so it should only request a lock.

use std::sync::OnceLock;

type Callback = Box<dyn Fn() + Send + Sync>;

static ON_SUSPEND: OnceLock<Callback> = OnceLock::new();

/// Call `callback` whenever the machine is about to sleep or hibernate. Can be set once
/// per process; returns whether the registration succeeded (`false` on other platforms
/// or if already registered).
pub fn on_suspend(callback: impl Fn() + Send + Sync + 'static) -> bool {
    if ON_SUSPEND.set(Box::new(callback)).is_err() {
        return false;
    }
    #[cfg(windows)]
    {
        windows::register()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use windows_sys::Win32::System::Power::{
        DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, PowerRegisterSuspendResumeNotification,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{DEVICE_NOTIFY_CALLBACK, PBT_APMSUSPEND};

    unsafe extern "system" fn notify(
        _context: *const core::ffi::c_void,
        kind: u32,
        _setting: *const core::ffi::c_void,
    ) -> u32 {
        if kind == PBT_APMSUSPEND
            && let Some(callback) = super::ON_SUSPEND.get()
        {
            callback();
        }
        0
    }

    pub fn register() -> bool {
        // The system keeps using the parameters for the life of the registration, which
        // is the life of the process: leak them on purpose.
        let params: &'static mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS =
            Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
                Callback: Some(notify),
                Context: std::ptr::null_mut(),
            }));
        let mut handle: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `params` is a valid, never-freed DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS (the
        // recipient for DEVICE_NOTIFY_CALLBACK); `handle` is a valid out pointer.
        let status = unsafe {
            PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK,
                std::ptr::from_mut(params).cast(),
                &mut handle,
            )
        };
        status == 0
    }
}

#[cfg(test)]
mod tests {
    /// Registers for real suspend notifications. Run via `cargo xtask desktop-tests`.
    #[cfg(windows)]
    #[test]
    #[ignore = "requires a Windows desktop session"]
    fn desktop_suspend_notification_registers() {
        assert!(super::on_suspend(|| {}));
        assert!(!super::on_suspend(|| {}), "only once per process");
    }
}
