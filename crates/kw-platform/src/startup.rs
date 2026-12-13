//! Start with Windows: the `windows.startupTask` of the Microsoft Store package
//! (`packaging/msix/AppxManifest.xml`). Windows keeps the state and shows the app under
//! Settings > Apps > Startup, where the user has the last word. Copies that do not run
//! from a package (development builds) have no startup task: [`Startup::Unavailable`].

/// Whether the app starts when the user signs in to Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Startup {
    /// Not running from an installed package.
    Unavailable,
    /// Off; the app may turn it on.
    Off,
    /// On.
    On,
    /// The user (Task Manager, Windows settings) or a policy turned it off; only they
    /// can turn it on again.
    Blocked,
}

/// Task id in the package manifest (keep in sync).
pub const TASK_ID: &str = "KeyWayStartup";

/// The current state.
pub fn state() -> Startup {
    #[cfg(windows)]
    {
        windows::state().unwrap_or(Startup::Unavailable)
    }
    #[cfg(not(windows))]
    {
        Startup::Unavailable
    }
}

/// Turn starting with Windows on or off; returns the resulting state.
pub fn set(enabled: bool) -> Startup {
    #[cfg(windows)]
    {
        windows::set(enabled).unwrap_or(Startup::Unavailable)
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Startup::Unavailable
    }
}

#[cfg(windows)]
mod windows {
    use ::windows::ApplicationModel::{StartupTask, StartupTaskState};
    use ::windows::core::{HSTRING, Result};

    use super::{Startup, TASK_ID};

    fn task() -> Result<StartupTask> {
        StartupTask::GetAsync(&HSTRING::from(TASK_ID))?.join()
    }

    fn map(state: StartupTaskState) -> Startup {
        match state {
            StartupTaskState::Enabled | StartupTaskState::EnabledByPolicy => Startup::On,
            StartupTaskState::DisabledByUser | StartupTaskState::DisabledByPolicy => {
                Startup::Blocked
            }
            _ => Startup::Off,
        }
    }

    pub fn state() -> Result<Startup> {
        Ok(map(task()?.State()?))
    }

    pub fn set(enabled: bool) -> Result<Startup> {
        let task = task()?;
        if enabled {
            return Ok(map(task.RequestEnableAsync()?.join()?));
        }
        task.Disable()?;
        Ok(map(task.State()?))
    }
}

#[cfg(test)]
mod tests {
    use super::{Startup, state};

    /// Tests never run from a package: the setting is reported as unavailable, so the
    /// UI hides it, instead of failing.
    #[test]
    fn smoke_startup_unavailable_outside_a_package() {
        assert_eq!(state(), Startup::Unavailable);
    }
}
