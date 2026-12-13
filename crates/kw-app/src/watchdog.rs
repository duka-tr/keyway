//! Automatic locking (threat model T5): idle timeout, OS lock screen, and wake from sleep.

use std::time::{Duration, SystemTime};

use kw_platform::clipboard::ClipboardBackend;
use serde::Serialize;

use crate::Session;

/// A gap of at least this much wall-clock time between two observations means the
/// machine was asleep or hibernating (the watchdog thread could not run).
pub const SLEEP_GAP: Duration = Duration::from_secs(30);

/// Why the vault was locked automatically. Serialized for the UI (`"screenLocked"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum LockReason {
    /// No activity for the configured time.
    Idle,
    /// The operating system's lock screen is active.
    ScreenLocked,
    /// The machine resumed from sleep or hibernation.
    Resumed,
}

/// Call [`Watchdog::observe`] periodically (every couple of seconds).
#[derive(Debug, Default)]
pub struct Watchdog {
    last_observation: Option<SystemTime>,
}

impl Watchdog {
    /// A watchdog with no previous observation.
    pub fn new() -> Self {
        Self::default()
    }

    /// Observe the system state; lock the session if needed and say why.
    pub fn observe<C: ClipboardBackend>(
        &mut self,
        session: &Session<C>,
        now: SystemTime,
        screen_locked: bool,
    ) -> Option<LockReason> {
        let slept = self
            .last_observation
            .and_then(|last| now.duration_since(last).ok())
            .is_some_and(|gap| gap >= SLEEP_GAP);
        self.last_observation = Some(now);

        if !session.status().unlocked {
            return None;
        }
        let reason = if screen_locked {
            LockReason::ScreenLocked
        } else if slept {
            LockReason::Resumed
        } else if session.idle_expired() {
            LockReason::Idle
        } else {
            return None;
        };
        // Never waits for an operation in progress (a shared-vault server call may hold
        // the vault for many seconds): the session reports itself locked at once and the
        // key is dropped as soon as that operation ends (audit E-4).
        session.request_lock();
        Some(reason)
    }

    /// The machine is about to sleep or hibernate: lock now, before the keys can reach
    /// `hiberfil.sys` or sit in memory through sleep (audit D-7). Reported to the UI as
    /// [`LockReason::Resumed`] (seen when the machine wakes up).
    pub fn suspending<C: ClipboardBackend>(&mut self, session: &Session<C>) -> Option<LockReason> {
        if !session.status().unlocked {
            return None;
        }
        session.request_lock();
        Some(LockReason::Resumed)
    }
}
