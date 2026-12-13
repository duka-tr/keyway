//! User settings (non-secret), stored as JSON next to the vault.
//!
//! A missing or unreadable file yields defaults: a broken settings file must never stop
//! the user from reaching their vault.

use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::AppError;

/// File name inside the data directory.
pub const SETTINGS_FILE: &str = "settings.json";
/// Interface languages the user can pick (`None` = follow the OS).
pub const LANGUAGES: &[&str] = &["en", "tr"];
/// Accepted auto-lock range in minutes.
pub const AUTO_LOCK_MINUTES: std::ops::RangeInclusive<u32> = 1..=240;
/// Accepted clipboard clear range in seconds.
pub const CLIPBOARD_SECONDS: std::ops::RangeInclusive<u32> = 5..=600;

/// Remembered panel position (physical pixels, top-left corner).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanelPosition {
    /// Left edge.
    pub x: i32,
    /// Top edge.
    pub y: i32,
}

/// Remembered panel size (physical pixels, outer size).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanelSize {
    /// Width.
    pub width: u32,
    /// Height.
    pub height: u32,
}

/// User settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    /// Interface language; `None` follows the operating system.
    pub language: Option<String>,
    /// Idle minutes before the vault locks.
    pub auto_lock_minutes: u32,
    /// Seconds before a copied value is cleared.
    pub clipboard_clear_seconds: u32,
    /// Any use of the computer counts as activity, not only use of this app.
    pub count_system_activity: bool,
    /// Lock together with the Windows lock screen.
    pub lock_with_windows: bool,
    /// Where the panel was last left; `None` until the user moves it.
    pub panel_position: Option<PanelPosition>,
    /// Panel size the user dragged it to; `None` uses the default size.
    pub panel_size: Option<PanelSize>,
    /// Global shortcut that opens the panel; `None` uses [`crate::DEFAULT_HOTKEY`].
    pub hotkey: Option<String>,
    /// The generator's last options.
    pub generator: crate::generator::GeneratorOptions,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            language: None,
            auto_lock_minutes: 5,
            clipboard_clear_seconds: 30,
            count_system_activity: false,
            lock_with_windows: true,
            panel_position: None,
            panel_size: None,
            hotkey: None,
            generator: crate::generator::GeneratorOptions::default(),
        }
    }
}

impl Settings {
    /// Load from `path`; defaults if missing, unreadable or invalid.
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|text| serde_json::from_str::<Self>(&text).ok())
            .map(|mut s| {
                // Odd generator options must not cost the user their other settings.
                if s.generator.validate().is_err() {
                    s.generator = crate::generator::GeneratorOptions::default();
                }
                s
            })
            .filter(|s| s.validate().is_ok())
            .unwrap_or_default()
    }

    /// Save atomically (write a temporary file, then rename over the old one).
    pub fn save(&self, path: &Path) -> Result<(), AppError> {
        self.validate()?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|_| AppError::Io)?;
        }
        let json = serde_json::to_string_pretty(self).map_err(|_| AppError::Internal)?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json).map_err(|_| AppError::Io)?;
        std::fs::rename(&tmp, path).map_err(|_| AppError::Io)
    }

    /// Check value ranges.
    pub fn validate(&self) -> Result<(), AppError> {
        let language_ok = self
            .language
            .as_deref()
            .is_none_or(|l| LANGUAGES.contains(&l));
        if !language_ok
            || !AUTO_LOCK_MINUTES.contains(&self.auto_lock_minutes)
            || !CLIPBOARD_SECONDS.contains(&self.clipboard_clear_seconds)
        {
            return Err(AppError::InvalidSettings);
        }
        if let Some(h) = &self.hotkey {
            crate::Hotkey::parse(h)?;
        }
        Ok(())
    }

    /// Auto-lock timeout.
    pub fn auto_lock(&self) -> Duration {
        Duration::from_secs(u64::from(self.auto_lock_minutes) * 60)
    }

    /// The configured shortcut (default if unset or invalid).
    pub fn hotkey(&self) -> crate::Hotkey {
        self.hotkey
            .as_deref()
            .and_then(|h| crate::Hotkey::parse(h).ok())
            .or_else(|| crate::Hotkey::parse(crate::DEFAULT_HOTKEY).ok())
            .unwrap_or(crate::Hotkey {
                ctrl: true,
                alt: true,
                shift: false,
                win: false,
                key: "K".to_owned(),
            })
    }

    /// Clipboard clear timeout.
    pub fn clipboard_clear(&self) -> Duration {
        Duration::from_secs(u64::from(self.clipboard_clear_seconds))
    }
}
