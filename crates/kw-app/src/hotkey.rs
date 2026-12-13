//! The global shortcut that opens the panel.
//!
//! Text form: modifiers in canonical order then one key, joined by `+`, e.g. `Ctrl+Alt+K`.
//! At least one of Ctrl, Alt or Win is required so the shortcut never swallows plain
//! typing; the key is a letter, a digit, F1–F24 or Space.

use std::fmt;

use crate::AppError;

/// Default shortcut.
pub const DEFAULT_HOTKEY: &str = "Ctrl+Alt+K";

/// A validated shortcut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hotkey {
    /// Ctrl held.
    pub ctrl: bool,
    /// Alt held.
    pub alt: bool,
    /// Shift held.
    pub shift: bool,
    /// Windows key held.
    pub win: bool,
    /// The key: `A`–`Z`, `0`–`9`, `F1`–`F24` or `Space`.
    pub key: String,
}

impl Hotkey {
    /// Parse and validate (case-insensitive, any modifier order, spaces ignored).
    pub fn parse(text: &str) -> Result<Self, AppError> {
        let mut hotkey = Self {
            ctrl: false,
            alt: false,
            shift: false,
            win: false,
            key: String::new(),
        };
        let parts: Vec<String> = text
            .split('+')
            .map(|p| p.trim().to_ascii_uppercase())
            .collect();
        let (key, modifiers) = parts.split_last().ok_or(AppError::InvalidHotkey)?;
        for m in modifiers {
            let flag = match m.as_str() {
                "CTRL" | "CONTROL" => &mut hotkey.ctrl,
                "ALT" => &mut hotkey.alt,
                "SHIFT" => &mut hotkey.shift,
                "WIN" | "SUPER" | "META" => &mut hotkey.win,
                _ => return Err(AppError::InvalidHotkey),
            };
            if *flag {
                return Err(AppError::InvalidHotkey); // duplicate modifier
            }
            *flag = true;
        }
        if !(hotkey.ctrl || hotkey.alt || hotkey.win) {
            return Err(AppError::InvalidHotkey);
        }
        hotkey.key = normalize_key(key).ok_or(AppError::InvalidHotkey)?;
        Ok(hotkey)
    }
}

fn normalize_key(key: &str) -> Option<String> {
    let single = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit();
    match key {
        "SPACE" => Some("Space".to_owned()),
        k if k.len() == 1 && k.chars().all(single) => Some(k.to_owned()),
        k if k.starts_with('F') => {
            let n: u8 = k[1..].parse().ok()?;
            (1..=24).contains(&n).then(|| format!("F{n}"))
        }
        _ => None,
    }
}

impl fmt::Display for Hotkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (on, name) in [
            (self.ctrl, "Ctrl"),
            (self.alt, "Alt"),
            (self.shift, "Shift"),
            (self.win, "Win"),
        ] {
            if on {
                write!(f, "{name}+")?;
            }
        }
        f.write_str(&self.key)
    }
}
