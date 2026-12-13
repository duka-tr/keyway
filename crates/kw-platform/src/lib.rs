//! Platform layer (ADR 0003): OS integrations behind traits so that core logic is tested
//! with fakes and real implementations are tested on a Windows desktop
//! (`cargo xtask desktop-tests`).
#![warn(missing_docs)]

pub mod autotype;
pub mod clipboard;
pub mod env;
pub mod hello;
pub mod idle;
pub mod power;
pub mod session;
pub mod shell;
pub mod startup;

use std::path::PathBuf;

use thiserror::Error;

/// Directory name under the per-user data root. Derived from the technical name, never
/// from branding, so rebranding never moves user data (ADR 0002).
pub const DATA_DIR_NAME: &str = "Keyway";
/// Environment variable overriding the data directory (tests, the CLI, development
/// builds). Release builds of the desktop app remove it at start (audit D-2).
pub const ENV_DATA_DIR: &str = "KW_DATA_DIR";

/// Per-user data directory: `KW_DATA_DIR`, else `%APPDATA%\Keyway` on Windows,
/// `$XDG_DATA_HOME/Keyway` or `~/.local/share/Keyway` elsewhere.
pub fn data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os(ENV_DATA_DIR).filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
    };
    base.unwrap_or_else(|| PathBuf::from("."))
        .join(DATA_DIR_NAME)
}

/// Errors from platform integrations.
#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum PlatformError {
    /// The feature is not available on this operating system.
    #[error("not supported on this platform")]
    Unsupported,
    /// The clipboard is held by another process.
    #[error("the clipboard is busy")]
    ClipboardBusy,
    /// An OS call failed.
    #[error("system call `{call}` failed with code {code}")]
    Os {
        /// Name of the failing call.
        call: &'static str,
        /// OS error code.
        code: u32,
    },
}
