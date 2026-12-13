//! Password generator through the session (registered in `smoke/registry.toml`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use kw_app::generator::{GeneratorKind, GeneratorOptions};
use kw_app::{AppError, Config, Session, Settings};
use kw_platform::clipboard::MemoryClipboard;
use kw_vault::KdfParams;

const PASSWORD: &str = "Uzun-Ana-Parola-2026";

fn unlocked(dir: &tempfile::TempDir) -> Session<MemoryClipboard> {
    let mut config = Config::new(dir.path().join("vault/default.kwvault"));
    config.kdf = KdfParams::MINIMUM;
    config.clipboard_clear_after = Duration::from_secs(60);
    let s = Session::new(config, MemoryClipboard::default());
    s.create_vault(PASSWORD).unwrap();
    s
}

/// Generate, copy only what was shown, forget it on lock; locked sessions refuse.
#[test]
fn smoke_generator_generate_copy_and_forget() {
    let dir = tempfile::tempdir().unwrap();
    let s = unlocked(&dir);
    assert_eq!(s.copy_generated().unwrap_err(), AppError::NotFound);
    let first = s.generate_secret(&GeneratorOptions::default()).unwrap();
    assert_eq!(first.value.chars().count(), 20);
    assert!(first.bits >= 100, "{}", first.bits);
    let second = s.generate_secret(&GeneratorOptions::default()).unwrap();
    assert_ne!(first.value, second.value);
    s.copy_generated().unwrap();
    assert_eq!(
        s.clipboard().content().as_deref(),
        Some(second.value.as_str())
    );

    let none = GeneratorOptions {
        upper: false,
        lower: false,
        digits: false,
        symbols: false,
        ..GeneratorOptions::default()
    };
    assert_eq!(
        s.generate_secret(&none).unwrap_err(),
        AppError::InvalidGenerator
    );

    s.lock().unwrap();
    assert_eq!(
        s.generate_secret(&GeneratorOptions::default()).unwrap_err(),
        AppError::Locked
    );
    s.unlock(PASSWORD).unwrap();
    assert_eq!(
        s.copy_generated().unwrap_err(),
        AppError::NotFound,
        "forgotten on lock"
    );
}

/// The last options are remembered; odd ones reset only themselves, not the settings.
#[test]
fn smoke_generator_options_remembered_safely() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let settings = Settings {
        auto_lock_minutes: 15,
        generator: GeneratorOptions {
            kind: GeneratorKind::Key,
            key_bytes: 64,
            ..GeneratorOptions::default()
        },
        ..Settings::default()
    };
    settings.save(&path).unwrap();
    assert_eq!(Settings::load(&path), settings);

    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\"keyBytes\": 64", "\"keyBytes\": 48");
    std::fs::write(&path, text).unwrap();
    let loaded = Settings::load(&path);
    assert_eq!(loaded.auto_lock_minutes, 15, "other settings kept");
    assert_eq!(loaded.generator, GeneratorOptions::default());
}
