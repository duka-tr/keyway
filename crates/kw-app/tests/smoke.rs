//! Smoke tests for kw-app. Registered in `smoke/registry.toml`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::time::Duration;

use kw_app::{AppError, Config, EntryInput, FolderInput, Session};
use kw_platform::clipboard::MemoryClipboard;
use kw_vault::{Field, KdfParams, SecretPolicy};

const PASSWORD: &str = "Uzun-Ana-Parola-2026";
const SECRET: &str = "Çok-Gizli-SAP-Şifresi!";

fn session(dir: &tempfile::TempDir) -> Session<MemoryClipboard> {
    let mut config = Config::new(dir.path().join("vault/default.kwvault"));
    config.kdf = KdfParams::MINIMUM;
    config.clipboard_clear_after = Duration::from_secs(60);
    Session::new(config, MemoryClipboard::default())
}

fn add_sap_entry(s: &Session<MemoryClipboard>) -> String {
    let folder = s
        .save_folder(FolderInput {
            id: None,
            name: "ACME".into(),
            parent_id: None,
        })
        .unwrap();
    s.save_entry(EntryInput {
        id: None,
        name: "ACME DEV 100".into(),
        parent_id: Some(folder),
        template: "sap-system".into(),
        fields: vec![
            Field::new("username", "DEVELOPER"),
            Field::new("sid", "D01"),
        ],
        notes: None,
        secret_policy: SecretPolicy::Store,
        secrets: Some(BTreeMap::from([("password".to_owned(), SECRET.to_owned())])),
        removed_secrets: Vec::new(),
        window_rules: Vec::new(),
        auto_type: kw_app::AutoTypeMode::Standard,
    })
    .unwrap()
}

#[test]
fn smoke_app_create_unlock_lock() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(&dir);
    assert!(!s.status().vault_exists);
    assert_eq!(s.unlock(PASSWORD), Err(AppError::NoVault));

    let recovery = s.create_vault(PASSWORD).unwrap();
    assert!(recovery.starts_with("KW1-"));
    assert!(s.status().unlocked);

    s.lock().unwrap();
    assert!(!s.status().unlocked);
    assert_eq!(s.items(), Err(AppError::Locked));
    assert_eq!(s.unlock("Yanlış-Parola-123"), Err(AppError::WrongPassword));
    s.unlock(PASSWORD).unwrap();
    assert!(s.items().unwrap().is_empty());
}

/// The recovery key screen has a copy button; arbitrary text is still refused.
#[test]
fn smoke_app_recovery_key_can_be_copied() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(&dir);
    let recovery = s.create_vault(PASSWORD).unwrap();
    s.copy_code(&recovery).unwrap();
    assert_eq!(s.clipboard().content().as_deref(), Some(recovery.as_str()));
    assert_eq!(s.copy_code("KW1-hello"), Err(AppError::InvalidCode));
    assert_eq!(s.copy_code("hello"), Err(AppError::InvalidCode));
}

#[test]
fn smoke_app_weak_password_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(&dir);
    assert_eq!(s.create_vault("kısa"), Err(AppError::WeakPassword));
    assert!(!s.status().vault_exists);
}

#[test]
fn smoke_app_copy_secret_never_reaches_ui() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(&dir);
    s.create_vault(PASSWORD).unwrap();
    let id = add_sap_entry(&s);

    // Everything the UI can receive is free of the secret.
    let ui_data = serde_json::to_string(&(
        s.items().unwrap(),
        s.search("acme dev").unwrap(),
        s.status(),
    ))
    .unwrap();
    assert!(!ui_data.contains(SECRET), "secret leaked into UI data");
    assert!(ui_data.contains("\"secretKeys\":[\"password\"]"));

    let hits = s.search("acme d01").unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].path, vec!["ACME".to_owned()]);

    s.copy_field(&id, "username").unwrap();
    assert_eq!(s.clipboard().content().as_deref(), Some("DEVELOPER"));
    s.copy_secret(&id, "password").unwrap();
    assert_eq!(s.clipboard().content().as_deref(), Some(SECRET));
    assert_eq!(s.copy_secret(&id, "totp"), Err(AppError::FieldNotFound));
}

#[test]
fn smoke_app_auto_lock_clears_clipboard() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::new(dir.path().join("v.kwvault"));
    config.kdf = KdfParams::MINIMUM;
    config.auto_lock_after = Duration::from_millis(80);
    let s = Session::new(config, MemoryClipboard::default());
    s.create_vault(PASSWORD).unwrap();
    let id = add_sap_entry(&s);
    s.copy_secret(&id, "password").unwrap();

    assert!(!s.tick(), "must not lock while active");
    std::thread::sleep(Duration::from_millis(120));
    assert!(s.tick(), "must lock after the idle timeout");
    assert!(!s.status().unlocked);
    assert_eq!(
        s.clipboard().content(),
        None,
        "secret left on clipboard after lock"
    );
}

#[test]
fn smoke_app_recover_with_recovery_key() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(&dir);
    let old_rk = s.create_vault(PASSWORD).unwrap();
    add_sap_entry(&s);
    s.lock().unwrap();

    assert_eq!(
        s.recover("KW1-NONSENSE", "Yeni-Ana-Parola-1"),
        Err(AppError::InvalidRecoveryKey)
    );
    let new_rk = s
        .recover(&old_rk.to_lowercase(), "Yeni-Ana-Parola-1")
        .unwrap();
    assert_ne!(new_rk, old_rk);
    assert_eq!(s.search("acme").unwrap().len(), 1);
    s.lock().unwrap();

    assert_eq!(s.unlock(PASSWORD), Err(AppError::WrongPassword));
    assert_eq!(
        s.recover(&old_rk, "Baska-Parola-123"),
        Err(AppError::WrongRecoveryKey)
    );
    s.unlock("Yeni-Ana-Parola-1").unwrap();
}

#[test]
fn smoke_app_error_codes_are_stable() {
    // Front-ends map these strings to localized messages; they must not change silently.
    let codes: Vec<String> = [
        AppError::WrongPassword,
        AppError::Locked,
        AppError::WeakPassword,
        AppError::NoVault,
    ]
    .iter()
    .map(|e| serde_json::to_string(e).unwrap())
    .collect();
    assert_eq!(
        codes,
        [
            "\"wrongPassword\"",
            "\"locked\"",
            "\"weakPassword\"",
            "\"noVault\""
        ]
    );
}

#[test]
fn smoke_app_watchdog_locks_on_screen_lock_and_sleep() {
    use kw_app::{LockReason, Watchdog};
    use std::time::SystemTime;

    let dir = tempfile::tempdir().unwrap();
    let s = session(&dir);
    s.create_vault(PASSWORD).unwrap();
    let mut dog = Watchdog::new();
    let t0 = SystemTime::now();

    assert_eq!(
        dog.observe(&s, t0, false),
        None,
        "active and unlocked: nothing to do"
    );
    assert_eq!(
        dog.observe(&s, t0 + Duration::from_secs(2), true),
        Some(LockReason::ScreenLocked)
    );
    assert!(!s.status().unlocked);
    assert_eq!(
        dog.observe(&s, t0 + Duration::from_secs(4), true),
        None,
        "already locked"
    );

    s.unlock(PASSWORD).unwrap();
    assert_eq!(dog.observe(&s, t0 + Duration::from_secs(6), false), None);
    // The watchdog did not run for ten minutes: the machine was asleep.
    assert_eq!(
        dog.observe(&s, t0 + Duration::from_secs(606), false),
        Some(LockReason::Resumed)
    );
    assert!(!s.status().unlocked);

    // Audit D-7: told before the machine sleeps, the watchdog locks right away.
    s.unlock(PASSWORD).unwrap();
    assert_eq!(dog.suspending(&s), Some(LockReason::Resumed));
    assert!(!s.status().unlocked);
    assert_eq!(s.items(), Err(AppError::Locked));
    assert_eq!(dog.suspending(&s), None, "already locked");
}

/// The optional "count any use of the computer" setting: recent input elsewhere keeps the
/// vault open, an old one does not, and it never takes back what the user did in the app.
#[test]
fn smoke_app_system_activity_moves_the_idle_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::new(dir.path().join("v.kwvault"));
    config.kdf = KdfParams::MINIMUM;
    config.auto_lock_after = Duration::from_millis(300);
    let s = Session::new(config, MemoryClipboard::default());
    s.create_vault(PASSWORD).unwrap();
    std::thread::sleep(Duration::from_millis(350));
    assert!(s.idle_expired());
    // Nobody touched the computer for longer than the timeout either.
    s.touch_ago(Duration::from_millis(340));
    assert!(s.idle_expired());
    s.touch_ago(Duration::ZERO);
    assert!(!s.idle_expired());
    // Older input does not move the time back.
    s.touch_ago(Duration::from_mins(10));
    assert!(!s.idle_expired());

    // Both lock settings are safe by default, also for settings files without them.
    let settings: kw_app::Settings = serde_json::from_str("{}").unwrap();
    assert!(!settings.count_system_activity);
    assert!(settings.lock_with_windows);
}

/// Audit D-1: the panel reloads in the background (sync events every minute, list and
/// window-context refreshes, re-run searches). None of that is user activity: an unlocked
/// session with periodic background reads still locks after the idle timeout.
#[test]
fn smoke_app_background_reads_do_not_prevent_idle_lock() {
    use kw_app::{LockReason, Watchdog};
    use std::time::SystemTime;

    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::new(dir.path().join("v.kwvault"));
    config.kdf = KdfParams::MINIMUM;
    config.auto_lock_after = Duration::from_millis(400);
    let s = Session::new(config, MemoryClipboard::default());
    s.create_vault(PASSWORD).unwrap();
    add_sap_entry(&s);
    let mut dog = Watchdog::new();
    let mut locked = None;
    for _ in 0..30 {
        std::thread::sleep(Duration::from_millis(50));
        let _ = s.items();
        let _ = s.window_context("explorer.exe", "");
        let _ = s.search("acme");
        let _ = s.shared_vaults();
        let _ = s.sync_shared();
        if let Some(reason) = dog.observe(&s, SystemTime::now(), false) {
            locked = Some(reason);
            break;
        }
    }
    assert_eq!(
        locked,
        Some(LockReason::Idle),
        "background reads kept it unlocked"
    );

    // Genuine user actions do count.
    s.unlock(PASSWORD).unwrap();
    for _ in 0..12 {
        std::thread::sleep(Duration::from_millis(50));
        s.touch();
        assert_eq!(dog.observe(&s, SystemTime::now(), false), None);
    }
    assert!(s.status().unlocked);
}

/// Audit E-4/E-5: locking never waits for an operation that holds the vault (a shared
/// vault server call can take 30 s): the session reports itself locked at once and the
/// operation drops the key when it ends. A panic inside an operation cannot keep the key
/// in memory either.
#[test]
fn smoke_app_lock_survives_busy_and_poisoned_session() {
    use kw_app::{LockReason, Watchdog};
    use std::sync::Arc;
    use std::time::{Instant, SystemTime};

    struct SlowHello(Duration);
    impl kw_app::Authenticator for SlowHello {
        fn is_available(&self) -> bool {
            true
        }
        fn enroll(
            &self,
            _: &str,
            c: &[u8],
        ) -> Result<zeroize::Zeroizing<Vec<u8>>, kw_app::HelloError> {
            std::thread::sleep(self.0);
            Ok(zeroize::Zeroizing::new(c.to_vec()))
        }
        fn sign(
            &self,
            _: &str,
            c: &[u8],
        ) -> Result<zeroize::Zeroizing<Vec<u8>>, kw_app::HelloError> {
            Ok(zeroize::Zeroizing::new(c.to_vec()))
        }
        fn remove(&self, _: &str) {}
    }
    struct PanickingHello;
    impl kw_app::Authenticator for PanickingHello {
        fn is_available(&self) -> bool {
            true
        }
        #[allow(clippy::panic)]
        fn enroll(
            &self,
            _: &str,
            _: &[u8],
        ) -> Result<zeroize::Zeroizing<Vec<u8>>, kw_app::HelloError> {
            panic!("simulated bug while the vault is held")
        }
        fn sign(
            &self,
            _: &str,
            c: &[u8],
        ) -> Result<zeroize::Zeroizing<Vec<u8>>, kw_app::HelloError> {
            Ok(zeroize::Zeroizing::new(c.to_vec()))
        }
        fn remove(&self, _: &str) {}
    }

    let dir = tempfile::tempdir().unwrap();
    let s = Arc::new(session(&dir));
    s.create_vault(PASSWORD).unwrap();
    let id = add_sap_entry(&s);

    // An operation holds the vault for a while (here: a slow Hello prompt).
    let busy = {
        let s = Arc::clone(&s);
        std::thread::spawn(move || s.enable_hello(&SlowHello(Duration::from_millis(700))))
    };
    std::thread::sleep(Duration::from_millis(150));
    let mut dog = Watchdog::new();
    let started = Instant::now();
    assert_eq!(
        dog.observe(&s, SystemTime::now(), true),
        Some(LockReason::ScreenLocked)
    );
    assert!(
        started.elapsed() < Duration::from_millis(300),
        "the watchdog waited for the busy operation"
    );
    assert!(!s.status().unlocked, "reported locked at once");
    let _ = busy.join().unwrap();
    assert_eq!(s.copy_secret(&id, "password"), Err(AppError::Locked));
    assert_eq!(s.items(), Err(AppError::Locked));
    s.unlock(PASSWORD).unwrap();
    s.copy_secret(&id, "password").unwrap();

    // A panic while the vault is held poisons the session's mutex: locking still works.
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = s.enable_hello(&PanickingHello);
    }));
    assert!(poisoned.is_err());
    s.lock().unwrap();
    assert!(!s.status().unlocked);
    assert_eq!(s.items(), Err(AppError::Locked));
    assert_eq!(s.clipboard().content(), None, "our secret cleared on lock");
    s.unlock(PASSWORD).unwrap();
    assert_eq!(s.items().unwrap().len(), 2);
}

fn entry(
    id: Option<String>,
    fields: Vec<Field>,
    secrets: &[(&str, &str)],
    removed: &[&str],
) -> EntryInput {
    EntryInput {
        id,
        name: "Portal".into(),
        parent_id: None,
        template: "generic".into(),
        fields,
        notes: Some("Kurulum notu".into()),
        secret_policy: SecretPolicy::Store,
        secrets: Some(
            secrets
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        ),
        removed_secrets: removed.iter().map(|k| (*k).to_owned()).collect(),
        window_rules: Vec::new(),
        auto_type: kw_app::AutoTypeMode::Standard,
    }
}

#[test]
fn smoke_app_custom_fields_and_hidden_values() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(&dir);
    s.create_vault(PASSWORD).unwrap();
    let fields = vec![
        Field::new("username", "ali"),
        Field::new("Login URL", "https://portal.example"),
    ];
    let id = s
        .save_entry(entry(
            None,
            fields.clone(),
            &[("password", "p1"), ("VPN PIN", "4321")],
            &[],
        ))
        .unwrap();

    // User-defined labels are searchable; hidden values never reach UI data.
    let hit = s.search("login url").unwrap();
    assert_eq!(hit.len(), 1);
    assert_eq!(
        hit[0].secret_keys,
        vec!["VPN PIN".to_owned(), "password".to_owned()]
    );
    assert!(
        !serde_json::to_string(&s.items().unwrap())
            .unwrap()
            .contains("4321")
    );
    s.copy_field(&id, "Login URL").unwrap();
    assert_eq!(
        s.clipboard().content().as_deref(),
        Some("https://portal.example")
    );
    s.copy_secret(&id, "VPN PIN").unwrap();
    assert_eq!(s.clipboard().content().as_deref(), Some("4321"));

    // Editing without retyping keeps hidden values; removal deletes only that key.
    s.save_entry(entry(
        Some(id.clone()),
        fields.clone(),
        &[("password", "")],
        &[],
    ))
    .unwrap();
    s.copy_secret(&id, "password").unwrap();
    assert_eq!(s.clipboard().content().as_deref(), Some("p1"));
    s.save_entry(entry(Some(id.clone()), fields.clone(), &[], &["VPN PIN"]))
        .unwrap();
    assert_eq!(s.copy_secret(&id, "VPN PIN"), Err(AppError::FieldNotFound));
    s.copy_secret(&id, "password").unwrap();
    assert_eq!(s.clipboard().content().as_deref(), Some("p1"));

    // Duplicate, empty or reserved field names are rejected.
    let dup = vec![Field::new("URL", "a"), Field::new("url", "b")];
    assert_eq!(
        s.save_entry(entry(None, dup, &[], &[])),
        Err(AppError::InvalidField)
    );
    let reserved = vec![Field::new("Password", "x")];
    assert_eq!(
        s.save_entry(entry(None, reserved, &[], &[])),
        Err(AppError::InvalidField)
    );
}

#[test]
fn smoke_app_change_master_password() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(&dir);
    let old_rk = s.create_vault(PASSWORD).unwrap();
    let id = add_sap_entry(&s);
    assert_eq!(
        s.change_password("Yanlis-Mevcut-Parola", "Yeni-Ana-Parola-99"),
        Err(AppError::WrongPassword)
    );
    assert_eq!(
        s.change_password(PASSWORD, "kisa"),
        Err(AppError::WeakPassword)
    );
    // Audit A-2: the vault is re-keyed; a new recovery key replaces the old one.
    let new_rk = s.change_password(PASSWORD, "Yeni-Ana-Parola-99").unwrap();
    assert!(new_rk.starts_with("KW1-"));
    assert_ne!(new_rk, old_rk);
    s.copy_secret(&id, "password").unwrap();
    assert_eq!(s.clipboard().content().as_deref(), Some(SECRET));
    s.lock().unwrap();
    assert_eq!(s.unlock(PASSWORD), Err(AppError::WrongPassword));
    assert_eq!(
        s.recover(&old_rk, "Baska-Parola-123"),
        Err(AppError::WrongRecoveryKey)
    );
    s.recover(&new_rk, "Baska-Parola-123").unwrap();
    s.copy_secret(&id, "password").unwrap();
    assert_eq!(s.clipboard().content().as_deref(), Some(SECRET));
}

#[test]
fn smoke_app_settings_persist_and_apply() {
    use kw_app::{PanelPosition, Settings};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");

    assert_eq!(
        Settings::load(&path),
        Settings::default(),
        "missing file gives defaults"
    );
    std::fs::write(&path, "{ broken").unwrap();
    assert_eq!(
        Settings::load(&path),
        Settings::default(),
        "broken file gives defaults"
    );

    let settings = Settings {
        language: Some("tr".into()),
        auto_lock_minutes: 15,
        clipboard_clear_seconds: 45,
        count_system_activity: true,
        lock_with_windows: false,
        panel_position: Some(PanelPosition { x: -1800, y: 40 }),
        panel_size: Some(kw_app::PanelSize {
            width: 520,
            height: 900,
        }),
        hotkey: Some("Ctrl+Shift+Space".into()),
        generator: kw_app::generator::GeneratorOptions::default(),
    };
    settings.save(&path).unwrap();
    assert_eq!(Settings::load(&path), settings);

    let bad = Settings {
        clipboard_clear_seconds: 1,
        ..settings.clone()
    };
    assert_eq!(bad.save(&path), Err(AppError::InvalidSettings));
    let bad_lang = Settings {
        language: Some("de".into()),
        ..settings.clone()
    };
    assert_eq!(bad_lang.validate(), Err(AppError::InvalidSettings));

    let s = session(&dir);
    s.apply_settings(&settings);
    assert_eq!(s.status().auto_lock_seconds, 15 * 60);
    assert_eq!(s.status().clipboard_clear_seconds, 45);
}

#[test]
fn smoke_app_panel_placement() {
    use kw_app::placement::{Rect, choose_position, fit_size, is_reachable};
    let primary = Rect {
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
    };
    let left = Rect {
        x: -1920,
        y: 0,
        width: 1920,
        height: 1080,
    };
    let size = (440, 580);

    // A size saved on a big screen is shrunk to fit a smaller one, never below the minimum.
    let laptop = Rect {
        x: 0,
        y: 0,
        width: 1366,
        height: 768,
    };
    assert_eq!(fit_size((500, 1000), (380, 480), primary), (500, 1000));
    assert_eq!(fit_size((500, 1000), (380, 480), laptop), (500, 768));
    assert_eq!(fit_size((100, 100), (380, 480), laptop), (380, 480));

    // First run: top-right of the monitor, not the center.
    assert_eq!(
        choose_position(None, size, &[primary], primary, 24),
        (1456, 24)
    );
    // A remembered position on a second monitor is restored...
    assert_eq!(
        choose_position(Some((-900, 100)), size, &[primary, left], primary, 24),
        (-900, 100)
    );
    // ...but not if that monitor is gone (laptop undocked).
    assert_eq!(
        choose_position(Some((-900, 100)), size, &[primary], primary, 24),
        (1456, 24)
    );
    // The title strip must be reachable.
    assert!(!is_reachable((1900, 10), 440, &[primary]));
    assert!(!is_reachable((100, -30), 440, &[primary]));
    assert!(is_reachable((1700, 10), 440, &[primary]));
}

#[test]
fn smoke_app_auto_type_plan() {
    use kw_app::{AutoTypeMode, TWO_STEP_WAIT, TypeKey, plan_auto_type};
    let standard = AutoTypeMode::Standard;
    let text = |s: &str| TypeKey::Text(zeroize::Zeroizing::new(s.to_owned()));

    assert_eq!(
        plan_auto_type(Some("DEVELOPER"), Some("p@ss"), standard).unwrap(),
        vec![
            text("DEVELOPER"),
            TypeKey::Tab,
            text("p@ss"),
            TypeKey::Enter
        ]
    );
    assert_eq!(
        plan_auto_type(None, Some("p"), standard).unwrap(),
        vec![text("p"), TypeKey::Enter]
    );
    assert_eq!(
        plan_auto_type(Some("u"), None, standard).unwrap(),
        vec![text("u"), TypeKey::Tab]
    );
    assert_eq!(
        plan_auto_type(Some(""), None, standard),
        Err(AppError::NothingToType)
    );

    // Two-step logins (Microsoft): the password page comes after Enter and a pause.
    assert_eq!(
        plan_auto_type(Some("ali@example.com"), Some("p"), AutoTypeMode::TwoStep).unwrap(),
        vec![
            text("ali@example.com"),
            TypeKey::Enter,
            TypeKey::Wait(TWO_STEP_WAIT),
            text("p"),
            TypeKey::Enter
        ]
    );
    assert_eq!(
        plan_auto_type(Some("u"), None, AutoTypeMode::TwoStep).unwrap(),
        vec![text("u"), TypeKey::Enter]
    );
    // Password only: the username is never typed.
    assert_eq!(
        plan_auto_type(Some("u"), Some("p"), AutoTypeMode::PasswordOnly).unwrap(),
        vec![text("p"), TypeKey::Enter]
    );
    assert_eq!(
        plan_auto_type(Some("u"), None, AutoTypeMode::PasswordOnly),
        Err(AppError::NothingToType)
    );

    // From the vault: the stored username and password, nothing else.
    let dir = tempfile::tempdir().unwrap();
    let s = session(&dir);
    s.create_vault(PASSWORD).unwrap();
    let id = add_sap_entry(&s);
    assert_eq!(
        s.auto_type_sequence(&id).unwrap(),
        vec![
            text("DEVELOPER"),
            TypeKey::Tab,
            text(SECRET),
            TypeKey::Enter
        ]
    );
    s.lock().unwrap();
    assert_eq!(s.auto_type_sequence(&id), Err(AppError::Locked));
}

#[test]
fn smoke_app_hotkey_parse_and_validate() {
    use kw_app::{Hotkey, Settings};
    let h = Hotkey::parse(" alt + ctrl + k ").unwrap();
    assert_eq!(h.to_string(), "Ctrl+Alt+K", "canonical order and case");
    assert_eq!(
        Hotkey::parse("Win+Shift+f12").unwrap().to_string(),
        "Shift+Win+F12"
    );
    assert_eq!(
        Hotkey::parse("Ctrl+Space").unwrap().to_string(),
        "Ctrl+Space"
    );
    assert_eq!(Hotkey::parse("Ctrl+5").unwrap().key, "5");

    for bad in [
        "K",
        "Shift+K",
        "Ctrl+Ctrl+K",
        "Ctrl+F25",
        "Ctrl+Alt+Enter",
        "Ctrl+",
        "Hyper+K",
        "",
    ] {
        assert_eq!(
            Hotkey::parse(bad),
            Err(AppError::InvalidHotkey),
            "{bad:?} must be rejected"
        );
    }

    let s = Settings {
        hotkey: Some("Shift+K".into()),
        ..Settings::default()
    };
    assert_eq!(s.validate(), Err(AppError::InvalidHotkey));
    assert_eq!(Settings::default().hotkey().to_string(), "Ctrl+Alt+K");
}

/// Deterministic fake of Windows Hello: signature = SHA-256(device secret || challenge).
struct FakeHello {
    device: [u8; 32],
    cancel: std::sync::atomic::AtomicBool,
    unstable: bool,
    counter: std::sync::atomic::AtomicU8,
}

impl FakeHello {
    fn new(device: u8) -> Self {
        Self {
            device: [device; 32],
            cancel: false.into(),
            unstable: false,
            counter: 0.into(),
        }
    }
    fn signature(&self, challenge: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(self.device);
        h.update(challenge);
        if self.unstable {
            h.update([self
                .counter
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)]);
        }
        zeroize::Zeroizing::new(h.finalize().to_vec())
    }
}

impl kw_app::Authenticator for FakeHello {
    fn is_available(&self) -> bool {
        true
    }
    fn enroll(&self, _: &str, c: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, kw_app::HelloError> {
        self.sign("", c)
    }
    fn sign(&self, _: &str, c: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, kw_app::HelloError> {
        if self.cancel.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(kw_app::HelloError::Cancelled);
        }
        Ok(self.signature(c))
    }
    fn remove(&self, _: &str) {}
}

#[test]
fn smoke_app_windows_hello_slot() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(&dir);
    s.create_vault(PASSWORD).unwrap();
    let id = add_sap_entry(&s);
    let hello = FakeHello::new(7);

    assert!(!s.status().hello_enabled);
    s.lock().unwrap();
    assert_eq!(s.unlock_with_hello(&hello), Err(AppError::HelloNotEnabled));
    s.unlock(PASSWORD).unwrap();

    s.enable_hello(&hello).unwrap();
    s.lock().unwrap();
    assert!(s.status().hello_enabled, "slot is visible while locked");

    // Same device unlocks; another device (different TPM key) does not.
    assert_eq!(
        s.unlock_with_hello(&FakeHello::new(8)),
        Err(AppError::HelloFailed)
    );
    s.unlock_with_hello(&hello).unwrap();
    s.copy_secret(&id, "password").unwrap();
    assert_eq!(s.clipboard().content().as_deref(), Some(SECRET));
    s.lock().unwrap();

    // Cancelling the prompt keeps the vault locked; the password still works.
    hello
        .cancel
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(s.unlock_with_hello(&hello), Err(AppError::HelloCancelled));
    assert!(!s.status().unlocked);
    hello
        .cancel
        .store(false, std::sync::atomic::Ordering::SeqCst);

    // Changing the master password re-keys the vault (audit A-2): Hello must be enabled
    // again, its old slot would only open the old key.
    s.unlock(PASSWORD).unwrap();
    s.change_password(PASSWORD, "Yeni-Ana-Parola-55").unwrap();
    assert!(!s.status().hello_enabled);
    s.enable_hello(&hello).unwrap();
    s.lock().unwrap();
    s.unlock_with_hello(&hello).unwrap();

    // Disable removes the slot.
    s.disable_hello(&hello).unwrap();
    s.lock().unwrap();
    assert!(!s.status().hello_enabled);
    assert_eq!(s.unlock_with_hello(&hello), Err(AppError::HelloNotEnabled));

    // A signer that is not deterministic is refused at enrolment (no lock-out).
    s.unlock("Yeni-Ana-Parola-55").unwrap();
    let unstable = FakeHello {
        unstable: true,
        ..FakeHello::new(9)
    };
    assert_eq!(s.enable_hello(&unstable), Err(AppError::HelloFailed));
    assert!(!s.status().hello_enabled);
}

#[test]
fn smoke_app_reset_vault() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(&dir);
    s.create_vault(PASSWORD).unwrap();
    add_sap_entry(&s);
    let hello = FakeHello::new(1);

    assert_eq!(
        s.reset_vault("Yanlis-Parola-123", &hello, false),
        Err(AppError::WrongPassword)
    );
    assert!(
        s.status().vault_exists,
        "a wrong password must not delete anything"
    );
    assert_eq!(s.items().unwrap().len(), 2);

    s.reset_vault(PASSWORD, &hello, false).unwrap();
    let status = s.status();
    assert!(!status.vault_exists && !status.unlocked);
    assert!(
        std::fs::read_dir(dir.path().join("vault"))
            .unwrap()
            .next()
            .is_none(),
        "no vault files may remain"
    );

    // First-run setup works again and starts empty.
    s.create_vault(PASSWORD).unwrap();
    assert!(s.items().unwrap().is_empty());
}

#[test]
fn smoke_app_window_matching() {
    use kw_vault::WindowRule;
    let dir = tempfile::tempdir().unwrap();
    let s = session(&dir);
    s.create_vault(PASSWORD).unwrap();
    let rule = |process: Option<&str>, title: Option<&str>| WindowRule {
        process: process.map(str::to_owned),
        title: title.map(str::to_owned),
    };
    let mut input = entry(None, vec![Field::new("username", "DEVELOPER")], &[], &[]);
    input.name = "ABD 100".into();
    // Surrounding spaces are trimmed; a rule part left blank is dropped.
    input.window_rules = vec![rule(Some(" saplogon.exe "), Some(""))];
    let id = s.save_entry(input.clone()).unwrap();
    let saved = s.items().unwrap();
    assert_eq!(
        saved[0].window_rules,
        [rule(Some("saplogon.exe"), None)],
        "rules are stored trimmed"
    );

    let ctx = s.window_context("SAPLOGON.EXE", "SAP").unwrap();
    assert_eq!(ctx.process, "SAPLOGON.EXE");
    assert_eq!(ctx.matches.len(), 1);
    assert_eq!(ctx.matches[0].id, id);
    assert!(
        s.window_context("notepad.exe", "SAP")
            .unwrap()
            .matches
            .is_empty()
    );

    // SAP GUI titles are recognized; the proposed rule covers every client of the system.
    let sap = s.window_context("saplogon.exe", "TST(1)/000").unwrap();
    assert_eq!(sap.sap.as_ref().map(|w| w.sid.as_str()), Some("TST"));
    assert_eq!(sap.suggested_rule, rule(Some("saplogon.exe"), Some("TST*")));
    assert!(
        s.window_context("notepad.exe", "TST(1)/000")
            .unwrap()
            .sap
            .is_none()
    );

    // Empty, oversized or too many rules are refused.
    for bad in [
        vec![rule(None, Some("   "))],
        vec![rule(
            None,
            Some(&"x".repeat(kw_app::MAX_WINDOW_RULE_CHARS + 1)),
        )],
        vec![rule(Some("a"), None); kw_app::MAX_WINDOW_RULES + 1],
    ] {
        let mut invalid = input.clone();
        invalid.id = Some(id.clone());
        invalid.window_rules = bad;
        assert_eq!(s.save_entry(invalid), Err(AppError::InvalidWindowRule));
    }

    s.lock().unwrap();
    assert_eq!(
        s.window_context("saplogon.exe", "SAP"),
        Err(AppError::Locked)
    );
}

#[test]
fn smoke_app_compact_sign_in_panel() {
    use kw_app::placement::{Rect, compact_position};
    let screen = Rect {
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
    };
    // A big panel on the right shrinks towards the right edge, keeping its top.
    assert_eq!(
        compact_position((1000, 24), (900, 1000), (380, 480), screen),
        (1520, 24)
    );
    // On the left half it keeps its left edge.
    assert_eq!(
        compact_position((24, 50), (900, 1000), (380, 480), screen),
        (24, 50)
    );
    // Second monitor on the left: decided by that monitor's own center.
    let left = Rect {
        x: -1920,
        y: 0,
        width: 1920,
        height: 1080,
    };
    assert_eq!(
        compact_position((-1000, 0), (800, 900), (380, 480), left),
        (-580, 0)
    );
}
