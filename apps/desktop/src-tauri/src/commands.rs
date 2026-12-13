//! IPC commands — thin wrappers over `kw_app::Session`. Every command must also be listed
//! in `build.rs` and allowed in `capabilities/panel.json`.

use kw_app::{
    AppError, EntryInput, FolderInput, ItemDto, MIN_PASSWORD_CHARS, MIN_SHARE_PASSWORD_CHARS,
    Settings, Status, WindowContext,
};
use kw_i18n::resolve_locale;
use serde::Serialize;
use tauri::{State, WebviewWindow};
use zeroize::Zeroizing;

use crate::AppState;

/// Static information the panel needs to render: locale and brand.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub locale: String,
    pub product_name: String,
    pub vendor_name: String,
    pub tagline: String,
    pub primary_color: String,
    pub accent_color: String,
    pub shortcut: String,
    /// Branding pack's website and support address ("About").
    pub website: Option<String>,
    pub support_email: Option<String>,
    pub privacy_url: Option<String>,
    pub terms_url: Option<String>,
    pub source_url: Option<String>,
    pub min_password_chars: usize,
    pub min_share_password_chars: usize,
    /// The windows may be seen in screen sharing and screenshots (until the app quits).
    pub capture_allowed: bool,
    pub version: String,
}

#[tauri::command]
pub fn app_info(state: State<'_, AppState>) -> AppInfo {
    let settings = state.settings();
    let locale = resolve_locale(settings.language.as_deref()).locale;
    let b = &state.branding;
    AppInfo {
        locale: locale.to_owned(),
        product_name: b.product_name.clone(),
        vendor_name: b.vendor_name.clone(),
        tagline: b.tagline_for(locale).to_owned(),
        primary_color: b.colors.primary.clone(),
        accent_color: b.colors.accent.clone(),
        shortcut: settings.hotkey().to_string(),
        website: b.website.clone(),
        support_email: b.support_email.clone(),
        privacy_url: b.privacy_url.clone(),
        terms_url: b.terms_url.clone(),
        source_url: b.source_url.clone(),
        min_password_chars: MIN_PASSWORD_CHARS,
        min_share_password_chars: MIN_SHARE_PASSWORD_CHARS,
        capture_allowed: state
            .capture_allowed
            .load(std::sync::atomic::Ordering::SeqCst),
        version: env!("CARGO_PKG_VERSION").to_owned(),
    }
}

/// Open the brand's website (`website`), privacy policy (`privacy`), terms of use
/// (`terms`), source code (`source`) or a mail to its support address (`support`) with the
/// default program. Only these validated values can be opened.
#[tauri::command]
pub fn open_link(state: State<'_, AppState>, kind: String) -> Result<(), AppError> {
    let b = &state.branding;
    let target = match kind.as_str() {
        "website" => b.website.clone(),
        "privacy" => b.privacy_url.clone(),
        "terms" => b.terms_url.clone(),
        "source" => b.source_url.clone(),
        "support" => b.support_email.as_ref().map(|m| format!("mailto:{m}")),
        _ => None,
    }
    .ok_or(AppError::NotFound)?;
    // Full system path: a bare name would look in our (user-writable) install directory
    // first (audit D-14).
    std::process::Command::new(kw_platform::shell::explorer())
        .arg(target)
        .spawn()
        .map_err(|_| AppError::Io)?;
    Ok(())
}

/// Sign-in screens (`true`) use the smallest, fixed panel; the unlocked panel (`false`)
/// gets back the size and place the user gave it. Only the panel window can switch.
#[tauri::command]
pub fn set_compact(window: WebviewWindow, state: State<'_, AppState>, compact: bool) {
    use std::sync::atomic::Ordering;
    if window.label() != crate::PANEL || state.compact.swap(compact, Ordering::SeqCst) == compact {
        return;
    }
    let _ = window.set_resizable(!compact);
    if window.is_visible().unwrap_or(false) {
        let settings = state.settings();
        crate::place(
            &window,
            settings.panel_position,
            settings.panel_size,
            compact,
        );
    }
}

/// Starting with Windows, as the settings show it.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum StartupState {
    Unavailable,
    Off,
    On,
    Blocked,
}

impl From<kw_platform::startup::Startup> for StartupState {
    fn from(s: kw_platform::startup::Startup) -> Self {
        use kw_platform::startup::Startup;
        match s {
            Startup::Unavailable => Self::Unavailable,
            Startup::Off => Self::Off,
            Startup::On => Self::On,
            Startup::Blocked => Self::Blocked,
        }
    }
}

#[tauri::command(async)]
pub fn startup_state() -> StartupState {
    kw_platform::startup::state().into()
}

/// Start with Windows (in the tray, locked) or not; returns the state Windows reports.
#[tauri::command(async)]
pub fn set_startup(enabled: bool) -> StartupState {
    kw_platform::startup::set(enabled).into()
}

/// Let screen sharing and screenshots see the windows, e.g. for a presentation. Never
/// stored: the next start hides them again (threat model T7).
#[tauri::command]
pub fn set_capture_allowed(app: tauri::AppHandle, state: State<'_, AppState>, allowed: bool) {
    state
        .capture_allowed
        .store(allowed, std::sync::atomic::Ordering::SeqCst);
    crate::apply_capture(&app);
}

/// Hide the windows from capture regardless of the setting, while something that must
/// never be recorded (the recovery key) is on screen.
#[tauri::command]
pub fn protect_screen(app: tauri::AppHandle, state: State<'_, AppState>, on: bool) {
    state
        .capture_blocked
        .store(on, std::sync::atomic::Ordering::SeqCst);
    crate::apply_capture(&app);
}

/// Change the global shortcut. The new one is registered before the old one is
/// released for good; if another application owns it, the old shortcut stays active.
#[tauri::command]
pub fn set_hotkey(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    hotkey: String,
) -> Result<String, AppError> {
    use tauri_plugin_global_shortcut::GlobalShortcutExt;

    let parsed = kw_app::Hotkey::parse(&hotkey)?;
    let next = crate::to_shortcut(&parsed).ok_or(AppError::InvalidHotkey)?;
    let mut current = state.shortcut.lock().map_err(|_| AppError::Internal)?;
    if *current != next {
        let gs = app.global_shortcut();
        let _ = gs.unregister(*current);
        if gs.register(next).is_err() {
            let _ = gs.register(*current);
            return Err(AppError::HotkeyUnavailable);
        }
        *current = next;
    }
    drop(current);
    let canonical = parsed.to_string();
    let merged = {
        let mut s = state.settings.lock().map_err(|_| AppError::Internal)?;
        s.hotkey = Some(canonical.clone());
        s.clone()
    };
    merged.save(&state.settings_path)?;
    Ok(canonical)
}

/// Run a Windows Hello request: the panel steps out of always-on-top and does not hide
/// on focus loss, so the system prompt can come to the front.
fn with_hello<T>(state: &AppState, window: &WebviewWindow, f: impl FnOnce() -> T) -> T {
    use std::sync::atomic::Ordering;
    state.dialog_open.store(true, Ordering::SeqCst);
    let _ = window.set_always_on_top(false);
    let result = f();
    let _ = window.set_always_on_top(true);
    state.dialog_open.store(false, Ordering::SeqCst);
    let _ = window.set_focus();
    result
}

fn log_hello(operation: &str, result: &Result<(), AppError>) {
    let detail = kw_platform::hello::last_diagnostic();
    log_line(&format!("hello {operation}: {result:?} ({detail})")); // i18n-ok: log
}

/// Append one line (no secrets, no names) to `diagnostics.log` in the data directory so
/// problems on a user's machine can be understood. Truncated at 64 KiB.
pub fn log_line(line: &str) {
    use std::io::Write;
    let path = kw_platform::data_dir().join("diagnostics.log");
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > 64 * 1024) {
        let _ = std::fs::remove_file(&path);
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(f, "{secs} {line}"); // i18n-ok: log
    }
}

#[tauri::command(async)]
pub fn hello_available() -> bool {
    use kw_platform::hello::{Authenticator, WindowsHello};
    WindowsHello.is_available()
}

#[tauri::command(async)]
pub fn unlock_with_hello(
    window: WebviewWindow,
    state: State<'_, AppState>,
) -> Result<(), AppError> {
    let result = with_hello(&state, &window, || {
        state
            .session
            .unlock_with_hello(&kw_platform::hello::WindowsHello)
    });
    log_hello("unlock", &result);
    result
}

#[tauri::command(async)]
pub fn enable_hello(window: WebviewWindow, state: State<'_, AppState>) -> Result<(), AppError> {
    let result = with_hello(&state, &window, || {
        state
            .session
            .enable_hello(&kw_platform::hello::WindowsHello)
    });
    log_hello("enable", &result);
    result
}

/// Delete the vault after checking the master password (Settings > Reset vault).
#[tauri::command(async)]
pub fn reset_vault(
    state: State<'_, AppState>,
    password: String,
    force: bool,
) -> Result<(), AppError> {
    let password = Zeroizing::new(password);
    state
        .session
        .reset_vault(&password, &kw_platform::hello::WindowsHello, force)
}

#[tauri::command(async)]
pub fn disable_hello(state: State<'_, AppState>) -> Result<(), AppError> {
    state
        .session
        .disable_hello(&kw_platform::hello::WindowsHello)
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Settings {
    state.settings()
}

/// Save language and timeouts. The panel position is managed by the shell, not the UI.
#[tauri::command]
pub fn save_settings(state: State<'_, AppState>, settings: Settings) -> Result<(), AppError> {
    settings.validate()?;
    let merged = {
        let mut current = state.settings.lock().map_err(|_| AppError::Internal)?;
        current.language = settings.language;
        current.auto_lock_minutes = settings.auto_lock_minutes;
        current.clipboard_clear_seconds = settings.clipboard_clear_seconds;
        current.count_system_activity = settings.count_system_activity;
        current.lock_with_windows = settings.lock_with_windows;
        current.clone()
    };
    merged.save(&state.settings_path)?;
    state.session.apply_settings(&merged);
    Ok(())
}

/// Generate a password, PIN or key; the options are remembered for next time.
#[tauri::command(async)]
pub fn generate_secret(
    state: State<'_, AppState>,
    options: kw_app::generator::GeneratorOptions,
) -> Result<kw_app::generator::Generated, AppError> {
    let generated = state.session.generate_secret(&options)?;
    let merged = {
        let mut current = state.settings.lock().map_err(|_| AppError::Internal)?;
        if current.generator == options {
            None
        } else {
            current.generator = options;
            Some(current.clone())
        }
    };
    // Remembering is a convenience: a settings file that cannot be written does not
    // stop the generator.
    if let Some(settings) = merged {
        let _ = settings.save(&state.settings_path);
    }
    Ok(generated)
}

/// Copy the value the generator showed last.
#[tauri::command(async)]
pub fn copy_generated(state: State<'_, AppState>) -> Result<(), AppError> {
    state.session.copy_generated()
}

// Every command that touches the session runs off the UI thread (`async`): a session
// mutex can be held for a while by an Argon2 derivation or a shared-vault server call,
// and waiting for it on the event loop would freeze the panel, tray and hotkey (E-4).

/// Change the master password. The vault is re-keyed; returns the new recovery key,
/// which the UI shows once like at setup (audit A-2).
#[tauri::command(async)]
pub fn change_password(
    state: State<'_, AppState>,
    current: String,
    new_password: String,
) -> Result<Zeroizing<String>, AppError> {
    let current = Zeroizing::new(current);
    let new_password = Zeroizing::new(new_password);
    state.session.change_password(&current, &new_password)
}

#[tauri::command(async)]
pub fn status(state: State<'_, AppState>) -> Status {
    state.session.status()
}

#[tauri::command(async)]
pub fn create_vault(
    state: State<'_, AppState>,
    password: String,
) -> Result<Zeroizing<String>, AppError> {
    let password = Zeroizing::new(password);
    state.session.create_vault(&password)
}

#[tauri::command(async)]
pub fn unlock(state: State<'_, AppState>, password: String) -> Result<(), AppError> {
    let password = Zeroizing::new(password);
    state.session.unlock(&password)
}

#[tauri::command(async)]
pub fn recover(
    state: State<'_, AppState>,
    recovery_key: String,
    new_password: String,
) -> Result<Zeroizing<String>, AppError> {
    let recovery_key = Zeroizing::new(recovery_key);
    let new_password = Zeroizing::new(new_password);
    state.session.recover(&recovery_key, &new_password)
}

#[tauri::command(async)]
pub fn lock(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<(), AppError> {
    state.session.lock()?;
    crate::team::close_sharing(&app);
    Ok(())
}

/// The user did something in a window (key press, click; the UI reports at most every
/// few seconds): resets the idle timer. Background reloads never call this (audit D-1).
#[tauri::command(async)]
pub fn note_activity(state: State<'_, AppState>) {
    if state.session.status().unlocked {
        state.session.touch();
    }
}

#[tauri::command(async)]
pub fn items(state: State<'_, AppState>) -> Result<Vec<ItemDto>, AppError> {
    state.session.items()
}

#[tauri::command(async)]
pub fn search(state: State<'_, AppState>, query: String) -> Result<Vec<ItemDto>, AppError> {
    state.session.search(&query)
}

#[tauri::command(async)]
pub fn copy_field(state: State<'_, AppState>, id: String, key: String) -> Result<(), AppError> {
    state.session.copy_field(&id, &key)
}

#[tauri::command(async)]
pub fn copy_secret(state: State<'_, AppState>, id: String, key: String) -> Result<(), AppError> {
    state.session.copy_secret(&id, &key)
}

#[tauri::command(async)]
pub fn save_entry(state: State<'_, AppState>, input: EntryInput) -> Result<String, AppError> {
    state.session.save_entry(input)
}

#[tauri::command(async)]
pub fn save_folder(state: State<'_, AppState>, input: FolderInput) -> Result<String, AppError> {
    state.session.save_folder(input)
}

#[tauri::command(async)]
pub fn delete_item(state: State<'_, AppState>, id: String) -> Result<(), AppError> {
    state.session.delete(&id)
}

/// Delete a folder with everything in it; returns how many entries were deleted.
#[tauri::command(async)]
pub fn delete_folder_tree(state: State<'_, AppState>, id: String) -> Result<usize, AppError> {
    state.session.delete_folder_tree(&id)
}

/// Type username, Tab, password, Enter into the window the user came from (ADR 0013).
/// Runs off the UI thread; on failure the panel comes back with the error.
#[tauri::command(async)]
pub fn auto_type(
    app: tauri::AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
    id: String,
) -> Result<(), AppError> {
    use kw_platform::autotype::{AutoTypeError, type_into};

    // Only the panel types (it hides itself first); never another window (audit D-9).
    if window.label() != crate::PANEL {
        return Err(AppError::Internal);
    }
    let keys = state.session.auto_type_sequence(&id)?;
    // The window in front when the panel opened, and only if that was recently: an old
    // target (hours ago, another conversation) is never typed into (audit D-5).
    let target = state
        .target
        .lock()
        .map_err(|_| AppError::Internal)?
        .filter(|(_, at)| at.elapsed() <= MAX_TARGET_AGE)
        .map(|(w, _)| w)
        .ok_or(AppError::AutoTypeTargetLost)?;
    crate::hide_panel(&app, &window);
    let result = type_into(target, &keys).map_err(|e| match e {
        AutoTypeError::TargetLost => AppError::AutoTypeTargetLost,
        AutoTypeError::Platform(_) => AppError::AutoTypeBlocked,
    });
    if result.is_err() {
        // Back with the error, but never re-targeted: the window now in front may be
        // the one that stole the focus (audit R2-10). A retry needs a new opening.
        if let Ok(mut t) = state.target.lock() {
            *t = None;
        }
        crate::reveal_panel(&app);
    }
    result
}

/// How long after the panel opened its auto-type target stays valid.
const MAX_TARGET_AGE: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// The window the panel was opened from and the entries matching it (ADR 0016);
/// `None` when the panel was opened without one (e.g. from the tray).
#[tauri::command(async)]
pub fn window_context(state: State<'_, AppState>) -> Result<Option<WindowContext>, AppError> {
    let info = state
        .target_info
        .lock()
        .map_err(|_| AppError::Internal)?
        .clone();
    info.map(|w| state.session.window_context(&w.process, &w.title))
        .transpose()
}

/// Hide the panel (only the panel may ask; audit D-9).
#[tauri::command]
pub fn hide_panel(app: tauri::AppHandle, window: WebviewWindow) {
    if window.label() == crate::PANEL {
        crate::hide_panel(&app, &window);
    }
}
