//! KeyWay desktop: a tray app with an always-on-top quick-access panel.
//!
//! * `Ctrl+Alt+K` (global) or a left click on the tray icon toggles the panel.
//! * The panel can be dragged; it reopens where it was left (top-right on first use).
//! * The panel is excluded from screen capture (`contentProtected`, threat model T7)
//!   unless the user allows it for a presentation, until the app quits.
//! * The vault locks on idle, Windows lock and sleep; the panel gets `kw://locked`.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod team;
mod transfer;

use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use kw_app::placement::{Rect, choose_position, compact_position, fit_size};
use kw_app::{
    Config, Hotkey, PanelPosition, PanelSize, SETTINGS_FILE, Session, Settings, Watchdog,
};
use kw_branding::Branding;
use kw_i18n::{BrandTerms, Localizer, Options, resolve_locale};
use kw_platform::autotype::{WindowInfo, WindowRef, foreground_window, window_info};
use kw_platform::clipboard::{SystemClipboard, system_clipboard};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{
    AppHandle, Emitter, Manager, PhysicalPosition, PhysicalSize, WebviewWindow, WindowEvent,
};
use tauri_plugin_global_shortcut::{Code, GlobalShortcutExt, Modifiers, Shortcut, ShortcutState};

const PANEL: &str = "panel";
const EVENT_LOCKED: &str = "kw://locked";
const EVENT_SHOWN: &str = "kw://shown";
/// Distance from the screen edge for the default (first-run) position, logical pixels.
const EDGE_MARGIN: f64 = 24.0;
/// Smallest panel size, logical pixels (keep in sync with `tauri.conf.json`).
const MIN_SIZE: (f64, f64) = (380.0, 480.0);
/// First-run panel size, logical pixels (keep in sync with `tauri.conf.json`).
const DEFAULT_SIZE: (f64, f64) = (440.0, 680.0);

pub struct AppState {
    pub session: Arc<Session<SystemClipboard>>,
    pub branding: Branding,
    pub settings: Mutex<Settings>,
    pub settings_path: PathBuf,
    /// Window that was in front when the panel opened, and when: the auto-type target.
    pub target: Mutex<Option<(WindowRef, Instant)>>,
    /// Title and process of `target`, read when the panel opened (window matching).
    pub target_info: Mutex<Option<WindowInfo>>,
    /// The registered global shortcut.
    pub shortcut: Mutex<Shortcut>,
    /// A native file dialog is open: do not hide the panel on focus loss.
    pub dialog_open: AtomicBool,
    /// File picked for import (path chosen by the user in the core, never by the UI).
    pub pending_import: Mutex<Option<(PathBuf, transfer::ImportKind)>>,
    /// Sign-in screens: the panel has its smallest size and does not remember moves or
    /// sizes, so the user's size for the unlocked panel is kept.
    pub compact: AtomicBool,
    /// The user lets screen sharing see the windows, until the app quits.
    pub capture_allowed: AtomicBool,
    /// Something that must never be recorded is on screen (overrides the above).
    pub capture_blocked: AtomicBool,
}

/// Map a validated [`Hotkey`] to the global-shortcut plugin's type.
pub fn to_shortcut(hotkey: &Hotkey) -> Option<Shortcut> {
    let mut mods = Modifiers::empty();
    for (on, m) in [
        (hotkey.ctrl, Modifiers::CONTROL),
        (hotkey.alt, Modifiers::ALT),
        (hotkey.shift, Modifiers::SHIFT),
        (hotkey.win, Modifiers::SUPER),
    ] {
        if on {
            mods |= m;
        }
    }
    let key = &hotkey.key;
    let code = if key.len() == 1 && key.chars().all(|c| c.is_ascii_uppercase()) {
        format!("Key{key}")
    } else if key.len() == 1 {
        format!("Digit{key}")
    } else {
        key.clone()
    };
    Code::from_str(&code)
        .ok()
        .map(|c| Shortcut::new(Some(mods), c))
}

impl AppState {
    pub fn settings(&self) -> Settings {
        self.settings.lock().map(|s| s.clone()).unwrap_or_default()
    }

    /// Persist the current settings (best effort: a failed write must not break the UI).
    pub fn persist(&self) {
        let _ = self.settings().save(&self.settings_path);
    }
}

fn to_rect(m: &tauri::Monitor) -> Rect {
    Rect {
        x: m.position().x,
        y: m.position().y,
        width: m.size().width,
        height: m.size().height,
    }
}

/// Give the panel the size and place the user left it at; top-right of the current
/// screen with the default size the first time. `compact` (sign-in screens): the smallest
/// size, next to where the full panel would be.
pub fn place(
    panel: &WebviewWindow,
    saved: Option<PanelPosition>,
    saved_size: Option<PanelSize>,
    compact: bool,
) {
    let monitors: Vec<Rect> = panel
        .available_monitors()
        .map(|ms| ms.iter().map(to_rect).collect())
        .unwrap_or_default();
    let current = panel
        .current_monitor()
        .ok()
        .flatten()
        .or_else(|| panel.primary_monitor().ok().flatten());
    let (Some(monitor), Ok(mut size)) = (current, panel.inner_size()) else {
        return;
    };
    // Rounded scaled values; the casts are bounded by small constants.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let scaled = |v: f64| (v * monitor.scale_factor()).round() as u32;
    let margin = scaled(EDGE_MARGIN);
    let min = (scaled(MIN_SIZE.0), scaled(MIN_SIZE.1));
    let full = saved_size.map_or((scaled(DEFAULT_SIZE.0), scaled(DEFAULT_SIZE.1)), |s| {
        (s.width, s.height)
    });
    let full = fit_size(full, min, to_rect(&monitor));
    if compact || saved_size.is_some() || size.width < full.0 {
        let (width, height) = if compact { min } else { full };
        size = PhysicalSize::new(width, height);
        let _ = panel.set_size(size);
    }
    let (x, y) = choose_position(
        saved.map(|p| (p.x, p.y)),
        full,
        &monitors,
        to_rect(&monitor),
        margin,
    );
    let (x, y) = if compact {
        compact_position((x, y), full, min, to_rect(&monitor))
    } else {
        (x, y)
    };
    let _ = panel.set_position(PhysicalPosition::new(x, y));
}

fn is_compact(app: &AppHandle) -> bool {
    app.try_state::<AppState>()
        .is_some_and(|s| s.compact.load(Ordering::SeqCst))
}

/// Whether the windows are kept out of screen capture now (threat model T7).
pub fn capture_hidden(app: &AppHandle) -> bool {
    app.try_state::<AppState>().is_none_or(|s| {
        !s.capture_allowed.load(Ordering::SeqCst) || s.capture_blocked.load(Ordering::SeqCst)
    })
}

/// Apply [`capture_hidden`] to every open window.
pub fn apply_capture(app: &AppHandle) {
    let hidden = capture_hidden(app);
    for window in app.webview_windows().values() {
        let _ = window.set_content_protected(hidden);
    }
}

fn hide_panel(app: &AppHandle, panel: &WebviewWindow) {
    let _ = panel.hide();
    if let Some(state) = app.try_state::<AppState>() {
        state.persist();
    }
}

/// Payload of `kw://shown`.
#[derive(Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Shown {
    /// Opened by the user (hotkey, tray). `false` for a second start of the program,
    /// which any process can trigger: no Windows Hello prompt then (audit D-17).
    by_user: bool,
}

/// Show the panel, remembering the window the user was in as the auto-type target.
pub fn show_panel(app: &AppHandle, by_user: bool) {
    let Some(panel) = app.get_webview_window(PANEL) else {
        return;
    };
    if let Some(state) = app.try_state::<AppState>() {
        // The target is always the window in front *now*: never one left over from an
        // earlier opening. None when it is one of our windows, the taskbar or the
        // desktop (audit D-5).
        let target = foreground_window();
        if let Ok(mut t) = state.target.lock() {
            *t = target.map(|w| (w, Instant::now()));
        }
        if let Ok(mut info) = state.target_info.lock() {
            *info = target.and_then(window_info);
        }
        if by_user {
            // Opening the panel is user activity (audit D-1).
            state.session.touch();
        }
        // Development only (`KW_DEV_FAKE_WINDOW=process|title`): pretend the panel was
        // opened from that window, to review window matching without the real program.
        if cfg!(debug_assertions)
            && let Ok(fake) = std::env::var("KW_DEV_FAKE_WINDOW")
            && let Some((process, title)) = fake.split_once('|')
            && let Ok(mut info) = state.target_info.lock()
        {
            *info = Some(WindowInfo {
                process: process.to_owned(),
                title: title.to_owned(),
            });
        }
        if !panel.is_visible().unwrap_or(false) {
            let settings = state.settings();
            place(
                &panel,
                settings.panel_position,
                settings.panel_size,
                state.compact.load(Ordering::SeqCst),
            );
        }
    }
    let _ = panel.show();
    let _ = panel.unminimize();
    let _ = panel.set_focus();
    let _ = panel.emit(EVENT_SHOWN, Shown { by_user });
}

/// Bring the panel back without choosing a new auto-type target (after a failed fill).
pub fn reveal_panel(app: &AppHandle) {
    if let Some(panel) = app.get_webview_window(PANEL) {
        let _ = panel.show();
        let _ = panel.unminimize();
        let _ = panel.set_focus();
    }
}

fn toggle_panel(app: &AppHandle, by_user: bool) {
    let Some(panel) = app.get_webview_window(PANEL) else {
        return;
    };
    if panel.is_visible().unwrap_or(false) && panel.is_focused().unwrap_or(false) {
        hide_panel(app, &panel);
    } else {
        show_panel(app, by_user);
    }
}

/// Environment variables a release build ignores (audit D-2): WebView2 overrides (remote
/// debugging, another browser runtime or data folder) are always removed; the data
/// directory override is development-only.
fn harden_environment() {
    if cfg!(debug_assertions) {
        return;
    }
    kw_platform::env::harden(&[kw_platform::ENV_DATA_DIR]);
}

fn main() {
    // First, while the process is still single-threaded.
    harden_environment();
    let settings_path = kw_platform::data_dir().join(SETTINGS_FILE);
    let settings = Settings::load(&settings_path);
    let locale = resolve_locale(settings.language.as_deref()).locale;
    let branding = Branding::default_pack();
    let terms = BrandTerms {
        product_name: branding.product_name.clone(),
        tagline: branding.tagline_for(locale).to_owned(),
        vendor_name: branding.vendor_name.clone(),
    };
    #[allow(clippy::expect_used)]
    let l10n = Localizer::new(locale, &terms, Options { isolating: false })
        .expect("shipped locales are valid");

    let session = Arc::new(Session::new(Config::default_location(), system_clipboard()));
    session.apply_settings(&settings);
    let default_shortcut = Shortcut::new(Some(Modifiers::CONTROL | Modifiers::ALT), Code::KeyK);
    let shortcut = to_shortcut(&settings.hotkey()).unwrap_or(default_shortcut);
    let product_name = branding.product_name.clone();

    let result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            toggle_panel(app, false)
        }))
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                // Only the panel shortcut is ever registered.
                .with_handler(move |app, _pressed, event| {
                    if event.state() == ShortcutState::Pressed {
                        toggle_panel(app, true);
                    }
                })
                .build(),
        )
        .manage(AppState {
            session: Arc::clone(&session),
            branding,
            settings: Mutex::new(settings),
            settings_path,
            target: Mutex::new(None),
            target_info: Mutex::new(None),
            shortcut: Mutex::new(shortcut),
            dialog_open: AtomicBool::new(false),
            pending_import: Mutex::new(None),
            // The app starts locked: sign-in first.
            compact: AtomicBool::new(true),
            capture_allowed: AtomicBool::new(false),
            capture_blocked: AtomicBool::new(false),
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_info,
            commands::status,
            commands::create_vault,
            commands::unlock,
            commands::recover,
            commands::lock,
            commands::items,
            commands::search,
            commands::copy_field,
            commands::copy_secret,
            commands::save_entry,
            commands::save_folder,
            commands::delete_item,
            commands::delete_folder_tree,
            commands::hide_panel,
            commands::note_activity,
            commands::get_settings,
            commands::save_settings,
            commands::generate_secret,
            commands::copy_generated,
            commands::change_password,
            commands::auto_type,
            commands::set_hotkey,
            commands::open_link,
            commands::set_compact,
            commands::startup_state,
            commands::set_startup,
            commands::set_capture_allowed,
            commands::protect_screen,
            transfer::export_package,
            transfer::export_shared_package,
            transfer::export_shared_csv,
            transfer::export_csv,
            transfer::choose_import,
            transfer::import_file,
            commands::hello_available,
            commands::unlock_with_hello,
            commands::enable_hello,
            commands::disable_hello,
            commands::window_context,
            commands::reset_vault,
            team::shared_vaults,
            team::create_shared_vault,
            team::join_shared_vault,
            team::sync_shared,
            team::shared_detail,
            team::invite_member,
            team::revoke_invite,
            team::set_member_role,
            team::set_member_scope,
            team::remove_member,
            team::rename_shared_vault,
            team::leave_shared_vault,
            team::shared_report,
            team::shared_reset_plan,
            team::start_device_transfer,
            team::finish_device_transfer,
            team::copy_folder_to_shared,
            team::move_folder_to_shared,
            team::save_entry_in,
            team::save_folder_in,
            team::open_sharing,
            team::copy_code,
        ])
        .setup(move |app| {
            // A taken hotkey must not prevent the app from starting: the tray still works.
            if let Err(e) = app.global_shortcut().register(shortcut) {
                eprintln!("global shortcut unavailable: {e}"); // i18n-ok: developer log
            }

            let open = MenuItem::with_id(app, "open", l10n.msg("tray-open"), true, None::<&str>)?;
            let lock = MenuItem::with_id(app, "lock", l10n.msg("tray-lock"), true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", l10n.msg("tray-quit"), true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &lock, &quit])?;
            let mut tray = TrayIconBuilder::with_id("main")
                .tooltip(&product_name)
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event({
                    let session = Arc::clone(&session);
                    move |app, event| match event.id.as_ref() {
                        "open" => toggle_panel(app, true),
                        "lock" => {
                            let _ = session.lock();
                            team::close_sharing(app);
                            let _ = app.emit(EVENT_LOCKED, "manual");
                        }
                        "quit" => {
                            let _ = session.lock();
                            if let Some(state) = app.try_state::<AppState>() {
                                state.persist();
                            }
                            app.exit(0);
                        }
                        _ => {}
                    }
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        toggle_panel(tray.app_handle(), true);
                    }
                });
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.build(app)?;

            if let Some(panel) = app.get_webview_window(PANEL) {
                let _ = panel.set_title(&product_name);
                // Starts on the sign-in screen: small and fixed (see `set_compact`).
                let _ = panel.set_resizable(false);
                // Development only (`KW_DEV_UI_REVIEW`): keep the panel visible when it
                // loses focus so it can be driven and reviewed over the WebView2 DevTools
                // protocol. Ignored in release builds.
                let ui_review =
                    cfg!(debug_assertions) && std::env::var_os("KW_DEV_UI_REVIEW").is_some();
                let target = panel.clone();
                let handle = app.handle().clone();
                panel.on_window_event(move |event| match event {
                    // Closing the panel only hides it; quitting is done from the tray.
                    WindowEvent::CloseRequested { api, .. } => {
                        api.prevent_close();
                        hide_panel(&handle, &target);
                    }
                    // Launcher behavior: clicking elsewhere hides the panel.
                    WindowEvent::Focused(false)
                        if !ui_review
                            && !handle
                                .try_state::<AppState>()
                                .is_some_and(|s| s.dialog_open.load(Ordering::SeqCst)) =>
                    {
                        hide_panel(&handle, &target)
                    }
                    // Remember where the user drags the panel (saved when it hides);
                    // the small sign-in panel is not remembered.
                    WindowEvent::Moved(pos)
                        if target.is_visible().unwrap_or(false) && !is_compact(&handle) =>
                    {
                        if let Some(state) = handle.try_state::<AppState>()
                            && let Ok(mut s) = state.settings.lock()
                        {
                            s.panel_position = Some(PanelPosition { x: pos.x, y: pos.y });
                        }
                    }
                    // Remember the size the user drags the panel to (saved when it hides).
                    // Inner size: `set_size` applies an inner size, so the outer one (with
                    // the invisible resize border) would grow the panel at every opening.
                    WindowEvent::Resized(_)
                        if target.is_visible().unwrap_or(false) && !is_compact(&handle) =>
                    {
                        if let Ok(size) = target.inner_size()
                            && size.width > 0
                            && size.height > 0
                            && let Some(state) = handle.try_state::<AppState>()
                            && let Ok(mut s) = state.settings.lock()
                        {
                            s.panel_size = Some(PanelSize {
                                width: size.width,
                                height: size.height,
                            });
                        }
                    }
                    _ => {}
                });
            }

            // Auto-lock watchdog: idle timeout, Windows lock screen, wake from sleep.
            let handle = app.handle().clone();
            let watched = Arc::clone(&session);
            std::thread::Builder::new()
                .name("kw-auto-lock".into())
                .spawn(move || {
                    let mut watchdog = Watchdog::new();
                    loop {
                        std::thread::sleep(Duration::from_secs(2));
                        let settings = handle
                            .try_state::<AppState>()
                            .map(|s| s.settings())
                            .unwrap_or_default();
                        let screen = kw_platform::session::is_workstation_locked();
                        // Optional: work in any program keeps the vault open (never input
                        // on the Windows lock screen).
                        if settings.count_system_activity
                            && !screen
                            && let Some(ago) = kw_platform::idle::system_idle()
                        {
                            watched.touch_ago(ago);
                        }
                        let locked_screen = screen && settings.lock_with_windows;
                        if let Some(reason) =
                            watchdog.observe(&watched, SystemTime::now(), locked_screen)
                        {
                            if let Some(panel) = handle.get_webview_window(PANEL) {
                                hide_panel(&handle, &panel);
                            }
                            team::close_sharing(&handle);
                            let _ = handle.emit(EVENT_LOCKED, reason);
                        }
                    }
                })?;

            // Lock *before* the machine sleeps or hibernates (audit D-7); the wake-up gap
            // above stays as a fallback.
            let handle = app.handle().clone();
            let sleeping = Arc::clone(&session);
            kw_platform::power::on_suspend(move || {
                if let Some(reason) = Watchdog::new().suspending(&sleeping) {
                    if let Some(panel) = handle.get_webview_window(PANEL) {
                        hide_panel(&handle, &panel);
                    }
                    team::close_sharing(&handle);
                    let _ = handle.emit(EVENT_LOCKED, reason);
                }
            });

            // Shared vaults: sync every minute while unlocked (ADR 0017).
            let handle = app.handle().clone();
            let syncing = Arc::clone(&session);
            std::thread::Builder::new()
                .name("kw-sync".into())
                .spawn(move || {
                    loop {
                        std::thread::sleep(Duration::from_secs(60));
                        if syncing.status().unlocked {
                            let removed = syncing.sync_shared();
                            team::log_sync(&syncing);
                            let _ = handle.emit(team::EVENT_SHARED, &removed);
                        }
                    }
                })?;
            Ok(())
        })
        .run(tauri::generate_context!());

    if let Err(e) = result {
        eprintln!("fatal: {e}"); // i18n-ok: developer log
        std::process::exit(1);
    }
}
