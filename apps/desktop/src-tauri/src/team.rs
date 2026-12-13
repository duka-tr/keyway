//! Shared vault commands (ADR 0017). Everything that talks to a server runs off the UI
//! thread (`async` commands). The sharing window is a separate, normal window.

use kw_app::{
    AppError, EntryInput, FolderInput, ReportLineDto, ResetPlanDto, ScopeDto, SharedDetailDto,
    SharedRole, SharedVaultDto,
};
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};

use crate::AppState;

/// Label of the sharing window.
pub const SHARING: &str = "sharing";
/// Event: shared data changed (payload: names of vaults this user was removed from).
pub const EVENT_SHARED: &str = "kw://shared";

#[tauri::command(async)]
pub fn shared_vaults(state: State<'_, AppState>) -> Result<Vec<SharedVaultDto>, AppError> {
    state.session.shared_vaults()
}

#[tauri::command(async)]
pub fn create_shared_vault(
    state: State<'_, AppState>,
    name: String,
    server: String,
    token: Option<String>,
    my_name: String,
) -> Result<String, AppError> {
    state
        .session
        .create_shared_vault(&name, &server, token.as_deref(), &my_name)
}

#[tauri::command(async)]
pub fn join_shared_vault(state: State<'_, AppState>, code: String) -> Result<String, AppError> {
    state.session.join_shared_vault(&code)
}

/// Sync now; tells every window when something may have changed.
#[tauri::command(async)]
pub fn sync_shared(app: AppHandle, state: State<'_, AppState>) -> Vec<String> {
    let removed = state.session.sync_shared();
    log_sync(&state.session);
    let _ = app.emit(EVENT_SHARED, &removed);
    removed
}

/// Write what changed in how syncs end to the diagnostics log.
pub fn log_sync(session: &kw_app::Session<kw_platform::clipboard::SystemClipboard>) {
    for note in session.take_sync_notes() {
        crate::commands::log_line(&format!("sync {note}")); // i18n-ok: log
    }
}

/// Tell every window that a shared vault changed here: they read the local copy again.
/// The operation itself already synced, so no second round to the server is needed.
fn changed(app: &AppHandle) {
    let _ = app.emit(EVENT_SHARED, Vec::<String>::new());
}

#[tauri::command(async)]
pub fn shared_detail(
    state: State<'_, AppState>,
    vault: String,
) -> Result<SharedDetailDto, AppError> {
    state.session.shared_detail(&vault)
}

#[tauri::command(async)]
pub fn invite_member(
    state: State<'_, AppState>,
    vault: String,
    name: String,
    role: SharedRole,
    scope: ScopeDto,
    days: i64,
) -> Result<String, AppError> {
    state
        .session
        .invite_member(&vault, &name, role, &scope, days)
}

#[tauri::command(async)]
pub fn revoke_invite(
    state: State<'_, AppState>,
    vault: String,
    invite: String,
) -> Result<(), AppError> {
    state.session.revoke_invite(&vault, &invite)
}

#[tauri::command(async)]
pub fn set_member_role(
    app: AppHandle,
    state: State<'_, AppState>,
    vault: String,
    user: String,
    role: SharedRole,
) -> Result<(), AppError> {
    state.session.set_member_role(&vault, &user, role)?;
    changed(&app);
    Ok(())
}

#[tauri::command(async)]
pub fn set_member_scope(
    app: AppHandle,
    state: State<'_, AppState>,
    vault: String,
    user: String,
    scope: ScopeDto,
) -> Result<(), AppError> {
    state.session.set_member_scope(&vault, &user, &scope)?;
    changed(&app);
    Ok(())
}

#[tauri::command(async)]
pub fn remove_member(
    app: AppHandle,
    state: State<'_, AppState>,
    vault: String,
    user: String,
) -> Result<Vec<String>, AppError> {
    let exposed = state.session.remove_member(&vault, &user)?;
    changed(&app);
    Ok(exposed)
}

#[tauri::command(async)]
pub fn rename_shared_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    vault: String,
    name: String,
) -> Result<(), AppError> {
    state.session.rename_shared_vault(&vault, &name)?;
    changed(&app);
    Ok(())
}

#[tauri::command(async)]
pub fn leave_shared_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    vault: String,
    delete: bool,
    force: bool,
) -> Result<(), AppError> {
    state.session.leave_shared_vault(&vault, delete, force)?;
    let _ = app.emit(EVENT_SHARED, Vec::<String>::new());
    // The vault is gone from this device: its sharing window has nothing left to show
    // (closed here, on success only; audit D-10).
    close_sharing(&app);
    Ok(())
}

/// What "Reset vault" does to each shared vault (Settings, before confirming).
#[tauri::command(async)]
pub fn shared_reset_plan(state: State<'_, AppState>) -> Result<Vec<ResetPlanDto>, AppError> {
    state.session.shared_reset_plan()
}

#[tauri::command(async)]
pub fn shared_report(
    state: State<'_, AppState>,
    vault: String,
) -> Result<Vec<ReportLineDto>, AppError> {
    state.session.shared_report(&vault)
}

#[tauri::command(async)]
pub fn start_device_transfer(state: State<'_, AppState>) -> Result<String, AppError> {
    state.session.start_device_transfer()
}

#[tauri::command(async)]
pub fn finish_device_transfer(
    app: AppHandle,
    state: State<'_, AppState>,
    code: String,
) -> Result<Vec<String>, AppError> {
    let restored = state.session.finish_device_transfer(&code)?;
    let _ = app.emit(EVENT_SHARED, Vec::<String>::new());
    Ok(restored)
}

#[tauri::command(async)]
pub fn copy_folder_to_shared(
    state: State<'_, AppState>,
    folder: String,
    vault: String,
) -> Result<usize, AppError> {
    state.session.copy_folder_to_shared(&folder, &vault)
}

#[tauri::command(async)]
pub fn move_folder_to_shared(
    state: State<'_, AppState>,
    folder: String,
    vault: String,
) -> Result<usize, AppError> {
    state.session.move_folder_to_shared(&folder, &vault)
}

/// Save an entry in the personal vault (`vault: None`) or a shared vault.
#[tauri::command(async)]
pub fn save_entry_in(
    state: State<'_, AppState>,
    vault: Option<String>,
    input: EntryInput,
) -> Result<String, AppError> {
    match vault {
        Some(v) => state.session.save_shared_entry(&v, input),
        None => state.session.save_entry(input),
    }
}

/// Save a folder in the personal vault (`vault: None`) or a shared vault.
#[tauri::command(async)]
pub fn save_folder_in(
    state: State<'_, AppState>,
    vault: Option<String>,
    input: FolderInput,
) -> Result<String, AppError> {
    match vault {
        Some(v) => state.session.save_shared_folder(&v, input),
        None => state.session.save_folder(input),
    }
}

/// Copy an invite, device code or recovery key securely (history-excluded, auto-cleared).
#[tauri::command(async)]
pub fn copy_code(state: State<'_, AppState>, code: String) -> Result<(), AppError> {
    state.session.copy_code(&code)
}

/// Open (or focus) the sharing window for a vault. `async`: creating a window from a
/// synchronous command deadlocks the event loop on Windows.
#[tauri::command(async)]
pub fn open_sharing(app: AppHandle, vault: String) -> Result<(), AppError> {
    if kw_protocol_id_is_valid(&vault).is_none() {
        return Err(AppError::NotFound);
    }
    // Already open: show the other vault in it. Closing and re-creating a window with
    // the same label races with the asynchronous close (audit D-11).
    if let Some(existing) = app.get_webview_window(SHARING) {
        // `vault` is 32 hex digits (checked above): safe inside the script.
        existing
            .eval(format!("window.location.hash = 'sharing/{vault}';"))
            .map_err(|_| AppError::Internal)?;
        let _ = existing.unminimize();
        let _ = existing.set_focus();
        return Ok(());
    }
    let url = WebviewUrl::App(format!("index.html#sharing/{vault}").into());
    let title = app
        .try_state::<AppState>()
        .map(|s| s.branding.product_name.clone())
        .unwrap_or_default();
    WebviewWindowBuilder::new(&app, SHARING, url)
        .title(title)
        .inner_size(820.0, 640.0)
        .min_inner_size(640.0, 480.0)
        .center()
        .content_protected(crate::capture_hidden(&app))
        .build()
        .map_err(|_| AppError::Internal)?;
    Ok(())
}

/// Close the sharing window (used when the vault locks).
pub fn close_sharing(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(SHARING) {
        let _ = window.close();
    }
}

fn kw_protocol_id_is_valid(text: &str) -> Option<()> {
    (text.len() == 32 && text.bytes().all(|b| b.is_ascii_hexdigit())).then_some(())
}
