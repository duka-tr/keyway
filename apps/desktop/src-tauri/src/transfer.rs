//! Export / import commands. File dialogs run here, in the core: the webview never
//! supplies a file path, it can only ask the user to pick one.

use std::path::PathBuf;
use std::sync::atomic::Ordering;

use kw_app::transfer::PACKAGE_EXTENSION;
use kw_app::{AppError, ImportSummary};
use kw_i18n::{BrandTerms, Localizer, Options, resolve_locale};
use serde::Serialize;
use tauri::{AppHandle, State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

use crate::AppState;

/// What kind of file the user picked for import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ImportKind {
    /// Encrypted share package (`.kwx`).
    Package,
    /// CSV.
    Csv,
}

/// The file picked for import, shown to the user.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportChoice {
    pub file_name: String,
    pub kind: ImportKind,
}

fn localizer(state: &AppState) -> Option<Localizer> {
    let locale = resolve_locale(state.settings().language.as_deref()).locale;
    let b = &state.branding;
    let terms = BrandTerms {
        product_name: b.product_name.clone(),
        tagline: b.tagline_for(locale).to_owned(),
        vendor_name: b.vendor_name.clone(),
    };
    Localizer::new(locale, &terms, Options { isolating: false }).ok()
}

/// Run a blocking file dialog without the panel hiding itself on focus loss.
fn with_dialog<T>(state: &AppState, window: &WebviewWindow, f: impl FnOnce() -> T) -> T {
    state.dialog_open.store(true, Ordering::SeqCst);
    let result = f();
    state.dialog_open.store(false, Ordering::SeqCst);
    let _ = window.set_focus();
    result
}

/// A file name derived from user text, safe on Windows.
fn file_stem(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_control() || "<>:\"/\\|?*".contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        "KeyWay".to_owned()
    } else {
        trimmed.chars().take(80).collect()
    }
}

fn folder_name(state: &AppState, folder_id: Option<&str>) -> Result<String, AppError> {
    match folder_id {
        None => Ok(state.branding.product_name.clone()),
        Some(id) => state
            .session
            .items()?
            .into_iter()
            .find(|i| i.id == id)
            .map(|i| i.name)
            .ok_or(AppError::NotFound),
    }
}

fn shared_name(state: &AppState, vault: &str) -> Result<String, AppError> {
    Ok(state
        .session
        .shared_vaults()?
        .into_iter()
        .find(|v| v.id == vault)
        .map_or_else(|| state.branding.product_name.clone(), |v| v.name))
}

fn save_dialog(
    app: &AppHandle,
    state: &AppState,
    window: &WebviewWindow,
    file_name: String,
    filter: &str,
    extension: &str,
) -> Option<PathBuf> {
    with_dialog(state, window, || {
        app.dialog()
            .file()
            .set_parent(window)
            .add_filter(filter, &[extension])
            .set_file_name(file_name)
            .blocking_save_file()
            .and_then(|p| p.into_path().ok())
    })
}

/// Export a folder (or everything) as an encrypted share package after re-checking the
/// master password. Returns whether a file was written (`false` if the user cancelled
/// the dialog).
#[tauri::command(async)]
pub fn export_package(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
    folder_id: Option<String>,
    master_password: String,
    share_password: String,
) -> Result<bool, AppError> {
    let master_password = Zeroizing::new(master_password);
    let share_password = Zeroizing::new(share_password);
    let text =
        state
            .session
            .export_package(folder_id.as_deref(), &master_password, &share_password)?;
    let name = file_stem(&folder_name(&state, folder_id.as_deref())?);
    let filter = localizer(&state).map_or_else(String::new, |l| l.msg("dialog-filter-package"));
    let Some(path) = save_dialog(
        &app,
        &state,
        &window,
        format!("{name}.{PACKAGE_EXTENSION}"),
        &filter,
        PACKAGE_EXTENSION,
    ) else {
        return Ok(false);
    };
    std::fs::write(path, text).map_err(|_| AppError::Io)?;
    Ok(true)
}

/// Export a whole shared vault as an encrypted share package (admins only) after
/// re-checking the master password. Returns whether a file was written.
#[tauri::command(async)]
pub fn export_shared_package(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
    vault: String,
    master_password: String,
    share_password: String,
) -> Result<bool, AppError> {
    let master_password = Zeroizing::new(master_password);
    let share_password = Zeroizing::new(share_password);
    let text = state
        .session
        .export_shared_package(&vault, &master_password, &share_password)?;
    let name = shared_name(&state, &vault)?;
    let filter = localizer(&state).map_or_else(String::new, |l| l.msg("dialog-filter-package"));
    let Some(path) = save_dialog(
        &app,
        &state,
        &window,
        format!("{}.{PACKAGE_EXTENSION}", file_stem(&name)),
        &filter,
        PACKAGE_EXTENSION,
    ) else {
        return Ok(false);
    };
    std::fs::write(path, text).map_err(|_| AppError::Io)?;
    Ok(true)
}

/// Export a whole shared vault as unencrypted CSV (admins only) after re-checking the
/// master password. Returns whether a file was written.
#[tauri::command(async)]
pub fn export_shared_csv(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
    vault: String,
    master_password: String,
) -> Result<bool, AppError> {
    let master_password = Zeroizing::new(master_password);
    let csv = state.session.export_shared_csv(&vault, &master_password)?;
    let name = file_stem(&shared_name(&state, &vault)?);
    let filter = localizer(&state).map_or_else(String::new, |l| l.msg("dialog-filter-csv"));
    let Some(path) = save_dialog(&app, &state, &window, format!("{name}.csv"), &filter, "csv")
    else {
        return Ok(false);
    };
    std::fs::write(path, csv.as_bytes()).map_err(|_| AppError::Io)?;
    Ok(true)
}

/// Export a folder (or everything) as unencrypted CSV after re-checking the master password.
#[tauri::command(async)]
pub fn export_csv(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
    folder_id: Option<String>,
    master_password: String,
) -> Result<bool, AppError> {
    let master_password = Zeroizing::new(master_password);
    let csv = state
        .session
        .export_csv(folder_id.as_deref(), &master_password)?;
    let name = file_stem(&folder_name(&state, folder_id.as_deref())?);
    let filter = localizer(&state).map_or_else(String::new, |l| l.msg("dialog-filter-csv"));
    let Some(path) = save_dialog(&app, &state, &window, format!("{name}.csv"), &filter, "csv")
    else {
        return Ok(false);
    };
    std::fs::write(path, csv.as_bytes()).map_err(|_| AppError::Io)?;
    Ok(true)
}

/// Let the user pick a file to import; remembered in the core until `import_file`.
#[tauri::command(async)]
pub fn choose_import(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
) -> Option<ImportChoice> {
    let filter = localizer(&state).map_or_else(String::new, |l| l.msg("dialog-filter-all"));
    let path = with_dialog(&state, &window, || {
        app.dialog()
            .file()
            .set_parent(&window)
            .add_filter(filter, &[PACKAGE_EXTENSION, "csv"])
            .blocking_pick_file()
            .and_then(|p| p.into_path().ok())
    })?;
    let kind = match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
    {
        Some(ext) if ext == PACKAGE_EXTENSION => ImportKind::Package,
        _ => ImportKind::Csv,
    };
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if let Ok(mut pending) = state.pending_import.lock() {
        *pending = Some((path, kind));
    }
    Some(ImportChoice { file_name, kind })
}

/// Import the file picked with `choose_import` into `target_id` (or the top level).
#[tauri::command(async)]
pub fn import_file(
    state: State<'_, AppState>,
    share_password: Option<String>,
    target_id: Option<String>,
) -> Result<ImportSummary, AppError> {
    let (path, kind) = state
        .pending_import
        .lock()
        .map_err(|_| AppError::Internal)?
        .clone()
        .ok_or(AppError::InvalidImport)?;
    let limit = match kind {
        ImportKind::Package => kw_app::transfer::MAX_IMPORT_BYTES,
        ImportKind::Csv => kw_app::transfer::MAX_CSV_BYTES,
    };
    let bytes = read_limited(&path, limit)?;
    let summary = match kind {
        ImportKind::Package => {
            let text = std::str::from_utf8(&bytes).map_err(|_| AppError::InvalidImport)?;
            let password = Zeroizing::new(share_password.unwrap_or_default());
            state
                .session
                .import_package(text, &password, target_id.as_deref())?
        }
        ImportKind::Csv => state.session.import_csv(&bytes, target_id.as_deref())?,
    };
    if let Ok(mut pending) = state.pending_import.lock() {
        *pending = None;
    }
    Ok(summary)
}

/// Read a file the user picked, refusing it before reading if it is larger than `limit`
/// (a multi-gigabyte file must not be loaded into memory first; audit D-15, E-14).
fn read_limited(path: &std::path::Path, limit: usize) -> Result<Zeroizing<Vec<u8>>, AppError> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|_| AppError::Io)?;
    let size = file.metadata().map_err(|_| AppError::Io)?.len();
    let limit_u64 = u64::try_from(limit).unwrap_or(u64::MAX);
    if size > limit_u64 {
        return Err(AppError::InvalidImport);
    }
    // The file may grow after the check: never read more than `limit + 1` bytes.
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(limit_u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| AppError::Io)?;
    if bytes.len() > limit {
        return Err(AppError::InvalidImport);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::{file_stem, read_limited};
    use kw_app::AppError;

    /// Audit D-15/E-14: files over the limit are refused without being read.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn smoke_desktop_import_size_checked_before_reading() {
        let dir = std::env::temp_dir().join(format!("kw-import-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("big.csv");
        std::fs::write(&path, vec![b'x'; 2048]).unwrap();
        assert_eq!(
            read_limited(&path, 1024).unwrap_err(),
            AppError::InvalidImport
        );
        assert_eq!(read_limited(&path, 4096).unwrap().len(), 2048);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_names_are_sanitised() {
        assert_eq!(file_stem("ACME: A/S <prod>"), "ACME_ A_S _prod_");
        assert_eq!(file_stem("  ...  "), "KeyWay");
        assert_eq!(file_stem("Müşteri A.Ş."), "Müşteri A.Ş");
    }
}
