//! Smoke tests for the desktop shell. Registered in `smoke/registry.toml`.
//!
//! The IPC surface is a trust boundary (threat model T8): every command must be declared
//! in `build.rs` (app manifest), registered in `generate_handler!`, implemented in
//! `commands.rs`, and explicitly allowed in `capabilities/panel.json` — no more, no less.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::Path;

fn read(rel: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)).unwrap()
}

fn quoted_strings(block: &str) -> BTreeSet<String> {
    block
        .split('"')
        .enumerate()
        .filter(|(i, _)| i % 2 == 1)
        .map(|(_, s)| s.to_owned())
        .collect()
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let from = text.find(start).expect("start marker") + start.len();
    let to = text[from..].find(end).expect("end marker") + from;
    &text[from..to]
}

#[test]
fn smoke_desktop_ipc_allowlist_consistent() {
    let manifest = quoted_strings(between(
        &read("build.rs"),
        "const COMMANDS: &[&str] = &[",
        "];",
    ));

    let handler: BTreeSet<String> = between(&read("src/main.rs"), "generate_handler![", "]")
        .split(',')
        // Strip the module path (`commands::`, `transfer::`, `team::`).
        .map(|s| s.trim().rsplit("::").next().unwrap_or_default().to_owned())
        .filter(|s| !s.is_empty())
        .collect();

    let commands_rs = read("src/commands.rs") + &read("src/transfer.rs") + &read("src/team.rs");
    let implemented: BTreeSet<String> = commands_rs
        // Matches `#[tauri::command]` and `#[tauri::command(async)]`.
        .split("#[tauri::command")
        .skip(1)
        .filter_map(|chunk| chunk.split("pub fn ").nth(1))
        .filter_map(|rest| rest.split('(').next())
        .map(str::to_owned)
        .collect();

    let panel = allowed_commands("capabilities/panel.json", "panel");
    let sharing = allowed_commands("capabilities/sharing.json", "sharing");
    let allowed: BTreeSet<String> = panel.union(&sharing).cloned().collect();

    assert!(!manifest.is_empty());
    assert_eq!(handler, manifest, "generate_handler! vs build.rs COMMANDS");
    assert_eq!(implemented, manifest, "commands.rs vs build.rs COMMANDS");
    assert_eq!(
        allowed, manifest,
        "capabilities (panel + sharing) vs build.rs COMMANDS"
    );
}

/// Commands a capability file allows, checking that it applies to `window` only.
fn allowed_commands(file: &str, window: &str) -> BTreeSet<String> {
    let capability: serde_json::Value = serde_json::from_str(&read(file)).unwrap();
    assert_eq!(
        capability["windows"],
        serde_json::json!([window]),
        "{file} must apply to the {window} window only"
    );
    capability["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p.as_str())
        .filter_map(|p| p.strip_prefix("allow-"))
        .map(|p| p.replace('-', "_"))
        .collect()
}

/// Audit D-9: the sharing window shows text written by other people; it cannot reach
/// secrets, auto-type, personal exports or the vault's own settings.
#[test]
fn smoke_desktop_sharing_window_least_privilege() {
    let sharing = allowed_commands("capabilities/sharing.json", "sharing");
    for forbidden in [
        "copy_secret",
        "copy_field",
        "auto_type",
        "export_package",
        "export_csv",
        "set_capture_allowed",
        "protect_screen",
        "set_startup",
        "import_file",
        "items",
        "search",
        "reset_vault",
        "change_password",
        "set_hotkey",
        "save_entry",
        "save_entry_in",
        "window_context",
        "hide_panel",
    ] {
        assert!(
            !sharing.contains(forbidden),
            "sharing window must not call {forbidden}"
        );
    }
    let panel = allowed_commands("capabilities/panel.json", "panel");
    for member_admin in [
        "invite_member",
        "remove_member",
        "set_member_role",
        "shared_report",
    ] {
        assert!(
            !panel.contains(member_admin),
            "panel does not manage members"
        );
    }
}

/// Audit D-2: release builds drop WebView2 overrides (remote debugging) and the data and
/// branding directory overrides before anything else runs.
#[test]
fn smoke_desktop_release_ignores_debug_overrides() {
    let main = read("src/main.rs");
    let body = between(&main, "fn main() {", "let settings_path");
    assert!(
        body.contains("harden_environment();"),
        "harden_environment must run first in main()"
    );
    let harden = between(&main, "fn harden_environment() {", "\n}");
    assert!(harden.contains("cfg!(debug_assertions)"));
    assert!(harden.contains("kw_platform::env::harden"));
    assert!(harden.contains("ENV_DATA_DIR"));
}

#[test]
fn smoke_desktop_panel_window_hardened() {
    let conf: serde_json::Value = serde_json::from_str(&read("tauri.conf.json")).unwrap();
    let panel = &conf["app"]["windows"][0];
    assert_eq!(panel["label"], "panel");
    assert_eq!(
        panel["contentProtected"], true,
        "panel must be excluded from screen capture (T7)"
    );
    assert_eq!(panel["alwaysOnTop"], true);
    assert_eq!(
        panel["visible"], false,
        "panel starts hidden; tray/hotkey shows it"
    );
    assert_eq!(conf["app"]["withGlobalTauri"], false);
    let csp = conf["app"]["security"]["csp"].as_str().unwrap();
    assert!(csp.contains("default-src 'self'"), "strict CSP required");
    assert!(!csp.contains("unsafe-eval"));
}

/// "Start with Windows": the task the code asks Windows about is the one in the Store
/// manifest, and it is off until the user turns it on.
#[test]
fn smoke_desktop_startup_task_matches_the_manifest() {
    let manifest = read("../../../packaging/msix/AppxManifest.xml");
    let task = between(&manifest, "<desktop:StartupTask", "/>");
    assert!(task.contains(&format!("TaskId=\"{}\"", kw_platform::startup::TASK_ID)));
    assert!(task.contains("Enabled=\"false\""));
}
