//! Tauri build script. Every IPC command is declared in the app manifest so that the
//! capability file must allow-list it explicitly (threat model T8).

/// IPC commands exposed to the panel window. Keep in sync with `src/commands.rs`.
const COMMANDS: &[&str] = &[
    "app_info",
    "status",
    "create_vault",
    "unlock",
    "recover",
    "lock",
    "items",
    "search",
    "copy_field",
    "copy_secret",
    "save_entry",
    "save_folder",
    "delete_item",
    "hide_panel",
    "note_activity",
    "get_settings",
    "save_settings",
    "change_password",
    "auto_type",
    "set_hotkey",
    "open_link",
    "set_compact",
    "startup_state",
    "set_startup",
    "set_capture_allowed",
    "protect_screen",
    "export_package",
    "export_shared_package",
    "export_shared_csv",
    "export_csv",
    "choose_import",
    "import_file",
    "hello_available",
    "unlock_with_hello",
    "enable_hello",
    "disable_hello",
    "window_context",
    "reset_vault",
    "shared_vaults",
    "create_shared_vault",
    "join_shared_vault",
    "sync_shared",
    "shared_detail",
    "invite_member",
    "revoke_invite",
    "set_member_role",
    "set_member_scope",
    "remove_member",
    "rename_shared_vault",
    "leave_shared_vault",
    "shared_report",
    "shared_reset_plan",
    "start_device_transfer",
    "finish_device_transfer",
    "copy_folder_to_shared",
    "move_folder_to_shared",
    "delete_folder_tree",
    "save_entry_in",
    "save_folder_in",
    "open_sharing",
    "copy_code",
    "generate_secret",
    "copy_generated",
];

fn main() {
    let attributes = tauri_build::Attributes::new()
        .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS));
    if let Err(e) = tauri_build::try_build(attributes) {
        // Build scripts report failures by panicking.
        #[allow(clippy::panic)]
        {
            panic!("tauri build failed: {e}");
        }
    }
}
