//! Process environment hardening (threat model T8, audit D-2).
//!
//! WebView2 reads `WEBVIEW2_*` variables from the process environment when the webview
//! is created. `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=N` opens a
//! DevTools protocol port that lets any local process drive the panel's IPC; other
//! variables swap the browser runtime or its data folder. Same-user code can set them
//! for every future start (`HKCU\Environment`). Release builds remove them before any
//! webview exists.

/// Prefix of the environment variables honored by the WebView2 loader.
pub const WEBVIEW2_PREFIX: &str = "WEBVIEW2_";

/// Names of the variables `harden` removes: every `WEBVIEW2_*` variable plus `extra`.
pub fn hardened_names(present: impl IntoIterator<Item = String>, extra: &[&str]) -> Vec<String> {
    let mut names: Vec<String> = present
        .into_iter()
        .filter(|n| n.to_ascii_uppercase().starts_with(WEBVIEW2_PREFIX))
        .collect();
    names.extend(extra.iter().map(|n| (*n).to_owned()));
    names
}

/// Remove every `WEBVIEW2_*` variable and the variables in `extra` from this process's
/// environment (and so from every child process, including the WebView2 browser).
///
/// Must be called at the very start of `main`, before any other thread exists.
pub fn harden(extra: &[&str]) {
    let present = std::env::vars_os().filter_map(|(k, _)| k.into_string().ok());
    for name in hardened_names(present, extra) {
        #[allow(unsafe_code)]
        // SAFETY: called at the start of `main` while the process is single-threaded
        // (documented precondition), so no other thread reads the environment meanwhile.
        unsafe {
            std::env::remove_var(&name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Audit D-2: every WebView2 override (any case) and the named app overrides are
    /// removed; unrelated variables stay.
    #[test]
    fn smoke_env_webview2_overrides_removed() {
        let present = [
            "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
            "webview2_user_data_folder",
            "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
            "PATH",
            "KW_DATA_DIR",
        ]
        .map(str::to_owned);
        let names = hardened_names(present, &["KW_DATA_DIR", "KW_BRANDING_DIR"]);
        assert!(names.contains(&"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS".to_owned()));
        assert!(names.contains(&"webview2_user_data_folder".to_owned()));
        assert!(names.contains(&"WEBVIEW2_BROWSER_EXECUTABLE_FOLDER".to_owned()));
        assert!(names.contains(&"KW_BRANDING_DIR".to_owned()));
        assert!(!names.contains(&"PATH".to_owned()));
    }
}
