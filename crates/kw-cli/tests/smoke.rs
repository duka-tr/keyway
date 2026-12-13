//! Smoke tests for the `kw` binary. Registered in `smoke/registry.toml`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::process::{Command, Output};

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Run `kw` with a clean, deterministic environment.
fn kw(args: &[&str], branding_dir: Option<&Path>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kw"));
    cmd.args(args)
        .env("KW_LANG", "en")
        .env_remove("KW_BRANDING_DIR");
    if let Some(dir) = branding_dir {
        cmd.env("KW_BRANDING_DIR", dir);
    }
    cmd.output().expect("failed to run kw")
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

fn acme_pack(dir: &Path) {
    std::fs::write(
        dir.join("branding.json"),
        r##"{ "schema": 1, "productName": "Acme Access", "vendorName": "Acme Corp",
              "tagline": { "en": "Acme, securely.", "tr": "Acme, güvenle." },
              "website": null, "colors": { "primary": "#112233", "accent": "#445566" },
              "assets": { "icon": "logo.svg" }, "signature": null }"##,
    )
    .unwrap();
    std::fs::write(dir.join("logo.svg"), "<svg/>").unwrap();
}

#[test]
fn smoke_cli_version_prints_brand_and_version() {
    let o = kw(&["--version"], None);
    assert!(o.status.success());
    assert_eq!(stdout(&o).trim_end(), format!("KeyWay {VERSION}"));
    let o = kw(&["version"], None);
    assert_eq!(stdout(&o).trim_end(), format!("KeyWay {VERSION}"));
}

#[test]
fn smoke_cli_about_in_turkish() {
    let o = kw(&["--lang", "tr", "about"], None);
    assert!(o.status.success(), "{}", stderr(&o));
    let text = stdout(&o);
    assert!(text.contains("Tüm sistemler, tek anahtar."), "{text}");
    assert!(text.contains(&format!("Sürüm {VERSION}")), "{text}");
    assert!(text.contains("2 arayüz dili mevcut"), "{text}");
}

#[test]
fn smoke_cli_help_is_localised() {
    let o = kw(&["--lang", "tr", "--help"], None);
    assert!(o.status.success());
    let text = stdout(&o);
    for heading in ["Kullanım", "Komutlar", "Seçenekler", "Yardımı göster"] {
        assert!(text.contains(heading), "missing `{heading}` in:\n{text}");
    }
    for english in ["Usage", "OPTIONS", "COMMAND", "LOCALE"] {
        assert!(
            !text.contains(english),
            "English `{english}` leaked into Turkish help:\n{text}"
        );
    }
}

#[test]
fn smoke_cli_pseudo_locale_has_no_plain_english() {
    let o = kw(&["--lang", "en-XA", "--help"], None);
    assert!(o.status.success());
    let text = stdout(&o);
    for word in [
        "Usage",
        "Commands",
        "Options",
        "Print help",
        "OPTIONS",
        "COMMAND",
        "LOCALE",
    ] {
        assert!(!text.contains(word), "hard-coded `{word}` in:\n{text}");
    }
}

/// The brand is built in: a branding directory from the environment (the old
/// white-label override) changes nothing.
#[test]
fn smoke_cli_brand_is_built_in() {
    let dir = tempfile::tempdir().unwrap();
    acme_pack(dir.path());
    let o = kw(&["about"], Some(dir.path()));
    assert!(o.status.success(), "{}", stderr(&o));
    let text = stdout(&o);
    assert!(text.contains("KeyWay"), "{text}");
    assert!(!text.contains("Acme"), "override pack applied:\n{text}");
}

#[test]
fn smoke_cli_unknown_command_localised() {
    let o = kw(&["--lang", "tr", "frobnicate"], None);
    assert_eq!(o.status.code(), Some(2));
    assert!(
        stderr(&o).contains("Bilinmeyen komut: frobnicate"),
        "{}",
        stderr(&o)
    );
}
