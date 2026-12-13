//! Repository automation and quality gates (`docs/testing.md`).
//!
//! ```text
//! cargo xtask ci             fmt + clippy + tests + smoke registry + i18n + hygiene  (the gate)
//! cargo xtask hygiene        no private addresses, paths or words in published files
//! cargo xtask smoke          smoke registry check + run all smoke tests
//! cargo xtask i18n           localization checks
//! cargo xtask licenses       third-party license notices (needs cargo-about, pnpm)
//! cargo xtask msix           Microsoft Store package (target/msix; needs the Windows SDK)
//! cargo xtask desktop-tests  ignored tests that need an interactive Windows desktop
//! ```
//!
//! This is developer tooling: its output is English and not localized.

mod hygiene;
mod i18n;
mod licenses;
mod msix;
mod registry;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    let task = std::env::args().nth(1).unwrap_or_default();
    let root = workspace_root();
    let result = match task.as_str() {
        "ci" => ci(&root),
        "smoke" => smoke(&root),
        "i18n" => i18n::check(&root),
        "hygiene" => hygiene::check(&root),
        "licenses" => licenses::generate(&root),
        "msix" => msix::build(&root, &std::env::args().skip(2).collect::<Vec<_>>()),
        "desktop-tests" => cargo(
            &root,
            &["test", "--workspace", "--", "--ignored", "desktop_"],
        ),
        _ => {
            eprintln!("usage: cargo xtask <ci|smoke|i18n|hygiene|licenses|msix|desktop-tests>");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => {
            println!("\nxtask {task}: OK");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("\nxtask {task}: FAILED\n{e}");
            ExitCode::FAILURE
        }
    }
}

type TaskResult = Result<(), String>;

fn ci(root: &Path) -> TaskResult {
    // Cheapest and most important for a public repository: nothing private is published.
    step("hygiene");
    hygiene::check(root)?;
    // Front-end first: the desktop crate embeds its build output.
    frontend(
        root,
        &[
            &["install", "--frozen-lockfile"],
            &["typecheck"],
            &["test"],
            &["build"],
        ],
    )?;
    step("format");
    cargo(root, &["fmt", "--all", "--check"])?;
    step("clippy");
    cargo(
        root,
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
    )?;
    step("tests (unit, property, golden, integration, smoke)");
    cargo(root, &["test", "--workspace"])?;
    step("smoke registry");
    registry::check(root)?;
    step("i18n");
    i18n::check(root)?;
    step("third-party licenses");
    licenses::check(root)
}

fn smoke(root: &Path) -> TaskResult {
    step("smoke registry");
    registry::check(root)?;
    step("smoke tests");
    cargo(root, &["test", "--workspace", "--", "smoke_"])?;
    frontend(root, &[&["test"]])
}

/// Run pnpm commands in every front-end package (`apps/*/package.json`).
fn frontend(root: &Path, commands: &[&[&str]]) -> TaskResult {
    let pnpm = if cfg!(windows) { "pnpm.cmd" } else { "pnpm" };
    for dir in registry::ui_packages(root) {
        let pkg = root.join("apps").join(&dir);
        for args in commands {
            step(&format!("ui:{dir}: pnpm {}", args.join(" ")));
            let status = Command::new(pnpm)
                .args(*args)
                .current_dir(&pkg)
                .status()
                .map_err(|e| format!("cannot run pnpm (install Node.js LTS and pnpm): {e}"))?;
            if !status.success() {
                return Err(format!(
                    "`pnpm {}` failed in apps/{dir} ({status})",
                    args.join(" ")
                ));
            }
        }
    }
    Ok(())
}

fn step(name: &str) {
    println!("\n==> {name}");
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

fn cargo_bin() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned())
}

/// Run cargo, inheriting stdio, failing on a non-zero exit.
fn cargo(root: &Path, args: &[&str]) -> TaskResult {
    let status = Command::new(cargo_bin())
        .args(args)
        .current_dir(root)
        .status()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("`cargo {}` failed ({status})", args.join(" ")))
    }
}

/// Run cargo and capture stdout.
fn cargo_output(root: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new(cargo_bin())
        .args(args)
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "`cargo {}` failed:\n{}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    String::from_utf8(output.stdout).map_err(|e| e.to_string())
}
