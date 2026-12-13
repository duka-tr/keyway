//! Third-party license notices.
//!
//! `cargo xtask licenses` writes `apps/desktop/src/assets/third-party-licenses.txt`: the
//! Rust crates of the Windows app (cargo-about, `about.toml`) and the front-end packages
//! (pnpm), shown in Settings > About.
//!
//! The file records a fingerprint of the third-party dependencies (registry packages in
//! `Cargo.lock`, `pnpm-lock.yaml`). The gate (`check`) recomputes it without any extra
//! tool and fails when the notices are stale, so a dependency change cannot ship without
//! its notices. `cargo deny check licenses` (CI) refuses licenses outside the allowlist.

use std::path::Path;
use std::process::Command;

pub const DESKTOP: &str = "apps/desktop/src/assets/third-party-licenses.txt";
const MARKER: &str = "Dependency fingerprint: ";

/// FNV-1a, 64 bit: stable across Rust versions (staleness check, not security).
fn fnv(bytes: &[u8], mut hash: u64) -> u64 {
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Third-party inputs only: registry packages of `Cargo.lock` (not our own crates, whose
/// versions change with every release) and the front-end lockfile.
pub fn fingerprint(root: &Path) -> Result<String, String> {
    let lock = std::fs::read_to_string(root.join("Cargo.lock")).map_err(|e| e.to_string())?;
    let mut packages: Vec<String> = Vec::new();
    for block in lock.split("[[package]]") {
        if !block.contains("\nsource = ") {
            continue;
        }
        let field = |key: &str| {
            block
                .lines()
                .find_map(|l| l.strip_prefix(key))
                .unwrap_or_default()
                .trim()
                .to_owned()
        };
        packages.push(format!("{} {}", field("name = "), field("version = ")));
    }
    packages.sort();
    let mut hash = 0xcbf2_9ce4_8422_2325;
    for p in &packages {
        hash = fnv(p.as_bytes(), hash);
        hash = fnv(b"\n", hash);
    }
    let pnpm =
        std::fs::read(root.join("apps/desktop/pnpm-lock.yaml")).map_err(|e| e.to_string())?;
    // Line endings do not matter (checkouts on Windows and Linux).
    let pnpm: Vec<u8> = pnpm.into_iter().filter(|b| *b != b'\r').collect();
    hash = fnv(&pnpm, hash);
    Ok(format!("{hash:016x}"))
}

/// The gate: the notice file exists and matches the current dependencies.
pub fn check(root: &Path) -> Result<(), String> {
    let current = fingerprint(root)?;
    let file = DESKTOP;
    let text = std::fs::read_to_string(root.join(file))
        .map_err(|_| format!("{file} is missing: run `cargo xtask licenses`"))?;
    let recorded = text
        .lines()
        .find_map(|l| l.split_once(MARKER).map(|(_, f)| f.trim()))
        .unwrap_or_default();
    if recorded != current {
        return Err(format!(
            "{file} is out of date with the dependencies: run `cargo xtask licenses` (needs cargo-about and pnpm)"
        ));
    }
    println!("licenses: notices match the dependencies ({current})");
    Ok(())
}

fn cargo_about(root: &Path, manifest: &str, target: &str) -> Result<String, String> {
    // cargo-about writes the file itself (it refuses redirected output on Windows).
    let out = root.join("target").join(format!("licenses-{target}.txt"));
    std::fs::create_dir_all(root.join("target")).map_err(|e| e.to_string())?;
    let output = Command::new("cargo")
        .args([
            "about",
            "generate",
            "--target",
            target,
            "-m",
            manifest,
            "about.hbs",
            "-o",
        ])
        .arg(&out)
        .current_dir(root)
        .output()
        .map_err(|e| {
            format!("cannot run cargo about (cargo install cargo-about --features cli): {e}")
        })?;
    if !output.status.success() {
        return Err(format!(
            "cargo about failed for {manifest}:
{}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    std::fs::read_to_string(&out).map_err(|e| e.to_string())
}

/// Production front-end packages with their license texts (from node_modules).
fn frontend(root: &Path) -> Result<String, String> {
    let pnpm = if cfg!(windows) { "pnpm.cmd" } else { "pnpm" };
    let output = Command::new(pnpm)
        .args(["licenses", "list", "--prod", "--json"])
        .current_dir(root.join("apps/desktop"))
        .output()
        .map_err(|e| format!("cannot run pnpm: {e}"))?;
    if !output.status.success() {
        return Err("pnpm licenses list failed".into());
    }
    let list: serde_json::Value =
        serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?;
    let mut entries: Vec<(String, String, String, String)> = Vec::new();
    for (license, packages) in list.as_object().into_iter().flatten() {
        for p in packages.as_array().into_iter().flatten() {
            let name = p["name"].as_str().unwrap_or_default().to_owned();
            let version = p["versions"][0].as_str().unwrap_or_default().to_owned();
            let path = p["paths"][0].as_str().unwrap_or_default();
            let text = [
                "LICENSE",
                "LICENSE.md",
                "LICENSE.txt",
                "license",
                "LICENSE-MIT",
            ]
            .iter()
            .find_map(|f| std::fs::read_to_string(Path::new(path).join(f)).ok())
            // Some packages ship no license file: the standard text of their license
            // is in the Rust section above (same SPDX license).
            .unwrap_or_else(|| {
                format!(
                    "This package ships no license file. It is licensed under {license}; \
                     the standard text of that license is reproduced above."
                )
            });
            entries.push((name, version, license.clone(), text));
        }
    }
    entries.sort();
    let mut out = String::new();
    for (name, version, license, text) in entries {
        out.push_str(&format!(
            "\n================================================================================\n{name} {version} ({license})\n--------------------------------------------------------------------------------\n{}\n",
            text.replace("\r\n", "\n").trim_end()
        ));
    }
    Ok(out)
}

fn header(product: &str, fingerprint: &str) -> String {
    format!(
        "{product}: third-party software\n\n\
         This product contains the open-source components listed below, each under its\n\
         own license. The license texts follow, grouped by license.\n\n\
         Generated by `cargo xtask licenses`. {MARKER}{fingerprint}\n"
    )
}

/// `cargo xtask licenses`: regenerate the notice file.
pub fn generate(root: &Path) -> Result<(), String> {
    let fingerprint = fingerprint(root)?;
    let rust = cargo_about(
        root,
        "apps/desktop/src-tauri/Cargo.toml",
        "x86_64-pc-windows-msvc",
    )?;
    let js = frontend(root)?;
    let desktop = format!(
        "{}\n\n######## Rust crates ########\n{}\n\n######## Front-end packages ########\n{}",
        header("KeyWay", &fingerprint),
        rust.trim_end(),
        js.trim_end()
    );
    write(root, DESKTOP, &desktop)
}

fn write(root: &Path, file: &str, text: &str) -> Result<(), String> {
    let path = root.join(file);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    // LF only: the files are compared and shipped on Windows and Linux alike.
    std::fs::write(&path, text.replace("\r\n", "\n")).map_err(|e| e.to_string())?;
    println!("{file} ({} KiB)", text.len() / 1024);
    Ok(())
}
