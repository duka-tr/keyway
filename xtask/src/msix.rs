//! `cargo xtask msix`: the Microsoft Store package of the desktop app.
//!
//! Builds the release executable (`pnpm tauri build --no-bundle`), lays out the package
//! (executable, `packaging/msix/AppxManifest.xml` with the version, logos) in
//! `target/msix/layout` and packs `target/msix/KeyWay_<version>_x64.msix` with the
//! Windows SDK's `makeappx` (which also validates the manifest). The package is
//! unsigned: the Store signs it. For a local test, register the layout folder instead
//! (Developer Mode): `Add-AppxPackage -Register target\msix\layout\AppxManifest.xml`.
//!
//! `--no-build` packs the executable already in `target/release`.

use std::path::{Path, PathBuf};
use std::process::Command;

const LOGOS: [&str; 4] = [
    "StoreLogo.png",
    "Square44x44Logo.png",
    "Square71x71Logo.png",
    "Square150x150Logo.png",
];

/// `0.9.0` or `0.9.0-alpha.1` → `0.9.0.0` (MSIX versions are four numbers; the Store
/// requires the last one to be 0).
pub fn package_version(version: &str) -> Result<String, String> {
    let core = version.split(['-', '+']).next().unwrap_or_default();
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.parse::<u16>().is_err()) {
        return Err(format!("version {version} cannot be an MSIX version"));
    }
    Ok(format!("{core}.0"))
}

fn workspace_version(root: &Path) -> Result<String, String> {
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).map_err(|e| e.to_string())?;
    manifest
        .lines()
        .skip_while(|l| l.trim() != "[workspace.package]")
        .find_map(|l| l.trim().strip_prefix("version = "))
        .map(|v| v.trim_matches('"').to_owned())
        .ok_or_else(|| "no version in [workspace.package]".to_owned())
}

/// The newest x64 `makeappx.exe` of the installed Windows SDKs (or `KW_MAKEAPPX`).
fn makeappx() -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("KW_MAKEAPPX") {
        return Ok(PathBuf::from(path));
    }
    let bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut versions: Vec<PathBuf> = std::fs::read_dir(bin)
        .map_err(|_| "Windows SDK not found (install it, or set KW_MAKEAPPX)".to_owned())?
        .filter_map(|e| e.ok().map(|e| e.path().join("x64").join("makeappx.exe")))
        .filter(|p| p.is_file())
        .collect();
    versions.sort();
    versions
        .pop()
        .ok_or_else(|| "makeappx.exe not found in the Windows SDK (or set KW_MAKEAPPX)".to_owned())
}

pub fn build(root: &Path, args: &[String]) -> Result<(), String> {
    let version = workspace_version(root)?;
    let package = package_version(&version)?;
    if !args.iter().any(|a| a == "--no-build") {
        println!("\n==> release build (pnpm tauri build --no-bundle)");
        let pnpm = if cfg!(windows) { "pnpm.cmd" } else { "pnpm" };
        let status = Command::new(pnpm)
            .args(["tauri", "build", "--no-bundle"])
            .current_dir(root.join("apps/desktop"))
            .status()
            .map_err(|e| format!("cannot run pnpm: {e}"))?;
        if !status.success() {
            return Err(format!("tauri build failed ({status})"));
        }
    }
    let exe = root.join("target/release/keyway.exe");
    if !exe.is_file() {
        return Err(format!("{} not found", exe.display()));
    }

    println!("\n==> layout");
    let out = root.join("target/msix");
    let layout = out.join("layout");
    if layout.exists() {
        std::fs::remove_dir_all(&layout).map_err(|e| e.to_string())?;
    }
    std::fs::create_dir_all(layout.join("Assets")).map_err(|e| e.to_string())?;
    std::fs::copy(&exe, layout.join("keyway.exe")).map_err(|e| e.to_string())?;
    let icons = root.join("apps/desktop/src-tauri/icons");
    for logo in LOGOS {
        std::fs::copy(icons.join(logo), layout.join("Assets").join(logo))
            .map_err(|e| format!("{logo}: {e}"))?;
    }
    let template = std::fs::read_to_string(root.join("packaging/msix/AppxManifest.xml"))
        .map_err(|e| e.to_string())?;
    if !template.contains("{{VERSION}}") {
        return Err("packaging/msix/AppxManifest.xml has no {{VERSION}}".into());
    }
    std::fs::write(
        layout.join("AppxManifest.xml"),
        template.replace("{{VERSION}}", &package),
    )
    .map_err(|e| e.to_string())?;

    println!("\n==> makeappx pack");
    let msix = out.join(format!("KeyWay_{version}_x64.msix"));
    let status = Command::new(makeappx()?)
        .args(["pack", "/o", "/d"])
        .arg(&layout)
        .arg("/p")
        .arg(&msix)
        .status()
        .map_err(|e| format!("cannot run makeappx: {e}"))?;
    if !status.success() {
        return Err(format!("makeappx failed ({status})"));
    }
    println!("{} (package version {package})", msix.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::package_version;

    #[test]
    fn msix_versions() {
        assert_eq!(package_version("0.9.0").unwrap(), "0.9.0.0");
        assert_eq!(package_version("0.9.0-alpha.1").unwrap(), "0.9.0.0");
        assert!(package_version("0.9").is_err());
        assert!(package_version("1.70000.0").is_err());
    }
}
