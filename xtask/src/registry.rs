//! Smoke registry check (`smoke/registry.toml`, docs/testing.md).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;

use crate::{TaskResult, cargo_output};

const SMOKE_PREFIX: &str = "smoke_";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    feature: Vec<Feature>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Feature {
    id: String,
    #[serde(rename = "crate")]
    krate: String,
    phase: u8,
    description: String,
    tests: Vec<String>,
}

pub fn check(root: &Path) -> TaskResult {
    let text = std::fs::read_to_string(root.join("smoke/registry.toml"))
        .map_err(|e| format!("cannot read smoke/registry.toml: {e}"))?;
    let registry: Registry =
        toml::from_str(&text).map_err(|e| format!("smoke/registry.toml: {e}"))?;

    let crates = product_crates(root)?;
    let mut problems = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut registered: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();

    for f in &registry.feature {
        if !seen_ids.insert(f.id.as_str()) {
            problems.push(format!("duplicate feature id `{}`", f.id));
        }
        if !is_feature_id(&f.id) {
            problems.push(format!(
                "feature id `{}` must be lowercase dotted (e.g. crypto.envelope)",
                f.id
            ));
        }
        if f.description.trim().is_empty() {
            problems.push(format!("feature `{}` has no description", f.id));
        }
        if f.phase > 9 {
            problems.push(format!(
                "feature `{}` has an invalid phase {}",
                f.id, f.phase
            ));
        }
        if !crates.contains(&f.krate) {
            problems.push(format!(
                "feature `{}` names unknown crate `{}`",
                f.id, f.krate
            ));
        }
        if f.tests.is_empty() {
            problems.push(format!("feature `{}` has no smoke tests", f.id));
        }
        for t in &f.tests {
            if !t.starts_with(SMOKE_PREFIX) {
                problems.push(format!("test `{t}` of `{}` must be named smoke_*", f.id));
            }
            if !registered
                .entry(f.krate.as_str())
                .or_default()
                .insert(t.as_str())
            {
                problems.push(format!("test `{t}` registered twice in `{}`", f.krate));
            }
        }
    }

    let rust_tests = smoke_tests_by_package(root)?;
    for krate in &crates {
        let actual = match krate.strip_prefix(UI_PREFIX) {
            Some(dir) => ui_smoke_tests(root, dir)?,
            None => rust_tests.get(krate.as_str()).cloned().unwrap_or_default(),
        };
        let expected = registered.get(krate.as_str()).cloned().unwrap_or_default();
        if expected.is_empty() {
            problems.push(format!(
                "crate `{krate}` owns no feature in the smoke registry"
            ));
        }
        for t in &expected {
            if !actual.contains(*t) {
                problems.push(format!("registered test `{t}` does not exist in `{krate}`"));
            }
        }
        for t in &actual {
            if !expected.contains(t.as_str()) {
                problems.push(format!("smoke test `{t}` in `{krate}` is not registered"));
            }
        }
    }

    if problems.is_empty() {
        let tests: usize = registered.values().map(BTreeSet::len).sum();
        println!(
            "smoke registry: {} features, {tests} tests, {} crates — consistent",
            registry.feature.len(),
            crates.len()
        );
        Ok(())
    } else {
        Err(format!(
            "smoke registry problems:\n  - {}",
            problems.join("\n  - ")
        ))
    }
}

fn is_feature_id(id: &str) -> bool {
    id.contains('.')
        && id.split('.').all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

/// Prefix for front-end packages in the registry (`ui:<dir>` = `apps/<dir>`).
pub const UI_PREFIX: &str = "ui:";

/// Every product package: all workspace crates except tooling, plus front-end packages
/// (`apps/<dir>/package.json`) as `ui:<dir>`.
fn product_crates(root: &Path) -> Result<BTreeSet<String>, String> {
    let json = cargo_output(root, &["metadata", "--no-deps", "--format-version", "1"])?;
    let meta: serde_json::Value = serde_json::from_str(&json).map_err(|e| e.to_string())?;
    let mut out: BTreeSet<String> = meta["packages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|pkg| pkg["name"].as_str())
        .filter(|name| *name != "xtask")
        .map(str::to_owned)
        .collect();
    for dir in ui_packages(root) {
        out.insert(format!("{UI_PREFIX}{dir}"));
    }
    if out.is_empty() {
        return Err("no product packages found".into());
    }
    Ok(out)
}

/// Directories under `apps/` that contain a `package.json`.
pub fn ui_packages(root: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(root.join("apps")) else {
        return Vec::new();
    };
    let mut dirs: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|e| e.path().join("package.json").is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    dirs.sort();
    dirs
}

/// `smoke_*` test names declared with `it("smoke_...")` in a front-end package.
fn ui_smoke_tests(root: &Path, dir: &str) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    let mut stack = vec![root.join("apps").join(dir).join("src")];
    while let Some(d) = stack.pop() {
        let entries = std::fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.to_string_lossy().ends_with(".test.ts")
                || path.to_string_lossy().ends_with(".test.tsx")
            {
                let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
                for chunk in text.split("it(\"").skip(1) {
                    if let Some(name) = chunk.split('"').next()
                        && name.starts_with(SMOKE_PREFIX)
                    {
                        out.insert(name.to_owned());
                    }
                }
            }
        }
    }
    Ok(out)
}

/// `smoke_*` test names (last path segment) per workspace package.
///
/// Builds all test binaries once with workspace-wide feature unification (the same
/// build `cargo test --workspace` uses, so nothing is recompiled), then asks each binary
/// for its test list. Listing per package with `cargo test -p` would rebuild
/// dependencies with different features for every package.
fn smoke_tests_by_package(root: &Path) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let meta: serde_json::Value = serde_json::from_str(&cargo_output(
        root,
        &["metadata", "--no-deps", "--format-version", "1"],
    )?)
    .map_err(|e| e.to_string())?;
    let package_of: BTreeMap<String, String> = meta["packages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| {
            Some((
                normalize(p["manifest_path"].as_str()?),
                p["name"].as_str()?.to_owned(),
            ))
        })
        .collect();

    let build = cargo_output(
        root,
        &["test", "--workspace", "--no-run", "--message-format=json"],
    )?;
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for line in build.lines() {
        let Ok(msg) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let (Some(exe), Some(manifest)) =
            (msg["executable"].as_str(), msg["manifest_path"].as_str())
        else {
            continue;
        };
        if msg["reason"] != "compiler-artifact" || msg["profile"]["test"] != true {
            continue;
        }
        let Some(package) = package_of.get(&normalize(manifest)) else {
            continue;
        };
        let listing = std::process::Command::new(exe)
            .args(["--list", "--format", "terse"])
            .current_dir(root)
            .output()
            .map_err(|e| format!("cannot list tests of {exe}: {e}"))?;
        let names = String::from_utf8_lossy(&listing.stdout)
            .lines()
            .filter_map(|l| l.strip_suffix(": test"))
            .filter_map(|n| n.rsplit("::").next())
            .filter(|n| n.starts_with(SMOKE_PREFIX))
            .map(str::to_owned)
            .collect::<Vec<_>>();
        out.entry(package.clone()).or_default().extend(names);
    }
    Ok(out)
}

fn normalize(path: &str) -> String {
    path.replace('\\', "/").to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feature_ids() {
        assert!(is_feature_id("crypto.envelope"));
        assert!(is_feature_id("cli.white-label"));
        assert!(!is_feature_id("Crypto.Envelope"));
        assert!(!is_feature_id("crypto"));
        assert!(!is_feature_id("crypto..x"));
    }
}
