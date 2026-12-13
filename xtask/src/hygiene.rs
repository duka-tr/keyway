//! Public-repository hygiene (`cargo xtask hygiene`, part of the gate).
//!
//! The repository is public. This check keeps out what must never be published:
//!
//! * e-mail addresses other than the project's own and reserved example domains;
//! * local paths from a developer machine (`C:\Users\…`, a projects folder);
//! * a short list of words and host names that belong to private infrastructure or to
//!   people's private details. They are stored as SHA-256 prefixes so that the list itself
//!   does not publish them.
//!
//! Frozen test data (`tests/golden`), lock files and generated license notices are not
//! scanned: they are not written by hand.

use std::path::Path;
use std::process::Command;

use sha2::{Digest, Sha256};

/// Domains an e-mail address in the repository may use.
const ALLOWED_MAIL_DOMAINS: &[&str] = &[
    "duka.tr",
    "users.noreply.github.com",
    // Reserved for examples (RFC 2606, RFC 6761) and obvious placeholders in tests.
    "example",
    "example.com",
    "example.org",
    "example.net",
    "local",
    "tld",
    "x.tr",
    // Not an address: `128x128@2x.png`.
    "png",
];

/// Lower-case markers of paths on a developer machine.
const PATH_MARKERS: &[&str] = &[":\\users\\", ":/users/", "/c/users/", ".projects"];

/// First 8 bytes (hex) of SHA-256 of words that must not appear, lower case.
const DENIED_WORD_HASHES: &[&str] = &[
    "41ae4e8f4921dd78",
    "bd30daf8bf63445b",
    "da28acbeecafec7c",
    "1bcbc6db2956940b",
    "0d322879924b89ff",
    "738e22f0acab814c",
    "fc8932c70118a71e",
    "d20d4b5e7f2ab15d",
    "1b4859dd82e401fc",
];

/// Paths that are not scanned (prefixes or exact names).
const SKIPPED: &[&str] = &[
    "tests/golden/",
    // Repeats the payload of the frozen protocol vectors (tests/golden/kw-protocol).
    "crates/kw-protocol/tests/golden.rs",
    // This file: its markers and tests contain what it looks for.
    "xtask/src/hygiene.rs",
    "Cargo.lock",
    "apps/desktop/pnpm-lock.yaml",
    "apps/desktop/src/assets/third-party-licenses.txt",
    "LICENSE",
];

pub fn check(root: &Path) -> Result<(), String> {
    let out = Command::new("git")
        .args([
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ])
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if !out.status.success() {
        return Err("`git ls-files` failed".into());
    }
    let list = String::from_utf8_lossy(&out.stdout);
    let mut findings = Vec::new();
    let mut scanned = 0usize;
    for path in list.split('\0').filter(|p| !p.is_empty()) {
        if SKIPPED.iter().any(|s| path.starts_with(s)) {
            continue;
        }
        let Ok(bytes) = std::fs::read(root.join(path)) else {
            continue; // deleted in the working tree
        };
        let Ok(text) = String::from_utf8(bytes) else {
            continue; // binary
        };
        scanned += 1;
        for (n, line) in text.lines().enumerate() {
            for problem in line_problems(line) {
                findings.push(format!("{path}:{}: {problem}", n + 1));
            }
        }
    }
    if findings.is_empty() {
        println!("hygiene: {scanned} file(s), no private addresses, paths or words");
        Ok(())
    } else {
        Err(format!(
            "hygiene: {} finding(s) in files that are published:\n  {}",
            findings.len(),
            findings.join("\n  ")
        ))
    }
}

fn line_problems(line: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let lower = line.to_lowercase();
    for marker in PATH_MARKERS {
        if lower.contains(marker) {
            problems.push(format!("local path (`{marker}`)"));
        }
    }
    for domain in mail_domains(&lower) {
        if !mail_domain_allowed(&domain) {
            problems.push(format!("e-mail address at `{domain}`"));
        }
    }
    if words(&lower).iter().any(|w| denied(w)) {
        problems.push("a denied word (see xtask/src/hygiene.rs)".into());
    }
    problems
}

/// Domains of e-mail-like `local@domain.tld` strings in a lower-case line.
fn mail_domains(line: &str) -> Vec<String> {
    let chars: Vec<char> = line.chars().collect();
    let mut found = Vec::new();
    for (i, c) in chars.iter().enumerate() {
        if *c != '@' {
            continue;
        }
        let local = chars[..i]
            .iter()
            .rev()
            .take_while(|c| c.is_ascii_alphanumeric() || "._%+-".contains(**c))
            .count();
        let domain: String = chars[i + 1..]
            .iter()
            .take_while(|c| c.is_ascii_alphanumeric() || ".-".contains(**c))
            .collect();
        let domain = domain.trim_end_matches(['.', '-']).to_owned();
        let tld = domain.rsplit('.').next().unwrap_or("");
        let is_address = local > 0
            && domain.contains('.')
            && tld.len() >= 2
            && tld.chars().all(|c| c.is_ascii_alphabetic());
        if is_address {
            found.push(domain);
        }
    }
    found
}

fn mail_domain_allowed(domain: &str) -> bool {
    ALLOWED_MAIL_DOMAINS
        .iter()
        .any(|a| domain == *a || domain.ends_with(&format!(".{a}")))
}

/// Words of a lower-case line: runs of letters, digits, `.`, `-` and `_`, and each part of
/// a run split at those separators (so host names and their labels are both checked).
fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    for run in line.split(|c: char| !(c.is_alphanumeric() || "._-".contains(c))) {
        let run = run.trim_matches(['.', '-', '_']);
        if run.is_empty() {
            continue;
        }
        out.push(run.to_owned());
        out.extend(
            run.split(['.', '-', '_'])
                .filter(|p| !p.is_empty() && *p != run)
                .map(str::to_owned),
        );
    }
    out
}

fn denied(word: &str) -> bool {
    let digest = Sha256::digest(word.as_bytes());
    let prefix: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    DENIED_WORD_HASHES.contains(&prefix.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_and_project_addresses_pass() {
        for line in [
            "Contact: support@duka.tr",
            "user = \"d.kara@company.example\"",
            "Co-Authored-By: someone <1+x@users.noreply.github.com>",
            "\"packageManager\": \"pnpm@10.34.9\"",
            "icons/128x128@2x.png",
            "import { invoke } from \"@tauri-apps/api/core\";",
        ] {
            assert!(line_problems(&line.to_lowercase()).is_empty(), "{line}");
        }
    }

    #[test]
    fn real_addresses_and_local_paths_fail() {
        assert_eq!(mail_domains("mail me: a.b@gmail.com."), ["gmail.com"]);
        assert!(!line_problems("write to someone@company.com").is_empty());
        assert!(!line_problems(r"see c:\users\someone\notes.txt").is_empty());
        assert!(!line_problems("d:/.projects/app").is_empty());
    }

    #[test]
    fn host_names_are_checked_whole_and_by_label() {
        let w = words("see https://a-b.c_d.example/x");
        for expected in ["a-b.c_d.example", "a", "b", "c", "d", "example"] {
            assert!(w.contains(&expected.to_owned()), "{expected} in {w:?}");
        }
        assert!(!denied("keyway"));
    }
}
