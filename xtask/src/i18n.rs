//! Localization checks (docs/i18n.md, ADR 0006).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use fluent_syntax::ast::{Entry, Expression, InlineExpression, Pattern, PatternElement};

use crate::TaskResult;

use kw_i18n::{BRAND_TERMS, SHIPPED_LOCALES, SOURCE_LOCALE};
/// Crates whose user-visible output must come from Fluent.
const LITERAL_CHECKED_CRATES: &[&str] = &["crates/kw-cli/src"];
/// Escape hatch for technical, non-user-facing output on a single line.
const ALLOW_MARKER: &str = "i18n-ok";

/// message id -> variables referenced
type Catalog = BTreeMap<String, BTreeSet<String>>;

pub fn check(root: &Path) -> TaskResult {
    let mut problems = Vec::new();
    let locales_dir = root.join("i18n/locales");
    let brand_literal = default_brand_name(root)?;

    // Locale directories must match the shipped list exactly.
    let dirs: BTreeSet<String> = std::fs::read_dir(&locales_dir)
        .map_err(|e| format!("cannot read i18n/locales: {e}"))?
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let shipped: BTreeSet<String> = SHIPPED_LOCALES.iter().map(|s| (*s).to_owned()).collect();
    if dirs != shipped {
        problems.push(format!(
            "locale directories {dirs:?} do not match SHIPPED_LOCALES {shipped:?} (update crates/kw-i18n and xtask together)"
        ));
    }

    let files = ftl_files(&locales_dir.join(SOURCE_LOCALE))?;
    let mut source_ids = BTreeSet::new();
    for file in &files {
        let source = load_catalog(
            &locales_dir,
            SOURCE_LOCALE,
            file,
            &brand_literal,
            &mut problems,
        );
        if let Some(source) = &source {
            source_ids.extend(source.keys().cloned());
        }
        for locale in SHIPPED_LOCALES.iter().filter(|l| **l != SOURCE_LOCALE) {
            let Some(source) = &source else { continue };
            let Some(target) =
                load_catalog(&locales_dir, locale, file, &brand_literal, &mut problems)
            else {
                continue;
            };
            compare(source, &target, locale, file, &mut problems);
        }
    }

    for dir in LITERAL_CHECKED_CRATES {
        check_literals(&root.join(dir), root, &mut problems)?;
    }
    for dir in crate::registry::ui_packages(root) {
        check_ui(
            &root.join("apps").join(dir).join("src"),
            root,
            &source_ids,
            &mut problems,
        )?;
    }

    if problems.is_empty() {
        println!(
            "i18n: {} locale(s), {} file(s), catalogs consistent, no hard-coded strings",
            SHIPPED_LOCALES.len(),
            files.len()
        );
        Ok(())
    } else {
        Err(format!("i18n problems:\n  - {}", problems.join("\n  - ")))
    }
}

fn default_brand_name(root: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(root.join("branding/default/branding.json"))
        .map_err(|e| format!("cannot read default branding pack: {e}"))?;
    let json: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    json["productName"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "default branding pack has no productName".to_owned())
}

fn ftl_files(dir: &Path) -> Result<Vec<String>, String> {
    let mut files: Vec<String> = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".ftl"))
        .collect();
    files.sort();
    Ok(files)
}

fn load_catalog(
    locales_dir: &Path,
    locale: &str,
    file: &str,
    brand_literal: &str,
    problems: &mut Vec<String>,
) -> Option<Catalog> {
    let path = locales_dir.join(locale).join(file);
    let label = format!("{locale}/{file}");
    let Ok(text) = std::fs::read_to_string(&path) else {
        problems.push(format!("{label}: missing (every locale needs every file)"));
        return None;
    };

    let brand_lower = brand_literal.to_lowercase();
    for (n, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if !trimmed.starts_with('#') && trimmed.to_lowercase().contains(&brand_lower) {
            problems.push(format!(
                "{label}:{}: contains the brand literal `{brand_literal}`; use {{ -product-name }}",
                n + 1
            ));
        }
    }

    let resource = match fluent_syntax::parser::parse(text.as_str()) {
        Ok(r) => r,
        Err((_, errors)) => {
            problems.push(format!(
                "{label}: {} syntax error(s): {errors:?}",
                errors.len()
            ));
            return None;
        }
    };

    let mut catalog = Catalog::new();
    for entry in &resource.body {
        match entry {
            Entry::Message(m) => {
                let id = m.id.name.to_owned();
                match &m.value {
                    Some(pattern) if !is_blank(pattern) => {
                        let mut vars = BTreeSet::new();
                        collect_vars(pattern, &mut vars);
                        if catalog.insert(id.clone(), vars).is_some() {
                            problems.push(format!("{label}: duplicate message `{id}`"));
                        }
                    }
                    _ => problems.push(format!("{label}: message `{id}` is empty")),
                }
            }
            Entry::Term(t) if BRAND_TERMS.contains(&t.id.name) => problems.push(format!(
                "{label}: defines reserved brand term `-{}` (it is injected from the branding pack)",
                t.id.name
            )),
            Entry::Junk { content } => {
                problems.push(format!("{label}: unparsable content: {}", content.trim()));
            }
            _ => {}
        }
    }
    Some(catalog)
}

fn is_blank(pattern: &Pattern<&str>) -> bool {
    pattern.elements.iter().all(|e| match e {
        PatternElement::TextElement { value } => value.trim().is_empty(),
        PatternElement::Placeable { .. } => false,
    })
}

fn collect_vars(pattern: &Pattern<&str>, vars: &mut BTreeSet<String>) {
    for element in &pattern.elements {
        if let PatternElement::Placeable { expression } = element {
            collect_expression(expression, vars);
        }
    }
}

fn collect_expression(expression: &Expression<&str>, vars: &mut BTreeSet<String>) {
    match expression {
        Expression::Inline(inline) => collect_inline(inline, vars),
        Expression::Select { selector, variants } => {
            collect_inline(selector, vars);
            for v in variants {
                collect_vars(&v.value, vars);
            }
        }
    }
}

fn collect_inline(inline: &InlineExpression<&str>, vars: &mut BTreeSet<String>) {
    match inline {
        InlineExpression::VariableReference { id } => {
            vars.insert(id.name.to_owned());
        }
        InlineExpression::Placeable { expression } => collect_expression(expression, vars),
        InlineExpression::FunctionReference { arguments, .. } => {
            for a in &arguments.positional {
                collect_inline(a, vars);
            }
            for a in &arguments.named {
                collect_inline(&a.value, vars);
            }
        }
        _ => {}
    }
}

fn compare(
    source: &Catalog,
    target: &Catalog,
    locale: &str,
    file: &str,
    problems: &mut Vec<String>,
) {
    for (id, vars) in source {
        match target.get(id) {
            None => problems.push(format!("{locale}/{file}: missing message `{id}`")),
            Some(target_vars) if target_vars != vars => problems.push(format!(
                "{locale}/{file}: message `{id}` uses variables {target_vars:?}, source uses {vars:?}"
            )),
            Some(_) => {}
        }
    }
    for id in target.keys().filter(|id| !source.contains_key(*id)) {
        problems.push(format!(
            "{locale}/{file}: message `{id}` does not exist in `{SOURCE_LOCALE}`"
        ));
    }
}

// ------------------------------------------------------------ hard-coded string literals

const PRINT_MACROS: &[&str] = &[
    "println!(",
    "print!(",
    "eprintln!(",
    "eprint!(",
    "writeln!(",
    "write!(",
];
const BUILDER_METHODS: &[&str] = &[
    ".help(\"",
    ".long_help(\"",
    ".about(\"",
    ".long_about(\"",
    ".value_name(\"",
    ".override_usage(\"",
];

fn check_literals(dir: &Path, root: &Path, problems: &mut Vec<String>) -> TaskResult {
    for file in rust_files(dir)? {
        let text =
            std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        let rel = file
            .strip_prefix(root)
            .unwrap_or(&file)
            .display()
            .to_string();
        let test_start = text.find("#[cfg(test)]").unwrap_or(text.len());
        for (n, line) in text[..test_start].lines().enumerate() {
            if line.contains(ALLOW_MARKER) || line.trim_start().starts_with("//") {
                continue;
            }
            for pattern in PRINT_MACROS.iter().chain(BUILDER_METHODS) {
                let mut search = 0;
                while let Some(pos) = line[search..].find(pattern) {
                    let start = search + pos + pattern.len();
                    if let Some(literal) = first_string_literal(&line[start.saturating_sub(1)..])
                        && has_words(&literal)
                    {
                        problems.push(format!(
                                "{rel}:{}: user-visible literal {literal:?}; use a Fluent message (or mark `// {ALLOW_MARKER}` if technical)",
                                n + 1
                            ));
                    }
                    search = start;
                }
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------ front-end (TS/TSX)

const UI_ATTRIBUTES: &[&str] = &[
    "placeholder=\"",
    "title=\"",
    "aria-label=\"",
    "alt=\"",
    "label=\"",
];

/// Front-end checks: no literal JSX text or user-visible attributes, and every literal
/// `t("id")` refers to a message that exists in the source locale.
fn check_ui(
    dir: &Path,
    root: &Path,
    ids: &BTreeSet<String>,
    problems: &mut Vec<String>,
) -> TaskResult {
    for file in source_files(dir, &["ts", "tsx"])? {
        let name = file.to_string_lossy();
        if name.ends_with(".test.ts") || name.ends_with(".test.tsx") {
            continue;
        }
        let text =
            std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        let rel = file
            .strip_prefix(root)
            .unwrap_or(&file)
            .display()
            .to_string();
        let tsx = name.ends_with(".tsx");
        for (n, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            if line.contains(ALLOW_MARKER) || trimmed.starts_with("//") || trimmed.starts_with('*')
            {
                continue;
            }
            for id in t_calls(line) {
                if !ids.contains(&id) {
                    problems.push(format!(
                        "{rel}:{}: t(\"{id}\") is not defined in `{SOURCE_LOCALE}`",
                        n + 1
                    ));
                }
            }
            if !tsx {
                continue;
            }
            for literal in jsx_text(line) {
                problems.push(format!(
                    "{rel}:{}: hard-coded JSX text {literal:?}; use t()",
                    n + 1
                ));
            }
            for attr in UI_ATTRIBUTES {
                let mut rest = line;
                while let Some(pos) = rest.find(attr) {
                    let after = &rest[pos + attr.len()..];
                    let value = after.split('"').next().unwrap_or_default();
                    if value.chars().any(char::is_alphabetic) {
                        problems.push(format!(
                            "{rel}:{}: hard-coded attribute {attr}{value}\"; use t()",
                            n + 1
                        ));
                    }
                    rest = after;
                }
            }
        }
    }
    Ok(())
}

/// Literal message ids passed to `t("...")` / `t('...')` on a line.
fn t_calls(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while let Some(pos) = line[i..].find("t(") {
        let at = i + pos;
        let standalone = at == 0
            || !(bytes[at - 1].is_ascii_alphanumeric()
                || bytes[at - 1] == b'_'
                || bytes[at - 1] == b'.');
        let rest = &line[at + 2..];
        if standalone && (rest.starts_with('"') || rest.starts_with('\'')) {
            let quote = &rest[..1];
            if let Some(id) = rest[1..].split(quote).next()
                && id.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                && id
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            {
                out.push(id.to_owned());
            }
        }
        i = at + 2;
    }
    out
}

/// Text between `>` and `<` on one line that still has letters after removing `{...}`.
fn jsx_text(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(open) = rest.find('>') {
        let after = &rest[open + 1..];
        // `=>` (arrow functions) and `>=` are operators, not the end of a tag.
        if rest[..open].ends_with('=') || after.starts_with('=') {
            rest = after;
            continue;
        }
        let Some(close) = after.find('<') else { break };
        let segment = &after[..close];
        let mut depth = 0u32;
        let visible: String = segment
            .chars()
            .filter(|c| match c {
                '{' => {
                    depth += 1;
                    false
                }
                '}' => {
                    depth = depth.saturating_sub(1);
                    false
                }
                _ => depth == 0,
            })
            .collect();
        if !segment.contains("=>") && visible.chars().any(char::is_alphabetic) {
            out.push(visible.trim().to_owned());
        }
        rest = &after[close..];
    }
    out
}

fn source_files(dir: &Path, extensions: &[&str]) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))? {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path.is_dir() {
                stack.push(path);
            } else if path
                .extension()
                .is_some_and(|e| extensions.iter().any(|x| e == *x))
            {
                out.push(path);
            }
        }
    }
    Ok(out)
}

fn rust_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))? {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    Ok(out)
}

/// The first `"..."` literal on the rest of a line (escape-aware, single line).
fn first_string_literal(rest: &str) -> Option<String> {
    let open = rest.find('"')?;
    let mut out = String::new();
    let mut chars = rest[open + 1..].chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '"' => return Some(out),
            c => out.push(c),
        }
    }
    None
}

/// Whether a format string contains letters outside `{...}` placeholders.
fn has_words(format: &str) -> bool {
    let mut depth = 0u32;
    let mut chars = format.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
            }
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            c if depth == 0 && c.is_alphabetic() => return true,
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_words_outside_placeholders() {
        assert!(!has_words("{}"));
        assert!(!has_words("{line}\n"));
        assert!(!has_words("{:>8} - {x:?}"));
        assert!(has_words("Error: {e}"));
        assert!(has_words("{{literal braces}} hello"));
    }

    #[test]
    fn finds_ui_problems() {
        assert_eq!(
            t_calls(r#"{t("panel-lock")} set("x") t('a-b') x.t("no")"#),
            vec!["panel-lock", "a-b"]
        );
        assert_eq!(jsx_text("<span>Hello</span>"), vec!["Hello"]);
        assert!(jsx_text("<span>{t(\"x\")}</span>").is_empty());
        assert!(jsx_text("<b>{sid}{client ? `/${client}` : \"\"}</b>").is_empty());
        assert!(jsx_text("<button onClick={() => void remove()}>{t(\"x\")}</button>").is_empty());
    }

    #[test]
    fn extracts_literals() {
        assert_eq!(
            first_string_literal(r#"(out, "a\"b {x}", y)"#).as_deref(),
            Some("ab {x}")
        );
        assert_eq!(first_string_literal("(out, x)"), None);
    }
}
