//! Window matching (ADR 0016): which entries belong to the window the panel was opened
//! from. Pure functions over [`WindowRule`]s; reading the window is the platform layer's
//! job.

use serde::Serialize;

use crate::model::WindowRule;
use crate::search::fold;

/// Executable of SAP GUI for Windows (logon pad and sessions).
pub const SAP_PROCESS: &str = "saplogon.exe";

/// An SAP GUI window recognized from its title, e.g. `TST(1)/000`: system id `TST`,
/// session 1, client `000`. The client changes with every logon, so only the system id
/// is used for rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SapWindow {
    /// System id (three letters or digits, starting with a letter).
    pub sid: String,
    /// Client shown in the title, if any.
    pub client: Option<String>,
}

/// Recognize an SAP GUI window: process `saplogon.exe` and a title starting with
/// `SID(n)/client` (or `SID(n)` / `SID/client`).
pub fn sap_window(process: &str, title: &str) -> Option<SapWindow> {
    if process_key(process) != process_key(SAP_PROCESS) {
        return None;
    }
    let title = title.trim_start();
    let sid = title.get(..3)?;
    let mut chars = sid.chars();
    if !chars.next()?.is_ascii_uppercase()
        || !chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return None;
    }
    let mut rest = title[3..].trim_start();
    let mut recognized = false;
    if let Some(inner) = rest.strip_prefix('(') {
        let close = inner.find(')')?;
        if close == 0 || !inner[..close].chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        rest = inner[close + 1..].trim_start();
        recognized = true;
    }
    let mut client = None;
    if let Some(after) = rest.strip_prefix('/') {
        let digits: String = after
            .trim_start()
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        if digits.is_empty() {
            return None;
        }
        client = Some(digits);
        recognized = true;
    }
    recognized.then(|| SapWindow {
        sid: sid.to_owned(),
        client,
    })
}

/// The rule "Link to this window" proposes: for SAP GUI the system id (`TST*`, any
/// session and client), otherwise the program and the full title.
pub fn suggested_rule(process: &str, title: &str) -> WindowRule {
    let non_empty = |v: &str| Some(v.trim().to_owned()).filter(|v| !v.is_empty());
    match sap_window(process, title) {
        Some(sap) => WindowRule {
            process: Some(SAP_PROCESS.to_owned()),
            title: Some(format!("{}*", sap.sid)),
        },
        None => WindowRule {
            process: non_empty(process),
            title: non_empty(title),
        },
    }
}

/// Process name as compared: file name only, lowercase, without `.exe`.
pub fn process_key(name: &str) -> String {
    let file = name.rsplit(['\\', '/']).next().unwrap_or(name).trim();
    let lower = file.to_lowercase();
    match lower.strip_suffix(".exe") {
        Some(stem) => stem.to_owned(),
        None => lower,
    }
}

/// A rule part that is missing or only whitespace counts as unset.
fn part(value: Option<&String>) -> Option<&str> {
    value.map(|v| v.trim()).filter(|v| !v.is_empty())
}

/// Whether a rule sets at least one part.
pub fn is_usable(rule: &WindowRule) -> bool {
    part(rule.process.as_ref()).is_some() || part(rule.title.as_ref()).is_some()
}

/// Match a folded title against a folded pattern. Without `*` the pattern must occur
/// anywhere; with `*` the pattern must cover the whole title, `*` standing for any text.
fn title_matches(pattern: &str, title: &str) -> bool {
    if !pattern.contains('*') {
        return title.contains(pattern);
    }
    let segments: Vec<&str> = pattern.split('*').collect();
    let last = segments.len() - 1;
    let mut rest = title;
    for (i, segment) in segments.iter().enumerate() {
        if segment.is_empty() {
            continue;
        }
        if i == 0 {
            match rest.strip_prefix(segment) {
                Some(r) => rest = r,
                None => return false,
            }
        } else if i == last {
            return rest.ends_with(segment);
        } else {
            match rest.find(segment) {
                Some(at) => rest = &rest[at + segment.len()..],
                None => return false,
            }
        }
    }
    true
}

/// Score of one rule for a window: `None` if it does not match, otherwise higher means
/// more specific (a title beats a process name; longer titles beat shorter ones).
pub fn rule_score(rule: &WindowRule, process: &str, title: &str) -> Option<u32> {
    let mut score = 0u32;
    let mut used = false;
    if let Some(expected) = part(rule.process.as_ref()) {
        if process_key(expected) != process_key(process) {
            return None;
        }
        score += 1;
        used = true;
    }
    if let Some(pattern) = part(rule.title.as_ref()) {
        let pattern = fold(pattern);
        if !title_matches(&pattern, &fold(title.trim())) {
            return None;
        }
        let literal = pattern.chars().filter(|c| *c != '*').count();
        score += 2 + u32::try_from(literal).unwrap_or(u32::MAX - 2).min(1000);
        used = true;
    }
    used.then_some(score)
}

/// Best score over an entry's rules, `None` if none matches.
pub fn best_score(rules: &[WindowRule], process: &str, title: &str) -> Option<u32> {
    rules
        .iter()
        .filter_map(|r| rule_score(r, process, title))
        .max()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(process: Option<&str>, title: Option<&str>) -> WindowRule {
        WindowRule {
            process: process.map(str::to_owned),
            title: title.map(str::to_owned),
        }
    }

    #[test]
    fn process_names_ignore_case_path_and_extension() {
        assert_eq!(
            process_key(r"C:\Program Files\SAP\saplogon.EXE"),
            "saplogon"
        );
        assert_eq!(process_key("SAPLOGON"), "saplogon");
        let r = rule(Some("saplogon"), None);
        assert_eq!(rule_score(&r, "saplogon.exe", "SAP"), Some(1));
        assert_eq!(rule_score(&r, "chrome.exe", "SAP"), None);
    }

    #[test]
    fn title_without_star_is_contains_and_turkish_aware() {
        let r = rule(None, Some("müşteri portalı"));
        assert!(rule_score(&r, "chrome.exe", "Giriş - MUSTERI PORTALI - Chrome").is_some());
        assert!(rule_score(&r, "chrome.exe", "Başka sayfa").is_none());
    }

    #[test]
    fn star_patterns_are_anchored() {
        let r = rule(None, Some("SAP*ABD*"));
        assert!(rule_score(&r, "x", "SAP Logon ABD 100").is_some());
        assert!(rule_score(&r, "x", "Not SAP ABD").is_none());
        let suffix = rule(None, Some("*- Google Chrome"));
        assert!(rule_score(&suffix, "x", "Portal - Google Chrome").is_some());
        assert!(rule_score(&suffix, "x", "Google Chrome - Portal").is_none());
        let any = rule(None, Some("*"));
        assert_eq!(rule_score(&any, "x", "whatever"), Some(2));
    }

    #[test]
    fn all_set_parts_must_match_and_specific_rules_score_higher() {
        let both = rule(Some("saplogon.exe"), Some("SAP"));
        assert!(rule_score(&both, "saplogon.exe", "SAP").is_some());
        assert!(rule_score(&both, "chrome.exe", "SAP").is_none());
        let short = rule(None, Some("SAP"));
        let long = rule(None, Some("SAP Easy Access"));
        let title = "SAP Easy Access";
        assert!(rule_score(&long, "x", title) > rule_score(&short, "x", title));
        assert!(rule_score(&both, "saplogon.exe", title) > rule_score(&short, "x", title));
    }

    #[test]
    fn sap_titles_are_recognized() {
        let sap = |t: &str| sap_window("saplogon.exe", t);
        assert_eq!(
            sap("TST(1)/000"),
            Some(SapWindow {
                sid: "TST".into(),
                client: Some("000".into())
            })
        );
        assert_eq!(sap(" FSL (2) / 100  SAP Easy Access").unwrap().sid, "FSL");
        assert_eq!(sap("Q01(1)").unwrap().client, None);
        for not_sap in [
            "SAP Logon 770",
            "SAP",
            "tst(1)/000",
            "1SD(1)/000",
            "TST()/000",
            "TST(1)/x",
        ] {
            assert_eq!(sap(not_sap), None, "{not_sap}");
        }
        assert_eq!(sap_window("chrome.exe", "TST(1)/000"), None);
    }

    #[test]
    fn suggested_rules() {
        let sap = suggested_rule(r"C:\SAP\SAPLOGON.EXE", "TST(1)/000");
        assert_eq!(sap, rule(Some("saplogon.exe"), Some("TST*")));
        // The SAP rule matches every session and client of the system, nothing else.
        assert!(rule_score(&sap, "saplogon.exe", "TST(3)/100").is_some());
        assert!(rule_score(&sap, "saplogon.exe", "FSL(1)/000").is_none());
        assert_eq!(
            suggested_rule("chrome.exe", " Portal - Chrome "),
            rule(Some("chrome.exe"), Some("Portal - Chrome"))
        );
        assert_eq!(suggested_rule("", "Untitled"), rule(None, Some("Untitled")));
    }

    #[test]
    fn empty_rules_never_match() {
        let blank = rule(Some("  "), Some(""));
        assert!(!is_usable(&blank));
        assert_eq!(rule_score(&blank, "saplogon.exe", "SAP"), None);
        assert_eq!(best_score(&[], "saplogon.exe", "SAP"), None);
    }
}
