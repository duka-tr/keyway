//! Search folding and matching.
//!
//! Matching is accent- and case-insensitive with Turkish-aware dotted/dotless I handling,
//! so `istanbul`, `Istanbul` and `İSTANBUL` match each other and `sifre` finds `şifre`.

use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

/// Fold text for comparison: decompose, drop combining marks, lowercase, unify `ı`/`i`.
pub fn fold(text: &str) -> String {
    text.nfkd()
        .filter(|c| !is_combining_mark(*c))
        .flat_map(char::to_lowercase)
        .map(|c| if c == 'ı' { 'i' } else { c })
        .collect()
}

/// Split a query into folded tokens.
pub fn tokens(query: &str) -> Vec<String> {
    fold(query).split_whitespace().map(str::to_owned).collect()
}

/// Score a candidate: `None` if any token is missing from `haystack`, otherwise higher is
/// better (tokens found in the name count double, a name prefix match adds a bonus).
pub fn score(tokens: &[String], folded_name: &str, folded_haystack: &str) -> Option<u32> {
    let mut score = 0;
    for t in tokens {
        if folded_name.contains(t.as_str()) {
            score += 2;
        } else if folded_haystack.contains(t.as_str()) {
            score += 1;
        } else {
            return None;
        }
    }
    if tokens
        .first()
        .is_some_and(|t| folded_name.starts_with(t.as_str()))
    {
        score += 1;
    }
    Some(score)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turkish_folding() {
        assert_eq!(fold("İSTANBUL"), "istanbul");
        assert_eq!(fold("Istanbul"), "istanbul");
        assert_eq!(fold("ıstanbul"), "istanbul");
        assert_eq!(
            fold("Şifre Çiğdem Öğrenci Ümit"),
            "sifre cigdem ogrenci umit"
        );
    }

    #[test]
    fn all_tokens_required() {
        let t = tokens("acme dev");
        assert!(score(&t, "acme dev 100", "acme dev 100").is_some());
        assert!(score(&t, "acme", "sap acme dev").is_some());
        assert!(score(&t, "acme", "acme prd").is_none());
    }

    #[test]
    fn name_matches_rank_higher() {
        let t = tokens("dev");
        let in_name = score(&t, "dev system", "x").unwrap();
        let in_path = score(&t, "system", "acme dev").unwrap();
        assert!(in_name > in_path);
    }
}
