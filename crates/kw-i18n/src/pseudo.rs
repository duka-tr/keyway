//! Pseudo-localization transform for `en-XA`.
//!
//! Accents every ASCII letter and doubles vowels (~30% longer text), so hard-coded
//! strings stand out and layouts are tested against longer translations.

use std::borrow::Cow;

const LOWER: [char; 26] = [
    'à', 'ƀ', 'ç', 'đ', 'é', 'ƒ', 'ĝ', 'ĥ', 'î', 'ĵ', 'ķ', 'ļ', 'ɱ', 'ñ', 'ö', 'þ', 'ǫ', 'ŕ', 'š',
    'ţ', 'û', 'ṽ', 'ŵ', 'ẋ', 'ý', 'ž',
];
const UPPER: [char; 26] = [
    'À', 'Ɓ', 'Ç', 'Đ', 'É', 'Ƒ', 'Ĝ', 'Ĥ', 'Î', 'Ĵ', 'Ķ', 'Ļ', 'Ṁ', 'Ñ', 'Ö', 'Þ', 'Ǫ', 'Ŕ', 'Š',
    'Ţ', 'Û', 'Ṽ', 'Ŵ', 'Ẋ', 'Ý', 'Ž',
];

/// Fluent text transform. Placeables (variables, brand terms) are not transformed.
pub(crate) fn transform(text: &str) -> Cow<'_, str> {
    let mut out = String::with_capacity(text.len() * 2);
    for c in text.chars() {
        match c {
            'a'..='z' => {
                let mapped = LOWER[(c as u8 - b'a') as usize];
                out.push(mapped);
                if "aeiou".contains(c) {
                    out.push(mapped);
                }
            }
            'A'..='Z' => {
                let mapped = UPPER[(c as u8 - b'A') as usize];
                out.push(mapped);
                if "AEIOU".contains(c) {
                    out.push(mapped);
                }
            }
            other => out.push(other),
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accents_and_expands() {
        assert_eq!(transform("Usage"), "ÛÛšààĝéé");
        assert_eq!(transform("1 - ok"), "1 - ööķ");
        assert!(
            !transform("Print help")
                .chars()
                .any(|c| c.is_ascii_alphabetic())
        );
    }
}
