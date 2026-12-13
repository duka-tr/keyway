//! Rules for passwords the user chooses: a minimum length, and nothing that stands at
//! the top of every guessing list. Length alone does not help once the minimum is eight
//! characters: `12345678` and `sifre123` have eight too.

use crate::AppError;

/// Minimum master password length (characters).
pub const MIN_PASSWORD_CHARS: usize = 8;
/// Minimum share password length. Longer than the master password's: a package is sent
/// around by mail, so anyone who gets it can guess for as long as they like.
pub const MIN_SHARE_PASSWORD_CHARS: usize = 10;

/// Words people build passwords from, in the folded form of [`fold`]. A password that is
/// only one of these plus digits or punctuation is refused.
const COMMON: &[&str] = &[
    "password",
    "passwort",
    "passw0rd",
    "parola",
    "sifre",
    "sifrem",
    "parolam",
    "anaparola",
    "anasifre",
    "master",
    "masterpassword",
    "admin",
    "administrator",
    "yonetici",
    "user",
    "kullanici",
    "guest",
    "root",
    "test",
    "deneme",
    "welcome",
    "hosgeldin",
    "merhaba",
    "hello",
    "letmein",
    "login",
    "giris",
    "secret",
    "gizli",
    "changeme",
    "degistir",
    "default",
    "keyway",
    "windows",
    "microsoft",
    "google",
    "internet",
    "computer",
    "bilgisayar",
    "qwerty",
    "qwertz",
    "asdfgh",
    "asdfghjkl",
    "zxcvbn",
    "zxcvbnm",
    "qwertyuiop",
    "abc",
    "abcd",
    "abcdef",
    "iloveyou",
    "seniseviyorum",
    "askim",
    "princess",
    "sunshine",
    "football",
    "baseball",
    "superman",
    "batman",
    "dragon",
    "monkey",
    "shadow",
    "galatasaray",
    "fenerbahce",
    "besiktas",
    "trabzonspor",
    "istanbul",
    "ankara",
    "izmir",
    "turkiye",
    "turkey",
    "ataturk",
    "mustafa",
    "mehmet",
    "ahmet",
    "ocak",
    "subat",
    "mart",
    "nisan",
    "mayis",
    "haziran",
    "temmuz",
    "agustos",
    "eylul",
    "ekim",
    "kasim",
    "aralik",
    "january",
    "february",
    "march",
    "april",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
    "spring",
    "summer",
    "autumn",
    "winter",
    "ilkbahar",
    "yaz",
    "sonbahar",
    "kis",
];

/// Rows and runs typed by sliding over the keyboard or counting.
const RUNS: &[&str] = &[
    "01234567890123456789",
    "98765432109876543210",
    "abcdefghijklmnopqrstuvwxyz",
    "qwertyuiopasdfghjklzxcvbnm",
    "1q2w3e4r5t6y7u8i9o0p",
    "1qaz2wsx3edc4rfv5tgb6yhn",
    "q1w2e3r4t5y6u7i8o9p0",
];

/// Lower case without Turkish letters, so `Şifre` and `sifre` are the same word.
fn fold(password: &str) -> String {
    password
        .chars()
        .flat_map(char::to_lowercase)
        .filter(|c| *c != '\u{307}')
        .map(|c| match c {
            'ı' => 'i',
            'ş' => 's',
            'ğ' => 'g',
            'ü' => 'u',
            'ö' => 'o',
            'ç' => 'c',
            other => other,
        })
        .collect()
}

/// The shortest unit the text repeats (`abab` → 2); its own length if it does not.
fn period(chars: &[char]) -> usize {
    (1..chars.len())
        .find(|p| chars.iter().zip(&chars[*p..]).all(|(a, b)| a == b))
        .unwrap_or(chars.len())
}

/// Whether the password is one of the first things anyone would try.
pub fn is_common(password: &str) -> bool {
    let folded = fold(password);
    let chars: Vec<char> = folded.chars().collect();
    // One short piece over and over: 11111111, 12121212, abcdabcd.
    if period(&chars) <= 4 && chars.len() > 4 {
        return true;
    }
    if RUNS.iter().any(|run| run.contains(folded.as_str())) {
        return true;
    }
    // A well-known word with digits or punctuation around it: Parola2026!, 123sifre.
    let word = folded.trim_matches(|c: char| !c.is_alphabetic());
    let unleet: String = word
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'i',
            '3' => 'e',
            '4' | '@' => 'a',
            '5' | '$' => 's',
            other => other,
        })
        .collect();
    COMMON.contains(&word) || COMMON.contains(&unleet.as_str())
}

/// Check a new master password.
pub fn check_master(password: &str) -> Result<(), AppError> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(AppError::WeakPassword);
    }
    if is_common(password) {
        return Err(AppError::CommonPassword);
    }
    Ok(())
}

/// Check the password of a share package.
pub fn check_share(password: &str) -> Result<(), AppError> {
    if password.chars().count() < MIN_SHARE_PASSWORD_CHARS {
        return Err(AppError::WeakSharePassword);
    }
    if is_common(password) {
        return Err(AppError::CommonPassword);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{check_master, check_share, is_common};
    use crate::AppError;

    #[test]
    fn smoke_app_password_rules() {
        for guessable in [
            "12345678",
            "87654321",
            "11111111",
            "abcdabcd",
            "abcdefgh",
            "qwertyuiop",
            "1q2w3e4r",
            "Parola2026!",
            "ŞİFRE123",
            "şifre1234",
            "P@ssw0rd",
            "Galatasaray1905",
            "123sifre",
            "Haziran2026",
        ] {
            assert!(is_common(guessable), "{guessable} must be refused");
            assert_eq!(check_master(guessable), Err(AppError::CommonPassword));
        }
        for fine in [
            "kedi-mavi",
            "Uzun-Ana-Parola-2026",
            "g7Kp2xQz",
            "yesil kapi 4",
            "correct horse battery",
        ] {
            assert_eq!(check_master(fine), Ok(()), "{fine}");
        }
        assert_eq!(check_master("g7Kp2xQ"), Err(AppError::WeakPassword));
        // Characters, not bytes.
        assert_eq!(check_master("şğüıöçİŞ"), Ok(()));
        // A package travels by mail: its password stays longer.
        assert_eq!(check_share("g7Kp2xQz"), Err(AppError::WeakSharePassword));
        assert_eq!(check_share("g7Kp2xQz9w"), Ok(()));
    }
}
