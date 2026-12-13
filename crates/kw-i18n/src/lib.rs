//! Localization runtime (ADR 0006, `docs/i18n.md`).
//!
//! Locale files are compiled in from `i18n/locales/<locale>/main.ftl`. Brand terms are
//! injected from the branding pack at construction time, so locale files never contain
//! the brand name.
#![warn(missing_docs)]

use std::borrow::Cow;

use fluent_bundle::FluentResource;
use fluent_bundle::concurrent::FluentBundle;
use fluent_syntax::ast;
use thiserror::Error;
use unic_langid::LanguageIdentifier;

pub use fluent_bundle::{FluentArgs, FluentValue};

mod pseudo;

/// Source locale: every message is defined here first.
pub const SOURCE_LOCALE: &str = "en";
/// Locales shipped with the product.
pub const SHIPPED_LOCALES: &[&str] = &["en", "tr"];
/// Pseudo-locale that reveals hard-coded strings and truncation.
pub const PSEUDO_LOCALE: &str = "en-XA";
/// Environment variable overriding the interface language.
pub const ENV_LANG: &str = "KW_LANG";

/// Term ids injected from the branding pack.
pub const BRAND_TERMS: &[&str] = &["product-name", "product-tagline", "vendor-name"];

const RESOURCES: &[(&str, &str)] = &[
    ("en", include_str!("../../../i18n/locales/en/main.ftl")),
    ("tr", include_str!("../../../i18n/locales/tr/main.ftl")),
];

/// Errors while building a localizer. These indicate broken locale files and are caught
/// by tests; they should never reach users.
#[derive(Debug, Error)]
pub enum I18nError {
    /// The locale is not shipped.
    #[error("locale `{0}` is not shipped")]
    UnknownLocale(String),
    /// A locale file failed to parse.
    #[error("locale `{locale}` has {count} syntax error(s)")]
    Syntax {
        /// Locale code.
        locale: String,
        /// Number of syntax errors.
        count: usize,
    },
    /// A locale file conflicts with the brand terms or redefines a message.
    #[error("locale `{locale}` defines reserved or duplicate entries: {detail}")]
    Conflict {
        /// Locale code.
        locale: String,
        /// Description of the first conflict.
        detail: String,
    },
}

/// Brand values injected as Fluent terms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrandTerms {
    /// `-product-name`
    pub product_name: String,
    /// `-product-tagline` (already resolved for the active locale)
    pub tagline: String,
    /// `-vendor-name`
    pub vendor_name: String,
}

/// Construction options.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Wrap placeables in Unicode isolation marks (needed for RTL UIs; off for terminals).
    pub isolating: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self { isolating: true }
    }
}

/// Outcome of locale resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution {
    /// The locale that will be used.
    pub locale: &'static str,
    /// What was explicitly requested (setting or `KW_LANG`) but is not supported.
    pub unsupported_request: Option<String>,
}

/// Pick a shipped locale for a requested BCP 47 tag (language-subtag matching).
pub fn negotiate(requested: &str) -> Option<&'static str> {
    let requested = requested.trim().replace('_', "-");
    if requested.eq_ignore_ascii_case(PSEUDO_LOCALE) {
        return Some(PSEUDO_LOCALE);
    }
    if let Some(exact) = SHIPPED_LOCALES
        .iter()
        .find(|l| l.eq_ignore_ascii_case(&requested))
    {
        return Some(exact);
    }
    // Strip encodings such as "tr_TR.UTF-8".
    let tag = requested.split('.').next().unwrap_or_default();
    let langid: LanguageIdentifier = tag.parse().ok()?;
    let language = langid.language.as_str();
    SHIPPED_LOCALES
        .iter()
        .find(|l| l.eq_ignore_ascii_case(language))
        .copied()
}

/// Resolve the interface language: explicit setting, then `KW_LANG`, then the OS
/// language, then English. An explicit or `KW_LANG` request that is not shipped falls back
/// to English and is reported so the caller can tell the user.
pub fn resolve_locale(explicit: Option<&str>) -> Resolution {
    let env = std::env::var(ENV_LANG)
        .ok()
        .filter(|v| !v.trim().is_empty());
    if let Some(requested) = explicit.map(str::to_owned).or(env) {
        return match negotiate(&requested) {
            Some(locale) => Resolution {
                locale,
                unsupported_request: None,
            },
            None => Resolution {
                locale: SOURCE_LOCALE,
                unsupported_request: Some(requested),
            },
        };
    }
    let locale = sys_locale::get_locale()
        .as_deref()
        .and_then(negotiate)
        .filter(|l| *l != PSEUDO_LOCALE)
        .unwrap_or(SOURCE_LOCALE);
    Resolution {
        locale,
        unsupported_request: None,
    }
}

type Bundle = FluentBundle<FluentResource>;

/// Formats localized messages for one locale, with English fallback.
pub struct Localizer {
    locale: &'static str,
    pseudo: bool,
    primary: Bundle,
    fallback: Option<Bundle>,
}

impl std::fmt::Debug for Localizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Localizer")
            .field("locale", &self.locale)
            .finish_non_exhaustive()
    }
}

impl Localizer {
    /// Build a localizer for a shipped locale (or the pseudo-locale).
    pub fn new(locale: &str, brand: &BrandTerms, options: Options) -> Result<Self, I18nError> {
        let (locale, pseudo) = match negotiate(locale) {
            Some(PSEUDO_LOCALE) => (PSEUDO_LOCALE, true),
            Some(l) => (l, false),
            None => return Err(I18nError::UnknownLocale(locale.to_owned())),
        };
        let source_for = if pseudo { SOURCE_LOCALE } else { locale };
        let primary = build_bundle(locale, source_for, brand, options, pseudo)?;
        let fallback = if source_for == SOURCE_LOCALE {
            None
        } else {
            Some(build_bundle(
                SOURCE_LOCALE,
                SOURCE_LOCALE,
                brand,
                options,
                false,
            )?)
        };
        Ok(Self {
            locale,
            pseudo,
            primary,
            fallback,
        })
    }

    /// Build a localizer from the text of one locale file (programs with texts of their
    /// own, such as the sync server). There is no fallback: `cargo xtask i18n` makes
    /// sure that every locale has every message.
    pub fn from_source(
        locale: &'static str,
        source: &str,
        brand: &BrandTerms,
        options: Options,
    ) -> Result<Self, I18nError> {
        Ok(Self {
            locale,
            pseudo: false,
            primary: bundle_of(locale, locale, source, brand, options, false)?,
            fallback: None,
        })
    }

    /// The active locale code.
    pub fn locale(&self) -> &'static str {
        self.locale
    }

    /// Whether a message exists in the active locale (without fallback).
    pub fn has(&self, id: &str) -> bool {
        self.primary.has_message(id)
    }

    /// Format a message without arguments.
    pub fn msg(&self, id: &str) -> String {
        self.format(id, None).0
    }

    /// Format a message with arguments.
    pub fn msg_args(&self, id: &str, args: &FluentArgs<'_>) -> String {
        self.format(id, Some(args)).0
    }

    /// Format and also return resolver errors (for tests and diagnostics).
    pub fn msg_checked(&self, id: &str, args: Option<&FluentArgs<'_>>) -> (String, Vec<String>) {
        self.format(id, args)
    }

    fn format(&self, id: &str, args: Option<&FluentArgs<'_>>) -> (String, Vec<String>) {
        let bundles = std::iter::once(&self.primary).chain(self.fallback.as_ref());
        for bundle in bundles {
            if let Some(pattern) = bundle.get_message(id).and_then(|m| m.value()) {
                let mut errors = Vec::new();
                let text: Cow<'_, str> = bundle.format_pattern(pattern, args, &mut errors);
                let text = if self.pseudo {
                    format!("[{text}]")
                } else {
                    text.into_owned()
                };
                return (text, errors.iter().map(ToString::to_string).collect());
            }
        }
        // Missing everywhere: make it visible instead of failing silently.
        (format!("{{{id}}}"), vec![format!("missing message `{id}`")])
    }
}

/// Message ids defined by the source locale, in file order.
pub fn source_message_ids() -> Vec<String> {
    let source = RESOURCES
        .iter()
        .find(|(l, _)| *l == SOURCE_LOCALE)
        .map_or("", |(_, s)| s);
    match FluentResource::try_new(source.to_owned()) {
        Ok(res) | Err((res, _)) => res
            .entries()
            .filter_map(|e| match e {
                ast::Entry::Message(m) => Some(m.id.name.to_owned()),
                _ => None,
            })
            .collect(),
    }
}

fn build_bundle(
    tag: &str,
    source_locale: &str,
    brand: &BrandTerms,
    options: Options,
    pseudo: bool,
) -> Result<Bundle, I18nError> {
    let source = RESOURCES
        .iter()
        .find(|(l, _)| *l == source_locale)
        .map(|(_, s)| *s)
        .ok_or_else(|| I18nError::UnknownLocale(source_locale.to_owned()))?;
    bundle_of(tag, source_locale, source, brand, options, pseudo)
}

fn bundle_of(
    tag: &str,
    source_locale: &str,
    source: &str,
    brand: &BrandTerms,
    options: Options,
    pseudo: bool,
) -> Result<Bundle, I18nError> {
    let langid: LanguageIdentifier = tag
        .parse()
        .map_err(|_| I18nError::UnknownLocale(tag.to_owned()))?;

    let mut bundle = Bundle::new_concurrent(vec![langid]);
    bundle.set_use_isolating(options.isolating);
    if pseudo {
        bundle.set_transform(Some(pseudo::transform));
    }

    let brand_res =
        FluentResource::try_new(brand_resource(brand)).map_err(|(_, errs)| I18nError::Syntax {
            locale: "branding".to_owned(),
            count: errs.len(),
        })?;
    bundle
        .add_resource(brand_res)
        .map_err(|errs| I18nError::Conflict {
            locale: tag.to_owned(),
            detail: errs.first().map(ToString::to_string).unwrap_or_default(),
        })?;

    let res =
        FluentResource::try_new(source.to_owned()).map_err(|(_, errs)| I18nError::Syntax {
            locale: source_locale.to_owned(),
            count: errs.len(),
        })?;
    bundle
        .add_resource(res)
        .map_err(|errs| I18nError::Conflict {
            locale: source_locale.to_owned(),
            detail: errs.first().map(ToString::to_string).unwrap_or_default(),
        })?;
    Ok(bundle)
}

/// Render brand values as Fluent terms using string-literal placeables, so no brand
/// value can inject Fluent syntax.
fn brand_resource(brand: &BrandTerms) -> String {
    let values = [&brand.product_name, &brand.tagline, &brand.vendor_name];
    BRAND_TERMS
        .iter()
        .zip(values)
        .map(|(id, value)| format!("-{id} = {{ \"{}\" }}\n", escape_literal(value)))
        .collect()
}

fn escape_literal(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn brand() -> BrandTerms {
        BrandTerms {
            product_name: "Keyway".into(),
            tagline: "Every system, one key.".into(),
            vendor_name: "Keyway".into(),
        }
    }

    #[test]
    fn negotiation() {
        assert_eq!(negotiate("tr-TR"), Some("tr"));
        assert_eq!(negotiate("tr_TR.UTF-8"), Some("tr"));
        assert_eq!(negotiate("EN-us"), Some("en"));
        assert_eq!(negotiate("en-xa"), Some(PSEUDO_LOCALE));
        assert_eq!(negotiate("de-DE"), None);
        assert_eq!(negotiate("not a tag!"), None);
    }

    #[test]
    fn brand_values_cannot_inject_syntax() {
        let evil = BrandTerms {
            product_name: "A\" } \n-x = { \"pwn".into(),
            tagline: "{ $x } \\".into(),
            vendor_name: "V".into(),
        };
        let l = Localizer::new("en", &evil, Options { isolating: false }).unwrap();
        let mut args = FluentArgs::new();
        args.set("version", "1");
        assert_eq!(
            l.msg_args("cli-version-line", &args),
            "A\" } -x = { \"pwn 1"
        );
        assert_eq!(l.msg("cli-about-tagline"), "{ $x } \\");
    }

    #[test]
    fn missing_message_is_visible() {
        let l = Localizer::new("tr", &brand(), Options::default()).unwrap();
        let (text, errors) = l.msg_checked("no-such-message", None);
        assert_eq!(text, "{no-such-message}");
        assert_eq!(errors.len(), 1);
    }

    #[test]
    fn unknown_locale_rejected() {
        assert!(matches!(
            Localizer::new("de", &brand(), Options::default()),
            Err(I18nError::UnknownLocale(_))
        ));
    }
}
