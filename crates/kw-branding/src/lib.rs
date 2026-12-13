//! The KeyWay brand (ADR 0020, `docs/branding.md`).
//!
//! Product name, vendor, tagline, colors, links and icon are compiled into the binary from
//! `branding/default/branding.json`; nothing at run time replaces them. The name and logo
//! are not covered by the code's license (`TRADEMARKS.md`). Branding never affects data
//! paths, formats or security behavior (ADR 0002).
#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::path::{Component, Path};

use serde::Deserialize;
use thiserror::Error;

/// Supported `branding.json` schema version.
pub const SCHEMA_VERSION: u32 = 1;
/// Locale whose tagline is mandatory and used as the fallback.
pub const FALLBACK_LOCALE: &str = "en";

const DEFAULT_MANIFEST: &str = include_str!("../../../branding/default/branding.json");

/// Errors while validating the brand manifest.
#[derive(Debug, Error)]
pub enum BrandingError {
    /// The manifest is not valid JSON or has unknown/missing fields.
    #[error("invalid branding manifest: {0}")]
    Parse(#[from] serde_json::Error),
    /// The manifest is well-formed but violates a rule.
    #[error("invalid branding field `{field}`: {reason}")]
    Invalid {
        /// Offending field.
        field: &'static str,
        /// Human-readable reason (developer-facing, not localized).
        reason: &'static str,
    },
}

/// Colors of the brand.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Colors {
    /// Primary color, `#RRGGBB`.
    pub primary: String,
    /// Accent color, `#RRGGBB`.
    pub accent: String,
}

/// Asset paths, relative to the pack directory.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assets {
    /// Application icon (SVG preferred).
    pub icon: String,
}

/// A validated branding pack.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Branding {
    /// Schema version; must equal [`SCHEMA_VERSION`].
    pub schema: u32,
    /// Product name shown to users.
    pub product_name: String,
    /// Vendor / publisher name.
    pub vendor_name: String,
    /// Tagline per locale; `en` is mandatory.
    pub tagline: BTreeMap<String, String>,
    /// Optional `https://` website.
    pub website: Option<String>,
    /// Optional support e-mail address (shown in "About").
    #[serde(default)]
    pub support_email: Option<String>,
    /// Optional `https://` privacy policy (shown in "About").
    #[serde(default)]
    pub privacy_url: Option<String>,
    /// Optional `https://` terms of use (shown in "About").
    #[serde(default)]
    pub terms_url: Option<String>,
    /// Optional `https://` address of the source code (shown in "About").
    #[serde(default)]
    pub source_url: Option<String>,
    /// Brand colors.
    pub colors: Colors,
    /// Asset paths.
    pub assets: Assets,
    /// Reserved for Ed25519 pack signatures (ADR 0007); must be `null` in schema 1.
    pub signature: Option<String>,
}

impl Branding {
    /// The compiled-in default pack. Its validity is guaranteed by tests.
    #[allow(clippy::expect_used)]
    pub fn default_pack() -> Self {
        Self::from_json(DEFAULT_MANIFEST).expect("the compiled-in default branding pack is valid")
    }

    /// Parse and validate a manifest.
    pub fn from_json(json: &str) -> Result<Self, BrandingError> {
        let branding: Self = serde_json::from_str(json)?;
        branding.validate()?;
        Ok(branding)
    }

    /// Tagline for a locale (language subtag match), falling back to English.
    pub fn tagline_for(&self, locale: &str) -> &str {
        let language = locale.split(['-', '_']).next().unwrap_or(locale);
        self.tagline
            .get(locale)
            .or_else(|| self.tagline.get(language))
            .or_else(|| self.tagline.get(FALLBACK_LOCALE))
            .map_or(self.product_name.as_str(), String::as_str)
    }

    fn validate(&self) -> Result<(), BrandingError> {
        let invalid = |field, reason| Err(BrandingError::Invalid { field, reason });

        if self.schema != SCHEMA_VERSION {
            return invalid("schema", "unsupported schema version");
        }
        check_text("productName", &self.product_name, 40)?;
        check_text("vendorName", &self.vendor_name, 80)?;
        if !self.tagline.contains_key(FALLBACK_LOCALE) {
            return invalid("tagline", "an `en` tagline is required");
        }
        for (locale, text) in &self.tagline {
            if locale.is_empty()
                || !locale
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-')
            {
                return invalid("tagline", "locale keys must be BCP 47 tags");
            }
            check_text("tagline", text, 120)?;
        }
        for (field, url) in [
            ("website", &self.website),
            ("privacyUrl", &self.privacy_url),
            ("termsUrl", &self.terms_url),
            ("sourceUrl", &self.source_url),
        ] {
            if let Some(url) = url
                && (!url.starts_with("https://")
                    || url.len() > 200
                    || url.chars().any(char::is_whitespace))
            {
                return invalid(field, "must be an https:// URL without whitespace");
            }
        }
        if let Some(mail) = &self.support_email
            && !is_email(mail)
        {
            return invalid("supportEmail", "must be a plain e-mail address");
        }
        check_color("colors.primary", &self.colors.primary)?;
        check_color("colors.accent", &self.colors.accent)?;
        check_relative_path("assets.icon", &self.assets.icon)?;
        if self.signature.is_some() {
            return invalid(
                "signature",
                "signatures are reserved and must be null in schema 1",
            );
        }
        Ok(())
    }
}

/// `name@domain.tld`, nothing that could turn a `mailto:` link into something else.
fn is_email(value: &str) -> bool {
    let Some((name, domain)) = value.split_once('@') else {
        return false;
    };
    let allowed = |c: char| c.is_ascii_alphanumeric() || "._+-".contains(c);
    value.len() <= 120
        && !name.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && name.chars().all(allowed)
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-".contains(c))
}

fn check_text(field: &'static str, value: &str, max_chars: usize) -> Result<(), BrandingError> {
    if value.trim().is_empty() {
        return Err(BrandingError::Invalid {
            field,
            reason: "must not be empty",
        });
    }
    if value.trim() != value {
        return Err(BrandingError::Invalid {
            field,
            reason: "must not have leading or trailing whitespace",
        });
    }
    if value.chars().count() > max_chars {
        return Err(BrandingError::Invalid {
            field,
            reason: "too long",
        });
    }
    if value.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err(BrandingError::Invalid {
            field,
            reason: "control characters are not allowed",
        });
    }
    Ok(())
}

/// Bidirectional overrides can visually disguise text (a phishing vector).
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}')
}

fn check_color(field: &'static str, value: &str) -> Result<(), BrandingError> {
    let ok = value.len() == 7
        && value.starts_with('#')
        && value[1..].chars().all(|c| c.is_ascii_hexdigit());
    if ok {
        Ok(())
    } else {
        Err(BrandingError::Invalid {
            field,
            reason: "must be #RRGGBB",
        })
    }
}

fn check_relative_path(field: &'static str, value: &str) -> Result<(), BrandingError> {
    let path = Path::new(value);
    let safe = !value.is_empty()
        && path.components().all(|c| matches!(c, Component::Normal(_)))
        && !value.contains(':');
    if safe {
        Ok(())
    } else {
        Err(BrandingError::Invalid {
            field,
            reason: "must be a relative path inside the pack",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(overrides: &[(&str, serde_json::Value)]) -> String {
        let mut value: serde_json::Value = serde_json::from_str(DEFAULT_MANIFEST).unwrap();
        for (key, v) in overrides {
            let mut target = &mut value;
            let parts: Vec<&str> = key.split('.').collect();
            for part in &parts[..parts.len() - 1] {
                target = target.get_mut(*part).unwrap();
            }
            target[parts[parts.len() - 1]] = v.clone();
        }
        value.to_string()
    }

    fn field_of(json: &str) -> &'static str {
        match Branding::from_json(json) {
            Err(BrandingError::Invalid { field, .. }) => field,
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn default_pack_is_valid() {
        let b = Branding::default_pack();
        assert_eq!(b.product_name, "KeyWay");
        assert_eq!(b.website.as_deref(), Some("https://duka.tr"));
        assert_eq!(b.support_email.as_deref(), Some("support@duka.tr"));
        assert_eq!(
            b.privacy_url.as_deref(),
            Some("https://duka.tr/keyway/privacy/")
        );
        assert_eq!(
            b.terms_url.as_deref(),
            Some("https://duka.tr/keyway/terms/")
        );
        assert_eq!(b.tagline_for("tr-TR"), "Tüm sistemler, tek anahtar.");
        assert_eq!(b.tagline_for("de"), "Every system, one key.");
    }

    #[test]
    fn rejects_invalid_fields() {
        use serde_json::json;
        assert_eq!(field_of(&manifest(&[("schema", json!(2))])), "schema");
        assert_eq!(
            field_of(&manifest(&[("productName", json!(""))])),
            "productName"
        );
        assert_eq!(
            field_of(&manifest(&[("productName", json!("Evil\u{202E}lane"))])),
            "productName"
        );
        assert_eq!(
            field_of(&manifest(&[("productName", json!("x".repeat(41)))])),
            "productName"
        );
        for bad in [
            "support",
            "a@b",
            "a b@x.tr",
            "x@duka.tr?subject=hi",
            "@duka.tr",
        ] {
            assert_eq!(
                field_of(&manifest(&[("supportEmail", json!(bad))])),
                "supportEmail",
                "{bad}"
            );
        }
        assert_eq!(
            field_of(&manifest(&[("colors.primary", json!("blue"))])),
            "colors.primary"
        );
        assert_eq!(
            field_of(&manifest(&[("assets.icon", json!("../secret.svg"))])),
            "assets.icon"
        );
        assert_eq!(
            field_of(&manifest(&[("assets.icon", json!("C:/x.svg"))])),
            "assets.icon"
        );
        assert_eq!(
            field_of(&manifest(&[("privacyUrl", json!("http://x.example"))])),
            "privacyUrl"
        );
        assert_eq!(
            field_of(&manifest(&[("website", json!("http://x.example"))])),
            "website"
        );
        assert_eq!(
            field_of(&manifest(&[("signature", json!("abc"))])),
            "signature"
        );
        assert_eq!(
            field_of(&manifest(&[("tagline", json!({"tr": "x"}))])),
            "tagline"
        );
    }

    #[test]
    fn rejects_unknown_fields() {
        let json = manifest(&[("productNmae", serde_json::json!("typo"))]);
        assert!(matches!(
            Branding::from_json(&json),
            Err(BrandingError::Parse(_))
        ));
    }
}
