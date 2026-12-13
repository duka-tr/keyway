//! Smoke tests for kw-i18n. Registered in `smoke/registry.toml`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use kw_i18n::{
    BrandTerms, FluentArgs, Localizer, Options, PSEUDO_LOCALE, SHIPPED_LOCALES, source_message_ids,
};

fn brand() -> BrandTerms {
    BrandTerms {
        product_name: "Acme Access".into(),
        tagline: "Acme, securely.".into(),
        vendor_name: "Acme Corp".into(),
    }
}

/// Superset of every variable used by any message. When a new message introduces a
/// variable, add a sample value here.
fn sample_args() -> FluentArgs<'static> {
    let mut args = FluentArgs::new();
    args.set("version", "0.1.0");
    args.set("count", 2);
    args.set("command", "frobnicate");
    args.set("locale", "xx");
    args.set("reason", "test");
    args
}

#[test]
fn smoke_i18n_every_message_formats_in_every_locale() {
    let ids = source_message_ids();
    assert!(!ids.is_empty());
    let locales = SHIPPED_LOCALES.iter().copied().chain([PSEUDO_LOCALE]);
    for locale in locales {
        let l = Localizer::new(locale, &brand(), Options::default()).unwrap();
        for id in &ids {
            assert!(
                l.has(id),
                "message `{id}` missing in locale `{locale}` (it would fall back to English)"
            );
            let (text, errors) = l.msg_checked(id, Some(&sample_args()));
            assert!(errors.is_empty(), "{locale}/{id}: {errors:?}");
            assert!(!text.trim().is_empty(), "{locale}/{id} is empty");
        }
    }
}

#[test]
fn smoke_i18n_brand_terms_injected() {
    for locale in SHIPPED_LOCALES {
        let l = Localizer::new(locale, &brand(), Options { isolating: false }).unwrap();
        let mut args = FluentArgs::new();
        args.set("version", "9.9.9");
        assert_eq!(l.msg_args("cli-version-line", &args), "Acme Access 9.9.9");
        assert_eq!(l.msg("cli-about-tagline"), "Acme, securely.");
        assert!(l.msg("cli-about-vendor").contains("Acme Corp"));
    }
}

#[test]
fn smoke_i18n_turkish_locale_selected() {
    let l = Localizer::new("tr-TR", &brand(), Options { isolating: false }).unwrap();
    assert_eq!(l.locale(), "tr");
    assert_eq!(l.msg("cli-usage-heading"), "Kullanım");
    let mut args = FluentArgs::new();
    args.set("count", 2);
    assert_eq!(
        l.msg_args("cli-about-languages", &args),
        "2 arayüz dili mevcut"
    );
}

#[test]
fn smoke_i18n_english_plurals() {
    let l = Localizer::new("en", &brand(), Options { isolating: false }).unwrap();
    let mut one = FluentArgs::new();
    one.set("count", 1);
    let mut two = FluentArgs::new();
    two.set("count", 2);
    assert_eq!(
        l.msg_args("cli-about-languages", &one),
        "1 interface language available"
    );
    assert_eq!(
        l.msg_args("cli-about-languages", &two),
        "2 interface languages available"
    );
}

#[test]
fn smoke_i18n_pseudo_locale_transforms_text() {
    let l = Localizer::new(PSEUDO_LOCALE, &brand(), Options { isolating: false }).unwrap();
    let text = l.msg("cli-usage-heading");
    assert!(text.starts_with('[') && text.ends_with(']'));
    assert!(
        !text.chars().any(|c| c.is_ascii_alphabetic()),
        "not pseudo-localized: {text}"
    );
}
