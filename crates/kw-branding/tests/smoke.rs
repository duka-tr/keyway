//! Smoke tests for kw-branding. Registered in `smoke/registry.toml`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use kw_branding::{Branding, BrandingError};

#[test]
fn smoke_branding_default_pack_valid() {
    let b = Branding::default_pack();
    assert_eq!(b.product_name, "KeyWay");
    assert!(b.tagline.contains_key("en"));
    assert!(b.tagline.contains_key("tr"));
    // The icon named by the manifest exists in the repository.
    let icon = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../branding/default")
        .join(&b.assets.icon);
    assert!(icon.is_file(), "{}", icon.display());
}

#[test]
fn smoke_branding_invalid_manifest_rejected() {
    let json = include_str!("../../../branding/default/branding.json")
        .replace("\"https://duka.tr\"", "\"http://duka.tr\"");
    assert!(matches!(
        Branding::from_json(&json),
        Err(BrandingError::Invalid {
            field: "website",
            ..
        })
    ));
}
