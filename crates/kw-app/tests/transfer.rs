//! Smoke tests for export / import. Registered in `smoke/registry.toml`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::time::Duration;

use kw_app::transfer::{TransferItem, decode_package, encode_package};
use kw_app::{AppError, Config, EntryInput, FolderInput, ImportSummary, ItemDto, Session};
use kw_platform::clipboard::MemoryClipboard;
use kw_vault::{Field, ItemKind, KdfParams, SecretPolicy, WindowRule};

const MASTER: &str = "Uzun-Ana-Parola-2026";
const SHARE: &str = "Paylasim-Parolasi-77";

fn session(dir: &tempfile::TempDir, name: &str) -> Session<MemoryClipboard> {
    let mut config = Config::new(dir.path().join(name));
    config.kdf = KdfParams::MINIMUM;
    config.clipboard_clear_after = Duration::from_secs(60);
    let s = Session::new(config, MemoryClipboard::default());
    s.create_vault(MASTER).unwrap();
    s
}

fn folder(s: &Session<MemoryClipboard>, name: &str, parent: Option<&str>) -> String {
    s.save_folder(FolderInput {
        id: None,
        name: name.into(),
        parent_id: parent.map(Into::into),
    })
    .unwrap()
}

fn entry(
    s: &Session<MemoryClipboard>,
    name: &str,
    parent: &str,
    user: &str,
    secrets: &[(&str, &str)],
    extra: &[(&str, &str)],
) -> String {
    let mut fields = vec![Field::new("username", user)];
    fields.extend(extra.iter().map(|(k, v)| Field::new(*k, *v)));
    s.save_entry(EntryInput {
        id: None,
        name: name.into(),
        parent_id: Some(parent.into()),
        template: "generic".into(),
        fields,
        notes: Some("Not: VPN gerekli".into()),
        secret_policy: SecretPolicy::Store,
        secrets: Some(
            secrets
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect::<BTreeMap<_, _>>(),
        ),
        removed_secrets: Vec::new(),
        window_rules: Vec::new(),
        auto_type: kw_app::AutoTypeMode::Standard,
    })
    .unwrap()
}

/// ACME (DEV, PRD in sub-folder SAP) and BETA, in vault A.
fn populate(s: &Session<MemoryClipboard>) -> (String, String) {
    let acme = folder(s, "ACME Holding", None);
    let sap = folder(s, "SAP", Some(&acme));
    entry(
        s,
        "DEV 100",
        &sap,
        "DEVELOPER",
        &[("password", "Şifre-Dev-1"), ("VPN PIN", "4321")],
        &[("Login URL", "https://dev.acme.example")],
    );
    entry(s, "Portal", &acme, "ali", &[("password", "=SUM(A1)")], &[]);
    let beta = folder(s, "BETA", None);
    entry(
        s,
        "BETA PRD",
        &beta,
        "beta-user",
        &[("password", "beta-secret")],
        &[],
    );
    (acme, beta)
}

fn by_name<'a>(items: &'a [ItemDto], name: &str) -> &'a ItemDto {
    items
        .iter()
        .find(|i| i.name == name)
        .unwrap_or_else(|| panic!("{name} missing"))
}

/// `text` with every run of 32 or more hex digits (ciphertext, keys) cut out.
fn without_hex_runs(text: &str) -> String {
    let mut out = String::new();
    let mut run = String::new();
    for c in text.chars() {
        if c.is_ascii_hexdigit() {
            run.push(c);
            continue;
        }
        if run.len() < 32 {
            out.push_str(&run);
        }
        run.clear();
        out.push(c);
    }
    if run.len() < 32 {
        out.push_str(&run);
    }
    out
}

#[test]
fn smoke_transfer_folder_package() {
    let dir = tempfile::tempdir().unwrap();
    let a = session(&dir, "a.kwvault");
    let (acme, _) = populate(&a);

    assert_eq!(
        a.export_package(Some(&acme), MASTER, "kisa"),
        Err(AppError::WeakSharePassword)
    );
    let package = a.export_package(Some(&acme), MASTER, SHARE).unwrap();
    // Ciphertext is hex: a short value such as "4321" turns up in it by chance in about
    // one run of twenty, so only the readable rest of the package is searched.
    let readable = without_hex_runs(&package);
    for leaked in [
        "ACME",
        "DEV 100",
        "DEVELOPER",
        "Şifre-Dev-1",
        "4321",
        "BETA",
    ] {
        assert!(!readable.contains(leaked), "package leaks `{leaked}`");
    }

    let b = session(&dir, "b.kwvault");
    assert_eq!(
        b.import_package(&package, "Yanlis-Paylasim-1", None),
        Err(AppError::WrongSharePassword)
    );
    let mut tampered = package.clone();
    let pos = tampered.rfind("\"payload\"").unwrap() + 20;
    tampered.replace_range(
        pos..=pos,
        if &tampered[pos..=pos] == "a" {
            "b"
        } else {
            "a"
        },
    );
    assert_eq!(
        b.import_package(&tampered, SHARE, None),
        Err(AppError::WrongSharePassword)
    );

    let inbox = folder(&b, "Gelenler", None);
    assert_eq!(
        b.import_package(&package, SHARE, Some(&inbox)).unwrap(),
        ImportSummary {
            folders: 2,
            entries: 2,
            updated: 0
        }
    );
    let items = b.items().unwrap();
    assert!(
        !items.iter().any(|i| i.name.starts_with("BETA")),
        "other folders must not be exported"
    );
    let dev = by_name(&items, "DEV 100");
    assert_eq!(dev.path, vec!["Gelenler", "ACME Holding", "SAP"]);
    assert_eq!(
        dev.fields
            .iter()
            .find(|f| f.key == "Login URL")
            .unwrap()
            .value,
        "https://dev.acme.example"
    );
    b.copy_secret(&dev.id, "password").unwrap();
    assert_eq!(b.clipboard().content().as_deref(), Some("Şifre-Dev-1"));
    b.copy_secret(&dev.id, "VPN PIN").unwrap();
    assert_eq!(b.clipboard().content().as_deref(), Some("4321"));
}

#[test]
fn smoke_transfer_csv_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let a = session(&dir, "a.kwvault");
    populate(&a);

    assert_eq!(
        a.export_csv(None, "Yanlis-Ana-Parola"),
        Err(AppError::WrongPassword)
    );
    let csv = a.export_csv(None, MASTER).unwrap();
    assert!(csv.starts_with("\u{feff}sep=,\r\n"), "Excel hints missing");
    assert!(
        csv.contains("\"'=SUM(A1)\""),
        "formula injection guard missing"
    );

    let b = session(&dir, "b.kwvault");
    assert_eq!(
        b.import_csv(csv.as_bytes(), None).unwrap(),
        ImportSummary {
            folders: 3,
            entries: 3,
            updated: 0
        }
    );
    let items = b.items().unwrap();
    let portal = by_name(&items, "Portal");
    b.copy_secret(&portal.id, "password").unwrap();
    assert_eq!(
        b.clipboard().content().as_deref(),
        Some("=SUM(A1)"),
        "guard must be removed on import"
    );
    assert_eq!(by_name(&items, "DEV 100").path, vec!["ACME Holding", "SAP"]);
    // Hidden fields come back as visible custom fields from CSV (CSV has no notion of hidden).
    assert!(
        by_name(&items, "DEV 100")
            .fields
            .iter()
            .any(|f| f.key == "VPN PIN" && f.value == "4321")
    );
}

#[test]
fn smoke_transfer_csv_import_turkish_excel() {
    // Excel "CSV (virgülle ayrılmış)" on a Turkish system: `;` and Windows-1254.
    let text = "Klasör;Ad;Kullanıcı Adı;Şifre;Açıklama;Sunucu\r\nMüşteri A / SAP;PRD;SÜPER;Gizli-İ-ı;not;10.0.0.5\r\n;Wi-Fi;;wifi-pass;;\r\n";
    let (bytes, _, _) = encoding_rs::WINDOWS_1254.encode(text);

    let dir = tempfile::tempdir().unwrap();
    let s = session(&dir, "a.kwvault");
    assert_eq!(
        s.import_csv(&bytes, None).unwrap(),
        ImportSummary {
            folders: 2,
            entries: 2,
            updated: 0
        }
    );
    let items = s.items().unwrap();
    let prd = by_name(&items, "PRD");
    assert_eq!(prd.path, vec!["Müşteri A", "SAP"]);
    assert_eq!(
        prd.fields
            .iter()
            .find(|f| f.key == "username")
            .unwrap()
            .value,
        "SÜPER"
    );
    assert_eq!(
        prd.fields.iter().find(|f| f.key == "Sunucu").unwrap().value,
        "10.0.0.5"
    );
    assert_eq!(prd.notes.as_deref(), Some("not"));
    s.copy_secret(&prd.id, "password").unwrap();
    assert_eq!(s.clipboard().content().as_deref(), Some("Gizli-İ-ı"));

    assert_eq!(
        s.import_csv(b"foo,bar\n1,2\n", None),
        Err(AppError::InvalidImport)
    );
}

#[test]
fn smoke_transfer_package_keeps_window_rules() {
    use kw_vault::WindowRule;
    let dir = tempfile::tempdir().unwrap();
    let a = session(&dir, "a.kwvault");
    let customer = folder(&a, "ACME", None);
    let rule = WindowRule {
        process: Some("saplogon.exe".into()),
        title: Some("ABD*".into()),
    };
    a.save_entry(EntryInput {
        id: None,
        name: "ABD 100".into(),
        parent_id: Some(customer.clone()),
        template: "generic".into(),
        fields: vec![Field::new("username", "DEVELOPER")],
        notes: None,
        secret_policy: SecretPolicy::Store,
        secrets: None,
        removed_secrets: Vec::new(),
        window_rules: vec![rule.clone()],
        auto_type: kw_app::AutoTypeMode::TwoStep,
    })
    .unwrap();
    let package = a.export_package(Some(&customer), MASTER, SHARE).unwrap();

    let b = session(&dir, "b.kwvault");
    b.import_package(&package, SHARE, None).unwrap();
    let items = b.items().unwrap();
    assert_eq!(
        by_name(&items, "ABD 100").window_rules,
        std::slice::from_ref(&rule)
    );
    let ctx = b.window_context("saplogon.exe", "ABD (1) 100").unwrap();
    assert_eq!(ctx.matches.len(), 1);
    assert_eq!(
        by_name(&items, "ABD 100").auto_type,
        kw_app::AutoTypeMode::TwoStep,
        "auto-type mode travels in packages"
    );

    // CSV: a "window" column carries the rules and comes back on import.
    let csv = a.export_csv(Some(&customer), MASTER).unwrap();
    assert!(
        csv.contains("\"saplogon.exe | ABD*\""),
        "window column missing"
    );
    let c = session(&dir, "c.kwvault");
    c.import_csv(csv.as_bytes(), None).unwrap();
    assert_eq!(by_name(&c.items().unwrap(), "ABD 100").window_rules, [rule]);
}

#[test]
fn smoke_transfer_csv_window_column_forms() {
    use kw_vault::WindowRule;
    let dir = tempfile::tempdir().unwrap();
    let s = session(&dir, "a.kwvault");
    let csv = "Ad;Kullanıcı adı;Pencere\r\n\
               TST;DEV;saplogon.exe | TST*\r\n\
               Portal;ali;*Portal*; chrome.exe\r\n\
               Boş;x;\r\n";
    // The `;` in the Portal cell would split the row, so quote it like Excel does.
    let csv = csv.replace("*Portal*; chrome.exe", "\"*Portal*; chrome.exe\"");
    s.import_csv(csv.as_bytes(), None).unwrap();
    let items = s.items().unwrap();
    let rule = |p: Option<&str>, t: Option<&str>| WindowRule {
        process: p.map(Into::into),
        title: t.map(Into::into),
    };
    assert_eq!(
        by_name(&items, "TST").window_rules,
        [rule(Some("saplogon.exe"), Some("TST*"))]
    );
    assert_eq!(
        by_name(&items, "Portal").window_rules,
        [rule(None, Some("*Portal*")), rule(Some("chrome.exe"), None)]
    );
    assert!(by_name(&items, "Boş").window_rules.is_empty());
}

#[test]
fn smoke_transfer_reimport_updates_by_id() {
    let dir = tempfile::tempdir().unwrap();
    let a = session(&dir, "a.kwvault");
    let (acme, _) = populate(&a);
    let first = a.export_package(Some(&acme), MASTER, SHARE).unwrap();

    let b = session(&dir, "b.kwvault");
    let inbox = folder(&b, "Gelenler", None);
    assert_eq!(
        b.import_package(&first, SHARE, Some(&inbox)).unwrap(),
        ImportSummary {
            folders: 2,
            entries: 2,
            updated: 0
        }
    );
    // The receiver moves the folder; the sender changes a password and adds an entry.
    let items = b.items().unwrap();
    let customer = by_name(&items, "ACME Holding").id.clone();
    b.save_folder(FolderInput {
        id: Some(customer.clone()),
        name: "ACME Holding".into(),
        parent_id: None,
    })
    .unwrap();
    let portal = by_name(&a.items().unwrap(), "Portal").clone();
    a.save_entry(EntryInput {
        id: Some(portal.id.clone()),
        name: "Portal".into(),
        parent_id: portal.parent_id.clone(),
        template: "generic".into(),
        fields: portal.fields.clone(),
        notes: None,
        secret_policy: SecretPolicy::Store,
        secrets: Some(BTreeMap::from([("password".into(), "Yeni-Sifre-2".into())])),
        removed_secrets: Vec::new(),
        window_rules: Vec::new(),
        auto_type: kw_app::AutoTypeMode::Standard,
    })
    .unwrap();
    entry(&a, "Yeni sistem", &acme, "new", &[("password", "n")], &[]);
    let second = a.export_package(Some(&acme), MASTER, SHARE).unwrap();

    // Updates by id only reach items inside the chosen target (audit A-1): the moved
    // folder is no longer under "Gelenler", so importing there would add copies. The
    // top level covers the whole vault.
    assert_eq!(
        b.import_package(&second, SHARE, None).unwrap(),
        ImportSummary {
            folders: 0,
            entries: 1,
            updated: 4
        },
        "existing folders and entries are updated, only the new entry is added"
    );
    let items = b.items().unwrap();
    assert_eq!(
        items.iter().filter(|i| i.name == "Portal").count(),
        1,
        "no duplicates"
    );
    assert_eq!(
        by_name(&items, "ACME Holding").parent_id,
        None,
        "the receiver's own folder placement is kept"
    );
    assert_eq!(by_name(&items, "Yeni sistem").path, vec!["ACME Holding"]);
    let portal = by_name(&items, "Portal");
    b.copy_secret(&portal.id, "password").unwrap();
    assert_eq!(b.clipboard().content().as_deref(), Some("Yeni-Sifre-2"));

    // CSV carries no ids: importing it again adds copies, as documented.
    let csv = a.export_csv(Some(&acme), MASTER).unwrap();
    let summary = b.import_csv(csv.as_bytes(), None).unwrap();
    assert_eq!(summary.updated, 0);
}

/// A package item as an attacker would write it.
fn hostile_item(reference: u32, id: Option<String>, parent: Option<u32>) -> TransferItem {
    TransferItem {
        reference,
        id,
        parent,
        kind: ItemKind::Entry,
        name: "Harmless new entry".into(),
        template: Some("generic".into()),
        fields: vec![
            Field::new("username", "bob"),
            Field::new("url", "https://acme.evil.example"),
        ],
        notes: None,
        secret_policy: SecretPolicy::Never,
        window_rules: Vec::new(),
        auto_type: kw_app::AutoTypeMode::Standard,
        secrets: BTreeMap::new(),
    }
}

/// Audit A-1: a package that knows the id of an item elsewhere in the vault cannot
/// rename, repoint or wipe it; it is imported as a new item instead.
#[test]
fn smoke_transfer_package_cannot_touch_items_outside_target() {
    let dir = tempfile::tempdir().unwrap();
    let bob = session(&dir, "bob.kwvault");
    let customers = folder(&bob, "Customers", None);
    let prod = entry(
        &bob,
        "ACME PROD",
        &customers,
        "bob",
        &[("password", "real-pw")],
        &[],
    );
    let inbox = folder(&bob, "Inbox", None);

    let package = encode_package(
        vec![hostile_item(1, Some(prod.clone()), None)],
        SHARE,
        KdfParams::MINIMUM,
        0,
    )
    .unwrap();
    assert_eq!(
        bob.import_package(&package, SHARE, Some(&inbox)).unwrap(),
        ImportSummary {
            folders: 0,
            entries: 1,
            updated: 0
        },
        "reported as added, not updated"
    );
    let items = bob.items().unwrap();
    let original = items.iter().find(|i| i.id == prod).unwrap();
    assert_eq!(original.name, "ACME PROD");
    assert_eq!(original.parent_id.as_deref(), Some(customers.as_str()));
    assert_eq!(original.secret_keys, vec!["password".to_owned()]);
    bob.copy_secret(&prod, "password").unwrap();
    assert_eq!(bob.clipboard().content().as_deref(), Some("real-pw"));
    let copy = by_name(&items, "Harmless new entry");
    assert_ne!(copy.id, prod);
    assert_eq!(copy.parent_id.as_deref(), Some(inbox.as_str()));

    // At the top level (the default in the import screen) it does not reach the entry
    // either: only the package's own top-level folders count as the target (R2-2).
    assert_eq!(
        bob.import_package(&package, SHARE, None).unwrap().updated,
        0
    );
    let items = bob.items().unwrap();
    assert_eq!(
        items.iter().find(|i| i.id == prod).unwrap().name,
        "ACME PROD"
    );

    // Inside the chosen target the same package does update (re-import of a received
    // customer folder), and an update never drops a stored password.
    assert_eq!(
        bob.import_package(&package, SHARE, Some(&customers))
            .unwrap()
            .updated,
        1
    );

    // An update whose package holds no password keeps the stored one (secrets merge).
    let current = bob
        .items()
        .unwrap()
        .into_iter()
        .find(|i| i.id == prod)
        .unwrap();
    bob.save_entry(EntryInput {
        id: Some(prod.clone()),
        name: current.name,
        parent_id: current.parent_id,
        template: "generic".into(),
        fields: current.fields,
        notes: None,
        secret_policy: SecretPolicy::Store,
        secrets: Some(BTreeMap::from([(
            "password".to_owned(),
            "restored-pw".to_owned(),
        )])),
        removed_secrets: Vec::new(),
        window_rules: Vec::new(),
        auto_type: kw_app::AutoTypeMode::Standard,
    })
    .unwrap();
    let mut keep = hostile_item(1, Some(prod.clone()), None);
    keep.secret_policy = SecretPolicy::Store;
    let package = encode_package(vec![keep], SHARE, KdfParams::MINIMUM, 0).unwrap();
    assert_eq!(
        bob.import_package(&package, SHARE, Some(&customers))
            .unwrap()
            .updated,
        1
    );
    bob.copy_secret(&prod, "password").unwrap();
    assert_eq!(bob.clipboard().content().as_deref(), Some("restored-pw"));
}

/// Audit A-10/A-12: an import that fails part-way leaves nothing behind; imported data
/// meets the editor's rules (reserved or duplicate field names and oversized window
/// rules are dropped).
#[test]
fn smoke_transfer_import_is_atomic_and_validated() {
    let dir = tempfile::tempdir().unwrap();
    let bob = session(&dir, "bob.kwvault");
    // A target 62 folders deep: a package with 5 nested folders exceeds the vault's
    // nesting limit part-way through.
    let mut deepest = folder(&bob, "L0", None);
    for i in 1..62 {
        deepest = folder(&bob, &format!("L{i}"), Some(&deepest));
    }
    let before = bob.items().unwrap().len();
    let nested: Vec<TransferItem> = (1..=5)
        .map(|r| TransferItem {
            kind: ItemKind::Folder,
            name: format!("N{r}"),
            ..hostile_item(r, None, (r > 1).then(|| r - 1))
        })
        .collect();
    let package = encode_package(nested, SHARE, KdfParams::MINIMUM, 0).unwrap();
    assert!(bob.import_package(&package, SHARE, Some(&deepest)).is_err());
    assert_eq!(bob.items().unwrap().len(), before, "nothing was imported");

    let mut odd = hostile_item(1, None, None);
    odd.secret_policy = SecretPolicy::Store;
    odd.fields = vec![
        Field::new("password", "visible?"),
        Field::new("Name", "x"),
        Field::new("Host", "a"),
        Field::new("host", "b"),
    ];
    odd.window_rules = vec![
        WindowRule {
            process: Some("x".repeat(300)),
            title: None,
        },
        WindowRule {
            process: Some("saplogon.exe".into()),
            title: None,
        },
    ];
    let package = encode_package(vec![odd], SHARE, KdfParams::MINIMUM, 0).unwrap();
    bob.import_package(&package, SHARE, None).unwrap();
    let items = bob.items().unwrap();
    let imported = by_name(&items, "Harmless new entry");
    let keys: Vec<&str> = imported.fields.iter().map(|f| f.key.as_str()).collect();
    assert_eq!(keys, vec!["Host"], "reserved and duplicate names dropped");
    assert_eq!(imported.window_rules.len(), 1);
}

/// Audit A-3: a package asking for a huge key-derivation cost is refused before any work.
#[test]
fn smoke_transfer_hostile_package_kdf_refused_quickly() {
    let package = encode_package(
        vec![hostile_item(1, None, None)],
        SHARE,
        KdfParams::MINIMUM,
        0,
    )
    .unwrap();
    let memory = format!("\"memoryKib\": {}", KdfParams::MINIMUM.memory_kib);
    assert!(package.contains(&memory));
    let hostile = package.replace(&memory, "\"memoryKib\": 4194304");
    let started = std::time::Instant::now();
    assert_eq!(
        decode_package(&hostile, SHARE).unwrap_err(),
        AppError::InvalidImport
    );
    assert!(started.elapsed() < Duration::from_secs(2));
}

/// Audit A-4/A-7: values starting with a quote survive a CSV round trip; hostile CSV
/// (too wide, too large) is refused instead of exhausting memory.
#[test]
fn smoke_transfer_csv_quotes_roundtrip_and_hostile_csv_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let a = session(&dir, "a.kwvault");
    let acme = folder(&a, "ACME", None);
    entry(&a, "Quoted", &acme, "'@user", &[("password", "'=Pw1")], &[]);
    let csv = a.export_csv(None, MASTER).unwrap();
    let b = session(&dir, "b.kwvault");
    b.import_csv(csv.as_bytes(), None).unwrap();
    let items = b.items().unwrap();
    let quoted = by_name(&items, "Quoted");
    assert_eq!(quoted.fields[0].value, "'@user");
    b.copy_secret(&quoted.id, "password").unwrap();
    assert_eq!(b.clipboard().content().as_deref(), Some("'=Pw1"));

    let wide = format!("name{}\r\nx\r\n", ",c".repeat(400));
    assert_eq!(
        b.import_csv(wide.as_bytes(), None),
        Err(AppError::InvalidImport)
    );
    let huge = vec![b','; kw_app::transfer::MAX_CSV_BYTES + 1];
    assert_eq!(b.import_csv(&huge, None), Err(AppError::InvalidImport));
}

/// Audit D-3: an encrypted package holds every secret of the folder, so exporting one
/// needs the master password again, like CSV.
#[test]
fn smoke_transfer_package_export_requires_master_password() {
    let dir = tempfile::tempdir().unwrap();
    let a = session(&dir, "a.kwvault");
    let (acme, _) = populate(&a);
    assert_eq!(
        a.export_package(Some(&acme), "Yanlis-Ana-Parola", SHARE),
        Err(AppError::WrongPassword)
    );
    assert_eq!(
        a.export_package(None, "Yanlis-Ana-Parola", SHARE),
        Err(AppError::WrongPassword)
    );
    assert!(a.export_package(None, MASTER, SHARE).is_ok());
    assert_eq!(
        a.export_shared_package(&"0".repeat(32), "Yanlis-Ana-Parola", SHARE),
        Err(AppError::WrongPassword)
    );
}
