use deadbolt_core::webauthn;

use super::test_session;
use crate::{
    MobileError, MobileImportCredential, MobileImportDrop, MobileImportItem, MobileImportReport,
    MobileItemDetail, MobileSession, mobile_preview_import,
};

fn item(title: &str, urls: &[&str], credentials: Vec<MobileImportCredential>) -> MobileImportItem {
    MobileImportItem {
        title: title.into(),
        urls: urls.iter().map(|u| (*u).into()).collect(),
        tags: Vec::new(),
        favorite: false,
        created_unix: 0,
        credentials,
    }
}

fn login(username: &str, password: &str) -> MobileImportCredential {
    MobileImportCredential::Login {
        username: Some(username.into()),
        password: Some(password.into()),
    }
}

fn totp(username: Option<&str>) -> MobileImportCredential {
    MobileImportCredential::Totp {
        secret: b"12345678901234567890".to_vec(),
        algorithm: "SHA1".into(),
        digits: 6,
        period: 30,
        username: username.map(Into::into),
        issuer: None,
    }
}

fn passkey(rp_id: &str, private_key: Vec<u8>) -> (MobileImportCredential, Vec<u8>) {
    let generated = webauthn::generate().unwrap();
    let credential = MobileImportCredential::Passkey {
        rp_id: rp_id.into(),
        credential_id: generated.credential_id.clone(),
        user_handle: b"user-1".to_vec(),
        username: "sam@example.com".into(),
        display_name: "Sam".into(),
        private_key: if private_key.is_empty() {
            generated.private_key.to_vec()
        } else {
            private_key
        },
        extensions: false,
    };
    (credential, generated.credential_id)
}

fn field<'a>(detail: &'a MobileItemDetail, name: &str) -> Option<&'a str> {
    detail
        .fields
        .iter()
        .find(|f| f.name == name)
        .map(|f| f.value.as_str())
}

fn items_of(session: &MobileSession, kind: &str) -> Vec<MobileItemDetail> {
    session
        .list_items(
            None,
            Vec::new(),
            Some(kind.into()),
            Vec::new(),
            false,
            false,
        )
        .unwrap()
        .into_iter()
        .map(|s| session.get_item(None, s.id, false).unwrap())
        .collect()
}

fn counts(r: &MobileImportReport) -> (u32, u32, u32, u32, u32) {
    let c = r.imported;
    (c.logins, c.passkeys, c.notes, c.codes, r.duplicates)
}

#[test]
fn imports_passkeys_logins_codes_and_notes_once() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    let created = session.create_vault("personal".into()).unwrap();
    let (key, credential_id) = passkey("Example.com", Vec::new());
    let export = vec![
        item(
            "Example",
            &[
                "https://example.com/login",
                "example.org",
                "https://example.com/login",
            ],
            vec![login("sam", "hunter22"), totp(Some("sam")), key],
        ),
        item("Bank", &["https://bank.test"], vec![totp(None)]),
        item(
            "Door codes",
            &[],
            vec![MobileImportCredential::Note {
                text: "front 1234".into(),
            }],
        ),
    ];

    let preview = mobile_preview_import(export.clone());
    let report = session.import_credentials(None, export.clone()).unwrap();
    assert_eq!(preview.ready, report.imported);
    assert!(preview.dropped.is_empty());
    assert_eq!(report.vault_id, created.vault.id);
    assert_eq!(counts(&report), (2, 1, 1, 2, 0));
    assert!(report.dropped.is_empty());

    let logins = items_of(&session, "login");
    let example = logins
        .iter()
        .find(|l| l.name.as_deref() == Some("Example"))
        .unwrap();
    assert_eq!(field(example, "username"), Some("sam"));
    assert_eq!(field(example, "password"), Some("hunter22"));
    assert_eq!(field(example, "url"), Some("https://example.com/login"));
    assert_eq!(field(example, "url-2"), Some("https://example.org"));
    assert_eq!(field(example, "url-3"), None);
    assert!(
        field(example, "otp")
            .unwrap()
            .starts_with("otpauth://totp/")
    );
    let bank = logins
        .iter()
        .find(|l| l.name.as_deref() == Some("Bank"))
        .unwrap();
    assert!(bank.has_totp);
    assert_eq!(field(bank, "password"), None);

    let keys = items_of(&session, "passkey");
    assert_eq!(keys.len(), 1);
    let key = &keys[0];
    assert_eq!(field(key, "rp-id"), Some("example.com"));
    assert_eq!(
        field(key, "credential-id"),
        Some(webauthn::b64(&credential_id).as_str())
    );
    assert_eq!(
        field(key, "user-handle"),
        Some(webauthn::b64(b"user-1").as_str())
    );
    assert_eq!(field(key, "username"), Some("sam@example.com"));
    assert_eq!(field(key, "display-name"), Some("Sam"));
    assert_eq!(field(key, "private-key"), None, "never handed to Swift");
    assert_eq!(
        field(key, "unconfirmed"),
        None,
        "imported passkeys are known-good"
    );
    let summary = session
        .list_items(
            None,
            Vec::new(),
            Some("passkey".into()),
            Vec::new(),
            false,
            false,
        )
        .unwrap();
    assert!(!summary[0].unconfirmed);

    let notes = items_of(&session, "note");
    assert_eq!(notes[0].name.as_deref(), Some("Door codes"));
    assert_eq!(field(&notes[0], "notes"), Some("front 1234"));

    let identities = session.list_autofill_identities().unwrap();
    assert!(identities.iter().any(|i| i.kind == "passkey"
        && i.rp_id.as_deref() == Some("example.com")
        && i.credential_id.as_deref() == Some(credential_id.as_slice())));
    assert!(
        identities.iter().any(|i| i.kind == "login"
            && i.has_password
            && i.domains.contains(&"example.com".into()))
    );

    let again = session.import_credentials(None, export).unwrap();
    assert_eq!(counts(&again), (0, 0, 0, 0, 4));
    assert_eq!(items_of(&session, "login").len(), 2);
    assert_eq!(items_of(&session, "passkey").len(), 1);
}

#[test]
fn a_deleted_passkey_is_never_imported_again() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    session.create_vault("personal".into()).unwrap();
    let (key, _) = passkey("example.com", Vec::new());
    let export = vec![item("Example", &[], vec![key])];
    assert_eq!(
        session
            .import_credentials(None, export.clone())
            .unwrap()
            .imported
            .passkeys,
        1
    );
    let id = items_of(&session, "passkey")[0].id.clone();
    session.delete_item(None, id).unwrap();

    let again = session.import_credentials(None, export).unwrap();
    assert_eq!(counts(&again), (0, 0, 0, 0, 1));
    assert!(items_of(&session, "passkey").is_empty());
}

#[test]
fn credentials_deadbolt_cant_hold_are_counted_not_written() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    session.create_vault("personal".into()).unwrap();
    let ed25519_pkcs8 = [
        &[
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ][..],
        &[7u8; 32],
    ]
    .concat();
    let (unsupported, _) = passkey("example.com", ed25519_pkcs8);
    let (garbage, _) = passkey("example.com", vec![1, 2, 3]);
    let (bad_rp, _) = passkey("192.168.1.1", Vec::new());
    let (mut with_prf, _) = passkey("example.com", Vec::new());
    if let MobileImportCredential::Passkey { extensions, .. } = &mut with_prf {
        *extensions = true;
    }
    let bad_otp = MobileImportCredential::Totp {
        secret: b"12345678901234567890".to_vec(),
        algorithm: "MD5".into(),
        digits: 6,
        period: 30,
        username: None,
        issuer: None,
    };
    let export = vec![
        item(
            "Mixed",
            &["not a url"],
            vec![unsupported, garbage, bad_rp, with_prf, bad_otp],
        ),
        item(
            "Card",
            &[],
            vec![
                MobileImportCredential::Unsupported {
                    kind: "credit-card".into(),
                },
                MobileImportCredential::Unsupported {
                    kind: "credit-card".into(),
                },
                MobileImportCredential::Unsupported {
                    kind: "something-new".into(),
                },
            ],
        ),
    ];

    let preview = mobile_preview_import(export.clone());
    let report = session.import_credentials(None, export).unwrap();
    assert_eq!(counts(&report), (0, 0, 0, 0, 0));
    assert_eq!(preview.ready, report.imported);
    assert_eq!(preview.dropped, report.dropped);
    let dropped = |reason: &str| {
        report
            .dropped
            .iter()
            .find(|d| d.reason == reason)
            .map(|d: &MobileImportDrop| d.count)
    };
    assert_eq!(
        dropped("passkey with an unsupported algorithm (requires ECDSA P-256)"),
        Some(1)
    );
    assert_eq!(dropped("invalid or incomplete passkeys"), Some(2));
    assert_eq!(
        dropped("passkey with PRF or large-blob data Deadbolt can't keep"),
        Some(1)
    );
    assert_eq!(
        dropped("one-time code that isn't a supported TOTP"),
        Some(1)
    );
    assert_eq!(dropped("payment cards"), Some(2));
    assert_eq!(dropped("website that isn't an absolute URL"), Some(1));
    assert_eq!(
        dropped("credential of a type Deadbolt can't import"),
        Some(1)
    );
    assert!(items_of(&session, "passkey").is_empty());
    assert!(items_of(&session, "login").is_empty());
}

#[test]
fn codes_go_to_the_login_they_belong_to() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    session.create_vault("personal".into()).unwrap();
    let export = vec![item(
        "Work",
        &["https://work.test"],
        vec![
            login("alice", "one-password"),
            login("bob", "two-password"),
            totp(Some("bob")),
            totp(Some("carol")),
            MobileImportCredential::Note {
                text: "shared desk".into(),
            },
        ],
    )];
    let report = session.import_credentials(None, export).unwrap();
    assert_eq!(counts(&report), (3, 0, 0, 2, 0));
    let logins = items_of(&session, "login");
    let by_user = |u: &str| {
        logins
            .iter()
            .find(|l| field(l, "username") == Some(u))
            .unwrap()
    };
    assert!(!by_user("alice").has_totp);
    assert!(by_user("bob").has_totp);
    let carol = by_user("carol");
    assert!(carol.has_totp);
    assert_eq!(field(carol, "password"), None);
    assert!(
        logins
            .iter()
            .all(|l| field(l, "notes") == Some("shared desk")
                && field(l, "url") == Some("https://work.test"))
    );
}

#[test]
fn imports_into_the_vault_asked_for_and_needs_an_unlocked_session() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    session.create_vault("personal".into()).unwrap();
    let work = session.create_vault("work".into()).unwrap();
    let export = vec![item("Example", &[], vec![login("sam", "hunter22")])];
    let report = session
        .import_credentials(Some(work.vault.id.clone()), export.clone())
        .unwrap();
    assert_eq!(report.vault_id, work.vault.id);
    assert!(
        items_of(&session, "login").is_empty(),
        "not the default vault"
    );
    assert!(matches!(
        session.import_credentials(Some("nope".into()), export.clone()),
        Err(MobileError::NotFound { .. } | MobileError::InvalidInput { .. })
    ));
    session.lock();
    assert!(matches!(
        session.import_credentials(None, export),
        Err(MobileError::Locked)
    ));
}

#[test]
fn an_export_without_websites_matches_logins_already_saved() {
    let dir = tempfile::tempdir().unwrap();
    let session = test_session(dir.path(), "iPhone");
    session.create_vault("personal".into()).unwrap();
    session
        .import_credentials(
            None,
            vec![
                item("Costco", &["https://signin.costco.com"], vec![login("sam", "pw-1")]),
                item("Coinbase", &["https://coinbase.com"], vec![login("sam", "pw-2")]),
            ],
        )
        .unwrap();

    let (pk, _) = passkey("signin.costco.com", Vec::new());
    let username_only = MobileImportCredential::Login {
        username: Some("sam".into()),
        password: None,
    };
    let (shell_pk, _) = passkey("accounts.example.com", Vec::new());
    let report = session
        .import_credentials(
            None,
            vec![
                item("signin.costco.com", &[], vec![login("sam", "pw-1"), pk]),
                item("coinbase.com", &[], vec![login("sam", "pw-2")]),
                item("Example", &[], vec![username_only, shell_pk]),
                item("Notes app", &[], vec![login("sam", "pw-3")]),
            ],
        )
        .unwrap();
    assert_eq!(counts(&report), (1, 2, 0, 0, 2));
    let notes_app = items_of(&session, "login")
        .into_iter()
        .find(|l| field(l, "password") == Some("pw-3"))
        .unwrap();
    assert_eq!(field(&notes_app, "url"), None);
}
