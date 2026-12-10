//! Credential Exchange (CXF) import: the items iOS hands `Deadbolt.app`
//! from another app's export (`ASCredentialImportManager`), written to one
//! vault as passkeys, logins (with their one-time codes) and secure notes.
//!
//! Every credential is validated before one transaction writes them all.
//! Items the vault already holds are skipped as duplicates, by the same key
//! the desktop's importer uses, and passkeys also by any deleted copy, so
//! importing the same export again changes nothing. Nothing here logs a
//! value: what's left out is only counted.

use std::collections::{BTreeMap, BTreeSet};

use deadbolt_core::item::import_key::{Key, key};
use deadbolt_core::item::{check_create_with, check_field, check_new_value};
use deadbolt_core::{DataOp, Field, FieldType, listing, passkeys, schema, site, tag, webauthn};
use deadbolt_engine::clock::utc_date;
use p256::pkcs8::{DecodePrivateKey, PrivateKeyInfoRef};
use zeroize::Zeroizing;

use super::drain::clean_title;
use super::{MobileSession, resolve_now};
use crate::types::*;

/// WebAuthn's longest credential id.
const MAX_CREDENTIAL_ID: usize = 1023;
const MAX_TOTP_SECRET: usize = 128;

type Reason = (&'static str, &'static str);

const UNSUPPORTED_KEY: Reason = (
    "passkey with an unsupported algorithm (requires ECDSA P-256)",
    "passkeys with an unsupported algorithm (requires ECDSA P-256)",
);
const BAD_PASSKEY: Reason = (
    "invalid or incomplete passkey",
    "invalid or incomplete passkeys",
);
const EXTENSIONS: Reason = (
    "passkey with PRF or large-blob data Deadbolt can't keep",
    "passkeys with PRF or large-blob data Deadbolt can't keep",
);
const BAD_OTP: Reason = (
    "one-time code that isn't a supported TOTP",
    "one-time codes that aren't supported TOTPs",
);
const BAD_URL: Reason = (
    "website that isn't an absolute URL",
    "websites that aren't absolute URLs",
);
const INVALID: Reason = (
    "item that could not be imported",
    "items that could not be imported",
);

/// What Deadbolt has no item for yet, by CXF credential type.
fn unsupported(kind: &str) -> Reason {
    match kind {
        "address" => ("address", "addresses"),
        "api-key" => ("API key", "API keys"),
        "credit-card" => ("payment card", "payment cards"),
        "custom-fields" => ("set of custom fields", "sets of custom fields"),
        "drivers-license" => ("driver's license", "driver's licenses"),
        "identity-document" => ("identity document", "identity documents"),
        "item-reference" => ("linked item reference", "linked item references"),
        "passport" => ("passport", "passports"),
        "person-name" => ("name", "names"),
        "ssh-key" => ("SSH key", "SSH keys"),
        "wifi" => ("Wi-Fi network", "Wi-Fi networks"),
        _ => (
            "credential of a type Deadbolt can't import",
            "credentials of types Deadbolt can't import",
        ),
    }
}

/// An item ready to create, already checked against its type's rules.
pub(crate) struct Planned {
    pub(crate) kind: &'static str,
    pub(crate) name: Option<String>,
    pub(crate) fields: BTreeMap<String, Field>,
    pub(crate) favorite: bool,
    pub(crate) tags: BTreeSet<String>,
}

impl Planned {
    fn count(&self, counts: &mut MobileImportCounts) {
        match self.kind {
            "passkey" => counts.passkeys += 1,
            "note" => counts.notes += 1,
            _ => {
                counts.logins += 1;
                counts.codes += u32::from(self.fields.contains_key("otp"));
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct Tally {
    pub(crate) dropped: BTreeMap<Reason, u32>,
}

impl Tally {
    fn drop_one(&mut self, reason: Reason) {
        *self.dropped.entry(reason).or_default() += 1;
    }

    fn report(self) -> Vec<MobileImportDrop> {
        self.dropped
            .into_iter()
            .map(|((one, many), count)| MobileImportDrop {
                reason: if count == 1 { one } else { many }.to_owned(),
                count,
            })
            .collect()
    }
}

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobileSession {
    /// Imports a CXF export's items into `vault` (the default vault when
    /// `None`) in one transaction. Duplicates of items already there are
    /// skipped; credentials Deadbolt can't hold are counted in `dropped`.
    pub fn import_credentials(
        &self,
        vault: Option<String>,
        items: Vec<MobileImportItem>,
    ) -> Result<MobileImportReport> {
        let mut s = self.lock_inner()?;
        let vid = s
            .engine
            .resolve(vault.as_deref())
            .map_err(MobileError::from_anyhow)?;
        let today = s.engine.today();
        let mut tally = Tally::default();
        let planned: Vec<Planned> = items
            .into_iter()
            .flat_map(|item| plan_item(item, &today, &mut tally))
            .collect();

        let v = s.engine.vault(&vid);
        let mut seen: BTreeSet<Key> = v
            .iter_items_without_files()
            .filter_map(|i| key(&i.kind, i.name.as_deref(), &i.fields))
            .collect();
        seen.extend(
            v.deleted_without_files()
                .into_iter()
                .filter(|d| d.item.kind == "passkey")
                .filter_map(|d| key(&d.item.kind, d.item.name.as_deref(), &d.item.fields)),
        );

        let mut imported = MobileImportCounts::default();
        let mut duplicates = 0;
        let mut creates = Vec::new();
        for p in planned {
            if key(p.kind, p.name.as_deref(), &p.fields).is_some_and(|k| !seen.insert(k)) {
                duplicates += 1;
                continue;
            }
            p.count(&mut imported);
            creates.push(DataOp::create_with(
                p.kind, p.name, p.fields, None, p.favorite, p.tags,
            ));
        }
        if !creates.is_empty() {
            s.engine
                .update(vid, |v, a| Ok(v.create_items(a, creates)?))
                .map_err(MobileError::from_anyhow)?;
        }
        Ok(MobileImportReport {
            vault_id: vid.to_string(),
            imported,
            duplicates,
            dropped: tally.report(),
        })
    }
}

/// What importing `items` would write and leave out, for the review shown
/// before a vault is picked: duplicates are only known once it is. Needs no
/// unlocked session.
#[cfg_attr(feature = "ffi", uniffi::export)]
pub fn mobile_preview_import(items: Vec<MobileImportItem>) -> MobileImportPreview {
    let today = utc_date(resolve_now(0));
    let mut tally = Tally::default();
    let mut ready = MobileImportCounts::default();
    for planned in items
        .into_iter()
        .flat_map(|item| plan_item(item, &today, &mut tally))
    {
        planned.count(&mut ready);
    }
    MobileImportPreview {
        ready,
        dropped: tally.report(),
    }
}

/// One CXF item as the items to create: a login per username and password
/// (each with the item's websites and notes, and a one-time code that
/// matches it), a login per one-time code left over, a passkey per passkey,
/// and a secure note when the item holds only notes.
pub(crate) fn plan_item(item: MobileImportItem, today: &str, tally: &mut Tally) -> Vec<Planned> {
    let MobileImportItem {
        title,
        urls,
        tags,
        favorite,
        created_unix,
        credentials,
    } = item;
    let name = clean_title(Some(title));
    let tags = tag::import_tags(tags);
    let created = if created_unix > 0 {
        utc_date(created_unix)
    } else {
        today.to_owned()
    };
    let mut logins: Vec<BTreeMap<String, Field>> = Vec::new();
    let mut codes: Vec<(Option<String>, Zeroizing<String>)> = Vec::new();
    let mut notes: Vec<Zeroizing<String>> = Vec::new();
    let mut rp_ids: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for credential in credentials {
        match credential {
            MobileImportCredential::Login { username, password } => {
                let username = username.map(Zeroizing::new);
                let password = password.map(Zeroizing::new);
                let mut fields = BTreeMap::new();
                put(
                    &mut fields,
                    "username",
                    FieldType::Text,
                    username.as_ref().map(|u| u.as_str()),
                );
                put(
                    &mut fields,
                    "password",
                    FieldType::Secret,
                    password.as_ref().map(|p| p.as_str()),
                );
                if !fields.is_empty() {
                    logins.push(fields);
                }
            }
            MobileImportCredential::Passkey {
                rp_id,
                credential_id,
                user_handle,
                username,
                display_name,
                private_key,
                extensions,
            } => {
                let private_key = Zeroizing::new(private_key);
                rp_ids.push(rp_id.clone());
                if extensions {
                    tally.drop_one(EXTENSIONS);
                    continue;
                }
                match passkey_fields(
                    &rp_id,
                    &credential_id,
                    &user_handle,
                    &private_key,
                    &username,
                    &display_name,
                    &created,
                ) {
                    Ok(fields) => out.push(Planned {
                        kind: "passkey",
                        name: name.clone(),
                        fields,
                        favorite,
                        tags: tags.clone(),
                    }),
                    Err(reason) => tally.drop_one(reason),
                }
            }
            MobileImportCredential::Totp {
                secret,
                algorithm,
                digits,
                period,
                username,
                issuer,
            } => {
                let secret = Zeroizing::new(secret);
                let issuer = issuer.or_else(|| name.clone());
                match otp_uri(&secret, &algorithm, digits, period, issuer.as_deref()) {
                    Some(uri) => codes.push((username.filter(|u| !u.trim().is_empty()), uri)),
                    None => tally.drop_one(BAD_OTP),
                }
            }
            MobileImportCredential::Note { text } => {
                let text = Zeroizing::new(text);
                if !text.trim().is_empty() {
                    notes.push(text);
                }
            }
            MobileImportCredential::Unsupported { kind } => tally.drop_one(unsupported(&kind)),
        }
    }

    let websites = if urls.iter().any(|u| !u.trim().is_empty()) {
        url_fields(urls, tally)
    } else {
        url_fields(fallback_sites(&rp_ids, name.as_deref()), &mut Tally::default())
    };
    if !rp_ids.is_empty() {
        logins.retain(|l| l.contains_key("password"));
    }

    let user_of = |l: &BTreeMap<String, Field>| l.get("username").map(|f| f.value.to_string());
    for (username, uri) in codes {
        let only = logins.len() == 1;
        let free = |l: &BTreeMap<String, Field>| !l.contains_key("otp");
        let same_user = username.as_ref().and_then(|u| {
            logins
                .iter()
                .position(|l| free(l) && user_of(l).as_deref() == Some(u.as_str()))
        });
        let fits = same_user.or_else(|| {
            logins
                .iter()
                .position(|l| free(l) && (only || username.is_none() || user_of(l).is_none()))
        });
        match fits {
            Some(at) => put(&mut logins[at], "otp", FieldType::Otp, Some(&uri)),
            None => {
                let mut fields = BTreeMap::new();
                put(
                    &mut fields,
                    "username",
                    FieldType::Text,
                    username.as_deref(),
                );
                put(&mut fields, "otp", FieldType::Otp, Some(&uri));
                logins.push(fields);
            }
        }
    }

    let notes = Zeroizing::new(
        notes
            .iter()
            .map(|n| n.trim())
            .collect::<Vec<_>>()
            .join("\n\n"),
    );
    let notes = (!notes.is_empty()).then_some(notes.as_str());
    if logins.is_empty() {
        if let Some(text) = notes {
            let mut fields = BTreeMap::new();
            put(&mut fields, "notes", FieldType::Secret, Some(text));
            finish(&mut out, "note", name, fields, favorite, tags, tally);
        }
        return out;
    }
    for mut fields in logins {
        put(&mut fields, "notes", FieldType::Note, notes);
        for (field, value) in &websites {
            fields.insert(field.clone(), value.clone());
        }
        finish(
            &mut out,
            "login",
            name.clone(),
            fields,
            favorite,
            tags.clone(),
            tally,
        );
    }
    out
}

/// Websites for an item exported without any (Apple Passwords leaves them
/// out): its passkeys' relying parties, else a title that is a bare host.
fn fallback_sites(rp_ids: &[String], title: Option<&str>) -> Vec<String> {
    if !rp_ids.is_empty() {
        return rp_ids.iter().map(|rp| format!("https://{rp}")).collect();
    }
    title
        .map(str::trim)
        .filter(|t| t.contains('.') && !t.contains(char::is_whitespace))
        .and_then(|t| {
            let parsed = url::Url::parse(&format!("https://{t}")).ok()?;
            (parsed.host_str()? == t.to_ascii_lowercase() && parsed.path() == "/")
                .then(|| format!("https://{t}"))
        })
        .into_iter()
        .collect()
}

fn put(fields: &mut BTreeMap<String, Field>, name: &str, kind: FieldType, value: Option<&str>) {
    if let Some(value) = value.filter(|v| !v.trim().is_empty()) {
        fields.insert(name.into(), Field::new(kind, value.to_owned()));
    }
}

fn finish(
    out: &mut Vec<Planned>,
    kind: &'static str,
    name: Option<String>,
    fields: BTreeMap<String, Field>,
    favorite: bool,
    tags: BTreeSet<String>,
    tally: &mut Tally,
) {
    let valid = fields
        .iter()
        .all(|(field, value)| check_new_value(field, value).is_ok())
        && check_create_with(kind, name.as_deref(), &fields, None, &tags).is_ok();
    if valid {
        out.push(Planned {
            kind,
            name,
            fields,
            favorite,
            tags,
        });
    } else {
        tally.drop_one(INVALID);
    }
}

/// The first absolute URL as `url`, the others as `url-2`, `url-3`, ...;
/// each once.
#[expect(clippy::expect_used, reason = "login is a built-in schema")]
fn url_fields(urls: Vec<String>, tally: &mut Tally) -> Vec<(String, Field)> {
    let login = schema("login").expect("built-in type");
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in urls {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        let field = Field::new(FieldType::Url, listing::with_scheme(raw.to_owned()));
        if check_field(login, "url", &field).is_err() || url::Url::parse(&field.value).is_err() {
            tally.drop_one(BAD_URL);
            continue;
        }
        if !seen.insert(field.value.to_string()) {
            continue;
        }
        let name = match out.len() {
            0 => "url".to_owned(),
            n => format!("url-{}", n + 1),
        };
        out.push((name, field));
    }
    out
}

/// A passkey's fields, checked the way the desktop's Bitwarden importer
/// checks one: a valid relying party, credential id and user handle, and a
/// P-256 key that attests.
fn passkey_fields(
    rp_id: &str,
    credential_id: &[u8],
    user_handle: &[u8],
    private_key: &[u8],
    username: &str,
    display_name: &str,
    created: &str,
) -> Result<BTreeMap<String, Field>, Reason> {
    if p256::SecretKey::from_pkcs8_der(private_key).is_err() {
        return Err(if PrivateKeyInfoRef::try_from(private_key).is_ok() {
            UNSUPPORTED_KEY
        } else {
            BAD_PASSKEY
        });
    }
    let rp = site::valid_rp_id(rp_id.trim()).map_err(|_| BAD_PASSKEY)?;
    if credential_id.is_empty() || credential_id.len() > MAX_CREDENTIAL_ID {
        return Err(BAD_PASSKEY);
    }
    let handle = webauthn::b64(user_handle);
    webauthn::user_handle(&handle).map_err(|_| BAD_PASSKEY)?;
    webauthn::attest(&rp, credential_id, private_key, false).map_err(|_| BAD_PASSKEY)?;
    let mut fields = BTreeMap::new();
    put(&mut fields, "rp-id", FieldType::Text, Some(&rp));
    put(
        &mut fields,
        "credential-id",
        FieldType::Text,
        Some(&webauthn::b64(credential_id)),
    );
    put(&mut fields, "user-handle", FieldType::Text, Some(&handle));
    let key = Zeroizing::new(webauthn::b64(private_key));
    put(&mut fields, "private-key", FieldType::Secret, Some(&key));
    put(
        &mut fields,
        "username",
        FieldType::Text,
        Some(&passkeys::user_text(username)),
    );
    put(
        &mut fields,
        "display-name",
        FieldType::Text,
        Some(&passkeys::user_text(display_name)),
    );
    put(&mut fields, "created", FieldType::Date, Some(created));
    Ok(fields)
}

/// A CXF TOTP as an `otpauth://` URI, or `None` if Deadbolt can't generate
/// its codes.
fn otp_uri(
    secret: &[u8],
    algorithm: &str,
    digits: u32,
    period: u32,
    issuer: Option<&str>,
) -> Option<Zeroizing<String>> {
    if secret.is_empty() || secret.len() > MAX_TOTP_SECRET {
        return None;
    }
    let algorithm = match algorithm.to_ascii_uppercase().replace('-', "").as_str() {
        "SHA1" => "SHA1",
        "SHA256" => "SHA256",
        "SHA512" => "SHA512",
        _ => return None,
    };
    let secret = Zeroizing::new(data_encoding::BASE32_NOPAD.encode(secret));
    let mut uri = Zeroizing::new(format!(
        "otpauth://totp/?secret={}&algorithm={algorithm}&digits={digits}&period={period}",
        secret.as_str()
    ));
    if let Some(issuer) = issuer.map(passkeys::user_text).filter(|i| !i.is_empty()) {
        uri.push_str("&issuer=");
        uri.extend(url::form_urlencoded::byte_serialize(issuer.as_bytes()));
    }
    let field = Field::new(FieldType::Otp, uri.to_string());
    let parsed = deadbolt_core::totp::Totp::parse(&field.value).ok()?;
    (parsed.period() == u64::from(period) && check_new_value("otp", &field).is_ok()).then_some(uri)
}
