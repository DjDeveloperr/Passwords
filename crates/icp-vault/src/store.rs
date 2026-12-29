//! Encrypted session, credential vault, passkey store, device identity,
//! rate-limit state, and daemon configuration.
//!
//! 100% binary-compatible with Sank6's `iCloud-Keychain-for-Linux` on-disk
//! files (`session.enc`, `vault.enc`, `passkeys.enc`, `device.json`,
//! `state.json`, `daemon.json`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use icp_crypto::passkey::{
    PasskeyAssertion, PasskeyRegistration, build_webauthn_registration, parse_x963_p256_key,
    sign_webauthn_assertion,
};
use icp_crypto::secretbox;
use icp_crypto::totp::{self, TotpCode};
use plist::Value as PlistValue;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha1::{Digest as Sha1Digest, Sha1};
use zeroize::Zeroize;

use crate::hardening::{secure_wipe_file, write_private_atomic};
use crate::hw_security::KeyManager;
use crate::{Result, VaultError};

pub const AGRP_PASSKEY: &str = "com.apple.webkit.webauthn";
const AGRP_CARD: &str = "com.apple.safari.credit-cards";
const AGRP_SIDECAR_PREFIX: &str = "com.apple.password-manager";
const SIDECAR_LABEL_PREFIX: &str = "password manager metadata:";
const APPLE_EPOCH: f64 = 978_307_200.0; // 2001-01-01 UTC
const WIFI_SERVICE: &str = "airport";

const MIN_SYNC_INTERVAL_DEFAULT: f64 = 300.0;
const BACKOFF_BASE: f64 = 300.0;
const BACKOFF_MAX: f64 = 6.0 * 3600.0;

// ── Device Identity (`device.json`) ─────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceIdentity {
    pub device_id: String,
    pub serial: String,
    pub local_user_uuid: String,
}

impl DeviceIdentity {
    pub fn generate() -> Self {
        const ALPHANUM: &[u8] = b"0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
        let mut rng = rand::thread_rng();
        let mut serial = String::with_capacity(12);
        serial.push('C');
        serial.push('0');
        serial.push('2');
        for _ in 0..9 {
            let idx = rng.gen_range(0..ALPHANUM.len());
            serial.push(ALPHANUM[idx] as char);
        }
        Self {
            device_id: uuid::Uuid::new_v4().to_string().to_uppercase(),
            serial,
            local_user_uuid: uuid::Uuid::new_v4().to_string().to_uppercase(),
        }
    }

    pub fn to_proto_config(&self) -> icp_proto::cloudkit::DeviceConfig {
        icp_proto::cloudkit::DeviceConfig::new(self.device_id.clone(), self.serial.clone())
    }
}

// ── Session (`session.enc`) ─────────────────────────────────────────────────

/// Full iCloud + Octagon session document. Preserves every field losslessly
/// via `extra` so Python-created and Rust-created `session.enc` files are
/// 100% interchangeable.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Session {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub dsid: String,
    #[serde(default)]
    pub dsid_numeric: Option<Value>,
    #[serde(default)]
    pub pet: String,
    #[serde(default)]
    pub pet_expiry: Option<f64>,
    #[serde(default)]
    pub logged_in_at: Option<f64>,
    #[serde(default)]
    pub gsidms: Option<Value>,
    #[serde(default)]
    pub sk_b64: Option<String>,
    #[serde(default)]
    pub app_tokens: BTreeMap<String, Value>,
    #[serde(default)]
    pub mme: Option<Value>,
    #[serde(default)]
    pub webservices: BTreeMap<String, Value>,
    #[serde(default)]
    pub octagon: Option<Value>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Session {
    pub fn is_logged_in(&self) -> bool {
        !self.dsid.is_empty() && (!self.pet.is_empty() || !self.app_tokens.is_empty())
    }

    pub fn is_joined(&self) -> bool {
        self.octagon
            .as_ref()
            .and_then(|o| o.get("joined"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    }

    pub fn peer_id(&self) -> Option<&str> {
        self.octagon
            .as_ref()
            .and_then(|o| o.get("peer_id"))
            .and_then(|v| v.as_str())
    }

    pub fn account_label(&self) -> &str {
        if !self.username.is_empty() {
            &self.username
        } else {
            &self.dsid
        }
    }
}

// ── Credentials (`vault.enc`) ───────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Credential {
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub mdat: f64,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub last_used: f64,
    #[serde(default)]
    pub totp: String,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub record_uuid: String,
    #[serde(default)]
    pub etag: String,
}

impl Credential {
    pub fn recency(&self) -> f64 {
        if self.last_used > 0.0 {
            self.last_used
        } else {
            self.mdat
        }
    }

    pub fn is_wifi(&self) -> bool {
        is_wifi_password(&self.domain)
    }

    /// Extension/daemon wire representation: replaces `totp` URI with a live
    /// generated code (or null) so TOTP secrets do not leak unnecessarily.
    pub fn wire_dict(&self) -> Value {
        let code_val = if self.totp.is_empty() {
            Value::Null
        } else {
            totp::generate(&self.totp, None)
                .map(|c| {
                    json!({
                        "code": c.code,
                        "expires": c.expires,
                        "period": c.period,
                    })
                })
                .unwrap_or(Value::Null)
        };
        json!({
            "domain": self.domain,
            "username": self.username,
            "password": self.password,
            "title": self.title,
            "mdat": self.mdat,
            "notes": self.notes,
            "last_used": self.last_used,
            "totp": code_val,
            "group": self.group,
            "record_uuid": self.record_uuid,
            "etag": self.etag,
        })
    }

    pub fn generate_totp(&self, at: Option<u64>) -> Option<TotpCode> {
        if self.totp.is_empty() {
            None
        } else {
            totp::generate(&self.totp, at)
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct VaultFilePayload {
    #[serde(default)]
    credentials: Vec<Credential>,
}

#[derive(Debug, Clone, Default)]
pub struct CredentialStore {
    creds: Vec<Credential>,
}

impl CredentialStore {
    pub fn new(creds: Vec<Credential>) -> Self {
        Self { creds }
    }

    pub fn len(&self) -> usize {
        self.creds.len()
    }

    pub fn is_empty(&self) -> bool {
        self.creds.is_empty()
    }

    pub fn all(&self) -> &[Credential] {
        &self.creds
    }

    pub fn into_vec(self) -> Vec<Credential> {
        self.creds
    }

    pub fn push(&mut self, cred: Credential) {
        self.creds.push(cred);
    }

    pub fn upsert_by_uuid(&mut self, cred: Credential) {
        if !cred.record_uuid.is_empty() {
            if let Some(pos) = self
                .creds
                .iter()
                .position(|c| c.record_uuid == cred.record_uuid)
            {
                self.creds[pos] = cred;
                return;
            }
        }
        self.creds.push(cred);
    }

    pub fn remove_by_uuid(&mut self, uuid: &str) -> bool {
        let before = self.creds.len();
        self.creds.retain(|c| c.record_uuid != uuid);
        self.creds.len() != before
    }

    /// Match credentials for `page_domain`, ranked identically to Python:
    /// 0 = exact normalized host, 1 = parent/subdomain, 2 = label-only fallback;
    /// within each tier sorted by `(-recency, title, username)`.
    pub fn match_domain(&self, page_domain: &str) -> Vec<&Credential> {
        let mut ranked: Vec<(u8, &Credential)> = self
            .creds
            .iter()
            .filter_map(|c| {
                if !is_credential(&c.domain, &c.title) || is_wifi_password(&c.domain) {
                    return None;
                }
                if domains_match(page_domain, &c.domain) {
                    let rank = if normalize_host(page_domain) == normalize_host(&c.domain) {
                        0
                    } else {
                        1
                    };
                    return Some((rank, c));
                }
                let stored = normalize_host(&c.domain);
                let name = if c.title.is_empty() {
                    &c.domain
                } else {
                    &c.title
                };
                if !stored.contains('.') && name_matches_host(page_domain, name) {
                    return Some((2, c));
                }
                None
            })
            .collect();

        ranked.sort_by(|(r1, a), (r2, b)| {
            r1.cmp(r2)
                .then_with(|| {
                    b.recency()
                        .partial_cmp(&a.recency())
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.title.cmp(&b.title))
                .then_with(|| a.username.cmp(&b.username))
        });
        ranked.into_iter().map(|(_, c)| c).collect()
    }

    /// Build a `CredentialStore` from decrypted iCloud Keychain plist dictionaries,
    /// performing two-pass login + metadata sidecar folding (`notes`, `title`,
    /// `ctxt.lUsed`, `totp`, while intentionally dropping `s_hi` password history).
    pub fn from_items(items: &[plist::Dictionary], group: &str) -> Self {
        struct RawLogin {
            key: (String, String),
            domain: String,
            username: String,
            password: String,
            title: String,
            mdat: f64,
            record_uuid: String,
            etag: String,
        }

        let mut logins: Vec<RawLogin> = Vec::new();
        let mut sidecars: HashMap<(String, String), plist::Dictionary> = HashMap::new();

        for item in items {
            let domain = first_str(item, &["srvr", "server", "domain", "url", "svce"]);
            let username = first_str(item, &["acct", "username", "user"]);
            let label = first_str(item, &["labl"]);

            let (mut kind, mut payload) = classify_item(item);
            if label.to_ascii_lowercase().starts_with(SIDECAR_LABEL_PREFIX) {
                kind = ItemKind::Sidecar;
                if !matches!(payload, ItemPayload::Dict(_)) {
                    payload = ItemPayload::Dict(plist::Dictionary::new());
                }
            }

            let key = (domain.to_ascii_lowercase(), username.to_ascii_lowercase());
            if kind == ItemKind::Sidecar {
                if !domain.is_empty() || !username.is_empty() {
                    if let ItemPayload::Dict(dict) = payload {
                        let entry = sidecars.entry(key).or_default();
                        for keep in ["notes", "title", "ctxt", "totp"] {
                            if let Some(val) = dict.get(keep) {
                                entry.insert(keep.to_string(), val.clone());
                            }
                        }
                    }
                }
                continue;
            }
            if kind != ItemKind::Password {
                continue;
            }
            let password = match payload {
                ItemPayload::Text(s) => s,
                _ => String::new(),
            };

            let title = if !label.is_empty() {
                label
            } else {
                domain.clone()
            };
            if !is_credential(&domain, &title) {
                continue;
            }
            if (domain.is_empty() && username.is_empty())
                || (username.is_empty() && password.is_empty())
            {
                continue;
            }

            let mdat = item
                .get("mdat")
                .or_else(|| item.get("cdat"))
                .map(plist_to_unix)
                .unwrap_or(0.0);
            let record_uuid = first_str(item, &["_ck_uuid"]);
            let etag = first_str(item, &["_ck_etag"]);

            logins.push(RawLogin {
                key,
                domain,
                username,
                password,
                title,
                mdat,
                record_uuid,
                etag,
            });
        }

        let creds = logins
            .into_iter()
            .map(|l| {
                let side = sidecars.get(&l.key);
                let side_title = side
                    .and_then(|d| d.get("title"))
                    .map(sidecar_text)
                    .unwrap_or_default();
                let title = if !side_title.is_empty() {
                    side_title
                } else {
                    l.title
                };
                let notes = side
                    .and_then(|d| d.get("notes"))
                    .map(sidecar_text)
                    .unwrap_or_default();
                let last_used = side
                    .and_then(|d| d.get("ctxt"))
                    .map(sidecar_last_used)
                    .unwrap_or(0.0);
                let totp = side
                    .and_then(|d| d.get("totp"))
                    .map(totp_uri_from_sidecar)
                    .unwrap_or_default();

                Credential {
                    domain: l.domain,
                    username: l.username,
                    password: l.password,
                    title,
                    mdat: l.mdat,
                    notes,
                    last_used,
                    totp,
                    group: group.to_string(),
                    record_uuid: l.record_uuid,
                    etag: l.etag,
                }
            })
            .collect();

        Self { creds }
    }
}

// ── Item classification helpers ─────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemKind {
    Password,
    Sidecar,
    Card,
    Passkey,
    Plumbing,
    Binary,
    Subsystem,
}

#[derive(Debug)]
pub enum ItemPayload {
    Text(String),
    Dict(plist::Dictionary),
    None,
}

pub fn classify_payload(val: Option<&PlistValue>) -> (ItemKind, ItemPayload) {
    let Some(val) = val else {
        return (ItemKind::Password, ItemPayload::Text(String::new()));
    };
    match val {
        PlistValue::String(s) => (ItemKind::Password, ItemPayload::Text(s.clone())),
        PlistValue::Data(blob) => {
            if blob.is_empty() {
                return (ItemKind::Password, ItemPayload::Text(String::new()));
            }
            if blob.starts_with(b"bplist00") {
                if let Ok(parsed) = plist::from_bytes::<PlistValue>(blob) {
                    if let Some(dict) = parsed.into_dictionary() {
                        let has_plumbing = (dict.contains_key("tlkUUID")
                            && dict.contains_key("srcIdentity"))
                            || (dict.contains_key("viewName")
                                && dict.contains_key("encryptedData"));
                        if has_plumbing {
                            return (ItemKind::Plumbing, ItemPayload::Dict(dict));
                        }
                        let has_card = [
                            "CardNumber",
                            "FPANHash",
                            "PrimaryAccountIdentifier",
                            "CardSecurityCode",
                        ]
                        .iter()
                        .any(|k| dict.contains_key(*k));
                        if has_card {
                            return (ItemKind::Card, ItemPayload::Dict(dict));
                        }
                        return (ItemKind::Sidecar, ItemPayload::Dict(dict));
                    }
                    return (ItemKind::Sidecar, ItemPayload::Dict(plist::Dictionary::new()));
                }
            }
            let trimmed = blob
                .iter()
                .position(|b| !b.is_ascii_whitespace())
                .map(|i| &blob[i..])
                .unwrap_or(&[]);
            if trimmed.starts_with(b"<?xml") {
                return (ItemKind::Plumbing, ItemPayload::None);
            }
            match std::str::from_utf8(blob) {
                Ok(text) => {
                    if text.chars().any(|ch| {
                        let c = ch as u32;
                        (c < 0x20 && !matches!(ch, '\t' | '\n' | '\r')) || c == 0x7f
                    }) {
                        (ItemKind::Binary, ItemPayload::None)
                    } else {
                        (ItemKind::Password, ItemPayload::Text(text.to_string()))
                    }
                }
                Err(_) => (ItemKind::Binary, ItemPayload::None),
            }
        }
        _ => (ItemKind::Password, ItemPayload::Text(String::new())),
    }
}

pub fn classify_item(item: &plist::Dictionary) -> (ItemKind, ItemPayload) {
    let agrp = first_str(item, &["agrp"]);
    let raw = item.get("v_Data").or_else(|| item.get("password"));

    if agrp.starts_with(AGRP_SIDECAR_PREFIX) {
        let (_, payload) = classify_payload(raw);
        let dict = match payload {
            ItemPayload::Dict(d) => d,
            _ => plist::Dictionary::new(),
        };
        return (ItemKind::Sidecar, ItemPayload::Dict(dict));
    }
    if agrp == AGRP_CARD {
        let (_, payload) = classify_payload(raw);
        let dict = match payload {
            ItemPayload::Dict(d) => d,
            _ => plist::Dictionary::new(),
        };
        return (ItemKind::Card, ItemPayload::Dict(dict));
    }
    if agrp == AGRP_PASSKEY {
        return (ItemKind::Passkey, ItemPayload::None);
    }
    if agrp == "com.apple.cfnetwork" || agrp == "apple" {
        let (kind, payload) = classify_payload(raw);
        return match kind {
            ItemKind::Password | ItemKind::Sidecar => (kind, payload),
            _ => (ItemKind::Binary, ItemPayload::None),
        };
    }
    if agrp.starts_with("com.apple.") {
        return (ItemKind::Subsystem, ItemPayload::None);
    }
    classify_payload(raw)
}

pub fn normalize_host(value: &str) -> String {
    let mut v = value.trim().to_ascii_lowercase();
    if let Some((_, rest)) = v.split_once("://") {
        v = rest.to_string();
    }
    if let Some((before, _)) = v.split_once('/') {
        v = before.to_string();
    }
    if let Some((before, _)) = v.split_once('?') {
        v = before.to_string();
    }
    if let Some((_, after)) = v.rsplit_once('@') {
        v = after.to_string();
    }
    if let Some((before, _)) = v.split_once(':') {
        v = before.to_string();
    }
    if let Some(stripped) = v.strip_prefix("www.") {
        v = stripped.to_string();
    }
    v
}

pub fn domains_match(page: &str, stored: &str) -> bool {
    let p = normalize_host(page);
    let s = normalize_host(stored);
    if p.is_empty() || s.is_empty() {
        return false;
    }
    if p == s {
        return true;
    }
    p.ends_with(&format!(".{s}")) || s.ends_with(&format!(".{p}"))
}

pub fn is_wifi_password(domain: &str) -> bool {
    domain.trim().eq_ignore_ascii_case(WIFI_SERVICE)
}

pub fn is_credential(domain: &str, title: &str) -> bool {
    for tag in [domain, title] {
        let t = tag.trim().to_ascii_lowercase();
        if t.starts_with("pcs ")
            || t.starts_with("pcs-")
            || t.starts_with("website metadata")
            || t.contains("com.apple.")
        {
            return false;
        }
    }
    true
}

fn name_matches_host(page: &str, name: &str) -> bool {
    const GENERIC: &[&str] = &[
        "account",
        "accounts",
        "admin",
        "app",
        "dashboard",
        "login",
        "password",
        "passwords",
        "signin",
        "sign",
        "web",
        "www",
    ];
    let labels: HashSet<String> = normalize_host(page)
        .split('.')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if labels.is_empty() {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    let mut cur = String::new();
    for ch in lower.chars().chain(std::iter::once(' ')) {
        if ch.is_ascii_alphanumeric() {
            cur.push(ch);
        } else if !cur.is_empty() {
            if cur.len() >= 4 && !GENERIC.contains(&cur.as_str()) && labels.contains(&cur) {
                return true;
            }
            cur.clear();
        }
    }
    false
}

fn first_str(dict: &plist::Dictionary, keys: &[&str]) -> String {
    for key in keys {
        if let Some(val) = dict.get(*key) {
            match val {
                PlistValue::String(s) if !s.is_empty() => return s.clone(),
                PlistValue::Data(b) if !b.is_empty() => {
                    return String::from_utf8_lossy(b).into_owned();
                }
                _ => {}
            }
        }
    }
    String::new()
}

fn sidecar_text(val: &PlistValue) -> String {
    match val {
        PlistValue::String(s) => s.clone(),
        PlistValue::Data(b) => String::from_utf8_lossy(b).into_owned(),
        _ => String::new(),
    }
}

fn plist_to_unix(val: &PlistValue) -> f64 {
    match val {
        PlistValue::Date(d) => {
            let st: SystemTime = (*d).into();
            st.duration_since(UNIX_EPOCH)
                .map(|dur| dur.as_secs_f64())
                .unwrap_or(0.0)
        }
        PlistValue::Real(r) if *r > 0.0 => {
            if *r < 1e9 {
                *r + APPLE_EPOCH
            } else {
                *r
            }
        }
        PlistValue::Integer(i) => {
            let v = i.as_signed().unwrap_or(0) as f64;
            if v <= 0.0 {
                0.0
            } else if v < 1e9 {
                v + APPLE_EPOCH
            } else {
                v
            }
        }
        _ => 0.0,
    }
}

fn sidecar_last_used(val: &PlistValue) -> f64 {
    let Some(dict) = val.as_dictionary() else {
        return 0.0;
    };
    let mut best = 0.0f64;
    for (_, profile) in dict {
        if let Some(pdict) = profile.as_dictionary() {
            if let Some(t) = pdict.get("lUsed").or_else(|| pdict.get("slUsed")) {
                best = best.max(plist_to_unix(t));
            }
        }
    }
    best
}

fn totp_uri_from_sidecar(val: &PlistValue) -> String {
    let Some(dict) = val.as_dictionary() else {
        return String::new();
    };
    let Some(secret) = dict.get("secret").and_then(|v| v.as_data()) else {
        return String::new();
    };
    if secret.is_empty() {
        return String::new();
    }
    let issuer = dict
        .get("issuer")
        .and_then(|v| v.as_string())
        .unwrap_or("");
    let account = dict
        .get("accountName")
        .and_then(|v| v.as_string())
        .unwrap_or("");
    let label = match (issuer.is_empty(), account.is_empty()) {
        (false, false) => format!("{issuer}:{account}"),
        (false, true) => issuer.to_string(),
        (true, false) => account.to_string(),
        (true, true) => "icloud".to_string(),
    };
    let alg = match dict.get("algorithm").and_then(|v| v.as_signed_integer()) {
        Some(1) => "SHA256",
        Some(2) => "SHA512",
        _ => "SHA1",
    };
    let digits = dict
        .get("digits")
        .and_then(|v| v.as_signed_integer())
        .unwrap_or(6);
    let period = dict
        .get("period")
        .and_then(|v| v.as_signed_integer())
        .unwrap_or(30);
    let b32 = base32_encode_nopad(secret);
    let mut uri = format!(
        "otpauth://totp/{}?secret={}&algorithm={}&digits={}&period={}",
        percent_encode(&label),
        b32,
        alg,
        digits,
        period
    );
    if !issuer.is_empty() {
        uri.push_str("&issuer=");
        uri.push_str(&percent_encode(issuer));
    }
    uri
}

fn base32_encode_nopad(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        buf = (buf << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 0x1F) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 0x1F) as usize] as char);
    }
    out
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

// ── Passkeys (`passkeys.enc`) ───────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct Passkey {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    pub display_name: String,
    pub private_key_x963: Vec<u8>,
    pub mdat: f64,
    pub group: String,
    pub record_uuid: String,
    pub etag: String,
}

impl Drop for Passkey {
    fn drop(&mut self) {
        self.private_key_x963.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PasskeyStorageRow {
    #[serde(rename = "credentialId")]
    credential_id: String,
    #[serde(rename = "rpId")]
    rp_id: String,
    #[serde(rename = "userHandle", default)]
    user_handle: String,
    #[serde(rename = "userName", default)]
    user_name: String,
    #[serde(rename = "displayName", default)]
    display_name: String,
    #[serde(rename = "privateKeyX963")]
    private_key_x963: String,
    #[serde(default)]
    mdat: f64,
    #[serde(default)]
    group: String,
    #[serde(rename = "recordUuid", default)]
    record_uuid: String,
    #[serde(default)]
    etag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PasskeysFilePayload {
    #[serde(default = "default_one")]
    version: u32,
    #[serde(default)]
    passkeys: Vec<PasskeyStorageRow>,
}

fn default_one() -> u32 {
    1
}

pub fn normalize_rp_id(rp_id: &str) -> String {
    let mut s = rp_id.trim().to_ascii_lowercase();
    if let Some((_, rest)) = s.split_once("://") {
        s = rest.to_string();
    }
    if let Some((before, _)) = s.split_once('/') {
        s = before.to_string();
    }
    if let Some((before, _)) = s.split_once(':') {
        s = before.to_string();
    }
    s.trim_end_matches('.').to_string()
}

impl Passkey {
    pub fn credential_id_b64url(&self) -> String {
        B64URL.encode(&self.credential_id)
    }

    pub fn user_handle_b64url(&self) -> String {
        B64URL.encode(&self.user_handle)
    }

    /// Public metadata (no private key) for `list_vault` / `passkeys list` / Cirrus.
    pub fn public_dict(&self) -> Value {
        json!({
            "credentialId": self.credential_id_b64url(),
            "rpId": self.rp_id,
            "userHandle": self.user_handle_b64url(),
            "userName": self.user_name,
            "displayName": self.display_name,
            "mdat": self.mdat,
            "group": self.group,
            "recordUuid": self.record_uuid,
            "etag": self.etag,
        })
    }

    pub fn sign_assertion(&self, client_data_json: &[u8]) -> Result<PasskeyAssertion> {
        Ok(sign_webauthn_assertion(
            &self.rp_id,
            &self.credential_id,
            &self.user_handle,
            &self.private_key_x963,
            client_data_json,
        )?)
    }

    pub fn registration_response(&self) -> Result<PasskeyRegistration> {
        Ok(build_webauthn_registration(
            &self.rp_id,
            &self.credential_id,
            &self.private_key_x963,
        )?)
    }

    fn to_storage_row(&self) -> PasskeyStorageRow {
        PasskeyStorageRow {
            credential_id: B64URL.encode(&self.credential_id),
            rp_id: self.rp_id.clone(),
            user_handle: B64URL.encode(&self.user_handle),
            user_name: self.user_name.clone(),
            display_name: self.display_name.clone(),
            private_key_x963: B64.encode(&self.private_key_x963),
            mdat: self.mdat,
            group: self.group.clone(),
            record_uuid: self.record_uuid.clone(),
            etag: self.etag.clone(),
        }
    }

    fn from_storage_row(row: PasskeyStorageRow) -> Result<Self> {
        let cred_id = decode_b64url_flexible(&row.credential_id)?;
        let user_handle = if row.user_handle.is_empty() {
            Vec::new()
        } else {
            decode_b64url_flexible(&row.user_handle)?
        };
        let raw_key = B64
            .decode(row.private_key_x963.trim())
            .map_err(|e| VaultError::InvalidData(format!("invalid passkey privateKeyX963: {e}")))?;
        parse_x963_p256_key(&raw_key)?;

        Ok(Self {
            credential_id: cred_id,
            rp_id: normalize_rp_id(&row.rp_id),
            user_handle,
            user_name: row.user_name,
            display_name: row.display_name,
            private_key_x963: raw_key,
            mdat: row.mdat,
            group: row.group,
            record_uuid: row.record_uuid,
            etag: row.etag,
        })
    }

    /// Parse a decrypted `com.apple.webkit.webauthn` iCloud Keychain item.
    pub fn from_item(item: &plist::Dictionary, group: &str) -> Option<Self> {
        if first_str(item, &["agrp"]) != AGRP_PASSKEY {
            return None;
        }
        if let Some(tomb) = item.get("tomb") {
            let is_tomb = match tomb {
                PlistValue::Boolean(b) => *b,
                PlistValue::Integer(i) => i.as_signed().unwrap_or(0) != 0,
                _ => false,
            };
            if is_tomb {
                return None;
            }
        }
        if let Some(kcls) = item.get("kcls").and_then(|v| v.as_signed_integer()) {
            if kcls != 1 {
                return None;
            }
        }

        let raw_key = item.get("v_Data")?.as_data()?.to_vec();
        if parse_x963_p256_key(&raw_key).is_err() {
            return None;
        }

        let rp_raw = first_str(item, &["labl", "srvr"]);
        let rp_id = normalize_rp_id(&rp_raw);
        if rp_id.is_empty() {
            return None;
        }

        let credential_id = match item.get("klbl").and_then(|v| v.as_data()) {
            Some(b) if !b.is_empty() => b.to_vec(),
            _ => Sha1::digest(&raw_key[..65]).to_vec(),
        };

        let mut user_handle = Vec::new();
        let mut user_name = String::new();
        let mut display_name = String::new();
        if let Some(atag) = item.get("atag").and_then(|v| v.as_data()) {
            if let Ok(CborDecoded::Map(entries)) = decode_cbor(atag) {
                for (k, v) in entries {
                    if let CborDecoded::Text(key_name) = k {
                        match (key_name.as_str(), v) {
                            ("id", CborDecoded::Bytes(b)) => user_handle = b,
                            ("name", CborDecoded::Text(s)) => user_name = s,
                            ("displayName", CborDecoded::Text(s)) => display_name = s,
                            _ => {}
                        }
                    }
                }
            }
        }

        let mdat = item
            .get("mdat")
            .or_else(|| item.get("cdat"))
            .map(plist_to_unix)
            .unwrap_or(0.0);

        Some(Self {
            credential_id,
            rp_id,
            user_handle,
            user_name,
            display_name,
            private_key_x963: raw_key,
            mdat,
            group: group.to_string(),
            record_uuid: first_str(item, &["_ck_uuid"]),
            etag: first_str(item, &["_ck_etag"]),
        })
    }
}

pub fn decode_b64url_flexible(s: &str) -> Result<Vec<u8>> {
    let trimmed = s.trim().trim_end_matches('=');
    B64URL
        .decode(trimmed)
        .or_else(|_| B64.decode(s.trim()))
        .map_err(|e| VaultError::InvalidData(format!("invalid base64url: {e}")))
}

#[derive(Debug, Clone, Default)]
pub struct PasskeyStore {
    passkeys: Vec<Passkey>,
}

impl PasskeyStore {
    pub fn new(passkeys: Vec<Passkey>) -> Self {
        let mut dedup: HashMap<(String, Vec<u8>), Passkey> = HashMap::new();
        for pk in passkeys {
            let key = (pk.rp_id.clone(), pk.credential_id.clone());
            match dedup.get(&key) {
                Some(prev) if prev.mdat > pk.mdat => {}
                _ => {
                    dedup.insert(key, pk);
                }
            }
        }
        let mut list: Vec<Passkey> = dedup.into_values().collect();
        list.sort_by(|a, b| {
            b.mdat
                .partial_cmp(&a.mdat)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.rp_id.cmp(&b.rp_id))
                .then_with(|| a.user_name.cmp(&b.user_name))
                .then_with(|| a.display_name.cmp(&b.display_name))
                .then_with(|| a.credential_id.cmp(&b.credential_id))
        });
        Self { passkeys: list }
    }

    pub fn from_items(items: &[plist::Dictionary], group: &str) -> Self {
        let list = items
            .iter()
            .filter_map(|it| Passkey::from_item(it, group))
            .collect();
        Self::new(list)
    }

    pub fn len(&self) -> usize {
        self.passkeys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.passkeys.is_empty()
    }

    pub fn all(&self) -> &[Passkey] {
        &self.passkeys
    }

    pub fn match_rp_id(&self, rp_id: &str) -> Vec<&Passkey> {
        let target = normalize_rp_id(rp_id);
        if target.is_empty() {
            return Vec::new();
        }
        self.passkeys.iter().filter(|p| p.rp_id == target).collect()
    }

    pub fn get(&self, rp_id: &str, credential_id: &[u8]) -> Option<&Passkey> {
        let target = normalize_rp_id(rp_id);
        if target.is_empty() || credential_id.is_empty() {
            return None;
        }
        self.passkeys
            .iter()
            .find(|p| p.rp_id == target && p.credential_id == credential_id)
    }

    pub fn upsert(&mut self, pk: Passkey) {
        self.passkeys
            .retain(|p| !(p.rp_id == pk.rp_id && p.credential_id == pk.credential_id));
        self.passkeys.push(pk);
        *self = Self::new(std::mem::take(&mut self.passkeys));
    }

    pub fn remove_by_uuid(&mut self, uuid: &str) -> bool {
        let before = self.passkeys.len();
        self.passkeys.retain(|p| p.record_uuid != uuid);
        self.passkeys.len() != before
    }
}

// ── Minimal canonical CBOR decoder for WebAuthn `atag` ──────────────────────

#[derive(Debug)]
#[allow(dead_code)]
enum CborDecoded {
    Uint(u64),
    NegInt(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborDecoded>),
    Map(Vec<(CborDecoded, CborDecoded)>),
    Simple(u8),
}

fn decode_cbor(data: &[u8]) -> Result<CborDecoded> {
    let mut pos = 0usize;
    let val = decode_cbor_item(data, &mut pos)?;
    Ok(val)
}

fn decode_cbor_arg(data: &[u8], pos: &mut usize, ai: u8) -> Result<u64> {
    match ai {
        0..=23 => Ok(ai as u64),
        24 => {
            let b = *data
                .get(*pos)
                .ok_or_else(|| VaultError::InvalidData("truncated cbor u8".into()))?;
            *pos += 1;
            Ok(b as u64)
        }
        25 => {
            let s = data
                .get(*pos..*pos + 2)
                .ok_or_else(|| VaultError::InvalidData("truncated cbor u16".into()))?;
            *pos += 2;
            Ok(u16::from_be_bytes([s[0], s[1]]) as u64)
        }
        26 => {
            let s = data
                .get(*pos..*pos + 4)
                .ok_or_else(|| VaultError::InvalidData("truncated cbor u32".into()))?;
            *pos += 4;
            Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as u64)
        }
        27 => {
            let s = data
                .get(*pos..*pos + 8)
                .ok_or_else(|| VaultError::InvalidData("truncated cbor u64".into()))?;
            *pos += 8;
            Ok(u64::from_be_bytes([
                s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
            ]))
        }
        _ => Err(VaultError::InvalidData(format!("unsupported cbor ai {ai}"))),
    }
}

fn decode_cbor_item(data: &[u8], pos: &mut usize) -> Result<CborDecoded> {
    let head = *data
        .get(*pos)
        .ok_or_else(|| VaultError::InvalidData("unexpected end of cbor".into()))?;
    *pos += 1;
    let major = head >> 5;
    let ai = head & 0x1F;
    match major {
        0 => Ok(CborDecoded::Uint(decode_cbor_arg(data, pos, ai)?)),
        1 => {
            let n = decode_cbor_arg(data, pos, ai)?;
            Ok(CborDecoded::NegInt(-1i128 - (n as i128)))
        }
        2 => {
            let len = decode_cbor_arg(data, pos, ai)? as usize;
            let bytes = data
                .get(*pos..*pos + len)
                .ok_or_else(|| VaultError::InvalidData("truncated cbor bytes".into()))?;
            *pos += len;
            Ok(CborDecoded::Bytes(bytes.to_vec()))
        }
        3 => {
            let len = decode_cbor_arg(data, pos, ai)? as usize;
            let bytes = data
                .get(*pos..*pos + len)
                .ok_or_else(|| VaultError::InvalidData("truncated cbor text".into()))?;
            *pos += len;
            let s = std::str::from_utf8(bytes)
                .map_err(|e| VaultError::InvalidData(format!("invalid utf8 in cbor: {e}")))?;
            Ok(CborDecoded::Text(s.to_string()))
        }
        4 => {
            let len = decode_cbor_arg(data, pos, ai)? as usize;
            let mut out = Vec::with_capacity(len.min(1024));
            for _ in 0..len {
                out.push(decode_cbor_item(data, pos)?);
            }
            Ok(CborDecoded::Array(out))
        }
        5 => {
            let len = decode_cbor_arg(data, pos, ai)? as usize;
            let mut out = Vec::with_capacity(len.min(1024));
            for _ in 0..len {
                let k = decode_cbor_item(data, pos)?;
                let v = decode_cbor_item(data, pos)?;
                out.push((k, v));
            }
            Ok(CborDecoded::Map(out))
        }
        6 => {
            let _tag = decode_cbor_arg(data, pos, ai)?;
            decode_cbor_item(data, pos)
        }
        7 => Ok(CborDecoded::Simple(ai)),
        _ => unreachable!(),
    }
}

// ── Rate-limit state (`state.json`) ─────────────────────────────────────────

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RateLimitState {
    #[serde(default)]
    pub last_attempt: f64,
    #[serde(default)]
    pub last_success: f64,
    #[serde(default)]
    pub failures: u32,
    #[serde(default)]
    pub next_allowed: f64,
    #[serde(default)]
    pub needs_login: bool,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub hme_attempt: f64,
}

impl RateLimitState {
    pub fn min_interval() -> f64 {
        std::env::var("ICP_MIN_SYNC_INTERVAL")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(MIN_SYNC_INTERVAL_DEFAULT)
    }

    pub fn may_sync(&self, force: bool, background: bool, now: f64) -> std::result::Result<(), String> {
        if self.needs_login && background {
            return Err("iCloud login needed - run `icp-keychaind login`".into());
        }
        if force {
            return Ok(());
        }
        let wait_until = self
            .next_allowed
            .max(self.last_attempt + Self::min_interval());
        if now < wait_until {
            return Err(format!(
                "too early - next sync allowed in {} s",
                (wait_until - now) as u64
            ));
        }
        Ok(())
    }

    pub fn record_attempt(&mut self, now: f64) {
        self.last_attempt = now;
    }

    pub fn record_success(&mut self, now: f64) {
        self.last_success = now;
        self.failures = 0;
        self.next_allowed = now + Self::min_interval();
        self.needs_login = false;
        self.last_error.clear();
    }

    pub fn record_failure(
        &mut self,
        message: &str,
        auth: bool,
        retry_after: Option<f64>,
        now: f64,
    ) {
        self.failures = self.failures.saturating_add(1);
        let shift = (self.failures - 1).min(16);
        let mut delay = (BACKOFF_BASE * (1u64 << shift) as f64).min(BACKOFF_MAX);
        if let Some(ra) = retry_after {
            delay = delay.max(ra.min(BACKOFF_MAX));
        }
        self.next_allowed = now + delay;
        self.last_error = message.chars().take(200).collect();
        if auth {
            self.needs_login = true;
        }
    }

    pub fn clear_login_block(&mut self) {
        self.needs_login = false;
        self.failures = 0;
        self.next_allowed = 0.0;
        self.last_error.clear();
    }
}

// ── Daemon config (`daemon.json`) ───────────────────────────────────────────

/// An enrolled FIDO2 / WebAuthn hardware security key (YubiKey, SoloKey, etc.)
/// authorized to unlock the local Passwords vault via CTAP2 cryptographic assertion.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrolledSecurityKey {
    pub id: String,
    pub label: String,
    pub credential_id_b64: String,
    /// Uncompressed NIST P-256 public key (`0x04 || X || Y`, 65 bytes), base64-encoded.
    pub public_key_x963_b64: String,
    #[serde(default)]
    pub aaguid: String,
    #[serde(default)]
    pub product_name: String,
    #[serde(default)]
    pub sign_count: u32,
    #[serde(default)]
    pub added_at: i64,
    #[serde(default)]
    pub last_used_at: i64,
    #[serde(default)]
    pub requires_uv: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonConfig {
    #[serde(default = "default_idle_lock")]
    pub idle_lock_minutes: u32,
    #[serde(default = "default_true")]
    pub require_auth_on_reveal: bool,
    #[serde(default = "default_auto_sync")]
    pub auto_sync_minutes: u32,
    #[serde(default = "default_true")]
    pub allow_writes: bool,
    #[serde(default = "default_true")]
    pub touch_id_enabled: bool,
    #[serde(default = "default_true")]
    pub security_key_enabled: bool,
    #[serde(default = "default_true")]
    pub allow_password_fallback: bool,
    #[serde(default)]
    pub security_keys: Vec<EnrolledSecurityKey>,
}

fn default_idle_lock() -> u32 {
    15
}
fn default_auto_sync() -> u32 {
    30
}
fn default_true() -> bool {
    true
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            idle_lock_minutes: default_idle_lock(),
            require_auth_on_reveal: true,
            auto_sync_minutes: default_auto_sync(),
            allow_writes: true,
            touch_id_enabled: true,
            security_key_enabled: true,
            allow_password_fallback: true,
            security_keys: Vec::new(),
        }
    }
}

// ── Encrypted I/O facade (`VaultIo`) ────────────────────────────────────────

pub struct VaultIo<'a> {
    keys: &'a KeyManager,
}

impl<'a> VaultIo<'a> {
    pub fn new(keys: &'a KeyManager) -> Self {
        Self { keys }
    }

    pub fn load_or_create_device(&self) -> Result<DeviceIdentity> {
        let path = self.keys.paths().device_file();
        if path.exists() {
            let text = fs::read_to_string(&path)?;
            if let Ok(dev) = serde_json::from_str::<DeviceIdentity>(&text) {
                if !dev.device_id.is_empty() && !dev.serial.is_empty() {
                    return Ok(dev);
                }
            }
        }
        let dev = DeviceIdentity::generate();
        let json = serde_json::to_vec_pretty(&dev)?;
        write_private_atomic(&path, &json)?;
        Ok(dev)
    }

    pub fn load_session(&self) -> Result<Option<Session>> {
        let path = self.keys.paths().session_file();
        if !path.exists() {
            return Ok(None);
        }
        let (key, _) = self.keys.resolve_master_key(false)?;
        let blob = fs::read(&path)?;
        let mut plain = secretbox::open(key.as_bytes(), &blob)?;
        let session: Session = serde_json::from_slice(&plain)?;
        plain.zeroize();
        Ok(Some(session))
    }

    pub fn save_session(&self, session: &Session) -> Result<()> {
        let (key, _) = self.keys.resolve_master_key(true)?;
        let mut json = serde_json::to_vec(session)?;
        let blob = secretbox::seal(key.as_bytes(), &json)?;
        json.zeroize();
        write_private_atomic(&self.keys.paths().session_file(), &blob)
    }

    pub fn clear_session(&self) -> Result<()> {
        secure_wipe_file(&self.keys.paths().session_file())
    }

    pub fn load_vault(&self) -> Result<CredentialStore> {
        let path = self.keys.paths().vault_file();
        if !path.exists() {
            return Ok(CredentialStore::default());
        }
        let (key, _) = self.keys.resolve_master_key(false)?;
        let blob = fs::read(&path)?;
        let mut plain = secretbox::open(key.as_bytes(), &blob)?;
        let payload: VaultFilePayload = serde_json::from_slice(&plain)?;
        plain.zeroize();
        Ok(CredentialStore::new(payload.credentials))
    }

    pub fn save_vault(&self, store: &CredentialStore) -> Result<()> {
        let (key, _) = self.keys.resolve_master_key(true)?;
        let payload = VaultFilePayload {
            credentials: store.all().to_vec(),
        };
        let mut json = serde_json::to_vec(&payload)?;
        let blob = secretbox::seal(key.as_bytes(), &json)?;
        json.zeroize();
        write_private_atomic(&self.keys.paths().vault_file(), &blob)
    }

    pub fn clear_vault(&self) -> Result<()> {
        secure_wipe_file(&self.keys.paths().vault_file())
    }

    pub fn load_passkeys(&self) -> Result<PasskeyStore> {
        let path = self.keys.paths().passkeys_file();
        if !path.exists() {
            return Ok(PasskeyStore::default());
        }
        let (key, _) = self.keys.resolve_master_key(false)?;
        let blob = fs::read(&path)?;
        let mut plain = secretbox::open(key.as_bytes(), &blob)?;
        let payload: PasskeysFilePayload = serde_json::from_slice(&plain)?;
        plain.zeroize();
        let mut loaded = Vec::with_capacity(payload.passkeys.len());
        for row in payload.passkeys {
            loaded.push(Passkey::from_storage_row(row)?);
        }
        Ok(PasskeyStore::new(loaded))
    }

    pub fn save_passkeys(&self, store: &PasskeyStore) -> Result<()> {
        let (key, _) = self.keys.resolve_master_key(true)?;
        let payload = PasskeysFilePayload {
            version: 1,
            passkeys: store.all().iter().map(Passkey::to_storage_row).collect(),
        };
        let mut json = serde_json::to_vec(&payload)?;
        let blob = secretbox::seal(key.as_bytes(), &json)?;
        json.zeroize();
        write_private_atomic(&self.keys.paths().passkeys_file(), &blob)
    }

    pub fn clear_passkeys(&self) -> Result<()> {
        secure_wipe_file(&self.keys.paths().passkeys_file())
    }

    pub fn load_rate_limit(&self) -> RateLimitState {
        let path = self.keys.paths().state_file();
        fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save_rate_limit(&self, state: &RateLimitState) -> Result<()> {
        let json = serde_json::to_vec(state)?;
        write_private_atomic(&self.keys.paths().state_file(), &json)
    }

    pub fn load_daemon_config(&self) -> DaemonConfig {
        let path = self.keys.paths().daemon_config_file();
        fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save_daemon_config(&self, cfg: &DaemonConfig) -> Result<()> {
        let json = serde_json::to_vec_pretty(cfg)?;
        write_private_atomic(&self.keys.paths().daemon_config_file(), &json)
    }
}

pub fn now_unix() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hw_security::BackendKind;
    use crate::paths::IcpPaths;
    use icp_crypto::passkey::{CborValue, encode_cbor, generate_x963_p256_key};

    #[test]
    fn domain_matching_and_ranking() {
        assert!(domains_match("https://login.github.com/session", "github.com"));
        assert!(domains_match("github.com", "www.github.com"));
        assert!(!domains_match("notgithub.com", "github.com"));

        let store = CredentialStore::new(vec![
            Credential {
                domain: "github.com".into(),
                username: "sub@example.com".into(),
                password: "p1".into(),
                title: "GitHub".into(),
                mdat: 100.0,
                notes: String::new(),
                last_used: 0.0,
                totp: String::new(),
                group: String::new(),
                record_uuid: "1".into(),
                etag: String::new(),
            },
            Credential {
                domain: "gist.github.com".into(),
                username: "exact@example.com".into(),
                password: "p2".into(),
                title: "Gist".into(),
                mdat: 50.0,
                notes: String::new(),
                last_used: 0.0,
                totp: String::new(),
                group: String::new(),
                record_uuid: "2".into(),
                etag: String::new(),
            },
            Credential {
                domain: "AirPort".into(),
                username: "Github-WiFi".into(),
                password: "wifi".into(),
                title: "Github-WiFi".into(),
                mdat: 999.0,
                notes: String::new(),
                last_used: 0.0,
                totp: String::new(),
                group: String::new(),
                record_uuid: "3".into(),
                etag: String::new(),
            },
        ]);

        let matched = store.match_domain("gist.github.com");
        assert_eq!(matched.len(), 2);
        assert_eq!(matched[0].username, "exact@example.com");
        assert_eq!(matched[1].username, "sub@example.com");
    }

    #[test]
    fn sidecar_folding_and_totp_extraction() {
        let mut sidecar_dict = plist::Dictionary::new();
        sidecar_dict.insert("notes".into(), PlistValue::String("work login".into()));
        sidecar_dict.insert("title".into(), PlistValue::String("GitHub Pro".into()));
        sidecar_dict.insert("s_hi".into(), PlistValue::String("old-secret".into()));
        let mut totp_dict = plist::Dictionary::new();
        totp_dict.insert("secret".into(), PlistValue::Data(b"12345678901234567890".to_vec()));
        totp_dict.insert("issuer".into(), PlistValue::String("GitHub".into()));
        totp_dict.insert("accountName".into(), PlistValue::String("alice".into()));
        totp_dict.insert("digits".into(), PlistValue::Integer(6.into()));
        totp_dict.insert("period".into(), PlistValue::Integer(30.into()));
        totp_dict.insert("algorithm".into(), PlistValue::Integer(0.into()));
        sidecar_dict.insert("totp".into(), PlistValue::Dictionary(totp_dict));

        let mut sidecar_blob = Vec::new();
        plist::to_writer_binary(&mut sidecar_blob, &PlistValue::Dictionary(sidecar_dict)).unwrap();

        let mut login_item = plist::Dictionary::new();
        login_item.insert("agrp".into(), PlistValue::String("com.apple.cfnetwork".into()));
        login_item.insert("srvr".into(), PlistValue::String("github.com".into()));
        login_item.insert("acct".into(), PlistValue::String("alice".into()));
        login_item.insert("v_Data".into(), PlistValue::Data(b"hunter2".to_vec()));
        login_item.insert("_ck_uuid".into(), PlistValue::String("uuid-1".into()));

        let mut sidecar_item = plist::Dictionary::new();
        sidecar_item.insert(
            "agrp".into(),
            PlistValue::String("com.apple.password-manager.metadata".into()),
        );
        sidecar_item.insert("srvr".into(), PlistValue::String("github.com".into()));
        sidecar_item.insert("acct".into(), PlistValue::String("alice".into()));
        sidecar_item.insert("v_Data".into(), PlistValue::Data(sidecar_blob));

        let store = CredentialStore::from_items(&[login_item, sidecar_item], "");
        assert_eq!(store.len(), 1);
        let c = &store.all()[0];
        assert_eq!(c.title, "GitHub Pro");
        assert_eq!(c.notes, "work login");
        assert!(c.totp.starts_with("otpauth://totp/GitHub%3Aalice?secret="));
        assert!(c.generate_totp(Some(59)).unwrap().code == "287082");
    }

    #[test]
    fn passkey_item_decode_and_encrypted_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = IcpPaths::from_dir(tmp.path());
        let km = KeyManager::with_backend(paths, BackendKind::Keyfile);
        let io = VaultIo::new(&km);

        let (x963, _) = generate_x963_p256_key();
        let atag = encode_cbor(&CborValue::Map(vec![
            (CborValue::Text("id".into()), CborValue::Bytes(vec![1, 2, 3, 4])),
            (CborValue::Text("name".into()), CborValue::Text("alice@example.com".into())),
            (CborValue::Text("displayName".into()), CborValue::Text("Alice".into())),
        ]));

        let mut item = plist::Dictionary::new();
        item.insert("agrp".into(), PlistValue::String(AGRP_PASSKEY.into()));
        item.insert("kcls".into(), PlistValue::Integer(1.into()));
        item.insert("labl".into(), PlistValue::String("Example.COM.".into()));
        item.insert("klbl".into(), PlistValue::Data(vec![0xAA; 16]));
        item.insert("atag".into(), PlistValue::Data(atag));
        item.insert("v_Data".into(), PlistValue::Data(x963));
        item.insert("_ck_uuid".into(), PlistValue::String("pk-uuid".into()));

        let pk_store = PasskeyStore::from_items(&[item], "");
        assert_eq!(pk_store.len(), 1);
        io.save_passkeys(&pk_store).unwrap();

        let reloaded = io.load_passkeys().unwrap();
        assert_eq!(reloaded.len(), 1);
        let pk = reloaded.get("example.com", &[0xAA; 16]).unwrap();
        assert_eq!(pk.user_name, "alice@example.com");
        assert_eq!(pk.display_name, "Alice");
        assert_eq!(pk.user_handle, vec![1, 2, 3, 4]);

        let assertion = pk
            .sign_assertion(br#"{"type":"webauthn.get","challenge":"abc","origin":"https://example.com"}"#)
            .unwrap();
        assert!(!assertion.signature.is_empty());
    }

    #[test]
    #[ignore = "read-only live check against ~/.config/icp/"]
    fn live_readonly_decrypt_check() {
        let paths = IcpPaths::from_env();
        let km = KeyManager::new(paths);
        let io = VaultIo::new(&km);
        let sec = km.get_security_info();
        let session = io.load_session().unwrap().expect("session.enc");
        let vault = io.load_vault().unwrap();
        let passkeys = io.load_passkeys().unwrap();

        let wifi_count = vault.all().iter().filter(|c| c.is_wifi()).count();
        let pw_count = vault.len() - wifi_count;
        let totp_count = vault.all().iter().filter(|c| !c.totp.is_empty()).count();
        eprintln!(
            "LIVE READ-ONLY OK: backend={} mlock={} logged_in={} joined={} passwords={} totp={} passkeys={} wifi={}",
            sec.security_backend,
            sec.mlock_active,
            session.is_logged_in(),
            session.is_joined(),
            pw_count,
            totp_count,
            passkeys.len(),
            wifi_count,
        );
        assert!(session.is_logged_in());
        assert!(session.is_joined());
        assert!(pw_count > 0);
        assert!(passkeys.len() > 0);
    }
}
