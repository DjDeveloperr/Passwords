//! WebExtensions Native Messaging host & browser manifest installer for
//! Chrome/Chromium/Brave/Vivaldi/Edge and Firefox/LibreWolf/Zen.
//!
//! Protocol: standard Native Messaging stdio framing — 4-byte little-endian
//! `u32` byte length followed by a UTF-8 JSON payload, strictly bounded to
//! 1 MiB (`1_048_576` bytes).
//!
//! All credential and passkey operations bridge over the local `icp-keychain.sock`
//! (or `icp-orion.sock`) Unix domain socket to `icp-keychaind`, respecting vault
//! lock state and enforcing strict origin / eTLD+1 domain isolation.

use std::collections::HashSet;
use std::fs::{self, Permissions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use icp_vault::hardening::ensure_private_dir;
use icp_vault::paths::IcpPaths;
use icp_vault::store::decode_b64url_flexible;
use rand::Rng;
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

/// Registered Native Messaging host identifier shared across Chrome & Firefox.
pub const NATIVE_HOST_NAME: &str = "org.aurorasilicon.passwords";
pub const NATIVE_HOST_DESCRIPTION: &str =
    "Passwords — Native iCloud Keychain, Passkeys & 2FA bridge for Linux";

/// Firefox / LibreWolf / Zen WebExtension Gecko add-on ID.
pub const FIREFOX_EXTENSION_ID: &str = "passwords@aurorasilicon.org";

/// Bundled RSA-2048 SPKI DER public key (base64) used in `manifest.chrome.json`
/// so Chromium-family browsers assign a deterministic extension ID.
pub const DEFAULT_CHROME_PUBLIC_KEY_B64: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAv83J/uK+Q9PNiO/zuNLFKwBdQSaP+B9y9s0hy4ddimS6raNgDWpVWt9YynrhfXcsjJ2XXmUJ+5oK1Qh7ud00alJtSgZlCf2KtOqQxVbh+pRI0P2GcsoWhKXypD6uAFCpq4BRITmnGKtrZc1lm33y5cPBdkgC41VLIq+SiAjCNcS5chwdlzyY/PM/GHR/pI5DACGbCwjt/vF8WmXktlLQfK5NVzm9QglD1+OrKKIqXHI0rqnxWbOxVXWRJam0AR+AbOXd/1kkU/VlbgtChYlRh951XlrOtjQPypw0UL/HHuniFMxun/RAclq6/fAVWIGr3GrJqa60PASD+xTyf1EitwIDAQAB";

/// Deterministic Chrome extension ID derived from `DEFAULT_CHROME_PUBLIC_KEY_B64`.
pub const DEFAULT_CHROME_EXTENSION_ID: &str = "epjpmlaabmfeaicllidepdfedfeifefa";

/// Standard WebExtensions Native Messaging maximum message payload size (1 MiB).
pub const MAX_NATIVE_MESSAGE_BYTES: usize = 1024 * 1024;

/// Maximum number of items returned by `search` to stay safely below 1 MiB.
const MAX_SEARCH_RESULTS: usize = 200;

/// Chromium-family Native Messaging host directories relative to `$HOME`.
pub const CHROMIUM_HOST_DIRS: &[&str] = &[
    ".config/google-chrome/NativeMessagingHosts",
    ".config/chromium/NativeMessagingHosts",
    ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
    ".config/vivaldi/NativeMessagingHosts",
    ".config/microsoft-edge/NativeMessagingHosts",
];

/// Firefox-family Native Messaging host directories relative to `$HOME`.
pub const FIREFOX_HOST_DIRS: &[&str] = &[
    ".mozilla/native-messaging-hosts",
    ".librewolf/native-messaging-hosts",
    ".zen/native-messaging-hosts",
];

// ── Native Messaging Stdio Framing ──────────────────────────────────────────

#[derive(Debug, PartialEq, Eq)]
pub enum NativeMsgError {
    EmptyMessage,
    MessageTooLarge { len: usize, max: usize },
    TruncatedHeader,
    TruncatedPayload,
    InvalidJson(String),
    Io(String),
}

impl std::fmt::Display for NativeMsgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyMessage => write!(f, "native message length must be > 0"),
            Self::MessageTooLarge { len, max } => {
                write!(f, "native message size {len} exceeds {max} byte limit")
            }
            Self::TruncatedHeader => write!(f, "unexpected EOF while reading 4-byte length header"),
            Self::TruncatedPayload => write!(f, "unexpected EOF while reading native message body"),
            Self::InvalidJson(e) => write!(f, "invalid UTF-8 JSON payload: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for NativeMsgError {}

/// Read one length-prefixed WebExtensions Native Messaging JSON frame.
/// Returns `Ok(None)` on clean EOF at a message boundary.
pub fn read_native_message<R: Read>(reader: &mut R) -> Result<Option<Value>, NativeMsgError> {
    let mut header = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        match reader.read(&mut header[read_so_far..]) {
            Ok(0) => {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(NativeMsgError::TruncatedHeader);
            }
            Ok(n) => read_so_far += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(NativeMsgError::Io(e.to_string())),
        }
    }

    let len = u32::from_le_bytes(header) as usize;
    if len == 0 {
        return Err(NativeMsgError::EmptyMessage);
    }
    if len > MAX_NATIVE_MESSAGE_BYTES {
        return Err(NativeMsgError::MessageTooLarge {
            len,
            max: MAX_NATIVE_MESSAGE_BYTES,
        });
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            NativeMsgError::TruncatedPayload
        } else {
            NativeMsgError::Io(e.to_string())
        }
    })?;

    let text =
        std::str::from_utf8(&payload).map_err(|e| NativeMsgError::InvalidJson(e.to_string()))?;
    serde_json::from_str::<Value>(text)
        .map(Some)
        .map_err(|e| NativeMsgError::InvalidJson(e.to_string()))
}

/// Write one length-prefixed WebExtensions Native Messaging JSON frame.
pub fn write_native_message<W: Write>(writer: &mut W, msg: &Value) -> Result<(), NativeMsgError> {
    let bytes = serde_json::to_vec(msg).map_err(|e| NativeMsgError::InvalidJson(e.to_string()))?;
    if bytes.is_empty() {
        return Err(NativeMsgError::EmptyMessage);
    }
    if bytes.len() > MAX_NATIVE_MESSAGE_BYTES {
        return Err(NativeMsgError::MessageTooLarge {
            len: bytes.len(),
            max: MAX_NATIVE_MESSAGE_BYTES,
        });
    }
    let len = bytes.len() as u32;
    writer
        .write_all(&len.to_le_bytes())
        .map_err(|e| NativeMsgError::Io(e.to_string()))?;
    writer
        .write_all(&bytes)
        .map_err(|e| NativeMsgError::Io(e.to_string()))?;
    writer
        .flush()
        .map_err(|e| NativeMsgError::Io(e.to_string()))
}

// ── Strict Origin & eTLD+1 Domain Matching Security ─────────────────────────

/// Common multi-part public suffixes (ccTLD second-level zones & shared hosting
/// platforms where sibling subdomains belong to independent tenants).
const MULTI_PART_PUBLIC_SUFFIXES: &[&str] = &[
    // Country-code second-level public suffixes
    "ac.uk",
    "co.uk",
    "gov.uk",
    "ltd.uk",
    "me.uk",
    "net.uk",
    "nhs.uk",
    "org.uk",
    "plc.uk",
    "sch.uk",
    "com.au",
    "edu.au",
    "gov.au",
    "id.au",
    "net.au",
    "org.au",
    "co.jp",
    "ac.jp",
    "ad.jp",
    "ed.jp",
    "go.jp",
    "gr.jp",
    "lg.jp",
    "ne.jp",
    "or.jp",
    "com.br",
    "gov.br",
    "net.br",
    "org.br",
    "com.cn",
    "edu.cn",
    "gov.cn",
    "net.cn",
    "org.cn",
    "com.hk",
    "edu.hk",
    "gov.hk",
    "net.hk",
    "org.hk",
    "com.sg",
    "edu.sg",
    "gov.sg",
    "net.sg",
    "org.sg",
    "com.tw",
    "edu.tw",
    "gov.tw",
    "net.tw",
    "org.tw",
    "co.nz",
    "ac.nz",
    "govt.nz",
    "net.nz",
    "org.nz",
    "co.za",
    "gov.za",
    "net.za",
    "org.za",
    "co.in",
    "ac.in",
    "gov.in",
    "net.in",
    "org.in",
    "co.kr",
    "go.kr",
    "ne.kr",
    "or.kr",
    "com.mx",
    "gob.mx",
    "net.mx",
    "org.mx",
    "com.tr",
    "gov.tr",
    "net.tr",
    "org.tr",
    "com.ar",
    "gov.ar",
    "net.ar",
    "org.ar",
    "com.pl",
    "net.pl",
    "org.pl",
    "com.ua",
    "net.ua",
    "org.ua",
    "co.il",
    "org.il",
    "co.id",
    "or.id",
    "com.my",
    "net.my",
    "org.my",
    "com.ph",
    "net.ph",
    "org.ph",
    "com.vn",
    "net.vn",
    "org.vn",
    "com.sa",
    "com.eg",
    "com.ng",
    "co.th",
    "com.pk",
    "com.co",
    "com.pe",
    "com.ve",
    "com.es",
    "nom.es",
    "org.es",
    "co.at",
    "or.at",
    "com.ru",
    "net.ru",
    "org.ru",
    "com.pt",
    "co.ke",
    // Multi-tenant hosting platforms (PSL Private section)
    "github.io",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "appspot.com",
    "web.app",
    "firebaseapp.com",
    "cloudfront.net",
    "amazonaws.com",
    "s3.amazonaws.com",
    "azurewebsites.net",
    "fly.dev",
    "onrender.com",
    "railway.app",
    "surge.sh",
    "itch.io",
    "tumblr.com",
    "blogspot.com",
    "wordpress.com",
    "notion.site",
    "myshopify.com",
    "repl.co",
    "replit.app",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "eu.org",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOrigin {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub canonical_origin: String,
    pub is_ip: bool,
}

/// Strictly parse an HTTP or HTTPS origin/URL. Rejects non-web schemes
/// (`javascript:`, `data:`, `file:`, `chrome:`, `about:`, etc.), embedded
/// userinfo (`user:pass@host`), whitespace, and malformed hostnames.
pub fn parse_origin(raw: &str) -> Option<ParsedOrigin> {
    let s = raw.trim();
    if s.is_empty()
        || s.bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    let (scheme_raw, rest) = s.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }

    let (host_raw, port_raw) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ipv6, tail) = after_bracket.split_once(']')?;
        let port = if tail.is_empty() {
            None
        } else {
            Some(tail.strip_prefix(':')?)
        };
        (format!("[{ipv6}]"), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            // Bare IPv6 without brackets is invalid in URLs
            return None;
        }
        (h.to_string(), Some(p))
    } else {
        (authority.to_string(), None)
    };

    let port = match port_raw {
        None => None,
        Some("") => return None,
        Some(p) => {
            let parsed = p.parse::<u16>().ok()?;
            if parsed == 0 {
                return None;
            }
            Some(parsed)
        }
    };

    let (host, is_ip) = normalize_strict_host(&host_raw)?;

    let default_port = if scheme == "https" { 443 } else { 80 };
    let canonical_origin = match port {
        Some(p) if p != default_port => format!("{scheme}://{host}:{p}"),
        _ => format!("{scheme}://{host}"),
    };

    Some(ParsedOrigin {
        scheme,
        host,
        port,
        canonical_origin,
        is_ip,
    })
}

fn normalize_strict_host(raw: &str) -> Option<(String, bool)> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if lower.starts_with('[') && lower.ends_with(']') {
        let inner = &lower[1..lower.len() - 1];
        let ip: IpAddr = inner.parse().ok()?;
        if !ip.is_ipv6() {
            return None;
        }
        return Some((format!("[{ip}]"), true));
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        return Some((ip.to_string(), true));
    }

    let trimmed = lower.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 || trimmed.contains("..") {
        return None;
    }
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
    }
    Some((trimmed.to_string(), false))
}

/// Parse a stored credential's `domain` field safely into `(host, is_ip)`.
pub fn parse_stored_domain(raw: &str) -> Option<(String, bool)> {
    let s = raw.trim();
    if s.is_empty()
        || s.bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    if s.contains("://") {
        let parsed = parse_origin(s)?;
        return Some((parsed.host, parsed.is_ip));
    }
    let authority = s.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host_raw = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ipv6, _) = after_bracket.split_once(']')?;
        format!("[{ipv6}]")
    } else if let Some((h, _p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return None;
        }
        h.to_string()
    } else {
        authority.to_string()
    };
    normalize_strict_host(&host_raw)
}

/// Compute the registrable domain (eTLD+1) of a normalized DNS host.
/// Returns `None` for IP addresses, `localhost`, single-label hosts, or bare
/// public suffixes (e.g. `com`, `co.uk`, `github.io`).
pub fn registrable_domain(host: &str) -> Option<String> {
    let (norm, is_ip) = normalize_strict_host(host)?;
    if is_ip || norm == "localhost" {
        return None;
    }
    let labels: Vec<&str> = norm.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    // Reject bare single-label TLD or bare multi-part public suffix.
    if MULTI_PART_PUBLIC_SUFFIXES.contains(&norm.as_str()) {
        return None;
    }

    // Check longest matching multi-part public suffix (up to 3 labels like s3.amazonaws.com).
    for suffix_len in (2..=3).rev() {
        if labels.len() > suffix_len {
            let candidate_suffix = labels[labels.len() - suffix_len..].join(".");
            if MULTI_PART_PUBLIC_SUFFIXES.contains(&candidate_suffix.as_str()) {
                return Some(labels[labels.len() - suffix_len - 1..].join("."));
            }
        } else if labels.len() == suffix_len {
            let candidate_suffix = labels.join(".");
            if MULTI_PART_PUBLIC_SUFFIXES.contains(&candidate_suffix.as_str()) {
                return None;
            }
        }
    }

    // Standard single-label TLD: eTLD+1 is last 2 labels.
    Some(labels[labels.len() - 2..].join("."))
}

fn strip_www(host: &str) -> &str {
    host.strip_prefix("www.").unwrap_or(host)
}

/// Securely determine whether a stored credential domain matches a browser tab origin.
///
/// Returns a lower-is-better rank:
/// - `Some(0)`: Exact host match (`github.com` == `github.com`, or exact IP/localhost)
/// - `Some(1)`: `www.` alias match (`www.github.com` <-> `github.com`)
/// - `Some(2)`: Parent/child subdomain match (`sub.github.com` <-> `github.com`)
/// - `Some(3)`: Sibling subdomain sharing the same eTLD+1 (`login.github.com` <-> `gist.github.com`)
/// - `None`: No safe match (different registrable domain, public suffix, or invalid origin)
pub fn match_origin_to_stored_domain(origin_str: &str, stored_domain: &str) -> Option<u8> {
    let origin = parse_origin(origin_str)?;
    let (stored_host, stored_is_ip) = parse_stored_domain(stored_domain)?;

    if origin.is_ip || stored_is_ip || origin.host == "localhost" || stored_host == "localhost" {
        return if origin.host == stored_host {
            Some(0)
        } else {
            None
        };
    }

    let origin_etld1 = registrable_domain(&origin.host)?;
    let stored_etld1 = registrable_domain(&stored_host)?;
    if origin_etld1 != stored_etld1 {
        return None;
    }

    if origin.host == stored_host {
        return Some(0);
    }
    if strip_www(&origin.host) == strip_www(&stored_host) {
        return Some(1);
    }
    if origin.host.ends_with(&format!(".{stored_host}"))
        || stored_host.ends_with(&format!(".{orig}", orig = origin.host))
    {
        return Some(2);
    }
    // Same verified eTLD+1 (e.g., accounts.example.com & app.example.com)
    Some(3)
}

/// W3C WebAuthn §5.1.3 RP ID validation against a browser tab origin.
///
/// - Requires `https:` (or `http:` only for `localhost` / loopback).
/// - `rp_id` must be equal to `origin.host` or a registrable domain suffix of `origin.host`.
/// - `rp_id` cannot be an IP address or a bare public suffix (`com`, `co.uk`, `github.io`).
pub fn rp_id_matches_origin(origin_str: &str, rp_id: &str) -> bool {
    let Some(origin) = parse_origin(origin_str) else {
        return false;
    };
    let is_loopback = origin.host == "localhost"
        || origin.host.ends_with(".localhost")
        || origin.host == "127.0.0.1"
        || origin.host == "[::1]";
    if origin.scheme != "https" && !is_loopback {
        return false;
    }

    let Some((norm_rp, rp_is_ip)) = normalize_strict_host(rp_id) else {
        return false;
    };
    if origin.is_ip || rp_is_ip {
        return false;
    }
    if norm_rp == "localhost" {
        return origin.host == "localhost" || origin.host.ends_with(".localhost");
    }
    if registrable_domain(&norm_rp).is_none() {
        return false;
    }
    origin.host == norm_rp || origin.host.ends_with(&format!(".{norm_rp}"))
}

// ── Password Generator ──────────────────────────────────────────────────────

pub fn generate_password_json(req: &Value) -> Value {
    let style = req
        .get("style")
        .and_then(|v| v.as_str())
        .unwrap_or("apple")
        .trim()
        .to_ascii_lowercase();

    if style == "apple" || style.is_empty() {
        let password = generate_apple_strong_password();
        return json!({
            "ok": true,
            "password": password,
            "style": "apple",
            "length": password.len(),
            "entropy_bits": 71,
        });
    }

    let length = req
        .get("length")
        .and_then(|v| v.as_u64())
        .unwrap_or(20)
        .clamp(8, 128) as usize;
    let use_upper = req
        .get("uppercase")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let use_lower = req
        .get("lowercase")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let use_digits = req.get("digits").and_then(|v| v.as_bool()).unwrap_or(true);
    let use_symbols = req.get("symbols").and_then(|v| v.as_bool()).unwrap_or(true);
    let avoid_ambiguous = req
        .get("avoid_ambiguous")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let lower: &[u8] = if avoid_ambiguous {
        b"abcdefghjkmnpqrstuvwxyz"
    } else {
        b"abcdefghijklmnopqrstuvwxyz"
    };
    let upper: &[u8] = if avoid_ambiguous {
        b"ABCDEFGHJKMNPQRSTUVWXYZ"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    };
    let digits: &[u8] = if avoid_ambiguous {
        b"23456789"
    } else {
        b"0123456789"
    };
    let symbols: &[u8] = b"!@#$%^&*-_=+?~";

    let mut classes: Vec<&[u8]> = Vec::new();
    if use_lower {
        classes.push(lower);
    }
    if use_upper {
        classes.push(upper);
    }
    if use_digits {
        classes.push(digits);
    }
    if use_symbols {
        classes.push(symbols);
    }
    if classes.is_empty() {
        classes.push(lower);
        classes.push(upper);
        classes.push(digits);
    }

    let mut alphabet = Vec::new();
    for c in &classes {
        alphabet.extend_from_slice(c);
    }

    let mut rng = OsRng;
    let mut chars: Vec<char> = Vec::with_capacity(length);
    for c in &classes {
        if chars.len() < length {
            let idx = rng.gen_range(0..c.len());
            chars.push(c[idx] as char);
        }
    }
    while chars.len() < length {
        let idx = rng.gen_range(0..alphabet.len());
        chars.push(alphabet[idx] as char);
    }
    chars.shuffle(&mut rng);
    let password: String = chars.into_iter().collect();
    let entropy_bits = ((alphabet.len() as f64).log2() * (length as f64)).round() as u32;

    json!({
        "ok": true,
        "password": password,
        "style": "custom",
        "length": password.len(),
        "entropy_bits": entropy_bits,
    })
}

/// Apple AutoFill-style strong password: `xxxxxx-xxxxxx-xxxxxx` (20 chars),
/// guaranteed to include at least one uppercase letter and one digit while
/// avoiding visually ambiguous characters (`l`, `I`, `1`, `O`, `0`).
pub fn generate_apple_strong_password() -> String {
    const LOWER: &[u8] = b"abcdefghjkmnpqrstuvwxyz";
    const UPPER: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ";
    const DIGITS: &[u8] = b"23456789";

    let mut rng = OsRng;
    let mut chars = [b'a'; 18];
    for ch in &mut chars {
        *ch = LOWER[rng.gen_range(0..LOWER.len())];
    }
    // Place 2 uppercase letters and 2 digits at distinct random positions.
    let mut positions: Vec<usize> = (0..18).collect();
    positions.shuffle(&mut rng);
    chars[positions[0]] = UPPER[rng.gen_range(0..UPPER.len())];
    chars[positions[1]] = UPPER[rng.gen_range(0..UPPER.len())];
    chars[positions[2]] = DIGITS[rng.gen_range(0..DIGITS.len())];
    chars[positions[3]] = DIGITS[rng.gen_range(0..DIGITS.len())];

    let mut out = String::with_capacity(20);
    for (i, &b) in chars.iter().enumerate() {
        if i == 6 || i == 12 {
            out.push('-');
        }
        out.push(b as char);
    }
    out
}

// ── Daemon Bridge Abstraction ───────────────────────────────────────────────

pub trait DaemonBridge {
    fn rpc(&self, payload: &Value, timeout: Duration) -> Result<Value, String>;
}

pub struct UnixDaemonBridge {
    paths: IcpPaths,
    allow_autostart: bool,
}

impl UnixDaemonBridge {
    pub fn new(paths: IcpPaths, allow_autostart: bool) -> Self {
        Self {
            paths,
            allow_autostart,
        }
    }

    fn candidate_sockets(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for var in ["ICP_KEYCHAIN_SOCKET", "ICP_ORION_SOCKET"] {
            if let Ok(v) = std::env::var(var) {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    out.push(PathBuf::from(trimmed));
                }
            }
        }
        out.push(self.paths.keychain_socket_path());
        out.push(self.paths.socket_path());
        out
    }

    fn try_connect(&self, timeout: Duration) -> Option<UnixStream> {
        for p in self.candidate_sockets() {
            if p.exists() {
                if let Ok(stream) = UnixStream::connect(&p) {
                    let _ = stream.set_read_timeout(Some(timeout));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                    return Some(stream);
                }
            }
        }
        None
    }

    fn try_autostart(&self) {
        if !self.allow_autostart {
            return;
        }
        // First try systemd user service cleanly.
        let _ = Command::new("systemctl")
            .args(["--user", "start", "icp-orion-daemon.service"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        for _ in 0..8 {
            if self.try_connect(Duration::from_secs(1)).is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(120));
        }

        // Fallback: spawn current binary in `serve` mode detached.
        if let Ok(exe) = std::env::current_exe() {
            let _ = Command::new(exe)
                .arg("serve")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            for _ in 0..8 {
                if self.try_connect(Duration::from_secs(1)).is_some() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(120));
            }
        }
    }
}

impl DaemonBridge for UnixDaemonBridge {
    fn rpc(&self, payload: &Value, timeout: Duration) -> Result<Value, String> {
        let stream = match self.try_connect(timeout) {
            Some(s) => s,
            None => {
                self.try_autostart();
                self.try_connect(timeout).ok_or_else(|| {
                    "icp-keychaind is not running (start icp-orion-daemon.service or open Passwords)".to_string()
                })?
            }
        };

        let mut stream = stream;
        let mut raw = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
        raw.push(b'\n');
        stream
            .write_all(&raw)
            .map_err(|e| format!("daemon socket write error: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("daemon socket flush error: {e}"))?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("daemon socket read error: {e}"))?;
        if n == 0 {
            return Err("daemon closed connection".into());
        }
        serde_json::from_str(&line).map_err(|e| format!("invalid daemon JSON: {e}"))
    }
}

// ── Native Messaging Request Dispatcher ─────────────────────────────────────

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn attach_id(mut resp: Value, id: Option<&Value>) -> Value {
    if let (Some(id_val), Some(obj)) = (id, resp.as_object_mut()) {
        obj.insert("id".into(), id_val.clone());
    }
    resp
}

fn daemon_offline_error(err: &str) -> Value {
    json!({
        "ok": false,
        "daemon_running": false,
        "locked": true,
        "error": err,
        "hint": "Start the Passwords daemon with `systemctl --user start icp-orion-daemon.service` or open the Passwords app.",
    })
}

fn locked_error() -> Value {
    json!({
        "ok": false,
        "daemon_running": true,
        "locked": true,
        "auth_required": true,
        "error": "Vault is locked. Unlock Passwords to access credentials.",
    })
}

fn decorate_totp_fields(cred: &Value, now: i64) -> Value {
    let mut obj = cred.as_object().cloned().unwrap_or_default();
    let expires = obj
        .get("totp_expires")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let period = obj
        .get("totp_period")
        .and_then(|v| v.as_i64())
        .unwrap_or(30);
    let has_totp = obj
        .get("has_totp")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let remaining = if has_totp && expires > now {
        expires - now
    } else {
        0
    };
    obj.insert("totp_remaining".into(), Value::from(remaining));
    if has_totp && period <= 0 {
        obj.insert("totp_period".into(), Value::from(30));
    }
    Value::Object(obj)
}

/// Handle a single decoded Native Messaging request JSON object and produce a
/// JSON response object (echoing `id` if present).
pub fn handle_native_request<B: DaemonBridge>(req: &Value, bridge: &B) -> Value {
    let req_id = req.get("id");
    let op = req
        .get("op")
        .or_else(|| req.get("action"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();

    let resp = match op {
        "ping" => json!({
            "ok": true,
            "pong": true,
            "host": NATIVE_HOST_NAME,
            "version": env!("CARGO_PKG_VERSION"),
        }),
        "status" => handle_nm_status(bridge),
        "unlock" => handle_nm_unlock(req, bridge),
        "lock" => handle_nm_lock(bridge),
        "list_for_origin" => handle_nm_list_for_origin(req, bridge),
        "search" => handle_nm_search(req, bridge),
        "get_totp" => handle_nm_get_totp(req, bridge),
        "save_password" => handle_nm_save_password(req, bridge),
        "update_password" => handle_nm_update_password(req, bridge),
        "generate_password" => generate_password_json(req),
        "passkey_list" => handle_nm_passkey_list(req, bridge),
        "passkey_get" => handle_nm_passkey_get(req, bridge),
        "passkey_create" => handle_nm_passkey_create(req, bridge),
        other => json!({
            "ok": false,
            "error": format!("unknown native-messaging op {other:?}"),
        }),
    };

    attach_id(resp, req_id)
}

fn handle_nm_status<B: DaemonBridge>(bridge: &B) -> Value {
    let st = match bridge.rpc(&json!({"op": "status"}), Duration::from_secs(5)) {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "ok": true,
                "daemon_running": false,
                "version": env!("CARGO_PKG_VERSION"),
                "logged_in": false,
                "joined": false,
                "locked": true,
                "password_count": 0,
                "totp_count": 0,
                "passkey_count": 0,
                "wifi_count": 0,
                "total_count": 0,
                "error": e,
                "auth_methods": {
                    "touch_id_available": false,
                    "touch_id_enrolled": false,
                    "touch_id_enabled": false,
                    "touch_id_ready": false,
                    "security_key_enabled": false,
                    "security_key_ready": false,
                    "allow_password_fallback": true,
                },
            });
        }
    };

    let pw = st
        .get("password_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let totp = st.get("totp_count").and_then(|v| v.as_u64()).unwrap_or(0);
    let pk = st
        .get("passkey_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let wifi = st.get("wifi_count").and_then(|v| v.as_u64()).unwrap_or(0);

    let tid_avail = st
        .get("touch_id_available")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let tid_enrolled = st
        .get("touch_id_enrolled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let tid_enabled = st
        .get("touch_id_enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let sk_enabled = st
        .get("security_key_enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let sk_count = st
        .get("security_keys")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let allow_pw = st
        .get("allow_password_fallback")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    json!({
        "ok": true,
        "daemon_running": true,
        "version": st.get("version").and_then(|v| v.as_str()).unwrap_or(env!("CARGO_PKG_VERSION")),
        "logged_in": st.get("logged_in").and_then(|v| v.as_bool()).unwrap_or(false),
        "joined": st.get("joined").and_then(|v| v.as_bool()).unwrap_or(false),
        "account": st.get("account").and_then(|v| v.as_str()).unwrap_or(""),
        "locked": st.get("locked").and_then(|v| v.as_bool()).unwrap_or(false),
        "require_auth": st.get("require_auth").and_then(|v| v.as_bool()).unwrap_or(false),
        "syncing": st.get("syncing").and_then(|v| v.as_bool()).unwrap_or(false),
        "last_sync_ts": st.get("last_sync_ts").and_then(|v| v.as_i64()).unwrap_or(0),
        "password_count": pw,
        "totp_count": totp,
        "passkey_count": pk,
        "wifi_count": wifi,
        "total_count": pw + pk + wifi,
        "security_backend": st.get("security_backend").and_then(|v| v.as_str()).unwrap_or(""),
        "security_detail": st.get("security_detail").and_then(|v| v.as_str()).unwrap_or(""),
        "hardware_backed": st.get("hardware_backed").and_then(|v| v.as_bool()).unwrap_or(false),
        "auth_methods": {
            "touch_id_available": tid_avail,
            "touch_id_enrolled": tid_enrolled,
            "touch_id_enabled": tid_enabled,
            "touch_id_ready": tid_avail && tid_enrolled && tid_enabled,
            "touch_id_detail": st.get("touch_id_detail").and_then(|v| v.as_str()).unwrap_or(""),
            "security_key_enabled": sk_enabled,
            "security_key_ready": sk_enabled && sk_count > 0,
            "security_keys": st.get("security_keys").cloned().unwrap_or_else(|| json!([])),
            "fido2_devices": st.get("fido2_devices").cloned().unwrap_or_else(|| json!([])),
            "allow_password_fallback": allow_pw,
        },
    })
}

fn handle_nm_unlock<B: DaemonBridge>(req: &Value, bridge: &B) -> Value {
    let mut payload = Map::new();
    payload.insert("op".into(), Value::String("auth_check".into()));
    let reason = req
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("Unlock iCloud Passwords for Browser AutoFill");
    payload.insert("reason".into(), Value::String(reason.to_string()));
    if let Some(method) = req
        .get("method")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        payload.insert("method".into(), Value::String(method.to_string()));
    }
    if let Some(pin) = req
        .get("pin")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        payload.insert("pin".into(), Value::String(pin.to_string()));
    }

    match bridge.rpc(&Value::Object(payload), Duration::from_secs(65)) {
        Ok(resp) => {
            let ok = resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false)
                && resp
                    .get("authenticated")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
            if ok {
                json!({
                    "ok": true,
                    "authenticated": true,
                    "locked": false,
                    "method_used": resp.get("method_used").and_then(|v| v.as_str()).unwrap_or("auto"),
                    "key_label": resp.get("key_label").cloned().unwrap_or(Value::Null),
                })
            } else {
                let err = resp
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Unlock failed or was cancelled.");
                json!({
                    "ok": false,
                    "authenticated": false,
                    "locked": true,
                    "pin_required": resp.get("pin_required").and_then(|v| v.as_bool()).unwrap_or(false),
                    "error": err,
                    "hint": "You can also unlock Passwords via Touch ID, your enrolled YubiKey, or the desktop Passwords app.",
                })
            }
        }
        Err(e) => daemon_offline_error(&e),
    }
}

fn handle_nm_lock<B: DaemonBridge>(bridge: &B) -> Value {
    match bridge.rpc(&json!({"op": "lock_now"}), Duration::from_secs(5)) {
        Ok(resp) => json!({
            "ok": true,
            "locked": resp.get("locked").and_then(|v| v.as_bool()).unwrap_or(true),
        }),
        Err(e) => daemon_offline_error(&e),
    }
}

fn handle_nm_list_for_origin<B: DaemonBridge>(req: &Value, bridge: &B) -> Value {
    let raw_origin = req
        .get("origin")
        .or_else(|| req.get("url"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let Some(parsed) = parse_origin(raw_origin) else {
        return json!({
            "ok": false,
            "error": "invalid or unsupported origin (must be http:// or https://)",
        });
    };

    let vault = match bridge.rpc(&json!({"op": "list_vault"}), Duration::from_secs(15)) {
        Ok(v) => v,
        Err(e) => return daemon_offline_error(&e),
    };
    if vault.get("auth_required").and_then(|v| v.as_bool()) == Some(true) {
        return locked_error();
    }
    if vault.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return json!({
            "ok": false,
            "error": vault.get("error").and_then(|v| v.as_str()).unwrap_or("failed to query vault"),
        });
    }

    let now = now_unix_secs();
    let mut ranked_creds: Vec<(u8, f64, String, String, Value)> = Vec::new();
    if let Some(arr) = vault.get("credentials").and_then(|v| v.as_array()) {
        for c in arr {
            let stored_domain = c.get("domain").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(rank) =
                match_origin_to_stored_domain(&parsed.canonical_origin, stored_domain)
            {
                let last_used = c.get("last_used").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let mdat = c.get("mdat").and_then(|v| v.as_f64()).unwrap_or(0.0);
                let recency = if last_used > 0.0 { last_used } else { mdat };
                let title = c
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let username = c
                    .get("username")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                ranked_creds.push((rank, recency, title, username, decorate_totp_fields(c, now)));
            }
        }
    }

    ranked_creds.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    let credentials: Vec<Value> = ranked_creds.into_iter().map(|(_, _, _, _, v)| v).collect();

    let mut passkeys: Vec<Value> = Vec::new();
    if let Some(arr) = vault.get("passkeys").and_then(|v| v.as_array()) {
        for pk in arr {
            let rp_id = pk
                .get("rp_id")
                .or_else(|| pk.get("rpId"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if rp_id_matches_origin(&parsed.canonical_origin, rp_id) {
                passkeys.push(pk.clone());
            }
        }
    }

    json!({
        "ok": true,
        "origin": parsed.canonical_origin,
        "host": parsed.host,
        "credentials": credentials,
        "passkeys": passkeys,
    })
}

fn handle_nm_search<B: DaemonBridge>(req: &Value, bridge: &B) -> Value {
    let query = req
        .get("query")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let origin_hint = req
        .get("origin")
        .and_then(|v| v.as_str())
        .and_then(parse_origin);
    let limit = req
        .get("limit")
        .and_then(|v| v.as_u64())
        .map(|n| (n as usize).clamp(1, MAX_SEARCH_RESULTS))
        .unwrap_or(MAX_SEARCH_RESULTS);

    let vault = match bridge.rpc(&json!({"op": "list_vault"}), Duration::from_secs(15)) {
        Ok(v) => v,
        Err(e) => return daemon_offline_error(&e),
    };
    if vault.get("auth_required").and_then(|v| v.as_bool()) == Some(true) {
        return locked_error();
    }
    if vault.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return json!({
            "ok": false,
            "error": vault.get("error").and_then(|v| v.as_str()).unwrap_or("failed to search vault"),
        });
    }

    let now = now_unix_secs();
    let tokens: Vec<&str> = query.split_whitespace().collect();

    let mut creds: Vec<(u8, f64, String, Value)> = Vec::new();
    if let Some(arr) = vault.get("credentials").and_then(|v| v.as_array()) {
        for c in arr {
            let domain = c.get("domain").and_then(|v| v.as_str()).unwrap_or("");
            let title = c.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let username = c.get("username").and_then(|v| v.as_str()).unwrap_or("");
            let notes = c.get("notes").and_then(|v| v.as_str()).unwrap_or("");
            let group = c.get("group").and_then(|v| v.as_str()).unwrap_or("");

            if !tokens.is_empty() {
                let haystack = format!(
                    "{} {} {} {} {}",
                    domain.to_ascii_lowercase(),
                    title.to_ascii_lowercase(),
                    username.to_ascii_lowercase(),
                    notes.to_ascii_lowercase(),
                    group.to_ascii_lowercase()
                );
                if !tokens.iter().all(|tok| haystack.contains(tok)) {
                    continue;
                }
            }

            let origin_rank = origin_hint
                .as_ref()
                .and_then(|o| match_origin_to_stored_domain(&o.canonical_origin, domain))
                .unwrap_or(10);
            let last_used = c.get("last_used").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let mdat = c.get("mdat").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let recency = if last_used > 0.0 { last_used } else { mdat };
            let sort_name = if !title.is_empty() { title } else { domain }.to_ascii_lowercase();
            creds.push((
                origin_rank,
                recency,
                sort_name,
                decorate_totp_fields(c, now),
            ));
        }
    }

    creds.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal))
            .then_with(|| a.2.cmp(&b.2))
    });
    let total_credentials = creds.len();
    let credentials: Vec<Value> = creds
        .into_iter()
        .take(limit)
        .map(|(_, _, _, v)| v)
        .collect();

    let mut passkeys: Vec<Value> = Vec::new();
    if let Some(arr) = vault.get("passkeys").and_then(|v| v.as_array()) {
        for pk in arr {
            let rp_id = pk.get("rp_id").and_then(|v| v.as_str()).unwrap_or("");
            let user_name = pk.get("user_name").and_then(|v| v.as_str()).unwrap_or("");
            let display_name = pk
                .get("display_name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !tokens.is_empty() {
                let haystack = format!(
                    "{} {} {}",
                    rp_id.to_ascii_lowercase(),
                    user_name.to_ascii_lowercase(),
                    display_name.to_ascii_lowercase()
                );
                if !tokens.iter().all(|tok| haystack.contains(tok)) {
                    continue;
                }
            }
            passkeys.push(pk.clone());
            if passkeys.len() >= limit {
                break;
            }
        }
    }

    json!({
        "ok": true,
        "query": query,
        "total_credentials": total_credentials,
        "credentials": credentials,
        "passkeys": passkeys,
    })
}

fn handle_nm_get_totp<B: DaemonBridge>(req: &Value, bridge: &B) -> Value {
    let record_uuid = req
        .get("record_uuid")
        .or_else(|| req.get("uuid"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let domain = req
        .get("domain")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let username = req
        .get("username")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();

    if record_uuid.is_empty() && domain.is_empty() {
        return json!({ "ok": false, "error": "record_uuid or domain is required" });
    }

    // Use `list_vault` when looking up by record_uuid (since `totp_codes` doesn't include record_uuid),
    // and `totp_codes` when matching by (domain, username). Both enforce daemon lock state!
    let now = now_unix_secs();
    if !record_uuid.is_empty() {
        let vault = match bridge.rpc(&json!({"op": "list_vault"}), Duration::from_secs(10)) {
            Ok(v) => v,
            Err(e) => return daemon_offline_error(&e),
        };
        if vault.get("auth_required").and_then(|v| v.as_bool()) == Some(true) {
            return locked_error();
        }
        if let Some(arr) = vault.get("credentials").and_then(|v| v.as_array()) {
            if let Some(c) = arr
                .iter()
                .find(|c| c.get("record_uuid").and_then(|v| v.as_str()) == Some(record_uuid))
            {
                let code = c
                    .get("verification_code")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if code.is_empty() {
                    return json!({ "ok": false, "error": "account does not have a verification code" });
                }
                let expires = c.get("totp_expires").and_then(|v| v.as_i64()).unwrap_or(0);
                let period = c.get("totp_period").and_then(|v| v.as_i64()).unwrap_or(30);
                return json!({
                    "ok": true,
                    "record_uuid": record_uuid,
                    "domain": c.get("domain").and_then(|v| v.as_str()).unwrap_or(""),
                    "username": c.get("username").and_then(|v| v.as_str()).unwrap_or(""),
                    "code": code,
                    "expires": expires,
                    "period": period,
                    "remaining": (expires - now).max(0),
                });
            }
        }
        return json!({ "ok": false, "error": "credential not found" });
    }

    let resp = match bridge.rpc(&json!({"op": "totp_codes"}), Duration::from_secs(10)) {
        Ok(v) => v,
        Err(e) => return daemon_offline_error(&e),
    };
    if resp.get("auth_required").and_then(|v| v.as_bool()) == Some(true) {
        return locked_error();
    }
    if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return json!({
            "ok": false,
            "error": resp.get("error").and_then(|v| v.as_str()).unwrap_or("failed to fetch TOTP codes"),
        });
    }

    let wanted_host = parse_stored_domain(domain)
        .map(|(h, _)| h)
        .unwrap_or_else(|| domain.to_ascii_lowercase());
    if let Some(arr) = resp.get("codes").and_then(|v| v.as_array()) {
        for item in arr {
            let item_domain = item.get("domain").and_then(|v| v.as_str()).unwrap_or("");
            let item_user = item.get("username").and_then(|v| v.as_str()).unwrap_or("");
            let item_host = parse_stored_domain(item_domain)
                .map(|(h, _)| h)
                .unwrap_or_else(|| item_domain.to_ascii_lowercase());
            let domain_ok = item_host == wanted_host || item_domain.eq_ignore_ascii_case(domain);
            let user_ok = username.is_empty() || item_user.eq_ignore_ascii_case(username);
            if domain_ok && user_ok {
                let expires = item
                    .get("totp_expires")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0);
                let period = item
                    .get("totp_period")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(30);
                return json!({
                    "ok": true,
                    "domain": item_domain,
                    "username": item_user,
                    "code": item.get("verification_code").and_then(|v| v.as_str()).unwrap_or(""),
                    "expires": expires,
                    "period": period,
                    "remaining": (expires - now).max(0),
                });
            }
        }
    }

    json!({ "ok": false, "error": "no matching verification code found" })
}

fn handle_nm_save_password<B: DaemonBridge>(req: &Value, bridge: &B) -> Value {
    let raw_domain = req
        .get("origin")
        .or_else(|| req.get("domain"))
        .or_else(|| req.get("url"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let domain = if let Some(parsed) = parse_origin(raw_domain) {
        parsed.host
    } else if let Some((h, _)) = parse_stored_domain(raw_domain) {
        h
    } else {
        return json!({ "ok": false, "error": "valid domain or origin is required" });
    };

    let username = req
        .get("username")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let password = req
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if password.is_empty() {
        return json!({ "ok": false, "error": "password is required" });
    }

    let mut payload = Map::new();
    payload.insert("op".into(), Value::String("create_password".into()));
    payload.insert("require_unlocked".into(), Value::Bool(true));
    payload.insert("domain".into(), Value::String(domain));
    payload.insert("username".into(), Value::String(username));
    payload.insert("password".into(), Value::String(password));
    if let Some(title) = req
        .get("title")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
    {
        payload.insert("title".into(), Value::String(title.trim().to_string()));
    }
    if let Some(notes) = req
        .get("notes")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        payload.insert("notes".into(), Value::String(notes.to_string()));
    }

    match bridge.rpc(&Value::Object(payload), Duration::from_secs(60)) {
        Ok(resp) => {
            if resp.get("auth_required").and_then(|v| v.as_bool()) == Some(true) {
                return locked_error();
            }
            resp
        }
        Err(e) => daemon_offline_error(&e),
    }
}

fn handle_nm_update_password<B: DaemonBridge>(req: &Value, bridge: &B) -> Value {
    let uuid = req
        .get("uuid")
        .or_else(|| req.get("record_uuid"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let expected_etag = req
        .get("expected_etag")
        .or_else(|| req.get("etag"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if uuid.is_empty() || expected_etag.is_empty() {
        return json!({ "ok": false, "error": "uuid and expected_etag are required" });
    }

    let mut payload = Map::new();
    payload.insert("op".into(), Value::String("update_password".into()));
    payload.insert("require_unlocked".into(), Value::Bool(true));
    payload.insert("uuid".into(), Value::String(uuid));
    payload.insert("expected_etag".into(), Value::String(expected_etag));

    if let Some(raw_domain) = req
        .get("domain")
        .or_else(|| req.get("origin"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
    {
        if let Some(parsed) = parse_origin(raw_domain) {
            payload.insert("domain".into(), Value::String(parsed.host));
        } else if let Some((h, _)) = parse_stored_domain(raw_domain) {
            payload.insert("domain".into(), Value::String(h));
        }
    }
    if let Some(u) = req.get("username").and_then(|v| v.as_str()) {
        payload.insert("username".into(), Value::String(u.to_string()));
    }
    if let Some(p) = req.get("password").and_then(|v| v.as_str()) {
        payload.insert("password".into(), Value::String(p.to_string()));
    }
    if let Some(t) = req
        .get("title")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
    {
        payload.insert("title".into(), Value::String(t.trim().to_string()));
    }
    if let Some(n) = req.get("notes").and_then(|v| v.as_str()) {
        payload.insert("notes".into(), Value::String(n.to_string()));
    }

    match bridge.rpc(&Value::Object(payload), Duration::from_secs(60)) {
        Ok(resp) => {
            if resp.get("auth_required").and_then(|v| v.as_bool()) == Some(true) {
                return locked_error();
            }
            resp
        }
        Err(e) => daemon_offline_error(&e),
    }
}

fn handle_nm_passkey_list<B: DaemonBridge>(req: &Value, bridge: &B) -> Value {
    let origin_raw = req.get("origin").and_then(|v| v.as_str()).unwrap_or("");
    let Some(parsed_origin) = parse_origin(origin_raw) else {
        return json!({ "ok": false, "error": "valid http(s) origin is required" });
    };

    let requested_rp_id = req
        .get("rp_id")
        .or_else(|| req.get("rpId"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(rp) = requested_rp_id {
        if !rp_id_matches_origin(&parsed_origin.canonical_origin, rp) {
            return json!({
                "ok": false,
                "error": format!("rpId {rp:?} is not valid for origin {}", parsed_origin.canonical_origin),
            });
        }
    }

    let mut rpc_req = Map::new();
    rpc_req.insert("op".into(), Value::String("passkey_list".into()));
    rpc_req.insert("require_unlocked".into(), Value::Bool(true));
    if let Some(rp) = requested_rp_id {
        rpc_req.insert("rp_id".into(), Value::String(rp.to_ascii_lowercase()));
    }

    let resp = match bridge.rpc(&Value::Object(rpc_req), Duration::from_secs(10)) {
        Ok(v) => v,
        Err(e) => return daemon_offline_error(&e),
    };
    if resp.get("auth_required").and_then(|v| v.as_bool()) == Some(true) {
        return locked_error();
    }
    if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return resp;
    }

    // Optional allowCredentials filter (array of base64url credential IDs)
    let allow_set: Option<HashSet<String>> = req
        .get("allow_credentials")
        .or_else(|| req.get("allowCredentials"))
        .and_then(|v| v.as_array())
        .filter(|arr| !arr.is_empty())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.trim_end_matches('=').to_string()))
                .collect()
        });

    let mut filtered = Vec::new();
    if let Some(arr) = resp.get("passkeys").and_then(|v| v.as_array()) {
        for pk in arr {
            let rp = pk
                .get("rpId")
                .or_else(|| pk.get("rp_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !rp_id_matches_origin(&parsed_origin.canonical_origin, rp) {
                continue;
            }
            if let Some(ref allow) = allow_set {
                let cid = pk
                    .get("credentialId")
                    .or_else(|| pk.get("credential_id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim_end_matches('=');
                if !allow.contains(cid) {
                    continue;
                }
            }
            filtered.push(pk.clone());
        }
    }

    json!({
        "ok": true,
        "origin": parsed_origin.canonical_origin,
        "passkeys": filtered,
    })
}

fn handle_nm_passkey_get<B: DaemonBridge>(req: &Value, bridge: &B) -> Value {
    let origin_raw = req.get("origin").and_then(|v| v.as_str()).unwrap_or("");
    let Some(parsed_origin) = parse_origin(origin_raw) else {
        return json!({ "ok": false, "error": "valid http(s) origin is required" });
    };
    let rp_id = req
        .get("rp_id")
        .or_else(|| req.get("rpId"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if rp_id.is_empty() || !rp_id_matches_origin(&parsed_origin.canonical_origin, rp_id) {
        return json!({
            "ok": false,
            "error": format!("rpId {rp_id:?} is not valid for origin {}", parsed_origin.canonical_origin),
        });
    }

    let credential_id = req
        .get("credential_id")
        .or_else(|| req.get("credentialId"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if credential_id.is_empty() {
        return json!({ "ok": false, "error": "credential_id is required" });
    }

    // Strictly verify clientDataJSON parses, has type=="webauthn.get", and matches the tab's true origin!
    let client_data_bytes = if let Some(b64) = req
        .get("client_data_b64")
        .or_else(|| req.get("clientDataJsonB64"))
        .and_then(|v| v.as_str())
    {
        match decode_b64url_flexible(b64) {
            Ok(b) => b,
            Err(e) => {
                return json!({ "ok": false, "error": format!("invalid client_data_b64: {e}") });
            }
        }
    } else if let Some(raw) = req
        .get("client_data_json")
        .or_else(|| req.get("clientDataJSON"))
        .and_then(|v| v.as_str())
    {
        raw.as_bytes().to_vec()
    } else {
        return json!({ "ok": false, "error": "client_data_json or client_data_b64 is required" });
    };

    let cd_val: Value = match serde_json::from_slice(&client_data_bytes) {
        Ok(v) => v,
        Err(_) => return json!({ "ok": false, "error": "clientDataJSON must be valid UTF-8 JSON" }),
    };
    if cd_val.get("type").and_then(|v| v.as_str()) != Some("webauthn.get") {
        return json!({ "ok": false, "error": "clientDataJSON type must be webauthn.get" });
    }
    let cd_origin_raw = cd_val.get("origin").and_then(|v| v.as_str()).unwrap_or("");
    match parse_origin(cd_origin_raw) {
        Some(cd_origin) if cd_origin.canonical_origin == parsed_origin.canonical_origin => {}
        _ => {
            return json!({
                "ok": false,
                "error": "clientDataJSON origin does not match verified tab origin",
            });
        }
    }

    let mut rpc_req = json!({
        "op": "passkey_sign",
        "require_unlocked": true,
        "rp_id": rp_id.to_ascii_lowercase(),
        "credential_id": credential_id,
    });
    if let Some(b64) = req
        .get("client_data_b64")
        .or_else(|| req.get("clientDataJsonB64"))
        .and_then(|v| v.as_str())
    {
        rpc_req["client_data_b64"] = Value::String(b64.to_string());
    } else if let Some(raw) = req
        .get("client_data_json")
        .or_else(|| req.get("clientDataJSON"))
        .and_then(|v| v.as_str())
    {
        rpc_req["client_data_json"] = Value::String(raw.to_string());
    }

    match bridge.rpc(&rpc_req, Duration::from_secs(15)) {
        Ok(resp) => {
            if resp.get("auth_required").and_then(|v| v.as_bool()) == Some(true) {
                return locked_error();
            }
            resp
        }
        Err(e) => daemon_offline_error(&e),
    }
}

fn handle_nm_passkey_create<B: DaemonBridge>(req: &Value, bridge: &B) -> Value {
    let origin_raw = req.get("origin").and_then(|v| v.as_str()).unwrap_or("");
    let Some(parsed_origin) = parse_origin(origin_raw) else {
        return json!({ "ok": false, "error": "valid http(s) origin is required" });
    };
    let rp_id = req
        .get("rp_id")
        .or_else(|| req.get("rpId"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if rp_id.is_empty() || !rp_id_matches_origin(&parsed_origin.canonical_origin, rp_id) {
        return json!({
            "ok": false,
            "error": format!("rpId {rp_id:?} is not valid for origin {}", parsed_origin.canonical_origin),
        });
    }

    // If clientDataJSON is provided, verify type=="webauthn.create" and origin matches tab origin.
    if let Some(cd_raw) = req
        .get("client_data_json")
        .or_else(|| req.get("clientDataJSON"))
        .and_then(|v| v.as_str())
    {
        let Ok(cd_val) = serde_json::from_str::<Value>(cd_raw) else {
            return json!({ "ok": false, "error": "clientDataJSON must be valid JSON" });
        };
        if cd_val.get("type").and_then(|v| v.as_str()) != Some("webauthn.create") {
            return json!({ "ok": false, "error": "clientDataJSON type must be webauthn.create" });
        }
        let cd_origin_raw = cd_val.get("origin").and_then(|v| v.as_str()).unwrap_or("");
        match parse_origin(cd_origin_raw) {
            Some(cd_origin) if cd_origin.canonical_origin == parsed_origin.canonical_origin => {}
            _ => {
                return json!({
                    "ok": false,
                    "error": "clientDataJSON origin does not match verified tab origin",
                });
            }
        }
    }

    let user_handle = req
        .get("user_handle")
        .or_else(|| req.get("userHandle"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if user_handle.is_empty() {
        return json!({ "ok": false, "error": "user_handle (base64url) is required" });
    }
    let user_name = req
        .get("user_name")
        .or_else(|| req.get("userName"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let display_name = req
        .get("display_name")
        .or_else(|| req.get("displayName"))
        .and_then(|v| v.as_str());

    let mut payload = Map::new();
    payload.insert("op".into(), Value::String("create_passkey".into()));
    payload.insert("require_unlocked".into(), Value::Bool(true));
    payload.insert("rp_id".into(), Value::String(rp_id.to_ascii_lowercase()));
    payload.insert("user_handle".into(), Value::String(user_handle.to_string()));
    payload.insert("user_name".into(), Value::String(user_name.to_string()));
    if let Some(dn) = display_name {
        payload.insert("display_name".into(), Value::String(dn.to_string()));
    }

    match bridge.rpc(&Value::Object(payload), Duration::from_secs(60)) {
        Ok(resp) => {
            if resp.get("auth_required").and_then(|v| v.as_bool()) == Some(true) {
                return locked_error();
            }
            resp
        }
        Err(e) => daemon_offline_error(&e),
    }
}

/// Run the interactive stdio Native Messaging loop (`icp-keychaind native-messaging`).
pub fn run_stdio_host(paths: &IcpPaths) -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let bridge = UnixDaemonBridge::new(paths.clone(), true);

    loop {
        match read_native_message(&mut reader) {
            Ok(None) => return 0,
            Ok(Some(req)) => {
                let resp = handle_native_request(&req, &bridge);
                if let Err(e) = write_native_message(&mut writer, &resp) {
                    eprintln!("native-messaging write error: {e}");
                    return 1;
                }
            }
            Err(e) => {
                let err_resp = json!({
                    "ok": false,
                    "error": e.to_string(),
                });
                let _ = write_native_message(&mut writer, &err_resp);
                return 1;
            }
        }
    }
}

// ── Native Messaging Manifest Generation & Installation ─────────────────────

/// Derive the deterministic 32-character Chromium extension ID (`a`..`p`) from a
/// base64-encoded SubjectPublicKeyInfo (SPKI) DER public key (the `"key"` field
/// in `manifest.chrome.json`).
pub fn derive_chrome_extension_id(spki_b64: &str) -> Result<String, String> {
    let der = B64
        .decode(spki_b64.trim())
        .map_err(|e| format!("invalid base64 public key: {e}"))?;
    if der.is_empty() {
        return Err("empty public key".into());
    }
    let digest = Sha256::digest(&der);
    let mut id = String::with_capacity(32);
    for &byte in &digest[..16] {
        id.push((b'a' + (byte >> 4)) as char);
        id.push((b'a' + (byte & 0x0f)) as char);
    }
    Ok(id)
}

/// Validate a Chromium extension ID (32 lowercase characters in `a`..=`p`).
pub fn validate_chrome_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'a'..=b'p'))
}

pub fn build_chrome_manifest(host_path: &Path, chrome_extension_ids: &[String]) -> Value {
    let allowed_origins: Vec<String> = chrome_extension_ids
        .iter()
        .map(|id| format!("chrome-extension://{id}/"))
        .collect();
    json!({
        "name": NATIVE_HOST_NAME,
        "description": NATIVE_HOST_DESCRIPTION,
        "path": host_path.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": allowed_origins,
    })
}

pub fn build_firefox_manifest(host_path: &Path, firefox_extension_ids: &[String]) -> Value {
    json!({
        "name": NATIVE_HOST_NAME,
        "description": NATIVE_HOST_DESCRIPTION,
        "path": host_path.to_string_lossy(),
        "type": "stdio",
        "allowed_extensions": firefox_extension_ids,
    })
}

#[derive(Debug, Clone)]
pub struct InstallHostsReport {
    pub wrapper_path: PathBuf,
    pub daemon_binary: PathBuf,
    pub chrome_extension_ids: Vec<String>,
    pub firefox_extension_ids: Vec<String>,
    pub installed_manifests: Vec<PathBuf>,
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn write_atomic_file(path: &Path, content: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, content).map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    fs::set_permissions(&tmp, Permissions::from_mode(mode))
        .map_err(|e| format!("failed to chmod {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to install {}: {e}", path.display())
    })
}

/// Non-destructively install the Native Messaging wrapper script and manifests
/// (`org.aurorasilicon.passwords.json`) for Chrome/Chromium/Brave/Vivaldi/Edge
/// and Firefox/LibreWolf/Zen.
pub fn install_browser_hosts(
    home: &Path,
    icp_config_dir: &Path,
    daemon_binary: &Path,
    extra_chrome_ids: &[String],
) -> Result<InstallHostsReport, String> {
    ensure_private_dir(icp_config_dir)
        .map_err(|e| format!("failed to prepare {}: {e}", icp_config_dir.display()))?;

    let default_id = derive_chrome_extension_id(DEFAULT_CHROME_PUBLIC_KEY_B64)
        .unwrap_or_else(|_| DEFAULT_CHROME_EXTENSION_ID.to_string());
    let mut chrome_ids = vec![default_id];
    for raw in extra_chrome_ids {
        let trimmed = raw.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            continue;
        }
        if !validate_chrome_extension_id(&trimmed) {
            return Err(format!(
                "invalid Chrome extension ID {raw:?} (expected 32 chars in a-p)"
            ));
        }
        if !chrome_ids.contains(&trimmed) {
            chrome_ids.push(trimmed);
        }
    }
    let firefox_ids = vec![FIREFOX_EXTENSION_ID.to_string()];

    // Install executable wrapper because Chrome/Firefox Native Messaging `path` cannot include CLI args.
    let wrapper_path = icp_config_dir.join("native-messaging-host");
    let wrapper_script = format!(
        "#!/bin/sh\nexec {} native-messaging \"$@\"\n",
        shell_single_quote(&daemon_binary.to_string_lossy())
    );
    write_atomic_file(&wrapper_path, wrapper_script.as_bytes(), 0o755)?;

    let chrome_manifest = build_chrome_manifest(&wrapper_path, &chrome_ids);
    let chrome_bytes = format!(
        "{}\n",
        serde_json::to_string_pretty(&chrome_manifest).map_err(|e| e.to_string())?
    );
    let firefox_manifest = build_firefox_manifest(&wrapper_path, &firefox_ids);
    let firefox_bytes = format!(
        "{}\n",
        serde_json::to_string_pretty(&firefox_manifest).map_err(|e| e.to_string())?
    );

    let filename = format!("{NATIVE_HOST_NAME}.json");
    let mut installed_manifests =
        Vec::with_capacity(CHROMIUM_HOST_DIRS.len() + FIREFOX_HOST_DIRS.len());

    for rel in CHROMIUM_HOST_DIRS {
        let dst = home.join(rel).join(&filename);
        write_atomic_file(&dst, chrome_bytes.as_bytes(), 0o644)?;
        installed_manifests.push(dst);
    }
    for rel in FIREFOX_HOST_DIRS {
        let dst = home.join(rel).join(&filename);
        write_atomic_file(&dst, firefox_bytes.as_bytes(), 0o644)?;
        installed_manifests.push(dst);
    }

    Ok(InstallHostsReport {
        wrapper_path,
        daemon_binary: daemon_binary.to_path_buf(),
        chrome_extension_ids: chrome_ids,
        firefox_extension_ids: firefox_ids,
        installed_manifests,
    })
}

/// CLI entrypoint for `icp-keychaind install-browser-hosts [--chrome-extension-id ID] [--binary PATH]`.
pub fn cmd_install_browser_hosts(args: &[String], paths: &IcpPaths) -> i32 {
    let mut extra_ids = Vec::new();
    let mut custom_binary: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--chrome-extension-id" => {
                if let Some(val) = args.get(i + 1) {
                    for part in val.split(',') {
                        extra_ids.push(part.to_string());
                    }
                    i += 2;
                } else {
                    eprintln!("error: --chrome-extension-id requires a value");
                    return 2;
                }
            }
            "--binary" => {
                if let Some(val) = args.get(i + 1) {
                    custom_binary = Some(PathBuf::from(val));
                    i += 2;
                } else {
                    eprintln!("error: --binary requires a path");
                    return 2;
                }
            }
            other if other.starts_with("--chrome-extension-id=") => {
                let val = other.trim_start_matches("--chrome-extension-id=");
                for part in val.split(',') {
                    extra_ids.push(part.to_string());
                }
                i += 1;
            }
            other if other.starts_with("--binary=") => {
                custom_binary = Some(PathBuf::from(other.trim_start_matches("--binary=")));
                i += 1;
            }
            "-h" | "--help" => {
                println!(
                    "usage: icp-keychaind install-browser-hosts [--chrome-extension-id <id>] [--binary <path>]\n\
                     \n\
                     Installs Native Messaging Host manifests ({NATIVE_HOST_NAME}.json) for:\n\
                     \tChrome, Chromium, Brave, Vivaldi, Edge, Firefox, LibreWolf, and Zen.\n\
                     \n\
                     Default Chrome Extension ID:  {DEFAULT_CHROME_EXTENSION_ID}\n\
                     Default Firefox Extension ID: {FIREFOX_EXTENSION_ID}"
                );
                return 0;
            }
            other => {
                eprintln!("error: unknown option {other:?}");
                return 2;
            }
        }
    }

    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        eprintln!("error: HOME environment variable is not set");
        return 1;
    };

    let daemon_binary = custom_binary.unwrap_or_else(|| {
        let local_bin = home.join(".local/bin/icp-keychaind");
        if local_bin.is_file() {
            local_bin
        } else {
            std::env::current_exe().unwrap_or(local_bin)
        }
    });

    match install_browser_hosts(&home, paths.config_dir(), &daemon_binary, &extra_ids) {
        Ok(report) => {
            let out = json!({
                "ok": true,
                "host_name": NATIVE_HOST_NAME,
                "wrapper_path": report.wrapper_path,
                "daemon_binary": report.daemon_binary,
                "chrome_extension_ids": report.chrome_extension_ids,
                "firefox_extension_ids": report.firefox_extension_ids,
                "installed_manifests": report.installed_manifests,
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use icp_crypto::passkey::generate_x963_p256_key;
    use icp_vault::hw_security::{BackendKind, KeyManager};
    use icp_vault::store::{
        Credential, CredentialStore, DaemonConfig, Passkey, PasskeyStore, VaultIo,
    };
    use std::io::Cursor;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    use crate::server::{DaemonState, dispatch};

    // ── Framing Tests ───────────────────────────────────────────────────────

    #[test]
    fn framing_valid_roundtrip_and_eof() {
        let mut buf = Vec::new();
        let m1 = json!({"id": 1, "op": "ping"});
        let m2 = json!({"id": 2, "op": "status", "unicode": "🔐 Passwords"});
        write_native_message(&mut buf, &m1).unwrap();
        write_native_message(&mut buf, &m2).unwrap();

        let mut cursor = Cursor::new(buf);
        assert_eq!(read_native_message(&mut cursor).unwrap(), Some(m1));
        assert_eq!(read_native_message(&mut cursor).unwrap(), Some(m2));
        // Clean EOF returns Ok(None)
        assert_eq!(read_native_message(&mut cursor).unwrap(), None);
    }

    #[test]
    fn framing_rejects_empty_oversized_and_truncated() {
        // Empty message (len = 0)
        let mut empty = Cursor::new(0u32.to_le_bytes().to_vec());
        assert_eq!(
            read_native_message(&mut empty),
            Err(NativeMsgError::EmptyMessage)
        );

        // Oversized read (1 MiB + 1)
        let over_len = (MAX_NATIVE_MESSAGE_BYTES as u32) + 1;
        let mut over = Cursor::new(over_len.to_le_bytes().to_vec());
        assert_eq!(
            read_native_message(&mut over),
            Err(NativeMsgError::MessageTooLarge {
                len: MAX_NATIVE_MESSAGE_BYTES + 1,
                max: MAX_NATIVE_MESSAGE_BYTES,
            })
        );

        // Truncated 4-byte length prefix
        let mut trunc_hdr = Cursor::new(vec![0x05, 0x00]);
        assert_eq!(
            read_native_message(&mut trunc_hdr),
            Err(NativeMsgError::TruncatedHeader)
        );

        // Truncated body
        let mut trunc_body = Vec::new();
        trunc_body.extend_from_slice(&20u32.to_le_bytes());
        trunc_body.extend_from_slice(b"{\"ok\":true}");
        assert_eq!(
            read_native_message(&mut Cursor::new(trunc_body)),
            Err(NativeMsgError::TruncatedPayload)
        );

        // Invalid JSON
        let mut bad_json = Vec::new();
        bad_json.extend_from_slice(&5u32.to_le_bytes());
        bad_json.extend_from_slice(b"{bad}");
        assert!(matches!(
            read_native_message(&mut Cursor::new(bad_json)),
            Err(NativeMsgError::InvalidJson(_))
        ));

        // Oversized write rejected before writing a single byte
        let huge = json!({"data": "x".repeat(MAX_NATIVE_MESSAGE_BYTES + 64)});
        let mut out = Vec::new();
        assert!(matches!(
            write_native_message(&mut out, &huge),
            Err(NativeMsgError::MessageTooLarge { .. })
        ));
        assert!(out.is_empty());
    }

    // ── Domain & Origin Matching Security Tests ─────────────────────────────

    #[test]
    fn origin_matching_allows_legitimate_and_blocks_lookalikes() {
        // Exact, www, subdomain, sibling eTLD+1
        assert_eq!(
            match_origin_to_stored_domain("https://github.com", "github.com"),
            Some(0)
        );
        assert_eq!(
            match_origin_to_stored_domain("https://www.github.com", "github.com"),
            Some(1)
        );
        assert_eq!(
            match_origin_to_stored_domain("https://sub.github.com", "github.com"),
            Some(2)
        );
        assert_eq!(
            match_origin_to_stored_domain("https://github.com", "sub.github.com"),
            Some(2)
        );
        assert_eq!(
            match_origin_to_stored_domain("https://login.github.com", "gist.github.com"),
            Some(3)
        );
        assert_eq!(
            match_origin_to_stored_domain("https://app.example.co.uk", "example.co.uk"),
            Some(2)
        );

        // Security: lookalike / suffix spoofing MUST NOT match
        assert_eq!(
            match_origin_to_stored_domain("https://evil-github.com", "github.com"),
            None
        );
        assert_eq!(
            match_origin_to_stored_domain("https://github.com.evil.com", "github.com"),
            None
        );
        assert_eq!(
            match_origin_to_stored_domain("https://mygithub.com", "github.com"),
            None
        );

        // Security: public suffix tenant isolation
        assert_eq!(
            match_origin_to_stored_domain("https://evil.github.io", "victim.github.io"),
            None
        );
        assert_eq!(
            match_origin_to_stored_domain("https://evil.co.uk", "victim.co.uk"),
            None
        );
        assert_eq!(
            match_origin_to_stored_domain("https://example.co.uk", "co.uk"),
            None
        );
        assert_eq!(
            match_origin_to_stored_domain("https://github.com", "com"),
            None
        );
        assert_eq!(
            match_origin_to_stored_domain("https://evil.pages.dev", "victim.pages.dev"),
            None
        );

        // Security: non-web schemes and embedded userinfo rejected
        assert_eq!(
            match_origin_to_stored_domain("javascript:alert(1)", "github.com"),
            None
        );
        assert_eq!(
            match_origin_to_stored_domain("file:///etc/passwd", "github.com"),
            None
        );
        assert_eq!(
            match_origin_to_stored_domain("data:text/html,hi", "github.com"),
            None
        );
        assert_eq!(
            match_origin_to_stored_domain("https://github.com@evil.com", "github.com"),
            None
        );

        // Localhost and IP isolation
        assert_eq!(
            match_origin_to_stored_domain("http://localhost:8080", "localhost"),
            Some(0)
        );
        assert_eq!(
            match_origin_to_stored_domain("http://evil.localhost", "localhost"),
            None
        );
        assert_eq!(
            match_origin_to_stored_domain("http://127.0.0.1:3000", "127.0.0.1"),
            Some(0)
        );
        assert_eq!(
            match_origin_to_stored_domain("http://127.0.0.2:3000", "127.0.0.1"),
            None
        );
    }

    #[test]
    fn webauthn_rp_id_validation_enforces_spec() {
        assert!(rp_id_matches_origin("https://github.com", "github.com"));
        assert!(rp_id_matches_origin(
            "https://login.github.com",
            "github.com"
        ));
        assert!(rp_id_matches_origin("http://localhost:3000", "localhost"));

        // Asymmetric: parent cannot use child's scoped rpId
        assert!(!rp_id_matches_origin(
            "https://github.com",
            "login.github.com"
        ));
        // Lookalike & cross-tenant public suffix rejected
        assert!(!rp_id_matches_origin(
            "https://evil-github.com",
            "github.com"
        ));
        assert!(!rp_id_matches_origin("https://evil.github.io", "github.io"));
        assert!(!rp_id_matches_origin(
            "https://evil.github.io",
            "victim.github.io"
        ));
        assert!(!rp_id_matches_origin("https://example.co.uk", "co.uk"));
        // Insecure http rejected for non-localhost
        assert!(!rp_id_matches_origin("http://github.com", "github.com"));
        // IP addresses disallowed as WebAuthn RP IDs
        assert!(!rp_id_matches_origin("https://127.0.0.1", "127.0.0.1"));
    }

    // ── Manifest Generation & Installer Tests ───────────────────────────────

    #[test]
    fn chrome_extension_id_derivation_and_manifest_install() {
        let derived = derive_chrome_extension_id(DEFAULT_CHROME_PUBLIC_KEY_B64).unwrap();
        assert_eq!(derived, DEFAULT_CHROME_EXTENSION_ID);
        assert!(validate_chrome_extension_id(&derived));
        assert!(!validate_chrome_extension_id("not-valid"));
        assert!(!validate_chrome_extension_id(
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
        ));

        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let icp_dir = home.join(".config/icp");
        let bin = home.join(".local/bin/icp-keychaind");

        // Pre-populate an unrelated native host manifest to ensure non-destructive install.
        let sibling_dir = home.join(".mozilla/native-messaging-hosts");
        fs::create_dir_all(&sibling_dir).unwrap();
        let sibling_file = sibling_dir.join("other.host.json");
        fs::write(&sibling_file, b"{\"name\":\"other.host\"}\n").unwrap();

        let custom_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let report = install_browser_hosts(&home, &icp_dir, &bin, &[custom_id.clone()]).unwrap();

        // Wrapper exists and is executable
        assert!(report.wrapper_path.is_file());
        let mode = fs::metadata(&report.wrapper_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
        let wrapper_body = fs::read_to_string(&report.wrapper_path).unwrap();
        assert!(wrapper_body.contains("native-messaging"));

        // Sibling manifest untouched
        assert_eq!(
            fs::read_to_string(&sibling_file).unwrap(),
            "{\"name\":\"other.host\"}\n"
        );

        // All 5 Chromium + 3 Firefox manifests installed and valid
        assert_eq!(
            report.installed_manifests.len(),
            CHROMIUM_HOST_DIRS.len() + FIREFOX_HOST_DIRS.len()
        );

        let chrome_manifest_path = home
            .join(".config/google-chrome/NativeMessagingHosts")
            .join(format!("{NATIVE_HOST_NAME}.json"));
        let chrome_json: Value =
            serde_json::from_str(&fs::read_to_string(&chrome_manifest_path).unwrap()).unwrap();
        assert_eq!(chrome_json["name"], NATIVE_HOST_NAME);
        assert_eq!(chrome_json["type"], "stdio");
        assert_eq!(
            chrome_json["path"],
            report.wrapper_path.to_string_lossy().as_ref()
        );
        let origins = chrome_json["allowed_origins"].as_array().unwrap();
        assert!(origins.contains(&json!(format!(
            "chrome-extension://{DEFAULT_CHROME_EXTENSION_ID}/"
        ))));
        assert!(origins.contains(&json!(format!("chrome-extension://{custom_id}/"))));
        assert!(chrome_json.get("allowed_extensions").is_none());

        let ff_manifest_path = home
            .join(".mozilla/native-messaging-hosts")
            .join(format!("{NATIVE_HOST_NAME}.json"));
        let ff_json: Value =
            serde_json::from_str(&fs::read_to_string(&ff_manifest_path).unwrap()).unwrap();
        assert_eq!(ff_json["name"], NATIVE_HOST_NAME);
        assert_eq!(ff_json["type"], "stdio");
        assert_eq!(ff_json["allowed_extensions"], json!([FIREFOX_EXTENSION_ID]));
        assert!(ff_json.get("allowed_origins").is_none());

        // Check LibreWolf & Zen & Brave & Vivaldi & Edge exist too
        for extra in [
            ".librewolf/native-messaging-hosts",
            ".zen/native-messaging-hosts",
            ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
            ".config/vivaldi/NativeMessagingHosts",
            ".config/microsoft-edge/NativeMessagingHosts",
            ".config/chromium/NativeMessagingHosts",
        ] {
            assert!(
                home.join(extra)
                    .join(format!("{NATIVE_HOST_NAME}.json"))
                    .is_file()
            );
        }
    }

    // ── End-to-End Native Messaging Router Tests against DaemonState ────────

    struct InProcessBridge {
        rt: tokio::runtime::Runtime,
        state: Arc<Mutex<DaemonState>>,
    }

    impl DaemonBridge for InProcessBridge {
        fn rpc(&self, payload: &Value, _timeout: Duration) -> Result<Value, String> {
            Ok(self.rt.block_on(dispatch(payload.clone(), &self.state)))
        }
    }

    fn build_test_bridge(require_auth: bool) -> (tempfile::TempDir, InProcessBridge, String) {
        let tmp = tempfile::tempdir().unwrap();
        let paths = IcpPaths::from_dir(tmp.path());
        let km = KeyManager::with_backend(paths.clone(), BackendKind::Keyfile);
        let io = VaultIo::new(&km);

        let mut cfg = DaemonConfig::default();
        cfg.require_auth_on_reveal = require_auth;
        io.save_daemon_config(&cfg).unwrap();

        let creds = CredentialStore::new(vec![
            Credential {
                domain: "github.com".into(),
                username: "octocat".into(),
                password: "gh-secret-password".into(),
                title: "GitHub".into(),
                mdat: 1700000000.0,
                notes: "work account".into(),
                last_used: 1700000200.0,
                totp: "otpauth://totp/GitHub:octocat?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&period=30".into(),
                group: String::new(),
                record_uuid: "UUID-GH".into(),
                etag: "etag-gh".into(),
            },
            Credential {
                domain: "victim.github.io".into(),
                username: "victim".into(),
                password: "victim-pw".into(),
                title: "Victim Pages".into(),
                mdat: 1700000000.0,
                notes: String::new(),
                last_used: 0.0,
                totp: String::new(),
                group: String::new(),
                record_uuid: "UUID-VICTIM".into(),
                etag: "etag-v".into(),
            },
        ]);
        io.save_vault(&creds).unwrap();

        let (x963, cid) = generate_x963_p256_key();
        let pk = Passkey {
            credential_id: cid,
            rp_id: "github.com".into(),
            user_handle: vec![7, 8, 9],
            user_name: "octocat".into(),
            display_name: "Octocat".into(),
            private_key_x963: x963,
            mdat: 1700000000.0,
            group: String::new(),
            record_uuid: "PK-GH".into(),
            etag: "pk-etag".into(),
        };
        let cid_b64 = pk.credential_id_b64url();
        io.save_passkeys(&PasskeyStore::new(vec![pk])).unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let state = Arc::new(Mutex::new(DaemonState::new_with_backend(
            paths,
            BackendKind::Keyfile,
        )));

        (tmp, InProcessBridge { rt, state }, cid_b64)
    }

    #[test]
    fn native_messaging_respects_lock_state() {
        let (_tmp, bridge, cid_b64) = build_test_bridge(true);

        let st = handle_native_request(&json!({"id": 1, "op": "status"}), &bridge);
        assert_eq!(st["id"], 1);
        assert_eq!(st["ok"], true);
        assert_eq!(st["locked"], true);

        let list = handle_native_request(
            &json!({"id": 2, "op": "list_for_origin", "origin": "https://github.com"}),
            &bridge,
        );
        assert_eq!(list["ok"], false);
        assert_eq!(list["locked"], true);
        assert_eq!(list["auth_required"], true);

        let pk = handle_native_request(
            &json!({
                "id": 3,
                "op": "passkey_get",
                "origin": "https://github.com",
                "rp_id": "github.com",
                "credential_id": cid_b64,
                "client_data_json": r#"{"type":"webauthn.get","challenge":"abc","origin":"https://github.com"}"#,
            }),
            &bridge,
        );
        assert_eq!(pk["ok"], false);
        assert_eq!(pk["locked"], true);
    }

    #[test]
    fn native_messaging_origin_isolation_totp_gen_and_passkey_sign() {
        let (_tmp, bridge, cid_b64) = build_test_bridge(false);

        // ping
        let ping = handle_native_request(&json!({"id": 10, "op": "ping"}), &bridge);
        assert_eq!(ping["ok"], true);
        assert_eq!(ping["pong"], true);
        assert_eq!(ping["id"], 10);

        // sub.github.com matches github.com (both password + TOTP + passkey)
        let sub = handle_native_request(
            &json!({"id": 11, "op": "list_for_origin", "origin": "https://sub.github.com"}),
            &bridge,
        );
        assert_eq!(sub["ok"], true);
        assert_eq!(sub["credentials"].as_array().unwrap().len(), 1);
        assert_eq!(sub["credentials"][0]["username"], "octocat");
        assert_eq!(sub["credentials"][0]["has_totp"], true);
        assert_eq!(
            sub["credentials"][0]["verification_code"]
                .as_str()
                .unwrap()
                .len(),
            6
        );
        assert_eq!(sub["passkeys"].as_array().unwrap().len(), 1);

        // evil-github.com gets ZERO credentials and ZERO passkeys
        let evil = handle_native_request(
            &json!({"id": 12, "op": "list_for_origin", "origin": "https://evil-github.com"}),
            &bridge,
        );
        assert_eq!(evil["ok"], true);
        assert!(evil["credentials"].as_array().unwrap().is_empty());
        assert!(evil["passkeys"].as_array().unwrap().is_empty());

        // evil.github.io does NOT get victim.github.io
        let evil_pages = handle_native_request(
            &json!({"id": 13, "op": "list_for_origin", "origin": "https://evil.github.io"}),
            &bridge,
        );
        assert!(evil_pages["credentials"].as_array().unwrap().is_empty());

        // get_totp by record_uuid
        let totp = handle_native_request(
            &json!({"id": 14, "op": "get_totp", "record_uuid": "UUID-GH"}),
            &bridge,
        );
        assert_eq!(totp["ok"], true);
        assert_eq!(totp["code"].as_str().unwrap().len(), 6);
        assert!(totp["remaining"].as_i64().unwrap() > 0);

        // search
        let srch =
            handle_native_request(&json!({"id": 15, "op": "search", "query": "work"}), &bridge);
        assert_eq!(srch["ok"], true);
        assert_eq!(srch["credentials"].as_array().unwrap().len(), 1);

        // generate_password (apple & custom)
        let gp_apple = handle_native_request(
            &json!({"op": "generate_password", "style": "apple"}),
            &bridge,
        );
        assert_eq!(gp_apple["ok"], true);
        let pw_a = gp_apple["password"].as_str().unwrap();
        assert_eq!(pw_a.len(), 20);
        assert_eq!(pw_a.matches('-').count(), 2);

        let gp_custom = handle_native_request(
            &json!({"op": "generate_password", "style": "custom", "length": 24, "symbols": true}),
            &bridge,
        );
        assert_eq!(gp_custom["password"].as_str().unwrap().len(), 24);

        // passkey_get rejects clientDataJSON origin mismatch
        let spoof = handle_native_request(
            &json!({
                "op": "passkey_get",
                "origin": "https://github.com",
                "rp_id": "github.com",
                "credential_id": cid_b64,
                "client_data_json": r#"{"type":"webauthn.get","challenge":"abc","origin":"https://evil.com"}"#,
            }),
            &bridge,
        );
        assert_eq!(spoof["ok"], false);

        // passkey_get succeeds for valid origin & rpId
        let signed = handle_native_request(
            &json!({
                "op": "passkey_get",
                "origin": "https://login.github.com",
                "rp_id": "github.com",
                "credential_id": cid_b64,
                "client_data_json": r#"{"type":"webauthn.get","challenge":"abc","origin":"https://login.github.com"}"#,
            }),
            &bridge,
        );
        assert_eq!(signed["ok"], true);
        assert!(
            !signed["assertion"]["signature"]
                .as_str()
                .unwrap()
                .is_empty()
        );
    }
}
