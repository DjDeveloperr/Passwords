//! RFC 6238 TOTP (Time-based One-Time Password) generator supporting both
//! `otpauth://totp/...` URIs and raw Base32 secrets.

use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroize;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub expires: u64,
    pub period: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TotpAlgo {
    Sha1,
    Sha256,
    Sha512,
}

fn decode_base32(input: &str) -> Option<Vec<u8>> {
    let clean: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if clean.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() * 5 / 8);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for ch in clean.bytes() {
        let val = match ch {
            b'A'..=b'Z' => (ch - b'A') as u32,
            b'2'..=b'7' => (ch - b'2' + 26) as u32,
            _ => return None,
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn url_decode_simple(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(val) = u8::from_str_radix(
                std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""),
                16,
            ) {
                out.push(val);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn extract_totp_secret_base32(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    let secret = if s.to_ascii_lowercase().starts_with("otpauth://") {
        let mut found = String::new();
        if let Some((_, query)) = s.split_once('?') {
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=')
                    && k.eq_ignore_ascii_case("secret")
                {
                    found = url_decode_simple(v);
                    break;
                }
            }
        }
        found
    } else {
        s.to_owned()
    };
    let normalized: String = secret
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if decode_base32(&normalized).is_some() {
        normalized
    } else {
        String::new()
    }
}

/// Generate a live TOTP code from an `otpauth://` URI or raw Base32 secret.
/// If `now_unix` is `None`, uses the current system UTC time.
pub fn generate(raw: &str, now_unix: Option<u64>) -> Option<TotpCode> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }

    let mut secret_str = s.to_owned();
    let mut digits: u32 = 6;
    let mut period: u64 = 30;
    let mut algo = TotpAlgo::Sha1;

    if s.to_ascii_lowercase().starts_with("otpauth://") {
        secret_str.clear();
        if let Some((_, query)) = s.split_once('?') {
            for pair in query.split('&') {
                let Some((k, v)) = pair.split_once('=') else {
                    continue;
                };
                let val = url_decode_simple(v);
                if k.eq_ignore_ascii_case("secret") {
                    secret_str = val;
                } else if k.eq_ignore_ascii_case("digits") {
                    if let Ok(d) = val.parse::<u32>()
                        && (4..=10).contains(&d)
                    {
                        digits = d;
                    }
                } else if k.eq_ignore_ascii_case("period") {
                    if let Ok(p) = val.parse::<u64>()
                        && p > 0
                    {
                        period = p;
                    }
                } else if k.eq_ignore_ascii_case("algorithm") {
                    algo = match val.to_ascii_uppercase().as_str() {
                        "SHA256" => TotpAlgo::Sha256,
                        "SHA512" => TotpAlgo::Sha512,
                        _ => TotpAlgo::Sha1,
                    };
                }
            }
        }
    }

    let mut key = decode_base32(&secret_str)?;
    let now = now_unix.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    });
    let counter = now / period;
    let msg = counter.to_be_bytes();

    let digest: Vec<u8> = match algo {
        TotpAlgo::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(&key).ok()?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgo::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(&key).ok()?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgo::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(&key).ok()?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
    };
    key.zeroize();

    let offset = (*digest.last()? & 0x0F) as usize;
    if offset + 4 > digest.len() {
        return None;
    }
    let bin = ((digest[offset] as u32 & 0x7F) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    let modulus = 10u32.pow(digits);
    let code = format!("{:0width$}", bin % modulus, width = digits as usize);
    let expires = (counter + 1) * period;

    Some(TotpCode {
        code,
        expires,
        period,
    })
}
