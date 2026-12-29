//! Pure-Rust CTAP2 / FIDO2 hardware security key driver over Linux `/dev/hidraw*`.
//!
//! Zero external C dependencies (`libfido2` not required) — works identically on
//! `x86_64` desktops and `aarch64` Aurora Silicon laptops with YubiKey 5, YubiKey Bio,
//! Security Key by Yubico, SoloKey, Nitrokey, Titan, and `aurora-fido` Touch ID tokens.
//!
//! Security model:
//! - Enrollment runs `authenticatorMakeCredential` (`0x01`) for `com.djdeveloperr.passwords`
//!   with ES256 (NIST P-256) and stores the Credential ID + verified 65-byte SEC1 public key.
//! - Unlock runs `authenticatorGetAssertion` (`0x02`) against a fresh 32-byte CSPRNG challenge,
//!   requiring physical user presence (`UP`), verifying `rpIdHash`, monotonic `signCount`,
//!   and full ECDSA-P256-SHA256 cryptographic signature over `authData || clientDataHash`.
//! - Supports CTAP2 PIN/UV Auth Protocol 1 & 2 (`authenticatorClientPIN`) when a security key
//!   has a FIDO2 PIN configured.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes::Aes256;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use icp_vault::store::EnrolledSecurityKey;
use p256::ecdh::diffie_hellman;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const RP_ID: &str = "com.djdeveloperr.passwords";
pub const RP_NAME: &str = "Passwords";

const HID_PACKET_LEN: usize = 64;
const CTAPHID_BROADCAST_CID: u32 = 0xFFFF_FFFF;
const CTAPHID_CMD_INIT: u8 = 0x06;
const CTAPHID_CMD_CBOR: u8 = 0x10;
const CTAPHID_CMD_CANCEL: u8 = 0x11;
const CTAPHID_CMD_KEEPALIVE: u8 = 0x3B;
const CTAPHID_CMD_ERROR: u8 = 0x3F;
const CTAPHID_CAP_CBOR: u8 = 0x04;

const CTAP2_CMD_MAKE_CREDENTIAL: u8 = 0x01;
const CTAP2_CMD_GET_ASSERTION: u8 = 0x02;
const CTAP2_CMD_GET_INFO: u8 = 0x04;
const CTAP2_CMD_CLIENT_PIN: u8 = 0x06;

const CTAP2_OK: u8 = 0x00;
const CTAP2_ERR_INVALID_CBOR: u8 = 0x12;
const CTAP2_ERR_INVALID_OPTION: u8 = 0x2C;
const CTAP2_ERR_NO_CREDENTIALS: u8 = 0x2E;
const CTAP2_ERR_USER_ACTION_TIMEOUT: u8 = 0x2F;
const CTAP2_ERR_NOT_ALLOWED: u8 = 0x30;
const CTAP2_ERR_PIN_INVALID: u8 = 0x31;
const CTAP2_ERR_PIN_BLOCKED: u8 = 0x32;
const CTAP2_ERR_PIN_AUTH_INVALID: u8 = 0x33;
const CTAP2_ERR_PIN_AUTH_BLOCKED: u8 = 0x34;
const CTAP2_ERR_PIN_NOT_SET: u8 = 0x35;
const CTAP2_ERR_PIN_REQUIRED: u8 = 0x36;
const CTAP2_ERR_UV_BLOCKED: u8 = 0x3B;
const CTAP2_ERR_UV_INVALID: u8 = 0x3F;

const TOUCH_TIMEOUT: Duration = Duration::from_secs(40);
const FAST_TIMEOUT: Duration = Duration::from_secs(5);

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

// ── Public Types ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Fido2DeviceInfo {
    pub path: String,
    pub name: String,
    pub vendor_id: u16,
    pub product_id: u16,
    pub accessible: bool,
}

#[derive(Debug, Clone)]
pub struct SecurityKeyAssertionResult {
    pub key_id: String,
    pub key_label: String,
    pub new_sign_count: u32,
}

#[derive(Debug, Clone)]
pub struct Fido2Error {
    pub message: String,
    pub pin_required: bool,
    pub ctap_status: Option<u8>,
}

impl Fido2Error {
    fn msg(s: impl Into<String>) -> Self {
        Self {
            message: s.into(),
            pin_required: false,
            ctap_status: None,
        }
    }

    fn pin_needed(s: impl Into<String>, status: Option<u8>) -> Self {
        Self {
            message: s.into(),
            pin_required: true,
            ctap_status: status,
        }
    }

    fn from_ctap_status(status: u8) -> Self {
        match status {
            CTAP2_ERR_PIN_REQUIRED | CTAP2_ERR_PIN_AUTH_INVALID => Self::pin_needed(
                "This Security Key requires its FIDO2 PIN to continue.",
                Some(status),
            ),
            CTAP2_ERR_PIN_INVALID => Self::pin_needed(
                "Incorrect Security Key PIN. Try again.",
                Some(status),
            ),
            CTAP2_ERR_PIN_BLOCKED => Self {
                message: "Security Key PIN is blocked (too many failed attempts).".into(),
                pin_required: false,
                ctap_status: Some(status),
            },
            CTAP2_ERR_PIN_AUTH_BLOCKED => Self {
                message: "Security Key PIN authentication is temporarily blocked — unplug and reinsert your key.".into(),
                pin_required: false,
                ctap_status: Some(status),
            },
            CTAP2_ERR_PIN_NOT_SET => Self {
                message: "No FIDO2 PIN is set on this Security Key.".into(),
                pin_required: false,
                ctap_status: Some(status),
            },
            CTAP2_ERR_USER_ACTION_TIMEOUT => Self {
                message: "Timed out waiting for you to touch your Security Key.".into(),
                pin_required: false,
                ctap_status: Some(status),
            },
            CTAP2_ERR_NO_CREDENTIALS => Self {
                message: "This Security Key is not enrolled for Passwords.".into(),
                pin_required: false,
                ctap_status: Some(status),
            },
            CTAP2_ERR_NOT_ALLOWED => Self {
                message: "Operation cancelled or rejected by Security Key.".into(),
                pin_required: false,
                ctap_status: Some(status),
            },
            CTAP2_ERR_UV_INVALID => Self {
                message: "Biometric verification on Security Key did not match.".into(),
                pin_required: false,
                ctap_status: Some(status),
            },
            CTAP2_ERR_UV_BLOCKED => Self {
                message: "Biometric verification on Security Key is locked — enter its PIN instead.".into(),
                pin_required: true,
                ctap_status: Some(status),
            },
            other => Self {
                message: format!("Security Key returned CTAP2 error 0x{other:02X}"),
                pin_required: false,
                ctap_status: Some(other),
            },
        }
    }
}

impl fmt::Display for Fido2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

// ── Sysfs Discovery (Zero USB I/O, < 1 ms) ──────────────────────────────────

/// Enumerate connected FIDO2 / U2F HIDRAW devices by inspecting HID report descriptors
/// for the FIDO Alliance Usage Page (`0xF1D0`, Usage `0x01`).
pub fn discover_fido2_devices() -> Vec<Fido2DeviceInfo> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/hidraw") else {
        return out;
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();

    for name in names {
        let sys_dev = PathBuf::from("/sys/class/hidraw").join(&name).join("device");
        let Ok(desc) = fs::read(sys_dev.join("report_descriptor")) else {
            continue;
        };
        if !report_descriptor_is_fido(&desc) {
            continue;
        }
        let uevent = fs::read_to_string(sys_dev.join("uevent")).unwrap_or_default();
        let (hid_name, vendor_id, product_id) = parse_hid_uevent(&uevent);
        let dev_path = format!("/dev/{name}");
        let accessible = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&dev_path)
            .is_ok();
        let friendly = friendly_hid_name(&hid_name, vendor_id, product_id);
        out.push(Fido2DeviceInfo {
            path: dev_path,
            name: friendly,
            vendor_id,
            product_id,
            accessible,
        });
    }
    out
}

/// Checks whether a USB HID report descriptor declares FIDO Alliance Usage Page `0xF1D0`
/// and Usage `0x01` (CTAP / U2F). Follows the HID 1.11 short-item framing format.
pub fn report_descriptor_is_fido(desc: &[u8]) -> bool {
    let mut i = 0usize;
    let mut in_fido_page = false;
    while i < desc.len() {
        let b = desc[i];
        i += 1;
        if b == 0xFE {
            // Long item: next byte is data size, then long item tag
            if i + 1 >= desc.len() {
                break;
            }
            let len = desc[i] as usize;
            i = i.saturating_add(2 + len);
            continue;
        }
        let size = match b & 0x03 {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 4,
            _ => unreachable!(),
        };
        if i + size > desc.len() {
            break;
        }
        let item_type = (b >> 2) & 0x03; // 0=Main, 1=Global, 2=Local
        let item_tag = (b >> 4) & 0x0F;
        let val: u32 = match size {
            0 => 0,
            1 => desc[i] as u32,
            2 => u16::from_le_bytes([desc[i], desc[i + 1]]) as u32,
            4 => u32::from_le_bytes([desc[i], desc[i + 1], desc[i + 2], desc[i + 3]]),
            _ => 0,
        };
        i += size;

        // Global Usage Page (type=1, tag=0)
        if item_type == 1 && item_tag == 0 {
            in_fido_page = val == 0xF1D0;
        }
        // Local Usage (type=2, tag=0)
        if item_type == 2 && item_tag == 0 && in_fido_page && val == 0x01 {
            return true;
        }
    }
    false
}

fn parse_hid_uevent(uevent: &str) -> (String, u16, u16) {
    let mut name = String::new();
    let mut vid = 0u16;
    let mut pid = 0u16;
    for line in uevent.lines() {
        if let Some(rest) = line.strip_prefix("HID_NAME=") {
            name = rest.trim().to_string();
        } else if let Some(rest) = line.strip_prefix("HID_ID=") {
            // Format: BBBB:VVVVVVVV:PPPPPPPP
            let parts: Vec<&str> = rest.trim().split(':').collect();
            if parts.len() == 3 {
                vid = u32::from_str_radix(parts[1], 16).unwrap_or(0) as u16;
                pid = u32::from_str_radix(parts[2], 16).unwrap_or(0) as u16;
            }
        }
    }
    (name, vid, pid)
}

fn friendly_hid_name(raw: &str, vid: u16, pid: u16) -> String {
    let trimmed = raw.trim();
    if vid == 0x1050 {
        // Yubico
        if trimmed.to_ascii_lowercase().contains("bio") {
            return "YubiKey Bio".into();
        }
        if trimmed.to_ascii_lowercase().contains("security key") {
            return "Security Key by Yubico".into();
        }
        if !trimmed.is_empty() {
            // Shorten "Yubico YubiKey OTP+FIDO+CCID" -> "YubiKey 5" / clean label
            if trimmed.starts_with("Yubico YubiKey") && (0x0402..=0x0407).contains(&pid) {
                return "YubiKey 5 Series".into();
            }
            return trimmed.to_string();
        }
        return "YubiKey".into();
    }
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
    format!("FIDO2 Security Key ({vid:04x}:{pid:04x})")
}

pub fn friendly_aaguid_name(aaguid: &str, fallback: &str) -> String {
    match aaguid.to_ascii_lowercase().as_str() {
        "2fc0579f-8113-47ea-b116-bb5a8db9202a"
        | "ee882879-721c-4913-9775-3dfcce97072a"
        | "fa2b99dc-9e39-4257-8f92-4a30d23c4118"
        | "cb69481e-8ff7-4039-93ec-0a2729a154a8"
        | "c5ef55ff-ad9a-4b9f-b580-adebafe026d0" => "YubiKey 5 Series".into(),
        "73bb0cd4-e502-49b8-9c6f-b59445bf720b" => "YubiKey 5 FIPS".into(),
        "d8522d9f-575b-4866-88a9-ba99fa02f35b"
        | "90636e1f-ef82-43bf-84a6-57384d726386" => "YubiKey Bio".into(),
        "a4e9fc6d-4cbe-4758-b8ba-37598bb5bbaa"
        | "149a2021-8ef6-4133-96b8-81f8d5b7f1f5"
        | "f8a011f3-8c0a-4d15-8006-17111f9edc7d" => "Security Key by Yubico".into(),
        _ if !fallback.is_empty() => fallback.to_string(),
        _ => "FIDO2 Security Key".into(),
    }
}

// ── High-Level Enroll & Authenticate APIs ───────────────────────────────────

/// Enroll a newly touched FIDO2 / YubiKey hardware security key for Passwords unlock.
pub fn enroll_security_key(
    label: Option<&str>,
    pin: Option<&str>,
    require_uv: bool,
    username: &str,
) -> Result<EnrolledSecurityKey, Fido2Error> {
    let devices = discover_fido2_devices();
    if devices.is_empty() {
        return Err(Fido2Error::msg(
            "No FIDO2 Security Key detected. Plug in your YubiKey and try again.",
        ));
    }
    let accessible: Vec<&Fido2DeviceInfo> = devices.iter().filter(|d| d.accessible).collect();
    if accessible.is_empty() {
        return Err(Fido2Error::msg(
            "Security Key detected, but permission to open /dev/hidraw was denied (check udev/uaccess rules).",
        ));
    }

    let mut last_err: Option<Fido2Error> = None;
    for dev in accessible {
        match enroll_on_device(dev, label, pin, require_uv, username) {
            Ok(enrolled) => return Ok(enrolled),
            Err(e) => {
                // Propagate PIN errors immediately so the user gets prompted for PIN.
                if e.pin_required
                    || matches!(
                        e.ctap_status,
                        Some(CTAP2_ERR_PIN_INVALID | CTAP2_ERR_PIN_BLOCKED | CTAP2_ERR_PIN_AUTH_BLOCKED)
                    )
                {
                    return Err(e);
                }
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| Fido2Error::msg("Failed to enroll Security Key.")))
}

fn enroll_on_device(
    dev: &Fido2DeviceInfo,
    label: Option<&str>,
    pin: Option<&str>,
    require_uv: bool,
    username: &str,
) -> Result<EnrolledSecurityKey, Fido2Error> {
    let mut conn = CtapHidDevice::open(Path::new(&dev.path))?;
    let info = conn.get_info()?;

    let mut challenge = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut challenge);

    let pin_trimmed = pin.map(str::trim).filter(|s| !s.is_empty());
    let has_client_pin = info.client_pin == Some(true);
    let has_builtin_uv = info.uv == Some(true);

    // CTAP2 MakeCredential requires pinUvAuthParam if a clientPin is set (unless built-in UV handles it).
    let (pin_auth, use_builtin_uv) = if let Some(p) = pin_trimmed {
        let proto = info.preferred_pin_protocol();
        let token = conn.get_pin_token(proto, p, 0x01, Some(RP_ID))?;
        let param = compute_pin_uv_auth_param(proto, &token, &challenge);
        (Some((proto, param)), false)
    } else if has_builtin_uv && (!has_client_pin || require_uv) {
        (None, true)
    } else if has_client_pin {
        return Err(Fido2Error::pin_needed(
            "Enter your Security Key's FIDO2 PIN to enroll it.",
            Some(CTAP2_ERR_PIN_REQUIRED),
        ));
    } else {
        (None, false)
    };

    let user_name = if username.trim().is_empty() {
        "local-user"
    } else {
        username.trim()
    };
    let user_id = Sha256::digest(format!("passwords:{user_name}").as_bytes()).to_vec();

    // Build canonical CTAP2 authenticatorMakeCredential (0x01) request map
    let mut opts = vec![(Cbor::Text("rk".into()), Cbor::Bool(false))];
    if use_builtin_uv {
        opts.push((Cbor::Text("uv".into()), Cbor::Bool(true)));
    }
    let mut req_map = vec![
        (Cbor::Uint(1), Cbor::Bytes(challenge.to_vec())),
        (
            Cbor::Uint(2),
            Cbor::Map(vec![
                (Cbor::Text("id".into()), Cbor::Text(RP_ID.into())),
                (Cbor::Text("name".into()), Cbor::Text(RP_NAME.into())),
            ]),
        ),
        (
            Cbor::Uint(3),
            Cbor::Map(vec![
                (Cbor::Text("id".into()), Cbor::Bytes(user_id)),
                (Cbor::Text("name".into()), Cbor::Text(user_name.into())),
            ]),
        ),
        (
            Cbor::Uint(4),
            Cbor::Array(vec![Cbor::Map(vec![
                (Cbor::Text("alg".into()), Cbor::NegInt(-7)), // ES256 (NIST P-256)
                (Cbor::Text("type".into()), Cbor::Text("public-key".into())),
            ])]),
        ),
        (Cbor::Uint(7), Cbor::Map(opts)),
    ];
    if let Some((proto, param)) = pin_auth {
        req_map.push((Cbor::Uint(8), Cbor::Bytes(param)));
        req_map.push((Cbor::Uint(9), Cbor::Uint(u64::from(proto))));
    }

    let resp = conn.cbor_command(CTAP2_CMD_MAKE_CREDENTIAL, Some(&Cbor::Map(req_map)), TOUCH_TIMEOUT)?;
    let auth_data = resp
        .as_ref()
        .and_then(|v| v.map_get_uint(2))
        .and_then(Cbor::as_bytes)
        .ok_or_else(|| Fido2Error::msg("Security Key response missing authenticator data."))?;

    let parsed = parse_make_credential_auth_data(auth_data)?;
    // Validate the extracted P-256 key before saving.
    VerifyingKey::from_sec1_bytes(&parsed.public_key_x963)
        .map_err(|_| Fido2Error::msg("Security Key returned an invalid P-256 public key."))?;

    let aaguid_str = format_uuid(&parsed.aaguid);
    let product = friendly_aaguid_name(&aaguid_str, &dev.name);
    let final_label = label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| product.clone());

    let id_hash = Sha256::digest(&parsed.credential_id);
    let key_id = hex_prefix(&id_hash[..8]);
    let now = unix_now_secs();

    Ok(EnrolledSecurityKey {
        id: key_id,
        label: final_label,
        credential_id_b64: B64.encode(&parsed.credential_id),
        public_key_x963_b64: B64.encode(&parsed.public_key_x963),
        aaguid: aaguid_str,
        product_name: product,
        sign_count: parsed.sign_count,
        added_at: now,
        last_used_at: now,
        requires_uv: require_uv || info.always_uv == Some(true),
    })
}

/// Authenticate the user against one of the enrolled FIDO2 / YubiKey hardware keys.
/// Verifies physical touch (`UP`), `rpIdHash`, monotonic `signCount`, and ECDSA P-256 signature.
pub fn authenticate_with_security_keys(
    keys: &[EnrolledSecurityKey],
    pin: Option<&str>,
) -> Result<SecurityKeyAssertionResult, Fido2Error> {
    if keys.is_empty() {
        return Err(Fido2Error::msg(
            "No Security Keys are enrolled yet. Add a YubiKey in Settings first.",
        ));
    }
    let devices = discover_fido2_devices();
    if devices.is_empty() {
        return Err(Fido2Error::msg(
            "Insert your YubiKey or FIDO2 Security Key to unlock.",
        ));
    }
    let accessible: Vec<&Fido2DeviceInfo> = devices.iter().filter(|d| d.accessible).collect();
    if accessible.is_empty() {
        return Err(Fido2Error::msg(
            "Security Key detected, but permission to open /dev/hidraw was denied.",
        ));
    }

    let mut last_err: Option<Fido2Error> = None;
    for dev in accessible {
        match authenticate_on_device(dev, keys, pin) {
            Ok(res) => return Ok(res),
            Err(e) => {
                // Keep trying other connected keys only if this one had no matching credentials.
                if e.ctap_status == Some(CTAP2_ERR_NO_CREDENTIALS) {
                    last_err = Some(e);
                    continue;
                }
                return Err(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        Fido2Error::msg("None of the connected Security Keys matched an enrolled key.")
    }))
}

fn authenticate_on_device(
    dev: &Fido2DeviceInfo,
    keys: &[EnrolledSecurityKey],
    pin: Option<&str>,
) -> Result<SecurityKeyAssertionResult, Fido2Error> {
    let mut conn = CtapHidDevice::open(Path::new(&dev.path))?;
    let info = conn.get_info()?;

    let mut challenge = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut challenge);

    let mut allow_list = Vec::with_capacity(keys.len());
    for k in keys {
        if let Ok(cred_id) = B64.decode(k.credential_id_b64.trim()) {
            allow_list.push(Cbor::Map(vec![
                (Cbor::Text("id".into()), Cbor::Bytes(cred_id)),
                (Cbor::Text("type".into()), Cbor::Text("public-key".into())),
            ]));
        }
    }
    if allow_list.is_empty() {
        return Err(Fido2Error::msg("Enrolled Security Key list is malformed."));
    }

    let pin_trimmed = pin.map(str::trim).filter(|s| !s.is_empty());
    let any_requires_uv = keys.iter().any(|k| k.requires_uv) || info.always_uv == Some(true);
    let has_client_pin = info.client_pin == Some(true);
    let has_builtin_uv = info.uv == Some(true);

    let (pin_auth, use_builtin_uv, expect_uv) = if let Some(p) = pin_trimmed {
        let proto = info.preferred_pin_protocol();
        let token = conn.get_pin_token(proto, p, 0x02, Some(RP_ID))?;
        let param = compute_pin_uv_auth_param(proto, &token, &challenge);
        (Some((proto, param)), false, true)
    } else if any_requires_uv && has_builtin_uv {
        (None, true, true)
    } else if any_requires_uv && has_client_pin {
        return Err(Fido2Error::pin_needed(
            "Enter your Security Key's FIDO2 PIN to unlock.",
            Some(CTAP2_ERR_PIN_REQUIRED),
        ));
    } else {
        (None, false, false)
    };

    let mut opts = vec![(Cbor::Text("up".into()), Cbor::Bool(true))];
    if use_builtin_uv {
        opts.push((Cbor::Text("uv".into()), Cbor::Bool(true)));
    }

    let mut req_map = vec![
        (Cbor::Uint(1), Cbor::Text(RP_ID.into())),
        (Cbor::Uint(2), Cbor::Bytes(challenge.to_vec())),
        (Cbor::Uint(3), Cbor::Array(allow_list)),
        (Cbor::Uint(5), Cbor::Map(opts)),
    ];
    if let Some((proto, param)) = pin_auth {
        req_map.push((Cbor::Uint(6), Cbor::Bytes(param)));
        req_map.push((Cbor::Uint(7), Cbor::Uint(u64::from(proto))));
    }

    let resp = conn
        .cbor_command(CTAP2_CMD_GET_ASSERTION, Some(&Cbor::Map(req_map)), TOUCH_TIMEOUT)?
        .ok_or_else(|| Fido2Error::msg("Empty assertion response from Security Key."))?;

    let returned_cred_id = resp
        .map_get_uint(1)
        .and_then(|c| c.map_get_text("id"))
        .and_then(Cbor::as_bytes);
    let auth_data = resp
        .map_get_uint(2)
        .and_then(Cbor::as_bytes)
        .ok_or_else(|| Fido2Error::msg("Assertion missing authenticator data."))?;
    let signature = resp
        .map_get_uint(3)
        .and_then(Cbor::as_bytes)
        .ok_or_else(|| Fido2Error::msg("Assertion missing cryptographic signature."))?;

    verify_assertion(keys, returned_cred_id, auth_data, signature, &challenge, expect_uv)
}

/// Pure verification of a CTAP2 `GetAssertion` response against enrolled keys.
pub fn verify_assertion(
    keys: &[EnrolledSecurityKey],
    returned_cred_id: Option<&[u8]>,
    auth_data: &[u8],
    signature_der: &[u8],
    client_data_hash: &[u8; 32],
    require_uv_flag: bool,
) -> Result<SecurityKeyAssertionResult, Fido2Error> {
    if auth_data.len() < 37 {
        return Err(Fido2Error::msg("Invalid authenticator data length."));
    }

    // 1. Verify RP ID hash
    let expected_rp_hash = Sha256::digest(RP_ID.as_bytes());
    if auth_data[0..32] != expected_rp_hash[..] {
        return Err(Fido2Error::msg("Security Key assertion RP ID mismatch."));
    }

    // 2. Verify User Presence (UP) and optional User Verification (UV) flags
    let flags = auth_data[32];
    if (flags & 0x01) == 0 {
        return Err(Fido2Error::msg("Security Key did not confirm physical touch (UP flag missing)."));
    }
    if require_uv_flag && (flags & 0x04) == 0 {
        return Err(Fido2Error::msg("Security Key did not confirm User Verification (UV flag missing)."));
    }

    let new_sign_count = u32::from_be_bytes([
        auth_data[33],
        auth_data[34],
        auth_data[35],
        auth_data[36],
    ]);

    // 3. Match candidate enrolled key(s)
    let matched_key = if let Some(cid) = returned_cred_id {
        let cid_b64 = B64.encode(cid);
        keys.iter()
            .find(|k| k.credential_id_b64.trim() == cid_b64)
            .ok_or_else(|| Fido2Error::msg("Security Key returned an unrecognized credential ID."))?
    } else if keys.len() == 1 {
        &keys[0]
    } else {
        return Err(Fido2Error::msg("Security Key omitted credential ID with multiple enrolled keys."));
    };

    if matched_key.requires_uv && (flags & 0x04) == 0 {
        return Err(Fido2Error::pin_needed(
            "This enrolled Security Key requires User Verification (PIN or biometric).",
            Some(CTAP2_ERR_PIN_REQUIRED),
        ));
    }

    // 4. Monotonic sign-count anti-cloning check (when hardware implements non-zero counters)
    if matched_key.sign_count > 0 && new_sign_count > 0 && new_sign_count <= matched_key.sign_count {
        return Err(Fido2Error::msg(
            "Security Key signature counter did not advance (possible cloned key).",
        ));
    }

    // 5. Verify ECDSA-P256-SHA256 signature over `authData || clientDataHash`
    let pub_bytes = B64
        .decode(matched_key.public_key_x963_b64.trim())
        .map_err(|_| Fido2Error::msg("Stored Security Key public key is corrupted."))?;
    let verifying_key = VerifyingKey::from_sec1_bytes(&pub_bytes)
        .map_err(|_| Fido2Error::msg("Stored Security Key public key is invalid."))?;
    let sig = Signature::from_der(signature_der)
        .map_err(|_| Fido2Error::msg("Security Key returned a malformed DER signature."))?;

    let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
    signed_msg.extend_from_slice(auth_data);
    signed_msg.extend_from_slice(client_data_hash);

    verifying_key
        .verify(&signed_msg, &sig)
        .map_err(|_| Fido2Error::msg("Security Key cryptographic signature verification failed."))?;

    Ok(SecurityKeyAssertionResult {
        key_id: matched_key.id.clone(),
        key_label: matched_key.label.clone(),
        new_sign_count,
    })
}

// ── AuthData & COSE Key Parsing ─────────────────────────────────────────────

struct ParsedAttestedCred {
    aaguid: [u8; 16],
    credential_id: Vec<u8>,
    public_key_x963: [u8; 65],
    sign_count: u32,
}

fn parse_make_credential_auth_data(auth_data: &[u8]) -> Result<ParsedAttestedCred, Fido2Error> {
    if auth_data.len() < 37 {
        return Err(Fido2Error::msg("Attestation authData too short."));
    }
    let expected_rp_hash = Sha256::digest(RP_ID.as_bytes());
    if auth_data[0..32] != expected_rp_hash[..] {
        return Err(Fido2Error::msg("Enrollment RP ID hash mismatch."));
    }
    let flags = auth_data[32];
    if (flags & 0x40) == 0 {
        return Err(Fido2Error::msg("Enrollment response missing attested credential data."));
    }
    let sign_count = u32::from_be_bytes([
        auth_data[33],
        auth_data[34],
        auth_data[35],
        auth_data[36],
    ]);

    if auth_data.len() < 37 + 16 + 2 {
        return Err(Fido2Error::msg("Truncated attested credential header."));
    }
    let mut aaguid = [0u8; 16];
    aaguid.copy_from_slice(&auth_data[37..53]);
    let cred_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let cred_end = 55 + cred_len;
    if auth_data.len() < cred_end {
        return Err(Fido2Error::msg("Truncated credential ID in authData."));
    }
    let credential_id = auth_data[55..cred_end].to_vec();

    let mut pos = cred_end;
    let cose = decode_cbor_at(auth_data, &mut pos)
        .map_err(|e| Fido2Error::msg(format!("Failed to decode COSE public key: {e}")))?;
    let public_key_x963 = cose_key_to_x963(&cose)?;

    Ok(ParsedAttestedCred {
        aaguid,
        credential_id,
        public_key_x963,
        sign_count,
    })
}

fn cose_key_to_x963(cose: &Cbor) -> Result<[u8; 65], Fido2Error> {
    let kty = cose.map_get_uint(1).and_then(Cbor::as_uint);
    let crv = cose.map_get_neg(-1).and_then(Cbor::as_uint);
    let x = cose.map_get_neg(-2).and_then(Cbor::as_bytes);
    let y = cose.map_get_neg(-3).and_then(Cbor::as_bytes);
    if kty != Some(2) || crv != Some(1) {
        return Err(Fido2Error::msg(
            "Security Key did not return an EC2 NIST P-256 public key.",
        ));
    }
    let (Some(x), Some(y)) = (x, y) else {
        return Err(Fido2Error::msg("COSE public key missing X/Y coordinates."));
    };
    if x.len() != 32 || y.len() != 32 {
        return Err(Fido2Error::msg("COSE P-256 coordinate length is not 32 bytes."));
    }
    let mut out = [0u8; 65];
    out[0] = 0x04;
    out[1..33].copy_from_slice(x);
    out[33..65].copy_from_slice(y);
    Ok(out)
}

fn x963_to_cose_ecdh_key(sec1_uncompressed: &[u8]) -> Result<Cbor, Fido2Error> {
    if sec1_uncompressed.len() != 65 || sec1_uncompressed[0] != 0x04 {
        return Err(Fido2Error::msg("Invalid ephemeral P-256 key bytes."));
    }
    // Canonical CTAP2 CBOR key order: positive keys ascending (1, 3), then negative keys (-1, -2, -3).
    Ok(Cbor::Map(vec![
        (Cbor::Uint(1), Cbor::Uint(2)),            // kty: EC2
        (Cbor::Uint(3), Cbor::NegInt(-25)),        // alg: ECDH-ES+HKDF-256
        (Cbor::NegInt(-1), Cbor::Uint(1)),         // crv: P-256
        (Cbor::NegInt(-2), Cbor::Bytes(sec1_uncompressed[1..33].to_vec())),
        (Cbor::NegInt(-3), Cbor::Bytes(sec1_uncompressed[33..65].to_vec())),
    ]))
}

// ── CTAPHID Transport & CTAP2 Session ───────────────────────────────────────

#[derive(Debug, Default)]
struct AuthenticatorInfo {
    client_pin: Option<bool>,
    uv: Option<bool>,
    always_uv: Option<bool>,
    pin_protocols: Vec<u8>,
}

impl AuthenticatorInfo {
    fn preferred_pin_protocol(&self) -> u8 {
        if self.pin_protocols.contains(&2) {
            2
        } else {
            1
        }
    }
}

struct CtapHidDevice {
    file: File,
    cid: u32,
}

impl CtapHidDevice {
    fn open(path: &Path) -> Result<Self, Fido2Error> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| Fido2Error::msg(format!("Failed to open {}: {e}", path.display())))?;
        let mut dev = Self {
            file,
            cid: CTAPHID_BROADCAST_CID,
        };
        dev.init_channel()?;
        Ok(dev)
    }

    fn init_channel(&mut self) -> Result<(), Fido2Error> {
        let mut nonce = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut nonce);

        self.send_message(CTAPHID_BROADCAST_CID, CTAPHID_CMD_INIT, &nonce)?;
        let deadline = Instant::now() + FAST_TIMEOUT;
        loop {
            let (cid, cmd, payload) = self.recv_message(CTAPHID_BROADCAST_CID, deadline)?;
            if cid == CTAPHID_BROADCAST_CID
                && cmd == CTAPHID_CMD_INIT
                && payload.len() >= 17
                && payload[0..8] == nonce
            {
                let new_cid = u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]);
                let caps = payload[16];
                if (caps & CTAPHID_CAP_CBOR) == 0 {
                    return Err(Fido2Error::msg(
                        "Connected security key only supports legacy U2F and does not support FIDO2 (CTAP2).",
                    ));
                }
                self.cid = new_cid;
                return Ok(());
            }
        }
    }

    fn cancel(&mut self) {
        if self.cid != CTAPHID_BROADCAST_CID {
            let _ = self.send_message(self.cid, CTAPHID_CMD_CANCEL, &[]);
        }
    }

    fn send_message(&mut self, cid: u32, cmd: u8, payload: &[u8]) -> Result<(), Fido2Error> {
        if payload.len() > 7609 {
            return Err(Fido2Error::msg("CTAPHID payload exceeds maximum frame size."));
        }
        let mut pkt = [0u8; HID_PACKET_LEN];
        pkt[0..4].copy_from_slice(&cid.to_be_bytes());
        pkt[4] = cmd | 0x80;
        pkt[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        let first_len = payload.len().min(HID_PACKET_LEN - 7);
        pkt[7..7 + first_len].copy_from_slice(&payload[..first_len]);
        self.write_hid_packet(&pkt)?;

        let mut offset = first_len;
        let mut seq: u8 = 0;
        while offset < payload.len() {
            pkt.fill(0);
            pkt[0..4].copy_from_slice(&cid.to_be_bytes());
            pkt[4] = seq & 0x7F;
            let chunk = (payload.len() - offset).min(HID_PACKET_LEN - 5);
            pkt[5..5 + chunk].copy_from_slice(&payload[offset..offset + chunk]);
            self.write_hid_packet(&pkt)?;
            offset += chunk;
            seq = seq.wrapping_add(1);
        }
        Ok(())
    }

    fn write_hid_packet(&mut self, pkt: &[u8; HID_PACKET_LEN]) -> Result<(), Fido2Error> {
        // Linux hidraw expects a leading report ID byte (0x00 for unnumbered reports).
        let mut wire = [0u8; HID_PACKET_LEN + 1];
        wire[0] = 0x00;
        wire[1..].copy_from_slice(pkt);
        self.file
            .write_all(&wire)
            .map_err(|e| Fido2Error::msg(format!("USB write to Security Key failed: {e}")))?;
        Ok(())
    }

    fn read_hid_packet(&mut self, deadline: Instant) -> Result<[u8; HID_PACKET_LEN], Fido2Error> {
        let now = Instant::now();
        if now >= deadline {
            return Err(Fido2Error::msg(
                "Timed out waiting for response from Security Key.",
            ));
        }
        let rem_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .min(i32::MAX as u128) as i32;
        let mut pfd = libc::pollfd {
            fd: self.file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pfd, 1, rem_ms.max(1)) };
        if ready == 0 {
            return Err(Fido2Error::msg(
                "Timed out waiting for you to touch your Security Key.",
            ));
        }
        if ready < 0 {
            return Err(Fido2Error::msg("Error polling Security Key HID device."));
        }
        let mut buf = [0u8; HID_PACKET_LEN];
        let n = self
            .file
            .read(&mut buf)
            .map_err(|e| Fido2Error::msg(format!("Security Key disconnected: {e}")))?;
        if n < 7 {
            return Err(Fido2Error::msg("Short HID packet from Security Key."));
        }
        Ok(buf)
    }

    fn recv_message(
        &mut self,
        expected_cid: u32,
        deadline: Instant,
    ) -> Result<(u32, u8, Vec<u8>), Fido2Error> {
        loop {
            let pkt = self.read_hid_packet(deadline)?;
            let cid = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
            if cid != expected_cid {
                continue;
            }
            if (pkt[4] & 0x80) == 0 {
                // Stray continuation packet; ignore until next INIT packet.
                continue;
            }
            let cmd = pkt[4] & 0x7F;
            let total_len = u16::from_be_bytes([pkt[5], pkt[6]]) as usize;
            let mut data = Vec::with_capacity(total_len);
            let first = total_len.min(HID_PACKET_LEN - 7);
            data.extend_from_slice(&pkt[7..7 + first]);

            let mut expected_seq: u8 = 0;
            while data.len() < total_len {
                let cont = self.read_hid_packet(deadline)?;
                let c_cid = u32::from_be_bytes([cont[0], cont[1], cont[2], cont[3]]);
                if c_cid != expected_cid {
                    continue;
                }
                if (cont[4] & 0x80) != 0 {
                    // Keepalive or error interleaved; ignore keepalive, propagate error
                    let icmd = cont[4] & 0x7F;
                    if icmd == CTAPHID_CMD_KEEPALIVE {
                        continue;
                    }
                    return Err(Fido2Error::msg("Interrupted CTAPHID message from Security Key."));
                }
                if cont[4] != expected_seq {
                    return Err(Fido2Error::msg("Out-of-order CTAPHID sequence from Security Key."));
                }
                let rem = (total_len - data.len()).min(HID_PACKET_LEN - 5);
                data.extend_from_slice(&cont[5..5 + rem]);
                expected_seq = expected_seq.wrapping_add(1);
            }

            if cmd == CTAPHID_CMD_KEEPALIVE {
                continue;
            }
            if cmd == CTAPHID_CMD_ERROR {
                let code = data.first().copied().unwrap_or(0);
                return Err(Fido2Error::msg(format!(
                    "Security Key HID transport error (0x{code:02X})"
                )));
            }
            return Ok((cid, cmd, data));
        }
    }

    fn cbor_command(
        &mut self,
        ctap_cmd: u8,
        params: Option<&Cbor>,
        timeout: Duration,
    ) -> Result<Option<Cbor>, Fido2Error> {
        let mut body = vec![ctap_cmd];
        if let Some(p) = params {
            encode_cbor(p, &mut body);
        }
        self.send_message(self.cid, CTAPHID_CMD_CBOR, &body)?;
        let deadline = Instant::now() + timeout;
        let res = self.recv_message(self.cid, deadline);
        let (_, _, payload) = match res {
            Ok(v) => v,
            Err(e) => {
                self.cancel();
                return Err(e);
            }
        };
        if payload.is_empty() {
            return Err(Fido2Error::msg("Empty CTAP2 response payload."));
        }
        let status = payload[0];
        if status != CTAP2_OK {
            return Err(Fido2Error::from_ctap_status(status));
        }
        if payload.len() == 1 {
            return Ok(None);
        }
        let mut pos = 1usize;
        let decoded = decode_cbor_at(&payload, &mut pos)
            .map_err(|e| Fido2Error::msg(format!("Failed to decode CTAP2 CBOR response: {e}")))?;
        Ok(Some(decoded))
    }

    fn get_info(&mut self) -> Result<AuthenticatorInfo, Fido2Error> {
        let resp = self
            .cbor_command(CTAP2_CMD_GET_INFO, None, FAST_TIMEOUT)?
            .ok_or_else(|| Fido2Error::msg("Security Key returned empty GetInfo response."))?;
        let mut info = AuthenticatorInfo::default();
        if let Some(opts) = resp.map_get_uint(4) {
            info.client_pin = opts.map_get_text("clientPin").and_then(Cbor::as_bool);
            info.uv = opts.map_get_text("uv").and_then(Cbor::as_bool);
            info.always_uv = opts.map_get_text("alwaysUv").and_then(Cbor::as_bool);
        }
        if let Some(Cbor::Array(arr)) = resp.map_get_uint(6) {
            for item in arr {
                if let Some(p) = item.as_uint() {
                    if p == 1 || p == 2 {
                        info.pin_protocols.push(p as u8);
                    }
                }
            }
        }
        if info.pin_protocols.is_empty() {
            info.pin_protocols.push(1);
        }
        Ok(info)
    }

    /// Runs CTAP2 `authenticatorClientPIN` (Protocol 1 or 2) to obtain a `pinUvAuthToken`.
    fn get_pin_token(
        &mut self,
        proto: u8,
        pin: &str,
        permissions: u8,
        rp_id: Option<&str>,
    ) -> Result<Vec<u8>, Fido2Error> {
        // 1. getKeyAgreement (subCommand = 0x02)
        let ka_req = Cbor::Map(vec![
            (Cbor::Uint(1), Cbor::Uint(u64::from(proto))),
            (Cbor::Uint(2), Cbor::Uint(0x02)),
        ]);
        let ka_resp = self
            .cbor_command(CTAP2_CMD_CLIENT_PIN, Some(&ka_req), FAST_TIMEOUT)?
            .ok_or_else(|| Fido2Error::msg("ClientPIN getKeyAgreement returned empty response."))?;
        let auth_cose = ka_resp
            .map_get_uint(1)
            .ok_or_else(|| Fido2Error::msg("ClientPIN response missing keyAgreement."))?;
        let auth_pub_x963 = cose_key_to_x963(auth_cose)?;
        let auth_pub = PublicKey::from_sec1_bytes(&auth_pub_x963)
            .map_err(|_| Fido2Error::msg("Invalid authenticator keyAgreement public key."))?;

        // 2. Ephemeral P-256 ECDH
        let eph_sk = SecretKey::random(&mut rand::thread_rng());
        let eph_pub_bytes = eph_sk.public_key().to_encoded_point(false);
        let eph_cose = x963_to_cose_ecdh_key(eph_pub_bytes.as_bytes())?;
        let shared = diffie_hellman(eph_sk.to_nonzero_scalar(), auth_pub.as_affine());
        let mut z = shared.raw_secret_bytes().to_vec();

        let (mut hmac_key, mut aes_key) = derive_pin_shared_keys(proto, &z);
        z.zeroize();

        // 3. Encrypt left 16 bytes of SHA-256(pin)
        let mut pin_hash = Sha256::digest(pin.as_bytes());
        let pin_hash_16 = &pin_hash[..16];
        let pin_hash_enc = encrypt_pin_payload(proto, &aes_key, pin_hash_16)?;
        pin_hash.zeroize();

        // 4. Try CTAP 2.1 getPinUvAuthTokenUsingPinWithPermissions (0x09) first,
        //    falling back to CTAP 2.0 getPINToken (0x05).
        let mut req_09 = vec![
            (Cbor::Uint(1), Cbor::Uint(u64::from(proto))),
            (Cbor::Uint(2), Cbor::Uint(0x09)),
            (Cbor::Uint(3), eph_cose.clone()),
            (Cbor::Uint(6), Cbor::Bytes(pin_hash_enc.clone())),
            (Cbor::Uint(9), Cbor::Uint(u64::from(permissions))),
        ];
        if let Some(rp) = rp_id {
            req_09.push((Cbor::Uint(10), Cbor::Text(rp.into())));
        }

        let token_resp = match self.cbor_command(
            CTAP2_CMD_CLIENT_PIN,
            Some(&Cbor::Map(req_09)),
            FAST_TIMEOUT,
        ) {
            Ok(Some(r)) => r,
            Err(e)
                if matches!(
                    e.ctap_status,
                    Some(0x01 | CTAP2_ERR_INVALID_CBOR | CTAP2_ERR_INVALID_OPTION | 0x27)
                ) =>
            {
                let req_05 = Cbor::Map(vec![
                    (Cbor::Uint(1), Cbor::Uint(u64::from(proto))),
                    (Cbor::Uint(2), Cbor::Uint(0x05)),
                    (Cbor::Uint(3), eph_cose),
                    (Cbor::Uint(6), Cbor::Bytes(pin_hash_enc)),
                ]);
                self.cbor_command(CTAP2_CMD_CLIENT_PIN, Some(&req_05), FAST_TIMEOUT)?
                    .ok_or_else(|| Fido2Error::msg("ClientPIN getPINToken returned empty response."))?
            }
            Err(e) => {
                hmac_key.zeroize();
                aes_key.zeroize();
                return Err(e);
            }
            Ok(None) => {
                hmac_key.zeroize();
                aes_key.zeroize();
                return Err(Fido2Error::msg("ClientPIN returned empty response."));
            }
        };

        let enc_token = token_resp
            .map_get_uint(2)
            .and_then(Cbor::as_bytes)
            .ok_or_else(|| Fido2Error::msg("ClientPIN response missing pinUvAuthToken."))?;
        let token = decrypt_pin_payload(proto, &aes_key, enc_token);
        hmac_key.zeroize();
        aes_key.zeroize();
        token
    }
}

fn derive_pin_shared_keys(proto: u8, z: &[u8]) -> ([u8; 32], [u8; 32]) {
    if proto == 2 {
        let hk = Hkdf::<Sha256>::new(Some(&[0u8; 32]), z);
        let mut hmac_key = [0u8; 32];
        let mut aes_key = [0u8; 32];
        let _ = hk.expand(b"CTAP2 HMAC key", &mut hmac_key);
        let _ = hk.expand(b"CTAP2 AES key", &mut aes_key);
        (hmac_key, aes_key)
    } else {
        let mut shared = [0u8; 32];
        shared.copy_from_slice(&Sha256::digest(z));
        (shared, shared)
    }
}

fn encrypt_pin_payload(proto: u8, aes_key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, Fido2Error> {
    if plaintext.is_empty() || plaintext.len() % 16 != 0 {
        return Err(Fido2Error::msg("PIN payload must be a multiple of 16 bytes."));
    }
    if proto == 2 {
        let mut iv = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut iv);
        let ct = Aes256CbcEnc::new_from_slices(aes_key, &iv)
            .map_err(|_| Fido2Error::msg("AES-256-CBC init failed."))?
            .encrypt_padded_vec_mut::<NoPadding>(plaintext);
        let mut out = Vec::with_capacity(16 + ct.len());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ct);
        Ok(out)
    } else {
        let iv = [0u8; 16];
        let ct = Aes256CbcEnc::new_from_slices(aes_key, &iv)
            .map_err(|_| Fido2Error::msg("AES-256-CBC init failed."))?
            .encrypt_padded_vec_mut::<NoPadding>(plaintext);
        Ok(ct)
    }
}

fn decrypt_pin_payload(proto: u8, aes_key: &[u8; 32], ciphertext: &[u8]) -> Result<Vec<u8>, Fido2Error> {
    if proto == 2 {
        if ciphertext.len() < 32 || (ciphertext.len() - 16) % 16 != 0 {
            return Err(Fido2Error::msg("Invalid PIN protocol 2 ciphertext length."));
        }
        let (iv, ct) = ciphertext.split_at(16);
        Aes256CbcDec::new_from_slices(aes_key, iv)
            .map_err(|_| Fido2Error::msg("AES-256-CBC init failed."))?
            .decrypt_padded_vec_mut::<NoPadding>(ct)
            .map_err(|_| Fido2Error::msg("Failed to decrypt PIN token."))
    } else {
        if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
            return Err(Fido2Error::msg("Invalid PIN protocol 1 ciphertext length."));
        }
        let iv = [0u8; 16];
        Aes256CbcDec::new_from_slices(aes_key, &iv)
            .map_err(|_| Fido2Error::msg("AES-256-CBC init failed."))?
            .decrypt_padded_vec_mut::<NoPadding>(ciphertext)
            .map_err(|_| Fido2Error::msg("Failed to decrypt PIN token."))
    }
}

fn compute_pin_uv_auth_param(proto: u8, token: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(token).expect("HMAC accepts any key length");
    mac.update(msg);
    let full = mac.finalize().into_bytes();
    if proto == 2 {
        full.to_vec()
    } else {
        full[..16].to_vec()
    }
}

// ── Minimal Canonical CBOR Codec (CTAP2 §6) ─────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
enum Cbor {
    Uint(u64),
    NegInt(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
}

impl Cbor {
    fn as_uint(&self) -> Option<u64> {
        match self {
            Cbor::Uint(n) => Some(*n),
            _ => None,
        }
    }

    fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Cbor::Bytes(b) => Some(b),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Cbor::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn map_get_uint(&self, key: u64) -> Option<&Cbor> {
        let Cbor::Map(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| match k {
            Cbor::Uint(n) if *n == key => Some(v),
            _ => None,
        })
    }

    fn map_get_neg(&self, key: i64) -> Option<&Cbor> {
        let Cbor::Map(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| match k {
            Cbor::NegInt(n) if *n == key => Some(v),
            _ => None,
        })
    }

    fn map_get_text(&self, key: &str) -> Option<&Cbor> {
        let Cbor::Map(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| match k {
            Cbor::Text(s) if s == key => Some(v),
            _ => None,
        })
    }
}

fn encode_cbor_head(major: u8, val: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if val < 24 {
        out.push(prefix | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn encode_cbor(val: &Cbor, out: &mut Vec<u8>) {
    match val {
        Cbor::Uint(n) => encode_cbor_head(0, *n, out),
        Cbor::NegInt(n) => {
            debug_assert!(*n < 0);
            let mag = (-1i128 - (*n as i128)) as u64;
            encode_cbor_head(1, mag, out);
        }
        Cbor::Bytes(b) => {
            encode_cbor_head(2, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        Cbor::Text(s) => {
            encode_cbor_head(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        Cbor::Array(items) => {
            encode_cbor_head(4, items.len() as u64, out);
            for item in items {
                encode_cbor(item, out);
            }
        }
        Cbor::Map(entries) => {
            encode_cbor_head(5, entries.len() as u64, out);
            for (k, v) in entries {
                encode_cbor(k, out);
                encode_cbor(v, out);
            }
        }
        Cbor::Bool(false) => out.push(0xF4),
        Cbor::Bool(true) => out.push(0xF5),
        Cbor::Null => out.push(0xF6),
    }
}

fn decode_cbor_arg(data: &[u8], pos: &mut usize, ai: u8) -> Result<u64, String> {
    match ai {
        0..=23 => Ok(ai as u64),
        24 => {
            let b = *data.get(*pos).ok_or("truncated cbor u8")?;
            *pos += 1;
            Ok(b as u64)
        }
        25 => {
            let s = data.get(*pos..*pos + 2).ok_or("truncated cbor u16")?;
            *pos += 2;
            Ok(u16::from_be_bytes([s[0], s[1]]) as u64)
        }
        26 => {
            let s = data.get(*pos..*pos + 4).ok_or("truncated cbor u32")?;
            *pos += 4;
            Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as u64)
        }
        27 => {
            let s = data.get(*pos..*pos + 8).ok_or("truncated cbor u64")?;
            *pos += 8;
            Ok(u64::from_be_bytes([
                s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
            ]))
        }
        _ => Err(format!("unsupported cbor additional info {ai}")),
    }
}

fn decode_cbor_at(data: &[u8], pos: &mut usize) -> Result<Cbor, String> {
    let head = *data.get(*pos).ok_or("unexpected end of cbor")?;
    *pos += 1;
    let major = head >> 5;
    let ai = head & 0x1F;
    match major {
        0 => Ok(Cbor::Uint(decode_cbor_arg(data, pos, ai)?)),
        1 => {
            let n = decode_cbor_arg(data, pos, ai)?;
            Ok(Cbor::NegInt((-1i128 - (n as i128)) as i64))
        }
        2 => {
            let len = decode_cbor_arg(data, pos, ai)? as usize;
            let bytes = data.get(*pos..*pos + len).ok_or("truncated cbor bytes")?;
            *pos += len;
            Ok(Cbor::Bytes(bytes.to_vec()))
        }
        3 => {
            let len = decode_cbor_arg(data, pos, ai)? as usize;
            let bytes = data.get(*pos..*pos + len).ok_or("truncated cbor text")?;
            *pos += len;
            let s = std::str::from_utf8(bytes).map_err(|e| format!("invalid utf8: {e}"))?;
            Ok(Cbor::Text(s.to_string()))
        }
        4 => {
            let len = decode_cbor_arg(data, pos, ai)? as usize;
            let mut out = Vec::with_capacity(len.min(256));
            for _ in 0..len {
                out.push(decode_cbor_at(data, pos)?);
            }
            Ok(Cbor::Array(out))
        }
        5 => {
            let len = decode_cbor_arg(data, pos, ai)? as usize;
            let mut out = Vec::with_capacity(len.min(256));
            for _ in 0..len {
                let k = decode_cbor_at(data, pos)?;
                let v = decode_cbor_at(data, pos)?;
                out.push((k, v));
            }
            Ok(Cbor::Map(out))
        }
        6 => {
            let _tag = decode_cbor_arg(data, pos, ai)?;
            decode_cbor_at(data, pos)
        }
        7 => match ai {
            20 => Ok(Cbor::Bool(false)),
            21 => Ok(Cbor::Bool(true)),
            22 | 23 => Ok(Cbor::Null),
            24 => {
                *pos = (*pos).saturating_add(1);
                Ok(Cbor::Null)
            }
            _ => Ok(Cbor::Null),
        },
        _ => unreachable!(),
    }
}

// ── Small Formatting Helpers ────────────────────────────────────────────────

fn format_uuid(b: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}

fn hex_prefix(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ── Unit Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{SigningKey, signature::Signer};

    #[test]
    fn hid_report_descriptor_detects_fido_and_ignores_keyboard() {
        // Standard FIDO2/CTAP HID report descriptor (Usage Page 0xF1D0, Usage 0x01)
        let fido_desc = [
            0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance)
            0x09, 0x01, // Usage (U2F/CTAP)
            0xA1, 0x01, // Collection (Application)
            0xC0, // End Collection
        ];
        assert!(report_descriptor_is_fido(&fido_desc));

        // Standard HID keyboard descriptor (Usage Page 0x01, Usage 0x06)
        let kbd_desc = [0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0xC0];
        assert!(!report_descriptor_is_fido(&kbd_desc));
    }

    #[test]
    fn cbor_roundtrip_cose_key_and_make_credential_auth_data() {
        let sk = SigningKey::random(&mut rand::thread_rng());
        let vk = sk.verifying_key();
        let point = vk.to_encoded_point(false);
        let pub_bytes = point.as_bytes();
        assert_eq!(pub_bytes.len(), 65);

        let cose = Cbor::Map(vec![
            (Cbor::Uint(1), Cbor::Uint(2)),
            (Cbor::Uint(3), Cbor::NegInt(-7)),
            (Cbor::NegInt(-1), Cbor::Uint(1)),
            (Cbor::NegInt(-2), Cbor::Bytes(pub_bytes[1..33].to_vec())),
            (Cbor::NegInt(-3), Cbor::Bytes(pub_bytes[33..65].to_vec())),
        ]);
        let mut cose_enc = Vec::new();
        encode_cbor(&cose, &mut cose_enc);

        // Build realistic MakeCredential authData
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(RP_ID.as_bytes()));
        auth_data.push(0x41); // UP | AT
        auth_data.extend_from_slice(&7u32.to_be_bytes());
        let aaguid: [u8; 16] = [
            0x2f, 0xc0, 0x57, 0x9f, 0x81, 0x13, 0x47, 0xea, 0xb1, 0x16, 0xbb, 0x5a, 0x8d, 0xb9,
            0x20, 0x2a,
        ];
        auth_data.extend_from_slice(&aaguid);
        let cred_id = b"yubikey-cred-id-1234";
        auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(&cose_enc);

        let parsed = parse_make_credential_auth_data(&auth_data).expect("parse authData");
        assert_eq!(parsed.credential_id, cred_id);
        assert_eq!(parsed.public_key_x963.as_slice(), pub_bytes);
        assert_eq!(parsed.sign_count, 7);
        assert_eq!(
            friendly_aaguid_name(&format_uuid(&parsed.aaguid), ""),
            "YubiKey 5 Series"
        );
    }

    #[test]
    fn verify_assertion_accepts_valid_and_rejects_tampered_or_rollback() {
        let sk = SigningKey::random(&mut rand::thread_rng());
        let pub_bytes = sk.verifying_key().to_encoded_point(false).as_bytes().to_vec();
        let cred_id = b"cred-yubi-01".to_vec();
        let enrolled = EnrolledSecurityKey {
            id: "abcd1234".into(),
            label: "YubiKey 5C".into(),
            credential_id_b64: B64.encode(&cred_id),
            public_key_x963_b64: B64.encode(&pub_bytes),
            aaguid: "2fc0579f-8113-47ea-b116-bb5a8db9202a".into(),
            product_name: "YubiKey 5 Series".into(),
            sign_count: 10,
            added_at: 1000,
            last_used_at: 1000,
            requires_uv: false,
        };

        let challenge = [0x42u8; 32];
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(RP_ID.as_bytes()));
        auth_data.push(0x01); // UP
        auth_data.extend_from_slice(&11u32.to_be_bytes());

        let mut msg = auth_data.clone();
        msg.extend_from_slice(&challenge);
        let sig: Signature = sk.sign(&msg);
        let sig_der = sig.to_der();

        // Valid assertion succeeds and returns new sign_count = 11
        let ok = verify_assertion(
            &[enrolled.clone()],
            Some(&cred_id),
            &auth_data,
            sig_der.as_bytes(),
            &challenge,
            false,
        )
        .expect("valid assertion");
        assert_eq!(ok.key_id, "abcd1234");
        assert_eq!(ok.new_sign_count, 11);

        // Tampered challenge fails ECDSA verification
        let bad_challenge = [0x99u8; 32];
        assert!(verify_assertion(
            &[enrolled.clone()],
            Some(&cred_id),
            &auth_data,
            sig_der.as_bytes(),
            &bad_challenge,
            false,
        )
        .is_err());

        // Sign-count rollback (10 <= 10) is rejected
        let mut rollback_ad = auth_data.clone();
        rollback_ad[33..37].copy_from_slice(&10u32.to_be_bytes());
        let mut rb_msg = rollback_ad.clone();
        rb_msg.extend_from_slice(&challenge);
        let rb_sig: Signature = sk.sign(&rb_msg);
        assert!(verify_assertion(
            &[enrolled],
            Some(&cred_id),
            &rollback_ad,
            rb_sig.to_der().as_bytes(),
            &challenge,
            false,
        )
        .is_err());
    }

    #[test]
    fn pin_protocol_1_and_2_roundtrip() {
        let z = [0x11u8; 32];
        for proto in [1u8, 2u8] {
            let (_hk, aes_key) = derive_pin_shared_keys(proto, &z);
            let secret = [0xABu8; 32];
            let enc = encrypt_pin_payload(proto, &aes_key, &secret).expect("encrypt");
            let dec = decrypt_pin_payload(proto, &aes_key, &enc).expect("decrypt");
            assert_eq!(dec, secret);
            let auth = compute_pin_uv_auth_param(proto, &secret, &[0x55u8; 32]);
            assert_eq!(auth.len(), if proto == 2 { 32 } else { 16 });
        }
    }
}
