//! Unix domain socket client for the shared iCloud Keychain daemon (`icp-keychain.sock`
//! with automatic fallback to `icp-orion.sock` for seamless Cirrus integration).

use std::env;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::model::{
    CredentialItem, DaemonStatus, EscrowBottle, PasskeyItem, TotpCodeUpdate, VaultData, WifiItem,
};

/// Result of a login step (`login_start`, `login_2fa`, `login_passcode`).
#[allow(dead_code)]
#[derive(Clone, Debug)]
pub enum LoginOutcome {
    Needs2fa {
        factor: String,
        message: String,
    },
    NeedsPasscode {
        bottles: Vec<EscrowBottle>,
        message: String,
    },
    Done {
        password_count: usize,
        message: String,
    },
    Error {
        state: String,
        error: String,
    },
}

#[derive(Clone, Debug)]
pub enum VaultLoadError {
    AuthRequired(String),
    DaemonUnavailable(String),
    Other(String),
}

/// Resolves the best available iCloud Keychain daemon socket path.
/// Prefers `$ICP_KEYCHAIN_SOCKET`, then `$ICP_ORION_SOCKET`, then `$XDG_RUNTIME_DIR/icp-keychain.sock`,
/// falling back to `$XDG_RUNTIME_DIR/icp-orion.sock` and `/tmp/icp-*-<uid>.sock`.
pub fn candidate_socket_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for var in ["ICP_KEYCHAIN_SOCKET", "ICP_ORION_SOCKET"] {
        if let Ok(v) = env::var(var) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                out.push(PathBuf::from(trimmed));
            }
        }
    }
    if let Ok(rt) = env::var("XDG_RUNTIME_DIR") {
        let rt = rt.trim();
        if !rt.is_empty() {
            let dir = Path::new(rt);
            out.push(dir.join("icp-keychain.sock"));
            out.push(dir.join("icp-orion.sock"));
        }
    }
    let uid = unsafe { libc_geteuid() };
    out.push(PathBuf::from(format!("/tmp/icp-keychain-{uid}.sock")));
    out.push(PathBuf::from(format!("/tmp/icp-orion-{uid}.sock")));
    out
}

unsafe fn libc_geteuid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

fn connect_socket(timeout: Duration) -> Result<UnixStream, String> {
    let candidates = candidate_socket_paths();
    for p in &candidates {
        if p.exists()
            && let Ok(stream) = UnixStream::connect(p)
        {
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            return Ok(stream);
        }
    }
    Err("iCloud Keychain daemon is not running".into())
}

/// Attempts to start the systemd user service (or local daemon binary) if the socket is down.
pub fn ensure_daemon_running() -> Result<(), String> {
    if connect_socket(Duration::from_secs(2)).is_ok() {
        return Ok(());
    }
    let _ = Command::new("systemctl")
        .args([
            "--user",
            "start",
            "anisette-rs.service",
            "icp-orion-daemon.service",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    for _ in 0..12 {
        if connect_socket(Duration::from_secs(2)).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(150));
    }

    // Fallback: spawn local daemon binary directly if systemd unit isn't installed.
    if let Some(home) = dirs::home_dir() {
        for bin in [
            home.join(".local/bin/icp-keychaind"),
            home.join(".local/bin/icp-keychain-daemon"),
            home.join(".local/bin/icp-orion-daemon"),
        ] {
            if bin.is_file() {
                let _ = Command::new(&bin)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
                for _ in 0..12 {
                    if connect_socket(Duration::from_secs(2)).is_ok() {
                        return Ok(());
                    }
                    std::thread::sleep(Duration::from_millis(150));
                }
            }
        }
    }

    Err("Could not connect to the iCloud Keychain daemon. Make sure icp-orion-daemon.service is installed.".into())
}

fn rpc(payload: Value, timeout: Duration) -> Result<Value, String> {
    let mut stream = connect_socket(timeout)?;
    let mut raw = serde_json::to_vec(&payload).map_err(|e| format!("encode error: {e}"))?;
    raw.push(b'\n');
    stream
        .write_all(&raw)
        .map_err(|e| format!("socket write failed: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("socket flush failed: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("socket read failed: {e}"))?;
    if n == 0 {
        return Err("daemon closed connection".into());
    }
    serde_json::from_str(&line).map_err(|e| format!("invalid daemon JSON: {e}"))
}

pub fn get_status() -> Result<DaemonStatus, String> {
    let val = rpc(json!({ "op": "status" }), Duration::from_secs(5))?;
    serde_json::from_value(val).map_err(|e| format!("status decode error: {e}"))
}

#[derive(Deserialize)]
struct ListVaultResponse {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    auth_required: bool,
    #[serde(default)]
    error: String,
    #[serde(default)]
    credentials: Vec<CredentialItem>,
    #[serde(default)]
    wifi: Vec<WifiItem>,
    #[serde(default)]
    passkeys: Vec<PasskeyItem>,
}

pub fn load_vault() -> Result<VaultData, VaultLoadError> {
    let val = rpc(json!({ "op": "list_vault" }), Duration::from_secs(15))
        .map_err(VaultLoadError::DaemonUnavailable)?;

    // Backwards compatibility if an older daemon without `list_vault` is running.
    if val.get("ok").and_then(Value::as_bool) == Some(false)
        && val
            .get("error")
            .and_then(Value::as_str)
            .is_some_and(|e| e.contains("unknown op"))
    {
        let legacy = rpc(json!({ "op": "list_all" }), Duration::from_secs(15))
            .map_err(VaultLoadError::DaemonUnavailable)?;
        let parsed: ListVaultResponse = serde_json::from_value(legacy)
            .map_err(|e| VaultLoadError::Other(format!("decode error: {e}")))?;
        if !parsed.ok {
            if parsed.auth_required {
                return Err(VaultLoadError::AuthRequired(parsed.error));
            }
            return Err(VaultLoadError::Other(parsed.error));
        }
        return Ok(VaultData {
            credentials: parsed.credentials,
            wifi: Vec::new(),
            passkeys: Vec::new(),
        });
    }

    let parsed: ListVaultResponse = serde_json::from_value(val)
        .map_err(|e| VaultLoadError::Other(format!("vault decode error: {e}")))?;
    if !parsed.ok {
        if parsed.auth_required {
            return Err(VaultLoadError::AuthRequired(parsed.error));
        }
        return Err(VaultLoadError::Other(if parsed.error.is_empty() {
            "failed to load vault".into()
        } else {
            parsed.error
        }));
    }
    Ok(VaultData {
        credentials: parsed.credentials,
        wifi: parsed.wifi,
        passkeys: parsed.passkeys,
    })
}

#[derive(Deserialize)]
struct TotpCodesResponse {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    codes: Vec<TotpCodeUpdate>,
}

pub fn refresh_totp_codes() -> Result<Vec<TotpCodeUpdate>, String> {
    let val = rpc(json!({ "op": "totp_codes" }), Duration::from_secs(8))?;
    let parsed: TotpCodesResponse =
        serde_json::from_value(val).map_err(|e| format!("totp decode error: {e}"))?;
    if !parsed.ok {
        return Err("failed to refresh verification codes".into());
    }
    Ok(parsed.codes)
}

#[derive(Clone, Debug)]
pub struct AuthSuccessInfo {
    pub method_used: String,
    pub key_label: Option<String>,
}

#[derive(Clone, Debug)]
pub struct AuthErrorInfo {
    pub message: String,
    pub pin_required: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ConfigPatch {
    pub require_auth: Option<bool>,
    pub auto_sync_minutes: Option<u32>,
    pub idle_lock_minutes: Option<u32>,
    pub touch_id_enabled: Option<bool>,
    pub security_key_enabled: Option<bool>,
    pub allow_password_fallback: Option<bool>,
}

pub fn auth_check(
    reason: &str,
    method: Option<&str>,
    pin: Option<&str>,
) -> Result<AuthSuccessInfo, AuthErrorInfo> {
    let mut payload = serde_json::Map::new();
    payload.insert("op".into(), Value::String("auth_check".into()));
    payload.insert("reason".into(), Value::String(reason.to_owned()));
    if let Some(m) = method.filter(|s| !s.is_empty()) {
        payload.insert("method".into(), Value::String(m.to_owned()));
    }
    if let Some(p) = pin.filter(|s| !s.is_empty()) {
        payload.insert("pin".into(), Value::String(p.to_owned()));
    }
    let val = rpc(Value::Object(payload), Duration::from_secs(65)).map_err(|e| AuthErrorInfo {
        message: e,
        pin_required: false,
    })?;
    if val.get("ok").and_then(Value::as_bool) == Some(true)
        && val.get("authenticated").and_then(Value::as_bool) == Some(true)
    {
        return Ok(AuthSuccessInfo {
            method_used: val
                .get("method_used")
                .and_then(Value::as_str)
                .unwrap_or("password")
                .to_owned(),
            key_label: val
                .get("key_label")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        });
    }
    let err = val
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("Authentication cancelled");
    let pin_required = val
        .get("pin_required")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Err(AuthErrorInfo {
        message: err.to_owned(),
        pin_required,
    })
}

pub fn fido2_enroll(
    label: Option<&str>,
    pin: Option<&str>,
    require_uv: bool,
) -> Result<DaemonStatus, AuthErrorInfo> {
    let mut payload = serde_json::Map::new();
    payload.insert("op".into(), Value::String("fido2_enroll".into()));
    if let Some(l) = label.map(str::trim).filter(|s| !s.is_empty()) {
        payload.insert("label".into(), Value::String(l.to_owned()));
    }
    if let Some(p) = pin.filter(|s| !s.is_empty()) {
        payload.insert("pin".into(), Value::String(p.to_owned()));
    }
    payload.insert("require_uv".into(), Value::Bool(require_uv));

    let val = rpc(Value::Object(payload), Duration::from_secs(50)).map_err(|e| AuthErrorInfo {
        message: e,
        pin_required: false,
    })?;
    if val.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(AuthErrorInfo {
            message: val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Failed to enroll Security Key")
                .to_owned(),
            pin_required: val
                .get("pin_required")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        });
    }
    serde_json::from_value(val).map_err(|e| AuthErrorInfo {
        message: format!("enroll decode error: {e}"),
        pin_required: false,
    })
}

pub fn fido2_remove(id: &str) -> Result<DaemonStatus, String> {
    let val = rpc(
        json!({ "op": "fido2_remove", "id": id }),
        Duration::from_secs(10),
    )?;
    if val.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(val
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("Failed to remove Security Key")
            .to_owned());
    }
    serde_json::from_value(val).map_err(|e| format!("remove decode error: {e}"))
}

pub fn sync_now() -> Result<DaemonStatus, String> {
    let val = rpc(
        json!({ "op": "sync_now", "async": false }),
        Duration::from_secs(90),
    )?;
    let status: DaemonStatus =
        serde_json::from_value(val).map_err(|e| format!("sync decode error: {e}"))?;
    if !status.ok {
        return Err(status
            .error
            .or_else(|| (!status.last_error.is_empty()).then_some(status.last_error.clone()))
            .unwrap_or_else(|| "iCloud sync failed".into()));
    }
    Ok(status)
}

pub fn lock_now() -> Result<DaemonStatus, String> {
    let val = rpc(json!({ "op": "lock_now" }), Duration::from_secs(5))?;
    serde_json::from_value(val).map_err(|e| format!("lock decode error: {e}"))
}

pub fn set_config(patch: ConfigPatch) -> Result<DaemonStatus, String> {
    let mut obj = serde_json::Map::new();
    obj.insert("op".into(), Value::String("set_config".into()));
    if let Some(v) = patch.require_auth {
        obj.insert("require_auth".into(), Value::Bool(v));
    }
    if let Some(v) = patch.auto_sync_minutes {
        obj.insert("auto_sync_minutes".into(), Value::from(v));
    }
    if let Some(v) = patch.idle_lock_minutes {
        obj.insert("idle_lock_minutes".into(), Value::from(v));
    }
    if let Some(v) = patch.touch_id_enabled {
        obj.insert("touch_id_enabled".into(), Value::Bool(v));
    }
    if let Some(v) = patch.security_key_enabled {
        obj.insert("security_key_enabled".into(), Value::Bool(v));
    }
    if let Some(v) = patch.allow_password_fallback {
        obj.insert("allow_password_fallback".into(), Value::Bool(v));
    }
    let val = rpc(Value::Object(obj), Duration::from_secs(5))?;
    serde_json::from_value(val).map_err(|e| format!("config decode error: {e}"))
}

pub fn login_start(apple_id: &str, password: &str) -> LoginOutcome {
    let resp = rpc(
        json!({
            "op": "login_start",
            "apple_id": apple_id,
            "password": password,
        }),
        Duration::from_secs(45),
    );
    parse_login_outcome(resp)
}

pub fn login_2fa(code: &str) -> LoginOutcome {
    let resp = rpc(
        json!({
            "op": "login_2fa",
            "code": code,
        }),
        Duration::from_secs(60),
    );
    parse_login_outcome(resp)
}

pub fn login_passcode(passcode: &str, bottle_index: usize) -> LoginOutcome {
    let resp = rpc(
        json!({
            "op": "login_passcode",
            "passcode": passcode,
            "bottle_index": bottle_index,
            "confirm_irreversible": true,
        }),
        Duration::from_secs(90),
    );
    parse_login_outcome(resp)
}

pub fn login_cancel() {
    let _ = rpc(json!({ "op": "login_cancel" }), Duration::from_secs(5));
}

pub fn logout() -> Result<DaemonStatus, String> {
    let val = rpc(json!({ "op": "logout" }), Duration::from_secs(10))?;
    serde_json::from_value(val).map_err(|e| format!("logout decode error: {e}"))
}

#[derive(Deserialize)]
struct PasswordWriteResponse {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    error: String,
    #[serde(default)]
    credential: Option<CredentialItem>,
}

pub fn create_password(
    domain: &str,
    username: &str,
    password: &str,
    title: &str,
) -> Result<CredentialItem, String> {
    let mut payload = serde_json::Map::new();
    payload.insert("op".into(), Value::String("create_password".into()));
    payload.insert("domain".into(), Value::String(domain.to_owned()));
    payload.insert("username".into(), Value::String(username.to_owned()));
    payload.insert("password".into(), Value::String(password.to_owned()));
    if !title.trim().is_empty() {
        payload.insert("title".into(), Value::String(title.trim().to_owned()));
    }
    let val = rpc(Value::Object(payload), Duration::from_secs(60))?;
    let parsed: PasswordWriteResponse =
        serde_json::from_value(val).map_err(|e| format!("create_password decode error: {e}"))?;
    if !parsed.ok {
        return Err(if parsed.error.is_empty() {
            "Failed to save password to iCloud Keychain".into()
        } else {
            parsed.error
        });
    }
    parsed
        .credential
        .ok_or_else(|| "Daemon did not return created credential".into())
}

pub fn update_password(
    uuid: &str,
    expected_etag: &str,
    domain: &str,
    username: &str,
    password: &str,
    title: &str,
) -> Result<CredentialItem, String> {
    let mut payload = serde_json::Map::new();
    payload.insert("op".into(), Value::String("update_password".into()));
    payload.insert("uuid".into(), Value::String(uuid.to_owned()));
    payload.insert(
        "expected_etag".into(),
        Value::String(expected_etag.to_owned()),
    );
    payload.insert("domain".into(), Value::String(domain.to_owned()));
    payload.insert("username".into(), Value::String(username.to_owned()));
    payload.insert("password".into(), Value::String(password.to_owned()));
    if !title.trim().is_empty() {
        payload.insert("title".into(), Value::String(title.trim().to_owned()));
    }
    let val = rpc(Value::Object(payload), Duration::from_secs(60))?;
    let parsed: PasswordWriteResponse =
        serde_json::from_value(val).map_err(|e| format!("update_password decode error: {e}"))?;
    if !parsed.ok {
        return Err(if parsed.error.is_empty() {
            "Failed to update password in iCloud Keychain".into()
        } else {
            parsed.error
        });
    }
    parsed
        .credential
        .ok_or_else(|| "Daemon did not return updated credential".into())
}

pub fn delete_password(uuid: &str, expected_domain: &str) -> Result<String, String> {
    let val = rpc(
        json!({
            "op": "delete_password",
            "uuid": uuid,
            "expected_domain": expected_domain,
        }),
        Duration::from_secs(60),
    )?;
    if val.get("ok").and_then(Value::as_bool) != Some(true) {
        let err = val
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("Failed to delete password from iCloud Keychain");
        return Err(err.to_owned());
    }
    Ok(uuid.to_owned())
}

pub fn delete_passkey(uuid: &str, expected_rp_id: &str) -> Result<String, String> {
    let val = rpc(
        json!({
            "op": "delete_passkey",
            "uuid": uuid,
            "expected_rp_id": expected_rp_id,
        }),
        Duration::from_secs(60),
    )?;
    if val.get("ok").and_then(Value::as_bool) != Some(true) {
        let err = val
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("Failed to delete passkey from iCloud Keychain");
        return Err(err.to_owned());
    }
    Ok(uuid.to_owned())
}

fn parse_login_outcome(resp: Result<Value, String>) -> LoginOutcome {
    let val = match resp {
        Ok(v) => v,
        Err(e) => {
            return LoginOutcome::Error {
                state: "error".into(),
                error: e,
            };
        }
    };
    let ok = val.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let state = val
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("error")
        .to_owned();
    if !ok {
        return LoginOutcome::Error {
            state,
            error: val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Sign-in failed")
                .to_owned(),
        };
    }
    match state.as_str() {
        "needs_2fa" => LoginOutcome::Needs2fa {
            factor: val
                .get("factor")
                .and_then(Value::as_str)
                .unwrap_or("trusted")
                .to_owned(),
            message: val
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Enter the 6-digit verification code sent to your Apple devices.")
                .to_owned(),
        },
        "needs_passcode" => {
            let bottles = val
                .get("bottles")
                .and_then(|b| serde_json::from_value::<Vec<EscrowBottle>>(b.clone()).ok())
                .unwrap_or_default();
            LoginOutcome::NeedsPasscode {
                bottles,
                message: val
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("Enter the device passcode for a trusted Apple device.")
                    .to_owned(),
            }
        }
        "done" => LoginOutcome::Done {
            password_count: val
                .get("password_count")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize,
            message: val
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Signed in to iCloud Keychain.")
                .to_owned(),
        },
        _ => LoginOutcome::Error {
            state,
            error: val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Unexpected sign-in state")
                .to_owned(),
        },
    }
}

/// Checks if Cirrus browser is installed locally.
pub fn cirrus_binary() -> Option<PathBuf> {
    if let Some(home) = dirs::home_dir() {
        let local = home.join(".local/bin/cirrus");
        if local.is_file() {
            return Some(local);
        }
    }
    for dir in env::var("PATH").unwrap_or_default().split(':') {
        let p = Path::new(dir).join("cirrus");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Checks if Chrome & Firefox Native Messaging Host manifests are installed.
pub fn browser_hosts_installed() -> bool {
    let Some(home) = dirs::home_dir() else {
        return false;
    };
    let host_file = "org.aurorasilicon.passwords.json";
    let chrome_ok = [
        ".config/google-chrome/NativeMessagingHosts",
        ".config/chromium/NativeMessagingHosts",
        ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
        ".config/vivaldi/NativeMessagingHosts",
        ".config/microsoft-edge/NativeMessagingHosts",
    ]
    .iter()
    .any(|rel| home.join(rel).join(host_file).is_file());
    let firefox_ok = [
        ".mozilla/native-messaging-hosts",
        ".librewolf/native-messaging-hosts",
        ".zen/native-messaging-hosts",
    ]
    .iter()
    .any(|rel| home.join(rel).join(host_file).is_file());
    chrome_ok && firefox_ok
}

/// Installs/refreshes Chrome & Firefox Native Messaging Host manifests via `icp-keychaind`.
pub fn install_browser_hosts() -> Result<(), String> {
    let mut candidates = Vec::new();
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("icp-keychaind"));
    }
    if let Some(home) = dirs::home_dir() {
        candidates.push(home.join(".local/bin/icp-keychaind"));
    }
    for dir in env::var("PATH").unwrap_or_default().split(':') {
        candidates.push(Path::new(dir).join("icp-keychaind"));
    }

    let bin = candidates
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| "icp-keychaind binary not found".to_string())?;

    let out = Command::new(bin)
        .arg("install-browser-hosts")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("failed to run icp-keychaind: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if err.is_empty() {
            "install-browser-hosts failed".into()
        } else {
            err
        })
    }
}

/// Opens a website URL in Cirrus (preferred) or falls back to `xdg-open`.
pub fn open_url(url: &str) {
    let target = if url.contains("://") {
        url.to_owned()
    } else {
        format!("https://{url}")
    };
    if let Some(cirrus) = cirrus_binary() {
        let _ = Command::new(cirrus)
            .arg(&target)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        return;
    }
    let _ = Command::new("xdg-open")
        .arg(&target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}
