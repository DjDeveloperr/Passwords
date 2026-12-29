//! Multi-factor OS & hardware authentication for Passwords vault unlock:
//! 1. Touch ID / biometric fingerprint (`fprintd-verify`, Aurora Silicon SEP Touch ID)
//! 2. Hardware Security Key (YubiKey / FIDO2 CTAP2 over `/dev/hidraw*`)
//! 3. System Password fallback (`ICP_AUTH_HELPER` or `pkexec` Polkit prompt)

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use icp_vault::store::{DaemonConfig, EnrolledSecurityKey};
use serde::{Deserialize, Serialize};

use crate::fido2::{self, Fido2DeviceInfo};

const AUTH_TIMEOUT: Duration = Duration::from_secs(60);
const TOUCH_ID_TIMEOUT: Duration = Duration::from_secs(45);
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const TOUCH_ID_CACHE_TTL: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    Auto,
    TouchId,
    SecurityKey,
    Password,
}

impl AuthMethod {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw
            .map(str::trim)
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "touch_id" | "touchid" | "fingerprint" | "biometric" => Self::TouchId,
            "security_key" | "yubikey" | "fido2" | "hardware_key" => Self::SecurityKey,
            "password" | "polkit" | "system" => Self::Password,
            _ => Self::Auto,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TouchIdStatus {
    pub available: bool,
    pub enrolled: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct AuthSuccess {
    pub method_used: &'static str,
    pub key_id: Option<String>,
    pub key_label: Option<String>,
    pub new_sign_count: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct AuthFailure {
    pub message: String,
    pub pin_required: bool,
}

impl AuthFailure {
    fn msg(s: impl Into<String>) -> Self {
        Self {
            message: s.into(),
            pin_required: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthCapabilities {
    pub touch_id: TouchIdStatus,
    pub fido2_devices: Vec<Fido2DeviceInfo>,
}

/// Fast capability probe for `status` RPC (caches Touch ID probe for 15s; FIDO2 sysfs scan is <1ms).
pub fn probe_capabilities() -> AuthCapabilities {
    AuthCapabilities {
        touch_id: probe_touch_id_cached(),
        fido2_devices: fido2::discover_fido2_devices(),
    }
}

fn probe_touch_id_cached() -> TouchIdStatus {
    static CACHE: OnceLock<Mutex<Option<(Instant, TouchIdStatus)>>> = OnceLock::new();
    let lock = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = lock.lock() {
        if let Some((at, status)) = guard.as_ref() {
            if at.elapsed() < TOUCH_ID_CACHE_TTL {
                return status.clone();
            }
        }
    }
    let fresh = probe_touch_id_live();
    if let Ok(mut guard) = lock.lock() {
        *guard = Some((Instant::now(), fresh.clone()));
    }
    fresh
}

pub fn probe_touch_id_live() -> TouchIdStatus {
    let is_apple_sep = Path::new("/usr/libexec/aurora-sep-sensor-present").is_file()
        || Path::new("/dev/sep-bio").exists();

    // Fast hardware presence check on Aurora Silicon so machines without Touch ID
    // (such as MacBook Neo) return immediately without activating fprintd over D-Bus.
    let sensor_helper = Path::new("/usr/libexec/aurora-sep-sensor-present");
    if sensor_helper.is_file() {
        let present = run_capture_with_timeout(
            "/usr/libexec/aurora-sep-sensor-present",
            &[],
            PROBE_TIMEOUT,
        )
        .map(|(ok, _, _)| ok)
        .unwrap_or(false);
        if !present {
            return TouchIdStatus {
                available: false,
                enrolled: false,
                detail: "Not available on this Mac".into(),
            };
        }
    }

    if !command_exists("fprintd-list") || !command_exists("fprintd-verify") {
        return TouchIdStatus {
            available: false,
            enrolled: false,
            detail: if is_apple_sep {
                "Touch ID daemon not installed".into()
            } else {
                "Not available on this device".into()
            },
        };
    }

    let user = current_username();
    if user.is_empty() {
        return TouchIdStatus {
            available: false,
            enrolled: false,
            detail: "Unable to determine local user".into(),
        };
    }

    match run_capture_with_timeout("fprintd-list", &[&user], PROBE_TIMEOUT) {
        Ok((true, stdout, _stderr)) => {
            let has_finger = stdout.lines().any(|line| {
                let t = line.trim_start();
                t.starts_with("- ") && !t.contains("no fingers")
            });
            if has_finger {
                TouchIdStatus {
                    available: true,
                    enrolled: true,
                    detail: if is_apple_sep {
                        "Touch ID ready".into()
                    } else {
                        "Fingerprint sensor ready".into()
                    },
                }
            } else {
                TouchIdStatus {
                    available: true,
                    enrolled: false,
                    detail: if is_apple_sep {
                        "No Touch ID fingerprints enrolled".into()
                    } else {
                        "No fingerprints enrolled".into()
                    },
                }
            }
        }
        Ok((false, _stdout, stderr)) => {
            let lower = stderr.to_ascii_lowercase();
            if lower.contains("no devices")
                || lower.contains("exec-condition")
                || lower.contains("unit failed")
                || lower.contains("not activate")
            {
                TouchIdStatus {
                    available: false,
                    enrolled: false,
                    detail: if is_apple_sep {
                        "Not available on this Mac".into()
                    } else {
                        "Not available on this device".into()
                    },
                }
            } else {
                TouchIdStatus {
                    available: false,
                    enrolled: false,
                    detail: "Fingerprint service unavailable".into(),
                }
            }
        }
        Err(_) => TouchIdStatus {
            available: false,
            enrolled: false,
            detail: "Fingerprint probe timed out".into(),
        },
    }
}

/// Authenticate user for vault unlock using the requested or best available method.
pub fn authenticate(
    method: AuthMethod,
    reason: &str,
    config: &DaemonConfig,
    pin: Option<&str>,
) -> Result<AuthSuccess, AuthFailure> {
    match method {
        AuthMethod::TouchId => authenticate_touch_id(),
        AuthMethod::SecurityKey => authenticate_security_key(&config.security_keys, pin),
        AuthMethod::Password => {
            let touch_ready = config.touch_id_enabled && probe_touch_id_cached().enrolled;
            let has_alt = touch_ready
                || (config.security_key_enabled && !config.security_keys.is_empty());
            if !config.allow_password_fallback && has_alt {
                return Err(AuthFailure::msg(
                    "System password unlock is disabled in Settings. Use Touch ID or your Security Key.",
                ));
            }
            authenticate_system_password(reason)
        }
        AuthMethod::Auto => {
            // 1. Touch ID if enabled and enrolled on this machine
            if config.touch_id_enabled {
                let tid = probe_touch_id_cached();
                if tid.available && tid.enrolled {
                    return authenticate_touch_id();
                }
            }
            // 2. Enrolled hardware Security Key (YubiKey / FIDO2) if enabled and plugged in
            if config.security_key_enabled && !config.security_keys.is_empty() {
                let devs = fido2::discover_fido2_devices();
                if devs.iter().any(|d| d.accessible) {
                    return authenticate_security_key(&config.security_keys, pin);
                }
                if !config.allow_password_fallback {
                    return Err(AuthFailure::msg(
                        "Insert your enrolled YubiKey or FIDO2 Security Key to unlock.",
                    ));
                }
            }
            // 3. System password via Polkit / ICP_AUTH_HELPER
            authenticate_system_password(reason)
        }
    }
}

pub fn authenticate_touch_id() -> Result<AuthSuccess, AuthFailure> {
    let status = probe_touch_id_live();
    if !status.available {
        return Err(AuthFailure::msg(format!(
            "Touch ID is not available ({}).",
            status.detail
        )));
    }
    if !status.enrolled {
        return Err(AuthFailure::msg(
            "No fingerprints are enrolled. Enroll a finger with `fprintd-enroll` first.",
        ));
    }
    let user = current_username();
    let (ok, stdout, stderr) = run_capture_with_timeout("fprintd-verify", &[&user], TOUCH_ID_TIMEOUT)
        .map_err(AuthFailure::msg)?;
    if ok && stdout.contains("verify-match") {
        return Ok(AuthSuccess {
            method_used: "touch_id",
            key_id: None,
            key_label: None,
            new_sign_count: None,
        });
    }
    if stdout.contains("verify-no-match") {
        return Err(AuthFailure::msg("Touch ID did not match. Try again."));
    }
    let detail = stderr.trim();
    if !detail.is_empty() {
        return Err(AuthFailure::msg(format!("Touch ID failed: {detail}")));
    }
    Err(AuthFailure::msg("Touch ID verification was cancelled."))
}

pub fn authenticate_security_key(
    keys: &[EnrolledSecurityKey],
    pin: Option<&str>,
) -> Result<AuthSuccess, AuthFailure> {
    match fido2::authenticate_with_security_keys(keys, pin) {
        Ok(res) => Ok(AuthSuccess {
            method_used: "security_key",
            key_id: Some(res.key_id),
            key_label: Some(res.key_label),
            new_sign_count: Some(res.new_sign_count),
        }),
        Err(e) => Err(AuthFailure {
            message: e.message,
            pin_required: e.pin_required,
        }),
    }
}

pub fn authenticate_system_password(reason: &str) -> Result<AuthSuccess, AuthFailure> {
    if let Ok(helper) = std::env::var("ICP_AUTH_HELPER") {
        let trimmed = helper.trim();
        if !trimmed.is_empty() {
            run_with_timeout(trimmed, &[reason]).map_err(AuthFailure::msg)?;
            return Ok(AuthSuccess {
                method_used: "password",
                key_id: None,
                key_label: None,
                new_sign_count: None,
            });
        }
    }

    if command_exists("pkexec") {
        let user = current_username();
        let mut args = Vec::new();
        if !user.is_empty() {
            args.push("--user");
            args.push(&user);
        }
        args.push("/usr/bin/true");
        run_with_timeout("pkexec", &args).map_err(AuthFailure::msg)?;
        return Ok(AuthSuccess {
            method_used: "password",
            key_id: None,
            key_label: None,
            new_sign_count: None,
        });
    }

    Err(AuthFailure::msg(
        "No OS authentication helper available (set ICP_AUTH_HELPER or install polkit)",
    ))
}

pub fn current_username() -> String {
    if let Ok(u) = std::env::var("USER") {
        if !u.trim().is_empty() {
            return u;
        }
    }
    unsafe {
        let pw = libc::getpwuid(libc::geteuid());
        if !pw.is_null() && !(*pw).pw_name.is_null() {
            return std::ffi::CStr::from_ptr((*pw).pw_name)
                .to_string_lossy()
                .into_owned();
        }
    }
    String::new()
}

fn command_exists(name: &str) -> bool {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path_var) {
        if Path::new(&dir).join(name).is_file() {
            return true;
        }
    }
    false
}

fn run_capture_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<(bool, String, String), String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to launch {program}: {e}"))?;

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out = String::new();
                let mut err = String::new();
                if let Some(mut s) = child.stdout.take() {
                    let _ = s.read_to_string(&mut out);
                }
                if let Some(mut s) = child.stderr.take() {
                    let _ = s.read_to_string(&mut err);
                }
                return Ok((status.success(), out, err));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{program} timed out"));
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(e) => return Err(format!("{program} wait error: {e}")),
        }
    }
}

fn run_with_timeout(program: &str, args: &[&str]) -> Result<(), String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to launch {program}: {e}"))?;

    let deadline = Instant::now() + AUTH_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                let mut err_buf = String::new();
                if let Some(mut stderr) = child.stderr.take() {
                    let _ = stderr.read_to_string(&mut err_buf);
                }
                let detail = err_buf.trim();
                if !detail.is_empty() {
                    tracing::warn!(%program, ?status, stderr = %detail, "OS auth helper failed");
                    if detail.contains("setuid root")
                        || detail.contains("effective uid is not 0")
                        || detail.contains("No authentication agent")
                    {
                        return Err(format!("Authentication unavailable: {detail}"));
                    }
                }
                return Err("Authentication cancelled or denied".into());
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("Authentication timed out".into());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("auth wait error: {e}")),
        }
    }
}
