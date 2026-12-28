//! OS user authentication helper for vault reveal/unlock (`ICP_AUTH_HELPER`
//! or `pkexec` polkit prompt), with configurable bypass when `require_auth` is disabled.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const AUTH_TIMEOUT: Duration = Duration::from_secs(60);

/// Run an interactive OS authentication check (polkit/PAM) for the current user.
/// Returns `Ok(())` on success or `Err(reason)` if denied/cancelled.
pub fn authenticate_user(reason: &str) -> Result<(), String> {
    if let Ok(helper) = std::env::var("ICP_AUTH_HELPER") {
        let trimmed = helper.trim();
        if !trimmed.is_empty() {
            return run_with_timeout(trimmed, &[reason]);
        }
    }

    // Prefer polkit (`pkexec`) for native desktop auth prompt (TouchID/fingerprint/PAM).
    if command_exists("pkexec") {
        let user = current_username();
        let mut args = vec!["--disable-internal-agent"];
        // Only disable internal agent if a graphical polkit agent is likely running;
        // actually letting pkexec use the desktop agent (default) gives the cleanest native prompt.
        args.clear();
        if !user.is_empty() {
            args.push("--user");
            args.push(&user);
        }
        args.push("/usr/bin/true");
        if run_with_timeout("pkexec", &args).is_ok() {
            return Ok(());
        }
        return Err("Authentication cancelled or denied".into());
    }

    Err("No OS authentication helper available (set ICP_AUTH_HELPER or install polkit)".into())
}

fn current_username() -> String {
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

fn run_with_timeout(program: &str, args: &[&str]) -> Result<(), String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to launch {program}: {e}"))?;

    let deadline = Instant::now() + AUTH_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    Ok(())
                } else {
                    Err("Authentication cancelled or denied".into())
                };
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
