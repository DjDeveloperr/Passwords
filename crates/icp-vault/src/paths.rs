//! XDG-compliant paths for `~/.config/icp/` and `$XDG_RUNTIME_DIR/icp-orion.sock`.
//!
//! Exact compatibility with `iCloud-Keychain-for-Linux` (`ICP_CONFIG_DIR`,
//! `XDG_CONFIG_HOME`, `XDG_RUNTIME_DIR`).

use std::path::{Path, PathBuf};

use crate::hardening::ensure_private_dir;
use crate::Result;

#[derive(Debug, Clone)]
pub struct IcpPaths {
    config_dir: PathBuf,
    runtime_dir: PathBuf,
}

impl IcpPaths {
    /// Resolve paths from environment variables (`ICP_CONFIG_DIR`, `XDG_CONFIG_HOME`,
    /// `XDG_RUNTIME_DIR`), matching `iCloud-Keychain-for-Linux`.
    pub fn from_env() -> Self {
        let config_dir = if let Ok(custom) = std::env::var("ICP_CONFIG_DIR") {
            let trimmed = custom.trim();
            if !trimmed.is_empty() {
                PathBuf::from(trimmed)
            } else {
                default_config_dir()
            }
        } else {
            default_config_dir()
        };

        let runtime_dir = if let Ok(rt) = std::env::var("XDG_RUNTIME_DIR") {
            let trimmed = rt.trim();
            if !trimmed.is_empty() {
                PathBuf::from(trimmed)
            } else {
                default_runtime_dir()
            }
        } else {
            default_runtime_dir()
        };

        Self {
            config_dir,
            runtime_dir,
        }
    }

    /// Construct isolated paths rooted at `dir` (for tests or custom profiles).
    pub fn from_dir(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        Self {
            runtime_dir: dir.clone(),
            config_dir: dir,
        }
    }

    /// Construct with explicit config and runtime directories.
    pub fn new(config_dir: impl Into<PathBuf>, runtime_dir: impl Into<PathBuf>) -> Self {
        Self {
            config_dir: config_dir.into(),
            runtime_dir: runtime_dir.into(),
        }
    }

    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    /// Ensure the config directory exists with mode `0700`.
    pub fn ensure_config_dir(&self) -> Result<&Path> {
        ensure_private_dir(&self.config_dir)?;
        Ok(&self.config_dir)
    }

    pub fn session_file(&self) -> PathBuf {
        self.config_dir.join("session.enc")
    }

    pub fn vault_file(&self) -> PathBuf {
        self.config_dir.join("vault.enc")
    }

    pub fn passkeys_file(&self) -> PathBuf {
        self.config_dir.join("passkeys.enc")
    }

    pub fn hme_file(&self) -> PathBuf {
        self.config_dir.join("hme.enc")
    }

    pub fn device_file(&self) -> PathBuf {
        self.config_dir.join("device.json")
    }

    pub fn state_file(&self) -> PathBuf {
        self.config_dir.join("state.json")
    }

    pub fn daemon_config_file(&self) -> PathBuf {
        self.config_dir.join("daemon.json")
    }

    pub fn sync_lock_file(&self) -> PathBuf {
        self.config_dir.join("sync.lock")
    }

    pub fn sync_attempt_file(&self) -> PathBuf {
        self.config_dir.join(".sync_attempt")
    }

    pub fn key_file(&self) -> PathBuf {
        self.config_dir.join("master.key")
    }

    pub fn tpm_key_file(&self) -> PathBuf {
        self.config_dir.join("master.key.tpm2")
    }

    pub fn sep_key_file(&self) -> PathBuf {
        self.config_dir.join("master.key.sep")
    }

    /// Primary Unix socket path (Cirrus / Orion / Passwords drop-in path).
    pub fn socket_path(&self) -> PathBuf {
        self.runtime_dir.join("icp-orion.sock")
    }

    /// Secondary symlinked socket path for the native Rust daemon name.
    pub fn keychain_socket_path(&self) -> PathBuf {
        self.runtime_dir.join("icp-keychain.sock")
    }

    /// Exclusive flock file preventing duplicate daemon instances.
    pub fn daemon_lock_file(&self) -> PathBuf {
        self.runtime_dir.join("icp-keychaind.lock")
    }

    /// All encrypted store files whose existence triggers the zero-orphan guard.
    pub fn encrypted_store_files(&self) -> [PathBuf; 4] {
        [
            self.session_file(),
            self.vault_file(),
            self.passkeys_file(),
            self.hme_file(),
        ]
    }
}

fn default_config_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("icp");
        }
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join(".config")
        .join("icp")
}

fn default_runtime_dir() -> PathBuf {
    let uid = unsafe { libc::geteuid() };
    PathBuf::from(format!("/run/user/{uid}"))
}
