//! Hardware-backed encrypted vault, session, passkey, and device store for
//! iCloud Keychain on Linux.
//!
//! Binary-compatible with Sank6's `iCloud-Keychain-for-Linux` (`~/.config/icp/`),
//! with native TPM 2.0 (`/dev/tpmrm0`) and Apple SEP hardware sealing,
//! `mlock`-pinned key material, `zeroize`-on-drop buffers, and a zero-orphan
//! guarantee across all key backends.

pub mod hardening;
pub mod hw_security;
pub mod paths;
pub mod store;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("crypto error: {0}")]
    Crypto(#[from] icp_crypto::CryptoError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("plist error: {0}")]
    Plist(#[from] plist::Error),
    #[error("master key unavailable: {0}")]
    KeyUnavailable(String),
    #[error("refusing to generate a new master key while encrypted files exist ({0})")]
    OrphanedEncryptedData(String),
    #[error("hardware security error ({backend}): {message}")]
    Hardware { backend: &'static str, message: String },
    #[error("invalid data: {0}")]
    InvalidData(String),
}

pub type Result<T> = std::result::Result<T, VaultError>;
