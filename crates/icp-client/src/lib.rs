//! Pure-Rust Apple iCloud Keychain protocol client (GSA SRP-6a + 2FA,
//! iCloud `loginDelegates`/`get_account_settings`, Escrow SRP recovery,
//! CloudKit CKCode/CKKS transport, Octagon peer join, PCS shared groups,
//! and guarded CKKS read/write for passwords and passkeys).

pub mod anisette;
pub mod apple_tls;
pub mod cloudkit;
pub mod escrow;
pub mod gsa;
pub mod icloud;
pub mod octagon;
pub mod pipeline;
pub mod sharing;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("anisette error: {0}")]
    Anisette(String),
    #[error("GSA error: {0}")]
    Gsa(String),
    #[error("GSA service error: {0}")]
    GsaService(String),
    #[error("2FA required ({factor})")]
    TwoFactorRequired {
        factor: String,
        dsid: String,
        idms_token: String,
        code_already_sent: bool,
    },
    #[error("iCloud error: {message}")]
    ICloud {
        message: String,
        http_status: Option<u16>,
        retry_after: Option<f64>,
    },
    #[error("iCloud auth expired (HTTP 401): {0}")]
    AuthExpired(String),
    #[error("CloudKit error: {message}")]
    CloudKit {
        message: String,
        code: Option<u64>,
        http_status: Option<u16>,
        retry_after: Option<f64>,
    },
    #[error("escrow gate error: {0}")]
    Escrow(String),
    #[error("Octagon error: {0}")]
    Octagon(String),
    #[error("crypto error: {0}")]
    Crypto(#[from] icp_crypto::CryptoError),
    #[error("proto error: {0}")]
    Proto(#[from] icp_proto::ProtoError),
    #[error("vault error: {0}")]
    Vault(#[from] icp_vault::VaultError),
    #[error("plist error: {0}")]
    Plist(#[from] plist::Error),
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

impl ClientError {
    pub fn retry_after(&self) -> Option<f64> {
        match self {
            Self::ICloud { retry_after, .. } | Self::CloudKit { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    pub fn is_auth_error(&self) -> bool {
        match self {
            Self::AuthExpired(_) => true,
            Self::ICloud {
                http_status: Some(401),
                ..
            }
            | Self::CloudKit {
                http_status: Some(401),
                ..
            } => true,
            _ => false,
        }
    }
}

pub type Result<T> = std::result::Result<T, ClientError>;
