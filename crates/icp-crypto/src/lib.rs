//! Pure-Rust cryptographic primitives for Apple iCloud Keychain.
//!
//! Includes GSA SRP-6a, Escrow SRP-6a & Bottle recovery, Octagon P-384 peer keys,
//! CKKS SF-ECIES / AES-256-SIV item encryption, PCS shared-group decryption,
//! WebAuthn P-256 passkey attestation & assertions, RFC 6238 TOTP, and
//! PyNaCl-compatible XSalsa20-Poly1305 `SecretBox`.
//!
//! Original protocol research & Python reference:
//! <https://github.com/Sank6/iCloud-Keychain-for-Linux>

pub mod ckks;
pub mod escrow;
pub mod gsa;
pub mod octagon;
pub mod passkey;
pub mod pcs;
pub mod secretbox;
pub mod totp;

use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("invalid key length: expected {expected}, got {got}")]
    InvalidKeyLength { expected: usize, got: usize },
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("authentication / AEAD decryption failed: {0}")]
    DecryptionFailed(String),
    #[error("signature verification failed")]
    VerificationFailed,
    #[error("SRP protocol error: {0}")]
    Srp(String),
    #[error("elliptic curve error: {0}")]
    Ec(String),
    #[error("DER/ASN.1 parse error: {0}")]
    Der(String),
    #[error("CBOR error: {0}")]
    Cbor(String),
    #[error("protocol codec error: {0}")]
    Proto(#[from] icp_proto::ProtoError),
}

pub type Result<T> = std::result::Result<T, CryptoError>;

/// 32-byte secret key automatically zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey32(pub [u8; 32]);

impl SecretKey32 {
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; 32] = bytes.try_into().map_err(|_| CryptoError::InvalidKeyLength {
            expected: 32,
            got: bytes.len(),
        })?;
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for SecretKey32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey32([REDACTED])")
    }
}

/// Variable-length secret buffer automatically zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(pub Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretBytes([REDACTED; {} bytes])", self.0.len())
    }
}

/// RFC 5054 2048-bit SRP prime modulus N (shared by GSA and Escrow SRP-6a).
pub(crate) const SRP_N_2048_HEX: &str = "\
AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050\
A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50\
E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8\
55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B\
CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748\
544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6\
AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6\
94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73";
