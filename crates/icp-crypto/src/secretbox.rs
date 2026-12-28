//! PyNaCl (`nacl.secret.SecretBox`) compatible XSalsa20-Poly1305 authenticated encryption.
//!
//! Wire format: `nonce(24 bytes) || poly1305_mac(16 bytes) || ciphertext`.
//! 100% binary-compatible with existing `~/.config/icp/{session,vault,passkeys,aliases}.enc`.

use crypto_secretbox::{
    KeyInit, Nonce, XSalsa20Poly1305,
    aead::{Aead, OsRng, rand_core::RngCore},
};

use crate::{CryptoError, Result};

pub const SECRETBOX_KEY_SIZE: usize = 32;
pub const SECRETBOX_NONCE_SIZE: usize = 24;

/// Encrypt `plaintext` with a random 24-byte nonce -> `nonce(24) || mac(16) || ciphertext`.
pub fn seal(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; SECRETBOX_NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce);
    seal_with_nonce(key, &nonce, plaintext)
}

/// Deterministic encryption with an explicit 24-byte nonce (for tests / golden vectors).
pub fn seal_with_nonce(
    key: &[u8; 32],
    nonce_bytes: &[u8; SECRETBOX_NONCE_SIZE],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XSalsa20Poly1305::new(key.into());
    let nonce = Nonce::from_slice(nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| CryptoError::DecryptionFailed("SecretBox encrypt failed".into()))?;
    let mut out = Vec::with_capacity(SECRETBOX_NONCE_SIZE + ct.len());
    out.extend_from_slice(nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt `nonce(24) || mac(16) || ciphertext`.
pub fn open(key: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < SECRETBOX_NONCE_SIZE + 16 {
        return Err(CryptoError::DecryptionFailed(
            "SecretBox payload too short".into(),
        ));
    }
    let cipher = XSalsa20Poly1305::new(key.into());
    let nonce = Nonce::from_slice(&sealed[..SECRETBOX_NONCE_SIZE]);
    cipher
        .decrypt(nonce, &sealed[SECRETBOX_NONCE_SIZE..])
        .map_err(|_| CryptoError::DecryptionFailed("SecretBox authentication failed".into()))
}
