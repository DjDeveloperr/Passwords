//! Apple Grand Slam Authentication (GSA) SRP-6a + AES-256-CBC SPD decryption.
//!
//! Matches Apple's RFC 5054 2048-bit SHA-256 SRP variant with `no_username_in_x`
//! (`x = H(salt || H(":" || p))`), `s2k` / `s2k_fo` PBKDF2 password derivation,
//! and HMAC-SHA256 session-key expansion.

use aes::Aes256;
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use num_traits::{Num, Zero};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::{CryptoError, Result, SRP_N_2048_HEX, SecretBytes};

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

const N_BYTES: usize = 256;

/// Derive GSA SRP password bytes per Apple's `sp` parameter (`"s2k"` or `"s2k_fo"`).
pub fn derive_gsa_password(password: &str, salt: &[u8], iterations: u32, protocol: &str) -> Result<Vec<u8>> {
    let mut sha = Sha256::digest(password.as_bytes()).to_vec();
    let mut input = match protocol {
        "s2k" => sha.clone(),
        "s2k_fo" => hex::encode(&sha).into_bytes(),
        other => {
            sha.zeroize();
            return Err(CryptoError::Srp(format!("unsupported GSA protocol {other:?}")));
        }
    };
    sha.zeroize();

    let mut out = vec![0u8; 32];
    pbkdf2_hmac::<Sha256>(&input, salt, iterations, &mut out);
    input.zeroize();
    Ok(out)
}

fn pad_to_n(v: &BigUint) -> Vec<u8> {
    let raw = v.to_bytes_be();
    if raw.len() >= N_BYTES {
        raw[raw.len() - N_BYTES..].to_vec()
    } else {
        let mut out = vec![0u8; N_BYTES - raw.len()];
        out.extend_from_slice(&raw);
        out
    }
}

fn trim_be(v: &BigUint) -> Vec<u8> {
    v.to_bytes_be()
}

fn h256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for p in parts {
        hasher.update(p);
    }
    hasher.finalize().into()
}

/// Stateful GSA SRP-6a client (RFC 5054 2048-bit, SHA-256, `no_username_in_x`).
pub struct GsaSrpClient {
    n: BigUint,
    g: BigUint,
    k: BigUint,
    a: BigUint,
    a_pub: BigUint,
    session_key: Option<SecretBytes>,
    expected_m2: Option<[u8; 32]>,
}

impl GsaSrpClient {
    pub fn new() -> Self {
        let mut a_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut a_bytes);
        let client = Self::from_private_a(&a_bytes);
        a_bytes.zeroize();
        client
    }

    pub fn from_private_a(a_bytes: &[u8]) -> Self {
        let n = BigUint::from_str_radix(SRP_N_2048_HEX, 16).expect("valid RFC5054 N");
        let g = BigUint::from(2u32);
        let n_pad = pad_to_n(&n);
        let g_pad = pad_to_n(&g);
        let k = BigUint::from_bytes_be(&h256(&[&n_pad, &g_pad]));
        let a = BigUint::from_bytes_be(a_bytes);
        let a_pub = g.modpow(&a, &n);
        Self {
            n,
            g,
            k,
            a,
            a_pub,
            session_key: None,
            expected_m2: None,
        }
    }

    /// Public ephemeral `A` (trimmed big-endian bytes, matching `pysrp.long_to_bytes`).
    pub fn public_a(&self) -> Vec<u8> {
        trim_be(&self.a_pub)
    }

    /// Process server `(salt, B)` challenge and return client proof `M1` (32 bytes).
    /// Also prepares `K` and expected server proof `M2`.
    pub fn process_challenge(
        &mut self,
        username: &str,
        derived_password: &[u8],
        salt: &[u8],
        b_bytes: &[u8],
    ) -> Result<[u8; 32]> {
        let b = BigUint::from_bytes_be(b_bytes);
        if (&b % &self.n).is_zero() {
            return Err(CryptoError::Srp("server B is 0 mod N".into()));
        }

        // RFC 5054: u = H(PAD(A) | PAD(B))
        let a_pad = pad_to_n(&self.a_pub);
        let b_pad = pad_to_n(&b);
        let u = BigUint::from_bytes_be(&h256(&[&a_pad, &b_pad]));
        if u.is_zero() {
            return Err(CryptoError::Srp("SRP u is zero".into()));
        }

        // Apple GSA uses pysrp `no_username_in_x`: x = H(salt | H(":" | p))
        let inner = h256(&[b":", derived_password]);
        let x = BigUint::from_bytes_be(&h256(&[salt, &inner]));

        // S = (B - k * g^x)^(a + u * x) mod N
        let gx = self.g.modpow(&x, &self.n);
        let kgx = (&self.k * &gx) % &self.n;
        let base = if b >= kgx {
            (&b - &kgx) % &self.n
        } else {
            (&b + &self.n - &kgx) % &self.n
        };
        let exp = &self.a + (&u * &x);
        let s = base.modpow(&exp, &self.n);

        // K = H(long_to_bytes(S))  (pysrp rfc5054 hashes trimmed S)
        let s_bytes = trim_be(&s);
        let k_session = h256(&[&s_bytes]);

        // M1 = H( (H(N) XOR H(g)) | H(I) | salt | A | B | K )
        // Note: pysrp computes H(long_to_bytes(N)) XOR H(long_to_bytes(g)), and uses
        // trimmed A, trimmed B (RFC 5054 mode in pysrp uses long_to_bytes for A, B, g).
        let hn = h256(&[&pad_to_n(&self.n)]);
        let hg = h256(&[&pad_to_n(&self.g)]);
        let mut h_ng = [0u8; 32];
        for i in 0..32 {
            h_ng[i] = hn[i] ^ hg[i];
        }
        let hi = h256(&[username.as_bytes()]);
        let a_trim = trim_be(&self.a_pub);
        let b_trim = trim_be(&b);
        let m1 = h256(&[&h_ng, &hi, salt, &a_trim, &b_trim, &k_session]);

        // Expected server proof M2 = H(A | M1 | K)
        let m2 = h256(&[&a_trim, &m1, &k_session]);

        self.session_key = Some(SecretBytes::new(k_session.to_vec()));
        self.expected_m2 = Some(m2);
        Ok(m1)
    }

    /// Verify server proof `M2` in constant time.
    pub fn verify_server_m2(&self, server_m2: &[u8]) -> Result<()> {
        let expected = self
            .expected_m2
            .ok_or_else(|| CryptoError::Srp("challenge not processed".into()))?;
        if server_m2.len() != expected.len() {
            return Err(CryptoError::VerificationFailed);
        }
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(server_m2.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(CryptoError::VerificationFailed);
        }
        Ok(())
    }

    pub fn session_key(&self) -> Option<&[u8]> {
        self.session_key.as_ref().map(SecretBytes::as_slice)
    }

    pub fn derive_named_key(&self, label: &str) -> Result<[u8; 32]> {
        let k = self
            .session_key()
            .ok_or_else(|| CryptoError::Srp("no SRP session key".into()))?;
        derive_session_subkey(k, label)
    }

    pub fn decrypt_spd(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let k = self
            .session_key()
            .ok_or_else(|| CryptoError::Srp("no SRP session key".into()))?;
        decrypt_spd_cbc(k, ciphertext)
    }
}

impl Default for GsaSrpClient {
    fn default() -> Self {
        Self::new()
    }
}

pub fn derive_session_subkey(session_key: &[u8], label: &str) -> Result<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(session_key)
        .map_err(|e| CryptoError::Srp(format!("HMAC init failed: {e}")))?;
    mac.update(label.as_bytes());
    Ok(mac.finalize().into_bytes().into())
}

/// Decrypt GSA `spd` blob: AES-256-CBC with PKCS7 padding, using
/// `key = HMAC-SHA256(K, "extra data key:")` and `iv = HMAC-SHA256(K, "extra data iv:")[:16]`.
pub fn decrypt_spd_cbc(session_key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let mut key = derive_session_subkey(session_key, "extra data key:")?;
    let mut iv_full = derive_session_subkey(session_key, "extra data iv:")?;
    let iv = &iv_full[..16];

    let dec = Aes256CbcDec::new_from_slices(&key, iv)
        .map_err(|e| CryptoError::DecryptionFailed(format!("AES-CBC init: {e}")))?;
    let mut buf = ciphertext.to_vec();
    let res = dec
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map(|plain| plain.to_vec())
        .map_err(|_| CryptoError::DecryptionFailed("GSA SPD PKCS7 unpad failed".into()));

    key.zeroize();
    iv_full.zeroize();
    buf.zeroize();
    res
}
