//! Apple iCloud Keychain Escrow SRP-6a and `OTBottle` recovery crypto.
//!
//! Implements:
//! - Escrow SRP-6a (RFC 5054 2048-bit, SHA-256, trimmed `A`/`B`/`S` in `u`/`M1`/`K`/`M2`).
//! - `OTBottle` protobuf parsing and HKDF-SHA384 + AES-256-GCM decryption into the
//!   recovered peer's P-384 signing & encryption keys.
//! - Voucher creation signed by the recovered identity.

use aes::Aes256;
use aes_gcm::{
    AesGcm, KeyInit, Nonce,
    aead::{
        Aead,
        consts::{U12, U16, U32},
    },
};
use hkdf::Hkdf;
use num_bigint::BigUint;
use num_traits::{Num, Zero};
use p384::SecretKey;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha384};
use zeroize::Zeroize;

use icp_proto::codec::{Writer, decode_fields, first_bytes, first_str};
use icp_proto::cuttlefish::{SignedBlob, encode_voucher};

use crate::octagon::{PeerKey, VOUCHER_SIG_TYPE, prefixed_data};
use crate::{CryptoError, Result, SRP_N_2048_HEX};

const N_BYTES: usize = 256;

const P384_ORDER_HEX: &str = "\
ffffffffffffffffffffffffffffffffffffffffffffffff\
c7634d81f4372ddf581a0db248b0a77aecec196accc52973";

pub const HKDF_INFO_SYM: &[u8] = b"Escrow Symmetric Key";
pub const HKDF_INFO_SIGNING: &[u8] = b"Escrow Signing Private Key";
pub const HKDF_INFO_ENCRYPTION: &[u8] = b"Escrow Encryption Private Key";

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

/// EscrowProxy SRP-6a client matching Apple's SecureBackup / KeyVault SRP dialect.
pub struct EscrowSrpClient {
    n: BigUint,
    g: BigUint,
    a: BigUint,
    a_pub: BigUint,
}

impl EscrowSrpClient {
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
        let a = BigUint::from_bytes_be(a_bytes);
        let a_pub = g.modpow(&a, &n);
        Self { n, g, a, a_pub }
    }

    pub fn public_a(&self) -> Vec<u8> {
        trim_be(&self.a_pub)
    }

    /// Process `(salt, B)` challenge for `(username, password)` -> `(M1, K)`.
    /// Note: Apple's Escrow SRP uses **trimmed** `A`, `B`, `S` (no left-zero padding in `u`/`M1`/`K`).
    pub fn process(
        &self,
        username: &[u8],
        password: &[u8],
        salt: &[u8],
        b_bytes: &[u8],
    ) -> Result<([u8; 32], [u8; 32])> {
        let b = BigUint::from_bytes_be(b_bytes);
        if (&b % &self.n).is_zero() {
            return Err(CryptoError::Srp("escrow SRP B is 0 mod N".into()));
        }

        let n_pad = pad_to_n(&self.n);
        let g_pad = pad_to_n(&self.g);
        let k = BigUint::from_bytes_be(&h256(&[&n_pad, &g_pad]));

        let a_trim = trim_be(&self.a_pub);
        let b_trim = trim_be(&b);
        let u = BigUint::from_bytes_be(&h256(&[&a_trim, &b_trim]));
        if u.is_zero() {
            return Err(CryptoError::Srp("escrow SRP u is zero".into()));
        }

        let inner = h256(&[username, b":", password]);
        let x = BigUint::from_bytes_be(&h256(&[salt, &inner]));

        let gx = self.g.modpow(&x, &self.n);
        let kgx = (&k * &gx) % &self.n;
        let base = if b >= kgx {
            (&b - &kgx) % &self.n
        } else {
            (&b + &self.n - &kgx) % &self.n
        };
        let exp = &self.a + (&u * &x);
        let s = base.modpow(&exp, &self.n);

        let k_session = h256(&[&trim_be(&s)]);

        let hn = h256(&[&n_pad]);
        let hg = h256(&[&g_pad]);
        let mut h_ng = [0u8; 32];
        for i in 0..32 {
            h_ng[i] = hn[i] ^ hg[i];
        }
        let hi = h256(&[username]);
        let m1 = h256(&[&h_ng, &hi, salt, &a_trim, &b_trim, &k_session]);

        Ok((m1, k_session))
    }

    pub fn server_proof(public_a: &[u8], m1: &[u8], k_session: &[u8]) -> [u8; 32] {
        h256(&[public_a, m1, k_session])
    }
}

impl Default for EscrowSrpClient {
    fn default() -> Self {
        Self::new()
    }
}

/// Decoded `OTBottle` protobuf (carried inside `fetchViableBottles` / Escrow recovery).
#[derive(Clone, Debug)]
pub struct OtBottle {
    pub escrowed_signing_key: Vec<u8>,
    pub escrowed_encryption_key: Vec<u8>,
    pub ct: Vec<u8>,
    pub auth_code: Vec<u8>,
    pub iv: Vec<u8>,
    pub peer_id: String,
    pub bottle_id: String,
}

impl OtBottle {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let f = decode_fields(raw)?;
        let cf = match first_bytes(&f, 12) {
            Some(c) => decode_fields(c)?,
            None => Default::default(),
        };
        Ok(Self {
            peer_id: first_str(&f, 1).unwrap_or_default(),
            bottle_id: first_str(&f, 2).unwrap_or_default(),
            escrowed_signing_key: first_bytes(&f, 8).unwrap_or_default().to_vec(),
            escrowed_encryption_key: first_bytes(&f, 9).unwrap_or_default().to_vec(),
            ct: first_bytes(&cf, 1).unwrap_or_default().to_vec(),
            auth_code: first_bytes(&cf, 2).unwrap_or_default().to_vec(),
            iv: first_bytes(&cf, 3).unwrap_or_default().to_vec(),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let cipher = Writer::new()
            .bytes(1, &self.ct)
            .bytes(2, &self.auth_code)
            .bytes(3, &self.iv)
            .finish();
        Writer::new()
            .string(1, &self.peer_id)
            .string(2, &self.bottle_id)
            .bytes(8, &self.escrowed_signing_key)
            .bytes(9, &self.escrowed_encryption_key)
            .message(12, cipher)
            .finish()
    }
}

fn hkdf_sha384(entropy: &[u8], adsid: &str, info: &[u8], out_len: usize) -> Result<Vec<u8>> {
    let hk = Hkdf::<Sha384>::new(Some(adsid.as_bytes()), entropy);
    let mut out = vec![0u8; out_len];
    hk.expand(info, &mut out)
        .map_err(|_| CryptoError::InvalidInput("HKDF-SHA384 expand failed".into()))?;
    Ok(out)
}

pub fn derive_symmetric_key(entropy: &[u8], adsid: &str) -> Result<[u8; 32]> {
    let raw = hkdf_sha384(entropy, adsid, HKDF_INFO_SYM, 32)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Derive a deterministic P-384 private key via HKDF-SHA384 (56 bytes) + FIPS 186-4 B.5.1.
pub fn derive_ec_private_key(entropy: &[u8], adsid: &str, info: &[u8]) -> Result<SecretKey> {
    let mut raw = hkdf_sha384(entropy, adsid, info, 56)?;
    let order = BigUint::from_str_radix(P384_ORDER_HEX, 16).expect("valid P-384 order");
    let one = BigUint::from(1u32);
    let d_int = (BigUint::from_bytes_be(&raw) % (&order - &one)) + &one;
    raw.zeroize();

    let mut d_bytes = d_int.to_bytes_be();
    let mut scalar = [0u8; 48];
    if d_bytes.len() > 48 {
        d_bytes.zeroize();
        return Err(CryptoError::Ec("derived P-384 scalar overflow".into()));
    }
    scalar[48 - d_bytes.len()..].copy_from_slice(&d_bytes);
    d_bytes.zeroize();

    let res = SecretKey::from_slice(&scalar)
        .map_err(|e| CryptoError::Ec(format!("P-384 secret key invalid: {e}")));
    scalar.zeroize();
    res
}

fn parse_ot_private_key(raw: &[u8]) -> Result<Vec<u8>> {
    let f = decode_fields(raw)?;
    Ok(first_bytes(&f, 2).unwrap_or_default().to_vec())
}

pub fn parse_ot_internal_bottle(raw: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let f = decode_fields(raw)?;
    let sign_raw = first_bytes(&f, 3).unwrap_or_default();
    let enc_raw = first_bytes(&f, 4).unwrap_or_default();
    Ok((parse_ot_private_key(sign_raw)?, parse_ot_private_key(enc_raw)?))
}

#[derive(Clone)]
pub struct RecoveredIdentity {
    pub peer_id: String,
    pub signing_key: PeerKey,
    pub encryption_key: PeerKey,
}

impl RecoveredIdentity {
    pub fn make_voucher(&self, beneficiary_peer_id: &str, reason: u64) -> SignedBlob {
        let info = encode_voucher(reason, beneficiary_peer_id, &self.peer_id);
        let sig = self
            .signing_key
            .sign_sha384(&prefixed_data(&info, VOUCHER_SIG_TYPE));
        SignedBlob { info, sig }
    }
}

pub fn recover_identity(bottle: &OtBottle, entropy: &[u8], adsid: &str) -> Result<RecoveredIdentity> {
    let mut key = derive_symmetric_key(entropy, adsid)?;
    let mut combined = Vec::with_capacity(bottle.ct.len() + bottle.auth_code.len());
    combined.extend_from_slice(&bottle.ct);
    combined.extend_from_slice(&bottle.auth_code);

    // Apple's OTBottle uses a 32-byte AES-GCM IV (NIST SP 800-38D GHASH J0 derivation);
    // support standard 12-byte, 16-byte, and 32-byte nonces cleanly.
    let decrypt_res = match bottle.iv.len() {
        12 => AesGcm::<Aes256, U12>::new_from_slice(&key)
            .map_err(|e| CryptoError::DecryptionFailed(format!("AES-GCM key: {e}")))?
            .decrypt(Nonce::from_slice(&bottle.iv), combined.as_slice())
            .map_err(|_| CryptoError::DecryptionFailed("bottle AES-GCM decrypt failed".into())),
        16 => AesGcm::<Aes256, U16>::new_from_slice(&key)
            .map_err(|e| CryptoError::DecryptionFailed(format!("AES-GCM key: {e}")))?
            .decrypt(Nonce::from_slice(&bottle.iv), combined.as_slice())
            .map_err(|_| CryptoError::DecryptionFailed("bottle AES-GCM decrypt failed".into())),
        32 => AesGcm::<Aes256, U32>::new_from_slice(&key)
            .map_err(|e| CryptoError::DecryptionFailed(format!("AES-GCM key: {e}")))?
            .decrypt(Nonce::from_slice(&bottle.iv), combined.as_slice())
            .map_err(|_| CryptoError::DecryptionFailed("bottle AES-GCM decrypt failed".into())),
        n => Err(CryptoError::DecryptionFailed(format!(
            "unsupported bottle AES-GCM IV length {n}"
        ))),
    };
    key.zeroize();

    let mut plaintext = decrypt_res?;
    let (mut sign_x963, mut enc_x963) = parse_ot_internal_bottle(&plaintext)?;
    plaintext.zeroize();

    let signing_key = PeerKey::from_x963(&sign_x963)?;
    let encryption_key = PeerKey::from_x963(&enc_x963)?;
    sign_x963.zeroize();
    enc_x963.zeroize();

    Ok(RecoveredIdentity {
        peer_id: bottle.peer_id.clone(),
        signing_key,
        encryption_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_encrypted_bottle(
        peer_id: &str,
        bottle_id: &str,
        sign_key: &PeerKey,
        enc_key: &PeerKey,
        entropy: &[u8],
        adsid: &str,
        iv: &[u8],
    ) -> OtBottle {
        let sign_priv = Writer::new()
            .bytes(2, &sign_key.private_x963())
            .finish();
        let enc_priv = Writer::new()
            .bytes(2, &enc_key.private_x963())
            .finish();
        let internal = Writer::new()
            .message(3, sign_priv)
            .message(4, enc_priv)
            .finish();

        let key = derive_symmetric_key(entropy, adsid).unwrap();
        let ct_and_tag = match iv.len() {
            12 => AesGcm::<Aes256, U12>::new_from_slice(&key)
                .unwrap()
                .encrypt(Nonce::from_slice(iv), internal.as_slice())
                .unwrap(),
            16 => AesGcm::<Aes256, U16>::new_from_slice(&key)
                .unwrap()
                .encrypt(Nonce::from_slice(iv), internal.as_slice())
                .unwrap(),
            32 => AesGcm::<Aes256, U32>::new_from_slice(&key)
                .unwrap()
                .encrypt(Nonce::from_slice(iv), internal.as_slice())
                .unwrap(),
            n => panic!("unexpected test iv len {n}"),
        };
        let split = ct_and_tag.len() - 16;
        OtBottle {
            peer_id: peer_id.into(),
            bottle_id: bottle_id.into(),
            escrowed_signing_key: sign_key.public_spki(),
            escrowed_encryption_key: enc_key.public_spki(),
            ct: ct_and_tag[..split].to_vec(),
            auth_code: ct_and_tag[split..].to_vec(),
            iv: iv.to_vec(),
        }
    }

    #[test]
    fn recover_identity_supports_32_16_and_12_byte_iv_and_signs_voucher() {
        let sign_key = PeerKey::generate();
        let enc_key = PeerKey::generate();
        let entropy = [0xABu8; 32];
        let adsid = "000123-45-6789-0123-456789ABCDEF";

        for iv_len in [32usize, 16, 12] {
            let iv = vec![0x33u8; iv_len];
            let bottle = build_encrypted_bottle(
                "E-SPONSOR-PEER-1",
                "com.apple.icdp.record.test",
                &sign_key,
                &enc_key,
                &entropy,
                adsid,
                &iv,
            );
            let encoded = bottle.encode();
            let parsed = OtBottle::parse(&encoded).unwrap();
            assert_eq!(parsed.iv.len(), iv_len);

            let recovered = recover_identity(&parsed, &entropy, adsid).unwrap();
            assert_eq!(recovered.peer_id, "E-SPONSOR-PEER-1");
            assert_eq!(recovered.signing_key.private_x963(), sign_key.private_x963());
            assert_eq!(recovered.encryption_key.private_x963(), enc_key.private_x963());

            // Verify voucher signature with reason=1 (recovery)
            let voucher = recovered.make_voucher("E-BENEFICIARY-PEER-2", 1);
            sign_key
                .verify_sha384(&prefixed_data(&voucher.info, VOUCHER_SIG_TYPE), &voucher.sig)
                .unwrap();
            let vf = decode_fields(&voucher.info).unwrap();
            assert_eq!(icp_proto::codec::first_varint(&vf, 1), Some(1));
            assert_eq!(first_str(&vf, 2).as_deref(), Some("E-BENEFICIARY-PEER-2"));
            assert_eq!(first_str(&vf, 3).as_deref(), Some("E-SPONSOR-PEER-1"));
        }
    }

    #[test]
    fn recover_identity_rejects_wrong_entropy_or_adsid() {
        let sign_key = PeerKey::generate();
        let enc_key = PeerKey::generate();
        let entropy = [0xCDu8; 32];
        let adsid = "000123-45-6789-0123-456789ABCDEF";
        let iv = [0x55u8; 32];
        let bottle = build_encrypted_bottle(
            "E-SPONSOR-PEER-1",
            "bottle-1",
            &sign_key,
            &enc_key,
            &entropy,
            adsid,
            &iv,
        );

        let wrong_entropy = [0x01u8; 32];
        assert!(recover_identity(&bottle, &wrong_entropy, adsid).is_err());
        assert!(recover_identity(&bottle, &entropy, "wrong-adsid").is_err());
    }
}
