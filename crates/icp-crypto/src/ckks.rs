//! iCloud Keychain CKKS cryptography:
//! - X9.63-KDF (SHA-256)
//! - SF-ECIES (P-384 ECDH + X9.63-KDF + AES-256-GCM with 16-byte nonce + 113-byte junk trim)
//! - AES-256-SIV key wrapping/unwrapping (RFC 5297, 64-byte keys)
//! - ISO-7816-4 20-byte block padding
//! - CKKS item AAD v2 construction + item encryption/decryption

use std::collections::BTreeMap;

use aes::Aes256;
use aes_gcm::{
    AesGcm, KeyInit as GcmKeyInit, Nonce,
    aead::{Aead, consts::U16},
};
use aes_siv::siv::Aes256Siv;
use p384::{PublicKey, SecretKey, ecdh::diffie_hellman};
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use icp_proto::ckks::CKValue;

use crate::{CryptoError, Result};

pub const CKKS_PADDING_BLOCK_SIZE: usize = 20;
pub const CKKS_PADDING_MARK_BYTE: u8 = 0x80;

type Aes256Gcm16 = AesGcm<Aes256, U16>;

/// ANSI X9.63 KDF with SHA-256.
pub fn x963_kdf_sha256(secret: &[u8], shared_info: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length + 32);
    let mut counter: u32 = 1;
    while out.len() < length {
        let mut hasher = Sha256::new();
        hasher.update(secret);
        hasher.update(counter.to_be_bytes());
        hasher.update(shared_info);
        out.extend_from_slice(&hasher.finalize());
        counter = counter.wrapping_add(1);
    }
    out.truncate(length);
    out
}

/// Decrypt an Apple SF-ECIES ciphertext given recipient P-384 `SecretKey`.
pub fn ecies_decrypt_p384(
    private_key: &SecretKey,
    ephemeral_sender_pub: &[u8],
    ciphertext: &[u8],
    auth_code: &[u8],
) -> Result<Vec<u8>> {
    let eph_pub = PublicKey::from_sec1_bytes(ephemeral_sender_pub)
        .map_err(|e| CryptoError::Ec(format!("invalid P-384 ephemeral public key: {e}")))?;
    let shared = diffie_hellman(private_key.to_nonzero_scalar(), eph_pub.as_affine());
    let mut derived = x963_kdf_sha256(shared.raw_secret_bytes(), ephemeral_sender_pub, 48);
    let key = &derived[..32];
    let iv = &derived[32..48];

    let cipher = Aes256Gcm16::new_from_slice(key)
        .map_err(|e| CryptoError::DecryptionFailed(format!("SF-ECIES AES-GCM key: {e}")))?;
    let nonce = Nonce::<U16>::from_slice(iv);

    let mut combined = Vec::with_capacity(ciphertext.len() + auth_code.len());
    combined.extend_from_slice(ciphertext);
    combined.extend_from_slice(auth_code);

    let res = cipher
        .decrypt(nonce, combined.as_slice())
        .map_err(|_| CryptoError::DecryptionFailed("SF-ECIES AES-GCM tag mismatch".into()));
    derived.zeroize();
    res
}

/// Decrypt an expanded Apple `IESCiphertext` `plist::Value` dictionary (from `icp_proto::nska::expand`).
pub fn ecies_decrypt_sf(private_key: &SecretKey, ies: &plist::Value) -> Result<Vec<u8>> {
    let dict = ies
        .as_dictionary()
        .ok_or_else(|| CryptoError::InvalidInput("IESCiphertext is not a dictionary".into()))?;
    let eph = dict
        .get("SFEphemeralSenderPublicKeyExternaRepresentation")
        .and_then(plist::Value::as_data)
        .ok_or_else(|| {
            CryptoError::InvalidInput(
                "missing SFEphemeralSenderPublicKeyExternaRepresentation".into(),
            )
        })?;
    let ct = dict
        .get("SFCiphertext")
        .and_then(plist::Value::as_data)
        .ok_or_else(|| CryptoError::InvalidInput("missing SFCiphertext".into()))?;
    let tag = dict
        .get("SFIESAuthenticationCode")
        .and_then(plist::Value::as_data)
        .ok_or_else(|| CryptoError::InvalidInput("missing SFIESAuthenticationCode".into()))?;

    // SecurityFoundation appends 97 + 16 = 113 bytes of junk to the stored ciphertext.
    let real_ct = if ct.len() > 97 + 16 {
        &ct[..ct.len() - (97 + 16)]
    } else {
        ct
    };
    ecies_decrypt_p384(private_key, eph, real_ct, tag)
}

/// AES-256-SIV wrap (64-byte key, arbitrary list of AAD slices).
pub fn siv_wrap(key64: &[u8], plaintext: &[u8], aad: &[&[u8]]) -> Result<Vec<u8>> {
    if key64.len() != 64 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 64,
            got: key64.len(),
        });
    }
    let mut cipher = Aes256Siv::new_from_slice(key64)
        .map_err(|e| CryptoError::InvalidInput(format!("AES-SIV key error: {e}")))?;
    cipher
        .encrypt(aad, plaintext)
        .map_err(|_| CryptoError::InvalidInput("AES-SIV encrypt failed".into()))
}

/// AES-256-SIV unwrap (64-byte key, arbitrary list of AAD slices).
pub fn siv_unwrap(key64: &[u8], wrapped: &[u8], aad: &[&[u8]]) -> Result<Vec<u8>> {
    if key64.len() != 64 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 64,
            got: key64.len(),
        });
    }
    let mut cipher = Aes256Siv::new_from_slice(key64)
        .map_err(|e| CryptoError::InvalidInput(format!("AES-SIV key error: {e}")))?;
    cipher
        .decrypt(aad, wrapped)
        .map_err(|_| CryptoError::DecryptionFailed("AES-SIV authentication failed".into()))
}

/// ISO-7816-4 padding matching Apple's `CKKSItemEncrypter +padData:blockSize:additionalBlock:`.
pub fn pad_iso7816(data: &[u8], block_size: usize, extra_block: bool) -> Vec<u8> {
    let bs = if block_size == 0 { 1 } else { block_size };
    let mut pad_len = bs - (data.len() % bs);
    if extra_block {
        pad_len += bs;
    }
    let mut out = Vec::with_capacity(data.len() + pad_len);
    out.extend_from_slice(data);
    out.push(CKKS_PADDING_MARK_BYTE);
    out.resize(data.len() + pad_len, 0x00);
    out
}

pub fn strip_iso7816_padding(data: &[u8]) -> Result<Vec<u8>> {
    let mut ptr = data.len();
    while ptr > 0 {
        ptr -= 1;
        match data[ptr] {
            0x00 => continue,
            CKKS_PADDING_MARK_BYTE => return Ok(data[..ptr].to_vec()),
            _ => {
                return Err(CryptoError::DecryptionFailed(
                    "bad ISO-7816-4 padding".into(),
                ));
            }
        }
    }
    Ok(data.to_vec())
}

/// Encrypt an `item` plaintext plist -> `randomIV(16) || SIV(tag || ciphertext)`.
pub fn encrypt_item(
    item_key64: &[u8],
    plaintext: &[u8],
    aad_values: &[Vec<u8>],
    extra_block: bool,
    iv_override: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let iv: [u8; 16] = match iv_override {
        Some(slice) => slice.try_into().map_err(|_| CryptoError::InvalidKeyLength {
            expected: 16,
            got: slice.len(),
        })?,
        None => {
            let mut rng_iv = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut rng_iv);
            rng_iv
        }
    };
    let mut padded = pad_iso7816(plaintext, CKKS_PADDING_BLOCK_SIZE, extra_block);
    let mut headers: Vec<&[u8]> = Vec::with_capacity(1 + aad_values.len());
    headers.push(&iv);
    for v in aad_values {
        headers.push(v.as_slice());
    }
    let ct = siv_wrap(item_key64, &padded, &headers)?;
    padded.zeroize();

    let mut out = Vec::with_capacity(16 + ct.len());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt an `item` record `data` (`randomIV(16) || SIV(tag || ciphertext)`).
pub fn decrypt_item(
    item_key64: &[u8],
    data: &[u8],
    aad_values: &[Vec<u8>],
) -> Result<Vec<u8>> {
    if data.len() < 32 {
        return Err(CryptoError::DecryptionFailed(
            "CKKS item ciphertext shorter than 32 bytes".into(),
        ));
    }
    let iv = &data[..16];
    let mut headers: Vec<&[u8]> = Vec::with_capacity(1 + aad_values.len());
    headers.push(iv);
    for v in aad_values {
        headers.push(v.as_slice());
    }
    let mut padded = siv_unwrap(item_key64, &data[16..], &headers)?;
    let res = strip_iso7816_padding(&padded);
    padded.zeroize();
    res
}

const AAD_EXCLUDED: &[&str] = &[
    "gen",
    "pcspublickey",
    "UUID",
    "data",
    "pcsservice",
    "pcspublicidentity",
    "parentkeyref",
    "uploadver",
    "wrappedkey",
    "encver",
];

fn format_rfc3339_utc(unix_secs: i64) -> String {
    // Civil calendar conversion (Howard Hinnant's algorithm) — zero external crate needed.
    let days = unix_secs.div_euclid(86_400);
    let rem = unix_secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Build the sorted associated-data vector for a CKKS `item` record (encver 2).
pub fn authenticated_data_v2(
    uuid: &str,
    fields: &BTreeMap<String, CKValue>,
    encver: i64,
    generation: i64,
    parent_key_id: &str,
) -> Vec<Vec<u8>> {
    let mut aad: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    aad.insert("UUID".into(), uuid.as_bytes().to_vec());
    aad.insert("encver".into(), (encver as u64).to_le_bytes().to_vec());
    aad.insert("gen".into(), (generation as u64).to_le_bytes().to_vec());
    aad.insert("wrappedkey".into(), parent_key_id.as_bytes().to_vec());

    if let Some(CKValue::Int64(v)) = fields.get("pcsservice") {
        aad.insert("pcsservice".into(), (*v as u64).to_le_bytes().to_vec());
    }
    for pcs_key in ["pcspublicidentity", "pcspublickey"] {
        if let Some(CKValue::Bytes(b)) = fields.get(pcs_key) {
            aad.insert(pcs_key.into(), b.clone());
        }
    }

    for (name, val) in fields {
        if AAD_EXCLUDED.contains(&name.as_str()) || name.starts_with("server_") {
            continue;
        }
        match val {
            CKValue::String(s) => {
                aad.insert(name.clone(), s.as_bytes().to_vec());
            }
            CKValue::Bytes(b) => {
                aad.insert(name.clone(), b.clone());
            }
            CKValue::Date(secs) => {
                aad.insert(name.clone(), format_rfc3339_utc(*secs as i64).into_bytes());
            }
            CKValue::Double(f) => {
                aad.insert(name.clone(), (*f as i64 as u64).to_le_bytes().to_vec());
            }
            CKValue::Int64(v) => {
                aad.insert(name.clone(), (*v as u64).to_le_bytes().to_vec());
            }
            CKValue::Reference { record_name, .. } => {
                aad.insert(name.clone(), record_name.as_bytes().to_vec());
            }
        }
    }

    aad.into_values().collect()
}
