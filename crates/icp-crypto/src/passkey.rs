//! WebAuthn / FIDO2 Passkey cryptography (P-256 X9.63, CTAP2 canonical CBOR,
//! COSE EC2 public keys, attestation objects, and WebAuthn assertions).

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use p256::{
    SecretKey,
    ecdsa::{DerSignature, SigningKey, signature::Signer},
    elliptic_curve::sec1::ToEncodedPoint,
    pkcs8::EncodePublicKey,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::{CryptoError, Result};

/// UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) = 0x1D (synced iCloud passkey).
pub const WEBAUTHN_FLAGS_SYNCED_PASSKEY: u8 = 0x1D;
/// UP | UV | BE | BS | AT (0x40) = 0x5D (registration with attestedCredentialData).
pub const WEBAUTHN_FLAGS_SYNCED_ATTESTED: u8 = 0x5D;

const P256_X963_PRIV_LEN: usize = 97; // 0x04 || X(32) || Y(32) || D(32)

pub fn b64url_encode(data: &[u8]) -> String {
    B64URL.encode(data)
}

pub fn b64url_decode(s: &str) -> Result<Vec<u8>> {
    let trimmed = s.trim().trim_end_matches('=');
    B64URL
        .decode(trimmed)
        .map_err(|e| CryptoError::InvalidInput(format!("invalid base64url: {e}")))
}

pub fn normalize_rp_id(rp_id: &str) -> String {
    let mut s = rp_id.trim().to_ascii_lowercase();
    if let Some((_, rest)) = s.split_once("://") {
        s = rest.to_owned();
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_owned();
    }
    if let Some((host, _)) = s.split_once(':') {
        s = host.to_owned();
    }
    s.trim_end_matches('.').to_owned()
}

/// Generate a fresh P-256 passkey keypair -> `(x963_97_bytes, credential_id_20_bytes)`.
/// Apple computes `credential_id = SHA1(0x04 || X || Y)`.
pub fn generate_x963_p256_key() -> (Vec<u8>, Vec<u8>) {
    let secret = SecretKey::random(&mut OsRng);
    let pub_bytes = secret
        .public_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let mut d_bytes = secret.to_bytes();
    let mut raw = Vec::with_capacity(P256_X963_PRIV_LEN);
    raw.extend_from_slice(&pub_bytes);
    raw.extend_from_slice(&d_bytes);
    d_bytes.zeroize();

    let cred_id = Sha1::digest(&pub_bytes).to_vec();
    (raw, cred_id)
}

pub fn parse_x963_p256_key(raw: &[u8]) -> Result<(SecretKey, Vec<u8>)> {
    if raw.len() != P256_X963_PRIV_LEN || raw[0] != 0x04 {
        return Err(CryptoError::InvalidKeyLength {
            expected: P256_X963_PRIV_LEN,
            got: raw.len(),
        });
    }
    let secret = SecretKey::from_slice(&raw[65..97])
        .map_err(|e| CryptoError::Ec(format!("invalid P-256 X9.63 scalar: {e}")))?;
    let pub_bytes = secret
        .public_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    Ok((secret, pub_bytes))
}

pub fn p256_spki_der(raw_97: &[u8]) -> Result<Vec<u8>> {
    let (sk, _) = parse_x963_p256_key(raw_97)?;
    Ok(sk
        .public_key()
        .to_public_key_der()
        .map_err(|e| CryptoError::Ec(format!("P-256 SPKI DER failed: {e}")))?
        .as_bytes()
        .to_vec())
}

// ---------------------------------------------------------------------------
// CTAP2 canonical CBOR encoder & decoder (RFC 8949 / CTAP2 deterministic order)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CborValue {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Bool(bool),
    Null,
}

fn cbor_head(major: u8, n: u64, out: &mut Vec<u8>) {
    let m = major << 5;
    if n < 24 {
        out.push(m | (n as u8));
    } else if n <= 0xFF {
        out.push(m | 24);
        out.push(n as u8);
    } else if n <= 0xFFFF {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xFFFF_FFFF {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

pub fn encode_cbor(val: &CborValue) -> Vec<u8> {
    let mut out = Vec::new();
    encode_cbor_into(val, &mut out);
    out
}

fn encode_cbor_into(val: &CborValue, out: &mut Vec<u8>) {
    match val {
        CborValue::Int(i) => {
            if *i >= 0 {
                cbor_head(0, *i as u64, out);
            } else {
                cbor_head(1, (-1 - *i) as u64, out);
            }
        }
        CborValue::Bytes(b) => {
            cbor_head(2, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        CborValue::Text(s) => {
            cbor_head(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        CborValue::Array(items) => {
            cbor_head(4, items.len() as u64, out);
            for item in items {
                encode_cbor_into(item, out);
            }
        }
        CborValue::Map(entries) => {
            // CTAP2 canonical ordering: sort by (encoded_key.len(), encoded_key)
            let mut encoded: Vec<(Vec<u8>, Vec<u8>)> = entries
                .iter()
                .map(|(k, v)| (encode_cbor(k), encode_cbor(v)))
                .collect();
            encoded.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
            cbor_head(5, encoded.len() as u64, out);
            for (ek, ev) in encoded {
                out.extend_from_slice(&ek);
                out.extend_from_slice(&ev);
            }
        }
        CborValue::Bool(b) => out.push(if *b { 0xF5 } else { 0xF4 }),
        CborValue::Null => out.push(0xF6),
    }
}

/// COSE_Key CBOR for an ES256 (P-256) uncompressed public key (`0x04 || X(32) || Y(32)`).
pub fn cose_ec2_public_key(pub_x963: &[u8]) -> Result<Vec<u8>> {
    if pub_x963.len() != 65 || pub_x963[0] != 0x04 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 65,
            got: pub_x963.len(),
        });
    }
    let map = CborValue::Map(vec![
        (CborValue::Int(1), CborValue::Int(2)),                           // kty: EC2
        (CborValue::Int(3), CborValue::Int(-7)),                          // alg: ES256
        (CborValue::Int(-1), CborValue::Int(1)),                          // crv: P-256
        (CborValue::Int(-2), CborValue::Bytes(pub_x963[1..33].to_vec())), // x
        (CborValue::Int(-3), CborValue::Bytes(pub_x963[33..65].to_vec())),// y
    ]);
    Ok(encode_cbor(&map))
}

/// Build WebAuthn `authenticatorData`.
/// When `attested_cred` is `Some((cred_id, pub_x963))`, appends AAGUID(16 zeros) || len(u16 BE) || credId || COSE_Key.
pub fn build_authenticator_data(
    rp_id: &str,
    flags: u8,
    sign_count: u32,
    attested_cred: Option<(&[u8], &[u8])>,
) -> Result<Vec<u8>> {
    let norm = normalize_rp_id(rp_id);
    let rp_hash = Sha256::digest(norm.as_bytes());
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&rp_hash);
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    if let Some((cred_id, pub_x963)) = attested_cred {
        out.extend_from_slice(&[0u8; 16]); // AAGUID
        out.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        out.extend_from_slice(cred_id);
        out.extend_from_slice(&cose_ec2_public_key(pub_x963)?);
    }
    Ok(out)
}

/// Build CTAP2 `attestationObject` (`{"fmt": "none", "attStmt": {}, "authData": ...}`).
pub fn build_attestation_object(
    rp_id: &str,
    cred_id: &[u8],
    pub_x963: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let auth_data = build_authenticator_data(
        rp_id,
        WEBAUTHN_FLAGS_SYNCED_ATTESTED,
        0,
        Some((cred_id, pub_x963)),
    )?;
    let obj = CborValue::Map(vec![
        (CborValue::Text("fmt".into()), CborValue::Text("none".into())),
        (CborValue::Text("attStmt".into()), CborValue::Map(vec![])),
        (
            CborValue::Text("authData".into()),
            CborValue::Bytes(auth_data.clone()),
        ),
    ]);
    Ok((encode_cbor(&obj), auth_data))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyAssertion {
    pub credential_id: String,
    pub authenticator_data: String,
    pub signature: String,
    pub user_handle: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyRegistration {
    pub credential_id: String,
    pub attestation_object: String,
    pub authenticator_data: String,
    pub public_key: String,
    pub public_key_algorithm: i32,
    pub transports: Vec<String>,
}

/// Sign a WebAuthn `navigator.credentials.get` assertion (`ECDSA-P256-SHA256` ASN.1 DER).
pub fn sign_webauthn_assertion(
    rp_id: &str,
    credential_id: &[u8],
    user_handle: &[u8],
    private_key_x963: &[u8],
    client_data_json: &[u8],
) -> Result<PasskeyAssertion> {
    let (secret, _) = parse_x963_p256_key(private_key_x963)?;
    let auth_data = build_authenticator_data(rp_id, WEBAUTHN_FLAGS_SYNCED_PASSKEY, 0, None)?;
    let cd_hash = Sha256::digest(client_data_json);

    let mut signed_payload = Vec::with_capacity(auth_data.len() + 32);
    signed_payload.extend_from_slice(&auth_data);
    signed_payload.extend_from_slice(&cd_hash);

    let signing_key = SigningKey::from(&secret);
    let sig: DerSignature = signing_key.sign(&signed_payload);

    Ok(PasskeyAssertion {
        credential_id: b64url_encode(credential_id),
        authenticator_data: b64url_encode(&auth_data),
        signature: b64url_encode(sig.as_bytes()),
        user_handle: b64url_encode(user_handle),
    })
}

/// Build a WebAuthn `navigator.credentials.create` registration payload (`fmt: "none"`).
pub fn build_webauthn_registration(
    rp_id: &str,
    credential_id: &[u8],
    private_key_x963: &[u8],
) -> Result<PasskeyRegistration> {
    let (_, pub_bytes) = parse_x963_p256_key(private_key_x963)?;
    let spki = p256_spki_der(private_key_x963)?;
    let (att_obj, auth_data) = build_attestation_object(rp_id, credential_id, &pub_bytes)?;
    Ok(PasskeyRegistration {
        credential_id: b64url_encode(credential_id),
        attestation_object: b64url_encode(&att_obj),
        authenticator_data: b64url_encode(&auth_data),
        public_key: b64url_encode(&spki),
        public_key_algorithm: -7,
        transports: vec!["internal".into(), "hybrid".into()],
    })
}
