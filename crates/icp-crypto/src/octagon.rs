//! Octagon P-384 peer keys, domain-separated ECDSA-SHA384 signatures,
//! `tphash`, and signed `PermanentInfo` / `StableInfo` / `DynamicInfo` builders.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use p384::{
    SecretKey,
    ecdsa::{
        DerSignature, SigningKey, VerifyingKey,
        signature::{Signer, Verifier},
    },
    elliptic_curve::sec1::ToEncodedPoint,
    pkcs8::EncodePublicKey,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};
use zeroize::Zeroize;

use icp_proto::codec::{Writer, all_bytes, decode_fields, first_str, first_varint};
use icp_proto::cuttlefish::SignedBlob;

use crate::{CryptoError, Result};

const P384_COORD_LEN: usize = 48;
const P384_POINT_LEN: usize = 1 + 2 * P384_COORD_LEN; // 97
const P384_X963_PRIV_LEN: usize = P384_POINT_LEN + P384_COORD_LEN; // 145

pub const PERMANENT_INFO_SIG_TYPE: &str = "TPPB.PeerPermanentInfo";
pub const STABLE_INFO_SIG_TYPE: &str = "TPPB.PeerStableInfo";
pub const DYNAMIC_INFO_SIG_TYPE: &str = "TPPB.PeerDynamicInfo";
pub const VOUCHER_SIG_TYPE: &str = "TPPB.Voucher";
pub const UCV_FOLLOWING: u64 = 1;

pub fn prefixed_data(data: &[u8], sig_type: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(sig_type.len() + data.len());
    out.extend_from_slice(sig_type.as_bytes());
    out.extend_from_slice(data);
    out
}

#[derive(Clone)]
pub struct PeerKey {
    secret: SecretKey,
}

impl PeerKey {
    pub fn generate() -> Self {
        Self {
            secret: SecretKey::random(&mut OsRng),
        }
    }

    pub fn from_secret_key(secret: SecretKey) -> Self {
        Self { secret }
    }

    /// Reconstruct from Apple `SecKeyCopyExternalRepresentation` (`0x04 || X || Y || D`, 145 bytes).
    pub fn from_x963(blob: &[u8]) -> Result<Self> {
        if blob.len() != P384_X963_PRIV_LEN {
            return Err(CryptoError::InvalidKeyLength {
                expected: P384_X963_PRIV_LEN,
                got: blob.len(),
            });
        }
        let secret = SecretKey::from_slice(&blob[P384_POINT_LEN..])
            .map_err(|e| CryptoError::Ec(format!("invalid P-384 X9.63 private key: {e}")))?;
        Ok(Self { secret })
    }

    pub fn secret_key(&self) -> &SecretKey {
        &self.secret
    }

    /// `0x04 || X || Y` (97 bytes).
    pub fn public_x963(&self) -> Vec<u8> {
        self.secret
            .public_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    }

    /// X.509 SubjectPublicKeyInfo DER.
    pub fn public_spki(&self) -> Vec<u8> {
        self.secret
            .public_key()
            .to_public_key_der()
            .expect("P-384 SPKI DER")
            .as_bytes()
            .to_vec()
    }

    /// `0x04 || X || Y || D` (145 bytes).
    pub fn private_x963(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(P384_X963_PRIV_LEN);
        out.extend_from_slice(&self.public_x963());
        let mut scalar = self.secret.to_bytes();
        out.extend_from_slice(&scalar);
        scalar.zeroize();
        out
    }

    /// ECDSA-SHA384 ASN.1 DER signature.
    pub fn sign_sha384(&self, data: &[u8]) -> Vec<u8> {
        let signing_key = SigningKey::from(&self.secret);
        let sig: DerSignature = signing_key.sign(data);
        sig.as_bytes().to_vec()
    }

    pub fn verify_sha384(&self, data: &[u8], der_sig: &[u8]) -> Result<()> {
        let verifying_key = VerifyingKey::from(&self.secret.public_key());
        let sig = DerSignature::from_bytes(der_sig)
            .map_err(|_| CryptoError::VerificationFailed)?;
        verifying_key
            .verify(data, &sig)
            .map_err(|_| CryptoError::VerificationFailed)
    }
}

impl std::fmt::Debug for PeerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PeerKey(P-384 [REDACTED])")
    }
}

#[derive(Clone, Debug)]
pub struct PeerKeySet {
    pub signing: PeerKey,
    pub encryption: PeerKey,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerKeySetStorage {
    pub curve: String,
    pub signing_priv_x963: String,
    pub encryption_priv_x963: String,
}

impl PeerKeySet {
    pub fn generate() -> Self {
        Self {
            signing: PeerKey::generate(),
            encryption: PeerKey::generate(),
        }
    }

    pub fn to_storage(&self) -> PeerKeySetStorage {
        let mut s = self.signing.private_x963();
        let mut e = self.encryption.private_x963();
        let storage = PeerKeySetStorage {
            curve: "P-384".into(),
            signing_priv_x963: hex::encode(&s),
            encryption_priv_x963: hex::encode(&e),
        };
        s.zeroize();
        e.zeroize();
        storage
    }

    pub fn from_storage(s: &PeerKeySetStorage) -> Result<Self> {
        let mut sb = hex::decode(&s.signing_priv_x963)
            .map_err(|e| CryptoError::InvalidInput(format!("bad signing hex: {e}")))?;
        let mut eb = hex::decode(&s.encryption_priv_x963)
            .map_err(|e| CryptoError::InvalidInput(format!("bad encryption hex: {e}")))?;
        let signing = PeerKey::from_x963(&sb)?;
        let encryption = PeerKey::from_x963(&eb)?;
        sb.zeroize();
        eb.zeroize();
        Ok(Self {
            signing,
            encryption,
        })
    }
}

pub fn tphash(data: &[u8], algo: &str) -> Result<String> {
    let digest: Vec<u8> = match algo {
        "SHA256" => Sha256::digest(data).to_vec(),
        "SHA384" => Sha384::digest(data).to_vec(),
        other => {
            return Err(CryptoError::InvalidInput(format!(
                "unsupported tphash algo {other}"
            )));
        }
    };
    Ok(format!("{algo}:{}", B64.encode(digest)))
}

pub fn derive_peer_id(permanent_info_data: &[u8], sig: &[u8]) -> String {
    let mut combined = Vec::with_capacity(permanent_info_data.len() + sig.len());
    combined.extend_from_slice(permanent_info_data);
    combined.extend_from_slice(sig);
    tphash(&combined, "SHA256").expect("SHA256 valid")
}

pub fn serialize_permanent_info_data(
    signing_spki: &[u8],
    encryption_spki: &[u8],
    machine_id: &str,
    model_id: &str,
    epoch: u64,
    creation_time: u64,
) -> Vec<u8> {
    Writer::new()
        .uint64(1, epoch)
        .bytes(2, signing_spki)
        .bytes(3, encryption_spki)
        .string(4, machine_id)
        .string(5, model_id)
        .uint64(6, creation_time)
        .finish()
}

#[derive(Clone, Debug)]
pub struct PermanentInfo {
    pub peer_id: String,
    pub data: Vec<u8>,
    pub sig: Vec<u8>,
    pub machine_id: String,
    pub model_id: String,
    pub epoch: u64,
    pub creation_time: u64,
}

impl PermanentInfo {
    pub fn signed_blob(&self) -> SignedBlob {
        SignedBlob {
            info: self.data.clone(),
            sig: self.sig.clone(),
        }
    }
}

pub fn build_permanent_info(
    keys: &PeerKeySet,
    machine_id: &str,
    model_id: &str,
    epoch: u64,
    creation_time: u64,
) -> PermanentInfo {
    let data = serialize_permanent_info_data(
        &keys.signing.public_spki(),
        &keys.encryption.public_spki(),
        machine_id,
        model_id,
        epoch,
        creation_time,
    );
    let sig = keys
        .signing
        .sign_sha384(&prefixed_data(&data, PERMANENT_INFO_SIG_TYPE));
    let peer_id = derive_peer_id(&data, &sig);
    PermanentInfo {
        peer_id,
        data,
        sig,
        machine_id: machine_id.to_owned(),
        model_id: model_id.to_owned(),
        epoch,
        creation_time,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn serialize_stable_info_data(
    clock: u64,
    frozen_policy_version: u64,
    frozen_policy_hash: &str,
    flexible_policy_version: u64,
    flexible_policy_hash: &str,
    device_name: &str,
    serial_number: &str,
    os_version: &str,
    user_controllable_views: u64,
    supports_repudiation: bool,
) -> Vec<u8> {
    let mut w = Writer::new()
        .uint64(1, clock)
        .uint64(2, frozen_policy_version)
        .string(3, frozen_policy_hash)
        .string(5, os_version)
        .string(6, device_name)
        .string(9, serial_number)
        .uint64(10, flexible_policy_version)
        .string(11, flexible_policy_hash)
        .uint64(12, user_controllable_views);
    if supports_repudiation {
        w = w.bool(19, true);
    }
    w.finish()
}

#[derive(Clone, Debug)]
pub struct StableInfo {
    pub data: Vec<u8>,
    pub sig: Vec<u8>,
    pub clock: u64,
    pub frozen_policy_version: u64,
    pub flexible_policy_version: u64,
}

impl StableInfo {
    pub fn signed_blob(&self) -> SignedBlob {
        SignedBlob {
            info: self.data.clone(),
            sig: self.sig.clone(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_stable_info(
    keys: &PeerKeySet,
    clock: u64,
    frozen_policy_version: u64,
    frozen_policy_hash: &str,
    flexible_policy_version: u64,
    flexible_policy_hash: &str,
    device_name: &str,
    serial_number: &str,
    os_version: &str,
    user_controllable_views: u64,
    supports_repudiation: bool,
) -> StableInfo {
    let data = serialize_stable_info_data(
        clock,
        frozen_policy_version,
        frozen_policy_hash,
        flexible_policy_version,
        flexible_policy_hash,
        device_name,
        serial_number,
        os_version,
        user_controllable_views,
        supports_repudiation,
    );
    let sig = keys
        .signing
        .sign_sha384(&prefixed_data(&data, STABLE_INFO_SIG_TYPE));
    StableInfo {
        data,
        sig,
        clock,
        frozen_policy_version,
        flexible_policy_version,
    }
}

#[derive(Clone, Debug, Default)]
pub struct ParsedStableInfo {
    pub clock: u64,
    pub frozen_policy_version: u64,
    pub frozen_policy_hash: String,
    pub os_version: String,
    pub device_name: String,
    pub serial_number: String,
    pub flexible_policy_version: u64,
    pub flexible_policy_hash: String,
    pub user_controllable_views: u64,
}

pub fn parse_stable_info_data(data: &[u8]) -> Result<ParsedStableInfo> {
    let f = decode_fields(data)?;
    Ok(ParsedStableInfo {
        clock: first_varint(&f, 1).unwrap_or(0),
        frozen_policy_version: first_varint(&f, 2).unwrap_or(0),
        frozen_policy_hash: first_str(&f, 3).unwrap_or_default(),
        os_version: first_str(&f, 5).unwrap_or_default(),
        device_name: first_str(&f, 6).unwrap_or_default(),
        serial_number: first_str(&f, 9).unwrap_or_default(),
        flexible_policy_version: first_varint(&f, 10).unwrap_or(0),
        flexible_policy_hash: first_str(&f, 11).unwrap_or_default(),
        user_controllable_views: first_varint(&f, 12).unwrap_or(0),
    })
}

pub fn serialize_dynamic_info_data(
    clock: u64,
    included_peer_ids: &[String],
    excluded_peer_ids: &[String],
    preapprovals: &[String],
) -> Vec<u8> {
    let mut w = Writer::new().uint64(1, clock);
    for p in included_peer_ids {
        w = w.string(2, p);
    }
    for p in excluded_peer_ids {
        w = w.string(3, p);
    }
    for p in preapprovals {
        w = w.string(5, p);
    }
    w.finish()
}

#[derive(Clone, Debug)]
pub struct DynamicInfo {
    pub data: Vec<u8>,
    pub sig: Vec<u8>,
    pub clock: u64,
    pub included_peer_ids: Vec<String>,
    pub excluded_peer_ids: Vec<String>,
}

impl DynamicInfo {
    pub fn signed_blob(&self) -> SignedBlob {
        SignedBlob {
            info: self.data.clone(),
            sig: self.sig.clone(),
        }
    }
}

pub fn build_dynamic_info(
    keys: &PeerKeySet,
    clock: u64,
    included_peer_ids: &[String],
    excluded_peer_ids: &[String],
    preapprovals: &[String],
) -> DynamicInfo {
    let data = serialize_dynamic_info_data(clock, included_peer_ids, excluded_peer_ids, preapprovals);
    let sig = keys
        .signing
        .sign_sha384(&prefixed_data(&data, DYNAMIC_INFO_SIG_TYPE));
    DynamicInfo {
        data,
        sig,
        clock,
        included_peer_ids: included_peer_ids.to_vec(),
        excluded_peer_ids: excluded_peer_ids.to_vec(),
    }
}

#[derive(Clone, Debug, Default)]
pub struct ParsedDynamicInfo {
    pub clock: u64,
    pub included: Vec<String>,
    pub excluded: Vec<String>,
}

pub fn parse_dynamic_info_data(data: &[u8]) -> Result<ParsedDynamicInfo> {
    let f = decode_fields(data)?;
    Ok(ParsedDynamicInfo {
        clock: first_varint(&f, 1).unwrap_or(0),
        included: all_bytes(&f, 2)
            .into_iter()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect(),
        excluded: all_bytes(&f, 3)
            .into_iter()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect(),
    })
}
