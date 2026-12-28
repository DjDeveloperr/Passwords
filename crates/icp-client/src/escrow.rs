//! Apple Escrow Proxy client (`GETRECORDS` + strictly gated `SRP_INIT` / `RECOVER`).
//!
//! # Safety Guard
//! `try_recover_escrow` consumes one of Apple's ~10 irreversible escrow attempts
//! (the 10th failed passcode destroys the record permanently). It refuses to run
//! unless `confirm_irreversible == true` is passed explicitly.

use aes::Aes128;
use aes::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, Nonce, aead::Aead};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use icp_crypto::escrow::EscrowSrpClient;
use pbkdf2::pbkdf2_hmac;
use plist::{Dictionary, Value as PlistValue};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::anisette::AnisetteClient;
use crate::apple_tls::build_apple_client;
use crate::gsa::to_header_map;
use crate::{ClientError, Result};

type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

const USER_ACTION: &str = "com.apple.sbd: escrow recovery";
const ESCROW_USER_AGENT: &str = "com.apple.sbd/638.100.48 com.apple.iCloudHelper/282";
const ESCROW_SERVICE_IDENTITY: &str = "com.apple.AuthKit/1 (com.apple.sbd/638.100.48)";

#[derive(Debug, Clone)]
pub struct EscrowRecordMeta {
    pub label: String,
    pub meta: Dictionary,
}

pub struct EscrowClient<'a> {
    host: String,
    email: String,
    pet: String,
    anisette: &'a AnisetteClient,
}

impl<'a> EscrowClient<'a> {
    pub fn new(
        host: impl Into<String>,
        email: impl Into<String>,
        pet: impl Into<String>,
        anisette: &'a AnisetteClient,
    ) -> Self {
        Self {
            host: host.into().trim_end_matches('/').to_string(),
            email: email.into(),
            pet: pet.into(),
            anisette,
        }
    }

    async fn invoke(&self, command_slug: &str, request: Dictionary) -> Result<Dictionary> {
        let mut body = Vec::new();
        plist::to_writer_xml(&mut body, &PlistValue::Dictionary(request))?;

        let mut hdrs = self.anisette.headers().await?;
        hdrs.insert("User-Agent".into(), ESCROW_USER_AGENT.into());
        hdrs.insert("Accept".into(), "*/*".into());
        hdrs.insert("Accept-Language".into(), "en-US,en;q=0.9".into());
        hdrs.insert("X-Apple-I-Locale".into(), "en_US".into());
        hdrs.insert("x-apple-i-device-type".into(), "1".into());
        hdrs.insert("Content-Type".into(), "application/x-apple-plst".into());
        hdrs.insert(
            "X-Mme-Client-Info".into(),
            self.anisette
                .service_client_info(ESCROW_SERVICE_IDENTITY)
                .await?,
        );
        hdrs.insert(
            "Authorization".into(),
            format!("Basic {}", B64.encode(format!("{}:{}", self.email, self.pet))),
        );

        let client = build_apple_client(30)?;
        let url = format!("{}/escrowproxy/api/{command_slug}", self.host);
        let resp = client
            .post(&url)
            .headers(to_header_map(&hdrs)?)
            .body(body)
            .send()
            .await?;
        let status = resp.status();
        let bytes = resp.bytes().await?;
        let data = plist::from_bytes::<PlistValue>(&bytes)?
            .into_dictionary()
            .ok_or_else(|| ClientError::Escrow(format!("escrowproxy/{command_slug} non-dict")))?;
        if !status.is_success() {
            return Err(ClientError::Escrow(format!(
                "escrowproxy/{command_slug} HTTP {status}: {data:?}"
            )));
        }
        Ok(data)
    }

    fn build_request(
        command_slug: &str,
        label: &str,
        txn: &str,
        blob_b64: Option<String>,
    ) -> Dictionary {
        let cmd_name = match command_slug {
            "srp_init" => "SRP_INIT",
            "recover" => "RECOVER",
            "get_records" => "GETRECORDS",
            "get_club_cert" => "GETCLUB",
            "enroll" => "ENROLL",
            "delete" => "DELETE",
            other => other,
        };
        let mut req = Dictionary::new();
        req.insert("command".into(), PlistValue::String(cmd_name.into()));
        req.insert("label".into(), PlistValue::String(label.into()));
        req.insert("transactionUUID".into(), PlistValue::String(txn.into()));
        req.insert("userActionLabel".into(), PlistValue::String(USER_ACTION.into()));
        req.insert("version".into(), PlistValue::Integer(1.into()));
        if let Some(blob) = blob_b64 {
            req.insert("blob".into(), PlistValue::String(blob));
        }
        req
    }

    /// Non-destructive `GETRECORDS` — lists backed-up devices without spending any attempt.
    pub async fn list_records(&self, label: &str) -> Result<Vec<EscrowRecordMeta>> {
        let txn = uuid::Uuid::new_v4().to_string().to_uppercase();
        let req = Self::build_request("get_records", label, &txn, None);
        let resp = self.invoke("get_records", req).await?;

        let entries = resp
            .get("metadataList")
            .or_else(|| resp.get("metadata_list"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let Some(dict) = entry.as_dictionary() else {
                continue;
            };
            let rec_label = dict
                .get("label")
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .to_string();
            let meta = dict
                .get("metadata")
                .and_then(|v| v.as_string())
                .and_then(|b64| B64.decode(b64).ok())
                .and_then(|raw| plist::from_bytes::<PlistValue>(&raw).ok())
                .and_then(|v| v.into_dictionary())
                .unwrap_or_default();
            out.push(EscrowRecordMeta {
                label: rec_label,
                meta,
            });
        }
        Ok(out)
    }

    /// Run full SRP escrow recovery and return `BottledPeerEntropy`.
    ///
    /// **IRREVERSIBLE**: consumes 1 of ~10 attempts. Refuses unless `confirm_irreversible == true`.
    pub async fn try_recover_escrow(
        &self,
        label: &str,
        passcode: &[u8],
        confirm_irreversible: bool,
    ) -> Result<Vec<u8>> {
        if !confirm_irreversible {
            return Err(ClientError::Escrow(
                "REFUSED: try_recover_escrow consumes one of 10 irreversible escrow attempts; \
                 confirm_irreversible=true is required"
                    .into(),
            ));
        }

        let txn = uuid::Uuid::new_v4().to_string().to_uppercase();
        let srp = EscrowSrpClient::new();
        let a_pub = srp.public_a();

        // 1) srp_init
        let init_req = Self::build_request("srp_init", label, &txn, Some(B64.encode(&a_pub)));
        let init = self.invoke("srp_init", init_req).await?;
        let dsid = init
            .get("dsid")
            .and_then(|v| v.as_string())
            .ok_or_else(|| ClientError::Escrow("srp_init missing dsid".into()))?;
        let club_type_id = init
            .get("clubTypeID")
            .and_then(|v| v.as_signed_integer())
            .unwrap_or(0);
        let init_blob = init
            .get("respBlob")
            .and_then(|v| v.as_string())
            .and_then(|s| B64.decode(s).ok())
            .ok_or_else(|| ClientError::Escrow("srp_init missing respBlob".into()))?;
        let (header, sections) = unpack_kv_message(&init_blob, 24, 3)?;
        let (id_section, salt, b_pub) = (&sections[0], &sections[1], &sections[2]);

        // 2) SRP-6a derive (M1, K)
        let (m1, mut k_key) = srp.process(dsid.as_bytes(), passcode, salt, b_pub)?;

        // 3) recover
        let ver: u32 = if club_type_id == 1 { 2 } else { 0 };
        let mut hdr = header.to_vec();
        hdr[0..4].copy_from_slice(&165u32.to_be_bytes());
        hdr[4..8].copy_from_slice(&ver.to_be_bytes());
        let mut payload = pack_kv_header(&hdr);
        append_kv_section_sized(&mut payload, id_section, 20);
        append_kv_section(&mut payload, &m1);

        let rec_req = Self::build_request("recover", label, &txn, Some(B64.encode(&payload)));
        let rec = self.invoke("recover", rec_req).await?;
        let rec_blob = rec
            .get("respBlob")
            .and_then(|v| v.as_string())
            .and_then(|s| B64.decode(s).ok())
            .ok_or_else(|| ClientError::Escrow("recover missing respBlob".into()))?;

        // 4) verify M2 + decrypt outer layer
        let hdr_len = if club_type_id == 1 { 40 } else { 24 };
        let (h, payloads) = unpack_kv_message(&rec_blob, hdr_len, 3)?;
        let expected_m2 = EscrowSrpClient::server_proof(&a_pub, &m1, &k_key);
        if payloads[0].as_slice() != expected_m2.as_slice() {
            k_key.zeroize();
            return Err(ClientError::Escrow(
                "escrowproxy server proof (M2) mismatch".into(),
            ));
        }

        let version = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
        let inner = match version {
            0 => aes_cbc_decrypt(&k_key, &payloads[1], &payloads[2])?,
            2 => aes_gcm_decrypt(&k_key, &payloads[1], &payloads[2])?,
            other => {
                k_key.zeroize();
                return Err(ClientError::Escrow(format!(
                    "unsupported escrow record version {other}"
                )));
            }
        };
        k_key.zeroize();

        // 5) PBKDF2(passcode) -> AES-128-CBC -> EscrowBottle plist
        let (ih, ipayloads) = unpack_kv_message(&inner, 16, 6)?;
        let rounds = u32::from_be_bytes([ih[8], ih[9], ih[10], ih[11]]);
        let salt2 = &ipayloads[1];
        if salt2.len() < 16 {
            return Err(ClientError::Escrow("escrow salt2 shorter than 16 bytes".into()));
        }
        let mut derived = [0u8; 16];
        pbkdf2_hmac::<Sha256>(passcode, salt2, rounds, &mut derived);
        let bottle_plist = aes_cbc_decrypt(&derived, &salt2[..16], &ipayloads[3])?;
        derived.zeroize();

        let bottle = plist::from_bytes::<PlistValue>(&bottle_plist)?
            .into_dictionary()
            .ok_or_else(|| ClientError::Escrow("EscrowBottle plist is not a dictionary".into()))?;
        let entropy = bottle
            .get("BottledPeerEntropy")
            .and_then(|v| v.as_data())
            .ok_or_else(|| ClientError::Escrow("EscrowBottle missing BottledPeerEntropy".into()))?;
        Ok(entropy.to_vec())
    }
}

fn unpack_kv_message(buf: &[u8], header_len: usize, num_sections: usize) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
    if buf.len() < header_len {
        return Err(ClientError::Escrow("truncated KeyVaultMessage header".into()));
    }
    let header = buf[..header_len].to_vec();
    let mut pos = header_len;
    let mut sections = Vec::with_capacity(num_sections);
    for _ in 0..num_sections {
        if pos + 4 > buf.len() {
            return Err(ClientError::Escrow("truncated KeyVaultMessage section length".into()));
        }
        let len = u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + len > buf.len() {
            return Err(ClientError::Escrow("truncated KeyVaultMessage section payload".into()));
        }
        sections.push(buf[pos..pos + len].to_vec());
        pos += len;
    }
    Ok((header, sections))
}

fn pack_kv_header(hdr: &[u8]) -> Vec<u8> {
    hdr.to_vec()
}

fn append_kv_section(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

fn append_kv_section_sized(buf: &mut Vec<u8>, data: &[u8], size: usize) {
    buf.extend_from_slice(&(size as u32).to_be_bytes());
    let copy_len = data.len().min(size);
    buf.extend_from_slice(&data[..copy_len]);
    if copy_len < size {
        buf.extend(std::iter::repeat_n(0u8, size - copy_len));
    }
}

fn aes_cbc_decrypt(key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    if iv.len() != 16 {
        return Err(ClientError::Escrow(format!("invalid AES-CBC IV len {}", iv.len())));
    }
    match key.len() {
        16 => Aes128CbcDec::new_from_slices(key, iv)
            .map_err(|e| ClientError::Escrow(format!("aes128-cbc init: {e}")))?
            .decrypt_padded_vec_mut::<Pkcs7>(ct)
            .map_err(|e| ClientError::Escrow(format!("aes128-cbc decrypt: {e}"))),
        32 => Aes256CbcDec::new_from_slices(key, iv)
            .map_err(|e| ClientError::Escrow(format!("aes256-cbc init: {e}")))?
            .decrypt_padded_vec_mut::<Pkcs7>(ct)
            .map_err(|e| ClientError::Escrow(format!("aes256-cbc decrypt: {e}"))),
        n => Err(ClientError::Escrow(format!("unsupported AES key len {n}"))),
    }
}

fn aes_gcm_decrypt(key: &[u8], nonce: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    if nonce.len() != 12 {
        return Err(ClientError::Escrow(format!("invalid AES-GCM nonce len {}", nonce.len())));
    }
    let n = Nonce::from_slice(nonce);
    match key.len() {
        16 => Aes128Gcm::new_from_slice(key)
            .map_err(|e| ClientError::Escrow(format!("aes128-gcm init: {e}")))?
            .decrypt(n, ct)
            .map_err(|_| ClientError::Escrow("aes128-gcm decrypt failed".into())),
        32 => Aes256Gcm::new_from_slice(key)
            .map_err(|e| ClientError::Escrow(format!("aes256-gcm init: {e}")))?
            .decrypt(n, ct)
            .map_err(|_| ClientError::Escrow("aes256-gcm decrypt failed".into())),
        n => Err(ClientError::Escrow(format!("unsupported AES-GCM key len {n}"))),
    }
}
