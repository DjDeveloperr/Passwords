//! Apple Escrow Proxy client (`GETRECORDS` + strictly gated `SRP_INIT` / `RECOVER`).
//!
//! # Safety Guard
//! `try_recover_escrow` consumes one of Apple's ~10 irreversible escrow attempts
//! (the 10th failed passcode destroys the record permanently). It refuses to run
//! unless `confirm_irreversible == true` is passed explicitly.

use aes::cipher::{BlockDecryptMut, KeyIvInit, block_padding::NoPadding};
use aes::{Aes128, Aes256};
use aes_gcm::{
    AesGcm, KeyInit, Nonce,
    aead::{
        Aead,
        consts::{U12, U16, U32},
    },
};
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
type Aes256CbcDec = cbc::Decryptor<Aes256>;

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
        hdrs.remove("X-MMe-Client-Info");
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
        if !status.is_success() {
            let detail = plist::from_bytes::<PlistValue>(&bytes)
                .ok()
                .and_then(|v| v.into_dictionary())
                .map(|d| format_escrow_error(&d))
                .unwrap_or_else(|| {
                    String::from_utf8_lossy(&bytes)
                        .chars()
                        .take(240)
                        .collect()
                });
            return Err(ClientError::Escrow(format!(
                "escrowproxy/{command_slug} HTTP {status}: {detail}"
            )));
        }
        let data = plist::from_bytes::<PlistValue>(&bytes)?
            .into_dictionary()
            .ok_or_else(|| ClientError::Escrow(format!("escrowproxy/{command_slug} non-dict")))?;
        if let Some(st) = data.get("status").and_then(|v| v.as_signed_integer())
            && st != 0
        {
            return Err(ClientError::Escrow(format!(
                "escrowproxy/{command_slug} failed (status {st}): {}",
                format_escrow_error(&data)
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
                .and_then(plist_bytes_or_b64)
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
            .and_then(plist_string_or_int)
            .ok_or_else(|| ClientError::Escrow("srp_init missing dsid".into()))?;
        let club_type_id = init
            .get("clubTypeID")
            .and_then(|v| v.as_signed_integer())
            .unwrap_or(0);
        let init_blob = init
            .get("respBlob")
            .and_then(plist_bytes_or_b64)
            .ok_or_else(|| {
                ClientError::Escrow(format!(
                    "srp_init missing respBlob: {}",
                    format_escrow_error(&init)
                ))
            })?;
        let (header, sections) = unpack_kv_message(&init_blob, 24, 3)?;
        let (id_section, salt, b_pub) = (&sections[0], &sections[1], &sections[2]);

        // 2) SRP-6a derive (M1, K)
        let (m1, mut k_key) = srp.process(dsid.as_bytes(), passcode, salt, b_pub)?;

        // 3) recover
        let ver: u32 = if club_type_id == 1 { 2 } else { 0 };
        let mut hdr = header.to_vec();
        hdr[0..4].copy_from_slice(&165u32.to_be_bytes());
        hdr[4..8].copy_from_slice(&ver.to_be_bytes());
        let mut msg = KeyVaultMessage::new(hdr);
        msg.section_sized(id_section, 20)?;
        msg.section(&m1);
        let payload = msg.pack();

        let rec_req = Self::build_request("recover", label, &txn, Some(B64.encode(&payload)));
        let rec = self.invoke("recover", rec_req).await?;
        let rec_blob = rec
            .get("respBlob")
            .and_then(plist_bytes_or_b64)
            .ok_or_else(|| {
                ClientError::Escrow(format!(
                    "recover missing respBlob: {}",
                    format_escrow_error(&rec)
                ))
            })?;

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
        if rounds == 0 {
            return Err(ClientError::Escrow("escrow PBKDF2 rounds is zero".into()));
        }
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

/// KeyVaultMessage wire builder matching Apple's escrowproxy binary framing:
/// `total_len: u32 BE | header | (section_count + 1) u32 BE offsets | body`
/// where each section in `body` is `len: u32 BE | data` (optionally padded to a fixed slot size).
pub struct KeyVaultMessage {
    header: Vec<u8>,
    sections: Vec<Vec<u8>>,
}

impl KeyVaultMessage {
    pub fn new(header: Vec<u8>) -> Self {
        Self {
            header,
            sections: Vec::new(),
        }
    }

    pub fn section(&mut self, data: &[u8]) {
        let mut s = Vec::with_capacity(4 + data.len());
        s.extend_from_slice(&(data.len() as u32).to_be_bytes());
        s.extend_from_slice(data);
        self.sections.push(s);
    }

    pub fn section_sized(&mut self, data: &[u8], slot_size: usize) -> Result<()> {
        let total = 4 + data.len();
        if total > slot_size {
            return Err(ClientError::Escrow(format!(
                "KeyVaultMessage section slot {slot_size} < actual {total}"
            )));
        }
        let mut s = Vec::with_capacity(slot_size);
        s.extend_from_slice(&(data.len() as u32).to_be_bytes());
        s.extend_from_slice(data);
        s.resize(slot_size, 0);
        self.sections.push(s);
        Ok(())
    }

    pub fn pack(&self) -> Vec<u8> {
        let mut body = Vec::new();
        let mut offsets = Vec::with_capacity(self.sections.len() + 1);
        for s in &self.sections {
            offsets.push(body.len() as u32);
            body.extend_from_slice(s);
        }
        offsets.push(body.len() as u32);

        let total_len = 4 + self.header.len() + offsets.len() * 4 + body.len();
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&(total_len as u32).to_be_bytes());
        out.extend_from_slice(&self.header);
        for off in offsets {
            out.extend_from_slice(&off.to_be_bytes());
        }
        out.extend_from_slice(&body);
        out
    }
}

/// Unpack a KeyVaultMessage: `total_len(4) | header(header_len) | (section_count+1) BE offsets | body`.
pub fn unpack_kv_message(
    buf: &[u8],
    header_len: usize,
    section_count: usize,
) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
    let total_header_size = 4 + header_len + (section_count + 1) * 4;
    if buf.len() < total_header_size {
        return Err(ClientError::Escrow(format!(
            "truncated KeyVaultMessage: {} < {total_header_size}",
            buf.len()
        )));
    }
    let header = buf[4..4 + header_len].to_vec();
    let offsets_start = 4 + header_len;
    let mut sections = Vec::with_capacity(section_count);
    for i in 0..section_count {
        let off_pos = offsets_start + i * 4;
        let offset = u32::from_be_bytes([
            buf[off_pos],
            buf[off_pos + 1],
            buf[off_pos + 2],
            buf[off_pos + 3],
        ]) as usize;
        let start = total_header_size.saturating_add(offset);
        if start + 4 > buf.len() {
            return Err(ClientError::Escrow(
                "truncated KeyVaultMessage section length".into(),
            ));
        }
        let len = u32::from_be_bytes([buf[start], buf[start + 1], buf[start + 2], buf[start + 3]])
            as usize;
        if start + 4 + len > buf.len() {
            return Err(ClientError::Escrow(
                "truncated KeyVaultMessage section payload".into(),
            ));
        }
        sections.push(buf[start + 4..start + 4 + len].to_vec());
    }
    Ok((header, sections))
}

fn aes_cbc_decrypt(key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    if iv.len() != 16 {
        return Err(ClientError::Escrow(format!("invalid AES-CBC IV len {}", iv.len())));
    }
    if ct.is_empty() || ct.len() % 16 != 0 {
        return Err(ClientError::Escrow(format!(
            "invalid AES-CBC ciphertext len {}",
            ct.len()
        )));
    }
    let mut out = match key.len() {
        16 => Aes128CbcDec::new_from_slices(key, iv)
            .map_err(|e| ClientError::Escrow(format!("aes128-cbc init: {e}")))?
            .decrypt_padded_vec_mut::<NoPadding>(ct)
            .map_err(|e| ClientError::Escrow(format!("aes128-cbc decrypt: {e}")))?,
        32 => Aes256CbcDec::new_from_slices(key, iv)
            .map_err(|e| ClientError::Escrow(format!("aes256-cbc init: {e}")))?
            .decrypt_padded_vec_mut::<NoPadding>(ct)
            .map_err(|e| ClientError::Escrow(format!("aes256-cbc decrypt: {e}")))?,
        n => return Err(ClientError::Escrow(format!("unsupported AES key len {n}"))),
    };
    if let Some(&pad) = out.last() {
        let pad_len = pad as usize;
        if (1..=16).contains(&pad_len)
            && out.len() >= pad_len
            && out[out.len() - pad_len..].iter().all(|&b| b == pad)
        {
            out.truncate(out.len() - pad_len);
        }
    }
    Ok(out)
}

fn aes_gcm_decrypt(key: &[u8], nonce: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    match (key.len(), nonce.len()) {
        (16, 12) => AesGcm::<Aes128, U12>::new_from_slice(key)
            .map_err(|e| ClientError::Escrow(format!("aes128-gcm init: {e}")))?
            .decrypt(Nonce::from_slice(nonce), ct)
            .map_err(|_| ClientError::Escrow("aes128-gcm decrypt failed".into())),
        (16, 16) => AesGcm::<Aes128, U16>::new_from_slice(key)
            .map_err(|e| ClientError::Escrow(format!("aes128-gcm init: {e}")))?
            .decrypt(Nonce::from_slice(nonce), ct)
            .map_err(|_| ClientError::Escrow("aes128-gcm decrypt failed".into())),
        (16, 32) => AesGcm::<Aes128, U32>::new_from_slice(key)
            .map_err(|e| ClientError::Escrow(format!("aes128-gcm init: {e}")))?
            .decrypt(Nonce::from_slice(nonce), ct)
            .map_err(|_| ClientError::Escrow("aes128-gcm decrypt failed".into())),
        (32, 12) => AesGcm::<Aes256, U12>::new_from_slice(key)
            .map_err(|e| ClientError::Escrow(format!("aes256-gcm init: {e}")))?
            .decrypt(Nonce::from_slice(nonce), ct)
            .map_err(|_| ClientError::Escrow("aes256-gcm decrypt failed".into())),
        (32, 16) => AesGcm::<Aes256, U16>::new_from_slice(key)
            .map_err(|e| ClientError::Escrow(format!("aes256-gcm init: {e}")))?
            .decrypt(Nonce::from_slice(nonce), ct)
            .map_err(|_| ClientError::Escrow("aes256-gcm decrypt failed".into())),
        (32, 32) => AesGcm::<Aes256, U32>::new_from_slice(key)
            .map_err(|e| ClientError::Escrow(format!("aes256-gcm init: {e}")))?
            .decrypt(Nonce::from_slice(nonce), ct)
            .map_err(|_| ClientError::Escrow("aes256-gcm decrypt failed".into())),
        (k, n) => Err(ClientError::Escrow(format!(
            "unsupported AES-GCM key/nonce len {k}/{n}"
        ))),
    }
}

fn plist_bytes_or_b64(v: &PlistValue) -> Option<Vec<u8>> {
    if let Some(b) = v.as_data() {
        Some(b.to_vec())
    } else {
        v.as_string().and_then(|s| B64.decode(s.trim()).ok())
    }
}

fn plist_string_or_int(v: &PlistValue) -> Option<String> {
    if let Some(s) = v.as_string() {
        Some(s.to_string())
    } else if let Some(n) = v.as_signed_integer() {
        Some(n.to_string())
    } else {
        v.as_unsigned_integer().map(|n| n.to_string())
    }
}

fn format_escrow_error(d: &Dictionary) -> String {
    let mut parts = Vec::new();
    if let Some(msg) = d.get("errorMessage").and_then(|v| v.as_string())
        && !msg.is_empty()
    {
        parts.push(msg.to_string());
    }
    if let Some(code) = d.get("errorCode").and_then(plist_string_or_int) {
        parts.push(format!("code={code}"));
    }
    if let Some(rem) = d.get("triesRemaining").and_then(plist_string_or_int) {
        parts.push(format!("attempts_remaining={rem}"));
    }
    if parts.is_empty() {
        format!("{d:?}")
    } else {
        parts.join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{BlockEncryptMut, block_padding::Pkcs7};
    use num_bigint::BigUint;
    use num_traits::Num;
    use sha2::Digest;

    const SRP_N_2048_HEX: &str = "\
AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050\
A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50\
E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8\
55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B\
CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748\
544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6\
AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6\
94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73";
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    type Aes128CbcEnc = cbc::Encryptor<Aes128>;
    type Aes256CbcEnc = cbc::Encryptor<Aes256>;

    fn pad_256(v: &BigUint) -> Vec<u8> {
        let raw = v.to_bytes_be();
        let mut out = vec![0u8; 256 - raw.len()];
        out.extend_from_slice(&raw);
        out
    }

    fn h256(parts: &[&[u8]]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for p in parts {
            hasher.update(p);
        }
        hasher.finalize().into()
    }

    /// Minimal local HTTP/1.1 mock Anisette + EscrowProxy server (100% offline).
    async fn spawn_mock_escrow_and_anisette(
        club_type_id: i64,
        expected_passcode: &'static [u8],
        entropy: Vec<u8>,
    ) -> (String, String) {
        // 1) Mock Anisette server
        let ani_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ani_addr = ani_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = ani_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.starts_with("GET /v3/client_info") {
                        r#"{"client_info":"<MacBookPro18,1> <macOS;14.5;23F79> <com.apple.AuthKit/1 (com.apple.akd/1.0)>","user_agent":"akd/1.0"}"#
                    } else {
                        r#"{"X-Apple-I-MD":"AAAA","X-Apple-I-MD-M":"BBBB","X-Apple-I-MD-RINFO":"17106176","X-Apple-I-MD-LU":"0000","X-Apple-I-SRL-NO":"0","X-Mme-Device-Id":"DEV-1","X-Apple-I-Client-Time":"2026-01-01T00:00:00Z","X-Apple-I-TimeZone":"UTC","X-Apple-Locale":"en_US"}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        // 2) Mock EscrowProxy server implementing full Apple SRP-6a + KeyVaultMessage framing
        struct SrpSession {
            a_pub: Vec<u8>,
            b_priv: BigUint,
            b_pub: BigUint,
            salt: Vec<u8>,
            id_section: Vec<u8>,
            dsid: String,
        }
        let srp_state: Arc<Mutex<Option<SrpSession>>> = Arc::new(Mutex::new(None));
        let esc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let esc_addr = esc_listener.local_addr().unwrap();
        let entropy = Arc::new(entropy);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = esc_listener.accept().await {
                let srp_state = Arc::clone(&srp_state);
                let entropy = Arc::clone(&entropy);
                tokio::spawn(async move {
                    // Read full HTTP/1.1 request (headers + Content-Length body)
                    let mut raw = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let hdr_str = String::from_utf8_lossy(&raw[..header_end]).to_string();
                    let content_len = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while raw.len() < header_end + content_len {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                    }
                    let body = &raw[header_end..header_end + content_len];

                    // Verify exact Apple escrowproxy headers
                    let hdr_lower = hdr_str.to_lowercase();
                    assert!(
                        hdr_lower.contains("content-type: application/x-apple-plst"),
                        "missing application/x-apple-plst: {hdr_str}"
                    );
                    assert!(
                        hdr_lower.contains("authorization: basic "),
                        "missing Basic auth: {hdr_str}"
                    );
                    assert!(
                        hdr_lower.contains("x-mme-client-info: "),
                        "missing X-Mme-Client-Info: {hdr_str}"
                    );

                    let req_dict = plist::from_bytes::<PlistValue>(body)
                        .unwrap()
                        .into_dictionary()
                        .unwrap();
                    let cmd = req_dict.get("command").and_then(|v| v.as_string()).unwrap();

                    let n_mod = BigUint::from_str_radix(SRP_N_2048_HEX, 16).unwrap();
                    let g = BigUint::from(2u32);
                    let k = BigUint::from_bytes_be(&h256(&[&pad_256(&n_mod), &pad_256(&g)]));

                    let mut resp_dict = Dictionary::new();
                    if cmd == "SRP_INIT" {
                        assert!(hdr_str.starts_with("POST /escrowproxy/api/srp_init "));
                        let a_pub = B64
                            .decode(req_dict.get("blob").unwrap().as_string().unwrap())
                            .unwrap();
                        let dsid = "1234567890".to_string();
                        let salt = vec![0x77u8; 16];
                        let id_section = b"RECORD-ID-01".to_vec();

                        let inner = h256(&[dsid.as_bytes(), b":", expected_passcode]);
                        let x = BigUint::from_bytes_be(&h256(&[&salt, &inner]));
                        let v = g.modpow(&x, &n_mod);
                        let b_priv = BigUint::from_bytes_be(&[0x5Au8; 32]);
                        let b_pub = ((&k * &v) + g.modpow(&b_priv, &n_mod)) % &n_mod;

                        let mut kv = KeyVaultMessage::new(vec![0u8; 24]);
                        kv.section(&id_section);
                        kv.section(&salt);
                        kv.section(&b_pub.to_bytes_be());

                        *srp_state.lock().await = Some(SrpSession {
                            a_pub,
                            b_priv,
                            b_pub,
                            salt,
                            id_section,
                            dsid: dsid.clone(),
                        });

                        resp_dict.insert("status".into(), PlistValue::Integer(0.into()));
                        resp_dict.insert("dsid".into(), PlistValue::String(dsid));
                        resp_dict.insert("clubTypeID".into(), PlistValue::Integer(club_type_id.into()));
                        resp_dict.insert("respBlob".into(), PlistValue::String(B64.encode(kv.pack())));
                    } else if cmd == "RECOVER" {
                        assert!(hdr_str.starts_with("POST /escrowproxy/api/recover "));
                        let sess = srp_state.lock().await.take().unwrap();
                        let req_blob = B64
                            .decode(req_dict.get("blob").unwrap().as_string().unwrap())
                            .unwrap();
                        // Verify client packed KeyVaultMessage with exact 24-byte header,
                        // magic=165, version=(2 if clubTypeID==1 else 0), 20-byte id slot, and M1.
                        let (req_hdr, req_secs) = unpack_kv_message(&req_blob, 24, 2).unwrap();
                        assert_eq!(u32::from_be_bytes(req_hdr[0..4].try_into().unwrap()), 165);
                        let expected_ver: u32 = if club_type_id == 1 { 2 } else { 0 };
                        assert_eq!(
                            u32::from_be_bytes(req_hdr[4..8].try_into().unwrap()),
                            expected_ver
                        );
                        assert_eq!(req_secs[0], sess.id_section);
                        let client_m1 = &req_secs[1];

                        // Server-side SRP-6a verification
                        let a_big = BigUint::from_bytes_be(&sess.a_pub);
                        let u = BigUint::from_bytes_be(&h256(&[
                            &a_big.to_bytes_be(),
                            &sess.b_pub.to_bytes_be(),
                        ]));
                        let inner_h = h256(&[sess.dsid.as_bytes(), b":", expected_passcode]);
                        let x = BigUint::from_bytes_be(&h256(&[&sess.salt, &inner_h]));
                        let v = g.modpow(&x, &n_mod);
                        let s = ((&a_big * v.modpow(&u, &n_mod)) % &n_mod)
                            .modpow(&sess.b_priv, &n_mod);
                        let k_sess = h256(&[&s.to_bytes_be()]);

                        let hn = h256(&[&pad_256(&n_mod)]);
                        let hg = h256(&[&pad_256(&g)]);
                        let mut h_ng = [0u8; 32];
                        for i in 0..32 {
                            h_ng[i] = hn[i] ^ hg[i];
                        }
                        let hi = h256(&[sess.dsid.as_bytes()]);
                        let expected_m1 = h256(&[
                            &h_ng,
                            &hi,
                            &sess.salt,
                            &a_big.to_bytes_be(),
                            &sess.b_pub.to_bytes_be(),
                            &k_sess,
                        ]);

                        if client_m1.as_slice() != expected_m1.as_slice() {
                            resp_dict.insert("status".into(), PlistValue::Integer(1.into()));
                            resp_dict.insert("errorCode".into(), PlistValue::Integer(6002.into()));
                            resp_dict.insert(
                                "errorMessage".into(),
                                PlistValue::String("Incorrect passcode".into()),
                            );
                            resp_dict
                                .insert("triesRemaining".into(), PlistValue::Integer(9.into()));
                        } else {
                            let m2 = h256(&[&a_big.to_bytes_be(), &expected_m1, &k_sess]);

                            // Build EscrowBottle plist encrypted with PBKDF2(passcode, salt2, rounds)
                            let mut bottle_dict = Dictionary::new();
                            bottle_dict.insert(
                                "BottledPeerEntropy".into(),
                                PlistValue::Data(entropy.as_ref().clone()),
                            );
                            let mut bottle_xml = Vec::new();
                            plist::to_writer_xml(
                                &mut bottle_xml,
                                &PlistValue::Dictionary(bottle_dict),
                            )
                            .unwrap();

                            let salt2 = [0x44u8; 20];
                            let rounds: u32 = 1000;
                            let mut dk = [0u8; 16];
                            pbkdf2_hmac::<Sha256>(expected_passcode, &salt2, rounds, &mut dk);
                            let enc_bottle = Aes128CbcEnc::new_from_slices(&dk, &salt2[..16])
                                .unwrap()
                                .encrypt_padded_vec_mut::<Pkcs7>(&bottle_xml);

                            let mut inner_hdr = vec![0u8; 16];
                            inner_hdr[8..12].copy_from_slice(&rounds.to_be_bytes());
                            let mut inner_kv = KeyVaultMessage::new(inner_hdr);
                            inner_kv.section(b"meta");
                            inner_kv.section(&salt2);
                            inner_kv.section(b"unused");
                            inner_kv.section(&enc_bottle);
                            inner_kv.section(b"s4");
                            inner_kv.section(b"s5");
                            let inner_bytes = inner_kv.pack();

                            let (outer_hdr_len, version, outer_iv, outer_ct) = if club_type_id == 1
                            {
                                let iv = vec![0x99u8; 32];
                                let ct = AesGcm::<Aes256, U32>::new_from_slice(&k_sess)
                                    .unwrap()
                                    .encrypt(Nonce::from_slice(&iv), inner_bytes.as_slice())
                                    .unwrap();
                                (40usize, 2u32, iv, ct)
                            } else {
                                let iv = vec![0x88u8; 16];
                                let ct = Aes256CbcEnc::new_from_slices(&k_sess, &iv)
                                    .unwrap()
                                    .encrypt_padded_vec_mut::<Pkcs7>(&inner_bytes);
                                (24usize, 0u32, iv, ct)
                            };

                            let mut outer_hdr = vec![0u8; outer_hdr_len];
                            outer_hdr[4..8].copy_from_slice(&version.to_be_bytes());
                            let mut outer_kv = KeyVaultMessage::new(outer_hdr);
                            outer_kv.section(&m2);
                            outer_kv.section(&outer_iv);
                            outer_kv.section(&outer_ct);

                            resp_dict.insert("status".into(), PlistValue::Integer(0.into()));
                            resp_dict.insert(
                                "respBlob".into(),
                                PlistValue::String(B64.encode(outer_kv.pack())),
                            );
                        }
                    } else {
                        panic!("unexpected escrow command {cmd}");
                    }

                    let mut xml = Vec::new();
                    plist::to_writer_xml(&mut xml, &PlistValue::Dictionary(resp_dict)).unwrap();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-apple-plst\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        xml.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&xml).await;
                });
            }
        });

        (format!("http://{ani_addr}"), format!("http://{esc_addr}"))
    }

    #[test]
    fn key_vault_message_exact_wire_layout() {
        // Pinned byte-for-byte against Apple's KeyVaultMessage / Sank6 test_escrow_srp.py:
        // total_len(4) | header(4) | 3 offsets(12) | sec0(6) | sec1(7) = 33 (0x21)
        let mut msg = KeyVaultMessage::new(b"HHHH".to_vec());
        msg.section(b"AB");
        msg.section(b"CDE");
        let packed = msg.pack();
        let expected = hex::decode(
            "000000214848484800000000000000060000000d00000002414200000003434445",
        )
        .unwrap();
        assert_eq!(packed, expected);

        let (hdr, secs) = unpack_kv_message(&packed, 4, 2).unwrap();
        assert_eq!(hdr, b"HHHH");
        assert_eq!(secs, vec![b"AB".to_vec(), b"CDE".to_vec()]);
    }

    #[test]
    fn key_vault_message_section_sized_preserves_length_prefix() {
        let mut msg = KeyVaultMessage::new(vec![0u8; 24]);
        msg.section_sized(b"id", 20).unwrap();
        msg.section(b"proof");
        let packed = msg.pack();
        assert_eq!(
            u32::from_be_bytes([packed[0], packed[1], packed[2], packed[3]]) as usize,
            packed.len()
        );
        let (_, secs) = unpack_kv_message(&packed, 24, 2).unwrap();
        assert_eq!(secs[0], b"id");
        assert_eq!(secs[1], b"proof");
    }

    #[test]
    fn aes_gcm_supports_32_byte_iv() {
        let key = [0x42u8; 32];
        let iv = [0x11u8; 32];
        let plain = b"escrow bottle payload";
        let ct = AesGcm::<Aes256, U32>::new_from_slice(&key)
            .unwrap()
            .encrypt(Nonce::from_slice(&iv), plain.as_slice())
            .unwrap();
        let dec = aes_gcm_decrypt(&key, &iv, &ct).unwrap();
        assert_eq!(dec, plain);
    }

    #[tokio::test]
    async fn escrow_recovery_end_to_end_cbc_and_gcm_32_byte_iv() {
        let expected_entropy = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44];

        for club_type_id in [0i64, 1i64] {
            let (ani_url, esc_url) = spawn_mock_escrow_and_anisette(
                club_type_id,
                b"123456",
                expected_entropy.clone(),
            )
            .await;
            let anisette = AnisetteClient::new(&ani_url).unwrap();
            let client = EscrowClient::new(&esc_url, "user@icloud.com", "PET-TOKEN", &anisette);

            // Guard must refuse without confirm_irreversible=true
            assert!(
                client
                    .try_recover_escrow("com.apple.icdp.record.1", b"123456", false)
                    .await
                    .is_err()
            );

            // Full SRP_INIT -> RECOVER -> PBKDF2 -> BottledPeerEntropy recovery
            let recovered = client
                .try_recover_escrow("com.apple.icdp.record.1", b"123456", true)
                .await
                .unwrap();
            assert_eq!(recovered, expected_entropy);
        }
    }

    #[tokio::test]
    async fn escrow_recovery_surfaces_wrong_passcode_error() {
        let (ani_url, esc_url) =
            spawn_mock_escrow_and_anisette(1, b"correct-passcode", vec![0xAA; 32]).await;
        let anisette = AnisetteClient::new(&ani_url).unwrap();
        let client = EscrowClient::new(&esc_url, "user@icloud.com", "PET-TOKEN", &anisette);

        let err = client
            .try_recover_escrow("com.apple.icdp.record.1", b"wrong-passcode", true)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("Incorrect passcode") && err.contains("attempts_remaining=9"),
            "unexpected error: {err}"
        );
    }
}
