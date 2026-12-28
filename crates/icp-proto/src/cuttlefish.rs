//! Cuttlefish / Octagon wire protobuf messages.

use crate::Result;
use crate::codec::{Writer, all_bytes, decode_fields, first_bytes, first_str, first_varint};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedBlob {
    pub info: Vec<u8>,
    pub sig: Vec<u8>,
}

impl SignedBlob {
    pub fn encode(&self) -> Vec<u8> {
        encode_signed_info(&self.info, &self.sig)
    }

    pub fn parse(raw: &[u8]) -> Result<Self> {
        let (info, sig) = parse_signed_info(raw)?;
        Ok(Self { info, sig })
    }
}

pub fn encode_signed_info(info: &[u8], signature: &[u8]) -> Vec<u8> {
    Writer::new().bytes(1, info).bytes(2, signature).finish()
}

pub fn parse_signed_info(raw: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let f = decode_fields(raw)?;
    Ok((
        first_bytes(&f, 1).unwrap_or_default().to_vec(),
        first_bytes(&f, 2).unwrap_or_default().to_vec(),
    ))
}

#[derive(Clone, Debug)]
pub struct CuttlefishPeer {
    pub hash: String,
    pub permanent_info: Option<SignedBlob>,
    pub stable_info: Option<SignedBlob>,
    pub dynamic_info: Option<SignedBlob>,
    pub voucher: Option<SignedBlob>,
}

pub fn encode_cuttlefish_peer(
    peer_id: &str,
    permanent: &SignedBlob,
    stable: &SignedBlob,
    dynamic: &SignedBlob,
    voucher: Option<&SignedBlob>,
) -> Vec<u8> {
    let mut w = Writer::new()
        .string(1, peer_id)
        .message(2, permanent.encode())
        .message(3, stable.encode())
        .message(4, dynamic.encode());
    if let Some(v) = voucher {
        w = w.message(5, v.encode());
    }
    w.finish()
}

pub fn parse_cuttlefish_peer(raw: &[u8]) -> Result<CuttlefishPeer> {
    let f = decode_fields(raw)?;
    let parse_blob = |num: u32| -> Result<Option<SignedBlob>> {
        match first_bytes(&f, num) {
            Some(b) => Ok(Some(SignedBlob::parse(b)?)),
            None => Ok(None),
        }
    };
    Ok(CuttlefishPeer {
        hash: first_str(&f, 1).unwrap_or_default(),
        permanent_info: parse_blob(2)?,
        stable_info: parse_blob(3)?,
        dynamic_info: parse_blob(4)?,
        voucher: parse_blob(5)?,
    })
}

pub fn encode_voucher(reason: u64, beneficiary: &str, sponsor: &str) -> Vec<u8> {
    Writer::new()
        .uint64(1, reason)
        .string(2, beneficiary)
        .string(3, sponsor)
        .finish()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlkShare {
    pub service: String,
    pub curve: u64,
    pub epoch: u64,
    pub key_id: String,
    pub poisoned: u64,
    pub receiver: String,
    pub receiver_public_encryption_key: String,
    pub sender: String,
    pub signature: String,
    pub version: u64,
    pub wrapped_key: String,
}

impl TlkShare {
    pub fn encode(&self) -> Vec<u8> {
        Writer::new()
            .string(1, &self.service)
            .uint64(2, self.curve)
            .uint64(3, self.epoch)
            .string(4, &self.key_id)
            .uint64(5, self.poisoned)
            .string(6, &self.receiver)
            .string(7, &self.receiver_public_encryption_key)
            .string(8, &self.sender)
            .string(9, &self.signature)
            .uint64(10, self.version)
            .string(11, &self.wrapped_key)
            .finish()
    }

    pub fn parse(raw: &[u8]) -> Result<Self> {
        let f = decode_fields(raw)?;
        Ok(Self {
            service: first_str(&f, 1).unwrap_or_default(),
            curve: first_varint(&f, 2).unwrap_or(0),
            epoch: first_varint(&f, 3).unwrap_or(0),
            key_id: first_str(&f, 4).unwrap_or_default(),
            poisoned: first_varint(&f, 5).unwrap_or(0),
            receiver: first_str(&f, 6).unwrap_or_default(),
            receiver_public_encryption_key: first_str(&f, 7).unwrap_or_default(),
            sender: first_str(&f, 8).unwrap_or_default(),
            signature: first_str(&f, 9).unwrap_or_default(),
            version: first_varint(&f, 10).unwrap_or(0),
            wrapped_key: first_str(&f, 11).unwrap_or_default(),
        })
    }
}

#[derive(Clone, Debug, Default)]
pub struct ViewKey {
    pub key_id: String,
    pub top_level_key_id: String,
    pub key_number: u64,
    pub key: String,
    pub hardware: String,
}

impl ViewKey {
    pub fn encode(&self) -> Vec<u8> {
        Writer::new()
            .string(1, &self.key_id)
            .string(2, &self.top_level_key_id)
            .uint64(3, self.key_number)
            .string(4, &self.key)
            .string(5, &self.hardware)
            .finish()
    }
}

#[derive(Clone, Debug, Default)]
pub struct ViewKeys {
    pub service: String,
    pub top_level_key: Option<ViewKey>,
    pub class_a: Option<ViewKey>,
    pub class_c: Option<ViewKey>,
    pub old_top_level_key: Option<ViewKey>,
}

impl ViewKeys {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new().string(1, &self.service);
        if let Some(vk) = &self.top_level_key {
            w = w.message(2, vk.encode());
        }
        if let Some(vk) = &self.class_a {
            w = w.message(3, vk.encode());
        }
        if let Some(vk) = &self.class_c {
            w = w.message(4, vk.encode());
        }
        if let Some(vk) = &self.old_top_level_key {
            w = w.message(5, vk.encode());
        }
        w.finish()
    }
}

pub fn encode_fetch_changes_request(sync_token: Option<&str>) -> Vec<u8> {
    Writer::new().string_opt(1, sync_token).finish()
}

#[derive(Clone, Debug)]
pub struct FetchChangesResponse {
    pub sync_token: Option<String>,
    pub peers: Vec<CuttlefishPeer>,
}

pub fn parse_fetch_changes_response(raw: &[u8]) -> Result<FetchChangesResponse> {
    let f = decode_fields(raw)?;
    let Some(changes_blob) = first_bytes(&f, 1) else {
        return Ok(FetchChangesResponse {
            sync_token: None,
            peers: Vec::new(),
        });
    };
    let cf = decode_fields(changes_blob)?;
    let mut peers = Vec::new();
    for change in all_bytes(&cf, 2) {
        let chg = decode_fields(change)?;
        if let Some(add) = first_bytes(&chg, 3) {
            peers.push(parse_cuttlefish_peer(add)?);
        }
    }
    Ok(FetchChangesResponse {
        sync_token: first_str(&cf, 1),
        peers,
    })
}

pub fn encode_join_with_voucher_request(
    peer: &[u8],
    shares: &[TlkShare],
    keys: &[ViewKeys],
    bottle: Option<&[u8]>,
    restore_point: Option<&str>,
) -> Vec<u8> {
    let mut w = Writer::new()
        .string_opt(1, restore_point)
        .message(2, peer)
        .message_opt(3, bottle);
    for s in shares {
        w = w.message(4, s.encode());
    }
    for k in keys {
        w = w.message(5, k.encode());
    }
    w.finish()
}

pub fn encode_fetch_recoverable_tlkshares_request(peer_id: &str) -> Vec<u8> {
    Writer::new().string(1, peer_id).finish()
}

pub fn encode_fetch_viable_bottles_request(
    alt_dsid: &str,
    context: &str,
    flow_id: &str,
    device_session_id: &str,
) -> Vec<u8> {
    let mut w = Writer::new();
    if !alt_dsid.is_empty() {
        w = w.string(1, alt_dsid);
    }
    if !context.is_empty() {
        w = w.string(2, context);
    }
    if !flow_id.is_empty() {
        w = w.string(3, flow_id);
    }
    if !device_session_id.is_empty() {
        w = w.string(4, device_session_id);
    }
    w.finish()
}

#[derive(Clone, Debug, Default)]
pub struct RecoverableTlkSharesResponse {
    pub share_records: Vec<Vec<u8>>,
    pub synckey_records: Vec<Vec<u8>>,
}

pub fn parse_recoverable_tlkshares_response(raw: &[u8]) -> Result<RecoverableTlkSharesResponse> {
    let f = decode_fields(raw)?;
    let mut out = RecoverableTlkSharesResponse::default();
    let extract_inner = |cf_rec: &[u8]| -> Result<Option<Vec<u8>>> {
        let rf = decode_fields(cf_rec)?;
        Ok(first_bytes(&rf, 2).map(|b| b.to_vec()))
    };
    for grp in all_bytes(&f, 1) {
        let g = decode_fields(grp)?;
        if let Some(sh) = first_bytes(&g, 3)
            && let Some(rec) = extract_inner(sh)?
        {
            out.share_records.push(rec);
        }
        if let Some(vk) = first_bytes(&g, 2) {
            let vf = decode_fields(vk)?;
            for fn_num in [1u32, 2, 3] {
                if let Some(rec_raw) = first_bytes(&vf, fn_num)
                    && let Some(rec) = extract_inner(rec_raw)?
                {
                    out.synckey_records.push(rec);
                }
            }
        }
    }
    Ok(out)
}

pub fn encode_function_invoke_request(service: &str, name: &str, parameters: &[u8]) -> Vec<u8> {
    Writer::new()
        .string(1, service)
        .string(2, name)
        .bytes(3, parameters)
        .finish()
}
