//! CloudKit CKKS record, zone, save, and delete protobuf messages.

use std::collections::BTreeMap;

use crate::codec::{
    Writer, all_bytes, decode_fields, first_bytes, first_fixed64, first_str, first_varint,
};
use crate::{ProtoError, Result};

pub const KEYCHAIN_ZONES: &[&str] = &[
    "Passwords",
    "Manatee",
    "Engram",
    "SecureObjectSync",
    "ProtectedCloudStorage",
    "CreditCards",
    "ApplePay",
    "WiFi",
    "Home",
    "Groups",
    "Contacts",
    "Mail",
    "LimitedPeersAllowed",
    "SE-PTC",
    "Photos",
];

pub const ID_TYPE_RECORD: u64 = 1;
pub const ID_TYPE_RECORD_ZONE: u64 = 6;
pub const ID_TYPE_USER: u64 = 7;

pub const FIELD_TYPE_BYTES: u64 = 1;
pub const FIELD_TYPE_DATE: u64 = 2;
pub const FIELD_TYPE_STRING: u64 = 3;
pub const FIELD_TYPE_REFERENCE: u64 = 5;
pub const FIELD_TYPE_INT64: u64 = 7;

pub const OP_TYPE_RECORD_SAVE: u64 = 210;
pub const FIELD_RECORD_SAVE: u32 = 210;
pub const OP_TYPE_RECORD_RETRIEVE_CHANGES: u64 = 213;
pub const FIELD_RETRIEVE_CHANGES: u32 = 213;
pub const OP_TYPE_RECORD_DELETE: u64 = 214;
pub const FIELD_RECORD_DELETE: u32 = 214;

pub const SAVE_SEMANTICS_IF_UNCHANGED: u64 = 1;
pub const SAVE_SEMANTICS_IF_NOT_EXISTS: u64 = 2;
pub const SAVE_SEMANTICS_OVERRIDE: u64 = 3;

#[derive(Clone, Debug, PartialEq)]
pub enum CKValue {
    Bytes(Vec<u8>),
    String(String),
    Int64(i64),
    Double(f64),
    Date(f64),
    Reference { record_name: String, ref_type: u64 },
}

impl CKValue {
    pub fn reference(record_name: impl Into<String>) -> Self {
        Self::Reference {
            record_name: record_name.into(),
            ref_type: 3, // VALIDATING
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            Self::Reference { record_name, .. } => Some(record_name.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int64(v) => Some(*v),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ZoneInfo {
    pub name: String,
    pub owner: String,
    pub raw: Vec<u8>,
    pub change_type: u64,
}

#[derive(Clone, Debug)]
pub struct ZoneChangesResponse {
    pub zones: Vec<ZoneInfo>,
    pub continuation_token: Option<Vec<u8>>,
    pub status: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct CloudKitRecord {
    pub record_name: String,
    pub record_type: String,
    pub fields: BTreeMap<String, CKValue>,
    pub etag: Option<String>,
}

impl CloudKitRecord {
    pub fn get_bytes(&self, name: &str) -> Option<&[u8]> {
        self.fields.get(name)?.as_bytes()
    }

    pub fn get_str(&self, name: &str) -> Option<&str> {
        self.fields.get(name)?.as_str()
    }

    pub fn get_i64(&self, name: &str) -> Option<i64> {
        self.fields.get(name)?.as_i64()
    }
}

#[derive(Clone, Debug)]
pub struct RetrieveChangesResponse {
    pub records: Vec<CloudKitRecord>,
    pub continuation_token: Option<Vec<u8>>,
    pub status: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct RecordSaveResponse {
    pub etag: Option<String>,
    pub record: Option<CloudKitRecord>,
}

fn identifier(name: &str, id_type: u64) -> Vec<u8> {
    Writer::new().string(1, name).uint64(2, id_type).finish()
}

pub fn record_zone_identifier(zone: &str, user_id: &str) -> Vec<u8> {
    Writer::new()
        .message(1, identifier(zone, ID_TYPE_RECORD_ZONE))
        .message(2, identifier(user_id, ID_TYPE_USER))
        .finish()
}

pub fn record_identifier(record_name: &str, zone_identifier: &[u8]) -> Vec<u8> {
    Writer::new()
        .message(1, identifier(record_name, ID_TYPE_RECORD))
        .message(2, zone_identifier)
        .finish()
}

pub fn build_retrieve_changes_request(
    zone_identifier: &[u8],
    continuation_token: Option<&[u8]>,
    max_changes: u64,
) -> Vec<u8> {
    Writer::new()
        .bytes_opt(1, continuation_token)
        .message(2, zone_identifier)
        .uint64(4, max_changes)
        .finish()
}

fn parse_zone_identifier(raw: &[u8]) -> Result<ZoneInfo> {
    let f = decode_fields(raw)?;
    let name = match first_bytes(&f, 1) {
        Some(v) => first_str(&decode_fields(v)?, 1).unwrap_or_default(),
        None => String::new(),
    };
    let owner = match first_bytes(&f, 2) {
        Some(v) => first_str(&decode_fields(v)?, 1).unwrap_or_default(),
        None => String::new(),
    };
    Ok(ZoneInfo {
        name,
        owner,
        raw: raw.to_vec(),
        change_type: 0,
    })
}

pub fn parse_zone_changes_response(raw: &[u8]) -> Result<ZoneChangesResponse> {
    let f = decode_fields(raw)?;
    let mut zones = Vec::new();
    for change in all_bytes(&f, 1) {
        let cf = decode_fields(change)?;
        if let Some(zid) = first_bytes(&cf, 1) {
            let mut info = parse_zone_identifier(zid)?;
            info.change_type = first_varint(&cf, 2).unwrap_or(0);
            zones.push(info);
        }
    }
    Ok(ZoneChangesResponse {
        zones,
        continuation_token: first_bytes(&f, 2).map(|b| b.to_vec()),
        status: first_varint(&f, 3),
    })
}

fn parse_value(raw: &[u8]) -> Result<Option<CKValue>> {
    let v = decode_fields(raw)?;
    if let Some(b) = first_bytes(&v, 2) {
        return Ok(Some(CKValue::Bytes(b.to_vec())));
    }
    if let Some(s) = first_str(&v, 7) {
        return Ok(Some(CKValue::String(s)));
    }
    if let Some(i) = first_varint(&v, 4) {
        return Ok(Some(CKValue::Int64(i as i64)));
    }
    if let Some(bits) = first_fixed64(&v, 5) {
        return Ok(Some(CKValue::Double(f64::from_bits(bits))));
    }
    if let Some(d_raw) = first_bytes(&v, 6) {
        let d = decode_fields(d_raw)?;
        if let Some(bits) = first_fixed64(&d, 1) {
            return Ok(Some(CKValue::Date(f64::from_bits(bits))));
        }
    }
    if let Some(ref_raw) = first_bytes(&v, 9) {
        let r = decode_fields(ref_raw)?;
        let ref_type = first_varint(&r, 1).unwrap_or(3);
        if let Some(rid) = first_bytes(&r, 2) {
            let rf = decode_fields(rid)?;
            if let Some(idval) = first_bytes(&rf, 1) {
                let idf = decode_fields(idval)?;
                if let Some(name) = first_str(&idf, 1) {
                    return Ok(Some(CKValue::Reference {
                        record_name: name,
                        ref_type,
                    }));
                }
            }
        }
    }
    Ok(None)
}

pub fn parse_record(raw: &[u8]) -> Result<CloudKitRecord> {
    let f = decode_fields(raw)?;
    let etag = first_str(&f, 1);
    let mut name = String::new();
    if let Some(rec_id) = first_bytes(&f, 2) {
        let rf = decode_fields(rec_id)?;
        if let Some(idval) = first_bytes(&rf, 1) {
            name = first_str(&decode_fields(idval)?, 1).unwrap_or_default();
        }
    }
    let record_type = match first_bytes(&f, 3) {
        Some(tb) => first_str(&decode_fields(tb)?, 1).unwrap_or_default(),
        None => String::new(),
    };
    let mut fields = BTreeMap::new();
    for fld in all_bytes(&f, 7) {
        let ff = decode_fields(fld)?;
        let fname = match first_bytes(&ff, 1) {
            Some(ident) => first_str(&decode_fields(ident)?, 1),
            None => None,
        };
        if let (Some(fname), Some(val_raw)) = (fname, first_bytes(&ff, 2))
            && let Some(val) = parse_value(val_raw)?
        {
            fields.insert(fname, val);
        }
    }
    Ok(CloudKitRecord {
        record_name: name,
        record_type,
        fields,
        etag,
    })
}

pub fn encode_record_field(
    name: &str,
    value: &CKValue,
    zone_identifier: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let ident = Writer::new().string(1, name).finish();
    let val = match value {
        CKValue::Reference {
            record_name,
            ref_type,
        } => {
            let zone_id = zone_identifier.ok_or_else(|| {
                ProtoError::InvalidMessage(
                    "zone_identifier is required to encode CKReference".into(),
                )
            })?;
            let ref_msg = Writer::new()
                .uint64(1, *ref_type)
                .message(2, record_identifier(record_name, zone_id))
                .finish();
            Writer::new()
                .uint64(1, FIELD_TYPE_REFERENCE)
                .message(9, ref_msg)
                .finish()
        }
        CKValue::Bytes(b) => Writer::new()
            .uint64(1, FIELD_TYPE_BYTES)
            .bytes(2, b)
            .finish(),
        CKValue::String(s) => Writer::new()
            .uint64(1, FIELD_TYPE_STRING)
            .string(7, s)
            .finish(),
        CKValue::Int64(v) => Writer::new()
            .uint64(1, FIELD_TYPE_INT64)
            .uint64(4, *v as u64)
            .finish(),
        CKValue::Double(_) | CKValue::Date(_) => {
            return Err(ProtoError::InvalidMessage(format!(
                "encoding double/date CKValue unsupported for field {name}"
            )));
        }
    };
    Ok(Writer::new().message(1, ident).message(2, val).finish())
}

pub fn encode_record(
    record_name: &str,
    record_type: &str,
    zone_identifier: &[u8],
    fields: &BTreeMap<String, CKValue>,
    etag: Option<&str>,
) -> Result<Vec<u8>> {
    let mut w = Writer::new();
    if let Some(et) = etag
        && !et.is_empty()
    {
        w = w.string(1, et);
    }
    w = w
        .message(2, record_identifier(record_name, zone_identifier))
        .message(3, Writer::new().string(1, record_type).finish());
    for (fname, val) in fields {
        w = w.message(7, encode_record_field(fname, val, Some(zone_identifier))?);
    }
    Ok(w.finish())
}

pub fn build_record_save_request(record_bytes: &[u8], merge: bool, save_semantics: u64) -> Vec<u8> {
    Writer::new()
        .message(1, record_bytes)
        .bool(2, merge)
        .uint64(6, save_semantics)
        .finish()
}

pub fn parse_record_save_response(raw: &[u8]) -> Result<RecordSaveResponse> {
    let f = decode_fields(raw)?;
    let mut etag = first_str(&f, 1);
    let record = match first_bytes(&f, 4) {
        Some(sf) => Some(parse_record(sf)?),
        None => None,
    };
    if etag.as_deref().unwrap_or("").is_empty()
        && let Some(rec) = &record
    {
        etag = rec.etag.clone();
    }
    Ok(RecordSaveResponse { etag, record })
}

pub fn build_record_delete_request(record_name: &str, zone_identifier: &[u8]) -> Vec<u8> {
    Writer::new()
        .message(1, record_identifier(record_name, zone_identifier))
        .finish()
}

pub fn parse_retrieve_changes_response(raw: &[u8]) -> Result<RetrieveChangesResponse> {
    let f = decode_fields(raw)?;
    let mut records = Vec::new();
    for change in all_bytes(&f, 1) {
        let cf = decode_fields(change)?;
        // type(3): 1 = SAVE, 2 = DELETE (skip deleted)
        if first_varint(&cf, 3) == Some(2) {
            continue;
        }
        if let Some(rec_raw) = first_bytes(&cf, 5) {
            records.push(parse_record(rec_raw)?);
        }
    }
    Ok(RetrieveChangesResponse {
        records,
        continuation_token: first_bytes(&f, 2).map(|b| b.to_vec()),
        status: first_varint(&f, 4),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retrieve_changes_reads_status_from_field_4() {
        let zid = record_zone_identifier("Passwords", "_user1");
        let mut fields = BTreeMap::new();
        fields.insert("encver".into(), CKValue::Int64(2));
        let rec = encode_record("REC-1", "item", &zid, &fields, Some("etag1")).unwrap();
        let change = Writer::new().uint64(3, 1).message(5, rec).finish();
        let raw = Writer::new()
            .message(1, change)
            .bytes(2, b"tok123")
            .uint64(4, 1) // status = 1 (moreComing)
            .finish();
        let parsed = parse_retrieve_changes_response(&raw).unwrap();
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(parsed.records[0].record_name, "REC-1");
        assert_eq!(parsed.continuation_token.as_deref(), Some(b"tok123".as_slice()));
        assert_eq!(parsed.status, Some(1));
    }
}
