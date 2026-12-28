//! Zero-dependency protobuf wire encoder and decoder.
//!
//! Mirrors Apple's canonical ascending field order for signed Octagon/Cuttlefish
//! payloads and CloudKit length-delimited frames.

use std::collections::BTreeMap;

use crate::{ProtoError, Result};

pub const WT_VARINT: u8 = 0;
pub const WT_64: u8 = 1;
pub const WT_LEN: u8 = 2;
pub const WT_32: u8 = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireValue {
    Varint(u64),
    Fixed64(u64),
    Bytes(Vec<u8>),
    Fixed32(u32),
}

impl WireValue {
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn as_varint(&self) -> Option<u64> {
        match self {
            Self::Varint(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_fixed64(&self) -> Option<u64> {
        match self {
            Self::Fixed64(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<String> {
        self.as_bytes()
            .map(|b| String::from_utf8_lossy(b).into_owned())
    }
}

pub type Fields = BTreeMap<u32, Vec<WireValue>>;

pub fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            out.push(byte | 0x80);
        } else {
            out.push(byte);
            break;
        }
    }
}

pub fn encode_varint_vec(v: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    encode_varint(v, &mut out);
    out
}

pub fn decode_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut shift = 0u32;
    let mut val = 0u64;
    loop {
        if *pos >= data.len() {
            return Err(ProtoError::Truncated);
        }
        let b = data[*pos];
        *pos += 1;
        if shift >= 64 {
            return Err(ProtoError::InvalidVarint);
        }
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

/// Minimal protobuf writer. Emits fields in call order (callers supply ascending field numbers).
#[derive(Default, Clone, Debug)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn tag(&mut self, field: u32, wire_type: u8) {
        encode_varint(((field as u64) << 3) | (wire_type as u64), &mut self.buf);
    }

    pub fn uint64(mut self, field: u32, value: u64) -> Self {
        self.push_uint64(field, value);
        self
    }

    pub fn push_uint64(&mut self, field: u32, value: u64) {
        self.tag(field, WT_VARINT);
        encode_varint(value, &mut self.buf);
    }

    pub fn int64(mut self, field: u32, value: i64) -> Self {
        self.push_uint64(field, value as u64);
        self
    }

    pub fn bool(mut self, field: u32, value: bool) -> Self {
        self.push_bool(field, value);
        self
    }

    pub fn push_bool(&mut self, field: u32, value: bool) {
        self.push_uint64(field, if value { 1 } else { 0 });
    }

    pub fn bytes(mut self, field: u32, value: impl AsRef<[u8]>) -> Self {
        self.push_bytes(field, value.as_ref());
        self
    }

    pub fn bytes_opt(mut self, field: u32, value: Option<&[u8]>) -> Self {
        if let Some(v) = value {
            self.push_bytes(field, v);
        }
        self
    }

    pub fn push_bytes(&mut self, field: u32, value: &[u8]) {
        self.tag(field, WT_LEN);
        encode_varint(value.len() as u64, &mut self.buf);
        self.buf.extend_from_slice(value);
    }

    pub fn string(mut self, field: u32, value: &str) -> Self {
        self.push_string(field, value);
        self
    }

    pub fn string_opt(mut self, field: u32, value: Option<&str>) -> Self {
        if let Some(v) = value {
            self.push_string(field, v);
        }
        self
    }

    pub fn push_string(&mut self, field: u32, value: &str) {
        self.push_bytes(field, value.as_bytes());
    }

    pub fn message(mut self, field: u32, value: impl AsRef<[u8]>) -> Self {
        self.push_bytes(field, value.as_ref());
        self
    }

    pub fn message_opt(mut self, field: u32, value: Option<&[u8]>) -> Self {
        if let Some(v) = value {
            self.push_bytes(field, v);
        }
        self
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

pub fn decode_fields(data: &[u8]) -> Result<Fields> {
    let mut out: Fields = BTreeMap::new();
    let mut pos = 0usize;
    let n = data.len();
    while pos < n {
        let tag = decode_varint(data, &mut pos)?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 7) as u8;
        let value = match wire {
            WT_VARINT => WireValue::Varint(decode_varint(data, &mut pos)?),
            WT_64 => {
                if pos + 8 > n {
                    return Err(ProtoError::Truncated);
                }
                let v = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
                pos += 8;
                WireValue::Fixed64(v)
            }
            WT_LEN => {
                let len = decode_varint(data, &mut pos)? as usize;
                if pos + len > n {
                    return Err(ProtoError::Truncated);
                }
                let slice = data[pos..pos + len].to_vec();
                pos += len;
                WireValue::Bytes(slice)
            }
            WT_32 => {
                if pos + 4 > n {
                    return Err(ProtoError::Truncated);
                }
                let v = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
                pos += 4;
                WireValue::Fixed32(v)
            }
            other => return Err(ProtoError::UnsupportedWireType(other)),
        };
        out.entry(field).or_default().push(value);
    }
    Ok(out)
}

pub fn first_bytes(fields: &Fields, num: u32) -> Option<&[u8]> {
    fields.get(&num)?.first()?.as_bytes()
}

pub fn first_str(fields: &Fields, num: u32) -> Option<String> {
    fields.get(&num)?.first()?.as_str()
}

pub fn first_varint(fields: &Fields, num: u32) -> Option<u64> {
    fields.get(&num)?.first()?.as_varint()
}

pub fn first_fixed64(fields: &Fields, num: u32) -> Option<u64> {
    fields.get(&num)?.first()?.as_fixed64()
}

pub fn all_bytes(fields: &Fields, num: u32) -> Vec<&[u8]> {
    fields
        .get(&num)
        .map(|vals| vals.iter().filter_map(WireValue::as_bytes).collect())
        .unwrap_or_default()
}
