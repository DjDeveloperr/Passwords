//! CloudKit RequestOperation/ResponseOperation framing, length-delimited streams, and gzip helpers.

use std::io::{Read, Write};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use sha1::{Digest, Sha1};

use crate::codec::{Fields, Writer, decode_fields, decode_varint, encode_varint, first_bytes, first_str, first_varint};
use crate::{ProtoError, Result};

pub const CUTTLEFISH_CONTAINER: &str = "com.apple.security.keychain";
pub const CUTTLEFISH_BUNDLE: &str = "com.apple.security.cuttlefish";
pub const SECURITYD_BUNDLE: &str = "com.apple.securityd";
pub const CUTTLEFISH_SERVICE: &str = "Cuttlefish";

pub const KCSHARING_CONTAINER: &str = "com.apple.security.shared.keychain";
pub const KCSHARING_BUNDLE: &str = "com.apple.security.kcsharing";

pub const ENV_PRODUCTION: u64 = 1;
pub const DB_PRIVATE: u64 = 1;
pub const DB_SHARED: u64 = 2;
pub const ISOLATION_ZONE: u64 = 1;
pub const IDENTIFIER_TYPE_DEVICE: u64 = 2;

pub const OP_TYPE_FUNCTION_INVOKE: u64 = 1101;
pub const FIELD_FUNCTION_INVOKE: u32 = 1101;
pub const OP_TYPE_ZONE_RETRIEVE_CHANGES: u64 = 203;
pub const FIELD_ZONE_RETRIEVE_CHANGES: u32 = 203;
pub const RESULT_SUCCESS: u64 = 1;

#[derive(Clone, Debug)]
pub struct DeviceConfig {
    pub device_uuid: String,
    pub serial: String,
    pub name: String,
    pub software_version: String,
    pub hardware_version: String,
}

impl DeviceConfig {
    pub fn new(device_uuid: impl Into<String>, serial: impl Into<String>) -> Self {
        Self {
            device_uuid: device_uuid.into(),
            serial: serial.into(),
            name: "Mac".into(),
            software_version: "Mac OS X;13.4.1;22F8".into(),
            hardware_version: "MacBookPro18,3".into(),
        }
    }
}

pub fn maybe_gunzip(payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() >= 2 && payload[0] == 0x1F && payload[1] == 0x8B {
        let mut dec = GzDecoder::new(payload);
        let mut out = Vec::new();
        dec.read_to_end(&mut out)?;
        Ok(out)
    } else {
        Ok(payload.to_vec())
    }
}

pub fn gzip_compress(payload: &[u8]) -> Result<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(payload)?;
    Ok(enc.finish()?)
}

pub fn delimit(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + message.len());
    encode_varint(message.len() as u64, &mut out);
    out.extend_from_slice(message);
    out
}

pub fn undelimit(buf: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let len = decode_varint(buf, &mut pos)? as usize;
        if pos + len > buf.len() {
            return Err(ProtoError::Truncated);
        }
        out.push(buf[pos..pos + len].to_vec());
        pos += len;
    }
    Ok(out)
}

fn identifier(name: &str, id_type: u64) -> Vec<u8> {
    Writer::new().string(1, name).uint64(2, id_type).finish()
}

pub fn build_header(
    config: &DeviceConfig,
    container: &str,
    bundle: &str,
    env: u64,
    database: u64,
    isolation: u64,
) -> Vec<u8> {
    let uuid_sha1 = hex::encode(Sha1::digest(config.device_uuid.as_bytes()));
    Writer::new()
        .string(2, container)
        .string(3, bundle)
        .message(7, identifier(&config.device_uuid, IDENTIFIER_TYPE_DEVICE))
        .string(8, &config.software_version)
        .string(9, &config.hardware_version)
        .string(10, "com.apple.cloudkit.CloudKitDaemon")
        .string(11, "1970")
        .string(18, "5.0")
        .uint64(19, env)
        .string(21, &config.name)
        .string(22, &config.device_uuid)
        .uint64(23, database)
        .uint64(25, isolation)
        .uint64(29, 0)
        .string(32, &uuid_sha1)
        .string(33, &config.serial)
        .uint64(34, 0)
        .uint64(35, 1)
        .finish()
}

pub fn build_request_operation(
    header: &[u8],
    op_type: u64,
    request_field: u32,
    request_bytes: &[u8],
    op_uuid: Option<&str>,
) -> Vec<u8> {
    let generated;
    let uuid = match op_uuid {
        Some(u) => u,
        None => {
            generated = uuid::Uuid::new_v4().to_string().to_uppercase();
            &generated
        }
    };
    let operation = Writer::new()
        .string(1, uuid)
        .uint64(2, op_type)
        .bool(4, true)
        .finish();
    Writer::new()
        .message(1, header)
        .message(2, operation)
        .message(request_field, request_bytes)
        .finish()
}

#[derive(Clone, Debug)]
pub struct CloudKitResult {
    pub code: u64,
    pub error_description: Option<String>,
    pub fields: Fields,
}

impl CloudKitResult {
    pub fn ok(&self) -> bool {
        self.code == RESULT_SUCCESS
    }

    pub fn serialized_result(&self) -> Result<Vec<u8>> {
        let Some(fir) = first_bytes(&self.fields, FIELD_FUNCTION_INVOKE) else {
            return Ok(Vec::new());
        };
        let f = decode_fields(fir)?;
        Ok(first_bytes(&f, 1).unwrap_or_default().to_vec())
    }

    pub fn field(&self, num: u32) -> Option<&[u8]> {
        first_bytes(&self.fields, num)
    }
}

pub fn parse_response_operation(raw: &[u8]) -> Result<CloudKitResult> {
    let f = decode_fields(raw)?;
    let mut code = RESULT_SUCCESS;
    let mut err = None;
    if let Some(result_blob) = first_bytes(&f, 3) {
        let rf = decode_fields(result_blob)?;
        code = first_varint(&rf, 1).unwrap_or(RESULT_SUCCESS);
        if let Some(err_blob) = first_bytes(&rf, 2) {
            let ef = decode_fields(err_blob)?;
            err = first_str(&ef, 4);
        }
    }
    Ok(CloudKitResult {
        code,
        error_description: err,
        fields: f,
    })
}
