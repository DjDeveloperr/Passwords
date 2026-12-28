//! Wire codecs for Apple CloudKit, CKKS, Cuttlefish, and `NSKeyedArchiver`.
//!
//! All protobuf encoders preserve strict ascending field-number ordering so
//! Apple-signed blobs (`PermanentInfo`, `StableInfo`, `DynamicInfo`, `Voucher`)
//! match canonical wire encodings byte-for-byte.

pub mod ckks;
pub mod cloudkit;
pub mod codec;
pub mod cuttlefish;
pub mod nska;

#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    #[error("truncated protobuf wire stream")]
    Truncated,
    #[error("invalid varint encoding")]
    InvalidVarint,
    #[error("unsupported protobuf wire type {0}")]
    UnsupportedWireType(u8),
    #[error("invalid UTF-8 string in protobuf field")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
    #[error("plist error: {0}")]
    Plist(String),
    #[error("gzip error: {0}")]
    Gzip(#[from] std::io::Error),
    #[error("invalid message: {0}")]
    InvalidMessage(String),
}

pub type Result<T> = std::result::Result<T, ProtoError>;
