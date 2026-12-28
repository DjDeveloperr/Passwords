//! ProtectedCloudStorage (PCS) crypto for iCloud Keychain shared-password groups.
//!
//! Includes ASN.1 DER parsing, NIST SP 800-108 counter-mode HMAC-SHA256 KDF,
//! RFC 6637 P-256 ECDH + AES-128-KW key unwrap, and PCS v3 AES-256-GCM
//! decryption with 12-byte truncated authentication tags.

use aes::Aes256;
use aes_gcm::{
    AesGcm, KeyInit, Nonce,
    aead::{Aead, Payload, consts::U12},
};
use aes_kw::KekAes128;
use hmac::{Hmac, Mac};
use p256::{PublicKey, SecretKey, ecdh::diffie_hellman, elliptic_curve::sec1::ToEncodedPoint};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use icp_proto::codec::{decode_fields, first_bytes};

use crate::{CryptoError, Result};

type HmacSha256 = Hmac<Sha256>;
type Aes256GcmTag12 = AesGcm<Aes256, U12, U12>;

pub const DER_UNIVERSAL: u8 = 0;
pub const DER_APPLICATION: u8 = 1;
pub const DER_CONTEXT: u8 = 2;

#[derive(Clone, Debug)]
pub struct DerNode {
    pub cls: u8,
    pub constructed: bool,
    pub tag: u32,
    pub value: Vec<u8>,
    pub raw: Vec<u8>,
}

impl DerNode {
    pub fn children(&self) -> Result<Vec<DerNode>> {
        parse_der_all(&self.value)
    }

    pub fn unwrap_explicit(&self) -> Result<DerNode> {
        let mut kids = self.children()?;
        if kids.len() != 1 {
            return Err(CryptoError::Der(format!(
                "explicit tag holds {} elements",
                kids.len()
            )));
        }
        Ok(kids.remove(0))
    }

    pub fn as_i64(&self) -> i64 {
        if self.value.is_empty() {
            return 0;
        }
        let neg = (self.value[0] & 0x80) != 0;
        let mut acc: i64 = if neg { -1 } else { 0 };
        for &b in &self.value {
            acc = (acc << 8) | (b as i64);
        }
        acc
    }
}

fn parse_der_one(buf: &[u8], mut pos: usize) -> Result<(DerNode, usize)> {
    let start = pos;
    if pos + 2 > buf.len() {
        return Err(CryptoError::Der("truncated DER".into()));
    }
    let b = buf[pos];
    let cls = b >> 6;
    let constructed = (b & 0x20) != 0;
    let mut tag = (b & 0x1F) as u32;
    pos += 1;
    if tag == 0x1F {
        tag = 0;
        loop {
            if pos >= buf.len() {
                return Err(CryptoError::Der("truncated DER high tag".into()));
            }
            let c = buf[pos];
            pos += 1;
            tag = (tag << 7) | ((c & 0x7F) as u32);
            if (c & 0x80) == 0 {
                break;
            }
        }
    }
    if pos >= buf.len() {
        return Err(CryptoError::Der("truncated DER length".into()));
    }
    let len_byte = buf[pos];
    pos += 1;
    let len = if (len_byte & 0x80) != 0 {
        let k = (len_byte & 0x7F) as usize;
        if k == 0 || k > 4 || pos + k > buf.len() {
            return Err(CryptoError::Der("invalid DER long length".into()));
        }
        let mut n = 0usize;
        for &x in &buf[pos..pos + k] {
            n = (n << 8) | (x as usize);
        }
        pos += k;
        n
    } else {
        len_byte as usize
    };
    if pos + len > buf.len() {
        return Err(CryptoError::Der("DER length past end of buffer".into()));
    }
    let value = buf[pos..pos + len].to_vec();
    let end = pos + len;
    let raw = buf[start..end].to_vec();
    Ok((
        DerNode {
            cls,
            constructed,
            tag,
            value,
            raw,
        },
        end,
    ))
}

pub fn parse_der(buf: &[u8]) -> Result<DerNode> {
    Ok(parse_der_one(buf, 0)?.0)
}

pub fn parse_der_all(buf: &[u8]) -> Result<Vec<DerNode>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let (node, next) = parse_der_one(buf, pos)?;
        out.push(node);
        pos = next;
    }
    Ok(out)
}

fn find_ctx(nodes: &[DerNode], tag: u32) -> Option<&DerNode> {
    nodes.iter().find(|n| n.cls == DER_CONTEXT && n.tag == tag)
}

/// NIST SP 800-108 counter-mode HMAC-SHA256 KDF.
pub fn kdf_ctr_hmac(key: &[u8], label: &[u8], context: &[u8], length: usize) -> Vec<u8> {
    let mut suffix = Vec::with_capacity(label.len() + 1 + context.len() + 4);
    suffix.extend_from_slice(label);
    suffix.push(0x00);
    suffix.extend_from_slice(context);
    suffix.extend_from_slice(&((length as u32) * 8).to_be_bytes());

    let mut out = Vec::with_capacity(length + 32);
    let mut i: u32 = 1;
    while out.len() < length {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(&i.to_be_bytes());
        mac.update(&suffix);
        out.extend_from_slice(&mac.finalize().into_bytes());
        i = i.wrapping_add(1);
    }
    out.truncate(length);
    out
}

fn public_from_x(x: &[u8]) -> Result<PublicKey> {
    if x.len() != 32 {
        return Err(CryptoError::Ec(format!(
            "expected 32-byte P-256 X coordinate, got {}",
            x.len()
        )));
    }
    let mut compressed = [0u8; 33];
    compressed[0] = 0x03;
    compressed[1..].copy_from_slice(x);
    PublicKey::from_sec1_bytes(&compressed)
        .map_err(|e| CryptoError::Ec(format!("invalid P-256 X point: {e}")))
}

/// Compact P-256 private key: `X(32) || d(32)` or `d(32)`.
pub fn private_from_compact(raw: &[u8]) -> Result<SecretKey> {
    let d = if raw.len() == 64 {
        &raw[32..]
    } else if raw.len() == 32 {
        raw
    } else {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            got: raw.len(),
        });
    };
    SecretKey::from_slice(d).map_err(|e| CryptoError::Ec(format!("invalid P-256 scalar: {e}")))
}

pub fn compact_x(key: &SecretKey) -> [u8; 32] {
    let pt = key.public_key().to_encoded_point(false);
    let mut out = [0u8; 32];
    out.copy_from_slice(pt.x().expect("uncompressed P-256 point has X"));
    out
}

const P256_OID: &[u8] = &[0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

/// Unwrap `[u16 bits][ephemeral X][u8 len][AES-KW blob]` using P-256 ECDH + RFC 6637 KDF.
pub fn rfc6637_unwrap(key: &SecretKey, wrapped: &[u8], fingerprint: &[u8]) -> Result<Vec<u8>> {
    if wrapped.len() < 4 {
        return Err(CryptoError::InvalidInput("truncated RFC 6637 blob".into()));
    }
    let bits = u16::from_be_bytes([wrapped[0], wrapped[1]]) as usize;
    let elen = bits / 8;
    if 3 + elen > wrapped.len() {
        return Err(CryptoError::InvalidInput("truncated RFC 6637 eph key".into()));
    }
    let eph = &wrapped[2..2 + elen];
    let wlen = wrapped[2 + elen] as usize;
    if 3 + elen + wlen > wrapped.len() {
        return Err(CryptoError::InvalidInput("truncated RFC 6637 wrapped key".into()));
    }
    let blob = &wrapped[3 + elen..3 + elen + wlen];

    let eph_pub = public_from_x(eph)?;
    let secret = diffie_hellman(key.to_nonzero_scalar(), eph_pub.as_affine());

    let mut fp = [0u8; 20];
    let copy_n = fingerprint.len().min(20);
    fp[..copy_n].copy_from_slice(&fingerprint[..copy_n]);

    let mut hasher = Sha256::new();
    hasher.update([0x00, 0x00, 0x00, 0x01]);
    hasher.update(secret.raw_secret_bytes());
    hasher.update(P256_OID);
    hasher.update([18, 0x03, 0x01, 8, 7]);
    hasher.update(b"Anonymous Sender    ");
    hasher.update(fp);
    let mut digest = hasher.finalize();
    let kek_bytes: [u8; 16] = digest[..16].try_into().unwrap();
    digest.zeroize();

    if blob.len() < 16 || blob.len() % 8 != 0 {
        return Err(CryptoError::DecryptionFailed("invalid RFC 6637 AES-KW blob length".into()));
    }
    let kek = KekAes128::from(kek_bytes);
    let mut msg = vec![0u8; blob.len() - 8];
    kek.unwrap(blob, &mut msg)
        .map_err(|_| CryptoError::DecryptionFailed("PCS RFC 6637 AES-KW unwrap failed".into()))?;
    if msg.len() < 4 {
        msg.zeroize();
        return Err(CryptoError::DecryptionFailed("RFC 6637 message too short".into()));
    }
    let pad = *msg.last().unwrap() as usize;
    if pad == 0
        || pad > msg.len() - 3
        || msg[msg.len() - pad..].iter().any(|&b| b as usize != pad)
    {
        msg.zeroize();
        return Err(CryptoError::DecryptionFailed("bad RFC 6637 padding".into()));
    }
    let k_end = msg.len() - pad - 2;
    let k = msg[1..k_end].to_vec();
    let csum_expected = u16::from_be_bytes([msg[k_end], msg[k_end + 1]]);
    let csum_actual = (k.iter().map(|&b| b as u32).sum::<u32>() & 0xFFFF) as u16;
    msg.zeroize();
    if csum_actual != csum_expected {
        return Err(CryptoError::DecryptionFailed("bad RFC 6637 checksum".into()));
    }
    Ok(k)
}

pub fn ciphertext_key_id(ct: &[u8]) -> Result<(Vec<u8>, usize)> {
    if ct.len() < 4 || ct[0] != 3 {
        return Err(CryptoError::DecryptionFailed(
            "unsupported PCS ciphertext version".into(),
        ));
    }
    let n = ct[3] as usize;
    if 4 + n > ct.len() {
        return Err(CryptoError::DecryptionFailed(
            "truncated PCS ciphertext header".into(),
        ));
    }
    let mut id = Vec::with_capacity(2 + n);
    id.extend_from_slice(&ct[1..3]);
    id.extend_from_slice(&ct[4..4 + n]);
    Ok((id, 4 + n))
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PcsKey {
    raw: Vec<u8>,
}

impl PcsKey {
    pub fn new(raw: Vec<u8>) -> Self {
        Self { raw }
    }

    fn derive(&self, label: &[u8]) -> Vec<u8> {
        kdf_ctr_hmac(&self.raw, label, b"", self.raw.len())
    }

    pub fn key_id(&self) -> [u8; 32] {
        let mut dk = self.derive(b"master key id labell");
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&dk).expect("HMAC key");
        mac.update(b"M key input data 2 u");
        dk.zeroize();
        mac.finalize().into_bytes().into()
    }

    pub fn share_variant(&self) -> Self {
        Self::new(self.derive(b"MsaeEooevaX fooo 012"))
    }

    pub fn hmac(&self, data: &[u8]) -> [u8; 32] {
        let mut dk = self.derive(b"hmackey-of-masterkey");
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&dk).expect("HMAC key");
        mac.update(data);
        dk.zeroize();
        mac.finalize().into_bytes().into()
    }

    /// Decrypt PCS v3 ciphertext (`0x03 || id[0..2] || n || id[2..2+n] || iv(12) || tag(12) || ct`).
    pub fn decrypt(&self, ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let (want, hlen) = ciphertext_key_id(ct)?;
        let kid = self.key_id();
        if kid.len() < want.len() || kid[..want.len()] != want[..] {
            return Err(CryptoError::DecryptionFailed(
                "PCS ciphertext is for a different key".into(),
            ));
        }
        if ct.len() < hlen + 24 {
            return Err(CryptoError::DecryptionFailed(
                "truncated PCS ciphertext".into(),
            ));
        }
        let iv = &ct[hlen..hlen + 12];
        let tag = &ct[hlen + 12..hlen + 24];
        let data = &ct[hlen + 24..];

        let mut enc_key = self.derive(b"encryption key key m");
        let cipher = Aes256GcmTag12::new_from_slice(&enc_key)
            .map_err(|e| CryptoError::DecryptionFailed(format!("PCS AES-GCM key: {e}")))?;
        enc_key.zeroize();

        let mut full_aad = Vec::with_capacity(hlen + aad.len());
        full_aad.extend_from_slice(&ct[..hlen]);
        full_aad.extend_from_slice(aad);

        let mut combined = Vec::with_capacity(data.len() + tag.len());
        combined.extend_from_slice(data);
        combined.extend_from_slice(tag);

        cipher
            .decrypt(
                Nonce::from_slice(iv),
                Payload {
                    msg: &combined,
                    aad: &full_aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed("PCS ciphertext authentication failed".into()))
    }
}

pub fn decrypt_with_any(keys: &[PcsKey], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let (want, _) = ciphertext_key_id(ct)?;
    for k in keys {
        let kid = k.key_id();
        if kid.len() >= want.len() && kid[..want.len()] == want[..] {
            return k.decrypt(ct, aad);
        }
    }
    Err(CryptoError::DecryptionFailed(
        "no matching PCS key for ciphertext".into(),
    ))
}

pub fn private_key_from_der(der: &[u8]) -> Result<SecretKey> {
    let node = parse_der(der)?;
    if node.cls == DER_APPLICATION && node.tag == 5 {
        let kids = node.children()?;
        let pb = kids
            .first()
            .ok_or_else(|| CryptoError::Der("empty V2 PCS key".into()))?;
        let f = decode_fields(&pb.value)?;
        let enc = first_bytes(&f, 1)
            .ok_or_else(|| CryptoError::Der("V2 PCS key missing encryption key".into()))?;
        let ef = decode_fields(enc)?;
        let compact = first_bytes(&ef, 1)
            .ok_or_else(|| CryptoError::Der("V2 PCS key missing compact bytes".into()))?;
        return private_from_compact(compact);
    }
    let kids = node.children()?;
    let first_oct = kids
        .first()
        .ok_or_else(|| CryptoError::Der("empty V1 PCS key".into()))?;
    private_from_compact(&first_oct.value)
}

#[derive(Clone, Debug)]
pub struct ShareKey {
    pub public_x: Vec<u8>,
    pub wrapped: Vec<u8>,
    pub flags: i64,
}

#[derive(Clone, Debug)]
pub struct ShareProtection {
    pub keyset_raw: Vec<u8>,
    pub share_keys: Vec<ShareKey>,
    pub meta: Vec<u8>,
    pub sig_version: i64,
    pub sig_data: Vec<u8>,
    pub hmac: Vec<u8>,
    pub truncated_key_id: Vec<u8>,
}

impl ShareProtection {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let outer = parse_der(raw)?;
        let seq = if outer.cls == DER_APPLICATION {
            outer.unwrap_explicit()?
        } else {
            outer
        };
        let kids = seq.children()?;
        let keyset = kids
            .iter()
            .find(|n| n.cls == DER_UNIVERSAL && n.tag == 0x10)
            .ok_or_else(|| CryptoError::Der("ShareProtection missing keyset".into()))?;
        let hmac_node = kids
            .iter()
            .find(|n| n.cls == DER_UNIVERSAL && n.tag == 0x04)
            .ok_or_else(|| CryptoError::Der("ShareProtection missing hmac".into()))?;

        let ks_children = keyset.children()?;
        let set_node = ks_children
            .iter()
            .find(|n| n.tag == 0x11)
            .ok_or_else(|| CryptoError::Der("ShareProtection missing SET OF share keys".into()))?;

        let mut share_keys = Vec::new();
        for entry in set_node.children()? {
            let e = entry.children()?;
            if e.len() < 2 {
                continue;
            }
            let keyref = e[0].children()?;
            if keyref.len() < 2 {
                continue;
            }
            let flags = if e.len() > 2 && e[2].tag == 0x02 {
                e[2].as_i64()
            } else {
                0
            };
            share_keys.push(ShareKey {
                public_x: keyref[1].value.clone(),
                wrapped: e[1].value.clone(),
                flags,
            });
        }

        let meta = find_ctx(&kids, 0)
            .ok_or_else(|| CryptoError::Der("ShareProtection missing [0] meta".into()))?
            .unwrap_explicit()?
            .value;
        let sig = find_ctx(&kids, 1)
            .ok_or_else(|| CryptoError::Der("ShareProtection missing [1] sig".into()))?
            .unwrap_explicit()?
            .children()?;
        if sig.len() < 2 {
            return Err(CryptoError::Der("ShareProtection invalid sig".into()));
        }
        let truncated_key_id = find_ctx(&kids, 2)
            .ok_or_else(|| CryptoError::Der("ShareProtection missing [2] key_id".into()))?
            .unwrap_explicit()?
            .value;

        Ok(Self {
            keyset_raw: keyset.raw.clone(),
            share_keys,
            meta,
            sig_version: sig[0].as_i64(),
            sig_data: sig[1].value.clone(),
            hmac: hmac_node.value.clone(),
            truncated_key_id,
        })
    }

    pub fn public_keys(&self) -> Vec<&[u8]> {
        self.share_keys.iter().map(|k| k.public_x.as_slice()).collect()
    }

    pub fn unwrap_pcs_key(&self, my_keys: &[SecretKey]) -> Result<PcsKey> {
        for sk in my_keys {
            let my_x = compact_x(sk);
            for entry in &self.share_keys {
                if entry.public_x == my_x {
                    let raw = rfc6637_unwrap(sk, &entry.wrapped, b"fingerprint")?;
                    return Ok(PcsKey::new(raw));
                }
            }
        }
        Err(CryptoError::DecryptionFailed(
            "no matching participant key in PCSShareProtection".into(),
        ))
    }

    /// Open a `ShareProtection` envelope, verifying key ID & HMAC and returning
    /// `(symmetric_keys, identity_private_keys)`.
    pub fn open(&self, privs: &[SecretKey]) -> Result<(Vec<PcsKey>, Vec<SecretKey>)> {
        let mut matched = None;
        for sk in privs {
            let my_x = compact_x(sk);
            if let Some(entry) = self.share_keys.iter().find(|k| k.public_x == my_x) {
                matched = Some((sk, entry));
                break;
            }
        }
        let (priv_key, share) = matched.ok_or_else(|| {
            CryptoError::DecryptionFailed("none of our keys opens this share protection".into())
        })?;

        let mut master = PcsKey::new(rfc6637_unwrap(priv_key, &share.wrapped, b"fingerprint")?);
        let readonly = (share.flags & 1) != 0;
        if self.sig_version != 5 && !readonly {
            master = master.share_variant();
        }
        let kid = master.key_id();
        if kid.len() < self.truncated_key_id.len()
            || &kid[..self.truncated_key_id.len()] != self.truncated_key_id.as_slice()
        {
            return Err(CryptoError::DecryptionFailed(
                "unwrapped PCS key does not match truncated key_id".into(),
            ));
        }

        let mut mac_input = Vec::with_capacity(
            self.keyset_raw.len() + self.meta.len() + self.sig_data.len(),
        );
        mac_input.extend_from_slice(&self.keyset_raw);
        mac_input.extend_from_slice(&self.meta);
        mac_input.extend_from_slice(&self.sig_data);
        if master.hmac(&mac_input) != self.hmac.as_slice() {
            return Err(CryptoError::VerificationFailed);
        }

        let meta_plain = master.decrypt(&self.meta, b"")?;
        let meta_node = parse_der(&meta_plain)?;
        let meta_kids = meta_node.children()?;

        let mut symm = vec![master];
        if let Some(symm_ctx) = find_ctx(&meta_kids, 0) {
            for n in symm_ctx.unwrap_explicit()?.children()? {
                symm.push(PcsKey::new(n.value));
            }
        }

        let mut idents = Vec::new();
        if let Some(ident_ctx) = find_ctx(&meta_kids, 2) {
            for ident in ident_ctx.unwrap_explicit()?.children()? {
                let ic = ident.children()?;
                if ic.len() < 2 {
                    continue;
                }
                let keyset = parse_der(&ic[1].value)?;
                let inner = if keyset.cls == DER_APPLICATION {
                    keyset.unwrap_explicit()?.children()?
                } else {
                    keyset.children()?
                };
                if inner.len() >= 2 {
                    for k in inner[1].children()? {
                        if let Ok(sk) = private_key_from_der(&k.raw) {
                            idents.push(sk);
                        }
                    }
                }
            }
        }

        Ok((symm, idents))
    }
}
