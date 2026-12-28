//! CKKS decryption & encryption pipeline:
//! `tlkshare -> TLK -> synckey (class key) -> wrappedkey (item key) -> item plist`.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use icp_crypto::ckks::{
    CKKS_PADDING_BLOCK_SIZE, authenticated_data_v2, decrypt_item, ecies_decrypt_sf, encrypt_item,
    siv_unwrap, siv_wrap,
};
use icp_crypto::passkey::{
    CborValue, encode_cbor, generate_x963_p256_key, normalize_rp_id, parse_x963_p256_key,
};
use icp_proto::ckks::{CKValue, CloudKitRecord};
use icp_proto::codec::{decode_fields, first_bytes, first_str};
use icp_proto::nska;
use icp_vault::store::{AGRP_PASSKEY, Passkey};
use p384::SecretKey as P384SecretKey;
use plist::{Date as PlistDate, Dictionary, Value as PlistValue};
use rand::RngCore;
use sha1::{Digest as Sha1Digest, Sha1};
use zeroize::Zeroize;

use crate::{ClientError, Result};

const APPLE_EPOCH_UNIX: u64 = 978_307_200; // 2001-01-01T00:00:00Z

/// Unwrap all `tlkshare` records addressed to `our_peer_id` using `our_enc_key`.
/// Returns `{tlkUuid: raw_tlk_bytes}`.
pub fn unwrap_tlkshares(
    tlkshares: &[CloudKitRecord],
    our_peer_id: &str,
    our_enc_key: &P384SecretKey,
) -> HashMap<String, Vec<u8>> {
    let mut tlks = HashMap::new();
    for share in tlkshares {
        if share.get_str("receiver") != Some(our_peer_id) {
            continue;
        }
        let Some(wrapped_b64) = share.get_str("wrappedkey") else {
            continue;
        };
        let Ok(wrapped) = B64.decode(wrapped_b64) else {
            continue;
        };
        let Ok(ies) = nska::expand(&wrapped) else {
            continue;
        };
        let Ok(serialized) = ecies_decrypt_sf(our_enc_key, &ies) else {
            continue;
        };
        let Ok(f) = decode_fields(&serialized) else {
            continue;
        };
        let key_id = first_str(&f, 1).unwrap_or_default();
        let Some(tlk) = first_bytes(&f, 4) else {
            continue;
        };
        if !key_id.is_empty() && !tlk.is_empty() {
            tlks.insert(key_id, tlk.to_vec());
        }
    }
    tlks
}

/// Unwrap each `synckey` record using its parent TLK -> `{keyId: 64-byte SIV class key}`.
pub fn unwrap_class_keys(
    synckeys: &[CloudKitRecord],
    tlks: &HashMap<String, Vec<u8>>,
) -> HashMap<String, Vec<u8>> {
    let mut keys = HashMap::new();
    for sk in synckeys {
        let Some(parent) = sk.get_str("parentkeyref") else {
            continue;
        };
        let Some(tlk) = tlks.get(parent) else {
            continue;
        };
        let Some(wrapped_b64) = sk.get_str("wrappedkey") else {
            continue;
        };
        let Ok(wrapped) = B64.decode(wrapped_b64) else {
            continue;
        };
        if let Ok(key) = siv_unwrap(tlk, &wrapped, &[]) {
            keys.insert(sk.record_name.clone(), key);
        }
    }
    keys
}

/// Decrypt each `item` record whose parent class key we hold -> list of item plist dicts.
/// Attaches `_ck_uuid` and `_ck_etag` metadata onto each decrypted dictionary.
pub fn decrypt_items(
    items: &[CloudKitRecord],
    class_keys: &HashMap<String, Vec<u8>>,
) -> Vec<Dictionary> {
    let mut out = Vec::new();
    for it in items {
        let Some(parent) = it.get_str("parentkeyref") else {
            continue;
        };
        let Some(ck) = class_keys.get(parent) else {
            continue;
        };
        let Some(data) = it.get_bytes("data") else {
            continue;
        };
        let Some(wrapped_b64) = it.get_str("wrappedkey") else {
            continue;
        };
        let Ok(wrapped) = B64.decode(wrapped_b64) else {
            continue;
        };
        let Ok(mut item_key) = siv_unwrap(ck, &wrapped, &[]) else {
            continue;
        };
        let encver = it
            .fields
            .get("encver")
            .and_then(|v| v.as_i64())
            .unwrap_or(2);
        let generation = it.fields.get("gen").and_then(|v| v.as_i64()).unwrap_or(0);
        let aad = authenticated_data_v2(&it.record_name, &it.fields, encver, generation, parent);
        let decrypted = decrypt_item(&item_key, data, &aad);
        item_key.zeroize();

        let Ok(mut plaintext) = decrypted else {
            continue;
        };
        if let Ok(PlistValue::Dictionary(mut dict)) = plist::from_bytes::<PlistValue>(&plaintext) {
            dict.insert(
                "_ck_uuid".into(),
                PlistValue::String(it.record_name.clone()),
            );
            dict.insert(
                "_ck_etag".into(),
                PlistValue::String(it.etag.clone().unwrap_or_default()),
            );
            out.push(dict);
        }
        plaintext.zeroize();
    }
    out
}

/// Full decryption pipeline from grouped CKKS records to plaintext plist dictionaries.
pub fn decrypt_all(
    records_by_type: &HashMap<String, Vec<CloudKitRecord>>,
    our_peer_id: &str,
    our_enc_key: &P384SecretKey,
    extra_tlks: Option<&HashMap<String, Vec<u8>>>,
) -> Vec<Dictionary> {
    let mut tlks = records_by_type
        .get("tlkshare")
        .map(|s| unwrap_tlkshares(s, our_peer_id, our_enc_key))
        .unwrap_or_default();
    if let Some(extra) = extra_tlks {
        for (k, v) in extra {
            tlks.insert(k.clone(), v.clone());
        }
    }
    let class_keys = records_by_type
        .get("synckey")
        .map(|sk| unwrap_class_keys(sk, &tlks))
        .unwrap_or_default();
    records_by_type
        .get("item")
        .map(|items| decrypt_items(items, &class_keys))
        .unwrap_or_default()
}

/// Build an Apple `com.apple.cfnetwork` (`inet`) web password plist dictionary.
pub fn build_inet_password_plist(
    domain: &str,
    username: &str,
    password: &str,
    label: Option<&str>,
    comment: &str,
) -> Result<Dictionary> {
    let mut srvr = domain.trim().to_string();
    let mut protocol = "htps".to_string();
    if let Some((scheme, rest)) = srvr.split_once("://") {
        if scheme.eq_ignore_ascii_case("http") {
            protocol = "http".to_string();
        } else if scheme.eq_ignore_ascii_case("https") {
            protocol = "htps".to_string();
        }
        srvr = rest.split('/').next().unwrap_or("").to_string();
    }
    if srvr.is_empty() {
        return Err(ClientError::Octagon("domain/server cannot be empty".into()));
    }
    let now = PlistDate::from(SystemTime::now());
    let default_label = if username.is_empty() {
        srvr.clone()
    } else {
        format!("{srvr} ({username})")
    };
    let final_label = label
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or(default_label);

    let mut d = Dictionary::new();
    d.insert("acct".into(), PlistValue::String(username.to_string()));
    d.insert("agrp".into(), PlistValue::String("com.apple.cfnetwork".into()));
    d.insert("atyp".into(), PlistValue::String("form".into()));
    d.insert("cdat".into(), PlistValue::Date(now));
    d.insert("class".into(), PlistValue::String("inet".into()));
    d.insert("desc".into(), PlistValue::String("Web form password".into()));
    d.insert("icmt".into(), PlistValue::String(comment.to_string()));
    d.insert("labl".into(), PlistValue::String(final_label));
    d.insert("mdat".into(), PlistValue::Date(now));
    d.insert("musr".into(), PlistValue::Data(Vec::new()));
    d.insert("path".into(), PlistValue::String(String::new()));
    d.insert("pdmn".into(), PlistValue::String("ak".into()));
    d.insert("port".into(), PlistValue::Integer(0.into()));
    d.insert("ptcl".into(), PlistValue::String(protocol));
    d.insert("sdmn".into(), PlistValue::String(String::new()));
    d.insert("srvr".into(), PlistValue::String(srvr));
    d.insert("tomb".into(), PlistValue::Integer(0.into()));
    d.insert("v_Data".into(), PlistValue::Data(password.as_bytes().to_vec()));
    Ok(d)
}

/// Build an Apple `com.apple.webkit.webauthn` passkey plist dictionary and its parsed `Passkey`.
pub fn build_webauthn_passkey_plist(
    rp_id: &str,
    user_handle: &[u8],
    user_name: &str,
    display_name: Option<&str>,
    private_key_x963: Option<&[u8]>,
    prf_secret: Option<&[u8]>,
) -> Result<(Dictionary, Passkey)> {
    let rp = normalize_rp_id(rp_id);
    if rp.is_empty() {
        return Err(ClientError::Octagon("rp_id cannot be empty".into()));
    }
    if user_handle.is_empty() || user_handle.len() > 64 {
        return Err(ClientError::Octagon(
            "user_handle must be 1..=64 bytes".into(),
        ));
    }

    let (raw_key, cred_id) = match private_key_x963 {
        Some(k) => {
            parse_x963_p256_key(k)?;
            let cid = Sha1::digest(&k[..65]).to_vec();
            (k.to_vec(), cid)
        }
        None => generate_x963_p256_key(),
    };

    let disp = display_name.unwrap_or(user_name);
    let mut atag_entries = vec![
        (CborValue::Text("id".into()), CborValue::Bytes(user_handle.to_vec())),
        (CborValue::Text("name".into()), CborValue::Text(user_name.to_string())),
        (CborValue::Text("displayName".into()), CborValue::Text(disp.to_string())),
    ];
    if let Some(prf) = prf_secret {
        atag_entries.push((
            CborValue::Text("prfCredRandomWithUV".into()),
            CborValue::Bytes(prf.to_vec()),
        ));
    }
    let atag = encode_cbor(&CborValue::Map(atag_entries));

    let now = PlistDate::from(SystemTime::now());
    let apple_epoch = PlistDate::from(UNIX_EPOCH + Duration::from_secs(APPLE_EPOCH_UNIX));

    let mut d = Dictionary::new();
    d.insert("agrp".into(), PlistValue::String(AGRP_PASSKEY.into()));
    d.insert("alis".into(), PlistValue::Data(cred_id.clone()));
    d.insert("asen".into(), PlistValue::Integer(0.into()));
    d.insert("atag".into(), PlistValue::Data(atag));
    d.insert("bsiz".into(), PlistValue::Integer(256.into()));
    d.insert("cdat".into(), PlistValue::Date(now));
    d.insert("class".into(), PlistValue::String("keys".into()));
    d.insert("crtr".into(), PlistValue::Integer(0.into()));
    d.insert("decr".into(), PlistValue::Integer(1.into()));
    d.insert("drve".into(), PlistValue::Integer(1.into()));
    d.insert("edat".into(), PlistValue::Date(apple_epoch));
    d.insert("encr".into(), PlistValue::Integer(0.into()));
    d.insert("esiz".into(), PlistValue::Integer(256.into()));
    d.insert("extr".into(), PlistValue::Integer(1.into()));
    d.insert("kcls".into(), PlistValue::Integer(1.into()));
    d.insert("klbl".into(), PlistValue::Data(cred_id));
    d.insert("labl".into(), PlistValue::String(rp));
    d.insert("mdat".into(), PlistValue::Date(now));
    d.insert("modi".into(), PlistValue::Integer(1.into()));
    d.insert("musr".into(), PlistValue::Data(Vec::new()));
    d.insert("next".into(), PlistValue::Integer(0.into()));
    d.insert("pdmn".into(), PlistValue::String("ak".into()));
    d.insert("perm".into(), PlistValue::Integer(1.into()));
    d.insert("priv".into(), PlistValue::Integer(1.into()));
    d.insert("sdat".into(), PlistValue::Date(apple_epoch));
    d.insert("sens".into(), PlistValue::Integer(0.into()));
    d.insert("sign".into(), PlistValue::Integer(1.into()));
    d.insert("snrc".into(), PlistValue::Integer(0.into()));
    d.insert("tomb".into(), PlistValue::Integer(0.into()));
    d.insert("type".into(), PlistValue::Integer(73.into()));
    d.insert("unwp".into(), PlistValue::Integer(1.into()));
    d.insert("v_Data".into(), PlistValue::Data(raw_key));
    d.insert("vrfy".into(), PlistValue::Integer(0.into()));
    d.insert("vyrc".into(), PlistValue::Integer(0.into()));
    d.insert("wrap".into(), PlistValue::Integer(0.into()));

    let pk = Passkey::from_item(&d, "").ok_or_else(|| {
        ClientError::Octagon("generated passkey failed Passkey::from_item validation".into())
    })?;
    Ok((d, pk))
}

/// Encrypt a keychain item plist into CloudKit CKKS `item` fields (encver 2).
pub fn encrypt_item_record(
    uuid: &str,
    item_dict: &Dictionary,
    parent_key_id: &str,
    parent_class_key64: &[u8],
    encver: i64,
    generation: i64,
    existing_fields: Option<&BTreeMap<String, CKValue>>,
) -> Result<BTreeMap<String, CKValue>> {
    if parent_class_key64.len() != 64 {
        return Err(ClientError::Octagon(format!(
            "parent class key must be 64 bytes (got {})",
            parent_class_key64.len()
        )));
    }
    if item_dict
        .get("tomb")
        .and_then(|v| v.as_signed_integer())
        .unwrap_or(0)
        != 0
    {
        return Err(ClientError::Octagon(
            "CKKS item records must not be uploaded as tombstones (use RecordDelete)".into(),
        ));
    }

    let mut item_key = [0u8; 64];
    rand::thread_rng().fill_bytes(&mut item_key);
    let wrapped_raw = siv_wrap(parent_class_key64, &item_key, &[])?;
    let wrapped_b64 = B64.encode(&wrapped_raw);

    let mut clean = Dictionary::new();
    for (k, v) in item_dict {
        if !k.starts_with("_ck_") {
            clean.insert(k.clone(), v.clone());
        }
    }
    let mut plist_bytes = Vec::new();
    plist::to_writer_binary(&mut plist_bytes, &PlistValue::Dictionary(clean.clone()))?;

    let extra_block = clean
        .get("v_Data")
        .and_then(|v| v.as_data())
        .map(|d| d.len() < CKKS_PADDING_BLOCK_SIZE)
        .unwrap_or(false);

    let empty_fields = BTreeMap::new();
    let aad = authenticated_data_v2(
        uuid,
        existing_fields.unwrap_or(&empty_fields),
        encver,
        generation,
        parent_key_id,
    );
    let enc_data = encrypt_item(&item_key, &plist_bytes, &aad, extra_block, None)?;
    item_key.zeroize();
    plist_bytes.zeroize();

    let mut fields = BTreeMap::new();
    fields.insert("data".into(), CKValue::Bytes(enc_data));
    fields.insert("encver".into(), CKValue::Int64(encver));
    fields.insert("gen".into(), CKValue::Int64(generation));
    fields.insert(
        "parentkeyref".into(),
        CKValue::reference(parent_key_id.to_string()),
    );
    fields.insert(
        "uploadver".into(),
        CKValue::String("macOS 22.3.0 (22D68)".into()),
    );
    fields.insert("wrappedkey".into(), CKValue::String(wrapped_b64));
    Ok(fields)
}
