//! Read-only CloudKit PCS shared password groups (`com.apple.security.shared.keychain`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use icp_crypto::pcs::{PcsKey, ShareProtection, decrypt_with_any, private_key_from_der};
use icp_proto::ckks::{build_retrieve_changes_request, parse_zone_changes_response};
use icp_proto::cloudkit::{KCSHARING_BUNDLE, KCSHARING_CONTAINER};
use icp_proto::codec::{all_bytes, decode_fields, first_bytes, first_fixed64, first_str, first_varint};
use icp_vault::store::{DeviceIdentity, Session};
use p256::SecretKey as P256SecretKey;
use plist::{Dictionary, Value as PlistValue};
use serde_json::{Map, Value};

use crate::anisette::AnisetteClient;
use crate::cloudkit::{CloudKitTransport, ck_app_init};
use crate::icloud::json_val_to_string;
use crate::{ClientError, Result};

#[derive(Debug, Clone)]
pub struct SharedGroup {
    pub id: String,
    pub name: String,
    pub items: Vec<Dictionary>,
}

struct RawSharingRecord {
    name: String,
    rtype: String,
    fields: HashMap<String, Vec<u8>>,
    protection: Option<Vec<u8>>,
}

/// Index PCS service-key DER by public X coordinate (from `com.apple.ProtectedCloudStorage*` items).
pub fn keychain_key_index(items: &[Dictionary]) -> HashMap<Vec<u8>, Vec<u8>> {
    let mut out = HashMap::new();
    for it in items {
        let agrp = it.get("agrp").and_then(|v| v.as_string()).unwrap_or("");
        if !agrp.starts_with("com.apple.ProtectedCloudStorage") {
            continue;
        }
        let Some(acct) = it.get("acct").and_then(|v| v.as_string()) else {
            continue;
        };
        let Some(data) = it.get("v_Data").and_then(|v| v.as_data()) else {
            continue;
        };
        if let Ok(x) = B64.decode(acct) {
            out.insert(x, data.to_vec());
        }
    }
    out
}

/// Fetch and decrypt owned shared-password groups (read-only, best-effort).
pub async fn fetch_shared_groups(
    session: &mut Session,
    device: &DeviceIdentity,
    anisette: &AnisetteClient,
    keychain_items: &[Dictionary],
) -> Result<Vec<SharedGroup>> {
    let mme = session
        .mme
        .as_ref()
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let tokens = mme
        .get("tokens")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let ck_token = tokens
        .get("cloudKitToken")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mme_token = mme
        .get("mmeAuthToken")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let dsid = mme
        .get("dsid")
        .and_then(json_val_to_string)
        .or_else(|| session.dsid_numeric.as_ref().and_then(json_val_to_string))
        .unwrap_or_default();

    if ck_token.is_empty() || mme_token.is_empty() {
        return Err(ClientError::Octagon("no CloudKit token in session".into()));
    }

    let user_id = match mme.get("kcsharingUserId").and_then(|v| v.as_str()) {
        Some(uid) if !uid.is_empty() => uid.to_string(),
        _ => {
            let uid =
                ck_app_init(KCSHARING_CONTAINER, KCSHARING_BUNDLE, &dsid, &mme_token, anisette)
                    .await?;
            let mut mme_map: Map<String, Value> = mme;
            mme_map.insert("kcsharingUserId".into(), Value::String(uid.clone()));
            session.mme = Some(Value::Object(mme_map));
            uid
        }
    };

    let transport = CloudKitTransport::with_container(
        ck_token,
        user_id,
        device.to_proto_config(),
        anisette,
        KCSHARING_CONTAINER,
    )?;

    let mut zones = Vec::new();
    let mut continuation: Option<Vec<u8>> = None;
    for _ in 0..25 {
        let raw = transport
            .fetch_zone_changes(continuation.as_deref(), KCSHARING_BUNDLE)
            .await?;
        let page = parse_zone_changes_response(&raw)?;
        zones.extend(page.zones);
        continuation = page.continuation_token;
        if page.status == Some(2) || continuation.is_none() {
            break;
        }
    }

    let deleted: HashSet<String> = zones
        .iter()
        .filter(|z| z.change_type == 2)
        .map(|z| z.name.clone())
        .collect();
    let mut live: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for z in zones {
        if z.name.starts_with("group-") && !deleted.contains(&z.name) {
            live.insert(z.name, z.raw);
        }
    }

    let key_index = keychain_key_index(keychain_items);
    let mut groups = Vec::new();

    for (name, zone_raw) in live {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let Ok((idents, default_keys)) = open_zone(&transport, &zone_raw, &key_index).await else {
            tracing::warn!("shared group {name}: cannot open");
            continue;
        };
        let Ok(records) = fetch_sharing_records(&transport, &zone_raw).await else {
            tracing::warn!("shared group {name}: failed to fetch records");
            continue;
        };

        let mut group = SharedGroup {
            id: name.strip_prefix("group-").unwrap_or(&name).to_string(),
            name: String::new(),
            items: Vec::new(),
        };

        for rec in records {
            let keys = match &rec.protection {
                Some(prot) => match ShareProtection::parse(prot).and_then(|p| p.open(&idents)) {
                    Ok((k, _)) => k,
                    Err(_) => continue,
                },
                None => default_keys.clone(),
            };
            if rec.rtype == "cloudkit.share" {
                if let Some(raw) = decrypt_field(&rec, &name, "displayName", &keys) {
                    if let Ok(f) = decode_fields(&raw) {
                        if let Some(dn) = first_str(&f, 6) {
                            group.name = dn;
                        }
                    }
                }
            } else if rec.rtype == "item" {
                if let Some(payload) = decrypt_field(&rec, &name, "payload", &keys) {
                    if let Some(item) = sharing_item_to_keychain(&payload) {
                        group.items.push(item);
                    }
                }
            }
        }
        groups.push(group);
    }

    Ok(groups)
}

async fn open_zone(
    transport: &CloudKitTransport<'_>,
    zone_raw: &[u8],
    key_index: &HashMap<Vec<u8>, Vec<u8>>,
) -> Result<(Vec<P256SecretKey>, Vec<PcsKey>)> {
    let resp = transport.fetch_zone(zone_raw, KCSHARING_BUNDLE).await?;
    let rf = decode_fields(&resp)?;
    let summary = first_bytes(&rf, 1).unwrap_or(&[]);
    let sf = decode_fields(summary)?;
    let zone = first_bytes(&sf, 1).unwrap_or(&[]);
    let zf = decode_fields(zone)?;

    let prot_blob = first_bytes(&zf, 3)
        .and_then(|b| decode_fields(b).ok())
        .and_then(|f| first_bytes(&f, 1).map(|x| x.to_vec()))
        .ok_or_else(|| ClientError::Octagon("shared zone missing protection info".into()))?;
    let rec_prot_blob = first_bytes(&zf, 6)
        .and_then(|b| decode_fields(b).ok())
        .and_then(|f| first_bytes(&f, 1).map(|x| x.to_vec()));

    let prot = ShareProtection::parse(&prot_blob)?;
    let privs: Vec<P256SecretKey> = prot
        .public_keys()
        .into_iter()
        .filter_map(|x| key_index.get(x))
        .filter_map(|der| private_key_from_der(der).ok())
        .collect();
    if privs.is_empty() {
        return Err(ClientError::Octagon(
            "no PCS service key in keychain for shared group".into(),
        ));
    }
    let (_, idents) = prot.open(&privs)?;
    let default_keys = match rec_prot_blob {
        Some(rp) => ShareProtection::parse(&rp)?.open(&idents)?.0,
        None => Vec::new(),
    };
    Ok((idents, default_keys))
}

async fn fetch_sharing_records(
    transport: &CloudKitTransport<'_>,
    zone_raw: &[u8],
) -> Result<Vec<RawSharingRecord>> {
    let mut out = Vec::new();
    let mut continuation: Option<Vec<u8>> = None;
    for _ in 0..50 {
        let req = build_retrieve_changes_request(zone_raw, continuation.as_deref(), 200);
        let raw = transport.fetch_records(&req, KCSHARING_BUNDLE).await?;
        let f = decode_fields(&raw)?;
        for change in all_bytes(&f, 1) {
            if let Ok(cf) = decode_fields(change) {
                if let Some(rec) = first_bytes(&cf, 5) {
                    if let Ok(parsed) = parse_raw_sharing_record(rec) {
                        out.push(parsed);
                    }
                }
            }
        }
        continuation = first_bytes(&f, 2).map(|b| b.to_vec());
        if first_varint(&f, 4) != Some(1) || continuation.is_none() {
            break;
        }
    }
    Ok(out)
}

fn parse_raw_sharing_record(raw: &[u8]) -> Result<RawSharingRecord> {
    let f = decode_fields(raw)?;
    let name = first_bytes(&f, 2)
        .and_then(|rid| decode_fields(rid).ok())
        .and_then(|rf| first_bytes(&rf, 1).map(|b| b.to_vec()))
        .and_then(|idv| decode_fields(&idv).ok())
        .and_then(|idvf| first_str(&idvf, 1))
        .unwrap_or_default();
    let rtype = first_bytes(&f, 3)
        .and_then(|tb| decode_fields(tb).ok())
        .and_then(|tf| first_str(&tf, 1))
        .unwrap_or_default();

    let mut fields = HashMap::new();
    for fld in all_bytes(&f, 7) {
        if let Ok(ff) = decode_fields(fld) {
            if let (Some(ident), Some(val)) = (first_bytes(&ff, 1), first_bytes(&ff, 2)) {
                if let (Ok(id_f), Ok(v_f)) = (decode_fields(ident), decode_fields(val)) {
                    let fname = first_str(&id_f, 1).unwrap_or_default();
                    if let Some(data) = first_bytes(&v_f, 2) {
                        fields.insert(fname, data.to_vec());
                    }
                }
            }
        }
    }

    let protection = first_bytes(&f, 13)
        .and_then(|p| decode_fields(p).ok())
        .and_then(|pf| first_bytes(&pf, 1).map(|b| b.to_vec()));

    Ok(RawSharingRecord {
        name,
        rtype,
        fields,
        protection,
    })
}

fn decrypt_field(
    rec: &RawSharingRecord,
    zone_name: &str,
    fname: &str,
    keys: &[PcsKey],
) -> Option<Vec<u8>> {
    let data = rec.fields.get(fname)?;
    let aad = format!("{zone_name}-{}-{fname}", rec.name);
    decrypt_with_any(keys, data, aad.as_bytes()).ok()
}

fn sharing_item_to_keychain(payload: &[u8]) -> Option<Dictionary> {
    let outer = decode_fields(payload).ok()?;
    let ip = first_bytes(&outer, 3)?;
    let f = decode_fields(ip).ok()?;

    let mut d = Dictionary::new();
    d.insert(
        "agrp".into(),
        PlistValue::String(first_str(&f, 1).unwrap_or_default()),
    );
    if let Some(m) = first_fixed64(&f, 2) {
        d.insert("mdat".into(), PlistValue::Real(f64::from_bits(m)));
    }
    if let Some(c) = first_fixed64(&f, 3) {
        d.insert("cdat".into(), PlistValue::Real(f64::from_bits(c)));
    }
    d.insert(
        "acct".into(),
        PlistValue::String(first_str(&f, 4).unwrap_or_default()),
    );
    d.insert(
        "srvr".into(),
        PlistValue::String(first_str(&f, 6).unwrap_or_default()),
    );
    d.insert(
        "v_Data".into(),
        PlistValue::Data(first_bytes(&f, 9).unwrap_or(&[]).to_vec()),
    );
    d.insert(
        "labl".into(),
        PlistValue::String(first_str(&f, 12).unwrap_or_default()),
    );
    d.insert(
        "desc".into(),
        PlistValue::String(first_str(&f, 24).unwrap_or_default()),
    );
    if let Some(path) = first_str(&f, 10) {
        if !path.is_empty() {
            d.insert("path".into(), PlistValue::String(path));
        }
    }
    Some(d)
}
