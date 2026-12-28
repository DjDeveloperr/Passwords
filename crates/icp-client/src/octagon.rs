//! Octagon peer identity, escrow-recovery join, CKKS keychain sync,
//! and strictly guarded password/passkey writes.

use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use icp_crypto::escrow::{OtBottle, recover_identity};
use icp_crypto::octagon::{
    PeerKey, PeerKeySet, PeerKeySetStorage, UCV_FOLLOWING, build_dynamic_info,
    build_permanent_info, build_stable_info, parse_dynamic_info_data, parse_stable_info_data,
};
use icp_crypto::passkey::PasskeyRegistration;
use icp_proto::ckks::{
    CloudKitRecord, KEYCHAIN_ZONES, SAVE_SEMANTICS_IF_NOT_EXISTS, SAVE_SEMANTICS_IF_UNCHANGED,
    build_record_delete_request, build_record_save_request, build_retrieve_changes_request,
    encode_record, parse_record, parse_record_save_response, parse_retrieve_changes_response,
    record_zone_identifier,
};
use icp_proto::cloudkit::{CUTTLEFISH_BUNDLE, CUTTLEFISH_CONTAINER};
use icp_proto::codec::{all_bytes, decode_fields, first_bytes, first_str};
use icp_proto::cuttlefish::{
    FetchChangesResponse, SignedBlob, encode_cuttlefish_peer, encode_fetch_changes_request,
    encode_fetch_recoverable_tlkshares_request, encode_fetch_viable_bottles_request,
    encode_join_with_voucher_request, parse_fetch_changes_response,
    parse_recoverable_tlkshares_response,
};
use icp_vault::store::{
    Credential, CredentialStore, DeviceIdentity, Passkey, PasskeyStore, Session, VaultIo,
    normalize_rp_id, now_unix,
};
use plist::{Date as PlistDate, Dictionary, Value as PlistValue};
use serde_json::{Map, Value, json};

use crate::anisette::AnisetteClient;
use crate::cloudkit::{CloudKitTransport, DEFAULT_GATEWAY, ck_app_init_at};
use crate::escrow::EscrowClient;
use crate::icloud::json_val_to_string;
use crate::pipeline::{
    build_inet_password_plist, build_webauthn_passkey_plist, decrypt_all, decrypt_items,
    encrypt_item_record, unwrap_class_keys, unwrap_tlkshares,
};
use crate::sharing::fetch_shared_groups;
use crate::{ClientError, Result};

pub const FROZEN_POLICY_VERSION: u64 = 5;
pub const FROZEN_POLICY_HASH: &str = "SHA256:O/ECQlWhvNlLmlDNh2+nal/yekUC87bXpV3k+6kznSo=";
pub const FLEXIBLE_POLICY_VERSION: u64 = 20;
pub const FLEXIBLE_POLICY_HASH: &str = "SHA256:OIzjC3WyLGrM8GAd/EyIfVzTJdYmcGoKPFdQeWeRZTY=";
pub const PEER_MODEL_ID: &str = "MacBookPro18,3";
pub const PEER_OS_VERSION: &str = "macOS 13.4.1 (22F8)";

#[derive(Debug, Clone)]
pub struct RecoverableBottle {
    pub id: String,
    pub otbottle: Vec<u8>,
    pub meta: Dictionary,
}

#[derive(Debug, Clone)]
pub struct SavedPasswordResult {
    pub uuid: String,
    pub etag: String,
    pub parent_key_id: String,
    pub domain: String,
    pub username: String,
    pub title: String,
    pub mdat: f64,
}

#[derive(Debug, Clone)]
pub struct SavedPasskeyResult {
    pub uuid: String,
    pub etag: String,
    pub parent_key_id: String,
    pub passkey: Passkey,
    pub registration: PasskeyRegistration,
}

#[derive(Debug, Clone)]
pub struct SyncOutcome {
    pub credentials: CredentialStore,
    pub passkeys: PasskeyStore,
}

/// Generate (once) and persist the Octagon self-peer identity into `session.octagon`.
pub fn ensure_peer_identity(session: &mut Session, device: &DeviceIdentity) -> Result<()> {
    if session
        .octagon
        .as_ref()
        .and_then(|o| o.get("peer_id"))
        .and_then(|v| v.as_str())
        .map(|s| !s.is_empty())
        .unwrap_or(false)
    {
        return Ok(());
    }

    let keys = PeerKeySet::generate();
    let machine_id = if !device.device_id.is_empty() {
        device.device_id.clone()
    } else {
        session
            .dsid_numeric
            .as_ref()
            .and_then(json_val_to_string)
            .unwrap_or_default()
    };
    let serial = if device.serial.is_empty() {
        "0000000000"
    } else {
        &device.serial
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let perm = build_permanent_info(&keys, &machine_id, PEER_MODEL_ID, 1, now_secs);
    let stable = build_stable_info(
        &keys,
        1,
        FROZEN_POLICY_VERSION,
        FROZEN_POLICY_HASH,
        FLEXIBLE_POLICY_VERSION,
        FLEXIBLE_POLICY_HASH,
        "",
        serial,
        PEER_OS_VERSION,
        UCV_FOLLOWING,
        false,
    );
    let dynamic = build_dynamic_info(&keys, 1, std::slice::from_ref(&perm.peer_id), &[], &[]);

    let oct = json!({
        "peer_id": perm.peer_id,
        "keys": keys.to_storage(),
        "permanent": {
            "data": hex::encode(&perm.data),
            "sig": hex::encode(&perm.sig),
        },
        "stable": {
            "data": hex::encode(&stable.data),
            "sig": hex::encode(&stable.sig),
        },
        "dynamic": {
            "data": hex::encode(&dynamic.data),
            "sig": hex::encode(&dynamic.sig),
        },
        "created_at": now_secs,
    });
    session.octagon = Some(oct);
    Ok(())
}

pub fn load_peer_keys(oct_state: &Value) -> Result<PeerKeySet> {
    let storage_val = oct_state
        .get("keys")
        .ok_or_else(|| ClientError::Octagon("session.octagon missing keys".into()))?;
    let storage: PeerKeySetStorage = serde_json::from_value(storage_val.clone())?;
    Ok(PeerKeySet::from_storage(&storage)?)
}

pub fn trust_from_changes(
    changes: &FetchChangesResponse,
    sponsor_peer_id: &str,
) -> (Vec<String>, u64, u64) {
    let mut max_stable = 0u64;
    let mut sponsor_includeds = Vec::new();
    let mut sponsor_dyn_clock = 0u64;

    for p in &changes.peers {
        if let Some(si) = &p.stable_info {
            if let Ok(parsed) = parse_stable_info_data(&si.info) {
                max_stable = max_stable.max(parsed.clock);
            }
        }
        if p.hash == sponsor_peer_id {
            if let Some(di) = &p.dynamic_info {
                if let Ok(parsed) = parse_dynamic_info_data(&di.info) {
                    sponsor_includeds = parsed.included;
                    sponsor_dyn_clock = parsed.clock;
                }
            }
        }
    }
    (sponsor_includeds, max_stable + 1, sponsor_dyn_clock + 1)
}

pub fn build_join_peer(
    oct_state: &Value,
    keys: &PeerKeySet,
    voucher: &SignedBlob,
    included_peer_ids: &[String],
    stable_clock: u64,
    dynamic_clock: u64,
    serial: &str,
) -> Result<Vec<u8>> {
    let our_peer_id = oct_state
        .get("peer_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ClientError::Octagon("octagon missing peer_id".into()))?;

    let perm_data = hex::decode(
        oct_state
            .get("permanent")
            .and_then(|p| p.get("data"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| ClientError::Octagon("octagon missing permanent.data".into()))?,
    )
    .map_err(|e| ClientError::Octagon(format!("invalid permanent.data hex: {e}")))?;
    let perm_sig = hex::decode(
        oct_state
            .get("permanent")
            .and_then(|p| p.get("sig"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| ClientError::Octagon("octagon missing permanent.sig".into()))?,
    )
    .map_err(|e| ClientError::Octagon(format!("invalid permanent.sig hex: {e}")))?;

    let stable = build_stable_info(
        keys,
        stable_clock,
        FROZEN_POLICY_VERSION,
        FROZEN_POLICY_HASH,
        FLEXIBLE_POLICY_VERSION,
        FLEXIBLE_POLICY_HASH,
        "",
        serial,
        PEER_OS_VERSION,
        UCV_FOLLOWING,
        false,
    );

    let mut seen = HashSet::new();
    let mut includeds = Vec::new();
    for id in included_peer_ids
        .iter()
        .map(String::as_str)
        .chain(std::iter::once(our_peer_id))
    {
        if seen.insert(id.to_string()) {
            includeds.push(id.to_string());
        }
    }
    let dynamic = build_dynamic_info(keys, dynamic_clock, &includeds, &[], &[]);

    Ok(encode_cuttlefish_peer(
        our_peer_id,
        &SignedBlob {
            info: perm_data,
            sig: perm_sig,
        },
        &SignedBlob {
            info: stable.data,
            sig: stable.sig,
        },
        &SignedBlob {
            info: dynamic.data,
            sig: dynamic.sig,
        },
        Some(voucher),
    ))
}

pub struct OctagonClient<'a> {
    pub user_id: String,
    device: &'a DeviceIdentity,
    anisette: &'a AnisetteClient,
    transport: CloudKitTransport<'a>,
}

impl<'a> OctagonClient<'a> {
    pub async fn connect(
        session: &mut Session,
        device: &'a DeviceIdentity,
        anisette: &'a AnisetteClient,
    ) -> Result<Self> {
        Self::connect_with_gateway(session, device, anisette, DEFAULT_GATEWAY).await
    }

    pub async fn connect_with_gateway(
        session: &mut Session,
        device: &'a DeviceIdentity,
        anisette: &'a AnisetteClient,
        gateway: &str,
    ) -> Result<Self> {
        let mme = session
            .mme
            .as_ref()
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        let ck_token = mme
            .get("tokens")
            .and_then(|v| v.as_object())
            .and_then(|t| t.get("cloudKitToken"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ClientError::Octagon("no cloudKitToken in session - run login first".into()))?
            .to_string();
        let mme_dsid = mme
            .get("dsid")
            .and_then(json_val_to_string)
            .or_else(|| session.dsid_numeric.as_ref().and_then(json_val_to_string))
            .unwrap_or_default();
        let mme_token = mme
            .get("mmeAuthToken")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let user_id = match mme.get("cloudKitUserId").and_then(|v| v.as_str()) {
            Some(uid) if !uid.is_empty() => uid.to_string(),
            _ => {
                if mme_token.is_empty() {
                    return Err(ClientError::Octagon(
                        "no mmeAuthToken in session - run login".into(),
                    ));
                }
                let uid = ck_app_init_at(
                    gateway,
                    CUTTLEFISH_CONTAINER,
                    CUTTLEFISH_BUNDLE,
                    &mme_dsid,
                    &mme_token,
                    anisette,
                )
                .await?;
                let mut mme_map: Map<String, Value> = mme;
                mme_map.insert("cloudKitUserId".into(), Value::String(uid.clone()));
                session.mme = Some(Value::Object(mme_map));
                uid
            }
        };

        let transport = CloudKitTransport::with_container_and_gateway(
            ck_token,
            user_id.clone(),
            device.to_proto_config(),
            anisette,
            CUTTLEFISH_CONTAINER,
            gateway,
        )?;

        Ok(Self {
            user_id,
            device,
            anisette,
            transport,
        })
    }

    pub async fn fetch_changes(&self, sync_token: Option<&str>) -> Result<FetchChangesResponse> {
        let req = encode_fetch_changes_request(sync_token);
        let res = self.transport.invoke("fetchChanges", &req).await?;
        let raw = res.serialized_result()?;
        Ok(parse_fetch_changes_response(&raw)?)
    }

    pub async fn fetch_viable_bottles(&self) -> Result<Vec<(String, Vec<u8>)>> {
        let req = encode_fetch_viable_bottles_request("", "", "", "");
        let res = self.transport.invoke("fetchViableBottles", &req).await?;
        let raw = res.serialized_result()?;
        let f = decode_fields(&raw)?;
        let mut out = Vec::new();
        for ed in all_bytes(&f, 1) {
            if let Ok(edf) = decode_fields(ed) {
                let id = first_str(&edf, 1).unwrap_or_default();
                let otbottle = first_bytes(&edf, 2)
                    .and_then(|bm| decode_fields(bm).ok())
                    .and_then(|bf| first_bytes(&bf, 2).map(|b| b.to_vec()));
                if let Some(ot) = otbottle {
                    out.push((id, ot));
                }
            }
        }
        Ok(out)
    }

    pub async fn list_recoverable_bottles(
        &self,
        escrow_host: &str,
        email: &str,
        pet: &str,
    ) -> Result<Vec<RecoverableBottle>> {
        let bottles = self.fetch_viable_bottles().await?;
        let mut meta_by_label: HashMap<String, Dictionary> = HashMap::new();
        let escrow = EscrowClient::new(escrow_host, email, pet, self.anisette);
        if let Ok(recs) = escrow.list_records("com.apple.securebackup.record").await {
            for r in recs {
                meta_by_label.insert(r.label, r.meta);
            }
        }
        Ok(bottles
            .into_iter()
            .map(|(id, otbottle)| {
                let meta = meta_by_label.remove(&id).unwrap_or_default();
                RecoverableBottle { id, otbottle, meta }
            })
            .collect())
    }

    /// Full escrow-recovery join (IRREVERSIBLE — consumes 1 of ~10 escrow attempts).
    pub async fn join_via_escrow(
        &self,
        session: &mut Session,
        escrow_host: &str,
        email: &str,
        pet: &str,
        passcode: &[u8],
        chosen: Option<(String, Vec<u8>)>,
        confirm_irreversible: bool,
    ) -> Result<String> {
        ensure_peer_identity(session, self.device)?;
        let (bottle_id, otbottle_bytes) = match chosen {
            Some(c) => c,
            None => self
                .fetch_viable_bottles()
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| ClientError::Octagon("no viable escrow bottle found".into()))?,
        };

        let escrow = EscrowClient::new(escrow_host, email, pet, self.anisette);
        let entropy = escrow
            .try_recover_escrow(&bottle_id, passcode, confirm_irreversible)
            .await?;

        let otbottle = OtBottle::parse(&otbottle_bytes)?;
        let identity = recover_identity(&otbottle, &entropy, &session.dsid)?;

        // Persist sponsor key immediately so we can fetch user-controllable TLKShares.
        if let Some(oct) = session.octagon.as_mut().and_then(|v| v.as_object_mut()) {
            oct.insert(
                "sponsor".into(),
                json!({
                    "peer_id": identity.peer_id,
                    "encryption_priv_x963": hex::encode(identity.encryption_key.private_x963()),
                }),
            );
        }

        let oct_state = session
            .octagon
            .as_ref()
            .ok_or_else(|| ClientError::Octagon("missing session.octagon".into()))?;
        let our_peer_id = oct_state
            .get("peer_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ClientError::Octagon("missing peer_id".into()))?;
        let voucher = identity.make_voucher(our_peer_id, 2);

        let changes = self.fetch_changes(None).await?;
        let (mut includeds, stable_clock, dyn_clock) =
            trust_from_changes(&changes, &identity.peer_id);
        if includeds.is_empty() {
            includeds.push(identity.peer_id.clone());
        }
        let serial = if self.device.serial.is_empty() {
            "0000000000"
        } else {
            &self.device.serial
        };
        let keys = load_peer_keys(oct_state)?;
        let peer_bytes = build_join_peer(
            oct_state,
            &keys,
            &voucher,
            &includeds,
            stable_clock,
            dyn_clock,
            serial,
        )?;
        let req = encode_join_with_voucher_request(
            &peer_bytes,
            &[],
            &[],
            None,
            changes.sync_token.as_deref(),
        );
        self.transport.invoke("joinWithVoucher", &req).await?;

        if let Some(oct) = session.octagon.as_mut().and_then(|v| v.as_object_mut()) {
            oct.insert("joined".into(), Value::Bool(true));
        }
        Ok(identity.peer_id)
    }

    async fn fetch_recoverable_for(
        &self,
        peer_id: &str,
        enc_key: &p384::SecretKey,
    ) -> Result<(HashMap<String, Vec<u8>>, Vec<CloudKitRecord>)> {
        let req = encode_fetch_recoverable_tlkshares_request(peer_id);
        let res = self
            .transport
            .invoke("fetchRecoverableTLKShares", &req)
            .await?;
        let raw = res.serialized_result()?;
        let parsed = parse_recoverable_tlkshares_response(&raw)?;
        let share_recs: Vec<CloudKitRecord> = parsed
            .share_records
            .iter()
            .filter_map(|r| parse_record(r).ok())
            .collect();
        let synckey_recs: Vec<CloudKitRecord> = parsed
            .synckey_records
            .iter()
            .filter_map(|r| parse_record(r).ok())
            .collect();
        let tlks = unwrap_tlkshares(&share_recs, peer_id, enc_key);
        Ok((tlks, synckey_recs))
    }

    /// Fetch every view's TLK from both our peer and the escrow-recovered sponsor peer.
    pub async fn fetch_recoverable_tlks(
        &self,
        session: &Session,
    ) -> Result<(HashMap<String, Vec<u8>>, Vec<CloudKitRecord>)> {
        let oct_state = session
            .octagon
            .as_ref()
            .ok_or_else(|| ClientError::Octagon("session has no octagon identity".into()))?;
        let our_peer_id = oct_state
            .get("peer_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ClientError::Octagon("octagon missing peer_id".into()))?;
        let keys = load_peer_keys(oct_state)?;

        let (mut tlks, mut synckeys) = self
            .fetch_recoverable_for(our_peer_id, keys.encryption.secret_key())
            .await?;

        if let Some(sponsor) = oct_state.get("sponsor").and_then(|v| v.as_object()) {
            if let (Some(sp_id), Some(sp_hex)) = (
                sponsor.get("peer_id").and_then(|v| v.as_str()),
                sponsor.get("encryption_priv_x963").and_then(|v| v.as_str()),
            ) {
                if let Ok(raw) = hex::decode(sp_hex) {
                    if let Ok(sp_key) = PeerKey::from_x963(&raw) {
                        if let Ok((sp_tlks, sp_sk)) = self
                            .fetch_recoverable_for(sp_id, sp_key.secret_key())
                            .await
                        {
                            for (k, v) in sp_tlks {
                                tlks.insert(k, v);
                            }
                            synckeys.extend(sp_sk);
                        }
                    }
                }
            }
        }
        Ok((tlks, synckeys))
    }

    /// Fetch every record in a single CKKS zone.
    pub async fn fetch_zone_records(
        &self,
        zone: &str,
    ) -> Result<(Vec<u8>, Vec<CloudKitRecord>)> {
        let zid = record_zone_identifier(zone, &self.user_id);
        let mut continuation: Option<Vec<u8>> = None;
        let mut records = Vec::new();
        loop {
            let req = build_retrieve_changes_request(&zid, continuation.as_deref(), 500);
            let raw = self.transport.fetch_ckks_records(&req).await?;
            let page = parse_retrieve_changes_response(&raw)?;
            records.extend(page.records);
            continuation = page.continuation_token;
            if page.status != Some(1) || continuation.is_none() {
                break;
            }
        }
        Ok((zid, records))
    }

    /// Fetch all keychain zones (skipping missing/empty zones).
    pub async fn sync_keychain(&self, zones: &[&str]) -> HashMap<String, Vec<CloudKitRecord>> {
        let mut grouped: HashMap<String, Vec<CloudKitRecord>> = HashMap::new();
        for &zone in zones {
            match self.fetch_zone_records(zone).await {
                Ok((_, recs)) => {
                    for r in recs {
                        grouped.entry(r.record_type.clone()).or_default().push(r);
                    }
                }
                Err(e) if e.is_auth_error() => {
                    tracing::warn!("zone {zone} auth error: {e}");
                }
                Err(_) => continue,
            }
        }
        grouped
    }

    /// Full read-only sync: fetch TLKs + all CKKS zones + optional PCS shared groups,
    /// decrypt everything, and persist `vault.enc` + `passkeys.enc`.
    pub async fn sync_and_decrypt(
        &self,
        session: &mut Session,
        vault_io: &VaultIo<'_>,
        include_shared_groups: bool,
    ) -> Result<SyncOutcome> {
        let (tlks, view_synckeys) = self.fetch_recoverable_tlks(session).await?;
        let mut records = self.sync_keychain(KEYCHAIN_ZONES).await;
        records
            .entry("synckey".to_string())
            .or_default()
            .extend(view_synckeys);

        let oct_state = session
            .octagon
            .as_ref()
            .ok_or_else(|| ClientError::Octagon("session has no octagon identity".into()))?;
        let our_peer_id = oct_state
            .get("peer_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ClientError::Octagon("octagon missing peer_id".into()))?;
        let keys = load_peer_keys(oct_state)?;

        let items = decrypt_all(&records, our_peer_id, keys.encryption.secret_key(), Some(&tlks));
        let mut creds: Vec<Credential> = CredentialStore::from_items(&items, "").into_vec();
        let mut pkeys: Vec<Passkey> = PasskeyStore::from_items(&items, "").all().to_vec();

        if include_shared_groups {
            match fetch_shared_groups(session, self.device, self.anisette, &items).await {
                Ok(groups) => {
                    for g in groups {
                        let gname = if g.name.is_empty() { g.id } else { g.name };
                        creds.extend(CredentialStore::from_items(&g.items, &gname).into_vec());
                        pkeys.extend(PasskeyStore::from_items(&g.items, &gname).all().iter().cloned());
                    }
                }
                Err(e) => {
                    tracing::warn!("shared password groups skipped: {e}");
                }
            }
        }

        let cred_store = CredentialStore::new(creds);
        let pk_store = PasskeyStore::new(pkeys);
        vault_io.save_vault(&cred_store)?;
        vault_io.save_passkeys(&pk_store)?;

        Ok(SyncOutcome {
            credentials: cred_store,
            passkeys: pk_store,
        })
    }

    /// Resolve active class key (`classA` or `classC`) for `zone` (read-only).
    pub async fn resolve_zone_class_key(
        &self,
        session: &Session,
        zone: &str,
        key_class: &str,
    ) -> Result<(String, Vec<u8>, Vec<u8>, Vec<CloudKitRecord>)> {
        let (tlks, view_synckeys) = self.fetch_recoverable_tlks(session).await?;
        let (zid, records) = self.fetch_zone_records(zone).await?;
        let cur_ref = records
            .iter()
            .find(|r| r.record_type == "currentkey" && r.record_name == key_class)
            .and_then(|r| r.get_str("parentkeyref"))
            .map(str::to_string)
            .ok_or_else(|| {
                ClientError::Octagon(format!("no currentkey/{key_class} record in zone {zone}"))
            })?;

        let mut all_synckeys: Vec<CloudKitRecord> = records
            .iter()
            .filter(|r| r.record_type == "synckey")
            .cloned()
            .collect();
        all_synckeys.extend(view_synckeys);

        let class_keys = unwrap_class_keys(&all_synckeys, &tlks);
        let ck = class_keys.get(&cur_ref).cloned().ok_or_else(|| {
            ClientError::Octagon(format!(
                "could not unwrap current {key_class} key {cur_ref} in zone {zone}"
            ))
        })?;
        if ck.len() != 64 {
            return Err(ClientError::Octagon(format!(
                "invalid class key length {}",
                ck.len()
            )));
        }
        Ok((cur_ref, ck, zid, records))
    }

    /// Create a single new `com.apple.cfnetwork` web login item in `zone` (default `"Passwords"`).
    /// Enforces UUID collision check, `IF_NOT_EXISTS`, and mandatory local round-trip decrypt check.
    pub async fn create_password_item(
        &self,
        session: &Session,
        domain: &str,
        username: &str,
        password: &str,
        label: Option<&str>,
        comment: &str,
        zone: &str,
    ) -> Result<SavedPasswordResult> {
        let (parent_id, class_key, zid, existing) =
            self.resolve_zone_class_key(session, zone, "classA").await?;
        let item_uuid = uuid::Uuid::new_v4().to_string().to_uppercase();
        if existing.iter().any(|r| r.record_name == item_uuid) {
            return Err(ClientError::Octagon(format!(
                "refusing to create: UUID {item_uuid} already exists"
            )));
        }

        let plist_dict = build_inet_password_plist(domain, username, password, label, comment)?;
        let fields = encrypt_item_record(
            &item_uuid,
            &plist_dict,
            &parent_id,
            &class_key,
            2,
            0,
            None,
        )?;
        let raw_record = encode_record(&item_uuid, "item", &zid, &fields, None)?;

        // Mandatory pre-flight self-decryption verification before touching iCloud!
        let check_rec = parse_record(&raw_record)?;
        let mut check_keys = HashMap::new();
        check_keys.insert(parent_id.clone(), class_key);
        let check_items = decrypt_items(&[check_rec], &check_keys);
        if check_items.len() != 1
            || check_items[0].get("v_Data").and_then(|v| v.as_data()) != Some(password.as_bytes())
        {
            return Err(ClientError::Octagon(
                "pre-flight self-decryption check failed; aborting write".into(),
            ));
        }

        let save_req = build_record_save_request(&raw_record, true, SAVE_SEMANTICS_IF_NOT_EXISTS);
        let resp = self.transport.save_record(&save_req).await?;
        let saved = parse_record_save_response(&resp)?;

        Ok(SavedPasswordResult {
            uuid: item_uuid,
            etag: saved.etag.unwrap_or_default(),
            parent_key_id: parent_id,
            domain: plist_dict
                .get("srvr")
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .to_string(),
            username: plist_dict
                .get("acct")
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .to_string(),
            title: plist_dict
                .get("labl")
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .to_string(),
            mdat: now_unix(),
        })
    }

    /// Update a single existing password `item` with strict `expected_etag` + `IF_UNCHANGED`.
    pub async fn update_password_item(
        &self,
        session: &Session,
        item_uuid: &str,
        expected_etag: &str,
        domain: Option<&str>,
        username: Option<&str>,
        password: Option<&str>,
        label: Option<&str>,
        comment: Option<&str>,
        zone: &str,
    ) -> Result<SavedPasswordResult> {
        if expected_etag.is_empty() {
            return Err(ClientError::Octagon(
                "expected_etag is required for safe item updates".into(),
            ));
        }
        let (tlks, view_synckeys) = self.fetch_recoverable_tlks(session).await?;
        let (zid, records) = self.fetch_zone_records(zone).await?;
        let target = records
            .iter()
            .find(|r| r.record_type == "item" && r.record_name == item_uuid)
            .ok_or_else(|| {
                ClientError::Octagon(format!("item {item_uuid} not found in zone {zone}"))
            })?;
        if target.etag.as_deref() != Some(expected_etag) {
            return Err(ClientError::Octagon(format!(
                "etag mismatch for {item_uuid}: expected {expected_etag:?}, server has {:?}",
                target.etag
            )));
        }

        let mut all_synckeys: Vec<CloudKitRecord> = records
            .iter()
            .filter(|r| r.record_type == "synckey")
            .cloned()
            .collect();
        all_synckeys.extend(view_synckeys);
        let class_keys = unwrap_class_keys(&all_synckeys, &tlks);

        let decrypted = decrypt_items(std::slice::from_ref(target), &class_keys);
        if decrypted.len() != 1 {
            return Err(ClientError::Octagon(format!(
                "cannot decrypt existing item {item_uuid}; aborting update"
            )));
        }
        let mut item_dict = Dictionary::new();
        for (k, v) in &decrypted[0] {
            if !k.starts_with("_ck_") {
                item_dict.insert(k.clone(), v.clone());
            }
        }

        let parent_id = records
            .iter()
            .find(|r| r.record_type == "currentkey" && r.record_name == "classA")
            .and_then(|r| r.get_str("parentkeyref"))
            .or_else(|| target.get_str("parentkeyref"))
            .map(str::to_string)
            .ok_or_else(|| ClientError::Octagon("could not resolve classA key for update".into()))?;
        let class_key = class_keys.get(&parent_id).cloned().ok_or_else(|| {
            ClientError::Octagon("could not unwrap classA key for update".into())
        })?;

        if let Some(d) = domain {
            item_dict.insert("srvr".into(), PlistValue::String(d.trim().to_string()));
        }
        if let Some(u) = username {
            item_dict.insert("acct".into(), PlistValue::String(u.to_string()));
        }
        if let Some(p) = password {
            item_dict.insert("v_Data".into(), PlistValue::Data(p.as_bytes().to_vec()));
        }
        if let Some(l) = label {
            item_dict.insert("labl".into(), PlistValue::String(l.to_string()));
        }
        if let Some(c) = comment {
            item_dict.insert("icmt".into(), PlistValue::String(c.to_string()));
        }
        item_dict.insert("mdat".into(), PlistValue::Date(PlistDate::from(SystemTime::now())));
        item_dict.insert("tomb".into(), PlistValue::Integer(0.into()));
        item_dict.remove("sha1");

        let encver = target.fields.get("encver").and_then(|v| v.as_i64()).unwrap_or(2);
        let generation = target.fields.get("gen").and_then(|v| v.as_i64()).unwrap_or(0);
        let fields = encrypt_item_record(
            item_uuid,
            &item_dict,
            &parent_id,
            &class_key,
            encver,
            generation,
            Some(&target.fields),
        )?;
        let raw_record = encode_record(item_uuid, "item", &zid, &fields, Some(expected_etag))?;

        // Mandatory pre-flight self-decryption check
        let check_rec = parse_record(&raw_record)?;
        let mut check_keys = HashMap::new();
        check_keys.insert(parent_id.clone(), class_key);
        let check_items = decrypt_items(&[check_rec], &check_keys);
        if check_items.len() != 1 || check_items[0].get("v_Data") != item_dict.get("v_Data") {
            return Err(ClientError::Octagon(
                "pre-flight self-decryption check failed; aborting update".into(),
            ));
        }

        let save_req = build_record_save_request(&raw_record, true, SAVE_SEMANTICS_IF_UNCHANGED);
        let resp = self.transport.save_record(&save_req).await?;
        let saved = parse_record_save_response(&resp)?;

        Ok(SavedPasswordResult {
            uuid: item_uuid.to_string(),
            etag: saved.etag.unwrap_or_default(),
            parent_key_id: parent_id,
            domain: item_dict
                .get("srvr")
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .to_string(),
            username: item_dict
                .get("acct")
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .to_string(),
            title: item_dict
                .get("labl")
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .to_string(),
            mdat: now_unix(),
        })
    }

    /// Delete a single password item, optionally verifying its decrypted `srvr` domain first.
    pub async fn delete_password_item(
        &self,
        session: &Session,
        item_uuid: &str,
        expected_domain: Option<&str>,
        zone: &str,
    ) -> Result<()> {
        let (tlks, view_synckeys) = self.fetch_recoverable_tlks(session).await?;
        let (zid, records) = self.fetch_zone_records(zone).await?;
        let target = records
            .iter()
            .find(|r| r.record_type == "item" && r.record_name == item_uuid)
            .ok_or_else(|| {
                ClientError::Octagon(format!(
                    "refusing to delete: item {item_uuid} not found in zone {zone}"
                ))
            })?;
        if let Some(exp_dom) = expected_domain {
            let mut all_synckeys: Vec<CloudKitRecord> = records
                .iter()
                .filter(|r| r.record_type == "synckey")
                .cloned()
                .collect();
            all_synckeys.extend(view_synckeys);
            let class_keys = unwrap_class_keys(&all_synckeys, &tlks);
            let decrypted = decrypt_items(std::slice::from_ref(target), &class_keys);
            let actual = decrypted
                .first()
                .and_then(|d| d.get("srvr"))
                .and_then(|v| v.as_string());
            if actual != Some(exp_dom) {
                return Err(ClientError::Octagon(format!(
                    "refusing to delete {item_uuid}: domain check failed (expected {exp_dom:?})"
                )));
            }
        }
        let del_req = build_record_delete_request(item_uuid, &zid);
        self.transport.delete_record(&del_req).await?;
        Ok(())
    }

    /// Create a single synced WebAuthn passkey in `zone` with `IF_NOT_EXISTS` + pre-flight check.
    pub async fn create_passkey_item(
        &self,
        session: &Session,
        rp_id: &str,
        user_handle: &[u8],
        user_name: &str,
        display_name: Option<&str>,
        zone: &str,
    ) -> Result<SavedPasskeyResult> {
        let (parent_id, class_key, zid, existing) =
            self.resolve_zone_class_key(session, zone, "classA").await?;
        let item_uuid = uuid::Uuid::new_v4().to_string().to_uppercase();
        if existing.iter().any(|r| r.record_name == item_uuid) {
            return Err(ClientError::Octagon(format!(
                "refusing to create passkey: UUID {item_uuid} already exists"
            )));
        }

        let (plist_dict, mut pk) =
            build_webauthn_passkey_plist(rp_id, user_handle, user_name, display_name, None, None)?;
        let fields = encrypt_item_record(
            &item_uuid,
            &plist_dict,
            &parent_id,
            &class_key,
            2,
            0,
            None,
        )?;
        let raw_record = encode_record(&item_uuid, "item", &zid, &fields, None)?;

        // Mandatory pre-flight self-decryption + Passkey::from_item check
        let check_rec = parse_record(&raw_record)?;
        let mut check_keys = HashMap::new();
        check_keys.insert(parent_id.clone(), class_key);
        let check_items = decrypt_items(&[check_rec], &check_keys);
        let check_pk = check_items.first().and_then(|d| Passkey::from_item(d, ""));
        if check_pk.map(|p| p.credential_id.clone()) != Some(pk.credential_id.clone()) {
            return Err(ClientError::Octagon(
                "pre-flight passkey self-decryption check failed; aborting write".into(),
            ));
        }

        let save_req = build_record_save_request(&raw_record, true, SAVE_SEMANTICS_IF_NOT_EXISTS);
        let resp = self.transport.save_record(&save_req).await?;
        let saved = parse_record_save_response(&resp)?;
        let etag = saved.etag.unwrap_or_default();

        pk.record_uuid = item_uuid.clone();
        pk.etag = etag.clone();
        let registration = pk.registration_response()?;

        Ok(SavedPasskeyResult {
            uuid: item_uuid,
            etag,
            parent_key_id: parent_id,
            passkey: pk,
            registration,
        })
    }

    /// Delete a single passkey record, optionally verifying its decrypted `rpId` first.
    pub async fn delete_passkey_item(
        &self,
        session: &Session,
        item_uuid: &str,
        expected_rp_id: Option<&str>,
        zone: &str,
    ) -> Result<()> {
        let (tlks, view_synckeys) = self.fetch_recoverable_tlks(session).await?;
        let (zid, records) = self.fetch_zone_records(zone).await?;
        let target = records
            .iter()
            .find(|r| r.record_type == "item" && r.record_name == item_uuid)
            .ok_or_else(|| {
                ClientError::Octagon(format!(
                    "refusing to delete: passkey {item_uuid} not found in zone {zone}"
                ))
            })?;
        if let Some(exp_rp) = expected_rp_id {
            let mut all_synckeys: Vec<CloudKitRecord> = records
                .iter()
                .filter(|r| r.record_type == "synckey")
                .cloned()
                .collect();
            all_synckeys.extend(view_synckeys);
            let class_keys = unwrap_class_keys(&all_synckeys, &tlks);
            let decrypted = decrypt_items(std::slice::from_ref(target), &class_keys);
            let actual_rp = decrypted
                .first()
                .and_then(|d| Passkey::from_item(d, ""))
                .map(|p| p.rp_id.clone());
            if actual_rp.as_deref() != Some(normalize_rp_id(exp_rp).as_str()) {
                return Err(ClientError::Octagon(format!(
                    "refusing to delete {item_uuid}: rpId check failed (expected {exp_rp:?})"
                )));
            }
        }
        let del_req = build_record_delete_request(item_uuid, &zid);
        self.transport.delete_record(&del_req).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use icp_crypto::ckks::siv_wrap;

    #[test]
    fn offline_password_and_passkey_encrypt_decrypt_roundtrip() {
        let class_key = [0x33u8; 64];
        let parent_id = "KEY-CLASS-A-UUID";

        // 1. Password record roundtrip through CKKS protobuf wire format
        let pw_plist =
            build_inet_password_plist("https://example.com/login", "alice", "s3cr3t!", None, "note")
                .unwrap();
        let pw_fields =
            encrypt_item_record("PW-UUID-1", &pw_plist, parent_id, &class_key, 2, 0, None).unwrap();
        let zid = record_zone_identifier("Passwords", "_user1");
        let raw_pw = encode_record("PW-UUID-1", "item", &zid, &pw_fields, None).unwrap();
        let parsed_pw = parse_record(&raw_pw).unwrap();

        let mut ck_map = HashMap::new();
        ck_map.insert(parent_id.to_string(), class_key.to_vec());
        let dec = decrypt_items(&[parsed_pw], &ck_map);
        assert_eq!(dec.len(), 1);
        assert_eq!(dec[0].get("srvr").and_then(|v| v.as_string()), Some("example.com"));
        assert_eq!(dec[0].get("v_Data").and_then(|v| v.as_data()), Some(b"s3cr3t!".as_slice()));

        // 2. Passkey record roundtrip through CKKS protobuf wire format + assertion verify
        let (pk_plist, orig_pk) =
            build_webauthn_passkey_plist("github.com", b"uid-42", "alice", Some("Alice"), None, None)
                .unwrap();
        let pk_fields =
            encrypt_item_record("PK-UUID-1", &pk_plist, parent_id, &class_key, 2, 0, None).unwrap();
        let raw_pk = encode_record("PK-UUID-1", "item", &zid, &pk_fields, None).unwrap();
        let parsed_pk = parse_record(&raw_pk).unwrap();
        let dec_pk_items = decrypt_items(&[parsed_pk], &ck_map);
        let recovered_pk = Passkey::from_item(&dec_pk_items[0], "").unwrap();
        assert_eq!(recovered_pk.credential_id, orig_pk.credential_id);
        assert_eq!(recovered_pk.rp_id, "github.com");
        assert_eq!(recovered_pk.user_name, "alice");

        let reg = recovered_pk.registration_response().unwrap();
        assert_eq!(reg.public_key_algorithm, -7);
        let assertion = recovered_pk
            .sign_assertion(br#"{"type":"webauthn.get","challenge":"xyz"}"#)
            .unwrap();
        assert_eq!(assertion.credential_id, reg.credential_id);
    }

    #[test]
    fn escrow_refuses_without_confirm_irreversible() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let anisette = AnisetteClient::new("http://127.0.0.1:6970").unwrap();
            let escrow = EscrowClient::new("https://escrow.example.invalid", "a@b.com", "pet", &anisette);
            let err = escrow
                .try_recover_escrow("bottle-1", b"123456", false)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("REFUSED"));
        });
    }

    #[test]
    fn peer_identity_and_synckey_unwrap_roundtrip() {
        let mut session = Session::default();
        let device = DeviceIdentity::generate();
        ensure_peer_identity(&mut session, &device).unwrap();
        let oct = session.octagon.as_ref().unwrap();
        let keys = load_peer_keys(oct).unwrap();
        assert!(!keys.signing.public_x963().is_empty());

        // Verify synckey unwrap using TLK
        let tlk = [0x11u8; 64];
        let class_key = [0x22u8; 64];
        let wrapped = siv_wrap(&tlk, &class_key, &[]).unwrap();
        let mut sk_fields = std::collections::BTreeMap::new();
        sk_fields.insert("parentkeyref".into(), icp_proto::ckks::CKValue::reference("TLK-1"));
        sk_fields.insert(
            "wrappedkey".into(),
            icp_proto::ckks::CKValue::String(base64::engine::general_purpose::STANDARD.encode(&wrapped)),
        );
        let zid = record_zone_identifier("Passwords", "_u");
        let rec = parse_record(
            &encode_record("CLASSA-1", "synckey", &zid, &sk_fields, None).unwrap(),
        )
        .unwrap();

        let mut tlks = HashMap::new();
        tlks.insert("TLK-1".to_string(), tlk.to_vec());
        let unwrapped = unwrap_class_keys(&[rec], &tlks);
        assert_eq!(unwrapped.get("CLASSA-1").map(Vec::as_slice), Some(class_key.as_slice()));
    }
}
